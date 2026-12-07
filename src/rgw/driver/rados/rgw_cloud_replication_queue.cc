// -*- mode:C++; tab-width:8; c-basic-offset:2; indent-tabs-mode:nil -*-
// vim: ts=8 sw=2 sts=2 expandtab ft=cpp

#include "rgw_cloud_replication_queue.h"

#include <array>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/spawn.hpp>

#include "cls/lock/cls_lock_client.h"
#include "common/async/lease.h"
#include "common/async/lock_rados.h"
#include "common/async/spawn_throttle.h"
#include "common/ceph_time.h"
#include "common/dout.h"
#include "common/errno.h"
#include "common/error_code.h"
#include "include/ceph_hash.h"
#include "include/compat.h"
#include "include/encoding.h"
#include "neorados/cls/fifo.h"

#include "rgw_asio_thread.h"
#include "rgw_cloud_replication.h"
#include "rgw_common.h"
#include "rgw_rados.h"
#include "rgw_sal_rados.h"
#include "rgw_tools.h"
#include "rgw_zone.h"
#include "rgw_zone_features.h"
#include "yield_completion.h"

#define dout_subsys ceph_subsys_rgw_lifecycle

namespace fifo = neorados::cls::fifo;
namespace sys = boost::system;

namespace rgw::cloud_replication::queue {

namespace {

/* Entries are spread over a fixed number of queues by bucket and key, so
 * that several RGWs can work at once, each on queues of its own. The number
 * is not an option: changing it would leave entries where nobody looks. */
constexpr int num_shards = 16;
/* how long a bucket's entries wait after its destination failed */
constexpr auto bad_dest_pause = std::chrono::seconds(30);
constexpr int page_size = 100;
/* One RGW works on a queue at a time. It holds the queue's lock as a lease:
 * with_lease() renews it at half this time for as long as the work runs, and
 * cancels the work when a renewal fails. If the RGW dies, the lock runs out
 * by itself. */
constexpr auto lock_duration = std::chrono::seconds(120);
/* pages of waiting entries that one visit moves to the end of a queue, to
 * reach entries behind them that may be due */
constexpr int max_rotate = 10;
/* entries that may wait in memory for the queue. more than this means the
 * queue cannot be written; new ones are dropped then */
constexpr size_t max_unsent = 100000;

std::string queue_oid(int shard) { return "cloud_replication.queue." + std::to_string(shard); }
std::string lock_oid(int shard) { return "cloud_replication.queue.lock." + std::to_string(shard); }
const std::string lock_name = "cloud_replication";

/// "look at this key of this bucket"
struct Entry {
  std::string tenant;
  std::string bucket;
  std::string bucket_id;
  std::string name;
  /* an entry whose key could not be copied is written again at the end of
   * its queue, with one more try counted and a time before which the worker
   * leaves it alone */
  uint32_t attempts = 0;
  ceph::real_time retry_at;

  void encode(bufferlist& bl) const {
    ENCODE_START(2, 1, bl);
    encode(tenant, bl);
    encode(bucket, bl);
    encode(bucket_id, bl);
    encode(name, bl);
    encode(attempts, bl);
    encode(retry_at, bl);
    ENCODE_FINISH(bl);
  }
  void decode(bufferlist::const_iterator& bl) {
    DECODE_START(2, bl);
    decode(tenant, bl);
    decode(bucket, bl);
    decode(bucket_id, bl);
    decode(name, bl);
    if (struct_v >= 2) {
      decode(attempts, bl);
      decode(retry_at, bl);
    }
    DECODE_FINISH(bl);
  }
};
WRITE_CLASS_ENCODER(Entry)

class Manager {
  CephContext* const cct;
  rgw::sal::RadosStore* const store;
  DoutPrefix dp;
  const std::string cookie;

  std::mutex open_lock;
  bool pool_open = false;
  neorados::IOContext neo_ioctx;
  librados::IoCtx ioctx;
  std::array<std::shared_ptr<fifo::FIFO>, num_shards> queues;

  std::thread worker;
  std::mutex wlock;
  std::condition_variable cond;
  bool stopping = false;

  /* A write does not wait for the queue. It leaves its entry here, and the
   * sender thread writes what has gathered, one RADOS write per queue. An
   * entry that is still here when the RGW dies is lost, and the lifecycle
   * pass copies that object. */
  std::thread sender;
  std::mutex slock;
  std::condition_variable scond;
  std::array<std::deque<bufferlist>, num_shards> unsent;
  size_t unsent_count = 0;
  uint64_t dropped = 0;

  /* only the worker thread touches these */
  std::set<std::string> cloud_targets;
  std::map<std::string, ceph::mono_time> bad_dest;   // bucket id -> until
  /* a queue that holds only entries that wait is not visited before this */
  std::array<ceph::real_time, num_shards> wait_until{};

  int open_pool(const DoutPrefixProvider* dpp) {
    std::lock_guard l{open_lock};
    if (pool_open) {
      return 0;
    }
    const rgw_pool& pool = store->svc()->zone->get_zone_params().log_pool;
    int r = rgw_init_ioctx(dpp, store->getRados()->get_rados_handle(), pool,
                           ioctx, true, true);
    if (r < 0) {
      return r;
    }
    try {
      neo_ioctx = rgw::init_iocontext(dpp, store->get_neorados(), pool,
                                      rgw::create, ceph::async::use_blocked);
    } catch (const sys::system_error& e) {
      return ceph::from_error_code(e.code());
    }
    pool_open = true;
    return 0;
  }

  std::shared_ptr<fifo::FIFO> queue(const DoutPrefixProvider* dpp, int shard,
                                    optional_yield y) {
    if (open_pool(dpp) < 0) {
      return nullptr;
    }
    {
      std::lock_guard l{open_lock};
      if (queues[shard]) {
        return queues[shard];
      }
    }
    std::unique_ptr<fifo::FIFO> f;
    try {
      f = fifo::FIFO::create(dpp, store->get_neorados(), queue_oid(shard),
                             neo_ioctx, rgw::maybe_yield(dpp, y));
    } catch (const sys::system_error& err) {
      ldpp_dout(dpp, 0) << "cloud replication: cannot open queue " << shard
          << ": " << err.what() << dendl;
      return nullptr;
    }
    std::lock_guard l{open_lock};
    if (!queues[shard]) {
      queues[shard] = std::move(f);
    }
    return queues[shard];
  }

  void send() {
    ceph_pthread_setname("cloud_repl_send");
    std::unique_lock l{slock};
    for (;;) {
      scond.wait(l, [this] { return unsent_count > 0 || stopping_send; });
      if (unsent_count == 0 && stopping_send) {
        break;
      }
      std::array<std::deque<bufferlist>, num_shards> batch;
      batch.swap(unsent);
      unsent_count = 0;
      if (dropped) {
        ldpp_dout(&dp, 1) << "cloud replication: " << dropped << " queue entries "
            "were dropped because the queue could not be written fast enough; "
            "the lifecycle pass will copy those objects" << dendl;
        dropped = 0;
      }
      l.unlock();
      for (int shard = 0; shard < num_shards; ++shard) {
        if (batch[shard].empty()) {
          continue;
        }
        auto q = queue(&dp, shard, null_yield);
        if (!q) {
          continue;
        }
        try {
          q->push(&dp, std::move(batch[shard]), ceph::async::use_blocked);
        } catch (const sys::system_error& err) {
          ldpp_dout(&dp, 1) << "cloud replication: cannot write queue " << shard
              << " (" << err.what()
              << "); the lifecycle pass will copy those objects" << dendl;
        }
      }
      l.lock();
    }
  }
  bool stopping_send = false;

  static int shard_of(const Entry& e) {
    return ceph_str_hash_rjenkins((e.bucket_id + "/" + e.name).c_str(),
                                  e.bucket_id.size() + 1 + e.name.size()) % num_shards;
  }

  /// true if the worker is to stop. waits at most d
  bool nap(std::chrono::milliseconds d) {
    std::unique_lock l{wlock};
    return cond.wait_for(l, d, [this] { return stopping; });
  }
  bool is_stopping() {
    std::lock_guard l{wlock};
    return stopping;
  }

  /// says so in the log when one step of the worker took long
  struct StepTimer {
    Manager& m;
    int shard;
    ceph::mono_time t = ceph::mono_clock::now();
    void done(const char* step) {
      const auto now = ceph::mono_clock::now();
      const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - t).count();
      ldpp_dout(&m.dp, ms >= 1000 ? 1 : 20) << "cloud replication: queue "
          << shard << ": " << step << " took " << ms << "ms" << dendl;
      t = now;
    }
  };

  /// what one page asks for one key
  struct Work {
    const Entry* e;
    uint32_t attempts;
    ceph::real_time retry_at;
    bool waits = false;    // not due, or its destination is in trouble
    bool failed = false;   // tried now and not copied
  };

  static void requeue(std::deque<bufferlist>& again, const Entry& from,
                      uint32_t attempts, const ceph::real_time& retry_at) {
    Entry e = from;
    e.attempts = attempts;
    e.retry_at = retry_at;
    bufferlist bl;
    encode(e, bl);
    again.push_back(std::move(bl));
  }

  /// work through one queue until nothing in it is due. runs under the
  /// queue's lease: when the lease is lost this coroutine is cancelled, and
  /// its next operation that waits throws. returns the keys finished
  uint64_t process_shard(int shard, boost::asio::yield_context yield) {
    StepTimer timer{*this, shard};
    auto q = queue(&dp, shard, yield);
    if (!q) {
      return 0;
    }
    timer.done("open");
    const size_t limit = cct->_conf.get_val<uint64_t>("rgw_cloud_replication_queue_workers");
    const uint32_t max_tries = std::max<uint64_t>(1,
        cct->_conf.get_val<uint64_t>("rgw_cloud_replication_queue_max_tries"));
    const auto retry_base = std::chrono::seconds(std::max<uint64_t>(1,
        cct->_conf.get_val<uint64_t>("rgw_cloud_replication_queue_retry_secs")));
    uint64_t handled = 0;
    int rotated = 0;

    while (!is_stopping()) {
      // always from the head: what was handled is trimmed away below
      std::vector<fifo::entry> buf(page_size);
      std::vector<Entry> page;
      std::string last_marker;
      bool more = false;
      try {
        auto [entries, next] = q->list(&dp, std::string{}, buf,
                                       rgw::maybe_yield(&dp, yield));
        more = !next.empty();
        for (const auto& fe : entries) {
          last_marker = fe.marker;
          Entry e;
          try {
            auto p = fe.data.cbegin();
            decode(e, p);
          } catch (const buffer::error&) {
            continue;   // unreadable: trimmed with the rest
          }
          page.push_back(std::move(e));
        }
      } catch (const sys::system_error& err) {
        if (err.code() == boost::asio::error::operation_aborted) {
          throw;   // the lease is lost
        }
        ldpp_dout(&dp, 0) << "cloud replication: cannot list queue " << shard
            << ": " << err.what() << dendl;
        break;
      }
      timer.done("list");
      if (last_marker.empty()) {
        break;   // empty
      }

      /* several entries for one key ask for the same thing: every entry
       * means "bring this key's copy up to date". the key is due when one of
       * them is, and it has the tries of the one that used the fewest */
      std::map<std::pair<std::string, std::string>, Work> keys;
      for (const auto& e : page) {
        auto [i, first] = keys.try_emplace(std::make_pair(e.bucket_id, e.name),
                                           Work{&e, e.attempts, e.retry_at});
        if (!first) {
          i->second.attempts = std::min(i->second.attempts, e.attempts);
          i->second.retry_at = std::min(i->second.retry_at, e.retry_at);
        }
      }

      const auto now = ceph::real_clock::now();
      const auto mono = ceph::mono_clock::now();
      size_t due = 0;
      ceph::real_time first_retry = ceph::real_time::max();
      for (auto& [k, w] : keys) {
        if (auto bad = bad_dest.find(k.first); bad != bad_dest.end()) {
          if (bad->second > mono) {
            // the bucket's destination just failed. this is not a try
            w.retry_at = std::max(w.retry_at,
                now + std::chrono::duration_cast<ceph::real_clock::duration>(
                    bad->second - mono));
          } else {
            bad_dest.erase(bad);
          }
        }
        if (w.retry_at > now) {
          w.waits = true;
          first_retry = std::min(first_retry, w.retry_at);
        } else {
          ++due;
        }
      }

      std::deque<bufferlist> again;   // written at the end of this queue

      // a page of nothing but unreadable entries has no keys, and is trimmed
      if (due == 0 && !keys.empty()) {
        if (!more || rotated >= max_rotate) {
          if (!more) {
            /* the whole queue waits. look again when the first entry is
             * due, but not much later than a new entry may need: it would
             * sit behind these */
            wait_until[shard] = std::min(first_retry, now + retry_base);
          }
          break;
        }
        // entries behind this page may be due: move the page to the end
        ++rotated;
        for (const auto& [k, w] : keys) {
          requeue(again, *w.e, w.attempts, w.retry_at);
        }
      } else {
        // one handle per bucket for this page
        std::map<std::string, std::unique_ptr<rgw::sal::Bucket>> buckets;
        for (const auto& [k, w] : keys) {
          if (w.waits || buckets.count(k.first)) {
            continue;
          }
          std::unique_ptr<rgw::sal::Bucket> b;
          int r = store->load_bucket(&dp, rgw_bucket(w.e->tenant, w.e->bucket), &b, yield);
          if (r < 0 || b->get_bucket_id() != k.first) {
            b.reset();   // deleted, or made again under the same name
          }
          buckets.emplace(k.first, std::move(b));
        }

        {
          auto workpool = ceph::async::spawn_throttle{yield, limit};
          for (auto& [k, w] : keys) {
            if (w.waits) {
              continue;
            }
            rgw::sal::Bucket* b = buckets[k.first].get();
            if (!b) {
              continue;   // nothing to copy
            }
            Work* wp = &w;
            workpool.spawn([this, b, wp] (boost::asio::yield_context y) {
              const Entry* e = wp->e;
              if (auto bad = bad_dest.find(e->bucket_id);
                  bad != bad_dest.end() && bad->second > ceph::mono_clock::now()) {
                // a copy of this page just failed for the same bucket
                wp->waits = true;
                wp->retry_at = ceph::real_clock::now() + bad_dest_pause;
                return;
              }
              int r = rgw::cloud_replication::process_key(&dp, store, b, e->name,
                                                          cloud_targets, y);
              if (r < 0) {
                /* the destination of this bucket is in trouble. do not spend
                 * the queue's time on it now */
                bad_dest[e->bucket_id] = ceph::mono_clock::now() + bad_dest_pause;
                wp->failed = true;
                ldpp_dout(&dp, 5) << "cloud replication: queue: " << b->get_name()
                    << "/" << e->name << " not copied, ret=" << r << dendl;
              }
            });
          }
          workpool.wait();
        }
        timer.done("copies");

        const auto after = ceph::real_clock::now();
        for (const auto& [k, w] : keys) {
          if (w.failed) {
            const uint32_t tries = w.attempts + 1;
            if (tries >= max_tries) {
              ldpp_dout(&dp, 5) << "cloud replication: queue: " << w.e->bucket
                  << "/" << w.e->name << " left to the lifecycle pass after "
                  << tries << " tries" << dendl;
              ++handled;
              continue;
            }
            // wait twice as long after every try
            requeue(again, *w.e, tries,
                    after + retry_base * (1u << std::min<uint32_t>(w.attempts, 16)));
          } else if (w.waits) {
            requeue(again, *w.e, w.attempts, w.retry_at);
          } else {
            ++handled;   // copied, or nothing to copy
          }
        }
      }

      /* first write what is tried again, then trim. an RGW that dies in
       * between leaves an entry twice, which costs a look at the key */
      if (!again.empty()) {
        try {
          q->push(&dp, std::move(again), rgw::maybe_yield(&dp, yield));
        } catch (const sys::system_error& err) {
          if (err.code() == boost::asio::error::operation_aborted) {
            throw;
          }
          // not trimmed means read again
          ldpp_dout(&dp, 0) << "cloud replication: cannot write queue " << shard
              << ": " << err.what() << dendl;
          break;
        }
        timer.done("requeue");
      }

      try {
        q->trim(&dp, last_marker, false, rgw::maybe_yield(&dp, yield));
      } catch (const sys::system_error& err) {
        if (err.code() == boost::asio::error::operation_aborted) {
          throw;
        }
        // not trimmed means read again; a copied object is skipped then
        ldpp_dout(&dp, 0) << "cloud replication: cannot trim queue " << shard
            << ": " << err.what() << dendl;
        break;
      }
      timer.done("trim");
    }
    return handled;
  }

  /// take the queue's lock and work on the queue for as long as the lock is
  /// held. returns the keys finished
  uint64_t process_shard_leased(int shard, boost::asio::yield_context yield) {
    rados::cls::lock::Lock l(lock_name);
    l.set_cookie(cookie);
    ceph::async::RadosLockClient client{yield.get_executor(), ioctx,
                                        lock_oid(shard), l, false};
    try {
      return ceph::async::with_lease(client, lock_duration, yield,
          [this, shard] (boost::asio::yield_context ly) {
            return process_shard(shard, ly);
          });
    } catch (const ceph::async::lease_aborted& e) {
      /* the copies of this queue were cancelled. what was not trimmed is
       * read again, by this RGW or by the one that has the lock now */
      ldpp_dout(&dp, 1) << "cloud replication: queue " << shard
          << ": lost the lock (" << e.code().message() << ")" << dendl;
    } catch (const sys::system_error& e) {
      const int r = ceph::from_error_code(e.code());
      if (r == -EBUSY || r == -EEXIST) {
        ldpp_dout(&dp, 20) << "cloud replication: queue " << shard
            << ": another RGW works on it" << dendl;
      } else {
        ldpp_dout(&dp, 0) << "ERROR: cloud replication: queue " << shard
            << ": " << e.what() << dendl;
      }
    }
    return 0;
  }

  void run() {
    ldpp_dout(&dp, 5) << "cloud replication: queue worker started" << dendl;
    if (int r = open_pool(&dp); r < 0) {
      ldpp_dout(&dp, 0) << "ERROR: cloud replication: queue worker cannot open "
          "the log pool: " << cpp_strerror(-r) << dendl;
      return;
    }
    while (!is_stopping()) {
      uint64_t handled = 0;
      for (int shard = 0; shard < num_shards && !is_stopping(); ++shard) {
        if (wait_until[shard] > ceph::real_clock::now()) {
          continue;   // only entries that wait
        }
        /* a coroutine, so that copies can run side by side and the lock is
         * renewed while they run. nothing in it may block this thread for
         * long: the renewal runs on the same thread */
        boost::asio::io_context context;
        /* the queue's own operations complete on another thread and are
         * handed back to this context. keep run() from returning while the
         * coroutine waits for one of them */
        auto work = boost::asio::make_work_guard(context);
        boost::asio::spawn(context,
            [this, shard] (boost::asio::yield_context yield) {
              return process_shard_leased(shard, yield);
            },
            [&handled, &work] (std::exception_ptr eptr, uint64_t n) {
              work.reset();
              if (eptr) {
                std::rethrow_exception(eptr);
              }
              handled += n;
            });
        try {
          context.run();
        } catch (const std::exception& e) {
          ldpp_dout(&dp, 0) << "ERROR: cloud replication: queue " << shard
              << ": " << e.what() << dendl;
        }
      }
      if (handled == 0) {
        const auto ms = cct->_conf.get_val<uint64_t>("rgw_cloud_replication_queue_interval_ms");
        if (nap(std::chrono::milliseconds(ms))) {
          break;
        }
      }
    }
  }

 public:
  Manager(CephContext* cct, rgw::sal::RadosStore* store)
    : cct(cct), store(store),
      dp(cct, dout_subsys, "cloud replication queue: "),
      cookie("rgw-" + std::to_string(::getpid()) + "-" +
             std::to_string(ceph::real_clock::to_time_t(ceph::real_clock::now()))) {}

  ~Manager() { stop(); }

  void start() {
    if (!worker.joinable()) {
      worker = std::thread([this] {
        ceph_pthread_setname("cloud_repl_q");
        run();
      });
    }
  }

  void stop() {
    {
      std::lock_guard l{slock};
      stopping_send = true;   // it writes what it still has, then ends
    }
    scond.notify_all();
    if (sender.joinable()) {
      sender.join();
    }
    {
      std::lock_guard l{wlock};
      stopping = true;
    }
    cond.notify_all();
    if (worker.joinable()) {
      worker.join();
    }
  }

  void push(const RGWBucketInfo& info, const rgw_obj_key& key) {
    Entry e;
    e.tenant = info.bucket.tenant;
    e.bucket = info.bucket.name;
    e.bucket_id = info.bucket.bucket_id;
    e.name = key.name;
    bufferlist bl;
    encode(e, bl);
    const int shard = shard_of(e);
    {
      std::lock_guard l{slock};
      if (stopping_send) {
        return;
      }
      if (unsent_count >= max_unsent) {
        ++dropped;
        return;
      }
      unsent[shard].push_back(std::move(bl));
      ++unsent_count;
      if (!sender.joinable()) {
        sender = std::thread([this] { send(); });
      }
    }
    scond.notify_one();
  }
};

std::unique_ptr<Manager> manager;

} // anonymous namespace

int init(const DoutPrefixProvider* dpp, CephContext* cct,
         rgw::sal::RadosStore* store, bool run_worker)
{
  /* without the zonegroup feature no bucket can have a rule, so there is
   * nothing to queue and nothing to take from the queue: no thread, no
   * objects in the log pool. an RGW reads its zonegroup when it starts or
   * loads a new period, and comes through here again then */
  if (!store->get_zone()->get_zonegroup().supports(
          rgw::zone_features::cloud_replication)) {
    ldpp_dout(dpp, 20) << "cloud replication: the zonegroup feature is off, "
        "the queue is not started" << dendl;
    return 0;
  }
  manager = std::make_unique<Manager>(cct, store);
  if (run_worker) {
    manager->start();
  }
  return 0;
}

void shutdown()
{
  manager.reset();
}

void enqueue(const DoutPrefixProvider* dpp, const RGWBucketInfo& bucket_info,
             const rgw_obj_key& key)
{
  if (!manager || !(bucket_info.flags & BUCKET_CLOUD_REPLICATION) ||
      !key.ns.empty() ||
      !dpp->get_cct()->_conf.get_val<bool>("rgw_cloud_replication_queue")) {
    return;
  }
  manager->push(bucket_info, key);
}

} // namespace rgw::cloud_replication::queue
