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
/* how long a bucket's entries are dropped after its destination failed */
constexpr auto bad_dest_pause = std::chrono::seconds(30);
constexpr int page_size = 100;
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

  void encode(bufferlist& bl) const {
    ENCODE_START(1, 1, bl);
    encode(tenant, bl);
    encode(bucket, bl);
    encode(bucket_id, bl);
    encode(name, bl);
    ENCODE_FINISH(bl);
  }
  void decode(bufferlist::const_iterator& bl) {
    DECODE_START(1, bl);
    decode(tenant, bl);
    decode(bucket, bl);
    decode(bucket_id, bl);
    decode(name, bl);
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

  /// one RGW works on a queue at a time. the lock runs out by itself if this
  /// RGW dies
  bool take_lock(int shard) {
    rados::cls::lock::Lock l(lock_name);
    l.set_cookie(cookie);
    l.set_duration(utime_t(120, 0));
    l.set_may_renew(true);
    return l.lock_exclusive(&ioctx, lock_oid(shard)) == 0;
  }
  void drop_lock(int shard) {
    rados::cls::lock::Lock l(lock_name);
    l.set_cookie(cookie);
    l.unlock(&ioctx, lock_oid(shard));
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

  /// work through one queue until it is empty. returns the entries handled
  uint64_t process_shard(int shard, boost::asio::yield_context yield) {
    StepTimer timer{*this, shard};
    auto q = queue(&dp, shard, yield);
    if (!q) {
      return 0;
    }
    timer.done("open");
    const size_t limit = cct->_conf.get_val<uint64_t>("rgw_cloud_replication_queue_workers");
    uint64_t handled = 0;

    while (!is_stopping()) {
      // always from the head: what was handled is trimmed away below
      std::vector<fifo::entry> buf(page_size);
      std::vector<Entry> page;
      std::string last_marker;
      try {
        auto [entries, next] = q->list(&dp, std::string{}, buf,
                                       rgw::maybe_yield(&dp, yield));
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
        ldpp_dout(&dp, 0) << "cloud replication: cannot list queue " << shard
            << ": " << err.what() << dendl;
        break;
      }
      timer.done("list");
      if (last_marker.empty()) {
        break;   // empty
      }
      if (!take_lock(shard)) {
        break;   // renewal failed: another RGW has the queue now
      }
      timer.done("lock");

      /* several entries for one key ask for the same thing: every entry
       * means "bring this key's copy up to date" */
      std::map<std::pair<std::string, std::string>, const Entry*> keys;
      const auto now = ceph::mono_clock::now();
      for (const auto& e : page) {
        auto bad = bad_dest.find(e.bucket_id);
        if (bad != bad_dest.end()) {
          if (bad->second > now) {
            continue;   // left to the lifecycle pass
          }
          bad_dest.erase(bad);
        }
        keys.emplace(std::make_pair(e.bucket_id, e.name), &e);
      }

      // one handle per bucket for this page
      std::map<std::string, std::unique_ptr<rgw::sal::Bucket>> buckets;
      for (const auto& [k, e] : keys) {
        if (buckets.count(e->bucket_id)) {
          continue;
        }
        std::unique_ptr<rgw::sal::Bucket> b;
        int r = store->load_bucket(&dp, rgw_bucket(e->tenant, e->bucket), &b, yield);
        if (r < 0 || b->get_bucket_id() != e->bucket_id) {
          b.reset();   // deleted, or made again under the same name
        }
        buckets.emplace(e->bucket_id, std::move(b));
      }

      {
        auto workpool = ceph::async::spawn_throttle{yield, limit};
        for (const auto& [k, e] : keys) {
          rgw::sal::Bucket* b = buckets[e->bucket_id].get();
          if (!b) {
            continue;
          }
          workpool.spawn([this, b, e] (boost::asio::yield_context y) {
            if (auto bad = bad_dest.find(e->bucket_id);
                bad != bad_dest.end() && bad->second > ceph::mono_clock::now()) {
              return;
            }
            int r = rgw::cloud_replication::process_key(&dp, store, b, e->name,
                                                        cloud_targets, y);
            if (r < 0) {
              /* the destination of this bucket is in trouble. do not spend
               * the queue's time on it; the pass copies what is dropped */
              bad_dest[e->bucket_id] = ceph::mono_clock::now() + bad_dest_pause;
              ldpp_dout(&dp, 5) << "cloud replication: queue: " << b->get_name()
                  << "/" << e->name << " left to the lifecycle pass, ret=" << r << dendl;
            }
          });
        }
        workpool.wait();
      }
      timer.done("copies");

      try {
        q->trim(&dp, last_marker, false, rgw::maybe_yield(&dp, yield));
      } catch (const sys::system_error& err) {
        // not trimmed means read again; a copied object is skipped then
        ldpp_dout(&dp, 0) << "cloud replication: cannot trim queue " << shard
            << ": " << err.what() << dendl;
        break;
      }
      timer.done("trim");
      handled += page.size();
    }
    return handled;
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
        if (!take_lock(shard)) {
          continue;   // another RGW works on it
        }
        // a coroutine, so that copies can run side by side
        boost::asio::io_context context;
        /* the queue's own operations complete on another thread and are
         * handed back to this context. keep run() from returning while the
         * coroutine waits for one of them */
        auto work = boost::asio::make_work_guard(context);
        boost::asio::spawn(context,
            [this, shard] (boost::asio::yield_context yield) {
              return process_shard(shard, yield);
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
        drop_lock(shard);
      }
      if (handled == 0) {
        const auto ms = cct->_conf.get_val<uint64_t>("rgw_cloud_replication_queue_interval_ms");
        if (nap(std::chrono::milliseconds(ms))) {
          break;
        }
      }
    }
    ldpp_dout(&dp, 5) << "cloud replication: queue worker stopped" << dendl;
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
