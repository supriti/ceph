// -*- mode:C++; tab-width:8; c-basic-offset:2; indent-tabs-mode:nil -*-
// vim: ts=8 sw=2 sts=2 expandtab ft=cpp

#include "rgw_cloud_replication.h"

#include <chrono>
#include <mutex>
#include <thread>
#include <vector>

#include <boost/asio/steady_timer.hpp>

#include "common/async/spawn_throttle.h"
#include "common/ceph_time.h"
#include "common/dout.h"
#include "common/errno.h"
#include "common/Formatter.h"

#include "rgw_kms.h"
#include "rgw_lc.h"
#include "rgw_perf_counters.h"
#include "rgw_rest_conn.h"
#include "rgw_sal.h"
#include "rgw_xml.h"
#include "rgw_zone.h"
#include "rgw_zone_features.h"

#define dout_subsys ceph_subsys_rgw_lifecycle

namespace rgw::cloud_replication {

std::string_view to_string(Status s)
{
  switch (s) {
    case Status::COMPLETED: return "COMPLETED";
    case Status::FAILED: return "FAILED";
    default: return "PENDING";
  }
}

std::string Rule::arn() const
{
  std::string s{arn_prefix};
  s += tier;
  if (!dest_bucket.empty()) {
    s += "/";
    s += dest_bucket;
  }
  return s;
}

void Rule::dump_xml(Formatter* f) const
{
  f->dump_string("Role", "");
  f->open_object_section("Rule");
  if (!id.empty()) {
    f->dump_string("ID", id);
  }
  f->dump_string("Status", enabled ? "Enabled" : "Disabled");
  f->open_object_section("Filter");
  f->dump_string("Prefix", prefix);
  f->close_section();
  f->open_object_section("DeleteMarkerReplication");
  f->dump_string("Status", "Disabled");
  f->close_section();
  f->open_object_section("Destination");
  f->dump_string("Bucket", arn());
  f->close_section();
  f->close_section();
}

void ObjState::dump(Formatter* f) const
{
  f->dump_string("status", to_string(status));
  f->dump_string("tier", tier);
  f->dump_string("dest_bucket", dest_bucket);
  f->dump_unsigned("generation", generation);
  f->dump_stream("src_mtime") << src_mtime;
  f->dump_string("reason", reason);
  f->dump_stream("updated") << updated;
}

void BucketStatus::dump(Formatter* f) const
{
  f->dump_unsigned("generation", generation);
  f->dump_string("state", state);
  f->dump_string("reason", reason);
  f->dump_bool("in_progress", in_progress);
  f->dump_string("marker", marker_name);
  f->dump_stream("last_run") << last_run;
  f->dump_stream("last_full_pass") << last_full_pass;
  f->dump_unsigned("scanned", scanned);
  f->dump_unsigned("copied_objects", copied_objects);
  f->dump_unsigned("copied_bytes", copied_bytes);
  f->dump_unsigned("pending", pending);
  f->dump_unsigned("failed", failed);
  f->dump_stream("oldest_pending") << oldest_pending;
  f->dump_bool("whole_walk", pass_whole);
  f->dump_unsigned("skipped", skipped);
  f->dump_stream("skip_before") << skip_before;
  f->dump_stream("last_whole_walk") << last_whole_walk;
}

bool whole_walk_needed(const BucketStatus& st, const Rule& rule,
                       bool single_zone, uint64_t interval_secs,
                       const ceph::real_time& now)
{
  if (interval_secs == 0 || !single_zone) {
    return true;
  }
  if (st.skip_before == ceph::real_time{} ||
      rule.prefix.compare(0, st.skip_prefix.size(), st.skip_prefix) != 0) {
    return true;   // nothing is known, or not about all that the rule covers
  }
  return st.last_whole_walk == ceph::real_time{} ||
         now - st.last_whole_walk >= std::chrono::seconds(interval_secs);
}

void begin_walk(BucketStatus& st, const Rule& rule, bool single_zone,
                uint64_t interval_secs, const ceph::real_time& now)
{
  st.pass_whole = whole_walk_needed(st, rule, single_zone, interval_secs, now);
  st.pass_started = now;
  st.pass_prefix = rule.prefix;
  st.pass_unsure = false;
  st.pass_failed_old = 0;
  st.skipped = 0;
}

void finish_walk(BucketStatus& st, const ceph::real_time& now,
                 uint64_t pending, const ceph::real_time& oldest_pending,
                 bool unsure, uint64_t failed_old)
{
  if (pending == 0 && !unsure) {
    // every object the pass looked at has a result, and so have those it
    // left out
    st.failed_base = (st.pass_whole ? 0 : st.failed_base) + failed_old;
    st.skip_before = st.pass_started - skip_margin;
    st.skip_prefix = st.pass_prefix;
    if (st.pass_whole) {
      st.last_whole_walk = now;
    }
    return;
  }
  /* something is left to do. skip_before stays, so the next pass looks at
   * the same objects again and at the newer ones. but if an object older
   * than skip_before has no result, skip_before said too much */
  if (pending && oldest_pending < st.skip_before) {
    st.skip_before = ceph::real_time{};
    st.skip_prefix.clear();
    st.failed_base = 0;
  }
}

bool all_older(const std::vector<rgw_bucket_dir_entry>& versions,
               const ceph::real_time& t)
{
  for (const auto& v : versions) {
    if (!(v.meta.mtime < t)) {
      return false;
    }
  }
  return true;
}

namespace {

// ------------------------------------------------------------------ the rule

std::string xml_text(XMLObj* o, std::initializer_list<const char*> path)
{
  for (const char* name : path) {
    if (!o) {
      return {};
    }
    o = o->find_first(name);
  }
  return o ? o->get_data() : std::string{};
}

bool decode_state(const rgw::sal::Attrs& attrs, ObjState* st)
{
  auto i = attrs.find(RGW_ATTR_OBJ_CLOUD_REPLICATION);
  if (i == attrs.end()) {
    return false;
  }
  try {
    auto p = i->second.cbegin();
    decode(*st, p);
  } catch (const buffer::error&) {
    return false;
  }
  return true;
}

bool feature_enabled(rgw::sal::Driver* driver)
{
  return driver->get_zone()->get_zonegroup().supports(
      rgw::zone_features::cloud_replication);
}

// ------------------------------------------------------------ the destination

/// what a pass needs to know about where a bucket's copies go
struct Dest {
  std::unique_ptr<rgw::sal::PlacementTier> tier;
  const RGWZoneGroupPlacementTier* zt = nullptr;
  std::optional<RGWAccessKey> key;               // the bucket owner's
  std::map<std::string, std::string> headers;    // added to every upload
  bool etag_is_md5 = true;   // the endpoint answers the MD5 of what it got
};

int find_tier(rgw::sal::Driver* driver, rgw::sal::Bucket* bucket,
              const std::string& name, Dest* d, std::string* err)
{
  rgw_placement_rule target;
  target.inherit_from(bucket->get_placement_rule());
  target.storage_class = name;
  int r = driver->get_zone()->get_zonegroup().get_placement_tier(target, &d->tier);
  if (r < 0 || !d->tier) {
    *err = "'" + name + "' is not a tier of placement target '" +
           bucket->get_placement_rule().name + "'";
    return -EINVAL;
  }
  d->zt = d->tier->get_zonegroup_tier();
  if (!d->zt || !d->zt->is_tier_type_s3_replication()) {
    *err = "tier '" + name + "' is not of type " + RGWTierType::CLOUD_S3_REPLICATION;
    return -EINVAL;
  }
  if (d->zt->t.s3.endpoint.empty()) {
    *err = "tier '" + name + "' has no endpoint";
    return -EINVAL;
  }
  return 0;
}

/// with several zones only one copies. each zone has every object, so a
/// second one would send it all again, and a zone that is behind could send
/// an old write after a new one
bool this_zone_copies(rgw::sal::Driver* driver,
                      const RGWZoneGroupPlacementTier& zt)
{
  rgw::sal::Zone* zone = driver->get_zone();
  if (!zt.s3_replication.copy_zone.empty()) {
    return zone->get_name() == zt.s3_replication.copy_zone;
  }
  return zone->get_zonegroup().is_master_zone(zone->get_id());
}

struct CachedKey {
  RGWAccessKey key;
  int err = 0;
  ceph::coarse_mono_time expires;
};
std::mutex key_lock;
std::map<std::string, CachedKey> key_cache;

/// the bucket owner's own key for a tier. the path is built here from the
/// bucket's owner; no request can name it
int owner_key(const DoutPrefixProvider* dpp, CephContext* cct,
              const std::string& owner, const std::string& tier,
              bool use_cache, RGWAccessKey* key, optional_yield y)
{
  const std::string path = url_encode(owner) + "/" + url_encode(tier);
  const auto now = ceph::coarse_mono_clock::now();
  if (use_cache) {
    std::lock_guard l{key_lock};
    auto i = key_cache.find(path);
    if (i != key_cache.end() && i->second.expires > now) {
      *key = i->second.key;
      return i->second.err;
    }
  }
  CachedKey c;
  c.err = get_cloud_replication_key_from_vault(dpp, cct, path, y,
                                               c.key.id, c.key.key);
  const auto ttl = cct->_conf.get_val<uint64_t>("rgw_cloud_replication_key_cache_secs");
  // a missing or unreadable key is remembered for a short time only, so
  // that a key the owner stores is picked up soon
  c.expires = now + std::chrono::seconds(c.err ? std::min<uint64_t>(ttl, 30) : ttl);
  *key = c.key;
  const int err = c.err;
  std::lock_guard l{key_lock};
  key_cache[path] = std::move(c);
  return err;
}

void forget_owner_key(const std::string& owner, const std::string& tier)
{
  std::lock_guard l{key_lock};
  key_cache.erase(url_encode(owner) + "/" + url_encode(tier));
}

/// everything about the destination that does not need the network, plus
/// the owner's key
/// -EXDEV, when for_copying, means that another zone copies for this tier
int resolve_dest(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
                 rgw::sal::Bucket* bucket, const Rule& rule, bool for_copying,
                 Dest* d, std::string* err, optional_yield y)
{
  const bool use_key_cache = for_copying;
  int r = find_tier(driver, bucket, rule.tier, d, err);
  if (r < 0) {
    return r;
  }
  if (for_copying && !this_zone_copies(driver, *d->zt)) {
    return -EXDEV;
  }
  const auto& copy = d->zt->s3_replication;
  if (copy.owner_credentials) {
    if (rule.dest_bucket.empty()) {
      *err = "tier '" + rule.tier + "' copies into the bucket owner's own bucket: "
             "the destination must be " + std::string(arn_prefix) + rule.tier + "/<bucket>";
      return -EINVAL;
    }
    const std::string owner = to_string(bucket->get_owner());
    RGWAccessKey key;
    r = owner_key(dpp, driver->ctx(), owner, rule.tier, use_key_cache, &key, y);
    if (r == -ENOENT) {
      *err = "no key is stored for " + owner + " at tier '" + rule.tier + "'";
      return -ENOENT;
    }
    if (r < 0) {
      *err = "cannot read the key of " + owner + " for tier '" + rule.tier +
             "' from the secret store: " + cpp_strerror(-r);
      return r;
    }
    d->key = std::move(key);
  } else if (!rule.dest_bucket.empty()) {
    *err = "tier '" + rule.tier + "' names the destination bucket itself: "
           "the destination must be " + std::string(arn_prefix) + rule.tier;
    return -EINVAL;
  }

  const std::string& enc = copy.dest_encryption;
  if (enc == "AES256") {
    d->headers["x-amz-server-side-encryption"] = "AES256";
  } else if (!enc.empty() && enc != "none") {
    d->headers["x-amz-server-side-encryption"] = "aws:kms";
    d->headers["x-amz-server-side-encryption-aws-kms-key-id"] = enc;
    d->etag_is_md5 = false;
  }
  return 0;
}

std::unique_ptr<S3RESTConn> make_conn(rgw::sal::Driver* driver, const Dest& d)
{
  const auto& s3 = d.zt->t.s3;
  return std::make_unique<S3RESTConn>(
      driver->ctx(), "cloudid", std::list<std::string>{s3.endpoint},
      d.key ? *d.key : s3.key,
      driver->get_zone()->get_zonegroup().get_id(), s3.region, s3.host_style);
}

/// an owner's bucket: it must be there, the owner's key must be able to use
/// it, and it must keep versions if the source does
int check_owner_bucket(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
                       rgw::sal::Bucket* bucket, const Rule& rule,
                       const Dest& d, std::string* err, optional_yield y)
{
  auto conn = make_conn(driver, d);
  bufferlist out;
  std::string resource = rule.dest_bucket;
  int r = conn->send_resource(dpp, "HEAD", resource, nullptr, nullptr, out,
                              nullptr, nullptr, y);
  if (r == -ENOENT || r == -ERR_NO_SUCH_BUCKET) {
    *err = "bucket '" + rule.dest_bucket + "' does not exist at tier '" +
           rule.tier + "'";
    return -EINVAL;
  }
  if (r == -EACCES || r == -EPERM) {
    *err = "the stored key may not use bucket '" + rule.dest_bucket +
           "' at tier '" + rule.tier + "'";
    return -EACCES;
  }
  if (r < 0) {
    *err = "cannot reach bucket '" + rule.dest_bucket + "' at tier '" +
           rule.tier + "': " + cpp_strerror(-r);
    return -EINVAL;
  }
  if (!bucket->versioned()) {
    return 0;
  }
  rgw_http_param_pair params[] = { { "versioning", nullptr }, { nullptr, nullptr } };
  bufferlist vbl;
  r = conn->send_resource(dpp, "GET", resource, params, nullptr, vbl,
                          nullptr, nullptr, y);
  std::string status;
  if (r == 0) {
    RGWXMLParser parser;
    if (parser.init() && parser.parse(vbl.c_str(), vbl.length(), 1)) {
      status = xml_text(parser.find_first("VersioningConfiguration"), {"Status"});
    }
  }
  if (status != "Enabled") {
    *err = "the source bucket is versioned, so bucket '" + rule.dest_bucket +
           "' at tier '" + rule.tier + "' must have versioning enabled";
    return -EINVAL;
  }
  return 0;
}

// ---------------------------------------------------------------- one object

enum class Outcome {
  Copied,    // uploaded, and marked COMPLETED
  Present,   // the endpoint had it; marked COMPLETED
  Skipped,   // marked COMPLETED before
  Failed,    // cannot be copied; marked FAILED now or before
  Gone,      // nothing to do: deleted, or the endpoint has a newer write
  Error,     // not copied; to be tried again
};

struct Result {
  Outcome outcome = Outcome::Error;
  uint64_t bytes = 0;
  std::string reason;
  /* for Error: the key or the bucket is at fault, so no other object of
   * this bucket can be copied either */
  bool dest_fault = false;
};

/// the admin's ceiling for a tier: object copies started per second, by this
/// RGW. one schedule per tier for all buckets and threads
std::mutex pace_lock;
std::map<std::string, ceph::mono_time> pace_next;

void pace(const std::string& tier, uint64_t max_ops_per_sec, optional_yield y)
{
  if (max_ops_per_sec == 0) {
    return;
  }
  const auto step = std::chrono::nanoseconds(1000000000ull / max_ops_per_sec);
  ceph::mono_time now = ceph::mono_clock::now();
  ceph::mono_time start;
  {
    std::lock_guard l{pace_lock};
    auto& next = pace_next[tier];
    start = std::max(next, now);
    next = start + step;
  }
  if (start <= now) {
    return;
  }
  if (y) {
    auto& yc = y.get_yield_context();
    boost::asio::steady_timer t(yc.get_executor());
    t.expires_after(start - now);
    boost::system::error_code ec;
    t.async_wait(yc[ec]);
  } else {
    std::this_thread::sleep_for(start - now);
  }
}

/// record the result on the object. refused with -ECANCELED if the object
/// was replaced since obj loaded its state
int mark(const DoutPrefixProvider* dpp, rgw::sal::Object* obj, const Rule& rule,
         Status status, const ceph::real_time& mtime, const std::string& reason,
         optional_yield y)
{
  ObjState st;
  st.status = status;
  st.tier = rule.tier;
  st.dest_bucket = rule.dest_bucket;
  st.generation = rule.generation;
  st.src_mtime = mtime;
  st.reason = reason;
  st.updated = ceph::real_clock::now();
  rgw::sal::Attrs set;
  encode(st, set[RGW_ATTR_OBJ_CLOUD_REPLICATION]);
  // flags 0: the object's modification time stays, and other zones are not
  // told. this is what this zone knows about its own copying
  return obj->set_obj_attrs(dpp, &set, nullptr, y, 0);
}

Result mark_failed(const DoutPrefixProvider* dpp, rgw::sal::Object* obj,
                   const Rule& rule, const ceph::real_time& mtime,
                   const std::string& reason, optional_yield y)
{
  Result res;
  int r = mark(dpp, obj, rule, Status::FAILED, mtime, reason, y);
  if (r == -ECANCELED) {
    res.outcome = Outcome::Gone;   // replaced meanwhile; the new one is looked at later
    return res;
  }
  if (r < 0) {
    res.outcome = Outcome::Error;
    res.reason = "cannot write the object's state: " + cpp_strerror(-r);
    return res;
  }
  ldpp_dout(dpp, 1) << "cloud replication: " << obj->get_bucket()->get_name()
      << "/" << obj->get_key() << " FAILED: " << reason << dendl;
  res.outcome = Outcome::Failed;
  res.reason = reason;
  return res;
}

std::string why(int r)
{
  switch (r) {
    case -EBUSY: return "the destination is throttling (503)";
    case -ERR_INTERNAL_ERROR: return "the destination cannot be reached or answers 500";
    case -EACCES:
    case -EPERM: return "the destination refuses the key";
    case -ENOENT:
    case -ERR_NO_SUCH_BUCKET: return "the destination bucket is missing";
    default: return "the destination refused the upload: " + cpp_strerror(-r);
  }
}

/// copy one object version, if it has no copy yet, and record the result.
/// force: upload although it is marked COMPLETED or the endpoint has it
Result copy_version(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
                    rgw::sal::Bucket* bucket, const Rule& rule, const Dest& dest,
                    const rgw_bucket_dir_entry& entry, bool force,
                    std::set<std::string>& cloud_targets, optional_yield y)
{
  CephContext* cct = driver->ctx();
  Result res;

  // an object that is replaced while it is copied is looked at once more
  for (int round = 0; round < 3; ++round) {
    auto obj = bucket->get_object(rgw_obj_key(entry.key));
    if (obj->get_key().instance.empty() && bucket->versioned() &&
        !entry.is_current()) {
      /* written before versioning was switched on, and no longer current */
      obj->get_key().instance = "null";
    }
    obj->set_atomic(true);
    int r = obj->load_obj_state(dpp, y);
    if (r == -ENOENT) {
      res.outcome = Outcome::Gone;
      return res;
    }
    if (r < 0) {
      res.outcome = Outcome::Error;
      res.reason = "cannot read the object: " + cpp_strerror(-r);
      return res;
    }
    const ceph::real_time mtime = obj->get_mtime();
    const rgw::sal::Attrs& attrs = obj->get_attrs();
    auto attr_str = [&attrs](const char* name) {
      auto i = attrs.find(name);
      return i == attrs.end() ? std::string{} : rgw_bl_str(i->second);
    };

    ObjState st;
    if (!force && decode_state(attrs, &st) && st.current(rule, mtime)) {
      if (st.status == Status::COMPLETED) {
        res.outcome = Outcome::Skipped;
        return res;
      }
      if (st.status == Status::FAILED) {
        res.outcome = Outcome::Failed;
        res.reason = st.reason;
        return res;
      }
    }

    // ---- what cannot be copied. decided before any byte leaves
    const std::string crypt_mode = attr_str(RGW_ATTR_CRYPT_MODE);
    if (crypt_mode.compare(0, 5, "SSE-C") == 0) {
      return mark_failed(dpp, obj.get(), rule, mtime,
                         "SSE-C: only the client has the key", y);
    }
    if (attrs.count(RGW_ATTR_COMPRESSION)) {
      return mark_failed(dpp, obj.get(), rule, mtime,
                         "compressed objects are not copied yet", y);
    }

    pace(rule.tier, dest.zt->s3_replication.max_ops_per_sec, y);

    // ---- what the transfer wants to know about the source. taken from the
    // object as it is now, not from the listing, which may be older
    rgw_bucket_dir_entry o = entry;
    o.meta.mtime = mtime;
    o.meta.size = obj->get_size();
    o.meta.etag = attr_str(RGW_ATTR_ETAG);

    CopyRequest req;
    req.dest_bucket = rule.dest_bucket;
    req.key = dest.key;
    req.create_bucket = !dest.zt->s3_replication.owner_credentials;
    req.versioned = bucket->versioned();
    req.force = force;
    req.decrypt = !crypt_mode.empty();
    // an object written in one PUT has the MD5 of its bytes as its ETag,
    // and so has its copy
    const bool etag_is_md5 = dest.etag_is_md5 && !o.meta.etag.empty() &&
        o.meta.etag.find('-') == std::string::npos;
    req.verify_etag = etag_is_md5;
    req.headers = dest.headers;
    req.max_attempts = cct->_conf.get_val<int64_t>("rgw_cloud_replication_retry_limit");

    r = obj->copy_to_cloud(bucket, dest.tier.get(), o, req, cloud_targets,
                           cct, dpp, y);
    if (r == -ECANCELED) {
      continue;   // replaced while it was read
    }
    if (r == -ENOTSUP) {
      return mark_failed(dpp, obj.get(), rule, mtime,
                         "encryption mode " + crypt_mode +
                         " cannot be decrypted here", y);
    }
    if (r < 0) {
      res.outcome = Outcome::Error;
      res.reason = why(r);
      res.dest_fault = (r == -EACCES || r == -EPERM || r == -ENOENT ||
                        r == -ERR_NO_SUCH_BUCKET);
      return res;
    }
    if (req.superseded) {
      res.outcome = Outcome::Gone;
      return res;
    }
    // the endpoint answers a plain upload with the MD5 of what it stored.
    // for an object written in one PUT that is the object's own ETag
    if (req.uploaded && !req.multipart && etag_is_md5 &&
        !req.etag.empty() && req.etag != o.meta.etag) {
      res.outcome = Outcome::Error;
      res.reason = "the destination answered ETag " + req.etag +
                   ", the object has " + o.meta.etag;
      ldpp_dout(dpp, 0) << "ERROR: cloud replication: " << bucket->get_name()
          << "/" << entry.key << ": " << res.reason << dendl;
      return res;
    }

    if (auto ms = cct->_conf.get_val<uint64_t>(
            "rgw_cloud_replication_inject_mark_delay_ms"); ms > 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    }

    // the endpoint has answered. only now say so on the object, and only if
    // the object is still the one that was sent
    r = mark(dpp, obj.get(), rule, Status::COMPLETED, mtime, {}, y);
    if (r == -ECANCELED) {
      /* replaced during the upload. another worker may have sent the new
       * object already, before this upload ended. send it again, so that the
       * last upload of this key is the newest write */
      force = true;
      continue;
    }
    if (r < 0) {
      res.outcome = Outcome::Error;
      res.reason = "cannot write the object's state: " + cpp_strerror(-r);
      return res;
    }
    res.outcome = req.uploaded ? Outcome::Copied : Outcome::Present;
    res.bytes = o.meta.size;
    return res;
  }
  res.outcome = Outcome::Error;
  res.reason = "the object changed during every try";
  return res;
}

/// what one pass, or one call for one key, has seen
struct Tally {
  uint64_t scanned = 0;
  uint64_t copied_objects = 0;
  uint64_t copied_bytes = 0;
  uint64_t pending = 0;
  uint64_t failed = 0;
  ceph::real_time oldest_pending;
  uint64_t errors_in_a_row = 0;
  std::string last_error;
  bool dest_fault = false;

  /* for a pass that leaves old objects out; see BucketStatus. all zero for
   * a pass that looks at everything, and for one key from the queue */
  ceph::real_time skip_before;   // FAILED before this is in failed already
  ceph::real_time old_before;    // what the next pass may leave out
  uint64_t failed_old = 0;       // FAILED counted here, written before old_before
  uint64_t skipped = 0;
  bool unsure = false;           // a key was with another worker

  void add_pending(const rgw_bucket_dir_entry& e) {
    ++pending;
    if (oldest_pending == ceph::real_time{} || e.meta.mtime < oldest_pending) {
      oldest_pending = e.meta.mtime;
    }
  }
  void add(const Result& r, const rgw_bucket_dir_entry& e) {
    switch (r.outcome) {
      case Outcome::Copied:
        ++copied_objects;
        copied_bytes += r.bytes;
        errors_in_a_row = 0;
        break;
      case Outcome::Present:
        errors_in_a_row = 0;
        break;
      case Outcome::Failed:
        if (e.meta.mtime < skip_before) {
          break;   // an old version next to a new one; counted before
        }
        ++failed;
        if (e.meta.mtime < old_before) {
          ++failed_old;
        }
        break;
      case Outcome::Error:
        add_pending(e);
        ++errors_in_a_row;
        last_error = r.reason;
        dest_fault = dest_fault || r.dest_fault;
        break;
      default:
        break;
    }
  }
};

/* The keys this RGW is copying right now. A lifecycle pass and the queue
 * worker can come to the same key at the same moment; the second one leaves
 * it to the first. Without this both upload, which is wasted work for a
 * plain bucket and one version too many at the endpoint for a versioned one.
 * Two RGWs can still do it; there the look at the endpoint before an upload
 * is what mostly prevents it. */
std::mutex in_flight_lock;
std::set<std::string> in_flight;

struct InFlight {
  std::string key;
  bool mine;
  InFlight(const std::string& bucket_id, const std::string& name)
    : key(bucket_id + "/" + name) {
    std::lock_guard l{in_flight_lock};
    mine = in_flight.insert(key).second;
  }
  ~InFlight() {
    if (mine) {
      std::lock_guard l{in_flight_lock};
      in_flight.erase(key);
    }
  }
};

/// all listed versions of one key, newest first as a listing gives them.
/// they are sent oldest first, so that the endpoint's versions come out in
/// the order of the source's
void copy_key(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
              rgw::sal::Bucket* bucket, const Rule& rule, const Dest& dest,
              const std::vector<rgw_bucket_dir_entry>& versions,
              std::set<std::string>& cloud_targets, Tally& tally,
              optional_yield y)
{
  if (versions.empty()) {
    return;
  }
  InFlight guard(bucket->get_bucket_id(), versions.front().key.name);
  if (!guard.mine) {
    ldpp_dout(dpp, 20) << "cloud replication: " << bucket->get_name() << "/"
        << versions.front().key.name << " is being copied already" << dendl;
    // how that ends is not known here: the pass cannot say that every
    // object has a result
    tally.unsure = true;
    return;
  }
  /* once one version had to be sent, every newer one is sent after it, also
   * one that is marked COMPLETED: the endpoint orders versions by arrival */
  bool sending = false;
  for (auto v = versions.rbegin(); v != versions.rend(); ++v) {
    if (v->is_delete_marker()) {
      continue;   // deletes are not sent
    }
    Result r = copy_version(dpp, driver, bucket, rule, dest, *v, sending,
                            cloud_targets, y);
    tally.add(r, *v);
    if (r.outcome == Outcome::Copied) {
      sending = bucket->versioned();
    } else if (r.outcome == Outcome::Error) {
      ldpp_dout(dpp, 5) << "cloud replication: " << bucket->get_name() << "/"
          << v->key << " not copied: " << r.reason << dendl;
      // a newer version must not arrive before this one
      for (auto rest = std::next(v); rest != versions.rend(); ++rest) {
        if (!rest->is_delete_marker()) {
          tally.add_pending(*rest);
        }
      }
      break;
    }
  }
}

int store_status(const DoutPrefixProvider* dpp, rgw::sal::Bucket* bucket,
                 const BucketStatus& st, optional_yield y)
{
  bufferlist bl;
  encode(st, bl);
  int r = bucket->write_cloud_replication_status(dpp, y, bl);
  if (r < 0) {
    ldpp_dout(dpp, 0) << "ERROR: cloud replication: cannot store the status of "
        << bucket->get_name() << ": " << cpp_strerror(-r) << dendl;
  }
  return r;
}

int store_rule(const DoutPrefixProvider* dpp, rgw::sal::Bucket* bucket,
               const Rule* rule, optional_yield y)
{
  // the usual loop for a bucket write that lost a race
  int r = 0;
  for (int i = 0; i < 15; ++i) {
    if (rule) {
      bufferlist bl;
      encode(*rule, bl);
      bucket->get_attrs()[RGW_ATTR_CLOUD_REPLICATION] = std::move(bl);
      bucket->get_info().flags |= BUCKET_CLOUD_REPLICATION;
    } else {
      bucket->get_attrs().erase(RGW_ATTR_CLOUD_REPLICATION);
      bucket->get_info().flags &= ~BUCKET_CLOUD_REPLICATION;
    }
    r = bucket->put_info(dpp, false, ceph::real_time(), y);
    if (r != -ECANCELED) {
      break;
    }
    r = bucket->try_refresh_info(dpp, nullptr, y);
    if (r < 0) {
      break;
    }
  }
  return r;
}

} // anonymous namespace

// ------------------------------------------------------------------ the rule

bool is_cloud_replication_config(const bufferlist& xml)
{
  const std::string body = xml.to_str();
  return body.find(arn_prefix) != std::string::npos;
}

int parse_rule(const bufferlist& xml, Rule* rule, std::string* err)
{
  RGWXMLParser parser;
  const std::string body = xml.to_str();
  if (!parser.init() || !parser.parse(body.c_str(), body.size(), 1)) {
    return -ERR_MALFORMED_XML;
  }
  XMLObj* conf = parser.find_first("ReplicationConfiguration");
  if (!conf) {
    return -ERR_MALFORMED_XML;
  }
  auto rules = conf->find("Rule");
  XMLObj* r = rules.get_next();
  if (!r) {
    *err = "no Rule";
    return -EINVAL;
  }
  if (rules.get_next()) {
    *err = "replication to a cloud-s3-replication tier takes one Rule per bucket";
    return -EINVAL;
  }

  const std::string form = std::string(arn_prefix) + "<tier> or " +
                           std::string(arn_prefix) + "<tier>/<bucket>";
  const std::string dest = xml_text(r, {"Destination", "Bucket"});
  if (dest.compare(0, arn_prefix.size(), arn_prefix) != 0) {
    *err = "Destination Bucket must be " + form;
    return -EINVAL;
  }
  const std::string rest = dest.substr(arn_prefix.size());
  const auto slash = rest.find('/');
  rule->tier = rest.substr(0, slash);
  rule->dest_bucket = (slash == std::string::npos) ? std::string{} : rest.substr(slash + 1);
  if (rule->tier.empty() ||
      (slash != std::string::npos && rule->dest_bucket.empty()) ||
      rule->dest_bucket.find('/') != std::string::npos) {
    *err = "Destination Bucket must be " + form;
    return -EINVAL;
  }

  rule->id = xml_text(r, {"ID"});
  const std::string status = xml_text(r, {"Status"});
  if (status != "Enabled" && status != "Disabled") {
    *err = "Status must be Enabled or Disabled";
    return -EINVAL;
  }
  rule->enabled = (status == "Enabled");
  rule->prefix = xml_text(r, {"Filter", "Prefix"});
  if (rule->prefix.empty()) {
    rule->prefix = xml_text(r, {"Prefix"});
  }

  // never accept a setting and then not follow it
  if (XMLObj* f = r->find_first("Filter");
      f && (f->find_first("Tag") || f->find_first("And"))) {
    *err = "tag filters are not supported with a cloud-s3-replication tier";
    return -EINVAL;
  }
  if (xml_text(r, {"DeleteMarkerReplication", "Status"}) == "Enabled") {
    *err = "DeleteMarkerReplication must be Disabled: deletes are never sent";
    return -EINVAL;
  }
  if (xml_text(r, {"ExistingObjectReplication", "Status"}) == "Disabled") {
    *err = "ExistingObjectReplication cannot be Disabled: objects that are "
           "already in the bucket are always copied";
    return -EINVAL;
  }
  if (xml_text(r, {"SourceSelectionCriteria", "SseKmsEncryptedObjects",
                   "Status"}) == "Disabled") {
    *err = "SseKmsEncryptedObjects cannot be Disabled: SSE-KMS objects are "
           "always copied";
    return -EINVAL;
  }
  if (r->find_first("Destination")->find_first("EncryptionConfiguration") ||
      r->find_first("Destination")->find_first("StorageClass") ||
      r->find_first("Destination")->find_first("AccessControlTranslation")) {
    *err = "EncryptionConfiguration, StorageClass and AccessControlTranslation "
           "are settings of the tier, not of the rule";
    return -EINVAL;
  }
  return 0;
}

bool get_rule(const rgw::sal::Attrs& bucket_attrs, Rule* rule)
{
  auto i = bucket_attrs.find(RGW_ATTR_CLOUD_REPLICATION);
  if (i == bucket_attrs.end()) {
    return false;
  }
  Rule r;
  try {
    auto p = i->second.cbegin();
    decode(r, p);
  } catch (const buffer::error&) {
    return false;
  }
  if (rule) {
    *rule = std::move(r);
  }
  return true;
}

int put_rule(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
             rgw::sal::Bucket* bucket, Rule& rule, std::string* err,
             optional_yield y)
{
  if (!feature_enabled(driver)) {
    *err = "the zonegroup feature '" +
           std::string(rgw::zone_features::cloud_replication) + "' is not enabled";
    return -EINVAL;
  }
  if (const auto& policy = bucket->get_info().sync_policy;
      policy && !policy->groups.empty()) {
    *err = "the bucket has a multisite replication rule. a bucket takes one "
           "kind of replication rule";
    return -EINVAL;
  }

  // the checks ask the secret store itself, not a cached answer
  Dest dest;
  int r = resolve_dest(dpp, driver, bucket, rule, false, &dest, err, y);
  if (r == -ENOENT) {
    return -EINVAL;   // no key stored
  }
  if (r < 0) {
    return r == -EACCES ? r : -EINVAL;
  }
  if (dest.zt->s3_replication.owner_credentials) {
    r = check_owner_bucket(dpp, driver, bucket, rule, dest, err, y);
    if (r < 0) {
      return r;
    }
  }

  Rule old;
  if (get_rule(bucket->get_attrs(), &old)) {
    rule.generation = (old.tier == rule.tier && old.dest_bucket == rule.dest_bucket)
        ? old.generation : old.generation + 1;
  }
  r = store_rule(dpp, bucket, &rule, y);
  if (r < 0) {
    return r;
  }
  // lifecycle visits the buckets on its list. a bucket gets there with a
  // lifecycle rule; a replication rule has to put it there too
  r = driver->get_rgwlc()->set_bucket_config(dpp, y, bucket,
                                             bucket->get_attrs(), nullptr);
  if (r < 0) {
    ldpp_dout(dpp, 0) << "ERROR: cloud replication: cannot put bucket "
        << bucket->get_name() << " on lifecycle's list: " << cpp_strerror(-r) << dendl;
  }
  return r;
}

int remove_rule(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
                rgw::sal::Bucket* bucket, optional_yield y)
{
  if (!get_rule(bucket->get_attrs(), nullptr)) {
    return 0;
  }
  int r = store_rule(dpp, bucket, nullptr, y);
  if (r < 0) {
    return r;
  }
  if (!bucket->get_attrs().count(RGW_ATTR_LC)) {
    r = driver->get_rgwlc()->remove_bucket_config(dpp, y, bucket, false);
    if (r < 0) {
      return r;
    }
  }
  bucket->remove_cloud_replication_status(dpp, y);   // best effort
  return 0;
}

int resync(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
           rgw::sal::Bucket* bucket, optional_yield y)
{
  Rule rule;
  if (!get_rule(bucket->get_attrs(), &rule)) {
    return -ENOENT;
  }
  ++rule.generation;
  return store_rule(dpp, bucket, &rule, y);
}

// ----------------------------------------------------------------- the state

std::optional<std::string> status_header(rgw::sal::Driver* driver,
                                         rgw::sal::Bucket* bucket,
                                         const rgw::sal::Attrs& obj_attrs,
                                         const rgw_obj_key& key,
                                         const ceph::real_time& mtime)
{
  Rule rule;
  if (!get_rule(bucket->get_attrs(), &rule) ||
      key.name.compare(0, rule.prefix.size(), rule.prefix) != 0) {
    return std::nullopt;
  }
  ObjState st;
  if (decode_state(obj_attrs, &st) && st.current(rule, mtime)) {
    return std::string{to_string(st.status)};
  }
  Dest dest;
  std::string err;
  if (!rule.enabled || !feature_enabled(driver) ||
      find_tier(driver, bucket, rule.tier, &dest, &err) < 0 ||
      !this_zone_copies(driver, *dest.zt)) {
    return std::nullopt;
  }
  return std::string{to_string(Status::PENDING)};
}

int read_status(const DoutPrefixProvider* dpp, rgw::sal::Bucket* bucket,
                BucketStatus* status, optional_yield y)
{
  bufferlist bl;
  int r = bucket->read_cloud_replication_status(dpp, y, bl);
  if (r < 0) {
    return r;
  }
  try {
    auto p = bl.cbegin();
    decode(*status, p);
  } catch (const buffer::error&) {
    return -EIO;
  }
  return 0;
}

// ---------------------------------------------------------------- the engine

int process_bucket(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
                   rgw::sal::Bucket* bucket,
                   std::set<std::string>& cloud_targets,
                   const std::function<bool()>& should_stop,
                   boost::asio::yield_context yield)
{
  Rule rule;
  if (!get_rule(bucket->get_attrs(), &rule) || !rule.enabled) {
    return 0;
  }
  CephContext* cct = driver->ctx();
  if (!feature_enabled(driver)) {
    ldpp_dout(dpp, 1) << "cloud replication: bucket " << bucket->get_name()
        << " has a rule, but the zonegroup feature is not enabled" << dendl;
    return 0;
  }

  BucketStatus st;
  if (read_status(dpp, bucket, &st, yield) < 0 ||
      st.generation != rule.generation) {
    // another destination, or "send everything again": start from nothing
    st = BucketStatus{};
    st.generation = rule.generation;
  }
  if (st.in_progress && (st.pass_prefix != rule.prefix ||
                         st.pass_started == ceph::real_time{})) {
    /* the rule covers other keys than when this pass began, or the pass was
     * begun by code that did not note its start: begin again, so that what
     * the pass says at its end holds for all that the rule covers */
    st.in_progress = false;
  }
  const auto started = ceph::real_clock::now();
  const auto started_mono = ceph::mono_clock::now();

  auto pause = [&] (const std::string& reason) {
    if (st.state != "paused" || st.reason != reason) {
      ldpp_dout(dpp, 1) << "cloud replication: bucket " << bucket->get_name()
          << " paused: " << reason << dendl;
    }
    st.state = "paused";
    st.reason = reason;
    st.last_run = started;
    store_status(dpp, bucket, st, yield);
  };

  Dest dest;
  std::string err;
  int r = resolve_dest(dpp, driver, bucket, rule, true, &dest, &err, yield);
  if (r == -EXDEV) {
    ldpp_dout(dpp, 20) << "cloud replication: bucket " << bucket->get_name()
        << " is copied by another zone" << dendl;
    return 0;
  }
  if (r < 0) {
    pause(err);
    return 0;   // the bucket's lifecycle rules still run
  }

  Tally tally;
  rgw::sal::Bucket::ListParams params;
  params.prefix = rule.prefix;
  params.list_versions = bucket->versioned();
  // in order: the versions of a key come together, and a position can be kept
  params.allow_unordered = false;
  if (!st.in_progress) {
    begin_walk(st, rule,
               driver->get_zone()->get_zonegroup().get_zone_count() == 1,
               cct->_conf.get_val<uint64_t>("rgw_cloud_replication_whole_walk_interval"),
               started);
    if (!st.pass_whole) {
      tally.failed = st.failed_base;
    }
  }
  if (!st.pass_whole) {
    tally.skip_before = st.skip_before;
  }
  tally.old_before = st.pass_started - skip_margin;
  if (st.pass_whole) {
    ldpp_dout(dpp, 10) << "cloud replication: bucket " << bucket->get_name()
        << ": the pass reads every object" << dendl;
  } else {
    ldpp_dout(dpp, 10) << "cloud replication: bucket " << bucket->get_name()
        << ": the pass leaves out objects written before " << st.skip_before
        << dendl;
  }
  if (st.in_progress) {
    params.marker = rgw_obj_key(st.marker_name);
    tally.failed_old = st.pass_failed_old;
    tally.skipped = st.skipped;
    tally.unsure = st.pass_unsure;
    tally.scanned = st.scanned;
    tally.copied_objects = st.copied_objects;
    tally.copied_bytes = st.copied_bytes;
    tally.pending = st.pending;
    tally.failed = st.failed;
    tally.oldest_pending = st.oldest_pending;
    ldpp_dout(dpp, 5) << "cloud replication: bucket " << bucket->get_name()
        << " goes on after key " << st.marker_name << dendl;
  }

  const size_t limit = cct->_conf.get_val<uint64_t>("rgw_cloud_replication_max_concurrent");
  const uint64_t max_errors = cct->_conf.get_val<uint64_t>("rgw_cloud_replication_max_consecutive_errors");
  const uint64_t checkpoint = cct->_conf.get_val<uint64_t>("rgw_cloud_replication_checkpoint_objects");
  const uint64_t max_secs = cct->_conf.get_val<uint64_t>("rgw_cloud_replication_max_pass_secs");
  auto perf = rgw::lc_counters::get(bucket->get_name(), bucket->get_tenant());

  auto workpool = ceph::async::spawn_throttle{yield, limit};

  auto save = [&] (bool in_progress, const std::string& marker) {
    st.in_progress = in_progress;
    st.marker_name = marker;
    st.marker_instance.clear();
    st.last_run = ceph::real_clock::now();
    st.scanned = tally.scanned;
    st.copied_objects = tally.copied_objects;
    st.copied_bytes = tally.copied_bytes;
    st.pending = tally.pending;
    st.failed = tally.failed;
    st.oldest_pending = tally.oldest_pending;
    st.pass_failed_old = tally.failed_old;
    st.skipped = tally.skipped;
    st.pass_unsure = tally.unsure;
    store_status(dpp, bucket, st, yield);
  };

  uint64_t counted_objects = tally.copied_objects;
  uint64_t counted_bytes = tally.copied_bytes;
  auto count = [&] {
    if (perf) {
      perf->inc(l_rgw_lc_per_bucket_cloud_repl_objects, tally.copied_objects - counted_objects);
      perf->inc(l_rgw_lc_per_bucket_cloud_repl_bytes, tally.copied_bytes - counted_bytes);
    }
    counted_objects = tally.copied_objects;
    counted_bytes = tally.copied_bytes;
  };

  std::vector<rgw_bucket_dir_entry> group;   // the versions of one key
  std::string last_spawned;                  // the last key handed to a worker
  auto flush = [&] {
    if (group.empty()) {
      return;
    }
    last_spawned = group.front().key.name;
    tally.scanned += group.size();
    if (tally.skip_before != ceph::real_time{} &&
        all_older(group, tally.skip_before)) {
      // has a result since an earlier pass. no read of the object
      tally.skipped += group.size();
      group.clear();
      return;
    }
    workpool.spawn([&, versions = std::move(group)]
                   (boost::asio::yield_context y) {
      copy_key(dpp, driver, bucket, rule, dest, versions, cloud_targets, tally, y);
    });
    group.clear();
  };

  bool stopped = false;      // out of time; go on next pass
  bool bad_dest = false;     // too many failures in a row
  uint64_t since_checkpoint = 0;
  bool truncated = true;
  int ret = 0;
  // the destination is at fault: a wrong key or a missing bucket at once,
  // other failures when enough of them came in a row
  auto give_up = [&] {
    return tally.dest_fault || tally.errors_in_a_row >= max_errors;
  };
  auto out_of_time = [&] {
    return should_stop() ||
        (max_secs && ceph::mono_clock::now() - started_mono >=
                         std::chrono::seconds(max_secs));
  };

  while (truncated && !stopped && !bad_dest) {
    rgw::sal::Bucket::ListResults results;
    r = bucket->list(dpp, params, 1000, results, yield);
    if (r < 0) {
      ldpp_dout(dpp, 0) << "ERROR: cloud replication: cannot list bucket "
          << bucket->get_name() << ": " << cpp_strerror(-r) << dendl;
      ret = (r == -ENOENT) ? 0 : r;
      stopped = true;
      break;
    }
    for (auto& entry : results.objs) {
      if (!group.empty() && entry.key.name != group.front().key.name) {
        // waits here while as many copies as allowed are in flight
        flush();
        if (out_of_time()) {
          stopped = true;
          break;
        }
      }
      group.push_back(entry);
      ++since_checkpoint;
      if (give_up()) {
        bad_dest = true;
        break;
      }
    }
    if (stopped || bad_dest) {
      group.clear();   // not handed out; the next pass lists these again
      break;
    }
    truncated = results.is_truncated;
    params.marker = results.next_marker;

    if (out_of_time()) {
      stopped = true;
    }
    if (since_checkpoint >= checkpoint && truncated && !stopped && !bad_dest) {
      // a position counts only when everything before it is done
      workpool.wait();
      count();
      if (give_up()) {
        bad_dest = true;
      } else {
        save(true, last_spawned);
        since_checkpoint = 0;
      }
    }
  }

  if (!stopped && !bad_dest) {
    flush();
  }
  workpool.wait();
  count();
  if (give_up()) {
    bad_dest = true;
  }

  if (bad_dest) {
    st.state = "paused";
    st.reason = tally.last_error;
    ldpp_dout(dpp, 1) << "cloud replication: leaving bucket " << bucket->get_name()
        << " after " << tally.errors_in_a_row << " failed copies in a row: "
        << tally.last_error << dendl;
    /* what failed has to be looked at again, so the position and the
     * numbers stay as they were last saved: the next pass goes on from
     * there, and skips what this one did copy */
    st.last_run = ceph::real_clock::now();
    store_status(dpp, bucket, st, yield);
    return ret;
  }

  st.state = "active";
  // why the objects that are still pending were not copied, if any
  st.reason = tally.errors_in_a_row ? tally.last_error : std::string{};
  if (stopped) {
    save(true, last_spawned.empty() ? st.marker_name : last_spawned);
    ldpp_dout(dpp, 5) << "cloud replication: bucket " << bucket->get_name()
        << " not finished, stopped after key " << last_spawned << dendl;
    return ret;
  }

  st.last_full_pass = ceph::real_clock::now();
  finish_walk(st, st.last_full_pass, tally.pending, tally.oldest_pending,
              tally.unsure, tally.failed_old);
  save(false, {});
  if (perf) {
    perf->set(l_rgw_lc_per_bucket_cloud_repl_pending, tally.pending);
    perf->set(l_rgw_lc_per_bucket_cloud_repl_failed, tally.failed);
    perf->set(l_rgw_lc_per_bucket_cloud_repl_oldest_pending,
              tally.oldest_pending == ceph::real_time{} ? 0 :
              ceph::real_clock::to_time_t(tally.oldest_pending));
  }
  ldpp_dout(dpp, 5) << "cloud replication: bucket " << bucket->get_name()
      << " pass done: scanned=" << tally.scanned
      << " skipped=" << tally.skipped
      << " copied=" << tally.copied_objects
      << " bytes=" << tally.copied_bytes
      << " pending=" << tally.pending
      << " failed=" << tally.failed << dendl;
  return ret;
}

int process_key(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
                rgw::sal::Bucket* bucket, const std::string& name,
                std::set<std::string>& cloud_targets, optional_yield y)
{
  Rule rule;
  if (!get_rule(bucket->get_attrs(), &rule) || !rule.enabled ||
      name.compare(0, rule.prefix.size(), rule.prefix) != 0 ||
      !feature_enabled(driver)) {
    return 0;
  }
  Dest dest;
  std::string err;
  int r = resolve_dest(dpp, driver, bucket, rule, true, &dest, &err, y);
  if (r == -EXDEV) {
    return 0;   // another zone copies
  }
  if (r < 0) {
    ldpp_dout(dpp, 5) << "cloud replication: " << bucket->get_name() << "/"
        << name << " waits: " << err << dendl;
    return r;
  }

  // every version of this key, and of no other
  std::vector<rgw_bucket_dir_entry> versions;
  rgw::sal::Bucket::ListParams params;
  params.prefix = name;
  params.list_versions = bucket->versioned();
  bool more = true;
  while (more) {
    rgw::sal::Bucket::ListResults results;
    r = bucket->list(dpp, params, 1000, results, y);
    if (r < 0) {
      return r == -ENOENT ? 0 : r;
    }
    more = results.is_truncated;
    params.marker = results.next_marker;
    for (auto& entry : results.objs) {
      if (entry.key.name != name) {
        more = false;   // in order, the key itself comes before longer names
        break;
      }
      versions.push_back(entry);
    }
  }
  if (versions.empty()) {
    return 0;
  }

  Tally tally;
  copy_key(dpp, driver, bucket, rule, dest, versions, cloud_targets, tally, y);
  if (auto perf = rgw::lc_counters::get(bucket->get_name(), bucket->get_tenant())) {
    perf->inc(l_rgw_lc_per_bucket_cloud_repl_objects, tally.copied_objects);
    perf->inc(l_rgw_lc_per_bucket_cloud_repl_bytes, tally.copied_bytes);
  }
  if (tally.errors_in_a_row > 0) {
    ldpp_dout(dpp, 5) << "cloud replication: " << bucket->get_name() << "/"
        << name << " not copied: " << tally.last_error << dendl;
    if (dest.key && tally.last_error == why(-EACCES)) {
      // the owner may have stored a new key
      forget_owner_key(to_string(bucket->get_owner()), rule.tier);
    }
    return -EAGAIN;
  }
  return 0;
}

} // namespace rgw::cloud_replication
