// -*- mode:C++; tab-width:8; c-basic-offset:2; indent-tabs-mode:nil -*-
// vim: ts=8 sw=2 sts=2 expandtab ft=cpp

/*
 * Cloud replication: keep a copy of a bucket's objects at an external S3.
 *
 * The admin adds a placement tier of type cloud-s3-replication for each external S3
 * that bucket owners may use. A bucket owner calls PutBucketReplication with
 * the destination arn:aws:rgwreplication:::<tier>, or, for a tier with
 * owner_credentials, arn:aws:rgwreplication:::<tier>/<bucket>.
 *
 * An object is uploaded with the transfer that cloud transition uses. The
 * object stays in the zone, and the result is recorded on the object. Deletes
 * are not sent.
 *
 * Two paths copy, and both end in the same code:
 * - The lifecycle pass (process_bucket) goes through the bucket and uploads
 *   every object that has no copy yet. It lists every key, but reads only
 *   the objects written since the last pass that ended clean.
 * - The queue (rgw_cloud_replication_queue.h): a write puts the object's key
 *   on a queue, and a worker copies that key soon after (process_key). A key
 *   that the worker could not copy is tried again a few times, and then left
 *   to the next lifecycle pass.
 */

#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <boost/asio/spawn.hpp>

#include "common/async/yield_context.h"
#include "common/ceph_time.h"
#include "include/encoding.h"

#include "rgw_common.h"
#include "rgw_sal_fwd.h"

/* bucket attr: the owner's rule */
#define RGW_ATTR_CLOUD_REPLICATION RGW_ATTR_PREFIX "cloud-replication"
/* object attr: where this object version was copied to */
#define RGW_ATTR_OBJ_CLOUD_REPLICATION RGW_ATTR_PREFIX "cloud-replication-state"

namespace ceph { class Formatter; }
struct rgw_bucket_dir_entry;

namespace rgw::cloud_replication {

inline constexpr std::string_view arn_prefix = "arn:aws:rgwreplication:::";

/// what the bucket owner asked for
struct Rule {
  std::string id;
  bool enabled = true;
  std::string prefix;
  std::string tier;          // storage class of the cloud-s3-replication tier
  std::string dest_bucket;   // the owner's bucket; empty if the tier names it
  /* goes up when the destination changes, and on "send everything again".
   * an object's state counts only if it carries the current number */
  uint64_t generation = 1;

  std::string arn() const;
  void dump_xml(ceph::Formatter* f) const;

  void encode(bufferlist& bl) const {
    ENCODE_START(1, 1, bl);
    encode(id, bl);
    encode(enabled, bl);
    encode(prefix, bl);
    encode(tier, bl);
    encode(dest_bucket, bl);
    encode(generation, bl);
    ENCODE_FINISH(bl);
  }
  void decode(bufferlist::const_iterator& bl) {
    DECODE_START(1, bl);
    decode(id, bl);
    decode(enabled, bl);
    decode(prefix, bl);
    decode(tier, bl);
    decode(dest_bucket, bl);
    decode(generation, bl);
    DECODE_FINISH(bl);
  }
};
WRITE_CLASS_ENCODER(Rule)

/* only COMPLETED and FAILED are stored on an object. PENDING is the answer
 * for an object without a current result; see status_header() */
enum class Status : uint8_t {
  PENDING = 0,
  COMPLETED = 1,
  FAILED = 2,
};
std::string_view to_string(Status s);

/// what is recorded on an object version
struct ObjState {
  Status status = Status::PENDING;
  std::string tier;
  std::string dest_bucket;
  uint64_t generation = 0;
  ceph::real_time src_mtime;   // of the object version that was looked at
  std::string reason;          // for FAILED
  ceph::real_time updated;

  /// true if this is the result for the object as it is now, under this rule
  bool current(const Rule& rule, const ceph::real_time& mtime) const {
    return generation == rule.generation && tier == rule.tier &&
           dest_bucket == rule.dest_bucket && src_mtime == mtime;
  }

  void encode(bufferlist& bl) const {
    ENCODE_START(1, 1, bl);
    encode(static_cast<uint8_t>(status), bl);
    encode(tier, bl);
    encode(dest_bucket, bl);
    encode(generation, bl);
    encode(src_mtime, bl);
    encode(reason, bl);
    encode(updated, bl);
    ENCODE_FINISH(bl);
  }
  void decode(bufferlist::const_iterator& bl) {
    DECODE_START(1, bl);
    uint8_t s;
    decode(s, bl);
    status = static_cast<Status>(s);
    decode(tier, bl);
    decode(dest_bucket, bl);
    decode(generation, bl);
    decode(src_mtime, bl);
    decode(reason, bl);
    decode(updated, bl);
    DECODE_FINISH(bl);
  }
  void dump(ceph::Formatter* f) const;
};
WRITE_CLASS_ENCODER(ObjState)

/// what the passes know about one bucket. kept in the zone, not synced
struct BucketStatus {
  uint64_t generation = 0;        // of the rule these numbers belong to
  std::string state = "active";   // active | paused
  std::string reason;             // why it is paused

  /* where an unfinished pass stopped. the next one goes on from here */
  bool in_progress = false;
  std::string marker_name;
  std::string marker_instance;

  ceph::real_time last_run;        // when a pass last touched the bucket
  ceph::real_time last_full_pass;  // when a pass last reached the end

  /* counted by the passes since the listing last started at the beginning.
   * totals over time are in the bucket's lifecycle perf counters */
  uint64_t scanned = 0;
  uint64_t pending = 0;            // seen without a copy and not copied
  uint64_t failed = 0;             // seen marked FAILED
  ceph::real_time oldest_pending;  // write time of the oldest pending object
  uint64_t copied_objects = 0;
  uint64_t copied_bytes = 0;

  /* A pass does not read every object every time. When a pass has reached
   * the end and every object it looked at had a result, the objects written
   * before that pass began need no second look: they are left out by the
   * write time in the listing, without a read of the object. See
   * whole_walk_needed() for when a pass looks at everything all the same. */
  ceph::real_time skip_before;      // older objects have a result. zero: none
  std::string skip_prefix;          // the rule's prefix skip_before holds for
  uint64_t failed_base = 0;         // FAILED objects older than skip_before
  ceph::real_time last_whole_walk;  // when a pass that left nothing out ended

  /* about the pass that is running, or ran last */
  ceph::real_time pass_started;     // when it began at the first key
  std::string pass_prefix;          // the rule's prefix it began with
  bool pass_whole = true;           // it leaves nothing out
  bool pass_unsure = false;         // it met a key that another worker had
  uint64_t pass_failed_old = 0;     // FAILED it saw that the next pass skips
  uint64_t skipped = 0;             // left out by write time

  void encode(bufferlist& bl) const {
    ENCODE_START(2, 1, bl);
    encode(generation, bl);
    encode(state, bl);
    encode(reason, bl);
    encode(in_progress, bl);
    encode(marker_name, bl);
    encode(marker_instance, bl);
    encode(last_run, bl);
    encode(last_full_pass, bl);
    encode(scanned, bl);
    encode(pending, bl);
    encode(failed, bl);
    encode(oldest_pending, bl);
    encode(copied_objects, bl);
    encode(copied_bytes, bl);
    encode(skip_before, bl);
    encode(skip_prefix, bl);
    encode(failed_base, bl);
    encode(last_whole_walk, bl);
    encode(pass_started, bl);
    encode(pass_prefix, bl);
    encode(pass_whole, bl);
    encode(pass_unsure, bl);
    encode(pass_failed_old, bl);
    encode(skipped, bl);
    ENCODE_FINISH(bl);
  }
  void decode(bufferlist::const_iterator& bl) {
    DECODE_START(2, bl);
    decode(generation, bl);
    decode(state, bl);
    decode(reason, bl);
    decode(in_progress, bl);
    decode(marker_name, bl);
    decode(marker_instance, bl);
    decode(last_run, bl);
    decode(last_full_pass, bl);
    decode(scanned, bl);
    decode(pending, bl);
    decode(failed, bl);
    decode(oldest_pending, bl);
    decode(copied_objects, bl);
    decode(copied_bytes, bl);
    if (struct_v >= 2) {
      decode(skip_before, bl);
      decode(skip_prefix, bl);
      decode(failed_base, bl);
      decode(last_whole_walk, bl);
      decode(pass_started, bl);
      decode(pass_prefix, bl);
      decode(pass_whole, bl);
      decode(pass_unsure, bl);
      decode(pass_failed_old, bl);
      decode(skipped, bl);
    }
    DECODE_FINISH(bl);
  }
  void dump(ceph::Formatter* f) const;
};
WRITE_CLASS_ENCODER(BucketStatus)

// ---- which objects a pass looks at

/* skip_before lies this far before the start of the pass it comes from. A
 * write gets its time from the clock of the RGW that takes it, and reaches
 * the listing a moment later; the margin covers both */
inline constexpr auto skip_margin = std::chrono::hours(1);

/// true if a pass that begins now has to look at every object. it has to
/// - when leaving out is switched off (interval_secs 0),
/// - with more than one zone: an object that multisite sync brings in keeps
///   the write time of its source zone, which can lie before skip_before,
/// - when no pass has ended clean yet under this rule and this prefix,
/// - when the last pass that looked at everything is interval_secs ago. that
///   pass finds what the write time does not show, and counts FAILED anew
bool whole_walk_needed(const BucketStatus& st, const Rule& rule,
                       bool single_zone, uint64_t interval_secs,
                       const ceph::real_time& now);

/// start a pass at the first key: note when, and what it leaves out
void begin_walk(BucketStatus& st, const Rule& rule, bool single_zone,
                uint64_t interval_secs, const ceph::real_time& now);

/// a pass has reached the end. pending: objects it saw without a copy and
/// could not copy; oldest_pending: the write time of the oldest of them.
/// unsure: it met a key that another worker was copying. failed_old: FAILED
/// objects it counted that were written before pass_started - skip_margin.
/// moves skip_before forward if every object had a result, and takes it away
/// if an object older than skip_before turned out to have none
void finish_walk(BucketStatus& st, const ceph::real_time& now,
                 uint64_t pending, const ceph::real_time& oldest_pending,
                 bool unsure, uint64_t failed_old);

/// true if every listed version of a key was written before t
bool all_older(const std::vector<rgw_bucket_dir_entry>& versions,
               const ceph::real_time& t);

/// one upload, as the store's copy_to_cloud() takes it
struct CopyRequest {
  /* in */
  std::string dest_bucket;           // empty: the name the tier gives
  std::optional<RGWAccessKey> key;   // the owner's key. none: the tier's key
  bool create_bucket = true;         // an owner's bucket is never created
  bool versioned = false;            // send as a version of the plain key
  bool force = false;                // upload even if the endpoint has it
  bool decrypt = false;              // the object is encrypted in the zone
  bool verify_etag = false;          // a copy at the endpoint must have the source's ETag
  std::map<std::string, std::string> headers;  // added to the upload
  int max_attempts = 1;              // tries on 500 and 503
  /* out */
  bool uploaded = false;             // false: the endpoint already had it
  bool superseded = false;           // the endpoint holds a newer write
  bool multipart = false;
  std::string etag;                  // the endpoint's answer to a plain PUT
};

// ---- the rule

/// true if the body of a PutBucketReplication names a cloud-s3-replication tier
bool is_cloud_replication_config(const bufferlist& xml);

/// read the rule out of the request body. err says what is wrong with it
int parse_rule(const bufferlist& xml, Rule* rule, std::string* err);

/// the bucket's rule, if it has one
bool get_rule(const rgw::sal::Attrs& bucket_attrs, Rule* rule);

/// check the rule against the tier and the destination, store it on the
/// bucket and put the bucket on lifecycle's list
int put_rule(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
             rgw::sal::Bucket* bucket, Rule& rule, std::string* err,
             optional_yield y);

int remove_rule(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
                rgw::sal::Bucket* bucket, optional_yield y);

/// "send everything again": raise the rule's number, so that no object
/// counts as copied
int resync(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
           rgw::sal::Bucket* bucket, optional_yield y);

// ---- the state

/// x-amz-replication-status for an object. nullopt if the bucket has no rule
/// or the rule does not cover the key. an object without a result is PENDING
/// in the zone that copies; a zone that does not copy says nothing about it
std::optional<std::string> status_header(rgw::sal::Driver* driver,
                                         rgw::sal::Bucket* bucket,
                                         const rgw::sal::Attrs& obj_attrs,
                                         const rgw_obj_key& key,
                                         const ceph::real_time& mtime);

int read_status(const DoutPrefixProvider* dpp, rgw::sal::Bucket* bucket,
                BucketStatus* status, optional_yield y);

// ---- the engine

/// one pass over one bucket. called by lifecycle for every bucket on its
/// list. does nothing if the bucket has no rule. should_stop is asked now and
/// then; when it says yes the pass saves its position and returns
int process_bucket(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
                   rgw::sal::Bucket* bucket,
                   std::set<std::string>& cloud_targets,
                   const std::function<bool()>& should_stop,
                   boost::asio::yield_context yield);

/// bring the copy of one key up to date now. used by the queue worker.
/// 0: nothing left to do for this key. negative: not copied. the worker
/// tries the key again later, a limited number of times
int process_key(const DoutPrefixProvider* dpp, rgw::sal::Driver* driver,
                rgw::sal::Bucket* bucket, const std::string& name,
                std::set<std::string>& cloud_targets, optional_yield y);

} // namespace rgw::cloud_replication
