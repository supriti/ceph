// -*- mode:C++; tab-width:8; c-basic-offset:2; indent-tabs-mode:nil -*-
// vim: ts=8 sw=2 sts=2 expandtab ft=cpp

/*
 * Cloud replication, the fast path. See rgw_cloud_replication.h.
 *
 * A write to a bucket with a replication rule adds a small entry to a queue
 * in RADOS. A worker on the RGWs that run lifecycle takes the entries and
 * brings the copy of each named key up to date, with the same code the
 * lifecycle pass uses. So a new object has its copy seconds after the write
 * instead of after the next pass.
 *
 * The queue is a hint and nothing more. An entry only says "look at this
 * key". If one is lost, the lifecycle pass still finds the object. A failed
 * push never fails a write.
 *
 * A key that could not be copied is tried again: its entry is written at the
 * end of its queue with one more try counted and a time to wait, which
 * doubles with every try. After rgw_cloud_replication_queue_max_tries the
 * entry is dropped, and the lifecycle pass copies the object.
 *
 * One RGW works on a queue at a time. It holds the queue's lock as a lease
 * (common/async/lease.h): the lock is renewed while the copies run, and the
 * copies are cancelled when it is lost. The trim does not assert the lock:
 * the lock is on an object of its own, and the queue's trim writes to the
 * queue's part objects.
 */

#pragma once

#include "common/async/yield_context.h"
#include "include/common_fwd.h"

class DoutPrefixProvider;
struct RGWBucketInfo;
struct rgw_obj_key;
namespace rgw::sal { class RadosStore; }

namespace rgw::cloud_replication::queue {

/// run_worker: this RGW takes entries off the queue. RGWs that do not run
/// lifecycle only add to it
int init(const DoutPrefixProvider* dpp, CephContext* cct,
         rgw::sal::RadosStore* store, bool run_worker);
void shutdown();

/// called after an object's head was written. never fails the write and
/// never waits: the entry is written to the queue by a thread of its own
void enqueue(const DoutPrefixProvider* dpp, const RGWBucketInfo& bucket_info,
             const rgw_obj_key& key);

} // namespace rgw::cloud_replication::queue
