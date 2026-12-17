.. _radosgw-cloud-replication:

=================
Cloud Replication
=================

This feature keeps a copy of a bucket's objects at a remote S3 service. The
objects stay in the Ceph Object Gateway. The owner of a bucket switches it on
with the S3 call ``PutBucketReplication``; the remote service is one that the
administrator has set up as a storage class of tier type ``cloud-s3-replication``.

It uses the transfer of :ref:`radosgw-cloud-transition`. The difference is
that a ``cloud-s3`` tier moves an object out of the zone, and a
``cloud-s3-replication`` tier copies it and leaves it where it is.

Deletes are not sent. An object that is deleted in the bucket keeps its copy at
the remote service.

How it works
------------

A bucket with a replication rule is on the list of the lifecycle threads, with
or without a lifecycle configuration. Once per lifecycle run a thread goes
through the bucket and uploads every object that has no copy yet. This
includes objects that were in the bucket before the rule was set. The result
is recorded on the object, and the S3 header ``x-amz-replication-status`` of
the object shows it: ``PENDING``, ``COMPLETED`` or ``FAILED``.

In addition, a write to such a bucket adds an entry to a queue, and a worker
on the gateways that run lifecycle threads copies the object within seconds.
The write does not wait for the queue. The queue is a hint only: whatever it
misses, the next lifecycle run copies. See
:confval:`rgw_cloud_replication_queue`.

An object that the worker could not copy is tried again. Its queue entry is
written at the end of the queue, and the worker leaves it alone for
:confval:`rgw_cloud_replication_queue_retry_secs`. The wait doubles with every
try. After :confval:`rgw_cloud_replication_queue_max_tries` the entry is
dropped, and the next lifecycle run copies the object.

The queue has 16 parts, and one gateway works on a part at a time. The gateway
holds the lock of the part for as long as it copies, and renews it while the
copies run. If it loses the lock, its copies from that part are cancelled.

Copying runs on the gateways that run lifecycle threads
(:confval:`rgw_enable_lc_threads`). Only those need a route to the remote
service.

Zonegroup feature
-----------------

A gateway that does not know the tier type ``cloud-s3-replication`` must not serve a
zonegroup that uses it. The zonegroup feature ``cloud-s3-replication`` guards
this. After all gateways have been upgraded, enable it:

.. prompt:: bash #

   radosgw-admin zone modify --rgw-zone={zone-name} --enable-feature=cloud-s3-replication
   radosgw-admin zonegroup modify --rgw-zonegroup={zonegroup-name} --enable-feature=cloud-s3-replication
   radosgw-admin period update --commit

A ``cloud-s3-replication`` tier cannot be added, and a replication rule cannot be set,
while the feature is off.

Adding a tier
-------------

.. prompt:: bash #

   radosgw-admin zonegroup placement add --rgw-zonegroup={zonegroup-name} \
                                         --placement-id={placement-id} \
                                         --storage-class={tier-name} \
                                         --tier-type=cloud-s3-replication
   radosgw-admin zonegroup placement modify --rgw-zonegroup={zonegroup-name} \
                                            --placement-id={placement-id} \
                                            --storage-class={tier-name} \
                                            --tier-config=endpoint={url},access_key={key},secret={secret}

The S3 settings are those of a ``cloud-s3`` tier (``endpoint``, ``access_key``,
``secret``, ``region``, ``host_style``, ``target_storage_class``,
``multipart_sync_threshold``, ``multipart_min_part_size``,
``location_constraint``, ``target_by_bucket_prefix``). A ``cloud-s3-replication`` tier
always gives each source bucket a target bucket of its own.
``target_by_bucket_prefix`` must contain ``${tenant}`` and ``${bucket}``; the
default is ``rgwx-${zonegroup}-${storage_class}-${tenant}-${bucket}``.
``target_path``, ``retain_head_object`` and ``allow_read_through`` do not
apply.

Settings of a ``cloud-s3-replication`` tier only:

* ``dest_encryption`` (string)

  What every upload asks the remote service to encrypt with. ``AES256`` (the
  default) sends ``x-amz-server-side-encryption: AES256``. The id of a KMS key
  at the remote service sends ``aws:kms`` with that key. ``none`` sends
  nothing.

  An object that is encrypted in the zone with SSE-S3 or SSE-KMS is decrypted
  while it is read, so that the copy can be read at the remote service. With
  ``none`` such a copy is stored there as the remote service decides.

* ``max_ops_per_sec`` (integer)

  Ceiling of object copies that one gateway starts per second for this tier.
  ``0`` (the default) means no ceiling.

* ``owner_credentials`` (``true`` | ``false``)

  With ``false`` (the default) all copies go into the account of the tier's
  key, and the owner of a bucket cannot read them at the remote service. With
  ``true`` each bucket owner names a bucket of their own in the rule, and the
  gateway uploads with the owner's own key, read from Vault. See
  `The owner's own bucket and key`_.

* ``copy_zone`` (string)

  With more than one zone, the name of the zone that copies. The default is
  the zonegroup's master zone. Each zone holds every object, so only one zone
  copies.

Setting a rule
--------------

The owner of a bucket, or a user with the permission
``s3:PutReplicationConfiguration``, sets one rule::

   <ReplicationConfiguration>
     <Role></Role>
     <Rule>
       <ID>copy</ID>
       <Status>Enabled</Status>
       <Filter><Prefix></Prefix></Filter>
       <DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication>
       <Destination><Bucket>arn:aws:rgwreplication:::{tier-name}</Bucket></Destination>
     </Rule>
   </ReplicationConfiguration>

The destination names a tier, never an address. The gateway refuses a rule
whose tier does not exist in the bucket's placement target or is not of type
``cloud-s3-replication``. It also refuses settings that it would not follow: more
than one rule, a tag filter, ``DeleteMarkerReplication`` ``Enabled``.

A bucket has either a rule of this kind or a multisite replication rule.

``GetBucketReplication`` returns the rule, and ``DeleteBucketReplication``
removes it. Copies that were made stay at the remote service.

A lifecycle ``Transition`` to a ``cloud-s3-replication`` storage class does nothing.

The owner's own bucket and key
------------------------------

For a tier with ``owner_credentials=true`` the destination is
``arn:aws:rgwreplication:::{tier-name}/{bucket}``, where the bucket is one the
owner has created at the remote service. The gateway never creates or changes
this bucket.

The owner's key is a Vault KV version 2 secret with the fields ``access_key``
and ``secret_key`` at
``<rgw_cloud_replication_vault_prefix>/<bucket owner>/<tier-name>``. The
bucket owner is the user id (``tenant$user`` for a user in a tenant) or the
account id. The gateway only reads under this prefix; who may write a secret
there is decided by Vault's policies.

When the rule is set, the gateway checks that a key is stored, that the key
can use the bucket, and, for a versioned source bucket, that the destination
bucket has versioning enabled.

If the key is later missing or refused, the bucket is paused with the reason,
and goes on when a working key is stored.

State and numbers
-----------------

.. prompt:: bash #

   radosgw-admin bucket cloud-s3-replication status --bucket={bucket}

shows the rule and what the last pass over the bucket found: whether the
bucket is ``active`` or ``paused`` and why, where an unfinished pass stopped,
and how many objects it scanned, copied, left pending and found ``FAILED``.

A pass lists every key of the bucket, but it does not read every object every
time. When a pass has reached the end and every object it looked at had a
result, the objects written before that pass began are not read again: later
passes leave them out by the write time in the listing. ``skipped`` counts
them, and ``skip_before`` is the write time before which objects are left out.
A pass reads every object again

* after :confval:`rgw_cloud_replication_whole_walk_interval`, a week by
  default,
* when the rule's prefix was widened, the destination was changed, or a
  resync was asked for,
* when an older object turned out to have no copy,
* always, if the zonegroup has more than one zone. An object that multisite
  sync brings in keeps the write time of the zone it was written in.

Between two passes that read everything, ``failed`` can count an object that
was deleted or replaced in the meantime.

An object is marked ``FAILED`` only when it cannot be copied as it is, for
example an SSE-C object, which the gateway cannot read. While the remote
service is at fault nothing is marked ``FAILED``: after
:confval:`rgw_cloud_replication_max_consecutive_errors` failed copies in a row
a pass leaves the bucket and comes back with the next lifecycle run.

With :confval:`rgw_lc_counters_cache` enabled, the per-bucket lifecycle perf
counters carry ``cloud_replication_objects``, ``cloud_replication_bytes``,
``cloud_replication_pending``, ``cloud_replication_failed`` and
``cloud_replication_oldest_pending``.

An upload in one request is checked: the ETag that the remote service answers
must be the object's own ETag, when that is the MD5 of its bytes. An upload
that arrived changed is not marked ``COMPLETED`` and is sent again.

Sending everything again
------------------------

The gateway does not notice when a copy is deleted or changed at the remote
service. To make every object of a bucket count as not copied:

.. prompt:: bash #

   radosgw-admin bucket cloud-s3-replication resync --bucket={bucket}

The next pass then checks each object at the remote service and uploads the
ones that are not there. The same happens by itself when the rule is changed
to another tier or another destination bucket.

Versioned buckets
-----------------

Every version is uploaded to its key, oldest first, into a destination bucket
with versioning enabled. A destination bucket that the gateway creates gets
versioning switched on. The source version id is kept in the metadata
``x-amz-meta-rgwx-source-version-id`` of each copy.

Configuration
-------------

.. confval:: rgw_cloud_replication_max_concurrent
.. confval:: rgw_cloud_replication_retry_limit
.. confval:: rgw_cloud_replication_max_consecutive_errors
.. confval:: rgw_cloud_replication_checkpoint_objects
.. confval:: rgw_cloud_replication_max_pass_secs
.. confval:: rgw_cloud_replication_whole_walk_interval
.. confval:: rgw_cloud_replication_queue
.. confval:: rgw_cloud_replication_queue_workers
.. confval:: rgw_cloud_replication_queue_interval_ms
.. confval:: rgw_cloud_replication_queue_max_tries
.. confval:: rgw_cloud_replication_queue_retry_secs
.. confval:: rgw_cloud_replication_vault_addr
.. confval:: rgw_cloud_replication_vault_auth
.. confval:: rgw_cloud_replication_vault_token_file
.. confval:: rgw_cloud_replication_vault_prefix
.. confval:: rgw_cloud_replication_vault_namespace
.. confval:: rgw_cloud_replication_vault_verify_ssl
.. confval:: rgw_cloud_replication_vault_ssl_cacert
.. confval:: rgw_cloud_replication_vault_ssl_clientcert
.. confval:: rgw_cloud_replication_vault_ssl_clientkey
.. confval:: rgw_cloud_replication_key_cache_secs

Limits
------

* Compressed objects are not copied; they are marked ``FAILED``.
* A change of an object's tags or ACL alone is not sent.
* Bucket notifications and usage logs do not record the copies.
* While the remote service fails for longer than the tries of the queue
  worker, queue entries of the bucket are dropped; those objects are copied
  by the next lifecycle run.
