# Test rig for the cloud replication POC

A script of 30 functional checks for the proof of concept of bucket
replication to an external S3. It is a local rig, not part of Ceph's test
suites.

## What it needs

- A build of the POC branch (`radosgw`, `radosgw-admin`, `rados`).
- Two local clusters, each with one OSD:
  - **source cluster**: runs the POC. Its gateway is started by
    `setup.sh` on port 8301. Run directory `$CEPH_BUILD/run/c2`.
  - **external S3 cluster**: plays the external S3. Its gateway must
    already listen on port 8101. Run directory `$CEPH_BUILD/run/c1`.
- Python 3 with `boto3`.
- Free ports 8106 (a logging proxy in front of 8101) and 8502 (a small
  stand-in for Vault). `setup.sh` starts both.

The two clusters on the machine where the rig was written were made with
`src/mstart.sh` (clusters `c1` and `c2`). Creating them from nothing was
not re-tested with this copy of the rig.

## Settings

| Variable | Meaning | Default |
|---|---|---|
| `CEPH_BUILD` | Ceph build directory with `bin/`, `lib/` and the run directories | required |
| `POC_BUILD` | build directory of the POC branch, if it is another one | `$CEPH_BUILD` |
| `SRC_RUN` | run directory of the source cluster | `$CEPH_BUILD/run/c2` |
| `EXT_RUN` | run directory of the external S3 cluster | `$CEPH_BUILD/run/c1` |

## How to run

    export CEPH_BUILD=/path/to/ceph/build
    ./setup.sh start
    python3 tests.py

`setup.sh start` enables the zonegroup feature `cloud-s3-replication`,
adds the tiers, creates the users, starts the proxy and the Vault
stand-in, and restarts the gateway on 8301. A lifecycle "day" is 10
seconds on this rig, so a pass comes about every 10 seconds.

    python3 tests.py t03 t12     only these checks
    ./setup.sh restart           restart the gateway on 8301
    ./setup.sh stop              stop the gateway, the proxy and the Vault stand-in
    ./setup.sh gate              show that the tier is refused while the feature is off

A full run takes about 15 minutes and ends with a line such as
`30 of 30 checks pass`.

## Files

- `setup.sh`: sets up and starts the rig.
- `tests.py`: the 30 checks.
- `proxy.py`: forwards 8106 to 8101 and logs every request, so that a
  check can see what RGW sent. It can also throttle or corrupt on demand.
- `vault.py`: answers the Vault requests for an owner's key.

All keys and the Vault token in these files are dummy values for the
local rig.

## What the checks do not cover

More than one zone, SSE-S3 (the encryption checks use SSE-KMS), and
performance.
