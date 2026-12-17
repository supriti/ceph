#!/bin/bash
# Test rig for the cloud replication POC. See README.md.
# Source: a one-zone cluster (run dir $SRC_RUN), gateway 8301, run from the POC build.
# External S3: the gateway of a second cluster (run dir $EXT_RUN) on 8101, directly or
# through proxy.py on 8106.
# Secret store for step 2: vault.py on 8502.
# The tiers name the external S3 as 127.0.0.1, not localhost: the commit this tree is on has
# upstream bug 82580 (an IPv6 address goes into curl without brackets), which makes most
# requests to a name that resolves to ::1 fail.
#   ./setup.sh gate      show that a cloud-s3-replication tier is refused while the zonegroup feature is off
#   ./setup.sh start     enable the feature, add the tiers, create users at the external S3, start everything
#   ./setup.sh restart   restart 8301 only
#   ./setup.sh stop      stop 8301, the proxy and the secret store
# A lifecycle "day" is LC_INTERVAL seconds here (default 10), so a pass comes about every 10 s.
# QUEUE=false ./setup.sh restart   switches the write-time queue off (only the lifecycle pass copies).
set -u
# CEPH_BUILD: a Ceph build directory (bin/, lib/, and the run directories of the two clusters)
# POC_BUILD:  the build directory of the POC branch, if it is another one
: "${CEPH_BUILD:?set CEPH_BUILD to the Ceph build directory}"
NB=${POC_BUILD:-$CEPH_BUILD}
RUN=${SRC_RUN:-$CEPH_BUILD/run/c2}; RUN1=${EXT_RUN:-$CEPH_BUILD/run/c1}
HERE=$(cd "$(dirname "$0")" && pwd)
export LD_LIBRARY_PATH=$NB/lib:$CEPH_BUILD/boost/lib:$CEPH_BUILD/lib
ADMIN="$NB/bin/radosgw-admin -c $RUN/ceph.conf"
ADMIN1="env LD_LIBRARY_PATH=$CEPH_BUILD/lib $CEPH_BUILD/bin/radosgw-admin -c $RUN1/ceph.conf"
# the admin socket lives on a local filesystem: the mounted source tree stopped taking sockets
ASOK=/tmp/rgw-rig/radosgw.8301.asok; mkdir -p /tmp/rgw-rig
nap() { python3 -c "import time; time.sleep($1)"; }
stop_gw() { local p=$RUN/out/radosgw.8301.pid; [ -f $p ] && kill "$(cat $p)" 2>/dev/null
  for i in $(seq 1 240); do [ -f $p ] && kill -0 "$(cat $p)" 2>/dev/null || break; nap 0.5; done; }
up() { for i in $(seq 1 80); do curl -s -o /dev/null http://localhost:8301/ && { echo "8301 up"; return 0; }; nap 0.5; done
  echo "8301 did not come up"; return 1; }
start_gw() {
  $NB/bin/radosgw -c $RUN/ceph.conf "--rgw-frontends=beast port=8301" -n client.rgw.8301 \
      --pid-file=$RUN/out/radosgw.8301.pid --admin-socket=$ASOK \
      --log-file=$RUN/out/radosgw.8301.log \
      --rgw-lc-debug-interval=${LC_INTERVAL:-10} --debug-rgw-lifecycle=${DEBUG_LC:-5} \
      --rgw-cloud-replication-queue=${QUEUE:-true} --rgw-lc-counters-cache=true \
      --rgw-cloud-replication-vault-addr=http://127.0.0.1:8502 \
      --rgw-cloud-replication-vault-token-file=$HERE/.vault-token \
      --rgw-cloud-replication-key-cache-secs=3 \
      --rgw-crypt-sse-algorithm=${SSE_ALG:-aes-256-gcm} \
      ${EXTRA_ARGS:-} \
      --rgw-crypt-require-ssl=false --rgw-crypt-s3-kms-backend=testing \
      --rgw-crypt-s3-kms-encryption-keys=testkey-1=YmluCmJvb3N0CmJvb3N0LWJ1aWxkCmNlcGguY29uZgo= 2>/dev/null; }
helpers() {
  pkill -f "$HERE/proxy.py" 2>/dev/null; pkill -f "$HERE/vault.py" 2>/dev/null
  rm -f $HERE/.throttle $HERE/.slow
  nohup python3 $HERE/proxy.py 8106 8101 >/dev/null 2>&1 &
  nohup python3 $HERE/vault.py 8502 >/dev/null 2>&1 &
  [ -f $HERE/.vault-token ] || { echo rig-token > $HERE/.vault-token; chmod 600 $HERE/.vault-token; }
}
tier() { # name, tier-config
  $ADMIN zonegroup placement add --rgw-zonegroup=default --placement-id=default-placement \
      --storage-class=$1 --tier-type=cloud-s3-replication >/dev/null || return 1
  $ADMIN zonegroup placement modify --rgw-zonegroup=default --placement-id=default-placement \
      --storage-class=$1 --tier-config="$2" >/dev/null || return 1
}
KEY=access_key=tenantaccesskey,secret=tenantsecretkey
case "${1:-}" in
  gate)
    $ADMIN zonegroup modify --rgw-zonegroup=default --disable-feature=cloud-s3-replication >/dev/null 2>&1
    out=$($ADMIN zonegroup placement add --rgw-zonegroup=default --placement-id=default-placement \
        --storage-class=GATECHECK --tier-type=cloud-s3-replication 2>&1 >/dev/null); rc=$?
    echo "rc=$rc"; echo "$out" | grep -v WARNING ;;
  start)
    # an RGW that does not know the tier type must not serve the zonegroup: the zone says it
    # knows the feature, then the zonegroup switches it on
    $ADMIN zone modify --rgw-zone=default --enable-feature=cloud-s3-replication >/dev/null || exit 1
    $ADMIN zonegroup modify --rgw-zonegroup=default --enable-feature=cloud-s3-replication >/dev/null || exit 1
    # step 1 tiers: the copy goes into the account of the tier's key
    tier COPY1    "endpoint=http://127.0.0.1:8101,$KEY,dest_encryption=none" || exit 1
    # the name the design doc uses in its examples; same endpoint as COPY1
    tier EXTERNAL-S3 "endpoint=http://127.0.0.1:8101,$KEY,dest_encryption=none" || exit 1
    tier COPYPX   "endpoint=http://127.0.0.1:8106,$KEY,dest_encryption=none" || exit 1
    tier COPYENC  "endpoint=http://127.0.0.1:8106,$KEY" || exit 1
    tier COPYSLOW "endpoint=http://127.0.0.1:8106,$KEY,dest_encryption=none,max_ops_per_sec=5" || exit 1
    # a tier that another zone copies for; this zone must leave its buckets alone
    tier COPYELSE "endpoint=http://127.0.0.1:8101,$KEY,dest_encryption=none,copy_zone=some-other-zone" || exit 1
    # step 2 tier: the owner's own bucket and key
    tier COPYOWN  "endpoint=http://127.0.0.1:8106,dest_encryption=none,owner_credentials=true" || exit 1
    # the users the checks sign in as. each call fails quietly if the user is there already
    $ADMIN user create --uid=extuser --display-name=extuser --access-key=extaccesskey --secret-key=extsecretkey >/dev/null 2>&1
    $ADMIN user create --tenant=t2 --uid=bob --display-name=bob --access-key=bobaccesskey --secret-key=bobsecretkey >/dev/null 2>&1
    # the account of the tiers' key at the external S3
    $ADMIN1 user create --uid=tenant1 --display-name=tenant1 --access-key=tenantaccesskey --secret-key=tenantsecretkey >/dev/null 2>&1
    # two accounts at the external S3 for step 2
    $ADMIN1 user create --uid=dst-ext --display-name=dst-ext --access-key=dstextkey --secret-key=dstextsecret >/dev/null 2>&1
    $ADMIN1 user create --uid=dst-bob --display-name=dst-bob --access-key=dstbobkey --secret-key=dstbobsecret >/dev/null 2>&1
    helpers; stop_gw; start_gw; up ;;
  restart) stop_gw; start_gw; up ;;
  stop) stop_gw; pkill -f "$HERE/proxy.py"; pkill -f "$HERE/vault.py" ;;
  *) echo "usage: $0 gate|start|restart|stop" ;;
esac
