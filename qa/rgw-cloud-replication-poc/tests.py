#!/usr/bin/env python3
"""Checks for the cloud replication implementation.

Run ./setup.sh start first, then:
    python3 tests.py            all checks
    python3 tests.py t03 t12    only these

Needs CEPH_BUILD (and POC_BUILD, SRC_RUN if they differ), as setup.sh does; see README.md.

Source: gateway 8301. External S3: gateway 8101 (tiers COPY1) or the same
through proxy.py on 8106 (tiers COPYPX, COPYENC, COPYSLOW, COPYOWN), so the
proxy's log shows every request RGW sent. A lifecycle pass comes about every
10 seconds on this rig.
"""
import datetime, hashlib, json, os, socket, struct, subprocess, sys, time, urllib.request
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

CEPH_BUILD = os.environ["CEPH_BUILD"]                    # bin/, lib/ and the clusters' run directories
POC_BUILD = os.environ.get("POC_BUILD", CEPH_BUILD)      # the build of the POC branch
RUN = os.environ.get("SRC_RUN", CEPH_BUILD + "/run/c2")  # run directory of the source cluster
LOG = RUN + "/out/radosgw.8301.log"
ASOK = "/tmp/rgw-rig/radosgw.8301.asok"
HERE = os.path.dirname(os.path.abspath(__file__))
PROXY_LOG = HERE + "/proxy.log"
VAULT = "http://127.0.0.1:8502/v1/secret/data/rgw-cloud-replication/"
cfg = Config(signature_version="s3v4", s3={"addressing_style": "path"}, retries={"max_attempts": 1})

def client(port, access, secret):
    return boto3.client("s3", endpoint_url=f"http://localhost:{port}", aws_access_key_id=access,
                        aws_secret_access_key=secret, region_name="default", config=cfg)

ext = client(8301, "extaccesskey", "extsecretkey")        # bucket owner without a tenant
bob = client(8301, "bobaccesskey", "bobsecretkey")        # bucket owner in tenant t2
dst = client(8101, "tenantaccesskey", "tenantsecretkey")  # the tier's account at the external S3
dst_ext = client(8101, "dstextkey", "dstextsecret")       # extuser's own account there (step 2)
dst_bob = client(8101, "dstbobkey", "dstbobsecret")       # bob's own account there (step 2)

stamp = int(time.time())
results = []

def report(ok, name, detail):
    results.append((ok, name))
    print(("PASS  " if ok else "FAIL  ") + name + "\n      " + detail, flush=True)

def wait_for(fn, secs=120, step=1.0):
    end = time.time() + secs
    while time.time() < end:
        try:
            v = fn()
            if v:
                return v
        except ClientError:
            pass
        time.sleep(step)
    return None

def arn(tier, bucket=None):
    return "arn:aws:rgwreplication:::" + tier + ("/" + bucket if bucket else "")

def rule(tier, bucket=None, prefix="", **extra):
    r = {"ID": "copy", "Priority": 1, "Status": "Enabled", "Filter": {"Prefix": prefix},
         "DeleteMarkerReplication": {"Status": "Disabled"}, "Destination": {"Bucket": arn(tier, bucket)}}
    r.update(extra)
    return {"Role": "", "Rules": [r]}

def put_rule(c, b, tier, bucket=None, prefix="", **extra):
    return c.put_bucket_replication(Bucket=b, ReplicationConfiguration=rule(tier, bucket, prefix, **extra))

def refused(fn):
    """the error code and message of a call that must fail, or None if it passed"""
    try:
        fn()
    except ClientError as e:
        return str(e.response["Error"].get("Code", "?")) + ": " + str(e.response["Error"].get("Message") or "")
    return None

def dest_name(tier, bucket, tenant=""):
    return f"rgwx-default-{tier}-{tenant}-{bucket}".lower()

def status(c, b, k, **kw):
    return c.head_object(Bucket=b, Key=k, **kw).get("ReplicationStatus")

def has_rule(c, b):
    """GetBucketReplication answers without an error for a bucket with no rule; look at what it returns"""
    try:
        return bool(c.get_bucket_replication(Bucket=b).get("ReplicationConfiguration", {}).get("Rules"))
    except ClientError:
        return False

def body(c, b, k, **kw):
    return c.get_object(Bucket=b, Key=k, **kw)["Body"].read()

def admin(*args):
    env = dict(os.environ, LD_LIBRARY_PATH=POC_BUILD + "/lib:" + CEPH_BUILD + "/boost/lib:" + CEPH_BUILD + "/lib")
    p = subprocess.run([POC_BUILD + "/bin/radosgw-admin", "-c", RUN + "/ceph.conf"] + list(args),
                       capture_output=True, text=True, env=env)
    return p.returncode, p.stdout, p.stderr

def repl_status(b, tenant=None):
    args = ["bucket", "cloud-s3-replication", "status", "--bucket=" + (tenant + "/" + b if tenant else b)]
    rc, out, err = admin(*args)
    return json.loads(out) if rc == 0 else {"error": err.strip().splitlines()[-1] if err.strip() else rc}

def asok(cmd):
    s = socket.socket(socket.AF_UNIX)
    s.connect(ASOK)
    s.sendall(json.dumps(cmd).encode() + b"\0")
    n = struct.unpack(">I", s.recv(4))[0]
    data = b""
    while len(data) < n:
        data += s.recv(n - len(data))
    s.close()
    return data.decode()

def conf_set(var, val):
    return asok({"prefix": "config set", "var": var, "val": [str(val)]})

def proxy_lines(needle=None, method=None, since=0.0):
    out = []
    if not os.path.exists(PROXY_LOG):
        return out
    with open(PROXY_LOG) as f:
        for line in f:
            p = line.split()
            if len(p) < 5 or float(p[0]) < since:
                continue
            if method and p[1] != method:
                continue
            if needle and needle not in p[2]:
                continue
            out.append(p)
    return out

def vault_put(owner, tier, access, secret):
    req = urllib.request.Request(VAULT + owner + "/" + tier, method="POST",
                                 data=json.dumps({"data": {"access_key": access, "secret_key": secret}}).encode())
    urllib.request.urlopen(req).read()

def vault_del(owner, tier):
    urllib.request.urlopen(urllib.request.Request(VAULT + owner + "/" + tier, method="DELETE")).read()

def log_has(text, since_bytes=0):
    with open(LOG, errors="replace") as f:
        f.seek(since_bytes)
        return text in f.read()

def new_bucket(c, prefix, **kw):
    name = f"{prefix}-{stamp}"
    c.create_bucket(Bucket=name, **kw)
    return name

# ------------------------------------------------------------------ step 1

def t01():
    """a lifecycle Transition to a replication tier moves nothing"""
    b = new_bucket(ext, "t01")
    ext.put_object(Bucket=b, Key="a", Body=b"stay here")
    err = refused(lambda: ext.put_bucket_lifecycle_configuration(Bucket=b, LifecycleConfiguration={"Rules": [{
        "ID": "move", "Status": "Enabled", "Filter": {"Prefix": ""},
        "Transitions": [{"Days": 1, "StorageClass": "COPY1"}]}]}))
    time.sleep(35)
    still = body(ext, b, "a") == b"stay here"
    sc = ext.head_object(Bucket=b, Key="a").get("StorageClass", "STANDARD")
    made = refused(lambda: dst.head_bucket(Bucket=dest_name("COPY1", b)))
    report(still and sc == "STANDARD" and made is not None,
           "t01 a lifecycle Transition to a cloud-s3-replication tier moves nothing",
           f"rule stored: {err or 'accepted'}; after three passes the object is readable={still}, "
           f"storage class={sc}, destination bucket made={made is None}")

def t03():
    """the owner's API, and the basic copy"""
    b = new_bucket(ext, "t03")
    ext.put_object(Bucket=b, Key="before", Body=b"written before the rule")
    put_rule(ext, b, "COPY1")
    got = ext.get_bucket_replication(Bucket=b)["ReplicationConfiguration"]["Rules"][0]
    r = ext.put_object(Bucket=b, Key="after", Body=b"written after the rule")
    first = status(ext, b, "after")
    m0 = ext.head_object(Bucket=b, Key="after")["LastModified"]
    ok = wait_for(lambda: status(ext, b, "after") == "COMPLETED" and status(ext, b, "before") == "COMPLETED")
    d = dest_name("COPY1", b)
    same = ok and body(dst, d, "after") == b"written after the rule" and body(dst, d, "before") == b"written before the rule"
    here = body(ext, b, "after") == b"written after the rule"
    m1 = ext.head_object(Bucket=b, Key="after")["LastModified"]
    st = repl_status(b)
    report(bool(ok) and same and here and m0 == m1 and got["Destination"]["Bucket"] == arn("COPY1") and first == "PENDING",
           "t03 PutBucketReplication with a tier ARN; old and new objects are copied and stay",
           f"GetBucketReplication destination={got['Destination']['Bucket']}; status after PUT={first}; "
           f"both COMPLETED={bool(ok)}; copies in bucket {d} identical={same}; source readable={here}; "
           f"modification time unchanged={m0 == m1}; admin status: state={st.get('status', {}).get('state')} "
           f"scanned={st.get('status', {}).get('scanned')} pending={st.get('status', {}).get('pending')}")

def t04():
    """the prefix"""
    b = new_bucket(ext, "t04")
    put_rule(ext, b, "COPY1", prefix="in/")
    ext.put_object(Bucket=b, Key="in/a", Body=b"inside")
    ext.put_object(Bucket=b, Key="out/a", Body=b"outside")
    ok = wait_for(lambda: status(ext, b, "in/a") == "COMPLETED")
    time.sleep(12)
    out_status = status(ext, b, "out/a")
    out_copied = refused(lambda: dst.head_object(Bucket=dest_name("COPY1", b), Key="out/a")) is None
    report(bool(ok) and out_status is None and not out_copied, "t04 the rule's prefix is kept",
           f"inside the prefix COMPLETED={bool(ok)}; outside: status header={out_status}, copied={out_copied}")

def t05():
    """what the API refuses"""
    b = new_bucket(ext, "t05")
    cases = [
        ("a tier nobody added", lambda: put_rule(ext, b, "NOSUCHTIER")),
        ("a tier that moves objects (cloud-s3)", lambda: put_rule(ext, b, "CLOUDCOPY")),
        ("a URL in place of a tier", lambda: ext.put_bucket_replication(Bucket=b, ReplicationConfiguration={
            "Role": "", "Rules": [{"ID": "x", "Priority": 1, "Status": "Enabled", "Filter": {"Prefix": ""},
                                   "DeleteMarkerReplication": {"Status": "Disabled"},
                                   "Destination": {"Bucket": "arn:aws:rgwreplication:::http://169.254.169.254/x"}}]})),
        ("a bucket name on a tier that names the bucket itself", lambda: put_rule(ext, b, "COPY1", "mybucket")),
        ("DeleteMarkerReplication Enabled", lambda: put_rule(ext, b, "COPY1", DeleteMarkerReplication={"Status": "Enabled"})),
        ("a tag filter", lambda: put_rule(ext, b, "COPY1", Filter={"Tag": {"Key": "a", "Value": "b"}})),
        ("two rules", lambda: ext.put_bucket_replication(Bucket=b, ReplicationConfiguration={
            "Role": "", "Rules": rule("COPY1")["Rules"] + [dict(rule("COPY1", prefix="x/")["Rules"][0], ID="two", Priority=2)]})),
    ]
    out, all_refused = [], True
    for name, fn in cases:
        e = refused(fn)
        all_refused = all_refused and e is not None
        out.append(f"{name}: {e or 'ACCEPTED'}")
    stored = has_rule(ext, b)
    report(all_refused and not stored, "t05 rules the API refuses", "; ".join(out) + f"; anything stored={stored}")

def t07():
    """overwrite, and passes that have nothing to do"""
    b = new_bucket(ext, "t07")
    put_rule(ext, b, "COPYPX")
    ext.put_object(Bucket=b, Key="k", Body=b"one")
    ok1 = wait_for(lambda: status(ext, b, "k") == "COMPLETED")
    d = dest_name("COPYPX", b)
    t0 = time.time()
    time.sleep(35)
    idle_puts = len(proxy_lines(f"/{d}/k", "PUT", since=t0))
    idle_heads = len(proxy_lines(f"/{d}/k", "HEAD", since=t0))
    ext.put_object(Bucket=b, Key="k", Body=b"two, the newer one")
    after_overwrite = status(ext, b, "k")
    ok2 = wait_for(lambda: status(ext, b, "k") == "COMPLETED")
    new = ok2 and body(dst, d, "k") == b"two, the newer one"
    report(bool(ok1) and idle_puts == 0 and idle_heads == 0 and after_overwrite == "PENDING" and bool(new),
           "t07 a copied object is left alone; an overwritten one is copied again",
           f"requests for the key during 35 s (three passes) after COMPLETED: PUT={idle_puts} HEAD={idle_heads}; "
           f"status after the overwrite={after_overwrite}; then COMPLETED with the new bytes at the destination={bool(new)}")

def t09():
    """encrypted and large objects"""
    b = new_bucket(ext, "t09")
    put_rule(ext, b, "COPY1")
    big = os.urandom(1024 * 1024) * 40
    ext.put_object(Bucket=b, Key="kms-small", Body=b"secret text", ServerSideEncryption="aws:kms", SSEKMSKeyId="testkey-1")
    ext.put_object(Bucket=b, Key="plain-40m", Body=big)
    ext.put_object(Bucket=b, Key="kms-40m", Body=big, ServerSideEncryption="aws:kms", SSEKMSKeyId="testkey-1")
    keys = ["kms-small", "plain-40m", "kms-40m"]
    ok = wait_for(lambda: all(status(ext, b, k) == "COMPLETED" for k in keys), secs=240)
    d = dest_name("COPY1", b)
    md5 = hashlib.md5(big).hexdigest()
    same = ok and body(dst, d, "kms-small") == b"secret text" and \
        all(hashlib.md5(body(dst, d, k)).hexdigest() == md5 for k in ("plain-40m", "kms-40m"))
    enc = ext.head_object(Bucket=b, Key="kms-40m").get("ServerSideEncryption")
    report(bool(ok) and bool(same), "t09 SSE-KMS objects arrive readable; 40 MiB objects go in parts",
           f"all COMPLETED={bool(ok)}; copies equal the plaintext={bool(same)}; in Ceph the object is still {enc}")

def t10():
    """an object that cannot be copied"""
    b = new_bucket(ext, "t10")
    put_rule(ext, b, "COPY1")
    key = b"0123456789abcdef0123456789abcdef"
    ext.put_object(Bucket=b, Key="ssec", Body=b"only the client can read this",
                   SSECustomerAlgorithm="AES256", SSECustomerKey=key.decode())
    ext.put_object(Bucket=b, Key="plain", Body=b"plain")
    kw = dict(SSECustomerAlgorithm="AES256", SSECustomerKey=key.decode())
    ok = wait_for(lambda: status(ext, b, "ssec", **kw) == "FAILED" and status(ext, b, "plain") == "COMPLETED")
    time.sleep(12)
    st = repl_status(b).get("status", {})
    copied = refused(lambda: dst.head_object(Bucket=dest_name("COPY1", b), Key="ssec")) is None
    report(bool(ok) and not copied and st.get("failed") == 1 and st.get("state") == "active",
           "t10 an SSE-C object is marked FAILED and does not stop the others",
           f"SSE-C object FAILED and plain object COMPLETED={bool(ok)}; SSE-C object at the destination={copied}; "
           f"admin status: failed={st.get('failed')} pending={st.get('pending')} state={st.get('state')}; "
           f"reason in the gateway log={log_has('SSE-C: only the client has the key')}")

def t11():
    """an object under object lock"""
    b = f"t11-{stamp}"
    ext.create_bucket(Bucket=b, ObjectLockEnabledForBucket=True)
    put_rule(ext, b, "COPY1")
    until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    v = ext.put_object(Bucket=b, Key="locked", Body=b"under retention",
                       ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=until)["VersionId"]
    ok = wait_for(lambda: status(ext, b, "locked", VersionId=v) == "COMPLETED")
    d = dest_name("COPY1", b)
    same = ok and body(dst, d, "locked") == b"under retention"
    report(bool(ok) and bool(same), "t11 an object under retention is copied",
           f"COMPLETED={bool(ok)}; copy identical={bool(same)}")

def t12():
    """a versioned bucket"""
    b = new_bucket(ext, "t12")
    ext.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})
    old = [ext.put_object(Bucket=b, Key="k", Body=f"old version {i}".encode())["VersionId"] for i in (1, 2, 3)]
    put_rule(ext, b, "COPY1")
    new = [ext.put_object(Bucket=b, Key="k", Body=f"new version {i}".encode())["VersionId"] for i in (4, 5)]
    vids = old + new
    ok = wait_for(lambda: all(status(ext, b, "k", VersionId=v) == "COMPLETED" for v in vids))
    d = dest_name("COPY1", b)
    dv = dst.list_object_versions(Bucket=d, Prefix="k").get("Versions", []) if ok else []
    dv.reverse()             # a listing gives the newest version first
    arrived = [body(dst, d, "k", VersionId=v["VersionId"]).decode() for v in dv]
    want = [f"old version {i}" for i in (1, 2, 3)] + [f"new version {i}" for i in (4, 5)]
    newest_last = bool(dv) and dv[-1]["IsLatest"] and body(dst, d, "k") == b"new version 5"
    src_ids = [dst.head_object(Bucket=d, Key="k", VersionId=v["VersionId"])["Metadata"].get("rgwx-source-version-id") for v in dv]
    dver = dst.get_bucket_versioning(Bucket=d).get("Status") if ok else None
    ext.delete_object(Bucket=b, Key="k")
    time.sleep(25)
    gone = refused(lambda: ext.head_object(Bucket=b, Key="k")) is not None
    after = dst.list_object_versions(Bucket=d, Prefix="k")
    kept = len(after.get("Versions", [])) == 5 and not after.get("DeleteMarkers") and body(dst, d, "k") == b"new version 5"
    report(bool(ok) and arrived == want and newest_last and src_ids == vids and dver == "Enabled" and gone and kept,
           "t12 every version is copied as a version; a delete does not touch the copies",
           f"all five COMPLETED={bool(ok)}; destination bucket versioning={dver}; versions there, oldest first={arrived}; "
           f"the newest is current={newest_last}; each carries its source version id, in order={src_ids == vids}; "
           f"after a delete at the source: source answers 404={gone}, destination still has five versions and no delete marker={kept}")

def t14():
    """two tenants, one bucket name"""
    name = f"t14-{stamp}"
    ext.create_bucket(Bucket=name)
    bob.create_bucket(Bucket=name)
    put_rule(ext, name, "COPY1")
    put_rule(bob, name, "COPY1")
    ext.put_object(Bucket=name, Key="who", Body=b"from the user without a tenant")
    bob.put_object(Bucket=name, Key="who", Body=b"from bob in tenant t2")
    ok = wait_for(lambda: status(ext, name, "who") == "COMPLETED" and status(bob, name, "who") == "COMPLETED")
    d1, d2 = dest_name("COPY1", name), dest_name("COPY1", name, "t2")
    apart = ok and body(dst, d1, "who") == b"from the user without a tenant" and body(dst, d2, "who") == b"from bob in tenant t2"
    report(bool(ok) and bool(apart), "t14 two tenants with a bucket of the same name get a destination bucket each",
           f"both COMPLETED={bool(ok)}; {d1} and {d2} each hold their own object={bool(apart)}")

def t16():
    """another destination, and send everything again"""
    b = new_bucket(ext, "t16")
    put_rule(ext, b, "COPY1")
    for i in range(3):
        ext.put_object(Bucket=b, Key=f"o{i}", Body=f"object {i}".encode())
    keys = [f"o{i}" for i in range(3)]
    ok1 = wait_for(lambda: all(status(ext, b, k) == "COMPLETED" for k in keys))
    g1 = repl_status(b)["rule"]["generation"]
    put_rule(ext, b, "COPYPX")
    after_change = [status(ext, b, k) for k in keys]
    g2 = repl_status(b)["rule"]["generation"]
    ok2 = wait_for(lambda: all(status(ext, b, k) == "COMPLETED" for k in keys))
    d2 = dest_name("COPYPX", b)
    there = ok2 and all(body(dst, d2, k) == f"object {i}".encode() for i, k in enumerate(keys))
    # the copy is lost at the external S3
    dst.delete_object(Bucket=d2, Key="o1")
    time.sleep(25)
    unnoticed = status(ext, b, "o1") == "COMPLETED" and refused(lambda: dst.head_object(Bucket=d2, Key="o1")) is not None
    t0 = time.time()
    rc, out, err = admin("bucket", "cloud-s3-replication", "resync", "--bucket=" + b)
    g3 = json.loads(out)["rule"]["generation"] if rc == 0 else None
    after_resync = [status(ext, b, k) for k in keys]
    ok3 = wait_for(lambda: all(status(ext, b, k) == "COMPLETED" for k in keys))
    back = ok3 and body(dst, d2, "o1") == b"object 1"
    puts = sorted(p[2].rsplit("/", 1)[1] for p in proxy_lines(f"/{d2}/", "PUT", since=t0))
    report(bool(ok1) and after_change == ["PENDING"] * 3 and bool(there) and unnoticed and after_resync == ["PENDING"] * 3 and bool(back)
           and g1 < g2 < g3 and puts == ["o1"],
           "t16 a changed destination, or 'send everything again', makes every object count as not copied",
           f"rule number {g1} -> {g2} when the tier changed: statuses {after_change}, then all at the new tier={bool(there)}; "
           f"copy of o1 deleted at the external S3: not noticed by itself={unnoticed}; after resync (rule number {g3}) "
           f"statuses {after_resync}, o1 is back={bool(back)}; uploads after the resync={puts} (the others were found there by a HEAD)")

def t18():
    """a destination that throttles"""
    b = new_bucket(ext, "t18")
    put_rule(ext, b, "COPYPX")
    d = dest_name("COPYPX", b)
    ext.put_object(Bucket=b, Key="first", Body=b"x")
    wait_for(lambda: status(ext, b, "first") == "COMPLETED")   # the destination bucket exists now
    open(HERE + "/.throttle", "w").close()
    t0 = time.time()
    keys = [f"o{i:02d}" for i in range(40)]
    for k in keys:
        ext.put_object(Bucket=b, Key=k, Body=b"y" * 100)
    paused = wait_for(lambda: repl_status(b)["status"]["state"] == "paused" and repl_status(b)["status"], secs=90)
    time.sleep(25)
    tries = proxy_lines(f"/{d}/o", "PUT", since=t0)
    span = []
    cur = None
    for p in tries:                      # group the 503s into bursts, one burst per pass
        t = float(p[0])
        if cur is None or t - cur[1] > 4:
            cur = [t, t, 0]; span.append(cur)
        cur[1] = t; cur[2] += 1
    during = [status(ext, b, k) for k in keys]
    os.remove(HERE + "/.throttle")
    ok = wait_for(lambda: all(status(ext, b, k) == "COMPLETED" for k in keys), secs=120)
    st = wait_for(lambda: repl_status(b)["status"]["state"] == "active" and repl_status(b)["status"], secs=60) or {}
    bursts = [f"{n} PUTs in {e - s:.1f}s" for s, e, n in span]
    report(bool(paused) and set(during) == {"PENDING"} and bool(ok) and st.get("state") == "active"
           and all(n <= 150 and e - s < 20 for s, e, n in span),
           "t18 a throttling destination: the pass leaves the bucket early and comes back",
           f"bucket state while throttled={paused and paused.get('state')} ({paused and paused.get('reason')}); "
           f"objects meanwhile={sorted(set(during))}, none FAILED; upload tries per pass: {bursts}; "
           f"after the throttle was lifted all COMPLETED={bool(ok)}, state={st.get('state')}")

def t19():
    """the admin's ceiling"""
    b = new_bucket(ext, "t19")
    put_rule(ext, b, "COPYSLOW")
    d = dest_name("COPYSLOW", b)
    keys = [f"o{i:02d}" for i in range(25)]
    t0 = time.time()
    for k in keys:
        ext.put_object(Bucket=b, Key=k, Body=b"z" * 100)
    put_secs = time.time() - t0
    ok = wait_for(lambda: all(status(ext, b, k) == "COMPLETED" for k in keys), secs=180)
    puts = [float(p[0]) for p in proxy_lines(f"/{d}/o", "PUT", since=t0) if p[3] == "200"]
    spans = []
    for t in sorted(puts):
        if not spans or t - spans[-1][-1] > 3:
            spans.append([])
        spans[-1].append(t)
    rates = [(len(s) - 1) / (s[-1] - s[0]) for s in spans if len(s) > 3]
    report(bool(ok) and bool(rates) and max(rates) <= 6.0,
           "t19 the ceiling of a tier (5 object copies a second) is kept",
           f"25 PUTs to Ceph took {put_secs:.2f}s; all COMPLETED={bool(ok)}; uploads per second inside each pass: "
           f"{[round(r, 1) for r in rates]}")

def t20():
    """the state is written only if the object is still the one that was sent"""
    b = new_bucket(ext, "t20")
    put_rule(ext, b, "COPYPX")
    d = dest_name("COPYPX", b)
    ext.put_object(Bucket=b, Key="warm", Body=b"w")
    wait_for(lambda: status(ext, b, "warm") == "COMPLETED")
    conf_set("rgw_cloud_replication_inject_mark_delay_ms", 6000)
    try:
        t0 = time.time()
        ext.put_object(Bucket=b, Key="race", Body=b"first write")
        sent = wait_for(lambda: [p for p in proxy_lines(f"/{d}/race", "PUT", since=t0) if p[3] == "200"], secs=60, step=0.2)
        ext.put_object(Bucket=b, Key="race", Body=b"second write, during the upload of the first")
        right_after = status(ext, b, "race")
    finally:
        conf_set("rgw_cloud_replication_inject_mark_delay_ms", 0)
    ok = wait_for(lambda: status(ext, b, "race") == "COMPLETED", secs=90)
    at_dest = body(dst, d, "race")
    puts = len([p for p in proxy_lines(f"/{d}/race", "PUT", since=t0) if p[3] == "200"])
    report(bool(sent) and right_after == "PENDING" and bool(ok) and at_dest.startswith(b"second write") and puts >= 2,
           "t20 an overwrite between upload and state write does not mark the new object by mistake",
           f"first write uploaded={bool(sent)}; overwritten before its state was written: status={right_after}; "
           f"then COMPLETED={bool(ok)} with the second write at the destination={at_dest.startswith(b'second write')}; "
           f"uploads of the key={puts}")

def t21():
    """a pass that runs out of time goes on where it stopped"""
    b = new_bucket(ext, "t21")
    keys = [f"o{i:03d}" for i in range(60)]
    for k in keys:
        ext.put_object(Bucket=b, Key=k, Body=b"p" * 100)
    conf_set("rgw_cloud_replication_max_pass_secs", 2)
    conf_set("rgw_cloud_replication_queue", "false")
    t0 = time.time()
    try:
        put_rule(ext, b, "COPYSLOW")
        d = dest_name("COPYSLOW", b)
        markers = []
        def all_done():
            s = repl_status(b)["status"]
            if s["in_progress"] and (not markers or markers[-1] != s["marker"]):
                markers.append(s["marker"])
            return all(status(ext, b, k) == "COMPLETED" for k in keys)
        ok = wait_for(all_done, secs=240, step=1.5)
    finally:
        conf_set("rgw_cloud_replication_max_pass_secs", 0)
        conf_set("rgw_cloud_replication_queue", "true")
    puts = [p[2].rsplit("/", 1)[1] for p in proxy_lines(f"/{d}/o", "PUT", since=t0) if p[3] == "200"]
    report(bool(ok) and len(markers) >= 2 and markers == sorted(markers) and sorted(puts) == keys,
           "t21 a pass that runs out of time saves its position and the next one goes on from there",
           f"60 objects at 5 a second with 2 s per pass: saved positions seen={markers}; all COMPLETED={bool(ok)}; "
           f"uploads={len(puts)}, each object once={sorted(puts) == keys}")

def t23():
    """lifecycle and replication on one bucket; switching off"""
    b = new_bucket(ext, "t23")
    put_rule(ext, b, "COPY1")
    ext.put_bucket_lifecycle_configuration(Bucket=b, LifecycleConfiguration={"Rules": [{
        "ID": "expire-tmp", "Status": "Enabled", "Filter": {"Prefix": "tmp/"}, "Expiration": {"Days": 1}}]})
    ext.put_object(Bucket=b, Key="tmp/x", Body=b"short lived")
    ext.put_object(Bucket=b, Key="keep/x", Body=b"long lived")
    d = dest_name("COPY1", b)
    copied = wait_for(lambda: status(ext, b, "keep/x") == "COMPLETED")
    expired = wait_for(lambda: refused(lambda: ext.head_object(Bucket=b, Key="tmp/x")) is not None, secs=90)
    tmp_copy = refused(lambda: dst.head_object(Bucket=d, Key="tmp/x")) is None
    ext.delete_bucket_lifecycle(Bucket=b)
    ext.put_object(Bucket=b, Key="keep/y", Body=b"after the lifecycle rule was removed")
    still = wait_for(lambda: status(ext, b, "keep/y") == "COMPLETED", secs=90)
    ext.delete_bucket_replication(Bucket=b)
    gone = not has_rule(ext, b)
    ext.put_object(Bucket=b, Key="keep/z", Body=b"after the replication rule was removed")
    time.sleep(25)
    z_status = status(ext, b, "keep/z")
    z_copied = refused(lambda: dst.head_object(Bucket=d, Key="keep/z")) is None
    kept = body(dst, d, "keep/x") == b"long lived"
    rc, out, _ = admin("lc", "list")
    on_list = b in out
    report(bool(copied) and bool(expired) and bool(still) and gone and z_status is None and not z_copied and kept and not on_list,
           "t23 replication and lifecycle on one bucket; each can be removed without the other",
           f"copied={bool(copied)}; lifecycle expired tmp/x={bool(expired)} (its copy at the destination={tmp_copy}); "
           f"after DeleteBucketLifecycle a new object is still copied={bool(still)}; after DeleteBucketReplication: "
           f"rule gone={gone}; new object status={z_status}, copied={z_copied}; earlier copies kept={kept}; "
           f"bucket still on lifecycle's list={on_list}")

def t24():
    """the tier asks the destination to encrypt"""
    b = new_bucket(ext, "t24")
    put_rule(ext, b, "COPYENC")
    d = dest_name("COPYENC", b)
    t0 = time.time()
    ext.put_object(Bucket=b, Key="k", Body=b"to be encrypted there")
    seen = wait_for(lambda: proxy_lines(f"/{d}/k", "PUT", since=t0), secs=60)
    time.sleep(3)
    line = seen[0] if seen else None
    st = status(ext, b, "k")
    enc_there = None
    if refused(lambda: dst.head_object(Bucket=d, Key="k")) is None:
        enc_there = dst.head_object(Bucket=d, Key="k").get("ServerSideEncryption")
    ok = bool(line) and line[4] == "sse=AES256" and ((line[3] == "200" and enc_there == "AES256") or (line[3] != "200" and st == "PENDING"))
    report(ok, "t24 every upload asks the destination to encrypt, unless the admin switched that off",
           f"upload request: {line[1] if line else None} answered {line[3] if line else None} with {line[4] if line else None}; "
           f"object status={st}; encryption of the copy at the destination={enc_there} "
           f"(this rig's external S3 answers InvalidArgument to any upload that asks for SSE-S3, also a direct one, so nothing is stored there)")

def t25():
    """numbers for monitoring"""
    b = new_bucket(ext, "t25")
    put_rule(ext, b, "COPY1")
    for i in range(5):
        ext.put_object(Bucket=b, Key=f"o{i}", Body=b"n" * 1000)
    ok = wait_for(lambda: all(status(ext, b, f"o{i}") == "COMPLETED" for i in range(5)))
    time.sleep(12)
    dump = json.loads(asok({"prefix": "counter dump"}))
    mine = [c for c in dump.get("rgw_lc_per_bucket", []) if c.get("labels", {}).get("bucket") == b]
    c = mine[0]["counters"] if mine else {}
    report(bool(ok) and c.get("cloud_replication_objects") == 5 and c.get("cloud_replication_bytes") == 5000,
           "t25 objects and bytes copied are counted per bucket",
           f"per-bucket lifecycle counters for {b}: " + ", ".join(f"{k}={v}" for k, v in sorted(c.items()) if k.startswith("cloud")))

def t26():
    """a bucket owned by an account"""
    rc, out, err = admin("account", "create", "--account-name=acct-" + str(stamp))
    acct = json.loads(out)["id"] if rc == 0 else None
    rc2, out2, err2 = admin("user", "create", "--uid=acctroot-" + str(stamp), "--display-name=root", "--account-id=" + str(acct),
                            "--account-root", "--access-key=acctkey" + str(stamp), "--secret-key=acctsecret")
    c = client(8301, "acctkey" + str(stamp), "acctsecret")
    b = new_bucket(c, "t26")
    e = refused(lambda: put_rule(c, b, "COPY1"))
    c.put_object(Bucket=b, Key="a", Body=b"from an account")
    ok = wait_for(lambda: status(c, b, "a") == "COMPLETED")
    same = ok and body(dst, dest_name("COPY1", b), "a") == b"from an account"
    report(acct is not None and rc2 == 0 and e is None and bool(ok) and bool(same),
           "t26 a bucket that is owned by an account takes a rule and is copied",
           f"account {acct}; PutBucketReplication: {e or 'accepted'}; COMPLETED={bool(ok)}; copy identical={bool(same)}")

def t27():
    """an upload that arrives changed"""
    b = new_bucket(ext, "t27")
    put_rule(ext, b, "COPYPX")
    d = dest_name("COPYPX", b)
    ext.put_object(Bucket=b, Key="warm", Body=b"w")
    wait_for(lambda: status(ext, b, "warm") == "COMPLETED")
    open(HERE + "/.corrupt", "w").close()
    log_pos = os.path.getsize(LOG)
    try:
        t0 = time.time()
        ext.put_object(Bucket=b, Key="k", Body=b"the bytes as they were written")
        arrived = wait_for(lambda: [p for p in proxy_lines(f"/{d}/k", "PUT", since=t0)], secs=60, step=0.3)
        time.sleep(15)
        during = status(ext, b, "k")
        answers = sorted(set(p[3] for p in proxy_lines(f"/{d}/k", "PUT", since=t0)))
    finally:
        os.remove(HERE + "/.corrupt")
    noticed = log_has("the destination answered ETag", log_pos)
    ok = wait_for(lambda: status(ext, b, "k") == "COMPLETED", secs=90)
    same = ok and body(dst, d, "k") == b"the bytes as they were written"
    report(bool(arrived) and during == "PENDING" and bool(ok) and bool(same),
           "t27 an upload that the destination stored changed is not marked COMPLETED",
           f"the proxy changed one byte of the upload; the destination answered {answers}; object status meanwhile={during}; "
           f"ETag difference in the gateway log={noticed}; after the proxy stopped changing bytes: COMPLETED={bool(ok)}, "
           f"copy identical={bool(same)}")

def t28():
    """the multisite form of the call on a cluster without a sync policy"""
    b = new_bucket(ext, "t28")
    e = refused(lambda: ext.put_bucket_replication(Bucket=b, ReplicationConfiguration={
        "Role": "", "Rules": [{"ID": "x", "Priority": 1, "Status": "Enabled", "Filter": {"Prefix": ""},
                               "DeleteMarkerReplication": {"Status": "Disabled"},
                               "Destination": {"Bucket": "arn:aws:s3:::some-other-bucket"}}]}))
    report(e is not None and ("MethodNotAllowed" in e or e.startswith("405")), "t28 a rule to another bucket (the multisite form) is answered as before",
           f"this cluster has no zonegroup sync policy: {e or 'ACCEPTED'}")

def t29():
    """with several zones only one copies"""
    b = new_bucket(ext, "t29")
    e = refused(lambda: put_rule(ext, b, "COPYELSE"))     # this tier names another zone as the one that copies
    ext.put_object(Bucket=b, Key="a", Body=b"not ours to copy")
    time.sleep(30)
    st = status(ext, b, "a")
    made = refused(lambda: dst.head_bucket(Bucket=dest_name("COPYELSE", b))) is None
    report(e is None and st is None and not made,
           "t29 a zone that is not the tier's copy zone does not copy and claims nothing",
           f"tier COPYELSE has copy_zone=some-other-zone; rule: {e or 'accepted'}; after three passes: status header={st}, "
           f"destination bucket made={made}")

def t32():
    """never put an older write over a newer one"""
    b = new_bucket(ext, "t32")
    put_rule(ext, b, "COPYPX")
    d = dest_name("COPYPX", b)
    ext.put_object(Bucket=b, Key="warm", Body=b"w")
    wait_for(lambda: status(ext, b, "warm") == "COMPLETED")
    # as if a zone that is ahead had already sent a later write of this key
    dst.put_object(Bucket=d, Key="k", Body=b"a later write, sent by a zone that is ahead",
                   Metadata={"rgwx-source-mtime": "9999999999.000000000"})
    t0 = time.time()
    ext.put_object(Bucket=b, Key="k", Body=b"an older write")
    time.sleep(25)
    puts = len(proxy_lines(f"/{d}/k", "PUT", since=t0))
    heads = len(proxy_lines(f"/{d}/k", "HEAD", since=t0))
    kept = body(dst, d, "k") == b"a later write, sent by a zone that is ahead"
    st = status(ext, b, "k")
    report(puts == 0 and heads >= 1 and kept and st == "PENDING",
           "t32 an object that is older than its copy at the destination is not uploaded over it",
           f"the destination holds a copy marked as a later write; RGW looked {heads} times (HEAD) and uploaded {puts} times; "
           f"the copy is untouched={kept}; the object here says {st}")

def t33():
    """removing the bucket"""
    b = new_bucket(ext, "t33")
    put_rule(ext, b, "COPY1")
    ext.put_object(Bucket=b, Key="a", Body=b"a")
    ok = wait_for(lambda: status(ext, b, "a") == "COMPLETED")
    time.sleep(12)
    rc, out, _ = admin("bucket", "stats", "--bucket=" + b)
    bid = json.loads(out)["id"] if rc == 0 else "?"
    env = dict(os.environ, LD_LIBRARY_PATH=CEPH_BUILD + "/lib")
    def status_obj():
        p = subprocess.run([CEPH_BUILD + "/bin/rados", "-c", RUN + "/ceph.conf", "-p", "default.rgw.log", "stat",
                            "cloud_replication.status." + bid], capture_output=True, text=True, env=env)
        return p.returncode == 0
    had = status_obj()
    ext.delete_object(Bucket=b, Key="a")
    ext.delete_bucket(Bucket=b)
    rc, out, _ = admin("lc", "list")
    report(bool(ok) and had and not status_obj() and b not in out,
           "t33 a deleted bucket leaves nothing behind in the zone",
           f"status object before={had}, after={status_obj()}; on lifecycle's list after={b in out}; "
           f"the copy at the external S3 is still there={refused(lambda: dst.head_object(Bucket=dest_name('COPY1', b), Key='a')) is None}")

# ------------------------------------------------------------------ step 2

def t30():
    """the owner's own bucket and key"""
    b = new_bucket(ext, "t30")
    own = f"own-ext-{stamp}"
    other = f"own-bob-{stamp}"
    dst_bob.create_bucket(Bucket=other)
    try:
        vault_del("extuser", "COPYOWN")
    except Exception:
        pass
    time.sleep(4)
    out = []
    e = refused(lambda: put_rule(ext, b, "COPYOWN", own)); out.append(f"no key stored: {e or 'ACCEPTED'}"); bad = e is None
    vault_put("extuser", "COPYOWN", "dstextkey", "dstextsecret")
    e = refused(lambda: put_rule(ext, b, "COPYOWN", own)); out.append(f"key stored, bucket missing: {e or 'ACCEPTED'}"); bad |= e is None
    e = refused(lambda: put_rule(ext, b, "COPYOWN", other)); out.append(f"another owner's bucket: {e or 'ACCEPTED'}"); bad |= e is None
    e = refused(lambda: put_rule(ext, b, "COPYOWN")); out.append(f"no bucket named: {e or 'ACCEPTED'}"); bad |= e is None
    dst_ext.create_bucket(Bucket=own)
    ext.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})
    e = refused(lambda: put_rule(ext, b, "COPYOWN", own)); out.append(f"source versioned, destination not: {e or 'ACCEPTED'}"); bad |= e is None
    dst_ext.put_bucket_versioning(Bucket=own, VersioningConfiguration={"Status": "Enabled"})
    log_pos = os.path.getsize(LOG)
    e = refused(lambda: put_rule(ext, b, "COPYOWN", own)); out.append(f"all in place: {e or 'accepted'}"); bad |= e is not None
    v = ext.put_object(Bucket=b, Key="mine", Body=b"my data in my bucket")["VersionId"]
    ok = wait_for(lambda: status(ext, b, "mine", VersionId=v) == "COMPLETED")
    mine = ok and body(dst_ext, own, "mine") == b"my data in my bucket"
    owner = dst_ext.get_object_acl(Bucket=own, Key="mine")["Owner"]["ID"] if ok else None
    admin_can = refused(lambda: dst.get_object(Bucket=own, Key="mine")) is None
    conf = json.dumps(ext.get_bucket_replication(Bucket=b), default=str)
    leaked = "dstextsecret" in conf or log_has("dstextsecret", log_pos)
    report(not bad and bool(ok) and bool(mine) and owner == "dst-ext" and not admin_can and not leaked,
           "t30 step 2: the copy goes into the owner's own bucket with the owner's own key",
           "; ".join(out) + f"; object COMPLETED={bool(ok)} and in the owner's bucket={bool(mine)}, owned there by {owner}; "
           f"the tier's admin account can read it={admin_can}; the secret appears in GetBucketReplication or the gateway log={leaked}")

def t31():
    """the key is lost, or wrong"""
    b = new_bucket(bob, "t31")
    own = f"own-bob2-{stamp}"
    dst_bob.create_bucket(Bucket=own)
    vault_put("t2$bob", "COPYOWN", "dstbobkey", "dstbobsecret")
    time.sleep(4)
    put_rule(bob, b, "COPYOWN", own)
    bob.put_object(Bucket=b, Key="a", Body=b"a")
    ok0 = wait_for(lambda: status(bob, b, "a") == "COMPLETED")
    vault_del("t2$bob", "COPYOWN")
    time.sleep(4)
    t0 = time.time()
    bob.put_object(Bucket=b, Key="b", Body=b"b")
    put_secs = time.time() - t0
    lost = wait_for(lambda: repl_status(b, "t2")["status"]["state"] == "paused" and repl_status(b, "t2")["status"], secs=60)
    b_status = status(bob, b, "b")
    vault_put("t2$bob", "COPYOWN", "dstbobkey", "not-the-secret")
    wrong = wait_for(lambda: "refuses the key" in repl_status(b, "t2")["status"]["reason"] and repl_status(b, "t2")["status"], secs=60)
    vault_put("t2$bob", "COPYOWN", "dstbobkey", "dstbobsecret")
    ok = wait_for(lambda: status(bob, b, "b") == "COMPLETED", secs=90)
    st = wait_for(lambda: repl_status(b, "t2")["status"]["state"] == "active" and repl_status(b, "t2")["status"], secs=60) or {}
    report(bool(ok0) and bool(lost) and b_status == "PENDING" and bool(wrong) and bool(ok) and st.get("state") == "active",
           "t31 step 2: a key that is gone or wrong pauses the bucket; a working key lets it go on",
           f"key deleted from the secret store: the PUT to Ceph still took {put_secs:.2f}s, bucket state="
           f"{lost and lost.get('state')} ({lost and lost.get('reason')}), object={b_status}; wrong secret stored: "
           f"({wrong and wrong.get('reason')}); right key stored again: COMPLETED={bool(ok)}, state={st.get('state')}")

# ------------------------------------------------------------------ step 3

def restart(lc_interval):
    env = dict(os.environ, LC_INTERVAL=str(lc_interval))
    subprocess.run([HERE + "/setup.sh", "restart"], env=env, capture_output=True)

def t40():
    """the queue: a copy seconds after the write, with no lifecycle pass"""
    restart(3600)          # a lifecycle "day" of an hour: no pass comes during this check
    try:
        b = new_bucket(ext, "t40")
        put_rule(ext, b, "COPYPX")
        d = dest_name("COPYPX", b)
        t0 = time.time()
        ext.put_object(Bucket=b, Key="one", Body=b"first object")
        one = wait_for(lambda: status(ext, b, "one") == "COMPLETED", secs=30, step=0.1)
        one_secs = time.time() - t0
        keys = [f"o{i:03d}" for i in range(200)]
        t1 = time.time()
        for k in keys:
            ext.put_object(Bucket=b, Key=k, Body=k.encode() * 50)
        put_secs = time.time() - t1
        many = wait_for(lambda: all(status(ext, b, k) == "COMPLETED" for k in keys), secs=120, step=0.5)
        many_secs = time.time() - t1 - put_secs
        same = many and all(body(dst, d, k) == k.encode() * 50 for k in keys[::20])
        # one key overwritten many times in a row
        for i in range(20):
            ext.put_object(Bucket=b, Key="hot", Body=f"write {i}".encode())
        hot = wait_for(lambda: status(ext, b, "hot") == "COMPLETED" and body(dst, d, "hot") == b"write 19", secs=60, step=0.5)
        # versions written one after another
        vb = new_bucket(ext, "t40v")
        ext.put_bucket_versioning(Bucket=vb, VersioningConfiguration={"Status": "Enabled"})
        put_rule(ext, vb, "COPYPX")
        vids = [ext.put_object(Bucket=vb, Key="k", Body=f"version {i}".encode())["VersionId"] for i in range(1, 6)]
        vok = wait_for(lambda: all(status(ext, vb, "k", VersionId=v) == "COMPLETED" for v in vids), secs=60, step=0.5)
        vd = dest_name("COPYPX", vb)
        dv = list(reversed(dst.list_object_versions(Bucket=vd, Prefix="k").get("Versions", []))) if vok else []
        src_ids = [dst.head_object(Bucket=vd, Key="k", VersionId=v["VersionId"])["Metadata"].get("rgwx-source-version-id") for v in dv]
        current = vok and body(dst, vd, "k") == b"version 5"
        # what the queue misses, the pass picks up
        conf_set("rgw_cloud_replication_queue", "false")
        ext.put_object(Bucket=b, Key="missed", Body=b"written while the queue was off")
        conf_set("rgw_cloud_replication_queue", "true")
        time.sleep(8)
        missed_status = status(ext, b, "missed")
    finally:
        restart(10)
    picked = wait_for(lambda: status(ext, b, "missed") == "COMPLETED", secs=90)
    report(bool(one) and one_secs < 5 and bool(many) and bool(same) and bool(hot) and bool(vok) and current
           and src_ids == vids and missed_status == "PENDING" and bool(picked),
           "t40 step 3: the queue copies a new object within seconds; the pass picks up what the queue missed",
           f"no lifecycle pass during this check. one object: COMPLETED {one_secs:.1f}s after its PUT; 200 objects: PUTs took "
           f"{put_secs:.1f}s, all COMPLETED {max(many_secs, 0):.1f}s after the last PUT, samples identical={bool(same)}; "
           f"one key written 20 times: the last write is at the destination={bool(hot)}; 5 versions written in a row: all "
           f"COMPLETED={bool(vok)}, {len(dv)} versions at the destination, the newest is current={bool(current)}, "
           f"arrival order equals write order={src_ids == vids}; an object written with the queue off stays {missed_status} "
           f"until a pass comes, then COMPLETED={bool(picked)}")

def t41():
    """the queue and a destination in trouble"""
    restart(3600)
    try:
        bad = new_bucket(ext, "t41bad")
        good = new_bucket(ext, "t41good")
        put_rule(ext, bad, "COPYPX")
        put_rule(ext, good, "COPY1")
        ext.put_object(Bucket=bad, Key="warm", Body=b"w")
        wait_for(lambda: status(ext, bad, "warm") == "COMPLETED", secs=30, step=0.2)
        open(HERE + "/.throttle", "w").close()
        t0 = time.time()
        for i in range(100):
            ext.put_object(Bucket=bad, Key=f"b{i:03d}", Body=b"x" * 100)
        bad_put = time.time() - t0
        t1 = time.time()
        for i in range(20):
            ext.put_object(Bucket=good, Key=f"g{i:02d}", Body=b"y" * 100)
        good_ok = wait_for(lambda: all(status(ext, good, f"g{i:02d}") == "COMPLETED" for i in range(20)), secs=60, step=0.3)
        good_secs = time.time() - t1
        time.sleep(5)
        tries = len(proxy_lines(f"/{dest_name('COPYPX', bad)}/b", "PUT", since=t0))
        bad_status = sorted(set(status(ext, bad, f"b{i:03d}") for i in range(100)))
    finally:
        if os.path.exists(HERE + "/.throttle"):
            os.remove(HERE + "/.throttle")
        restart(10)
    later = wait_for(lambda: all(status(ext, bad, f"b{i:03d}") == "COMPLETED" for i in range(100)), secs=120)
    report(bool(good_ok) and good_secs < 20 and bad_status == ["PENDING"] and tries < 100 and bool(later),
           "t41 step 3: a bucket whose destination throttles does not hold up another bucket's queue entries",
           f"100 PUTs to the bucket with the throttling destination took {bad_put:.1f}s; upload tries for them={tries} "
           f"(entries are dropped while the destination fails), statuses={bad_status}; 20 objects of another bucket: all "
           f"COMPLETED {good_secs:.1f}s after the first PUT={bool(good_ok)}; after the throttle was lifted the pass copied "
           f"the 100={bool(later)}")

def t42():
    """what a rule costs a write"""
    data = os.urandom(4096)
    def run(c_bucket, tag):
        t = time.time()
        for i in range(500):
            ext.put_object(Bucket=c_bucket, Key=f"{tag}{i:04d}", Body=data)
        return round(time.time() - t, 2)
    plain = new_bucket(ext, "t42plain")
    ruled = new_bucket(ext, "t42rule")
    put_rule(ext, ruled, "COPY1")
    restart(3600)                    # no lifecycle pass during this check
    try:
        # 1. entries are queued, but nothing is copied: the worker is sent to sleep for ten minutes
        conf_set("rgw_cloud_replication_queue_interval_ms", 600000)
        time.sleep(3)
        a, b = [], []
        for rnd in range(3):
            a.append(run(plain, f"a{rnd}-"))
            b.append(run(ruled, f"b{rnd}-"))
        asleep = status(ext, ruled, "b0-0000")
        # 2. a fresh gateway: the worker is awake and copies while the writes go on
        restart(3600)
        backlog = wait_for(lambda: status(ext, ruled, "b2-0499") == "COMPLETED" and status(ext, ruled, "b0-0000") == "COMPLETED", secs=180)
        a2, c = [], []
        for rnd in range(3):
            a2.append(run(plain, f"d{rnd}-"))
            c.append(run(ruled, f"c{rnd}-"))
        ok = wait_for(lambda: status(ext, ruled, "c2-0499") == "COMPLETED", secs=120)
    finally:
        restart(10)
    report(asleep == "PENDING" and bool(backlog) and bool(ok) and min(b) < 1.25 * min(a),
           "t42 step 3: what a rule costs a write",
           f"500 PUTs of 4 KiB by one client, three rounds, seconds. Entries queued but nothing copied (worker asleep): "
           f"no rule {a}, rule {b}. Worker awake and copying to the external S3 on the same laptop at the same time: "
           f"no rule {a2}, rule {c}. The 1,500 entries that had waited were copied after the restart={bool(backlog)}")

def t50():
    """the gateway is killed in the middle of a pass"""
    b = new_bucket(ext, "t50")
    n = 400
    keys = [f"o{i:04d}" for i in range(n)]
    for k in keys:
        ext.put_object(Bucket=b, Key=k, Body=k.encode() * 20)
    conf_set("rgw_cloud_replication_queue", "false")
    t0 = time.time()
    put_rule(ext, b, "COPYSLOW")           # 5 copies a second, so the pass is still running when the gateway dies
    d = dest_name("COPYSLOW", b)
    wait_for(lambda: len(proxy_lines(f"/{d}/o", "PUT", since=t0)) >= 40, secs=120, step=0.5)
    pid = int(open(RUN + "/out/radosgw.8301.pid").read())
    os.kill(pid, 9)
    time.sleep(1)
    before = len([p for p in proxy_lines(f"/{d}/o", "PUT", since=t0) if p[3] == "200"])
    marked = None
    restart(10)
    marked = sum(1 for k in keys if status(ext, b, k) == "COMPLETED")
    # lift the ceiling so the rest does not take 80 seconds a pass
    ok = wait_for(lambda: all(status(ext, b, k) == "COMPLETED" for k in keys), secs=400, step=3)
    puts = [p[2].rsplit("/", 1)[1] for p in proxy_lines(f"/{d}/o", "PUT", since=t0) if p[3] == "200"]
    twice = sorted(set(k for k in puts if puts.count(k) > 1))
    same = ok and all(body(dst, d, k) == k.encode() * 20 for k in keys[::40])
    report(bool(ok) and sorted(set(puts)) == keys and len(twice) <= 20 and bool(same),
           "t50 the gateway is killed in the middle of a pass: the next pass finishes the bucket",
           f"{n} objects; killed with signal 9 after {before} uploads; marked COMPLETED right after the restart={marked}; "
           f"then all COMPLETED={bool(ok)}, samples identical={bool(same)}; uploads in total={len(puts)}, "
           f"objects uploaded twice={len(twice)}")

TESTS = [t01, t03, t04, t05, t07, t09, t10, t11, t12, t14, t16, t18, t19, t20, t21, t23, t24, t25, t26, t27, t28,
         t29, t32, t33, t30, t31, t40, t41, t42, t50]

if __name__ == "__main__":
    want = sys.argv[1:]
    for t in TESTS:
        if want and t.__name__ not in want:
            continue
        try:
            t()
        except Exception as e:  # a check that cannot run is a failed check
            report(False, t.__name__ + " " + (t.__doc__ or ""), f"raised {type(e).__name__}: {e}")
    print("\n" + "=" * 70)
    for ok, name in results:
        print(("PASS  " if ok else "FAIL  ") + name)
    print(f"\n{sum(1 for ok, _ in results if ok)} of {len(results)} checks pass")
    sys.exit(0 if all(ok for ok, _ in results) else 1)
