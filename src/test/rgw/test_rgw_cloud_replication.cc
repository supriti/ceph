// -*- mode:C++; tab-width:8; c-basic-offset:2; indent-tabs-mode:nil -*-
// vim: ts=8 sw=2 sts=2 expandtab ft=cpp

#include "rgw_cloud_replication.h"
#include "rgw_zone.h"
#include "cls/rgw/cls_rgw_types.h"

#include "common/ceph_json.h"
#include "common/Formatter.h"

#include <gtest/gtest.h>

using namespace rgw::cloud_replication;

namespace {

std::string config(const std::string& rule_body)
{
  return "<ReplicationConfiguration><Role></Role>" + rule_body +
         "</ReplicationConfiguration>";
}

std::string rule_xml(const std::string& dest, const std::string& extra = {},
                     const std::string& status = "Enabled")
{
  return "<Rule><ID>copy</ID><Status>" + status + "</Status>"
         "<Filter><Prefix>logs/</Prefix></Filter>" + extra +
         "<Destination><Bucket>" + dest + "</Bucket></Destination></Rule>";
}

int parse(const std::string& xml, Rule* rule, std::string* err)
{
  bufferlist bl;
  bl.append(xml);
  return parse_rule(bl, rule, err);
}

} // anonymous namespace

TEST(CloudReplication, RecognizesItsOwnRules)
{
  bufferlist mine, multisite;
  mine.append(config(rule_xml("arn:aws:rgwreplication:::COPY")));
  multisite.append(config(rule_xml("arn:aws:s3:::other-bucket")));
  EXPECT_TRUE(is_cloud_replication_config(mine));
  EXPECT_FALSE(is_cloud_replication_config(multisite));
}

TEST(CloudReplication, ParsesTierOnly)
{
  Rule rule;
  std::string err;
  ASSERT_EQ(0, parse(config(rule_xml("arn:aws:rgwreplication:::COPY")), &rule, &err)) << err;
  EXPECT_EQ("copy", rule.id);
  EXPECT_TRUE(rule.enabled);
  EXPECT_EQ("logs/", rule.prefix);
  EXPECT_EQ("COPY", rule.tier);
  EXPECT_EQ("", rule.dest_bucket);
  EXPECT_EQ("arn:aws:rgwreplication:::COPY", rule.arn());
}

TEST(CloudReplication, ParsesTierAndBucket)
{
  Rule rule;
  std::string err;
  ASSERT_EQ(0, parse(config(rule_xml("arn:aws:rgwreplication:::COPY/my-bucket", "", "Disabled")),
                     &rule, &err)) << err;
  EXPECT_FALSE(rule.enabled);
  EXPECT_EQ("COPY", rule.tier);
  EXPECT_EQ("my-bucket", rule.dest_bucket);
  EXPECT_EQ("arn:aws:rgwreplication:::COPY/my-bucket", rule.arn());
}

TEST(CloudReplication, RefusesWhatItWouldNotFollow)
{
  const std::string ok = "arn:aws:rgwreplication:::COPY";
  const std::vector<std::string> bad = {
    // not a tier
    config(rule_xml("arn:aws:rgwreplication:::")),
    config(rule_xml("arn:aws:rgwreplication:::COPY/")),
    config(rule_xml("arn:aws:rgwreplication:::COPY/a/b")),
    config(rule_xml("arn:aws:rgwreplication:::http://169.254.169.254/latest")),
    // no rule, two rules
    config(""),
    config(rule_xml(ok) + rule_xml(ok)),
    // settings that would be ignored
    config(rule_xml(ok, "<DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication>")),
    config(rule_xml(ok, "<ExistingObjectReplication><Status>Disabled</Status></ExistingObjectReplication>")),
    config("<Rule><Status>Enabled</Status><Filter><Tag><Key>a</Key><Value>b</Value></Tag></Filter>"
           "<Destination><Bucket>" + ok + "</Bucket></Destination></Rule>"),
    config("<Rule><Status>Enabled</Status><Destination><Bucket>" + ok + "</Bucket>"
           "<StorageClass>STANDARD</StorageClass></Destination></Rule>"),
    // no status
    config("<Rule><Destination><Bucket>" + ok + "</Bucket></Destination></Rule>"),
  };
  for (const auto& xml : bad) {
    Rule rule;
    std::string err;
    EXPECT_EQ(-EINVAL, parse(xml, &rule, &err)) << xml;
    EXPECT_FALSE(err.empty()) << xml;
  }
  Rule rule;
  std::string err;
  EXPECT_EQ(-ERR_MALFORMED_XML, parse("<ReplicationConfiguration>", &rule, &err));
}

TEST(CloudReplication, AcceptsDeleteMarkerReplicationDisabled)
{
  Rule rule;
  std::string err;
  EXPECT_EQ(0, parse(config(rule_xml("arn:aws:rgwreplication:::COPY",
      "<DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication>")),
      &rule, &err)) << err;
}

TEST(CloudReplication, RuleRoundTrip)
{
  Rule in;
  in.id = "r";
  in.enabled = false;
  in.prefix = "p/";
  in.tier = "COPY";
  in.dest_bucket = "b";
  in.generation = 7;
  bufferlist bl;
  encode(in, bl);
  Rule out;
  auto p = bl.cbegin();
  decode(out, p);
  EXPECT_EQ(in.id, out.id);
  EXPECT_EQ(in.enabled, out.enabled);
  EXPECT_EQ(in.prefix, out.prefix);
  EXPECT_EQ(in.tier, out.tier);
  EXPECT_EQ(in.dest_bucket, out.dest_bucket);
  EXPECT_EQ(in.generation, out.generation);
}

TEST(CloudReplication, StateCountsOnlyForTheObjectAndRuleItWasWrittenFor)
{
  Rule rule;
  rule.tier = "COPY";
  rule.generation = 3;
  const auto mtime = ceph::real_clock::now();

  ObjState st;
  st.status = Status::COMPLETED;
  st.tier = "COPY";
  st.generation = 3;
  st.src_mtime = mtime;
  EXPECT_TRUE(st.current(rule, mtime));

  // the object was written again
  EXPECT_FALSE(st.current(rule, mtime + std::chrono::nanoseconds(1)));
  // "send everything again"
  Rule again = rule;
  again.generation = 4;
  EXPECT_FALSE(st.current(again, mtime));
  // another tier, another bucket
  Rule other = rule;
  other.tier = "COPY2";
  EXPECT_FALSE(st.current(other, mtime));
  other = rule;
  other.dest_bucket = "b";
  EXPECT_FALSE(st.current(other, mtime));

  bufferlist bl;
  encode(st, bl);
  ObjState out;
  auto p = bl.cbegin();
  decode(out, p);
  EXPECT_EQ(Status::COMPLETED, out.status);
  EXPECT_TRUE(out.current(rule, mtime));
}

TEST(CloudReplication, BucketStatusRoundTrip)
{
  BucketStatus in;
  in.generation = 2;
  in.state = "paused";
  in.reason = "the destination is throttling (503)";
  in.in_progress = true;
  in.marker_name = "k/123";
  in.scanned = 10;
  in.pending = 4;
  in.failed = 1;
  in.copied_objects = 5;
  in.copied_bytes = 500;
  bufferlist bl;
  encode(in, bl);
  BucketStatus out;
  auto p = bl.cbegin();
  decode(out, p);
  EXPECT_EQ(in.generation, out.generation);
  EXPECT_EQ(in.state, out.state);
  EXPECT_EQ(in.reason, out.reason);
  EXPECT_EQ(in.in_progress, out.in_progress);
  EXPECT_EQ(in.marker_name, out.marker_name);
  EXPECT_EQ(in.scanned, out.scanned);
  EXPECT_EQ(in.pending, out.pending);
  EXPECT_EQ(in.failed, out.failed);
  EXPECT_EQ(in.copied_objects, out.copied_objects);
  EXPECT_EQ(in.copied_bytes, out.copied_bytes);
}

// ---- which objects a pass looks at

namespace {
const auto t0 = ceph::real_clock::from_time_t(1800000000);
constexpr uint64_t week = 7 * 24 * 3600;
using std::chrono::hours;

/// a status as a clean pass that read everything, begun at `when`, leaves it
BucketStatus after_clean_whole_walk(const Rule& rule, ceph::real_time when)
{
  BucketStatus st;
  begin_walk(st, rule, true, week, when);
  finish_walk(st, when + hours(1), 0, {}, false, 0);
  return st;
}
}

TEST(CloudReplicationWalk, StatusFieldsRoundTripAndOldStatusReads)
{
  BucketStatus in;
  in.skip_before = t0;
  in.skip_prefix = "logs/";
  in.failed_base = 3;
  in.last_whole_walk = t0 + hours(2);
  in.pass_started = t0 + hours(1);
  in.pass_prefix = "logs/";
  in.pass_whole = false;
  in.pass_unsure = true;
  in.pass_failed_old = 2;
  in.skipped = 99;
  bufferlist bl;
  encode(in, bl);
  BucketStatus out;
  auto p = bl.cbegin();
  decode(out, p);
  EXPECT_EQ(in.skip_before, out.skip_before);
  EXPECT_EQ(in.skip_prefix, out.skip_prefix);
  EXPECT_EQ(in.failed_base, out.failed_base);
  EXPECT_EQ(in.last_whole_walk, out.last_whole_walk);
  EXPECT_EQ(in.pass_started, out.pass_started);
  EXPECT_EQ(in.pass_prefix, out.pass_prefix);
  EXPECT_EQ(in.pass_whole, out.pass_whole);
  EXPECT_EQ(in.pass_unsure, out.pass_unsure);
  EXPECT_EQ(in.pass_failed_old, out.pass_failed_old);
  EXPECT_EQ(in.skipped, out.skipped);
}

TEST(CloudReplicationWalk, FirstPassReadsEverything)
{
  Rule rule;
  BucketStatus st;
  EXPECT_TRUE(whole_walk_needed(st, rule, true, week, t0));
}

TEST(CloudReplicationWalk, AfterACleanPassOldObjectsAreLeftOut)
{
  Rule rule;
  BucketStatus st = after_clean_whole_walk(rule, t0);
  // the margin: an hour before the pass began
  EXPECT_EQ(t0 - skip_margin, st.skip_before);
  EXPECT_EQ(t0 + hours(1), st.last_whole_walk);
  EXPECT_FALSE(whole_walk_needed(st, rule, true, week, t0 + hours(24)));

  begin_walk(st, rule, true, week, t0 + hours(24));
  EXPECT_FALSE(st.pass_whole);
  finish_walk(st, t0 + hours(25), 0, {}, false, 0);
  EXPECT_EQ(t0 + hours(24) - skip_margin, st.skip_before);
  // a pass that left objects out does not count as one that read everything
  EXPECT_EQ(t0 + hours(1), st.last_whole_walk);
}

TEST(CloudReplicationWalk, ReadsEverythingWhenItMust)
{
  Rule rule;
  const BucketStatus st = after_clean_whole_walk(rule, t0);
  const auto next = t0 + hours(24);
  // switched off
  EXPECT_TRUE(whole_walk_needed(st, rule, true, 0, next));
  // multisite sync brings in objects with old write times
  EXPECT_TRUE(whole_walk_needed(st, rule, false, week, next));
  // the interval is over
  EXPECT_TRUE(whole_walk_needed(st, rule, true, week, t0 + hours(1) + hours(7 * 24)));
}

TEST(CloudReplicationWalk, AWiderPrefixReadsEverythingANarrowerOneDoesNot)
{
  Rule rule;
  rule.prefix = "logs/";
  const BucketStatus st = after_clean_whole_walk(rule, t0);
  const auto next = t0 + hours(24);

  Rule narrower = rule;
  narrower.prefix = "logs/2026/";
  EXPECT_FALSE(whole_walk_needed(st, narrower, true, week, next));

  Rule wider = rule;
  wider.prefix = "";
  EXPECT_TRUE(whole_walk_needed(st, wider, true, week, next));

  Rule other = rule;
  other.prefix = "data/";
  EXPECT_TRUE(whole_walk_needed(st, other, true, week, next));
}

TEST(CloudReplicationWalk, APassWithWorkLeftDoesNotMoveTheLine)
{
  Rule rule;
  BucketStatus st = after_clean_whole_walk(rule, t0);
  const auto line = st.skip_before;

  // an object written after the line could not be copied
  begin_walk(st, rule, true, week, t0 + hours(24));
  finish_walk(st, t0 + hours(25), 1, t0 + hours(3), false, 0);
  EXPECT_EQ(line, st.skip_before);

  // a key was with another worker: how that ended is not known
  begin_walk(st, rule, true, week, t0 + hours(48));
  finish_walk(st, t0 + hours(49), 0, {}, true, 0);
  EXPECT_EQ(line, st.skip_before);
}

TEST(CloudReplicationWalk, AnOldObjectWithoutACopyTakesTheLineAway)
{
  Rule rule;
  BucketStatus st = after_clean_whole_walk(rule, t0);
  begin_walk(st, rule, true, week, t0 + hours(24));
  finish_walk(st, t0 + hours(25), 1, t0 - hours(48), false, 0);
  EXPECT_EQ(ceph::real_time{}, st.skip_before);
  EXPECT_TRUE(whole_walk_needed(st, rule, true, week, t0 + hours(48)));
}

TEST(CloudReplicationWalk, FailedObjectsAreCountedOnce)
{
  Rule rule;
  BucketStatus st;
  // a pass that reads everything counts anew: 5 FAILED, all old
  st.failed_base = 100;
  begin_walk(st, rule, true, week, t0);
  ASSERT_TRUE(st.pass_whole);
  finish_walk(st, t0 + hours(1), 0, {}, false, 5);
  EXPECT_EQ(5u, st.failed_base);

  // a pass that leaves objects out adds what it saw between the two lines
  begin_walk(st, rule, true, week, t0 + hours(24));
  ASSERT_FALSE(st.pass_whole);
  finish_walk(st, t0 + hours(25), 0, {}, false, 2);
  EXPECT_EQ(7u, st.failed_base);

  // not clean: the same objects are seen again, so nothing is added
  begin_walk(st, rule, true, week, t0 + hours(48));
  finish_walk(st, t0 + hours(49), 1, t0 + hours(30), false, 4);
  EXPECT_EQ(7u, st.failed_base);
}

TEST(CloudReplicationWalk, AKeyIsLeftOutOnlyIfAllItsVersionsAreOld)
{
  std::vector<rgw_bucket_dir_entry> versions(2);
  versions[0].meta.mtime = t0 - hours(2);
  versions[1].meta.mtime = t0 - hours(5);
  EXPECT_TRUE(all_older(versions, t0));
  versions[0].meta.mtime = t0;   // written at the line: looked at
  EXPECT_FALSE(all_older(versions, t0));
  versions[0].meta.mtime = t0 + hours(1);
  EXPECT_FALSE(all_older(versions, t0));
}

// ---- the tier type

TEST(CloudReplicationTier, IsNotATierThatMovesObjects)
{
  RGWZoneGroupPlacementTier t;
  t.tier_type = RGWTierType::CLOUD_S3_REPLICATION;
  EXPECT_TRUE(RGWTierType::is_tier_type_supported(t.tier_type));
  EXPECT_TRUE(t.is_tier_type_s3_replication());
  // everything that handles a moved object asks this
  EXPECT_FALSE(t.is_tier_type_s3());
  EXPECT_FALSE(t.is_tier_type_s3_glacier());
}

TEST(CloudReplicationTier, SettingsAndNaming)
{
  RGWZoneGroupPlacementTier t;
  t.tier_type = RGWTierType::CLOUD_S3_REPLICATION;
  t.storage_class = "COPY";

  JSONFormattable config;
  config.set("endpoint", "https://s3.example.com");
  config.set("access_key", "ak");
  config.set("secret", "sk");
  config.set("max_ops_per_sec", "50");
  config.set("dest_encryption", "none");
  t.update_params(config);

  EXPECT_EQ("https://s3.example.com", t.t.s3.endpoint);
  EXPECT_EQ(50u, t.s3_replication.max_ops_per_sec);
  EXPECT_EQ("none", t.s3_replication.dest_encryption);
  EXPECT_FALSE(t.s3_replication.owner_credentials);
  // one target bucket per source bucket, with the tenant in its name
  EXPECT_TRUE(t.t.s3.target_by_bucket);
  std::string err;
  EXPECT_TRUE(t.validate(&err)) << err;
  EXPECT_EQ("rgwx-zg-copy-acme-data",
            t.t.s3.make_target_bucket_name("zg", "COPY", "data", "acme"));
  EXPECT_NE(t.t.s3.make_target_bucket_name("zg", "COPY", "data", "acme"),
            t.t.s3.make_target_bucket_name("zg", "COPY", "data", ""));

  JSONFormattable bad;
  bad.set("target_by_bucket_prefix", "all-in-one-${bucket}");
  t.update_params(bad);
  EXPECT_FALSE(t.validate(&err));

  JSONFormattable own;
  own.set("owner_credentials", "true");
  t.update_params(own);
  EXPECT_TRUE(t.validate(&err)) << err;   // the owner names the bucket then

  JSONFormattable path;
  path.set("target_path", "shared");
  t.update_params(path);
  EXPECT_FALSE(t.validate(&err));
}

TEST(CloudReplicationTier, RoundTrip)
{
  RGWZoneGroupPlacementTier in;
  in.tier_type = RGWTierType::CLOUD_S3_REPLICATION;
  in.storage_class = "COPY";
  in.t.s3.endpoint = "https://s3.example.com";
  in.t.s3.key.id = "ak";
  in.t.s3.key.key = "sk";
  in.t.s3.target_by_bucket = true;
  in.t.s3.target_by_bucket_prefix = "c-${tenant}-${bucket}";
  in.s3_replication.dest_encryption = "none";
  in.s3_replication.max_ops_per_sec = 9;
  in.s3_replication.owner_credentials = true;
  in.s3_replication.copy_zone = "z1";

  bufferlist bl;
  encode(in, bl);
  RGWZoneGroupPlacementTier out;
  auto p = bl.cbegin();
  decode(out, p);
  EXPECT_EQ(in.tier_type, out.tier_type);
  EXPECT_EQ(in.t.s3.endpoint, out.t.s3.endpoint);
  EXPECT_EQ(in.t.s3.key.key, out.t.s3.key.key);
  EXPECT_EQ(in.t.s3.target_by_bucket_prefix, out.t.s3.target_by_bucket_prefix);
  EXPECT_EQ(in.s3_replication.dest_encryption, out.s3_replication.dest_encryption);
  EXPECT_EQ(in.s3_replication.max_ops_per_sec, out.s3_replication.max_ops_per_sec);
  EXPECT_EQ(in.s3_replication.owner_credentials, out.s3_replication.owner_credentials);
  EXPECT_EQ(in.s3_replication.copy_zone, out.s3_replication.copy_zone);
}

/* An RGW that does not know the type reads the tier as one without S3
 * settings: type, storage class, retain_head_object, then the fields that
 * follow for every tier. This checks that those fields are where such a
 * reader looks for them, with the replication tier's settings after them. A plain
 * tier that is encoded the same way must give the same bytes up to there. */
TEST(CloudReplicationTier, SettingsComeAfterWhatAnOlderReaderReads)
{
  RGWZoneGroupPlacementTier plain;
  plain.tier_type = RGWTierType::CLOUD_S3_REPLICATION;
  plain.storage_class = "COPY";
  plain.restore_storage_class = "STANDARD";

  RGWZoneGroupPlacementTier with = plain;
  with.t.s3.endpoint = "https://s3.example.com";
  with.s3_replication.max_ops_per_sec = 9;

  // what the reader of an unknown type goes through, by hand
  bufferlist bl;
  encode(with, bl);
  auto p = bl.cbegin();
  __u8 struct_v, struct_compat;
  uint32_t struct_len;
  decode(struct_v, p);
  decode(struct_compat, p);
  decode(struct_len, p);
  EXPECT_EQ(6, struct_v);
  EXPECT_EQ(1, struct_compat);   // an older reader may read it
  std::string tier_type, storage_class, restore_storage_class;
  bool retain_head_object, allow_read_through, retain_current_version;
  uint64_t read_through_restore_days;
  decode(tier_type, p);
  decode(storage_class, p);
  decode(retain_head_object, p);
  // an older reader has no S3 settings to read here for this type
  decode(allow_read_through, p);
  decode(read_through_restore_days, p);
  decode(restore_storage_class, p);
  decode(retain_current_version, p);
  EXPECT_EQ(RGWTierType::CLOUD_S3_REPLICATION, tier_type);
  EXPECT_EQ("COPY", storage_class);
  EXPECT_FALSE(retain_head_object);
  EXPECT_FALSE(allow_read_through);
  EXPECT_EQ(1u, read_through_restore_days);
  EXPECT_EQ("STANDARD", restore_storage_class);
  EXPECT_FALSE(retain_current_version);
  // and what is left is the replication tier's own
  RGWZoneGroupPlacementTierS3 s3;
  RGWZoneGroupTierS3Replication copy;
  decode(s3, p);
  decode(copy, p);
  EXPECT_EQ("https://s3.example.com", s3.endpoint);
  EXPECT_EQ(9u, copy.max_ops_per_sec);
  EXPECT_TRUE(p.end());
}
