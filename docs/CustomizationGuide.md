# IoT Device Anomaly Detection — Customization & Deployment Guide

How to size, cost-tune, and onboard IoT Device Anomaly Detection.

---

## 1. Guided wizard (recommended)

The fastest way to deploy with the right parameters:

```bash
python3 scripts/deploy_wizard.py            # interactive; prints the plan, then asks to deploy
python3 scripts/deploy_wizard.py --print    # interactive; print the plan only (no deploy)
python3 scripts/deploy_wizard.py --yes --deploy  # non-interactive (all defaults), deploy
```

It asks a few simple questions (region, fleet size, what to monitor, window size, detection latency,
Basic Ingest) and derives the full parameter set — including the scaling knobs
(Kinesis shards, Flink KPU/autoscaling, DynamoDB capacity). Runs on Linux and
macOS with the Python standard library only.

> **Build requirements (EC2 and macOS/Colima):** the Lambda build runs locally
> (`use_container=false`) — the function dependencies are pure Python, so it needs no
> Docker. The Flink package is built in Docker pinned to `linux/amd64`
> (`eclipse-temurin` / `python:3.11-slim`), so it produces correct x86_64 artifacts on
> both x86_64 hosts and ARM/Apple-Silicon Colima, and it uses `docker cp` (not volume
> mounts) — a running Docker daemon is all that's required. Validated end-to-end on
> Amazon Linux 2023 and macOS/Colima.

---

## 2. Parameter reference

| Parameter | Default | Purpose |
|-----------|---------|---------|
| `Environment` | `dev` | Environment label (dev/staging/prod). |
| `FeatureTier` | `LifecycleOnly` | **Cost lever.** `LifecycleOnly` (no message rules), `Standard` (+Messages rule), `Full` (+Received rule). The wizard default `LifecycleBasicIngest` = `LifecycleOnly` + Basic Ingest. |
| `MonitoredTopicFilter` | `#` | **Cost lever.** Topic filter for the Messages rule; scope it (e.g. `devices/+/telemetry`) to cut triggers. |
| `WindowType` | `HOP` | `HOP` (sliding) or `TUMBLE` (non-overlapping, less Flink state). |
| `WindowSizeMinutes` | `5` | Aggregation window size. Security-profile thresholds are counted per this window. |
| `WindowSlideMinutes` | `1` | **Cost lever.** HOP slide interval; larger = lower cost, higher latency. |
| `MetricsRetentionHours` | `24` | DynamoDB metrics TTL (applied by Flink). |
| `EventsStreamShardCount` | `2` | **Scale.** Kinesis shards (~4 at 100K, ~28 at 1M devices). |
| `FlinkParallelism` | `1` | **Scale.** Managed Flink KPU (~2–4 at 10K–100K, 8–16 at 1M). |
| `FlinkAutoScalingEnabled` | `false` | **Scale.** Enable Flink auto-scaling (recommended at 100K+). |
| `MetricsWriteCapacity` / `MetricsReadCapacity` | `5` / `5` | **Scale.** Metrics table base capacity. |
| `AutoScalingMaxCapacity` | `100` | **Scale.** Metrics table auto-scaling ceiling. |
| `DeviceGroupsMaxCapacity` | `1000` | **Scale.** DeviceGroups table + GSI auto-scaling ceiling (raise at 100K+). |
| `AnalyzerReservedConcurrency` | `0` | **Scale.** Analyzer Lambda reserved concurrency (0 = unreserved; ~300 at 1M). |
| `CreateAlarms` | `true` | Operational CloudWatch alarms wired to the alert topic. |
| `BasicIngestMode` | `create` | `off` / `append` (native Kinesis action on your existing rule, no SQL change) / `create` (managed rule). Both forward the message to an SSE'd raw-ingest stream — no per-message Lambda. See §5. |
| `BasicIngestBodyDeviceIdPath` | `""` | `append`: JSON body path to the device id (Flink resolves it). |
| `AlertEmail` | `""` | Email subscription for the alert SNS topic. |
| ML params (`MLMinDataPoints`, …) | — | ML training thresholds (ML is configured per security profile via the API). |

---

## 3. Cost levers and trade-offs

Ordered by impact:

1. **FeatureTier** — message rules dominate IoT Rules cost; `LifecycleOnly` removes them entirely for the largest saving.
2. **WindowSlideMinutes** — a longer slide lowers metrics write volume (and cost) in proportion to the table below, at higher detection latency.

   | Slide | Detection latency | Relative metrics write volume |
   |------:|-------------------|------------------------------:|
   | 1 min | ~1 min | 1.0× |
   | 5 min | ~5 min | 0.20× |
   | 15 min | ~15 min | 0.067× |
   | 1 hour | ~1 hour | 0.017× |

3. **MonitoredTopicFilter** — scope to security-relevant topics to reduce Messages-rule triggers.
4. **DynamoDB reserved capacity** — see §6.
5. **WindowType=TUMBLE** — slightly less Flink state, simpler semantics.

> ⚠️ **Breaking Flink change:** changing `WindowType` or `WindowSizeMinutes`
> alters the Flink operator state, which is incompatible with the prior
> snapshot. After such a change, restart Flink **without restoring state**:
> `scripts/flink.sh restart-clean` (or `FLINK_SKIP_RESTORE=true scripts/flink.sh start`).
> A normal restart crash-loops with `StateMigrationException` (the job shows
> RUNNING at the app level but processes nothing). This was confirmed in testing.

---

## 4. Scenario presets

`samconfig.toml` ships cost-scenario presets:

| Preset | Scenario | Shape |
|--------|----------|-------|
| `connect-only` | A | LifecycleOnly, 15-min slide |
| `targeted` | B | Standard + scoped topic, 15-min slide |
| `full-optimized` | C | Standard + tumbling 5-min |
| `max-savings` | D | LifecycleOnly, 1-hr slide (true split-fleet uses two stacks, below) |

```bash
sam deploy --config-env targeted
```

**Split-fleet (Scenario D):** deploy **two stacks** — a
`Standard`/`Full` stack scoped to critical topics for the important device subset,
and a `LifecycleOnly` stack for the rest. A single stack-wide `FeatureTier` cannot
express per-group tiers.

> ⚠️ **The two stacks must be in different regions.** The template uses fixed
> (non-namespaced) names for the IoT rules (`iotdeviceanomalydetection_*`), the `AWSIotLogsV2`
> log group, and account-level IoT logging — all account/region singletons. A second
> stack in the **same** region fails CloudFormation early validation
> (`AWS::EarlyValidation::ResourceExistenceCheck`) on those names. Use separate
> regions, or (future work) namespace the IoT rule names and let only one stack
> manage IoT logging. Confirmed during EC2/Linux deployment testing.

---

## 5. Basic Ingest onboarding

Basic Ingest customers publish to `$aws/rules/<rule>/…`, bypassing the broker, so
the default `#` Messages rule never sees their traffic. Lifecycle, auth, and
source-IP metrics still work (they come from presence events / IoT logging,
independent of the publish path) — only **send-side message metrics** need one of
these paths.

Both paths forward the message (no per-message Lambda) to a dedicated,
SSE-encrypted **raw-ingest stream** that stays inside your AWS account; Flink
normalizes each record (device id, size) into the same canonical metrics as the
broker path. The body rides along on that in-account stream — it is **not**
stripped — so you can also consume it for your own purposes.

> Prerequisite (both paths): devices need `iot:Publish` on `$aws/rules/*` (or
> `$aws/rules/<rule>/*`). Existing Basic Ingest customers already have this.

### Path A — append to an existing rule (`BasicIngestMode=append`)

We attach a **native Kinesis action** (no Lambda) to your existing rule, forwarding
the message to the raw-ingest stream. Your rule's SQL and other actions are untouched.

> The guided wizard automates this for `append`: it adds the Kinesis action to the
> rule you name (**no SQL change**; Flink reads the device id from the body path you
> provide), after a preview and confirmation.

**Optional SELECT augmentation** (more reliable device id + exact size) — Flink uses
the `idl_*` fields when present, else it falls back to the body path:

```sql
SELECT *,
  clientid()                   as idl_deviceId,
  timestamp()                  as idl_ts,
  topic()                      as idl_topic,
  sourceip()                   as idl_sourceIp,
  length(encode(*, 'base64'))  as idl_msgSize
FROM '<your existing topic filter>'
```

Without augmentation, set `BasicIngestBodyDeviceIdPath` (e.g. `deviceId` or `meta.id`)
so Flink resolves the device id from the body; size is estimated from the payload
length. `idl_msgSize` is the base64-encoded length (≈ 4/3 of the raw payload); Flink
converts size to payload bytes (`× 3 / 4`).

Attach the Kinesis action manually (preserving your existing actions):

```bash
STREAM=$(aws cloudformation describe-stacks --stack-name iot-device-anomaly-detection \
  --query "Stacks[0].Outputs[?OutputKey=='RawIngestStreamName'].OutputValue" --output text)
ROLE=$(aws cloudformation describe-stacks --stack-name iot-device-anomaly-detection \
  --query "Stacks[0].Outputs[?OutputKey=='IoTRuleRoleArn'].OutputValue" --output text)
aws iot get-topic-rule --rule-name <your-rule> > rule.json
# add a Kinesis action (streamName=$STREAM, roleArn=$ROLE, partitionKey=${clientid()})
# to rule.json's actions[], then:
aws iot replace-topic-rule --rule-name <your-rule> --topic-rule-payload file://payload.json
```

### Path B — create a managed rule (`BasicIngestMode=create`)

For fresh customers. We provision a managed rule `iotdeviceanomalydetection_basic_ingest` that
forwards the message (via `SELECT *` plus `clientid()`/size projections) to the
raw-ingest stream with a **direct Kinesis action (no Lambda)**. Because it forwards
the body, you can attach your own actions to consume the same data. Point devices at
the published prefix:

```
$aws/rules/iotdeviceanomalydetection_basic_ingest/<your-topic>
```

> Data handling (both paths): the message body transits the raw-ingest stream, which
> is **encrypted at rest (SSE) and stays inside your AWS account** — IoT Device Anomaly Detection
> runs entirely in your account, so nothing leaves it. The broker (Standard/Full) path
> is unchanged.

---

## 6. DynamoDB reserved-capacity runbook

For steady-state fleets (predictable load ≥ ~1 year), reserved capacity cuts the
DynamoDB portion significantly for 1- and 3-year commitments.

1. Run on provisioned capacity for a few weeks; record the steady-state base WCU/RCU of the Metrics table (the dominant table).
2. Purchase reserved capacity for that steady-state base (Console → DynamoDB → Reserved capacity, or the API). Leave auto-scaling to cover spikes above the reserved base.
3. Do **not** reserve for peak — reserve the floor; auto-scaling handles bursts.

Reserved capacity is an account-level billing commitment, independent of the stack.

---

## 7. Operational alarms

With `CreateAlarms=true` (default), the stack creates alarms wired to the alert SNS
topic: Flink downtime + failed checkpoints, Kinesis consumer lag (iterator age),
Metrics table throttling, and Analyzer Lambda errors + throttles. Set
`AlertEmail` to receive notifications.
