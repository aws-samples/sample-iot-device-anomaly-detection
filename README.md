# IoT Device Anomaly Detection on AWS

Cloud-side anomaly detection for AWS IoT device behavior — a serverless alternative to AWS IoT Device Defender Detect (Rules and ML Detect). No device agent required.

> [!NOTE]
> This is a customizable sample solution intended as a starting point. It is **not intended for production use as-is** and should **not be deployed to production environments without additional security review and testing**. Review, test, and harden it for your own security, scale, and compliance requirements first.

## Overview

IoT Device Anomaly Detection is a serverless, customizable alternative to AWS IoT Device Defender *Detect* and *ML Detect*. It preserves the experience you rely on — security profiles, Thing Group targeting, ML anomaly detection, and violation alerts — while giving you full control over cost and detection logic, and scaling to production fleets. It is **cloud-side only**: device behavior is observed from AWS IoT Core with no device agent or SDK changes.

## Features

- **Cloud-side monitoring** — observes behavior from AWS IoT Core; no device agent or SDK changes required.
- **Rule-based detection** — threshold and CIDR (IP allow/deny) checks on per-device metrics.
- **ML anomaly detection** — per-metric Amazon SageMaker Random Cut Forest models, trained and retrained automatically.
- **Security profiles** — define expected behaviors and attach them to Thing Groups, individual things, or all devices.
- **Scales to 100K+ devices** — Apache Flink windows aggregate metrics in a single streaming application, avoiding per-device metric and alarm explosion.
- **Cost controls** — pick a feature tier, scope monitored topics, and tune detection latency to fit your budget.
- **Basic Ingest support** — capture send-side metrics for fleets that publish via Basic Ingest.
- **Alerts & observability** — Amazon SNS notifications, CloudWatch metrics, and operational alarms.
- **REST API** — manage profiles, violations, and metrics (IAM-authenticated).

## Architecture

![IoT Device Anomaly Detection architecture](docs/images/architecture.drawio.png)

Device events flow through AWS IoT rules into Amazon Kinesis, where Amazon Managed Service for Apache Flink aggregates per-device metrics over time windows and writes them to Amazon DynamoDB. A DynamoDB stream triggers the Analyzer, which evaluates metrics against your security profiles (rule-based and ML), records violations, sends SNS alerts, and emits CloudWatch metrics. A scheduled function manages the SageMaker ML lifecycle, and a REST API exposes profile, violation, and metrics management.

## How it compares to Device Defender Detect

| | Device Defender Detect / ML Detect | IoT Device Anomaly Detection |
|---|---|---|
| Cloud-side metrics (connections, auth failures, messages, bytes, disconnects, source IP) | ✓ | ✓ |
| Security profiles and Thing Group targeting | ✓ | ✓ |
| ML anomaly detection | ✓ | ✓ (per-metric RCF) |
| Cost at scale | Per-datapoint | Fixed infrastructure + tunable |
| Customization | Managed | Full source you own and extend |
| Device-side agent metrics | ✓ | — (cloud-side only) |

See [`docs/FeatureParity.md`](docs/FeatureParity.md) for the complete comparison.

## Prerequisites

- An AWS account and configured credentials (`aws configure`)
- [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html)
- Docker (used to build the Flink package)
- Make and Python 3.9+

## Getting started

Clone the repository:

```bash
git clone <repository-url>
cd sample-iot-device-anomaly-detection
```

### Deploy with the guided wizard (recommended)

The wizard asks a few plain-language questions and works out all the technical settings for you (scaling, time windows, Basic Ingest, alarms). You don't need to know any of the parameter names — just answer each question, or press **Enter** to accept the recommended default shown in `[brackets]`.

```bash
python3 scripts/deploy_wizard.py
```

Here's what a run looks like. In this example we typed a region and pressed **Enter** for everything else, then answered `yes` to deploy:

```text
IoT Device Anomaly Detection - deployment wizard
--------------------------------------
AWS region to deploy to [us-west-2]: us-east-1
Approximate fleet size (device count) [100]:

What to monitor:
  LifecycleBasicIngest = lifecycle (connect/auth/disconnect) + Basic Ingest send-side [default]
  LifecycleOnly        = lifecycle only (connections/auth/disconnects)
  Standard             = lifecycle + messages sent over the broker
  Full                 = Standard + messages received
Feature tier (LifecycleBasicIngest/LifecycleOnly/Standard/Full) [LifecycleBasicIngest]:

Basic Ingest source (devices that publish to $aws/rules/...):
  create   = we provision a managed Basic Ingest rule (no existing rule needed)
  existing = you already have a Basic Ingest rule; we attach a native Kinesis action to it
Basic Ingest rule (create/existing) [create]:
Aggregation window size (minutes; thresholds are counted per window) (1/5/10/15/30/60) [5]:
Detection latency / window slide (minutes) (1/5) [1]:
Window type (HOP=sliding, TUMBLE=non-overlapping) (HOP/TUMBLE) [HOP]:
Alert email (blank for none) []:
Create operational alarms? (yes/no) [yes]:

Derived deployment
--------------------------------------
  Stack:  iot-device-anomaly-detection
  Region: us-east-1
  Parameters:
    FeatureTier                  LifecycleOnly
    WindowType                   HOP
    WindowSizeMinutes            5
    WindowSlideMinutes           1
    BasicIngestMode              create
    CreateAlarms                 true
    ...                          (scaling auto-sized to your fleet)

Deploy this configuration now? (yes/no) [no]: yes
```

That's the whole thing — answer `yes` and the wizard builds and deploys everything. A few tips:

- **Press Enter** on any question to take the recommended default — you can accept every default and get a sensible deployment.
- The defaults deploy the **LifecycleBasicIngest** tier (lifecycle metrics + Basic Ingest send-side monitoring), sized for about 100 devices.
- Enter a larger **fleet size** and the wizard automatically scales the deployment up for you (Kinesis shards, Flink capacity, DynamoDB capacity).
- **Window size** sets the aggregation period (default 5 min). Security-profile thresholds (e.g. `messages_sent > N`) are counted **per window**, so adjust your thresholds if you change it.
- Just want to see the plan **without deploying**? Run `python3 scripts/deploy_wizard.py --print`.

### Or deploy directly with Make

```bash
make build     # build the application and Flink package
make deploy    # deploy to your AWS account ($AWS_REGION, or us-west-2)
make status    # show stack, Flink, and API status
```

To deploy to a different region or stack name:

```bash
STACK_NAME=my-monitor REGION=eu-west-1 make deploy
```

### Bring your own rule (append mode)

If your devices already publish through an IoT rule you own — a Basic Ingest rule, or any topic rule — and you don't want IoT Device Anomaly Detection to change it, use **append** mode. We add a single Kinesis action to your rule (we never touch your SQL or your existing actions) and compute the security metrics from the forwarded message.

You'll need two things about your rule:

- its **name** (or ARN), and
- where the **device id** is in your message body — a JSON path such as `deviceId` or `meta.id`.

Then run the wizard and pick the existing-rule path:

```bash
python3 scripts/deploy_wizard.py
```

- **Feature tier** → `LifecycleBasicIngest`
- **Basic Ingest rule** → `existing`
- enter your **rule name (or ARN)**, then the **device-id body path**
- answer `yes` to deploy

After deploying, the wizard prints a preview of the action it will add and asks before changing anything — answer `yes`. Your rule's SQL and existing actions stay exactly as they were; we only append one Kinesis action that forwards the message to an in-account, encrypted stream. Your devices keep publishing as before, and send-side metrics (message rate, bytes, source IP) start flowing into the same alerts as every other path.

Confirm the attach — you should see your original action(s) **plus** one `kinesis` action, with the SQL unchanged:

```bash
aws iot get-topic-rule --rule-name <your-rule> --query 'rule.{sql:sql, actions:actions}'
```

**Optional — more accurate metrics.** By default Flink reads the device id from the body path and estimates message size from the payload length. If you can add fields to your rule's `SELECT`, project these for an exact size and a connection-based device id (Flink uses them automatically when present, and falls back to the body path otherwise):

```sql
SELECT *,
  clientid()                   as idl_deviceId,
  topic()                      as idl_topic,
  sourceip()                   as idl_sourceIp,
  length(encode(*, 'base64'))  as idl_msgSize
FROM '<your existing topic filter>'
```

For manual attach commands (without the wizard) and more detail, see [docs/CustomizationGuide.md](docs/CustomizationGuide.md) (§5, Path A).

## Cleanup

```bash
make destroy
```

## Usage

Create a security profile and attach it to your devices through the REST API (requests are signed with AWS SigV4):

```jsonc
POST /security-profiles
{
  "profileName": "production-devices",
  "behaviors": [
    { "name": "high-message-rate", "metric": "messages_sent", "operator": "greater-than", "threshold": 1000 },
    { "name": "byte-anomaly",      "metric": "bytes_sent",     "operator": "ml-detect",     "confidenceLevel": "MEDIUM" }
  ]
}
```

Runnable examples for every feature are in [`examples/`](examples/), and the full API reference is in [`docs/API.md`](docs/API.md).

### Extending alerts

Violation alerts are published to an SNS topic (stack output `AlertTopicArn`). Email alerts work out of the box via the `AlertEmail` deploy parameter. To build automation on top, subscribe a Lambda function or SQS queue — any principal in the account can do this without extra IAM setup:

```bash
aws sns subscribe --topic-arn <AlertTopicArn> \
  --protocol lambda --notification-endpoint arn:aws:lambda:<region>:<account>:function:my-handler

aws lambda add-permission --function-name my-handler \
  --statement-id sns-alerts --action lambda:InvokeFunction \
  --principal sns.amazonaws.com --source-arn <AlertTopicArn>
```

The topic's resource policy allows self-service `lambda`/`sqs` subscriptions from within the account. Subscriptions that deliver outside the account's IAM boundary (email, HTTP/S, SMS) require the caller to hold IAM `sns:Subscribe` — or use the built-in `AlertEmail` parameter.

## Configuration

Tune cost and behavior at deploy time (or let the wizard choose for you):

| Parameter | Purpose |
|---|---|
| `FeatureTier` | `LifecycleOnly` / `Standard` / `Full` — which event streams to monitor (the biggest cost lever) |
| `MonitoredTopicFilter` | Scope monitoring to specific MQTT topics |
| `WindowType` / `WindowSlideMinutes` | Aggregation window type and the detection-latency vs. cost trade-off |
| `BasicIngestMode` | `off` / `append` / `create` — Basic Ingest support |
| `LogLevel` | Lambda log verbosity — `WARNING` (default; errors + warnings only, for lowest CloudWatch Logs cost), or `INFO` / `DEBUG` to troubleshoot, or `ERROR` |

**Feature tiers** select what's monitored; the default is **`LifecycleBasicIngest`**:

- **LifecycleBasicIngest** (default) — lifecycle metrics plus **Basic Ingest send-side metrics**, with no broker message rules. Maps to `FeatureTier=LifecycleOnly` + `BasicIngestMode=create` (or `append`); the lowest-cost path for fleets that publish via Basic Ingest.
- **LifecycleOnly** — connection, disconnect, authentication-failure, and source-IP metrics only (from presence events and IoT logging, independent of message traffic). No message rules, so it carries the least cost. Choose it when you only need connection and auth anomaly detection.
- **Standard** — LifecycleOnly plus the Messages rule for device→cloud publishes, adding send-side metrics (`messages_sent`, `bytes_sent`, message sizes).
- **Full** — Standard plus the Received rule for cloud→device traffic, adding `messages_received` and `bytes_received` for complete cloud-side coverage.

**Basic Ingest** is an AWS IoT Core feature where devices publish to `$aws/rules/<rule>/...`, bypassing the message broker to lower cost. That traffic skips the normal topic rules, so capturing send-side message metrics for those fleets needs `BasicIngestMode`:

- **`off`** — no Basic Ingest handling.
- **`append`** — for a rule you already have: attaches a native **Kinesis action** (no Lambda) to your *existing* rule. **We never modify your rule's SQL** — the message is forwarded to an in-account, SSE-encrypted stream and Flink computes the metrics (device id from your configured body path, or from `idl_*` fields if you augment the SELECT).
- **`create`** (default) — provisions a managed rule (`iotdeviceanomalydetection_basic_ingest`) that forwards the message directly to Kinesis (no Lambda); the body rides along so you can reuse it. Point devices at its published prefix.

The guided wizard (`scripts/deploy_wizard.py`) sets these for you: from your fleet size, what you want to monitor, and your latency tolerance, it derives the feature tier, window slide, and the scaling parameters (Kinesis shards, Flink KPU and auto-scaling, DynamoDB capacity). For `append`, it can attach the Kinesis action to your existing rule after deploy (with a preview and confirmation).

See [`docs/CustomizationGuide.md`](docs/CustomizationGuide.md) for the full parameter reference, cost scenarios, and Basic Ingest onboarding.

## Cost

IoT Device Anomaly Detection is serverless and scales with your fleet: you pay only for the AWS resources it uses (Kinesis, Managed Service for Apache Flink, Lambda, DynamoDB, API Gateway, and SageMaker endpoints when ML is enabled). You control the cost/latency trade-off through the feature tier, monitored topics, and window settings. Use the [AWS Pricing Calculator](https://calculator.aws/) to estimate charges for your fleet size and Region, and remember to [clean up](#cleanup) resources you no longer need.

## Project structure

```
src/           Lambda functions (API, analyzer, ML processor, ingestion helpers)
flink/         Managed Flink application (PyFlink + Java UDAF)
scripts/       Build, deploy, and the guided deployment wizard
examples/      Usage examples for each feature
docs/          API, customization, and feature-parity docs
template.yaml  Infrastructure as code (AWS SAM)
```

## Testing

```bash
make test              # unit tests
make test-integration  # integration tests (requires a deployed stack)
```

## Documentation

- [Customization & deployment guide](docs/CustomizationGuide.md)
- [API reference](docs/API.md)
- [Feature parity with Device Defender Detect](docs/FeatureParity.md)

## Contributing

See [CONTRIBUTING](CONTRIBUTING.md) for guidelines.

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

### Production hardening checklist

This sample favors easy deployment and teardown. Before adapting it for production use, additionally consider:

* Enable deletion protection on the DynamoDB tables (`DeletionProtectionEnabled: true`) and CloudFormation stack termination protection (`aws cloudformation update-termination-protection --enable-termination-protection --stack-name <stack>`).
* Enable CloudTrail and alert on sensitive control-plane calls — e.g. `dynamodb:UpdateTable` (disabling the metrics table stream silently stops all detection), `iot:ReplaceTopicRule` (changes what traffic is monitored), and `cloudformation:DeleteStack`.
* Restrict which principals hold `sns:Subscribe`, `iot:ReplaceTopicRule`, and CloudFormation permissions.
* Enable S3 Object Lock on the ML bucket if you require immutable training data and model artifacts.
* For large fleets, size Kinesis shards and Flink parallelism for your peak load and consider Kinesis Enhanced Fan-Out.
* Pin Python dependencies (`requirements.txt` uses minimum versions) for reproducible builds.
* Add API Gateway usage plans/throttling and AWS WAF, and restrict CORS `AllowOrigin` to your origins.
* Use VPC endpoints for DynamoDB, Kinesis, S3, SageMaker, and SNS if your policies require private connectivity.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
