# IoT Device Anomaly Detection — Demo

A guided, hands-on demo of real-time device security monitoring. It spins up a
couple of simulated IoT devices, lets you send normal and anomalous traffic, and
shows the resulting metrics, violations, and alarm firing — end to end.

## Prerequisites

### 1. Deploy IoT Device Anomaly Detection

The guided wizard is the easiest way — it asks a few plain-language questions,
picks sensible defaults, builds the app, starts Flink, and deploys:

```bash
python3 scripts/deploy_wizard.py
```

Just accept the defaults — the default **`LifecycleBasicIngest`** tier is perfect
for the demo. When it finishes, confirm everything is up:

```bash
make status        # expect  Stack: CREATE_COMPLETE   Flink: RUNNING
```

> Already deployed another way? That works too. If Flink isn't running, start it
> with `make flink-start`.

### 2. Install the demo's Python dependencies

The demo requires **Python 3.8+** — run every script with `python3`. (On some
systems, such as Amazon Linux 2, plain `python` is Python 2 and fails with a
`SyntaxError`.)

The demo scripts need `boto3`, `requests`, and `awsiotsdk`. A virtual environment
keeps them isolated (recommended, but optional):

```bash
python3 -m venv .venv && source .venv/bin/activate     # optional
pip install -r demo/requirements.txt
```

### 3. Use the same AWS region

The demo follows your configured region (`AWS_REGION` / `AWS_DEFAULT_REGION`,
default `us-west-2`). Deploy and run the demo in the **same** region.

## Quick start

Run these from the repo root, in order:

```bash
# 1. Create 2 simulated devices, a security profile, and a CloudWatch alarm
python3 demo/create-resources.py

# 2. Start the interactive traffic sender (normal traffic to begin with)
python3 demo/send-data.py

# 3. In a SECOND terminal, watch metrics and violations live
python3 demo/show-status.py

# 4. Acknowledge violations once they fire
python3 demo/acknowledge.py

# 5. Tear down the demo resources when you're done
python3 demo/clean-resources.py
```

Then, in `send-data.py`, press **SPACE** to switch to anomalous traffic — within
one aggregation window (~5 min) a `high-message-rate` violation shows up in
`show-status.py` and the CloudWatch alarm flips to `ALARM`.

## Controls (send-data.py)

| Key     | Action                            |
|---------|-----------------------------------|
| `SPACE` | Toggle normal ↔ anomalous traffic |
| `Q`     | Quit                              |

## What gets created

- **2 IoT things** with X.509 certificates (`demo-pump-01`, `demo-pump-02`)
- **A security profile** with three behaviors:
  - `high-message-rate` — fires above 2,000 messages per 5-min window
  - `high-bandwidth` — fires above 1 MB per 5-min window
  - `auth-failures` — fires above 3 auth failures per 5-min window
- **A CloudWatch alarm** that trips on any violation
- A publish path **auto-detected** from your deployment: the broker topic
  (`Standard`/`Full`) or the managed Basic Ingest rule prefix
  (`LifecycleBasicIngest` / `create`)

`clean-resources.py` removes all of the above (and the local `.demo-state.json`).

## Tips & troubleshooting

- **First metrics take ~5 minutes.** That's the Flink aggregation window — give it
  a window before expecting `MsgSent` / `BytesSent` to move.
- **Watch it live.** Keep `show-status.py` running in a second terminal, and open
  the CloudWatch alarm in the console to see it change state.
- **Re-run `create-resources.py` after a redeploy.** The demo caches the publish
  topic (read from your deployed stack) in `demo/.demo-state.json`. If you redeploy
  with a different `FeatureTier` or `BasicIngestMode`, run `create-resources.py`
  again **before** `send-data.py` so the cached topic refreshes. With a stale cache
  you'll still see lifecycle metrics (connects / disconnects / source IP), but
  `MsgSent` / `BytesSent` stay `0` because no rule captures the topic.
- **Append mode (your own rule).** If you deployed `BasicIngestMode=append`, the
  demo can't auto-detect your rule's topic. Point it at your rule's Basic Ingest
  prefix with the `DEMO_PUBLISH_PREFIX` env var — set it to
  `$aws/rules/<your-rule>/<prefix>`, where `<prefix>` matches your rule's SQL `FROM`
  filter (the demo publishes to `<DEMO_PUBLISH_PREFIX>/<device>/data`). Your rule
  must already forward to IoT Device Anomaly Detection (the wizard's append step attaches that
  action), and your payload must carry the device id at the path you gave the
  wizard. Example, for a rule `customer_basic_ingest` with `SELECT * FROM 'telemetry/#'`:
  ```bash
  DEMO_PUBLISH_PREFIX='$aws/rules/customer_basic_ingest/telemetry' python3 demo/create-resources.py
  python3 demo/send-data.py
  ```
