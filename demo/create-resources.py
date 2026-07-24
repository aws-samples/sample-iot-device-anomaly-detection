#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Demo Setup: Create IoT devices, security profile, and CloudWatch alarm."""

import sys
import os
import io
import json
import contextlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'examples'))

import boto3
from utils.api_client import AnomalyDetectionClient, APIError
from utils.iot_resources import IoTResourceManager

REGION = os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION') or 'us-west-2'
STATE_FILE = Path(__file__).parent / '.demo-state.json'
PROFILE_NAME = 'demo-pump-security'
DEVICE_IDS = ['demo-pump-01', 'demo-pump-02']
ALARM_NAME = 'demo-violation-alarm'
MANAGED_BI_RULE = 'iotdeviceanomalydetection_basic_ingest'
DEFAULT_TOPIC_PREFIX = 'industrial/pumps'

BEHAVIORS = [
    {
        "name": "high-message-rate",
        "metric": "messages_sent",
        "operator": "greater-than",
        "threshold": 2000,
    },
    {
        "name": "high-bandwidth",
        "metric": "bytes_sent",
        "operator": "greater-than",
        "threshold": 1000000,
    },
    {
        "name": "auth-failures",
        "metric": "auth_failures",
        "operator": "greater-than",
        "threshold": 3,
    },
]

B = '\033[1m'
G = '\033[92m'
D = '\033[2m'
R = '\033[0m'


def resolve_publish_prefix(stack_name):
    """Pick the demo's publish topic prefix from the deployed configuration.

    The same demo works against any deployment:
      - Standard / Full (broker Messages rule)  -> publish to the broker topic.
      - LifecycleOnly + BasicIngestMode=create  -> publish via the managed
        Basic Ingest rule prefix ($aws/rules/...).
      - Any prefix via the DEMO_PUBLISH_PREFIX env var (e.g. for 'append', point
        the demo at your own rule's Basic Ingest topic).
    Otherwise (off / append with no override) there is no send-side path, so we
    stop with guidance instead of running a demo that shows nothing.
    """
    # Explicit override wins: lets the demo target any topic prefix, including an
    # 'append' deployment's own rule (which we can't auto-detect from the stack).
    override = os.environ.get('DEMO_PUBLISH_PREFIX', '').strip()
    if override:
        return override, 'custom (DEMO_PUBLISH_PREFIX)'

    cf = boto3.client('cloudformation', region_name=REGION)
    try:
        stack = cf.describe_stacks(StackName=stack_name)['Stacks'][0]
        params = {p['ParameterKey']: p['ParameterValue'] for p in stack.get('Parameters', [])}
    except Exception as e:
        print(f"\n\u26a0  Could not read stack '{stack_name}' parameters: {e}\n")
        sys.exit(1)

    tier = params.get('FeatureTier', 'Full')
    basic = params.get('BasicIngestMode', 'off')

    if tier in ('Standard', 'Full'):
        return DEFAULT_TOPIC_PREFIX, 'broker (Messages rule)'
    if basic == 'create':
        return f"$aws/rules/{MANAGED_BI_RULE}/{DEFAULT_TOPIC_PREFIX}", 'Basic Ingest (managed rule)'

    print(f"\n\u26a0  Stack '{stack_name}' (FeatureTier={tier}, BasicIngestMode={basic}) has no")
    print(f"   send-side path the demo can publish to.")
    if basic == 'append':
        print(f"   'append' attaches a Kinesis action to YOUR existing rule, so the demo can't")
        print(f"   auto-detect the topic. Point it at your rule's Basic Ingest prefix, e.g.:")
        print(f"     DEMO_PUBLISH_PREFIX='$aws/rules/<your-rule>/<filter>' python3 demo/create-resources.py")
    print(f"   Or redeploy with the default LifecycleBasicIngest (BasicIngestMode=create) or Standard/Full,")
    print(f"   then re-run.  e.g.:  python3 scripts/deploy_wizard.py --yes --deploy\n")
    sys.exit(1)


def main():
    if STATE_FILE.exists():
        print(f"\n⚠  Demo resources already exist.")
        print(f"   Run first:  python demo/clean-resources.py\n")
        sys.exit(1)

    print(f"\n{B}{'═' * 56}")
    print(f"  IoT Device Anomaly Detection — Demo Setup")
    print(f"{'═' * 56}{R}\n")

    client = AnomalyDetectionClient(region=REGION)
    resources = IoTResourceManager(region=REGION)
    cw = boto3.client('cloudwatch', region_name=REGION)

    publish_prefix, publish_mode = resolve_publish_prefix(client.stack_name)
    print(f"{B}\u25b8 Ingest path: {publish_mode}{R}")
    print(f"  Devices publish to: {D}{publish_prefix}/<device>/data{R}\n")

    state = {'profile_name': PROFILE_NAME, 'alarm_name': ALARM_NAME,
             'publish_prefix': publish_prefix, 'devices': []}

    # ── IoT Devices ──────────────────────────────────────────
    print(f"{B}▸ Creating IoT devices...{R}")
    with contextlib.redirect_stdout(io.StringIO()):
        ca_path = resources.download_root_ca()
    state['caPath'] = ca_path

    for did in DEVICE_IDS:
        with contextlib.redirect_stdout(io.StringIO()):
            info = resources.create_thing_with_certificate(did)
        state['devices'].append({
            'thingName': info['thingName'],
            'thingArn':  info['thingArn'],
            'certArn':   info['certArn'],
            'certId':    info['certId'],
            'certPath':  info['certPath'],
            'keyPath':   info['keyPath'],
            'policyName': info['policyName'],
        })
        print(f"  {G}✓{R} {did}")

    # ── Security Profile ─────────────────────────────────────
    print(f"\n{B}▸ Creating security profile...{R}\n")
    try:
        client.create_profile(PROFILE_NAME,
                              description='Security profile for factory coolant pump monitoring',
                              behaviors=BEHAVIORS)
    except APIError as e:
        if 'already exists' in str(e):
            client.delete_profile(PROFILE_NAME)
            client.create_profile(PROFILE_NAME,
                                  description='Security profile for factory coolant pump monitoring',
                                  behaviors=BEHAVIORS)
        else:
            raise

    print(f"  Profile: {B}{PROFILE_NAME}{R}\n")
    print(f"  Behaviors {D}(violation triggers when):{R}\n")
    labels = {
        'high-message-rate': ('messages_sent', '> 2,000 per 5-min window'),
        'high-bandwidth':    ('bytes_sent',    '> 1,000,000 (~1 MB) per 5-min window'),
        'auth-failures':     ('auth_failures', '> 3 per 5-min window'),
    }
    for b in BEHAVIORS:
        metric, desc = labels[b['name']]
        print(f"    • {B}{b['name']}{R}")
        print(f"      {metric} {desc}\n")

    # ── Attach Devices ───────────────────────────────────────
    print(f"{B}▸ Attaching devices to profile...{R}")
    for d in state['devices']:
        client.attach_target(PROFILE_NAME, d['thingArn'])
        print(f"  {G}✓{R} {d['thingName']}")

    # ── CloudWatch Alarm ─────────────────────────────────────
    print(f"\n{B}▸ Creating CloudWatch alarm...{R}")
    cw.put_metric_alarm(
        AlarmName=ALARM_NAME,
        AlarmDescription='IoT Device Anomaly Detection demo — violation detected',
        MetricName='Violations',
        Namespace='IoTDeviceAnomalyDetection/Violations',
        Statistic='Sum',
        Period=60,
        EvaluationPeriods=1,
        Threshold=0,
        ComparisonOperator='GreaterThanThreshold',
        TreatMissingData='notBreaching',
    )
    print(f"  {G}✓{R} {ALARM_NAME}")
    print(f"    Fires when  Violations > 0  in any 1-min period")

    # ── Save State ───────────────────────────────────────────
    with open(STATE_FILE, 'w') as f:
        json.dump(state, f, indent=2)

    print(f"\n{B}{'═' * 56}")
    print(f"  ✓ Demo setup complete!")
    print(f"{'═' * 56}{R}")
    print(f"\n  Next:  {B}python demo/send-data.py{R}\n")


if __name__ == '__main__':
    main()
