#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Demo Cleanup: Delete all demo resources."""

import sys
import os
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'examples'))

import boto3
from botocore.exceptions import ClientError
from utils.api_client import AnomalyDetectionClient, APIError

REGION = os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION') or 'us-west-2'
STATE_FILE = Path(__file__).parent / '.demo-state.json'

B = '\033[1m'
G = '\033[92m'
R = '\033[0m'


def quiet(fn, *a, **kw):
    """Call fn, swallow ClientError / APIError."""
    try:
        fn(*a, **kw)
        return True
    except (ClientError, APIError):
        return False


def main():
    if not STATE_FILE.exists():
        print("\nNo demo state found — nothing to clean up.\n")
        return

    with open(STATE_FILE) as f:
        state = json.load(f)

    print(f"\n{B}{'═' * 56}")
    print(f"  IoT Device Anomaly Detection — Demo Cleanup")
    print(f"{'═' * 56}{R}\n")

    client = AnomalyDetectionClient(region=REGION)
    iot = boto3.client('iot', region_name=REGION)
    cw = boto3.client('cloudwatch', region_name=REGION)

    # ── CloudWatch Alarm ─────────────────────────────────────
    print(f"{B}▸ Deleting CloudWatch alarm...{R}")
    name = state.get('alarm_name', '')
    if name:
        quiet(cw.delete_alarms, AlarmNames=[name])
        print(f"  {G}✓{R} {name}")

    # ── Security Profile ─────────────────────────────────────
    print(f"\n{B}▸ Deleting security profile...{R}")
    pname = state.get('profile_name', '')
    if pname:
        quiet(client.delete_profile, pname)
        print(f"  {G}✓{R} {pname}")

    # ── IoT Devices ──────────────────────────────────────────
    print(f"\n{B}▸ Deleting IoT devices...{R}")
    for d in state.get('devices', []):
        thing    = d['thingName']
        cert_arn = d['certArn']
        cert_id  = d['certId']
        policy   = d['policyName']

        quiet(iot.detach_thing_principal, thingName=thing, principal=cert_arn)
        quiet(iot.detach_policy, policyName=policy, target=cert_arn)
        quiet(iot.update_certificate, certificateId=cert_id, newStatus='INACTIVE')
        quiet(iot.delete_certificate, certificateId=cert_id)
        quiet(iot.delete_policy, policyName=policy)
        quiet(iot.delete_thing, thingName=thing)
        print(f"  {G}✓{R} {thing}")

    # ── Temp Files ───────────────────────────────────────────
    print(f"\n{B}▸ Cleaning temp files...{R}")
    for d in state.get('devices', []):
        for k in ('certPath', 'keyPath'):
            p = d.get(k)
            if p and os.path.exists(p):
                os.remove(p)
    ca = state.get('caPath')
    if ca and os.path.exists(ca):
        os.remove(ca)
    print(f"  {G}✓{R} Removed certificate and key files")

    STATE_FILE.unlink()

    print(f"\n{B}{'═' * 56}")
    print(f"  ✓ Demo cleanup complete!")
    print(f"{'═' * 56}{R}\n")


if __name__ == '__main__':
    main()
