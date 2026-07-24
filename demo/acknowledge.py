#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Demo: Acknowledge all active violations.

Usage:
  python demo/acknowledge.py
"""

import sys
import os
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'examples'))

from utils.api_client import AnomalyDetectionClient

REGION = os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION') or 'us-west-2'

STATE_FILE = Path(__file__).parent / '.demo-state.json'
if not STATE_FILE.exists():
    print("Demo state not found. Run: python demo/create-resources.py")
    sys.exit(1)

with open(STATE_FILE) as f:
    STATE = json.load(f)


def main():
    api = AnomalyDetectionClient(region=REGION)
    
    # Get violations for all demo devices
    total_acked = 0
    for device in STATE['devices']:
        device_id = device['thingName']
        try:
            resp = api.get_device_violations(device_id)
            active = [v for v in resp.get('violations', []) if v.get('status') == 'ACTIVE']
            
            for v in active:
                api.acknowledge_violation(v['deviceId'], v['violationId'])
                print(f"✓ Acknowledged: {v['deviceId']} / {v['behaviorName']}")
                total_acked += 1
                
        except Exception as e:
            print(f"Error fetching violations for {device_id}: {e}")
    
    if total_acked == 0:
        print("No active violations to acknowledge.")
    else:
        print(f"\nAcknowledged {total_acked} violation(s).")


if __name__ == '__main__':
    main()
