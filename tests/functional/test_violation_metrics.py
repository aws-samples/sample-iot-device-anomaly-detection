# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Functional Tests for Violation Metrics

Tests for CloudWatch metric emission during violation acknowledgment.

Prerequisites:
- Stack deployed to AWS account in us-west-2
- AWS credentials configured with appropriate permissions
- Flink application running with healthy checkpoints

Run with: pytest tests/functional/test_violation_metrics.py -v -s
"""
import sys
import os
import time
import uuid
from datetime import datetime, timezone, timedelta

import pytest
import boto3

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from examples.utils.api_client import AnomalyDetectionClient, APIError
from .utils import REGION
from .utils.aws_helpers import build_thing_arn


METRICS_NAMESPACE = 'IoTDeviceAnomalyDetection/Violations'
METRIC_POLL_TIMEOUT = 120
METRIC_POLL_INTERVAL = 10


def query_cloudwatch_metric(cloudwatch_client, metric_name: str, start_time: datetime) -> list:
    """Query CloudWatch for a zero-dimension metric."""
    response = cloudwatch_client.get_metric_data(
        MetricDataQueries=[{
            'Id': 'm1',
            'MetricStat': {
                'Metric': {
                    'Namespace': METRICS_NAMESPACE,
                    'MetricName': metric_name,
                    'Dimensions': []
                },
                'Period': 60,
                'Stat': 'Sum'
            },
            'ReturnData': True
        }],
        StartTime=start_time,
        EndTime=datetime.now(timezone.utc)
    )
    
    results = response.get('MetricDataResults', [])
    if results and results[0].get('Values'):
        return results[0]['Values']
    return []


def wait_for_cloudwatch_metric(cloudwatch_client, metric_name: str, start_time: datetime) -> bool:
    """Poll CloudWatch until the specified metric appears."""
    elapsed = 0
    
    while elapsed < METRIC_POLL_TIMEOUT:
        values = query_cloudwatch_metric(cloudwatch_client, metric_name, start_time)
        
        if values and sum(values) > 0:
            print(f"    ✓ Found {metric_name} metric with values: {values}")
            return True
        
        print(f"    No {metric_name} metric yet ({elapsed}s elapsed)...")
        time.sleep(METRIC_POLL_INTERVAL)
        elapsed += METRIC_POLL_INTERVAL
    
    return False


class TestViolationMetricsFunctional:
    """Functional tests for violation metrics emission."""
    
    @pytest.fixture(scope='class')
    def cloudwatch_client(self):
        return boto3.client('cloudwatch', region_name=REGION)
    
    def test_acknowledge_emits_cleared_metric(self, api_client, simulator, cloudwatch_client):
        """Acknowledging violation emits ViolationsCleared metric."""
        profile_name = f"func-metric-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = "test-cleared-metric"
        
        print(f"\n{'='*70}")
        print(f"  TEST: Acknowledge emits ViolationsCleared metric")
        print(f"{'='*70}")
        
        try:
            # Create profile
            print(f"\n1. Creating security profile...")
            api_client.create_profile(
                profile_name,
                behaviors=[{
                    'name': behavior_name,
                    'metric': 'messages_sent',
                    'operator': 'greater-than',
                    'threshold': 5
                }]
            )
            
            # Attach profile
            print(f"\n2. Attaching profile...")
            api_client.attach_target(profile_name, device_arn)
            
            # Generate traffic
            print(f"\n3. Generating traffic...")
            simulator.publish_messages(device_id=device_id, num_messages=15, topic_prefix="devices", message_size=256, delay_ms=50)
            
            # Wait for Flink
            print(f"\n4. Waiting for Flink...")
            assert simulator.wait_for_metrics(device_id=device_id, timeout_seconds=420, poll_interval=15)
            
            # Poll for violation
            print(f"\n5. Polling for violation...")
            violation = None
            elapsed = 0
            while elapsed < 300:
                data = api_client.get_device_violations(device_id)
                for v in data.get('violations', []):
                    if v.get('behaviorName') == behavior_name:
                        violation = v
                        break
                if violation:
                    break
                time.sleep(5)
                elapsed += 5
            
            assert violation, f"No violation found for '{behavior_name}'"
            violation_id = violation.get('violationId')
            assert violation.get('status') == 'ACTIVE'
            
            # Acknowledge violation
            print(f"\n6. Acknowledging violation...")
            metric_start_time = datetime.now(timezone.utc) - timedelta(minutes=1)
            api_client.acknowledge_violation(device_id, violation_id)
            
            # Query CloudWatch
            print(f"\n7. Querying CloudWatch for ViolationsCleared metric...")
            assert wait_for_cloudwatch_metric(cloudwatch_client, 'ViolationsCleared', metric_start_time)
            
            # Verify status changed
            print(f"\n8. Verifying violation status...")
            data = api_client.get_device_violations(device_id)
            violation = next((v for v in data.get('violations', []) if v.get('violationId') == violation_id), None)
            assert violation and violation.get('status') == 'ACKNOWLEDGED'
            
            print(f"\n  ✓ TEST PASSED")
            
        finally:
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])
