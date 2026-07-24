# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Integration Tests for Violation Metrics

Tests for CloudWatch metric emission during violation detection and acknowledgment.

These tests verify that:
1. Violations metric is emitted when violations are detected
2. ViolationsCleared metric is emitted when violations are acknowledged

Prerequisites:
- Stack deployed to AWS account 123456789012 in us-west-2
- AWS credentials configured with appropriate permissions
- Flink application running with healthy checkpoints

Run with: pytest tests/integration/test_violation_metrics.py -v -s
"""
import json
import uuid
import time
import pytest
import boto3
from datetime import datetime, timezone, timedelta
import requests

from .utils.aws_helpers import (
    REGION,
    STACK_NAME,
    ACCOUNT_ID,
    get_stack_outputs,
    sign_request,
)
from .utils.iot_simulator import IoTDeviceSimulator


# CloudWatch metrics configuration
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
    
    print(f"    ✗ Timeout: No {metric_name} metric found after {METRIC_POLL_TIMEOUT}s")
    return False


class TestViolationMetricsIntegration:
    """Integration tests for violation metrics emission."""
    
    @pytest.fixture(scope='class')
    def api_url(self):
        outputs = get_stack_outputs()
        return outputs['ApiEndpoint'].rstrip('/')
    
    @pytest.fixture(scope='class')
    def simulator(self):
        return IoTDeviceSimulator(region=REGION)
    
    @pytest.fixture(scope='class')
    def cloudwatch_client(self):
        return boto3.client('cloudwatch', region_name=REGION)
    
    def test_violation_metric_emission(self, api_url, simulator, cloudwatch_client):
        """Verify Violations metric appears in CloudWatch after violation detection."""
        profile_name = f"integ-metric-{uuid.uuid4().hex[:8]}"
        device_id = f"integ-device-{uuid.uuid4().hex[:8]}"
        device_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
        
        print(f"\n{'='*70}")
        print(f"  TEST: Violation Metric Emission")
        print(f"{'='*70}")
        
        metric_start_time = datetime.now(timezone.utc) - timedelta(minutes=5)
        
        try:
            # Create profile with low threshold
            print(f"\n1. Creating security profile...")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'behaviors': [{
                    'name': 'message-rate-limit',
                    'metric': 'messages_sent',
                    'operator': 'greater-than',
                    'threshold': 20
                }]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200
            
            # Attach profile to device
            print(f"\n2. Attaching profile to device...")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': device_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200
            
            # Send traffic to trigger violation
            print(f"\n3. Sending MQTT traffic...")
            simulator.publish_messages(device_id=device_id, num_messages=50, topic_prefix="devices", message_size=256, delay_ms=50)
            
            # Wait for Flink processing
            print(f"\n4. Waiting for Flink...")
            assert simulator.wait_for_metrics(device_id=device_id, timeout_seconds=480, poll_interval=15)
            
            # Poll for violations
            print(f"\n5. Polling for violations...")
            elapsed = 0
            while elapsed < 300:
                violations_url = f"{api_url}/devices/{device_id}/violations"
                headers = sign_request('GET', violations_url)
                response = requests.get(violations_url, headers=headers)
                if response.status_code == 200 and response.json().get('violations'):
                    break
                time.sleep(5)
                elapsed += 5
            
            assert response.json().get('violations'), "No violations detected"
            
            # Query CloudWatch for Violations metric
            print(f"\n6. Querying CloudWatch for Violations metric...")
            assert wait_for_cloudwatch_metric(cloudwatch_client, 'Violations', metric_start_time)
            
            print(f"\n  ✓ TEST PASSED")
            
        finally:
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
    
    def test_cleared_metric_emission(self, api_url, simulator, cloudwatch_client):
        """Verify ViolationsCleared metric after acknowledgment."""
        profile_name = f"integ-cleared-{uuid.uuid4().hex[:8]}"
        device_id = f"integ-device-{uuid.uuid4().hex[:8]}"
        device_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
        
        print(f"\n{'='*70}")
        print(f"  TEST: Cleared Metric Emission")
        print(f"{'='*70}")
        
        try:
            # Create profile
            print(f"\n1. Creating security profile...")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'behaviors': [{
                    'name': 'message-rate-limit',
                    'metric': 'messages_sent',
                    'operator': 'greater-than',
                    'threshold': 20
                }]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200
            
            # Attach profile
            print(f"\n2. Attaching profile...")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': device_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200
            
            # Send traffic
            print(f"\n3. Sending MQTT traffic...")
            simulator.publish_messages(device_id=device_id, num_messages=50, topic_prefix="devices", message_size=256, delay_ms=50)
            
            # Wait for Flink
            print(f"\n4. Waiting for Flink...")
            assert simulator.wait_for_metrics(device_id=device_id, timeout_seconds=480, poll_interval=15)
            
            # Poll for violation
            print(f"\n5. Polling for violations...")
            violation = None
            elapsed = 0
            while elapsed < 300:
                violations_url = f"{api_url}/devices/{device_id}/violations"
                headers = sign_request('GET', violations_url)
                response = requests.get(violations_url, headers=headers)
                if response.status_code == 200:
                    violations = response.json().get('violations', [])
                    for v in violations:
                        if v.get('behaviorName') == 'message-rate-limit':
                            violation = v
                            break
                if violation:
                    break
                time.sleep(5)
                elapsed += 5
            
            assert violation, "No violation found"
            violation_id = violation.get('violationId')
            
            # Acknowledge violation
            print(f"\n6. Acknowledging violation...")
            metric_start_time = datetime.now(timezone.utc) - timedelta(minutes=1)
            ack_url = f"{api_url}/violations/{device_id}/{violation_id}/acknowledge"
            headers = sign_request('POST', ack_url)
            response = requests.post(ack_url, headers=headers)
            assert response.status_code == 200
            
            # Query CloudWatch for ViolationsCleared metric
            print(f"\n7. Querying CloudWatch for ViolationsCleared metric...")
            assert wait_for_cloudwatch_metric(cloudwatch_client, 'ViolationsCleared', metric_start_time)
            
            print(f"\n  ✓ TEST PASSED")
            
        finally:
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])
