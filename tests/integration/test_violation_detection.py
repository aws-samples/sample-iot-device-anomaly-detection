# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - E2E Violation Detection Tests

Tests for device-level and device-group-level violation detection using the
complete IoT pipeline: IoT Core → Kinesis → Flink → DynamoDB → Analyzer

These tests verify that:
1. Device-level violations are detected when a profile is attached directly to a device
2. Device-group-level violations are detected when a profile is attached to a thing group

Prerequisites:
- Stack deployed to AWS account 123456789012 in us-west-2
- AWS credentials configured with appropriate permissions
- Flink application running with healthy checkpoints

Run with: pytest tests/e2e/test_violation_detection.py -v -s
"""
import json
import uuid
import pytest
import boto3
from datetime import datetime, timezone
import requests

from .utils.aws_helpers import (
    REGION,
    STACK_NAME,
    ACCOUNT_ID,
    get_stack_outputs,
    sign_request,
)
from .utils.iot_simulator import IoTDeviceSimulator


class TestE2EViolationDetection:
    """
    End-to-end tests for violation detection using the real IoT pipeline.
    
    These tests send MQTT traffic through IoT Core, wait for Flink to aggregate
    metrics, and verify that the Analyzer detects violations via DynamoDB stream.
    """
    
    @pytest.fixture(scope='class')
    def api_url(self):
        """Get the API endpoint URL."""
        outputs = get_stack_outputs()
        return outputs['ApiEndpoint'].rstrip('/')
    
    @pytest.fixture(scope='class')
    def simulator(self):
        """Create IoT device simulator."""
        return IoTDeviceSimulator(region=REGION)
    
    @pytest.fixture(scope='class')
    def dynamodb_resource(self):
        return boto3.resource('dynamodb', region_name=REGION)
    
    @pytest.fixture(scope='class')
    def lambda_client(self):
        return boto3.client('lambda', region_name=REGION)
    
    def test_device_level_violation_detection(self, api_url, simulator, dynamodb_resource, lambda_client):
        """
        Test violation detection when a profile is attached directly to a device ARN.
        
        Flow:
        1. Create a security profile with a low threshold
        2. Attach the profile directly to a device ARN
        3. Send MQTT traffic via IoT Core that exceeds the threshold
        4. Wait for Flink to aggregate metrics (~5-6 minutes)
        5. Invoke Analyzer to process metrics
        6. Verify violations are detected for the device
        """
        profile_name = f"e2e-device-violation-{uuid.uuid4().hex[:8]}"
        device_id = f"e2e-device-{uuid.uuid4().hex[:8]}"
        device_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
        
        print(f"\n{'='*70}")
        print(f"  TEST: Device-Level Violation Detection")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        
        try:
            # Step 1: Create security profile with high threshold for detection
            print(f"\n1. Creating security profile with message rate limit...")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E device-level violation test',
                'behaviors': [
                    {
                        'name': 'message-rate-limit',
                        'metric': 'messages_sent',
                        'operator': 'greater-than',
                        'threshold': 20  # Violation when messages > 20
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with threshold: 20 messages")
            
            # Step 2: Attach profile directly to device ARN
            print(f"\n2. Attaching profile to device ARN...")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': device_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach target: {response.text}"
            print(f"   ✓ Profile attached to: {device_arn}")
            
            # Step 3: Send MQTT traffic that exceeds threshold
            print(f"\n3. Sending MQTT traffic via IoT Core...")
            print(f"   Sending 50 messages (exceeds threshold of 20, triggers greater-than)")
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=50,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            
            # Step 4: Wait for Flink to process and write metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            print(f"   (Flink uses 5-minute windows, first results ~5.5 minutes)")
            
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=480,  # 8 minutes
                poll_interval=15
            )
            
            assert metrics_ready, (
                f"Flink did not write metrics for device {device_id}. "
                "Check Flink application status and CloudWatch logs."
            )
            
            # Step 5: Poll for violations (Analyzer is triggered by DynamoDB Stream)
            print(f"\n5. Polling for violations (Analyzer triggered by DynamoDB Stream)...")
            print(f"   Waiting up to 60s for violations to appear...")
            
            import time
            violations = []
            max_wait = 300
            poll_interval = 5
            elapsed = 0
            
            while elapsed < max_wait:
                violations_url = f"{api_url}/devices/{device_id}/violations"
                headers = sign_request('GET', violations_url)
                response = requests.get(violations_url, headers=headers)
                
                if response.status_code == 200:
                    data = response.json()
                    violations = data.get('violations', [])
                    
                    # Wait for the message-rate-limit violation specifically. A broad
                    # profile from another test (unreg-behavior, targeting unregistered
                    # devices) can also match this device and its violation may land
                    # first; breaking on any violation would exit before the one we
                    # attached is written.
                    if any(v.get('behaviorName') == 'message-rate-limit' for v in violations):
                        print(f"   Found {len(violations)} violations after {elapsed}s")
                        break
                
                print(f"   No violations yet ({elapsed}s elapsed)...")
                time.sleep(poll_interval)
                elapsed += poll_interval
            
            # Step 6: Check violations
            print(f"\n6. Checking violations...")
            
            print(f"   Found {len(violations)} violations for device {device_id}")
            
            # Verify we have at least one violation for message-rate-limit
            message_violations = [v for v in violations if v.get('behaviorName') == 'message-rate-limit']
            
            if message_violations:
                v = message_violations[0]
                print(f"\n   ✓ VIOLATION DETECTED:")
                print(f"     Behavior: {v.get('behaviorName')}")
                print(f"     Metric: {v.get('metric')}")
                print(f"     Threshold: {v.get('threshold')}")
                print(f"     Actual Value: {v.get('actualValue')}")
                print(f"     Status: {v.get('status')}")
            
            assert len(message_violations) > 0, (
                f"Expected violation for 'message-rate-limit' behavior. "
                f"Device sent {messages_sent} messages which exceeds threshold of 20. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Device-level violation detection working!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")
            print(f"   (Metrics and violations will expire via TTL)")

    
    def test_device_group_violation_detection(self, api_url, simulator, dynamodb_resource, lambda_client):
        """
        Test violation detection when a profile is attached to a device group.
        
        Flow:
        1. Create a security profile with a low threshold
        2. Create a device group and register devices in it
        3. Attach the profile to the group ARN
        4. Send MQTT traffic via IoT Core that exceeds the threshold
        5. Wait for Flink to aggregate metrics (~5-6 minutes)
        6. Invoke Analyzer to process metrics
        7. Verify violations are detected for devices in the group
        """
        run_id = uuid.uuid4().hex[:6]
        profile_name = f"e2e-group-violation-{run_id}"
        group_name = f"e2e-test-group-{run_id}"
        group_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thinggroup/{group_name}"
        
        # Create multiple devices in the group
        devices = [
            f"e2e-group-device-1-{run_id}",
            f"e2e-group-device-2-{run_id}",
        ]
        
        device_groups_table = dynamodb_resource.Table('iot-device-anomaly-detection-device-groups')
        
        print(f"\n{'='*70}")
        print(f"  TEST: Device-Group-Level Violation Detection")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Group: {group_name}")
        print(f"  Devices: {devices}")
        
        try:
            # Step 1: Create security profile with thresholds for detection
            print(f"\n1. Creating security profile with message and bandwidth limits...")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E device-group violation test',
                'behaviors': [
                    {
                        'name': 'group-message-limit',
                        'metric': 'messages_sent',
                        'operator': 'greater-than',
                        'threshold': 15  # Violation when messages > 15
                    },
                    {
                        'name': 'group-bandwidth-limit',
                        'metric': 'bytes_sent',
                        'operator': 'greater-than',
                        'threshold': 5000  # Violation when bytes > 5000
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with thresholds: 15 messages, 5000 bytes")
            
            # Step 2: Register devices in the group (using flat structure)
            print(f"\n2. Registering devices in group...")
            for device_id in devices:
                device_groups_table.put_item(Item={
                    'deviceId': device_id,
                    'groupArn': group_arn,
                    'groupName': group_name,
                    'syncedAt': datetime.now(timezone.utc).isoformat()
                })
                print(f"   ✓ Registered {device_id} in group {group_name}")
            
            # Step 3: Attach profile to group ARN
            print(f"\n3. Attaching profile to group ARN...")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': group_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach target: {response.text}"
            print(f"   ✓ Profile attached to: {group_arn}")
            
            # Step 4: Send MQTT traffic from all devices
            print(f"\n4. Sending MQTT traffic from all devices...")
            total_messages = 0
            for device_id in devices:
                print(f"\n   Publishing from {device_id}...")
                messages_sent = simulator.publish_messages(
                    device_id=device_id,
                    num_messages=30,  # Exceeds threshold of 15
                    topic_prefix="devices",
                    message_size=256,  # 30 * 256 = 7680 bytes > 5000 threshold
                    delay_ms=50
                )
                total_messages += messages_sent
            print(f"\n   ✓ Total messages published: {total_messages}")
            
            # Step 5: Wait for Flink to process and write metrics
            print(f"\n5. Waiting for Flink to aggregate metrics...")
            print(f"   (Flink uses 5-minute windows, first results ~5.5 minutes)")
            
            # Wait for metrics from the first device
            metrics_ready = simulator.wait_for_metrics(
                device_id=devices[0],
                timeout_seconds=420,  # 7 minutes
                poll_interval=15
            )
            
            assert metrics_ready, (
                f"Flink did not write metrics for device {devices[0]}. "
                "Check Flink application status and CloudWatch logs."
            )
            
            # Step 6: Poll for violations (Analyzer is triggered by DynamoDB Stream)
            print(f"\n6. Polling for violations (Analyzer triggered by DynamoDB Stream)...")
            print(f"   Waiting up to 60s for violations to appear...")
            
            import time
            all_violations = []
            max_wait = 300
            poll_interval = 5
            elapsed = 0
            
            while elapsed < max_wait:
                all_violations = []
                for device_id in devices:
                    violations_url = f"{api_url}/devices/{device_id}/violations"
                    headers = sign_request('GET', violations_url)
                    response = requests.get(violations_url, headers=headers)
                    
                    if response.status_code == 200:
                        data = response.json()
                        device_violations = data.get('violations', [])
                        all_violations.extend(device_violations)
                
                if all_violations:
                    print(f"   Found {len(all_violations)} violations after {elapsed}s")
                    break
                
                print(f"   No violations yet ({elapsed}s elapsed)...")
                time.sleep(poll_interval)
                elapsed += poll_interval
            
            # Step 7: Check for violations for each device
            print(f"\n7. Checking violations...")
            
            # Print details for each device
            for device_id in devices:
                device_violations = [v for v in all_violations if v.get('deviceId') == device_id]
                print(f"\n   Device: {device_id}")
                print(f"   Violations: {len(device_violations)}")
                
                for v in device_violations:
                    print(f"     - {v.get('behaviorName')}: actual={v.get('actualValue')}, threshold={v.get('threshold')}")
            
            # Verify we have violations
            print(f"\n   Total violations across all devices: {len(all_violations)}")
            
            # Check for message limit violations
            message_violations = [v for v in all_violations if v.get('behaviorName') == 'group-message-limit']
            bandwidth_violations = [v for v in all_violations if v.get('behaviorName') == 'group-bandwidth-limit']
            
            if message_violations:
                print(f"\n   ✓ MESSAGE VIOLATIONS DETECTED: {len(message_violations)}")
            if bandwidth_violations:
                print(f"   ✓ BANDWIDTH VIOLATIONS DETECTED: {len(bandwidth_violations)}")
            
            assert len(all_violations) > 0, (
                f"Expected violations for devices in group {group_name}. "
                f"Devices sent 30 messages each (threshold: 15) and ~7680 bytes (threshold: 5000). "
                f"With greater-than operator, violations should trigger when values exceed thresholds. "
                f"Check that Analyzer correctly resolves group-attached profiles."
            )
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Device-group violation detection working!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n8. Cleanup...")
            
            # Delete device-group mappings
            for device_id in devices:
                try:
                    device_groups_table.delete_item(Key={'deviceId': device_id})
                    print(f"   ✓ Removed {device_id} from group")
                except Exception as e:
                    print(f"   ✗ Failed to remove {device_id}: {e}")
            
            # Delete profile
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")
            print(f"   (Metrics and violations will expire via TTL)")


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])
