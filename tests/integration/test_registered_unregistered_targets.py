# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - E2E Tests for Registered/Unregistered Things Targets

Tests for the new target ARN types:
- arn:aws:iot:{region}:{account}:all/registered-things
- arn:aws:iot:{region}:{account}:all/unregistered-things

These tests verify:
1. Creating profiles with new target types
2. Profile resolution for registered vs unregistered devices
3. Violation detection with correct profile association

Prerequisites:
- Stack deployed to AWS account in us-west-2
- AWS credentials configured with appropriate permissions
- Flink application running with healthy checkpoints

Run with: pytest tests/e2e/test_registered_unregistered_targets.py -v -s

**Validates: Requirements 1.3, 2.3, 4.1, 4.2, 4.3**
"""
import json
import uuid
import time
import pytest
import boto3
from datetime import datetime, timezone
import requests

from .utils.aws_helpers import (
    REGION,
    ACCOUNT_ID,
    get_stack_outputs,
    sign_request,
)
from .utils.iot_simulator import IoTDeviceSimulator


class TestE2ERegisteredUnregisteredTargets:
    """
    End-to-end tests for registered/unregistered things target types.
    
    Tests the complete flow of creating profiles with new target types
    and verifying correct profile resolution and violation detection.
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
    
    def test_create_profile_with_registered_things_target(self, api_url):
        """
        Test creating a security profile with all/registered-things target.
        
        Validates: Requirement 1.3 - API allows attaching all/registered-things target
        """
        profile_name = f"e2e-registered-target-{uuid.uuid4().hex[:8]}"
        registered_things_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:all/registered-things"
        
        print(f"\n{'='*70}")
        print(f"  TEST: Create Profile with all/registered-things Target")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Target ARN: {registered_things_arn}")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile...")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E test for registered-things target',
                'behaviors': [
                    {
                        'name': 'message-rate-limit',
                        'metric': 'messages_sent',
                        'operator': 'greater-than',
                        'threshold': 100
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created")
            
            # Step 2: Attach all/registered-things target
            print(f"\n2. Attaching all/registered-things target...")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': registered_things_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach target: {response.text}"
            print(f"   ✓ Target attached: {registered_things_arn}")
            
            # Step 3: Verify target is attached
            print(f"\n3. Verifying target attachment...")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            assert response.status_code == 200, f"Failed to get profile: {response.text}"
            
            profile_data = response.json()
            targets = profile_data.get('targets', [])
            assert registered_things_arn in targets, f"Target not found in profile. Targets: {targets}"
            print(f"   ✓ Target verified in profile")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Profile with all/registered-things target created!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n4. Cleanup...")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_create_profile_with_unregistered_things_target(self, api_url):
        """
        Test creating a security profile with all/unregistered-things target.
        
        Validates: Requirement 2.3 - API allows attaching all/unregistered-things target
        """
        profile_name = f"e2e-unregistered-target-{uuid.uuid4().hex[:8]}"
        unregistered_things_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:all/unregistered-things"
        
        print(f"\n{'='*70}")
        print(f"  TEST: Create Profile with all/unregistered-things Target")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Target ARN: {unregistered_things_arn}")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile...")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E test for unregistered-things target',
                'behaviors': [
                    {
                        'name': 'message-rate-limit',
                        'metric': 'messages_sent',
                        'operator': 'greater-than',
                        'threshold': 100
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created")
            
            # Step 2: Attach all/unregistered-things target
            print(f"\n2. Attaching all/unregistered-things target...")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': unregistered_things_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach target: {response.text}"
            print(f"   ✓ Target attached: {unregistered_things_arn}")
            
            # Step 3: Verify target is attached
            print(f"\n3. Verifying target attachment...")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            assert response.status_code == 200, f"Failed to get profile: {response.text}"
            
            profile_data = response.json()
            targets = profile_data.get('targets', [])
            assert unregistered_things_arn in targets, f"Target not found in profile. Targets: {targets}"
            print(f"   ✓ Target verified in profile")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Profile with all/unregistered-things target created!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n4. Cleanup...")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")

    
    def test_profile_resolution_for_registered_device(self, api_url, simulator, dynamodb_resource):
        """
        Test that a registered device matches the all/registered-things profile.
        
        Flow:
        1. Create a profile with all/registered-things target
        2. Register a device in device_groups_table
        3. Send MQTT traffic that triggers a violation
        4. Verify the violation is associated with the registered-things profile
        
        Validates: Requirements 4.1, 4.2 - Registered device matches registered-things profile
        """
        run_id = uuid.uuid4().hex[:6]
        profile_name = f"e2e-reg-resolution-{run_id}"
        device_id = f"e2e-registered-device-{run_id}"
        registered_things_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:all/registered-things"
        
        device_groups_table = dynamodb_resource.Table('iot-device-anomaly-detection-device-groups')
        
        print(f"\n{'='*70}")
        print(f"  TEST: Profile Resolution for Registered Device")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Target: all/registered-things")
        
        try:
            # Step 1: Create security profile with registered-things target
            print(f"\n1. Creating security profile with all/registered-things target...")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E test for registered device resolution',
                'behaviors': [
                    {
                        'name': 'registered-message-limit',
                        'metric': 'messages_sent',
                        'operator': 'greater-than',
                        'threshold': 15
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with threshold: 15 messages")
            
            # Step 2: Attach all/registered-things target
            print(f"\n2. Attaching all/registered-things target...")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': registered_things_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach target: {response.text}"
            print(f"   ✓ Target attached")
            
            # Step 3: Register the device (add entry to device_groups_table)
            print(f"\n3. Registering device in device_groups_table...")
            device_groups_table.put_item(Item={
                'deviceId': device_id,
                'groups': [],  # Empty groups list - device is registered but not in any group
                'syncedAt': datetime.now(timezone.utc).isoformat()
            })
            print(f"   ✓ Device registered: {device_id}")
            
            # Step 4: Send MQTT traffic that exceeds threshold
            print(f"\n4. Sending MQTT traffic via IoT Core...")
            print(f"   Sending 30 messages (exceeds threshold of 15)")
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=30,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            
            # Step 5: Wait for Flink to process metrics
            print(f"\n5. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            
            assert metrics_ready, (
                f"Flink did not write metrics for device {device_id}. "
                "Check Flink application status."
            )
            
            # Step 6: Poll for violations
            print(f"\n6. Polling for violations...")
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
                    
                    if violations:
                        print(f"   Found {len(violations)} violations after {elapsed}s")
                        break
                
                print(f"   No violations yet ({elapsed}s elapsed)...")
                time.sleep(poll_interval)
                elapsed += poll_interval
            
            # Step 7: Verify violation is from the registered-things profile
            print(f"\n7. Verifying violation profile association...")
            
            profile_violations = [v for v in violations if v.get('profileName') == profile_name]
            
            if profile_violations:
                v = profile_violations[0]
                print(f"\n   ✓ VIOLATION DETECTED:")
                print(f"     Profile: {v.get('profileName')}")
                print(f"     Behavior: {v.get('behaviorName')}")
                print(f"     Actual Value: {v.get('actualValue')}")
            
            assert len(profile_violations) > 0, (
                f"Expected violation from profile '{profile_name}' for registered device. "
                f"Found violations: {[v.get('profileName') for v in violations]}"
            )
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Registered device matched registered-things profile!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n8. Cleanup...")
            
            # Remove device registration
            try:
                device_groups_table.delete_item(Key={'deviceId': device_id})
                print(f"   ✓ Removed device registration")
            except Exception as e:
                print(f"   ✗ Failed to remove device: {e}")
            
            # Delete profile
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")

    
    def test_profile_resolution_for_unregistered_device(self, api_url, simulator, dynamodb_resource):
        """
        Test that an unregistered device matches the all/unregistered-things profile.
        
        Flow:
        1. Create a profile with all/unregistered-things target
        2. Ensure device is NOT in device_groups_table (unregistered)
        3. Send MQTT traffic that triggers a violation
        4. Verify the violation is associated with the unregistered-things profile
        
        Validates: Requirements 4.1, 4.3 - Unregistered device matches unregistered-things profile
        """
        run_id = uuid.uuid4().hex[:6]
        profile_name = f"e2e-unreg-resolution-{run_id}"
        device_id = f"e2e-unregistered-device-{run_id}"
        unregistered_things_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:all/unregistered-things"
        
        device_groups_table = dynamodb_resource.Table('iot-device-anomaly-detection-device-groups')
        
        print(f"\n{'='*70}")
        print(f"  TEST: Profile Resolution for Unregistered Device")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Target: all/unregistered-things")
        
        try:
            # Step 1: Ensure device is NOT registered
            print(f"\n1. Ensuring device is not registered...")
            try:
                device_groups_table.delete_item(Key={'deviceId': device_id})
            except:
                pass
            print(f"   ✓ Device is unregistered: {device_id}")
            
            # Step 2: Create security profile with unregistered-things target
            print(f"\n2. Creating security profile with all/unregistered-things target...")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E test for unregistered device resolution',
                'behaviors': [
                    {
                        'name': 'unregistered-message-limit',
                        'metric': 'messages_sent',
                        'operator': 'greater-than',
                        'threshold': 15
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with threshold: 15 messages")
            
            # Step 3: Attach all/unregistered-things target
            print(f"\n3. Attaching all/unregistered-things target...")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': unregistered_things_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach target: {response.text}"
            print(f"   ✓ Target attached")
            
            # Step 4: Send MQTT traffic that exceeds threshold
            print(f"\n4. Sending MQTT traffic via IoT Core...")
            print(f"   Sending 30 messages (exceeds threshold of 15)")
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=30,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            
            # Step 5: Wait for Flink to process metrics
            print(f"\n5. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            
            assert metrics_ready, (
                f"Flink did not write metrics for device {device_id}. "
                "Check Flink application status."
            )
            
            # Step 6: Poll for violations
            print(f"\n6. Polling for violations...")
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
                    
                    if violations:
                        print(f"   Found {len(violations)} violations after {elapsed}s")
                        break
                
                print(f"   No violations yet ({elapsed}s elapsed)...")
                time.sleep(poll_interval)
                elapsed += poll_interval
            
            # Step 7: Verify violation is from the unregistered-things profile
            print(f"\n7. Verifying violation profile association...")
            
            profile_violations = [v for v in violations if v.get('profileName') == profile_name]
            
            if profile_violations:
                v = profile_violations[0]
                print(f"\n   ✓ VIOLATION DETECTED:")
                print(f"     Profile: {v.get('profileName')}")
                print(f"     Behavior: {v.get('behaviorName')}")
                print(f"     Actual Value: {v.get('actualValue')}")
            
            assert len(profile_violations) > 0, (
                f"Expected violation from profile '{profile_name}' for unregistered device. "
                f"Found violations: {[v.get('profileName') for v in violations]}"
            )
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Unregistered device matched unregistered-things profile!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n8. Cleanup...")
            
            # Delete profile
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")

    
    def test_violation_detection_with_correct_profile_association(self, api_url, simulator, dynamodb_resource):
        """
        Test that violations are correctly associated with the right profile
        based on device registration status.
        
        Flow:
        1. Create two profiles: one for registered-things, one for unregistered-things
        2. Create one registered device and one unregistered device
        3. Send traffic from both devices
        4. Verify each device's violations are from the correct profile
        
        Validates: Requirements 4.1, 4.2, 4.3 - Correct profile association
        """
        run_id = uuid.uuid4().hex[:6]
        registered_profile = f"e2e-reg-profile-{run_id}"
        unregistered_profile = f"e2e-unreg-profile-{run_id}"
        registered_device = f"e2e-reg-dev-{run_id}"
        unregistered_device = f"e2e-unreg-dev-{run_id}"
        
        registered_things_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:all/registered-things"
        unregistered_things_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:all/unregistered-things"
        
        device_groups_table = dynamodb_resource.Table('iot-device-anomaly-detection-device-groups')
        
        print(f"\n{'='*70}")
        print(f"  TEST: Violation Detection with Correct Profile Association")
        print(f"{'='*70}")
        print(f"  Registered Profile: {registered_profile}")
        print(f"  Unregistered Profile: {unregistered_profile}")
        print(f"  Registered Device: {registered_device}")
        print(f"  Unregistered Device: {unregistered_device}")
        
        try:
            # Step 1: Create profile for registered things
            print(f"\n1. Creating profile for registered things...")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': registered_profile,
                'description': 'Profile for registered devices',
                'behaviors': [
                    {
                        'name': 'reg-behavior',
                        'metric': 'messages_sent',
                        'operator': 'greater-than',
                        'threshold': 10
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create registered profile: {response.text}"
            
            attach_url = f"{api_url}/security-profiles/{registered_profile}/targets"
            attach_body = json.dumps({'targetArn': registered_things_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach registered target: {response.text}"
            print(f"   ✓ Created and attached registered-things profile")
            
            # Step 2: Create profile for unregistered things
            print(f"\n2. Creating profile for unregistered things...")
            create_body = json.dumps({
                'profileName': unregistered_profile,
                'description': 'Profile for unregistered devices',
                'behaviors': [
                    {
                        'name': 'unreg-behavior',
                        'metric': 'messages_sent',
                        'operator': 'greater-than',
                        'threshold': 10
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create unregistered profile: {response.text}"
            
            attach_url = f"{api_url}/security-profiles/{unregistered_profile}/targets"
            attach_body = json.dumps({'targetArn': unregistered_things_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach unregistered target: {response.text}"
            print(f"   ✓ Created and attached unregistered-things profile")
            
            # Step 3: Register one device, ensure other is not registered
            print(f"\n3. Setting up device registration status...")
            device_groups_table.put_item(Item={
                'deviceId': registered_device,
                'groups': [],
                'syncedAt': datetime.now(timezone.utc).isoformat()
            })
            print(f"   ✓ Registered device: {registered_device}")
            
            try:
                device_groups_table.delete_item(Key={'deviceId': unregistered_device})
            except:
                pass
            print(f"   ✓ Unregistered device: {unregistered_device}")
            
            # Step 4: Send traffic from both devices
            print(f"\n4. Sending MQTT traffic from both devices...")
            
            print(f"\n   Publishing from registered device...")
            simulator.publish_messages(
                device_id=registered_device,
                num_messages=25,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            
            print(f"\n   Publishing from unregistered device...")
            simulator.publish_messages(
                device_id=unregistered_device,
                num_messages=25,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            
            # Step 5: Wait for Flink to process metrics
            print(f"\n5. Waiting for Flink to aggregate metrics...")
            
            reg_metrics_ready = simulator.wait_for_metrics(
                device_id=registered_device,
                timeout_seconds=420,
                poll_interval=15
            )
            
            unreg_metrics_ready = simulator.wait_for_metrics(
                device_id=unregistered_device,
                timeout_seconds=60,  # Should be quick since Flink is already processing
                poll_interval=10
            )
            
            assert reg_metrics_ready, f"Flink did not write metrics for registered device"
            assert unreg_metrics_ready, f"Flink did not write metrics for unregistered device"
            
            # Step 6: Poll for violations from both devices
            print(f"\n6. Polling for violations...")
            
            max_wait = 300
            poll_interval = 5
            elapsed = 0
            reg_violations = []
            unreg_violations = []
            
            while elapsed < max_wait:
                # Check registered device violations
                violations_url = f"{api_url}/devices/{registered_device}/violations"
                headers = sign_request('GET', violations_url)
                response = requests.get(violations_url, headers=headers)
                if response.status_code == 200:
                    reg_violations = response.json().get('violations', [])
                
                # Check unregistered device violations
                violations_url = f"{api_url}/devices/{unregistered_device}/violations"
                headers = sign_request('GET', violations_url)
                response = requests.get(violations_url, headers=headers)
                if response.status_code == 200:
                    unreg_violations = response.json().get('violations', [])
                
                if reg_violations and unreg_violations:
                    print(f"   Found violations for both devices after {elapsed}s")
                    break
                
                print(f"   Waiting... reg={len(reg_violations)}, unreg={len(unreg_violations)} ({elapsed}s)")
                time.sleep(poll_interval)
                elapsed += poll_interval
            
            # Step 7: Verify correct profile association
            print(f"\n7. Verifying profile associations...")
            
            # Check registered device violations
            reg_profile_violations = [v for v in reg_violations if v.get('profileName') == registered_profile]
            print(f"\n   Registered device violations:")
            print(f"     Total: {len(reg_violations)}")
            print(f"     From registered-things profile: {len(reg_profile_violations)}")
            
            # Check unregistered device violations
            unreg_profile_violations = [v for v in unreg_violations if v.get('profileName') == unregistered_profile]
            print(f"\n   Unregistered device violations:")
            print(f"     Total: {len(unreg_violations)}")
            print(f"     From unregistered-things profile: {len(unreg_profile_violations)}")
            
            # Verify registered device got violations from registered profile
            assert len(reg_profile_violations) > 0, (
                f"Registered device should have violations from '{registered_profile}'. "
                f"Found profiles: {[v.get('profileName') for v in reg_violations]}"
            )
            
            # Verify unregistered device got violations from unregistered profile
            assert len(unreg_profile_violations) > 0, (
                f"Unregistered device should have violations from '{unregistered_profile}'. "
                f"Found profiles: {[v.get('profileName') for v in unreg_violations]}"
            )
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Violations correctly associated with profiles!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n8. Cleanup...")
            
            # Remove device registration
            try:
                device_groups_table.delete_item(Key={'deviceId': registered_device})
                print(f"   ✓ Removed registered device")
            except Exception as e:
                print(f"   ✗ Failed to remove registered device: {e}")
            
            # Delete profiles
            for profile in [registered_profile, unregistered_profile]:
                delete_url = f"{api_url}/security-profiles/{profile}"
                headers = sign_request('DELETE', delete_url)
                requests.delete(delete_url, headers=headers)
                print(f"   ✓ Deleted profile: {profile}")


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])
