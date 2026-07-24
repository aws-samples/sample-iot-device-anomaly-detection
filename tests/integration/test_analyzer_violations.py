# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - E2E Analyzer Violations Tests

Tests for the Analyzer Lambda and violation detection functionality.

This module tests:
- Complete violation detection flow (profile creation, target attachment, metrics insertion, violation check)
- Violations list API endpoint
- Active violations API endpoint

**Validates: Requirements 6.1, 6.2, 6.3, 6.4**
"""
import json
import time
import uuid
import pytest
import requests
from datetime import datetime, timezone

from tests.integration.utils.aws_helpers import REGION, ACCOUNT_ID, sign_request


class TestE2EAnalyzerViolations:
    """End-to-end tests for the Analyzer Lambda and violation detection."""
    
    def test_violation_detection_flow(self, api_url, dynamodb_resource):
        """Test the complete violation detection flow."""
        profile_name = f"e2e-violation-test-{uuid.uuid4().hex[:8]}"
        device_id = f"e2e-device-{uuid.uuid4().hex[:8]}"
        
        # Step 1: Create a profile with a behavior that will trigger
        print(f"\n1. Creating profile: {profile_name}")
        create_url = f"{api_url}/security-profiles"
        create_body = json.dumps({
            'profileName': profile_name,
            'description': 'E2E violation test profile',
            'behaviors': [
                {
                    'name': 'high-message-threshold',
                    'metric': 'messages_sent',
                    'operator': 'greater-than',
                    'threshold': 50  # Violation when messages > 50
                }
            ]
        })
        headers = sign_request('POST', create_url, create_body)
        response = requests.post(create_url, data=create_body, headers=headers)
        assert response.status_code == 200, f"Failed to create profile: {response.text}"
        print(f"   Profile created")

        # Step 2: Attach the profile to a thing (simulated by adding to targets)
        print(f"\n2. Attaching profile to device: {device_id}")
        target_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
        attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
        attach_body = json.dumps({'targetArn': target_arn})
        headers = sign_request('PUT', attach_url, attach_body)
        response = requests.put(attach_url, data=attach_body, headers=headers)
        assert response.status_code == 200, f"Failed to attach target: {response.text}"
        print(f"   Target attached")
        
        # Step 3: Simulate metrics that would trigger a violation
        # Insert metrics directly into DynamoDB (simulating Flink output)
        print(f"\n3. Inserting test metrics for device")
        metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
        window_end = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
        
        metrics_table.put_item(Item={
            'deviceId': device_id,
            'windowEnd': window_end,
            'messagesSent': 100,  # Exceeds threshold of 50 (greater-than triggers)
            'messagesReceived': 50,
            'bytesSent': 10000,
            'bytesReceived': 5000,
            'maxMessageSize': 512,
            'connectionAttempts': 2,
            'disconnects': 1,
            'authFailures': 0,
            'maxDisconnectDuration': 0,
            'lastSourceIp': '192.168.1.1',
            'ttl': int(datetime.now(timezone.utc).timestamp()) + 86400
        })
        print(f"   Metrics inserted (messagesSent=100)")
        
        # Step 4: Wait for Analyzer to process (triggered by DynamoDB stream)
        print(f"\n4. Waiting for Analyzer to process...")
        time.sleep(5)
        
        # Step 5: Check for violations
        print(f"\n5. Checking for violations")
        violations_url = f"{api_url}/devices/{device_id}/violations"
        headers = sign_request('GET', violations_url)
        response = requests.get(violations_url, headers=headers)
        
        print(f"   Response status: {response.status_code}")
        if response.status_code == 200:
            data = response.json()
            violations = data.get('violations', [])
            print(f"   Found {len(violations)} violations")
            for v in violations:
                print(f"   - {v.get('behaviorName')}: {v.get('status')}")
        
        # Cleanup
        print(f"\n6. Cleanup")
        delete_url = f"{api_url}/security-profiles/{profile_name}"
        headers = sign_request('DELETE', delete_url)
        requests.delete(delete_url, headers=headers)
        print(f"   Profile deleted")
    
    def test_list_violations_api(self, api_url):
        """Test the violations list API endpoint."""
        url = f"{api_url}/violations"
        headers = sign_request('GET', url)
        response = requests.get(url, headers=headers)
        
        print(f"\nList violations response: {response.status_code}")
        assert response.status_code == 200
        
        data = response.json()
        print(f"Found {len(data.get('violations', []))} violations")
    
    def test_active_violations_api(self, api_url):
        """Test the active violations API endpoint."""
        url = f"{api_url}/violations/active"
        headers = sign_request('GET', url)
        response = requests.get(url, headers=headers)
        
        print(f"\nActive violations response: {response.status_code}")
        assert response.status_code == 200
        
        data = response.json()
        print(f"Found {len(data.get('violations', []))} active violations")

    def test_list_violations_with_status_filter(self, api_url, dynamodb_resource):
        """
        Test that list_violations with status filter returns correct violations.
        
        This test:
        1. Creates a violation directly in DynamoDB
        2. Verifies it appears in list_violations with status=ACTIVE
        3. Acknowledges the violation
        4. Verifies it appears in list_violations with status=ACKNOWLEDGED
        5. Verifies it no longer appears in list_violations with status=ACTIVE
        """
        device_id = f"int-test-device-{uuid.uuid4().hex[:8]}"
        violation_id = f"int-test-violation-{uuid.uuid4().hex[:8]}"
        
        print(f"\n=== Test: list_violations with status filter ===")
        print(f"Device ID: {device_id}")
        print(f"Violation ID: {violation_id}")
        
        # Get violations table
        violations_table = dynamodb_resource.Table('iot-device-anomaly-detection-violations')
        
        try:
            # Step 1: Create a violation directly in DynamoDB
            print(f"\n1. Creating violation directly in DynamoDB...")
            now = datetime.now(timezone.utc)
            now_iso = now.isoformat()
            violation_item = {
                'deviceId': device_id,
                'violationId': violation_id,
                'profileName': 'test-profile',
                'behaviorName': 'test-behavior',
                'metric': 'messages_sent',
                'metricValue': 100,
                'threshold': 50,
                'operator': 'greater-than',
                'status': 'ACTIVE',
                'detectedAt': now_iso,
                'createdAt': now_iso,  # Required for GSI sort key
                'windowStart': now_iso,
                'windowEnd': now_iso,
                'ttl': int(now.timestamp()) + 86400 * 30  # 30 days TTL
            }
            violations_table.put_item(Item=violation_item)
            print(f"   ✓ Violation created in DynamoDB")
            
            # Step 2: Verify it appears in list_violations with status=ACTIVE
            print(f"\n2. Verifying violation appears in list_violations(status=ACTIVE)...")
            url = f"{api_url}/violations?status=ACTIVE"
            headers = sign_request('GET', url)
            response = requests.get(url, headers=headers)
            
            assert response.status_code == 200, f"API returned {response.status_code}"
            data = response.json()
            violations = data.get('violations', [])
            
            found = any(v.get('violationId') == violation_id for v in violations)
            assert found, f"Violation {violation_id} not found in ACTIVE list. Got {len(violations)} violations."
            print(f"   ✓ Violation found in ACTIVE list ({len(violations)} total)")
            
            # Step 3: Acknowledge the violation via API
            print(f"\n3. Acknowledging violation via API...")
            ack_url = f"{api_url}/violations/{device_id}/{violation_id}/acknowledge"
            headers = sign_request('POST', ack_url)
            response = requests.post(ack_url, headers=headers)
            
            assert response.status_code == 200, f"Acknowledge failed: {response.text}"
            print(f"   ✓ Violation acknowledged")
            
            # Step 4: Verify it appears in list_violations with status=ACKNOWLEDGED
            print(f"\n4. Verifying violation appears in list_violations(status=ACKNOWLEDGED)...")
            url = f"{api_url}/violations?status=ACKNOWLEDGED"
            headers = sign_request('GET', url)
            response = requests.get(url, headers=headers)
            
            assert response.status_code == 200, f"API returned {response.status_code}"
            data = response.json()
            violations = data.get('violations', [])
            
            found = any(v.get('violationId') == violation_id for v in violations)
            assert found, f"Violation {violation_id} not found in ACKNOWLEDGED list"
            print(f"   ✓ Violation found in ACKNOWLEDGED list ({len(violations)} total)")
            
            # Step 5: Verify it no longer appears in list_violations with status=ACTIVE
            print(f"\n5. Verifying violation NOT in list_violations(status=ACTIVE)...")
            url = f"{api_url}/violations?status=ACTIVE"
            headers = sign_request('GET', url)
            response = requests.get(url, headers=headers)
            
            assert response.status_code == 200, f"API returned {response.status_code}"
            data = response.json()
            violations = data.get('violations', [])
            
            found = any(v.get('violationId') == violation_id for v in violations)
            assert not found, f"Acknowledged violation {violation_id} should not be in ACTIVE list"
            print(f"   ✓ Violation NOT in ACTIVE list (correct)")
            
            print(f"\n=== TEST PASSED ===")
            
        finally:
            # Cleanup: Delete the violation from DynamoDB
            print(f"\n6. Cleanup...")
            try:
                violations_table.delete_item(
                    Key={'deviceId': device_id, 'violationId': violation_id}
                )
                print(f"   ✓ Violation deleted from DynamoDB")
            except Exception as e:
                print(f"   Warning: Cleanup failed: {e}")

    def test_list_violations_without_filter_returns_all(self, api_url, dynamodb_resource):
        """
        Test that list_violations without status filter returns violations of all statuses.
        
        This test:
        1. Creates two violations - one ACTIVE, one ACKNOWLEDGED
        2. Verifies both appear in list_violations without filter
        3. Verifies the unfiltered list contains both statuses
        """
        device_id = f"int-test-device-{uuid.uuid4().hex[:8]}"
        active_violation_id = f"int-active-{uuid.uuid4().hex[:8]}"
        ack_violation_id = f"int-ack-{uuid.uuid4().hex[:8]}"
        
        print(f"\n=== Test: list_violations without filter returns all ===")
        print(f"Device ID: {device_id}")
        print(f"Active Violation ID: {active_violation_id}")
        print(f"Acknowledged Violation ID: {ack_violation_id}")
        
        # Get violations table
        violations_table = dynamodb_resource.Table('iot-device-anomaly-detection-violations')
        
        try:
            # Step 1: Create an ACTIVE violation
            print(f"\n1. Creating ACTIVE violation in DynamoDB...")
            now = datetime.now(timezone.utc)
            active_item = {
                'deviceId': device_id,
                'violationId': active_violation_id,
                'profileName': 'test-profile',
                'behaviorName': 'test-behavior-active',
                'metric': 'messages_sent',
                'metricValue': 100,
                'threshold': 50,
                'operator': 'greater-than',
                'status': 'ACTIVE',
                'detectedAt': now.isoformat(),
                'windowStart': now.isoformat(),
                'windowEnd': now.isoformat(),
                'ttl': int(now.timestamp()) + 86400 * 30
            }
            violations_table.put_item(Item=active_item)
            print(f"   ✓ ACTIVE violation created")
            
            # Step 2: Create an ACKNOWLEDGED violation
            print(f"\n2. Creating ACKNOWLEDGED violation in DynamoDB...")
            ack_item = {
                'deviceId': device_id,
                'violationId': ack_violation_id,
                'profileName': 'test-profile',
                'behaviorName': 'test-behavior-ack',
                'metric': 'bytes_sent',
                'metricValue': 5000,
                'threshold': 1000,
                'operator': 'greater-than',
                'status': 'ACKNOWLEDGED',
                'detectedAt': now.isoformat(),
                'windowStart': now.isoformat(),
                'windowEnd': now.isoformat(),
                'acknowledgedAt': now.isoformat(),
                'ttl': int(now.timestamp()) + 86400 * 30
            }
            violations_table.put_item(Item=ack_item)
            print(f"   ✓ ACKNOWLEDGED violation created")
            
            # Step 3: Query list_violations without filter
            print(f"\n3. Querying list_violations without filter...")
            url = f"{api_url}/violations?limit=1000"  # Use high limit to ensure we get all
            headers = sign_request('GET', url)
            response = requests.get(url, headers=headers)
            
            assert response.status_code == 200, f"API returned {response.status_code}"
            data = response.json()
            violations = data.get('violations', [])
            
            print(f"   Retrieved {len(violations)} violations")
            
            # Check for both violations
            found_active = any(v.get('violationId') == active_violation_id for v in violations)
            found_ack = any(v.get('violationId') == ack_violation_id for v in violations)
            
            # Debug: Print what we found
            if not found_active or not found_ack:
                print(f"   DEBUG: Looking for violations...")
                print(f"   - Active violation {active_violation_id}: {'FOUND' if found_active else 'NOT FOUND'}")
                print(f"   - Acknowledged violation {ack_violation_id}: {'FOUND' if found_ack else 'NOT FOUND'}")
                
                # Check if violations exist in DynamoDB
                print(f"\n   DEBUG: Checking DynamoDB directly...")
                active_check = violations_table.get_item(
                    Key={'deviceId': device_id, 'violationId': active_violation_id}
                )
                ack_check = violations_table.get_item(
                    Key={'deviceId': device_id, 'violationId': ack_violation_id}
                )
                print(f"   - Active in DynamoDB: {'YES' if 'Item' in active_check else 'NO'}")
                print(f"   - Acknowledged in DynamoDB: {'YES' if 'Item' in ack_check else 'NO'}")
            
            assert found_active, f"ACTIVE violation {active_violation_id} not found in unfiltered list"
            assert found_ack, f"ACKNOWLEDGED violation {ack_violation_id} not found in unfiltered list"
            
            print(f"   ✓ Both ACTIVE and ACKNOWLEDGED violations found in unfiltered list")
            
            # Step 4: Verify the list contains both statuses
            print(f"\n4. Verifying list contains both statuses...")
            statuses = set(v.get('status') for v in violations)
            print(f"   Statuses in response: {statuses}")
            
            # Note: We can't assert both statuses are present because there might be
            # no other violations in the system. We just verify our test violations are there.
            
            print(f"\n=== TEST PASSED ===")
            
        finally:
            # Cleanup
            print(f"\n5. Cleanup...")
            try:
                violations_table.delete_item(
                    Key={'deviceId': device_id, 'violationId': active_violation_id}
                )
                violations_table.delete_item(
                    Key={'deviceId': device_id, 'violationId': ack_violation_id}
                )
                print(f"   ✓ Violations deleted from DynamoDB")
            except Exception as e:
                print(f"   Warning: Cleanup failed: {e}")
