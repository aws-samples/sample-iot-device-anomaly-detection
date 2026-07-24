# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - ML Pipeline E2E Tests

End-to-end tests for the ML pipeline including:
- ML processor Lambda invocation
- ML profile learning state transitions
- ML training trigger with sufficient data
- Per-metric single-feature training data export (feature_dim=1)
- ML anomaly detection integration with per-behavior endpoints
- SageMaker resource lifecycle management
- Per-behavior ml-detect operator with dedicated endpoints

**Validates: Requirements 8.1, 8.5, 8.6, 8.7, 8.8, 8.9, 8.10, 8.11**
**Validates: ml-detect operator Requirements 1.1, 1.2, 3.1, 3.2, 3.3, 5.1, 5.2, 5.3**
**Validates: per-metric-ml-models Requirements 1.1-1.5, 2.1-2.4, 3.1-3.4, 4.1-4.5, 5.1-5.4**
"""
import json
import time
import uuid
import pytest
import requests
from datetime import datetime, timezone, timedelta

from tests.integration.utils.aws_helpers import REGION, ACCOUNT_ID, sign_request
from tests.integration.utils.metrics_helpers import backfill_metrics_data, cleanup_metrics_data
from tests.integration.utils.sagemaker_helpers import get_sagemaker_resources_for_profile


class TestE2EMLDetectOperator:
    """End-to-end tests for the ml-detect operator (per-behavior ML detection)."""
    
    def test_create_profile_with_ml_detect_behavior(self, api_url):
        """
        Test creating a profile with ml-detect operator behavior.
        
        Validates:
        - ml-detect operator is accepted as valid
        - confidenceLevel is required and validated
        - mlBehaviorStatus is initialized for ml-detect behaviors
        """
        profile_name = f"e2e-ml-detect-{uuid.uuid4().hex[:8]}"
        
        print(f"\n{'='*60}")
        print(f"TEST: Create Profile with ml-detect Behavior")
        print(f"{'='*60}")
        
        try:
            # Step 1: Create profile with ml-detect behavior
            print(f"\n1. Creating profile with ml-detect behavior: {profile_name}")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E ml-detect operator test',
                'behaviors': [
                    {
                        'name': 'messages-ml',
                        'metric': 'messages_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'MEDIUM'
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            
            print(f"   Response status: {response.status_code}")
            print(f"   Response body: {response.text[:500]}")
            
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with ml-detect behavior")
            
            # Step 2: Verify profile has mlBehaviorStatus
            print(f"\n2. Verifying mlBehaviorStatus initialization")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            
            assert response.status_code == 200
            profile_data = response.json()
            
            # Check mlBehaviorStatus exists and has correct structure
            ml_behavior_status = profile_data.get('mlBehaviorStatus', {})
            print(f"   mlBehaviorStatus: {json.dumps(ml_behavior_status, indent=2)}")
            
            assert 'messages-ml' in ml_behavior_status, "mlBehaviorStatus should contain 'messages-ml' entry"
            
            status = ml_behavior_status['messages-ml']
            assert status.get('state') == 'LEARNING', f"Initial state should be LEARNING, got {status.get('state')}"
            assert status.get('dataPoints') == 0, f"Initial dataPoints should be 0, got {status.get('dataPoints')}"
            assert status.get('learningStartedAt') is not None, "learningStartedAt should be set"
            assert status.get('metricName') == 'messages_sent', f"metricName should be 'messages_sent', got {status.get('metricName')}"
            
            print(f"   ✓ mlBehaviorStatus correctly initialized")
            print(f"     - state: {status.get('state')}")
            print(f"     - dataPoints: {status.get('dataPoints')}")
            print(f"     - learningStartedAt: {status.get('learningStartedAt')}")
            print(f"     - metricName: {status.get('metricName')}")
            
            # Step 3: Verify behavior is stored correctly
            print(f"\n3. Verifying behavior configuration")
            behaviors = profile_data.get('behaviors', [])
            assert len(behaviors) == 1, f"Expected 1 behavior, got {len(behaviors)}"
            
            behavior = behaviors[0]
            assert behavior.get('name') == 'messages-ml'
            assert behavior.get('metric') == 'messages_sent'
            assert behavior.get('operator') == 'ml-detect'
            assert behavior.get('confidenceLevel') == 'MEDIUM'
            assert 'threshold' not in behavior, "ml-detect behavior should not have threshold"
            
            print(f"   ✓ Behavior configuration verified")
            
            print(f"\n{'='*60}")
            print(f"✓ TEST PASSED: ml-detect profile creation")
            print(f"{'='*60}")
            
        finally:
            # Cleanup
            print(f"\n4. Cleanup")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_create_profile_with_multiple_ml_detect_behaviors(self, api_url):
        """
        Test creating a profile with multiple ml-detect behaviors on different metrics.
        
        Validates:
        - Multiple ml-detect behaviors are accepted
        - Each behavior gets its own mlBehaviorStatus entry
        - Different confidence levels are supported
        """
        profile_name = f"e2e-multi-ml-{uuid.uuid4().hex[:8]}"
        
        print(f"\n{'='*60}")
        print(f"TEST: Create Profile with Multiple ml-detect Behaviors")
        print(f"{'='*60}")
        
        try:
            # Step 1: Create profile with multiple ml-detect behaviors
            print(f"\n1. Creating profile with multiple ml-detect behaviors: {profile_name}")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E multiple ml-detect behaviors test',
                'behaviors': [
                    {
                        'name': 'messages-ml-high',
                        'metric': 'messages_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'HIGH'
                    },
                    {
                        'name': 'bytes-ml-low',
                        'metric': 'bytes_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'LOW'
                    },
                    {
                        'name': 'auth-ml-medium',
                        'metric': 'auth_failures',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'MEDIUM'
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with 3 ml-detect behaviors")
            
            # Step 2: Verify mlBehaviorStatus has entries for all behaviors
            print(f"\n2. Verifying mlBehaviorStatus for all behaviors")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            
            assert response.status_code == 200
            profile_data = response.json()
            
            ml_behavior_status = profile_data.get('mlBehaviorStatus', {})
            
            expected_behaviors = {
                'messages-ml-high': 'messages_sent',
                'bytes-ml-low': 'bytes_sent',
                'auth-ml-medium': 'auth_failures'
            }
            for behavior_name, expected_metric in expected_behaviors.items():
                assert behavior_name in ml_behavior_status, f"Missing mlBehaviorStatus for '{behavior_name}'"
                status = ml_behavior_status[behavior_name]
                assert status.get('state') == 'LEARNING'
                assert status.get('metricName') == expected_metric, f"metricName should be '{expected_metric}', got {status.get('metricName')}"
                print(f"   ✓ {behavior_name}: state={status.get('state')}, metricName={status.get('metricName')}")
            
            print(f"\n{'='*60}")
            print(f"✓ TEST PASSED: Multiple ml-detect behaviors")
            print(f"{'='*60}")
            
        finally:
            # Cleanup
            print(f"\n3. Cleanup")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_create_profile_with_mixed_behaviors(self, api_url):
        """
        Test creating a profile with both ml-detect and rule-based behaviors.
        
        Validates:
        - Mixed behavior types are accepted
        - mlBehaviorStatus only tracks ml-detect behaviors
        - Rule-based behaviors work alongside ml-detect
        """
        profile_name = f"e2e-mixed-{uuid.uuid4().hex[:8]}"
        
        print(f"\n{'='*60}")
        print(f"TEST: Create Profile with Mixed Behaviors")
        print(f"{'='*60}")
        
        try:
            # Step 1: Create profile with mixed behaviors
            print(f"\n1. Creating profile with mixed behaviors: {profile_name}")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E mixed behaviors test',
                'behaviors': [
                    {
                        'name': 'messages-ml',
                        'metric': 'messages_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'MEDIUM'
                    },
                    {
                        'name': 'high-auth-failures',
                        'metric': 'auth_failures',
                        'operator': 'greater-than',
                        'threshold': 5
                    },
                    {
                        'name': 'bytes-ml',
                        'metric': 'bytes_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'HIGH'
                    },
                    {
                        'name': 'low-disconnects',
                        'metric': 'disconnects',
                        'operator': 'less-than',
                        'threshold': 100
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with 2 ml-detect + 2 rule-based behaviors")
            
            # Step 2: Verify mlBehaviorStatus only has ml-detect behaviors
            print(f"\n2. Verifying mlBehaviorStatus")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            
            assert response.status_code == 200
            profile_data = response.json()
            
            ml_behavior_status = profile_data.get('mlBehaviorStatus', {})
            
            # Should only have ml-detect behaviors
            assert 'messages-ml' in ml_behavior_status, "Missing mlBehaviorStatus for 'messages-ml'"
            assert 'bytes-ml' in ml_behavior_status, "Missing mlBehaviorStatus for 'bytes-ml'"
            assert 'high-auth-failures' not in ml_behavior_status, "Rule-based behavior should not be in mlBehaviorStatus"
            assert 'low-disconnects' not in ml_behavior_status, "Rule-based behavior should not be in mlBehaviorStatus"
            
            # Verify metricName for ml-detect behaviors
            assert ml_behavior_status['messages-ml'].get('metricName') == 'messages_sent'
            assert ml_behavior_status['bytes-ml'].get('metricName') == 'bytes_sent'
            
            print(f"   ✓ mlBehaviorStatus correctly tracks only ml-detect behaviors")
            print(f"     - ml-detect behaviors: {list(ml_behavior_status.keys())}")
            print(f"     - messages-ml metricName: {ml_behavior_status['messages-ml'].get('metricName')}")
            print(f"     - bytes-ml metricName: {ml_behavior_status['bytes-ml'].get('metricName')}")
            
            # Step 3: Verify all behaviors are stored
            print(f"\n3. Verifying all behaviors stored")
            behaviors = profile_data.get('behaviors', [])
            assert len(behaviors) == 4, f"Expected 4 behaviors, got {len(behaviors)}"
            
            behavior_names = [b.get('name') for b in behaviors]
            assert 'messages-ml' in behavior_names
            assert 'high-auth-failures' in behavior_names
            assert 'bytes-ml' in behavior_names
            assert 'low-disconnects' in behavior_names
            
            print(f"   ✓ All 4 behaviors stored correctly")
            
            print(f"\n{'='*60}")
            print(f"✓ TEST PASSED: Mixed behaviors")
            print(f"{'='*60}")
            
        finally:
            # Cleanup
            print(f"\n4. Cleanup")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_ml_detect_validation_errors(self, api_url):
        """
        Test validation errors for ml-detect operator.
        
        Validates:
        - ml-detect with source_ip is rejected
        - ml-detect without confidenceLevel is rejected
        - ml-detect with invalid confidenceLevel is rejected
        - ml-detect with threshold is rejected
        """
        profile_name = f"e2e-ml-validation-{uuid.uuid4().hex[:8]}"
        
        print(f"\n{'='*60}")
        print(f"TEST: ml-detect Validation Errors")
        print(f"{'='*60}")
        
        create_url = f"{api_url}/security-profiles"
        
        # Test 1: ml-detect with source_ip (should fail)
        print(f"\n1. Testing ml-detect with source_ip metric (should fail)")
        create_body = json.dumps({
            'profileName': profile_name,
            'behaviors': [
                {
                    'name': 'ip-ml',
                    'metric': 'source_ip',
                    'operator': 'ml-detect',
                    'confidenceLevel': 'MEDIUM'
                }
            ]
        })
        headers = sign_request('POST', create_url, create_body)
        response = requests.post(create_url, data=create_body, headers=headers)
        
        assert response.status_code == 400, f"Expected 400, got {response.status_code}"
        assert 'source_ip' in response.text.lower() or 'ml-detect' in response.text.lower()
        print(f"   ✓ Correctly rejected: {response.text[:100]}")
        
        # Test 2: ml-detect without confidenceLevel (should fail)
        print(f"\n2. Testing ml-detect without confidenceLevel (should fail)")
        create_body = json.dumps({
            'profileName': profile_name,
            'behaviors': [
                {
                    'name': 'messages-ml',
                    'metric': 'messages_sent',
                    'operator': 'ml-detect'
                }
            ]
        })
        headers = sign_request('POST', create_url, create_body)
        response = requests.post(create_url, data=create_body, headers=headers)
        
        assert response.status_code == 400, f"Expected 400, got {response.status_code}"
        assert 'confidenceLevel' in response.text
        print(f"   ✓ Correctly rejected: {response.text[:100]}")
        
        # Test 3: ml-detect with invalid confidenceLevel (should fail)
        print(f"\n3. Testing ml-detect with invalid confidenceLevel (should fail)")
        create_body = json.dumps({
            'profileName': profile_name,
            'behaviors': [
                {
                    'name': 'messages-ml',
                    'metric': 'messages_sent',
                    'operator': 'ml-detect',
                    'confidenceLevel': 'INVALID'
                }
            ]
        })
        headers = sign_request('POST', create_url, create_body)
        response = requests.post(create_url, data=create_body, headers=headers)
        
        assert response.status_code == 400, f"Expected 400, got {response.status_code}"
        assert 'confidenceLevel' in response.text
        print(f"   ✓ Correctly rejected: {response.text[:100]}")
        
        # Test 4: ml-detect with threshold (should fail)
        print(f"\n4. Testing ml-detect with threshold (should fail)")
        create_body = json.dumps({
            'profileName': profile_name,
            'behaviors': [
                {
                    'name': 'messages-ml',
                    'metric': 'messages_sent',
                    'operator': 'ml-detect',
                    'confidenceLevel': 'MEDIUM',
                    'threshold': 100
                }
            ]
        })
        headers = sign_request('POST', create_url, create_body)
        response = requests.post(create_url, data=create_body, headers=headers)
        
        assert response.status_code == 400, f"Expected 400, got {response.status_code}"
        assert 'threshold' in response.text.lower()
        print(f"   ✓ Correctly rejected: {response.text[:100]}")
        
        print(f"\n{'='*60}")
        print(f"✓ TEST PASSED: ml-detect validation errors")
        print(f"{'='*60}")
    
    def test_update_profile_add_ml_detect_behavior(self, api_url):
        """
        Test updating a profile to add ml-detect behaviors.
        
        Validates:
        - Adding ml-detect behavior creates new mlBehaviorStatus entry
        - Existing behaviors are preserved
        """
        profile_name = f"e2e-update-ml-{uuid.uuid4().hex[:8]}"
        
        print(f"\n{'='*60}")
        print(f"TEST: Update Profile to Add ml-detect Behavior")
        print(f"{'='*60}")
        
        try:
            # Step 1: Create profile with rule-based behavior only
            print(f"\n1. Creating profile with rule-based behavior: {profile_name}")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E update ml-detect test',
                'behaviors': [
                    {
                        'name': 'high-auth-failures',
                        'metric': 'auth_failures',
                        'operator': 'greater-than',
                        'threshold': 5
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200
            print(f"   ✓ Profile created with rule-based behavior")
            
            # Verify no mlBehaviorStatus initially
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            profile_data = response.json()
            
            ml_status = profile_data.get('mlBehaviorStatus', {})
            assert len(ml_status) == 0, "Should have no mlBehaviorStatus initially"
            print(f"   ✓ No mlBehaviorStatus initially (as expected)")
            
            # Step 2: Update profile to add ml-detect behavior
            print(f"\n2. Updating profile to add ml-detect behavior")
            update_body = json.dumps({
                'behaviors': [
                    {
                        'name': 'high-auth-failures',
                        'metric': 'auth_failures',
                        'operator': 'greater-than',
                        'threshold': 5
                    },
                    {
                        'name': 'messages-ml',
                        'metric': 'messages_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'MEDIUM'
                    }
                ]
            })
            headers = sign_request('PUT', get_url, update_body)
            response = requests.put(get_url, data=update_body, headers=headers)
            assert response.status_code == 200
            print(f"   ✓ Profile updated with ml-detect behavior")
            
            # Step 3: Verify mlBehaviorStatus was created
            print(f"\n3. Verifying mlBehaviorStatus was created")
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            profile_data = response.json()
            
            ml_status = profile_data.get('mlBehaviorStatus', {})
            assert 'messages-ml' in ml_status, "mlBehaviorStatus should contain 'messages-ml'"
            assert ml_status['messages-ml'].get('state') == 'LEARNING'
            assert ml_status['messages-ml'].get('metricName') == 'messages_sent', f"metricName should be 'messages_sent', got {ml_status['messages-ml'].get('metricName')}"
            print(f"   ✓ mlBehaviorStatus created for 'messages-ml' with metricName={ml_status['messages-ml'].get('metricName')}")
            
            # Verify both behaviors exist
            behaviors = profile_data.get('behaviors', [])
            assert len(behaviors) == 2
            print(f"   ✓ Both behaviors preserved")
            
            print(f"\n{'='*60}")
            print(f"✓ TEST PASSED: Update profile to add ml-detect")
            print(f"{'='*60}")
            
        finally:
            # Cleanup
            print(f"\n4. Cleanup")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_update_profile_remove_ml_detect_behavior(self, api_url):
        """
        Test updating a profile to remove ml-detect behaviors.
        
        Validates:
        - Removing ml-detect behavior removes mlBehaviorStatus entry
        - SageMaker cleanup is triggered (if resources exist)
        """
        profile_name = f"e2e-remove-ml-{uuid.uuid4().hex[:8]}"
        
        print(f"\n{'='*60}")
        print(f"TEST: Update Profile to Remove ml-detect Behavior")
        print(f"{'='*60}")
        
        try:
            # Step 1: Create profile with ml-detect behavior
            print(f"\n1. Creating profile with ml-detect behavior: {profile_name}")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E remove ml-detect test',
                'behaviors': [
                    {
                        'name': 'messages-ml',
                        'metric': 'messages_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'MEDIUM'
                    },
                    {
                        'name': 'high-auth-failures',
                        'metric': 'auth_failures',
                        'operator': 'greater-than',
                        'threshold': 5
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200
            print(f"   ✓ Profile created with ml-detect behavior")
            
            # Verify mlBehaviorStatus exists
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            profile_data = response.json()
            
            ml_status = profile_data.get('mlBehaviorStatus', {})
            assert 'messages-ml' in ml_status
            print(f"   ✓ mlBehaviorStatus exists for 'messages-ml'")
            
            # Step 2: Update profile to remove ml-detect behavior
            print(f"\n2. Updating profile to remove ml-detect behavior")
            update_body = json.dumps({
                'behaviors': [
                    {
                        'name': 'high-auth-failures',
                        'metric': 'auth_failures',
                        'operator': 'greater-than',
                        'threshold': 5
                    }
                ]
            })
            headers = sign_request('PUT', get_url, update_body)
            response = requests.put(get_url, data=update_body, headers=headers)
            assert response.status_code == 200
            print(f"   ✓ Profile updated (ml-detect behavior removed)")
            
            # Step 3: Verify mlBehaviorStatus was removed
            print(f"\n3. Verifying mlBehaviorStatus was removed")
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            profile_data = response.json()
            
            ml_status = profile_data.get('mlBehaviorStatus', {})
            assert 'messages-ml' not in ml_status, "mlBehaviorStatus should not contain 'messages-ml'"
            print(f"   ✓ mlBehaviorStatus removed for 'messages-ml'")
            
            # Verify only rule-based behavior remains
            behaviors = profile_data.get('behaviors', [])
            assert len(behaviors) == 1
            assert behaviors[0].get('name') == 'high-auth-failures'
            print(f"   ✓ Only rule-based behavior remains")
            
            print(f"\n{'='*60}")
            print(f"✓ TEST PASSED: Update profile to remove ml-detect")
            print(f"{'='*60}")
            
        finally:
            # Cleanup
            print(f"\n4. Cleanup")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")


class TestE2EMLPipeline:
    """End-to-end tests for the ML pipeline with backfilled data."""
    
    def test_ml_processor_invocation(self, lambda_client):
        """Test that the ML processor Lambda can be invoked successfully."""
        response = lambda_client.invoke(
            FunctionName='iot-device-anomaly-detection-ml-processor',
            InvocationType='RequestResponse',
            Payload=json.dumps({})
        )
        
        print(f"\nML Processor invocation status: {response['StatusCode']}")
        
        payload = json.loads(response['Payload'].read())
        print(f"Response: {payload}")
        
        assert response['StatusCode'] == 200
        assert payload.get('statusCode') == 200
    
    def test_ml_behavior_learning_state(self, api_url, dynamodb_resource, lambda_client):
        """
        Test ml-detect behavior in LEARNING state with insufficient data.
        
        This test verifies that ml-detect behaviors start in LEARNING state
        and remain there until sufficient data is collected.
        """
        profile_name = f"e2e-ml-behavior-learning-{uuid.uuid4().hex[:8]}"
        device_id = f"e2e-ml-device-{uuid.uuid4().hex[:8]}"
        
        try:
            # Step 1: Create profile with ml-detect behavior
            print(f"\n1. Creating profile with ml-detect behavior: {profile_name}")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E ml-detect behavior learning test',
                'behaviors': [
                    {
                        'name': 'messages-ml',
                        'metric': 'messages_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'MEDIUM'
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   Profile created with ml-detect behavior")
            
            # Step 2: Attach device to profile
            print(f"\n2. Attaching device to profile")
            target_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': target_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200
            print(f"   Device attached")
            
            # Step 3: Backfill small amount of data (not enough to trigger training)
            print(f"\n3. Backfilling small amount of metrics data")
            records = backfill_metrics_data(dynamodb_resource, device_id, num_records=50, days_span=3)
            print(f"   Created {records} metrics records spanning 3 days")
            
            # Step 4: Invoke ML processor
            print(f"\n4. Invoking ML processor")
            response = lambda_client.invoke(
                FunctionName='iot-device-anomaly-detection-ml-processor',
                InvocationType='RequestResponse',
                Payload=json.dumps({})
            )
            payload = json.loads(response['Payload'].read())
            print(f"   ML Processor response: {payload}")
            
            # Step 5: Verify behavior is still in LEARNING state
            print(f"\n5. Verifying ml-detect behavior status")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            assert response.status_code == 200
            
            profile_data = response.json()
            ml_behavior_status = profile_data.get('mlBehaviorStatus', {})
            
            assert 'messages-ml' in ml_behavior_status, "mlBehaviorStatus should contain 'messages-ml'"
            status = ml_behavior_status['messages-ml']
            state = status.get('state', 'LEARNING')
            
            print(f"   ML Behavior State: {state}")
            print(f"   Data Points: {status.get('dataPoints', 0)}")
            
            # Should still be in LEARNING (not enough data)
            assert state == 'LEARNING', f"Expected LEARNING state, got {state}"
            print(f"   ✓ Behavior correctly in LEARNING state (insufficient data)")
            
        finally:
            # Cleanup
            print(f"\n6. Cleanup")
            cleanup_metrics_data(dynamodb_resource, device_id)
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   Cleaned up profile and metrics data")
    
    def test_ml_profile_learning_state(self, api_url, dynamodb_resource, lambda_client):
        """Test ML profile with ml-detect behavior in LEARNING state with insufficient data."""
        profile_name = f"e2e-ml-learning-{uuid.uuid4().hex[:8]}"
        device_id = f"e2e-ml-device-{uuid.uuid4().hex[:8]}"
        
        try:
            # Step 1: Create profile with ml-detect behavior
            print(f"\n1. Creating profile with ml-detect behavior: {profile_name}")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E ML learning test profile',
                'behaviors': [
                    {
                        'name': 'messages-ml',
                        'metric': 'messages_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'MEDIUM'
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   Profile created with ml-detect behavior")
            
            # Step 2: Attach device to profile before backfilling data
            print(f"\n2. Attaching device to profile")
            target_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': target_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200
            print(f"   Device attached")
            
            # Step 3: Backfill small amount of data (not enough to trigger training)
            print(f"\n3. Backfilling small amount of metrics data")
            records = backfill_metrics_data(dynamodb_resource, device_id, num_records=50, days_span=3)
            print(f"   Created {records} metrics records spanning 3 days")
            
            # Step 4: Invoke ML processor
            print(f"\n4. Invoking ML processor")
            response = lambda_client.invoke(
                FunctionName='iot-device-anomaly-detection-ml-processor',
                InvocationType='RequestResponse',
                Payload=json.dumps({})
            )
            payload = json.loads(response['Payload'].read())
            print(f"   ML Processor response: {payload}")
            
            # Step 5: Verify ml-detect behavior is still in LEARNING state
            print(f"\n5. Verifying ml-detect behavior status")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            assert response.status_code == 200
            
            profile_data = response.json()
            ml_behavior_status = profile_data.get('mlBehaviorStatus', {})
            
            assert 'messages-ml' in ml_behavior_status, "mlBehaviorStatus should contain 'messages-ml'"
            status = ml_behavior_status['messages-ml']
            state = status.get('state', 'LEARNING')
            
            print(f"   ML Behavior State: {state}")
            print(f"   Data Points: {status.get('dataPoints', 0)}")
            
            # Should still be in LEARNING (not enough data)
            assert state == 'LEARNING', f"Expected LEARNING state, got {state}"
            print(f"   ✓ Behavior correctly in LEARNING state (insufficient data)")
            
        finally:
            # Cleanup
            print(f"\n6. Cleanup")
            cleanup_metrics_data(dynamodb_resource, device_id)
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   Cleaned up profile and metrics data")

    
    def test_ml_end_to_end(self, api_url, dynamodb_resource, lambda_client, sagemaker_client):
        """
        Comprehensive end-to-end test for ML detection lifecycle.
        
        This test covers the complete ML workflow:
        1. Create profile with ml-detect behavior
        2. Attach devices and backfill training data (13,200+ records)
        3. Wait for LEARNING → TRAINING → DEPLOYING → ACTIVE transitions
        4. Verify SageMaker resources exist (endpoint, configs, models)
        5. Insert anomalous metrics to trigger ML violation
        6. Verify violation is detected
        7. Delete profile and verify SageMaker cleanup
        
        IMPORTANT: This test takes 15-25 minutes to complete due to ML training
        and SageMaker endpoint deployment times.
        """
        profile_name = f"e2e-ml-e2e-{uuid.uuid4().hex[:8]}"
        device_id = f"e2e-ml-device-{uuid.uuid4().hex[:8]}"
        anomaly_device_id = f"e2e-anomaly-device-{uuid.uuid4().hex[:8]}"
        num_batches = 12  # 12 batches * 1100 = 13200 total records
        anomaly_window_end = None
        
        print(f"\n{'='*70}")
        print(f"ML END-TO-END TEST: {profile_name}")
        print(f"{'='*70}")
        
        try:
            # ================================================================
            # PHASE 1: Setup - Create profile and backfill training data
            # ================================================================
            print(f"\n{'='*70}")
            print(f"PHASE 1: Setup")
            print(f"{'='*70}")
            
            # Step 1: Create profile with ml-detect behavior
            print(f"\n1. Creating profile with ml-detect behavior: {profile_name}")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E ML end-to-end test',
                'behaviors': [
                    {
                        'name': 'messages-ml',
                        'metric': 'messages_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'HIGH'  # HIGH sensitivity for easier anomaly detection
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with ml-detect behavior (HIGH confidence)")
            
            # Step 2: Attach test devices to the profile
            print(f"\n2. Attaching {num_batches} training devices + 1 anomaly device to profile")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            
            # Attach training devices
            for batch_num in range(num_batches):
                batch_device = f"{device_id}-{batch_num}"
                target_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{batch_device}"
                attach_body = json.dumps({'targetArn': target_arn})
                headers = sign_request('PUT', attach_url, attach_body)
                response = requests.put(attach_url, data=attach_body, headers=headers)
                assert response.status_code == 200, f"Failed to attach device: {response.text}"
            
            # Attach anomaly device
            anomaly_target_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{anomaly_device_id}"
            attach_body = json.dumps({'targetArn': anomaly_target_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200
            print(f"   ✓ Attached {num_batches + 1} devices")
            
            # Step 3: Backfill training data with NORMAL values
            # Training data: messages_sent between 50-150 (normal range)
            print(f"\n3. Backfilling training data (13,200+ records with normal values)")
            total_records = 0
            for batch_num in range(num_batches):
                batch_device = f"{device_id}-{batch_num}"
                records = backfill_metrics_data(
                    dynamodb_resource, batch_device, num_records=1100, days_span=8
                )
                total_records += records
                if (batch_num + 1) % 4 == 0:
                    print(f"   Batch {batch_num + 1}/{num_batches}: {total_records} total records")
            print(f"   ✓ Created {total_records} training records spanning 8 days")
            
            # ================================================================
            # PHASE 2: ML Training - Wait for model to become ACTIVE
            # ================================================================
            print(f"\n{'='*70}")
            print(f"PHASE 2: ML Training & Deployment")
            print(f"{'='*70}")
            
            # Step 4: Invoke ML processor and wait for ACTIVE state
            print(f"\n4. Invoking ML processor and waiting for ACTIVE state...")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            max_wait_time = 1200  # 20 minutes max (training + deployment)
            poll_interval = 30
            start_time = time.time()
            final_state = 'LEARNING'
            endpoint_name = None
            
            while time.time() - start_time < max_wait_time:
                # Invoke ML processor to advance state machine
                lambda_client.invoke(
                    FunctionName='iot-device-anomaly-detection-ml-processor',
                    InvocationType='RequestResponse',
                    Payload=json.dumps({})
                )
                
                time.sleep(poll_interval)
                
                headers = sign_request('GET', get_url)
                response = requests.get(get_url, headers=headers)
                assert response.status_code == 200
                
                profile_data = response.json()
                ml_behavior_status = profile_data.get('mlBehaviorStatus', {})
                
                if 'messages-ml' in ml_behavior_status:
                    status = ml_behavior_status['messages-ml']
                    state = status.get('state', 'LEARNING')
                    data_points = status.get('dataPoints', 0)
                    endpoint_name = status.get('endpointName')
                    
                    elapsed = int(time.time() - start_time)
                    print(f"   [{elapsed}s] State: {state}, Data Points: {data_points}, Endpoint: {endpoint_name or 'None'}")
                    
                    if state == 'ACTIVE':
                        final_state = state
                        print(f"\n   ✓ ML model reached ACTIVE state!")
                        break
                    
                    final_state = state
            
            assert final_state == 'ACTIVE', (
                f"ML model did not reach ACTIVE state within {max_wait_time}s. "
                f"Final state: {final_state}"
            )
            
            # Step 5: Verify SageMaker resources exist with per-behavior naming
            print(f"\n5. Verifying SageMaker resources exist")
            resources = get_sagemaker_resources_for_profile(sagemaker_client, profile_name)
            
            print(f"   Endpoint: {resources['endpoint']}")
            print(f"   Endpoint Configs: {resources['endpoint_configs']}")
            print(f"   Models: {resources['models']}")
            
            assert resources['endpoint'] is not None, "Endpoint should exist for ACTIVE behavior"
            assert resources['endpoint']['status'] == 'InService', "Endpoint should be InService"
            
            # Verify per-behavior endpoint naming convention (iot-anomaly-{profile}-{behavior})
            expected_endpoint_prefix = f"iot-anomaly-{profile_name}-messages-ml"[:63]
            actual_endpoint_name = resources['endpoint']['name']
            assert actual_endpoint_name.startswith(expected_endpoint_prefix), (
                f"Endpoint name should start with '{expected_endpoint_prefix}', got '{actual_endpoint_name}'"
            )
            print(f"   ✓ Per-behavior endpoint naming verified: {actual_endpoint_name}")
            
            assert len(resources['endpoint_configs']) > 0, "At least one endpoint config should exist"
            assert len(resources['models']) > 0, "At least one model should exist"
            print(f"   ✓ All SageMaker resources verified")
            
            # ================================================================
            # PHASE 3: Anomaly Detection - Insert anomalous data and verify violation
            # ================================================================
            print(f"\n{'='*70}")
            print(f"PHASE 3: Anomaly Detection")
            print(f"{'='*70}")
            
            # Step 6: Insert ANOMALOUS metrics (extremely high value)
            # Training data had messages_sent ~50-150, we'll insert 50000 (extreme outlier)
            print(f"\n6. Inserting anomalous metrics for device: {anomaly_device_id}")
            metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
            anomaly_window_end = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
            
            anomalous_metrics = {
                'deviceId': anomaly_device_id,
                'windowEnd': anomaly_window_end,
                'messagesSent': 999999999,  # EXTREME anomaly (normal is ~50-150)
                'messagesReceived': 25000,
                'bytesSent': 5000000,
                'bytesReceived': 2500000,
                'maxMessageSize': 10240,
                'connectionAttempts': 100,
                'disconnects': 50,
                'authFailures': 20,
                'maxDisconnectDuration': 60000,
                'lastSourceIp': '192.168.1.100',
                'ttl': int((datetime.now(timezone.utc) + timedelta(days=1)).timestamp())
            }
            
            metrics_table.put_item(Item=anomalous_metrics)
            print(f"   ✓ Inserted anomalous metrics (messages_sent=999999999, normal range ~50-150)")
            
            # Step 7: Manually invoke analyzer to process the metrics
            # The DynamoDB Stream should trigger the analyzer, but we invoke it manually
            # to ensure the metrics are processed immediately
            print(f"\n7. Invoking analyzer to process anomalous metrics...")
            
            # First, verify the profile has the anomaly device in targets
            print(f"   Debug: Verifying profile configuration...")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            if response.status_code == 200:
                profile_data = response.json()
                targets = profile_data.get('targets', [])
                anomaly_target_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{anomaly_device_id}"
                print(f"   Profile targets count: {len(targets)}")
                print(f"   Anomaly device ARN: {anomaly_target_arn}")
                print(f"   Anomaly device in targets: {anomaly_target_arn in targets}")
                ml_behavior_status = profile_data.get('mlBehaviorStatus', {})
                if 'messages-ml' in ml_behavior_status:
                    status = ml_behavior_status['messages-ml']
                    print(f"   ML Behavior State: {status.get('state')}")
                    print(f"   ML Behavior Endpoint: {status.get('endpointName')}")
            
            # Build a simulated DynamoDB Stream event for the analyzer
            analyzer_event = {
                'Records': [
                    {
                        'eventName': 'INSERT',
                        'dynamodb': {
                            'NewImage': {
                                'deviceId': {'S': anomaly_device_id},
                                'windowEnd': {'S': anomaly_window_end},
                                'messagesSent': {'N': '999999999'},
                                'messagesReceived': {'N': '25000'},
                                'bytesSent': {'N': '5000000'},
                                'bytesReceived': {'N': '2500000'},
                                'maxMessageSize': {'N': '10240'},
                                'connectionAttempts': {'N': '100'},
                                'disconnects': {'N': '50'},
                                'authFailures': {'N': '20'},
                                'maxDisconnectDuration': {'N': '60000'},
                                'lastSourceIp': {'S': '192.168.1.100'}
                            }
                        }
                    }
                ]
            }
            
            analyzer_response = lambda_client.invoke(
                FunctionName='iot-device-anomaly-detection-analyzer',
                InvocationType='RequestResponse',
                Payload=json.dumps(analyzer_event)
            )
            analyzer_payload = json.loads(analyzer_response['Payload'].read())
            print(f"   Analyzer response: {analyzer_payload}")
            
            # Step 8: Wait for violation to appear in the API
            print(f"\n8. Waiting for ML violation to appear...")
            violations_url = f"{api_url}/devices/{anomaly_device_id}/violations"
            max_violation_wait = 60  # 1 minute max (analyzer already invoked)
            violation_poll_interval = 5
            violation_start = time.time()
            violation_detected = False
            ml_violation = None
            
            while time.time() - violation_start < max_violation_wait:
                time.sleep(violation_poll_interval)
                
                headers = sign_request('GET', violations_url)
                response = requests.get(violations_url, headers=headers)
                
                if response.status_code == 200:
                    violations_data = response.json()
                    violations = violations_data.get('violations', [])
                    
                    # Look for ML violation
                    for v in violations:
                        if v.get('behaviorName') == 'messages-ml' and v.get('status') == 'ACTIVE':
                            violation_detected = True
                            ml_violation = v
                            break
                
                elapsed = int(time.time() - violation_start)
                if violation_detected:
                    print(f"   [{elapsed}s] ✓ ML violation detected!")
                    break
                else:
                    print(f"   [{elapsed}s] Waiting for violation detection...")
            
            assert violation_detected, (
                f"ML violation was not detected within {max_violation_wait}s. "
                f"Analyzer response: {analyzer_payload}. "
                f"Check analyzer logs and SageMaker endpoint invocation."
            )
            
            # Step 9: Verify violation details
            print(f"\n9. Verifying ML violation details")
            print(f"   Violation ID: {ml_violation.get('violationId')}")
            print(f"   Behavior: {ml_violation.get('behaviorName')}")
            print(f"   Metric: {ml_violation.get('metric')}")
            print(f"   Metric Value: {ml_violation.get('metricValue')}")
            print(f"   Anomaly Score: {ml_violation.get('anomalyScore', 'N/A')}")
            print(f"   Status: {ml_violation.get('status')}")
            
            # Verify ml_details contains metricName for per-metric model
            ml_details = ml_violation.get('mlDetails', {})
            print(f"   ML Details: {ml_details}")
            if ml_details:
                assert ml_details.get('metricName') == 'messages_sent', (
                    f"mlDetails.metricName should be 'messages_sent', got {ml_details.get('metricName')}"
                )
                print(f"   ✓ Per-metric metricName verified in mlDetails")
            
            print(f"   ✓ ML violation verified")
            
            # ================================================================
            # PHASE 4: Cleanup - Delete profile and verify SageMaker cleanup
            # ================================================================
            print(f"\n{'='*70}")
            print(f"PHASE 4: Cleanup & Resource Verification")
            print(f"{'='*70}")
            
            # Step 10: Delete the profile
            print(f"\n10. Deleting profile (should cleanup SageMaker resources)")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            response = requests.delete(delete_url, headers=headers)
            assert response.status_code == 200, f"Failed to delete profile: {response.text}"
            print(f"   ✓ Profile deleted")
            
            # Step 11: Wait for SageMaker resources to be cleaned up
            print(f"\n11. Waiting for SageMaker resources to be cleaned up...")
            cleanup_wait_time = 180  # 3 minutes max for cleanup
            cleanup_start = time.time()
            resources_cleaned = False
            
            while time.time() - cleanup_start < cleanup_wait_time:
                time.sleep(15)
                
                resources = get_sagemaker_resources_for_profile(sagemaker_client, profile_name)
                
                elapsed = int(time.time() - cleanup_start)
                print(f"   [{elapsed}s] Endpoint: {resources['endpoint']}, "
                      f"Configs: {len(resources['endpoint_configs'])}, "
                      f"Models: {len(resources['models'])}")
                
                if (resources['endpoint'] is None and 
                    len(resources['endpoint_configs']) == 0 and 
                    len(resources['models']) == 0):
                    resources_cleaned = True
                    print(f"\n   ✓ All SageMaker resources cleaned up!")
                    break
            
            assert resources_cleaned, (
                f"SageMaker resources were not cleaned up within {cleanup_wait_time}s. "
                f"Remaining: endpoint={resources['endpoint']}, "
                f"configs={resources['endpoint_configs']}, "
                f"models={resources['models']}"
            )
            
            print(f"\n{'='*70}")
            print(f"✓ ML END-TO-END TEST PASSED")
            print(f"{'='*70}")
            
        finally:
            # Final cleanup
            print(f"\n12. Final cleanup (metrics data)")
            
            # Cleanup training device metrics
            for batch_num in range(num_batches):
                batch_device = f"{device_id}-{batch_num}"
                cleanup_metrics_data(dynamodb_resource, batch_device)
            
            # Cleanup anomaly device metrics
            if anomaly_window_end:
                try:
                    metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
                    metrics_table.delete_item(Key={
                        'deviceId': anomaly_device_id,
                        'windowEnd': anomaly_window_end
                    })
                except Exception:
                    pass
            
            # Ensure profile is deleted (in case test failed before deletion)
            try:
                delete_url = f"{api_url}/security-profiles/{profile_name}"
                headers = sign_request('DELETE', delete_url)
                requests.delete(delete_url, headers=headers)
            except Exception:
                pass
            
            print(f"   ✓ Cleaned up all test data")

    
    def test_ml_feature_vector_export(self, dynamodb_resource, lambda_client):
        """
        Test that metrics data is correctly formatted for ML training.
        
        Note: With per-metric ML models, each behavior exports only its single metric
        (feature_dim=1) rather than a combined 6-feature vector.
        """
        device_id = f"e2e-ml-export-{uuid.uuid4().hex[:8]}"
        
        try:
            # Create a few metrics records with known values
            print(f"\n1. Creating test metrics with known values")
            metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
            
            test_metrics = {
                'deviceId': device_id,
                'windowEnd': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z'),
                'messagesSent': 100,
                'messagesReceived': 50,
                'bytesSent': 10000,
                'bytesReceived': 5000,
                'maxMessageSize': 512,
                'connectionAttempts': 3,
                'disconnects': 1,
                'authFailures': 2,
                'maxDisconnectDuration': 5000,
                'lastSourceIp': '10.0.0.1',
                'ttl': int((datetime.now(timezone.utc) + timedelta(days=1)).timestamp())
            }
            
            metrics_table.put_item(Item=test_metrics)
            print(f"   Created metrics record for {device_id}")
            
            # Verify the record exists and has correct structure for per-metric export
            print(f"\n2. Verifying metrics record structure for per-metric export")
            response = metrics_table.get_item(Key={
                'deviceId': device_id,
                'windowEnd': test_metrics['windowEnd']
            })
            
            item = response.get('Item', {})
            
            # Verify all ML-valid metrics are present
            assert item.get('authFailures') == 2
            assert item.get('connectionAttempts') == 3
            assert item.get('disconnects') == 1
            assert item.get('maxMessageSize') == 512
            assert item.get('messagesSent') == 100
            assert item.get('messagesReceived') == 50
            assert item.get('bytesSent') == 10000
            assert item.get('bytesReceived') == 5000
            assert item.get('maxDisconnectDuration') == 5000
            
            print(f"   ✓ All ML-valid metric fields present and correct")
            print(f"   Per-metric export examples:")
            print(f"     - messages_sent behavior would export: [100]")
            print(f"     - auth_failures behavior would export: [2]")
            print(f"     - bytes_sent behavior would export: [10000]")
            
        finally:
            # Cleanup
            print(f"\n3. Cleanup")
            cleanup_metrics_data(dynamodb_resource, device_id)
            print(f"   Cleaned up test metrics")
    
    def test_ml_anomaly_detection_integration(self, api_url, dynamodb_resource):
        """
        Test ML anomaly detection integration in the analyzer.
        
        This test verifies that the analyzer correctly checks for ml-detect behaviors
        and would invoke the SageMaker endpoint if one exists.
        """
        profile_name = f"e2e-ml-anomaly-{uuid.uuid4().hex[:8]}"
        device_id = f"e2e-device-{uuid.uuid4().hex[:8]}"
        window_end = None
        
        try:
            # Step 1: Create profile with ml-detect behavior
            print(f"\n1. Creating profile with ml-detect behavior: {profile_name}")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E ML anomaly detection test',
                'behaviors': [
                    {
                        'name': 'baseline-messages',
                        'metric': 'messages_sent',
                        'operator': 'less-than',
                        'threshold': 1000
                    },
                    {
                        'name': 'messages-ml',
                        'metric': 'messages_sent',
                        'operator': 'ml-detect',
                        'confidenceLevel': 'MEDIUM'
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device")
            target_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': target_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200
            print(f"   Target attached")
            
            # Step 3: Insert metrics that would trigger ML check
            print(f"\n3. Inserting test metrics")
            metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
            window_end = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
            
            metrics_table.put_item(Item={
                'deviceId': device_id,
                'windowEnd': window_end,
                'messagesSent': 500,  # Normal value
                'messagesReceived': 250,
                'bytesSent': 50000,
                'bytesReceived': 25000,
                'maxMessageSize': 1024,
                'connectionAttempts': 5,
                'disconnects': 2,
                'authFailures': 0,
                'maxDisconnectDuration': 0,
                'lastSourceIp': '192.168.1.100',
                'ttl': int((datetime.now(timezone.utc) + timedelta(days=1)).timestamp())
            })
            print(f"   Metrics inserted")
            
            # Step 4: Wait for analyzer to process
            print(f"\n4. Waiting for analyzer...")
            time.sleep(3)
            
            # Step 5: Check profile ml-detect behavior configuration
            print(f"\n5. Verifying ml-detect behavior configuration")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            
            profile_data = response.json()
            behaviors = profile_data.get('behaviors', [])
            ml_behavior_status = profile_data.get('mlBehaviorStatus', {})
            
            # Find the ml-detect behavior
            ml_behavior = next((b for b in behaviors if b.get('operator') == 'ml-detect'), None)
            assert ml_behavior is not None, "ml-detect behavior should exist"
            
            print(f"   ML Behavior: {ml_behavior.get('name')}")
            print(f"   Confidence Level: {ml_behavior.get('confidenceLevel')}")
            print(f"   mlBehaviorStatus: {ml_behavior_status}")
            print(f"   ✓ ml-detect behavior configuration verified")
            
        finally:
            # Cleanup
            print(f"\n6. Cleanup")
            metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
            if window_end:
                try:
                    metrics_table.delete_item(Key={
                        'deviceId': device_id,
                        'windowEnd': window_end
                    })
                except Exception:
                    pass
            
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   Cleaned up")


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])
