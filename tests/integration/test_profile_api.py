# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Profile API E2E Tests

End-to-end tests for the Security Profile API.

These tests verify the actual deployed system by calling real AWS endpoints.
They test the complete CRUD flow for security profiles.

Prerequisites:
- Stack deployed to AWS account in us-west-2
- AWS credentials configured with appropriate permissions
- Stack name: iot-device-anomaly-detection

Run with: pytest tests/e2e/test_profile_api.py -v -s

**Validates: Requirements 3.1, 3.2, 3.3, 3.4, 3.5**
**Validates: ml-detect operator Requirements 1.1, 1.2, 7.1, 7.2, 7.3**
"""
import json
import uuid
import pytest
import requests

from tests.integration.utils.aws_helpers import sign_request


class TestE2EProfileAPI:
    """End-to-end tests for the Security Profile API."""
    
    @pytest.fixture
    def unique_profile_name(self):
        """Generate a unique profile name for testing."""
        return f"e2e-test-profile-{uuid.uuid4().hex[:8]}"
    
    def test_create_profile(self, api_url, unique_profile_name):
        """Test creating a security profile via the API."""
        url = f"{api_url}/security-profiles"
        body = json.dumps({
            'profileName': unique_profile_name,
            'description': 'E2E test profile',
            'behaviors': [
                {
                    'name': 'high-message-rate',
                    'metric': 'messages_sent',
                    'operator': 'less-than',
                    'threshold': 1000
                },
                {
                    'name': 'auth-failures',
                    'metric': 'auth_failures',
                    'operator': 'less-than',
                    'threshold': 5
                }
            ]
        })
        
        headers = sign_request('POST', url, body)
        response = requests.post(url, data=body, headers=headers)
        
        print(f"\nCreate profile response: {response.status_code}")
        print(f"Response body: {response.text[:500]}")
        
        assert response.status_code == 200, f"Failed to create profile: {response.text}"
        data = response.json()
        assert data['profileName'] == unique_profile_name
        
        # Cleanup - delete the profile
        delete_url = f"{api_url}/security-profiles/{unique_profile_name}"
        headers = sign_request('DELETE', delete_url)
        requests.delete(delete_url, headers=headers)
    
    def test_create_profile_with_ml_detect(self, api_url, unique_profile_name):
        """Test creating a security profile with ml-detect operator."""
        url = f"{api_url}/security-profiles"
        body = json.dumps({
            'profileName': unique_profile_name,
            'description': 'E2E test profile with ml-detect',
            'behaviors': [
                {
                    'name': 'messages-ml',
                    'metric': 'messages_sent',
                    'operator': 'ml-detect',
                    'confidenceLevel': 'MEDIUM'
                },
                {
                    'name': 'auth-failures-rule',
                    'metric': 'auth_failures',
                    'operator': 'greater-than',
                    'threshold': 5
                }
            ]
        })
        
        headers = sign_request('POST', url, body)
        response = requests.post(url, data=body, headers=headers)
        
        print(f"\nCreate profile with ml-detect response: {response.status_code}")
        print(f"Response body: {response.text[:500]}")
        
        assert response.status_code == 200, f"Failed to create profile: {response.text}"
        data = response.json()
        assert data['profileName'] == unique_profile_name
        
        # Verify profile has mlBehaviorStatus
        get_url = f"{api_url}/security-profiles/{unique_profile_name}"
        headers = sign_request('GET', get_url)
        response = requests.get(get_url, headers=headers)
        
        assert response.status_code == 200
        profile_data = response.json()
        
        # Check mlBehaviorStatus
        ml_status = profile_data.get('mlBehaviorStatus', {})
        assert 'messages-ml' in ml_status, "mlBehaviorStatus should contain 'messages-ml'"
        assert ml_status['messages-ml'].get('state') == 'LEARNING'
        
        # Check behaviors are stored correctly
        behaviors = profile_data.get('behaviors', [])
        ml_behavior = next((b for b in behaviors if b.get('name') == 'messages-ml'), None)
        assert ml_behavior is not None
        assert ml_behavior.get('operator') == 'ml-detect'
        assert ml_behavior.get('confidenceLevel') == 'MEDIUM'
        assert 'threshold' not in ml_behavior
        
        print(f"✓ Profile created with ml-detect behavior and mlBehaviorStatus initialized")
        
        # Cleanup - delete the profile
        delete_url = f"{api_url}/security-profiles/{unique_profile_name}"
        headers = sign_request('DELETE', delete_url)
        requests.delete(delete_url, headers=headers)
    
    def test_list_profiles(self, api_url):
        """Test listing security profiles."""
        url = f"{api_url}/security-profiles"
        headers = sign_request('GET', url)
        response = requests.get(url, headers=headers)
        
        print(f"\nList profiles response: {response.status_code}")
        
        assert response.status_code == 200
        data = response.json()
        assert 'profiles' in data
        print(f"Found {len(data['profiles'])} profiles")
    
    def test_profile_crud_flow(self, api_url, unique_profile_name):
        """Test complete CRUD flow for a profile."""
        # CREATE
        create_url = f"{api_url}/security-profiles"
        create_body = json.dumps({
            'profileName': unique_profile_name,
            'description': 'CRUD test profile',
            'behaviors': []
        })
        headers = sign_request('POST', create_url, create_body)
        response = requests.post(create_url, data=create_body, headers=headers)
        assert response.status_code == 200, f"Create failed: {response.text}"
        print(f"\nCreated profile: {unique_profile_name}")
        
        # READ
        get_url = f"{api_url}/security-profiles/{unique_profile_name}"
        headers = sign_request('GET', get_url)
        response = requests.get(get_url, headers=headers)
        assert response.status_code == 200, f"Get failed: {response.text}"
        data = response.json()
        assert data['profileName'] == unique_profile_name
        print(f"Read profile: {data['profileName']}")
        
        # UPDATE
        update_body = json.dumps({
            'description': 'Updated description',
            'behaviors': [
                {'name': 'new-behavior', 'metric': 'disconnects', 'operator': 'less-than', 'threshold': 10}
            ]
        })
        headers = sign_request('PUT', get_url, update_body)
        response = requests.put(get_url, data=update_body, headers=headers)
        assert response.status_code == 200, f"Update failed: {response.text}"
        print(f"Updated profile")
        
        # Verify update
        headers = sign_request('GET', get_url)
        response = requests.get(get_url, headers=headers)
        data = response.json()
        assert data['description'] == 'Updated description'
        assert len(data['behaviors']) == 1
        print(f"Verified update: {data['description']}")
        
        # DELETE
        headers = sign_request('DELETE', get_url)
        response = requests.delete(get_url, headers=headers)
        assert response.status_code == 200, f"Delete failed: {response.text}"
        print(f"Deleted profile")
        
        # Verify deletion
        headers = sign_request('GET', get_url)
        response = requests.get(get_url, headers=headers)
        assert response.status_code == 404
        print(f"Verified deletion (404)")
    
    def test_profile_crud_flow_with_ml_detect(self, api_url, unique_profile_name):
        """Test complete CRUD flow for a profile with ml-detect behaviors."""
        # CREATE with ml-detect
        create_url = f"{api_url}/security-profiles"
        create_body = json.dumps({
            'profileName': unique_profile_name,
            'description': 'CRUD test profile with ml-detect',
            'behaviors': [
                {
                    'name': 'messages-ml',
                    'metric': 'messages_sent',
                    'operator': 'ml-detect',
                    'confidenceLevel': 'HIGH'
                }
            ]
        })
        headers = sign_request('POST', create_url, create_body)
        response = requests.post(create_url, data=create_body, headers=headers)
        assert response.status_code == 200, f"Create failed: {response.text}"
        print(f"\nCreated profile with ml-detect: {unique_profile_name}")
        
        # READ and verify mlBehaviorStatus
        get_url = f"{api_url}/security-profiles/{unique_profile_name}"
        headers = sign_request('GET', get_url)
        response = requests.get(get_url, headers=headers)
        assert response.status_code == 200, f"Get failed: {response.text}"
        data = response.json()
        
        assert 'mlBehaviorStatus' in data
        assert 'messages-ml' in data['mlBehaviorStatus']
        assert data['mlBehaviorStatus']['messages-ml']['state'] == 'LEARNING'
        print(f"Read profile with mlBehaviorStatus: {list(data['mlBehaviorStatus'].keys())}")
        
        # UPDATE - add another ml-detect behavior
        update_body = json.dumps({
            'description': 'Updated with more ml-detect',
            'behaviors': [
                {
                    'name': 'messages-ml',
                    'metric': 'messages_sent',
                    'operator': 'ml-detect',
                    'confidenceLevel': 'HIGH'
                },
                {
                    'name': 'bytes-ml',
                    'metric': 'bytes_sent',
                    'operator': 'ml-detect',
                    'confidenceLevel': 'LOW'
                }
            ]
        })
        headers = sign_request('PUT', get_url, update_body)
        response = requests.put(get_url, data=update_body, headers=headers)
        assert response.status_code == 200, f"Update failed: {response.text}"
        print(f"Updated profile with additional ml-detect behavior")
        
        # Verify update - both behaviors should have mlBehaviorStatus
        headers = sign_request('GET', get_url)
        response = requests.get(get_url, headers=headers)
        data = response.json()
        
        assert 'messages-ml' in data['mlBehaviorStatus']
        assert 'bytes-ml' in data['mlBehaviorStatus']
        assert data['mlBehaviorStatus']['bytes-ml']['state'] == 'LEARNING'
        print(f"Verified update: mlBehaviorStatus has {list(data['mlBehaviorStatus'].keys())}")
        
        # UPDATE - remove one ml-detect behavior
        update_body = json.dumps({
            'behaviors': [
                {
                    'name': 'bytes-ml',
                    'metric': 'bytes_sent',
                    'operator': 'ml-detect',
                    'confidenceLevel': 'LOW'
                }
            ]
        })
        headers = sign_request('PUT', get_url, update_body)
        response = requests.put(get_url, data=update_body, headers=headers)
        assert response.status_code == 200, f"Update failed: {response.text}"
        print(f"Updated profile - removed messages-ml behavior")
        
        # Verify mlBehaviorStatus was updated
        headers = sign_request('GET', get_url)
        response = requests.get(get_url, headers=headers)
        data = response.json()
        
        assert 'messages-ml' not in data.get('mlBehaviorStatus', {})
        assert 'bytes-ml' in data.get('mlBehaviorStatus', {})
        print(f"Verified: mlBehaviorStatus updated correctly")
        
        # DELETE
        headers = sign_request('DELETE', get_url)
        response = requests.delete(get_url, headers=headers)
        assert response.status_code == 200, f"Delete failed: {response.text}"
        print(f"Deleted profile")
        
        # Verify deletion
        headers = sign_request('GET', get_url)
        response = requests.get(get_url, headers=headers)
        assert response.status_code == 404
        print(f"Verified deletion (404)")
