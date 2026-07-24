# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Device Groups E2E Tests

End-to-end tests for device group functionality.

These tests verify the actual deployed system by calling real AWS endpoints.
They test the device group violations and metrics API endpoints.

Prerequisites:
- Stack deployed to AWS account in us-west-2
- AWS credentials configured with appropriate permissions
- Stack name: iot-device-anomaly-detection

Run with: pytest tests/e2e/test_device_groups.py -v -s

**Validates: Requirements 7.1, 7.2, 7.3**
"""
import pytest
import requests

from tests.integration.utils.aws_helpers import sign_request


class TestE2EDeviceGroups:
    """End-to-end tests for device group functionality."""
    
    def test_group_violations_api(self, api_url):
        """Test the group violations API endpoint."""
        # Use a test group name
        group_name = "test-group"
        url = f"{api_url}/groups/{group_name}/violations"
        headers = sign_request('GET', url)
        response = requests.get(url, headers=headers)
        
        print(f"\nGroup violations response: {response.status_code}")
        # May return empty if no violations for this group
        assert response.status_code in [200, 404]
    
    def test_group_metrics_api(self, api_url):
        """Test the group metrics API endpoint."""
        group_name = "test-group"
        url = f"{api_url}/groups/{group_name}/metrics"
        headers = sign_request('GET', url)
        response = requests.get(url, headers=headers)
        
        print(f"\nGroup metrics response: {response.status_code}")
        assert response.status_code in [200, 404]
