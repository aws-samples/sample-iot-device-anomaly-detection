# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - API Client

A SigV4-authenticated client for the IoT Device Anomaly Detection REST API.
Handles all authentication and request signing automatically.

Usage:
    from utils.api_client import AnomalyDetectionClient
    
    client = AnomalyDetectionClient()
    
    # Create a profile for industrial pump monitoring
    client.create_profile(
        "pump-monitoring-profile",
        behaviors=[{"name": "msg-rate", "metric": "messages_sent",
                   "operator": "less-than", "threshold": 1000}]
    )
    
    # Attach an industrial device using its ARN
    client.attach_target("pump-monitoring-profile",
                        "arn:aws:iot:us-west-2:123456789012:thing/coolant-pump-line-01")
"""

import os
import json
from typing import Dict, List, Optional, Any, Union

import boto3
import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest


class AnomalyDetectionClient:
    """
    Client for IoT Device Anomaly Detection API with automatic SigV4 authentication.
    
    The client automatically discovers the API endpoint from CloudFormation
    stack outputs, or you can provide it via environment variable or constructor.
    
    Environment Variables:
        IOT_ANOMALY_API_ENDPOINT: API Gateway endpoint URL
        IOT_ANOMALY_STACK_NAME: CloudFormation stack name (default: iot-device-anomaly-detection)
        AWS_REGION: AWS region (default: us-west-2)
    
    Example:
        >>> client = AnomalyDetectionClient()
        >>> # Create profile for industrial motor monitoring
        >>> client.create_profile("motor-monitoring-abc123", behaviors=[...])
        >>> # Get violations for a conveyor motor
        >>> client.get_device_violations("conveyor-motor-A1")
    """
    
    def __init__(
        self,
        api_endpoint: Optional[str] = None,
        region: str = 'us-west-2',
        stack_name: str = 'iot-device-anomaly-detection'
    ):
        """
        Initialize the IoT Device Anomaly Detection API client.
        
        Args:
            api_endpoint: API Gateway endpoint URL. If not provided, will be
                         discovered from CloudFormation stack outputs.
            region: AWS region for the deployment.
            stack_name: CloudFormation stack name.
        """
        self.region = os.environ.get('AWS_REGION', region)
        self.stack_name = os.environ.get('IOT_ANOMALY_STACK_NAME', stack_name)
        
        # Get API endpoint
        if api_endpoint:
            self.api_endpoint = api_endpoint.rstrip('/')
        else:
            self.api_endpoint = (
                os.environ.get('IOT_ANOMALY_API_ENDPOINT') or
                self._get_api_endpoint_from_stack()
            ).rstrip('/')
        
        # Initialize AWS session for signing
        self.session = boto3.Session()
        self.credentials = self.session.get_credentials()
        
        # Get account ID for ARN construction. Use the regional STS endpoint
        # explicitly (AWS best practice; some environments block the legacy
        # global sts.amazonaws.com endpoint).
        sts = boto3.client('sts', region_name=self.region,
                           endpoint_url=f"https://sts.{self.region}.amazonaws.com")
        self.account_id = sts.get_caller_identity()['Account']
    
    def _get_api_endpoint_from_stack(self) -> str:
        """Discover API endpoint from CloudFormation stack outputs."""
        cf = boto3.client('cloudformation', region_name=self.region)
        response = cf.describe_stacks(StackName=self.stack_name)
        
        for output in response['Stacks'][0].get('Outputs', []):
            if output['OutputKey'] == 'ApiEndpoint':
                return output['OutputValue']
        
        raise ValueError(f"ApiEndpoint not found in stack {self.stack_name} outputs")
    
    def _sign_request(
        self,
        method: str,
        url: str,
        body: Optional[str] = None
    ) -> Dict[str, str]:
        """Sign a request with AWS SigV4 for IAM authentication."""
        headers = {'Content-Type': 'application/json'}
        request = AWSRequest(method=method, url=url, data=body, headers=headers)
        SigV4Auth(self.credentials, 'execute-api', self.region).add_auth(request)
        return dict(request.headers)
    
    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict] = None,
        params: Optional[Dict] = None,
        raise_for_status: bool = True
    ) -> Union[Dict[str, Any], requests.Response]:
        """
        Make an authenticated API request.
        
        Args:
            method: HTTP method (GET, POST, PUT, DELETE)
            path: API path (e.g., '/security-profiles')
            body: Optional request body as dict
            params: Optional query parameters
            raise_for_status: If True, raise APIError for 4xx/5xx responses.
                             If False, return the raw response object.
        
        Returns:
            Dict response if raise_for_status=True, else requests.Response
        """
        url = f"{self.api_endpoint}{path}"
        body_str = json.dumps(body) if body else None
        
        if params:
            url += '?' + '&'.join(f"{k}={v}" for k, v in params.items())
        
        headers = self._sign_request(method, url, body_str)
        
        response = requests.request(
            method=method,
            url=url,
            data=body_str,
            headers=headers
        )
        
        if not raise_for_status:
            return response
        
        if response.status_code >= 400:
            raise APIError(response.status_code, response.text)
        
        return response.json() if response.text else {}
    
    # =========================================================================
    # Security Profiles
    # =========================================================================
    
    def request_raw(
        self,
        method: str,
        path: str,
        body: Optional[Dict] = None,
        params: Optional[Dict] = None
    ) -> requests.Response:
        """
        Make an authenticated API request and return the raw response.
        
        Useful for tests that need to check status codes or error responses.
        
        Args:
            method: HTTP method (GET, POST, PUT, DELETE)
            path: API path (e.g., '/security-profiles')
            body: Optional request body as dict
            params: Optional query parameters
        
        Returns:
            requests.Response object
        """
        return self._request(method, path, body, params, raise_for_status=False)
    
    def create_profile(
        self,
        profile_name: str,
        description: str = '',
        behaviors: Optional[List[Dict]] = None
    ) -> Dict:
        """
        Create a new security profile.
        
        Args:
            profile_name: Unique name for the profile (max 128 characters).
            description: Human-readable description.
            behaviors: List of behavior definitions for rule-based and ML detection.
                      Use operator "ml-detect" with confidenceLevel for ML behaviors.
        
        Returns:
            API response with profile creation confirmation.
        
        Example:
            >>> client.create_profile(
            ...     "pump-monitoring-profile",
            ...     description="Profile for factory floor coolant pumps",
            ...     behaviors=[
            ...         {"name": "pump-msg-rate", "metric": "messages_sent",
            ...          "operator": "less-than", "threshold": 1000},
            ...         {"name": "pump-ml-anomaly", "metric": "messages_sent",
            ...          "operator": "ml-detect", "confidenceLevel": "HIGH"}
            ...     ]
            ... )
        """
        body = {
            'profileName': profile_name,
            'description': description,
            'behaviors': behaviors or []
        }
        
        return self._request('POST', '/security-profiles', body)
    
    def list_profiles(self) -> Dict:
        """
        List all security profiles.
        
        Returns:
            Dictionary with 'profiles' list and 'count'.
        """
        return self._request('GET', '/security-profiles')
    
    def get_profile(self, profile_name: str) -> Dict:
        """
        Get a security profile by name.
        
        Args:
            profile_name: Name of the profile to retrieve.
        
        Returns:
            Complete profile data including behaviors, targets, and ML status.
        
        Example:
            >>> profile = client.get_profile("motor-monitoring-abc123")
            >>> print(profile['behaviors'])
        """
        return self._request('GET', f'/security-profiles/{profile_name}')
    
    def update_profile(
        self,
        profile_name: str,
        description: Optional[str] = None,
        behaviors: Optional[List[Dict]] = None
    ) -> Dict:
        """
        Update an existing security profile.
        
        Args:
            profile_name: Name of the profile to update.
            description: New description (optional).
            behaviors: New behavior list (optional).
                      Use operator "ml-detect" with confidenceLevel for ML behaviors.
        
        Returns:
            API response confirming update.
        
        Example:
            >>> # Add ML detection to existing pump monitoring profile
            >>> client.update_profile(
            ...     "pump-monitoring-abc123",
            ...     behaviors=[
            ...         {"name": "pump-bandwidth-ml", "metric": "bytes_sent",
            ...          "operator": "ml-detect", "confidenceLevel": "MEDIUM"}
            ...     ]
            ... )
        """
        body = {}
        if description is not None:
            body['description'] = description
        if behaviors is not None:
            body['behaviors'] = behaviors
        
        return self._request('PUT', f'/security-profiles/{profile_name}', body)
    
    def delete_profile(self, profile_name: str) -> Dict:
        """
        Delete a security profile.
        
        Args:
            profile_name: Name of the profile to delete.
        
        Returns:
            API response confirming deletion.
        """
        return self._request('DELETE', f'/security-profiles/{profile_name}')
    
    def attach_target(self, profile_name: str, target_arn: str) -> Dict:
        """
        Attach a target (device or group) to a security profile.
        
        Args:
            profile_name: Name of the profile.
            target_arn: ARN of the IoT thing, thing group, or "all/things".
        
        Returns:
            API response confirming attachment.
        
        Example:
            >>> # Attach a hydraulic pump to the monitoring profile
            >>> client.attach_target(
            ...     "pump-monitoring-abc123",
            ...     "arn:aws:iot:us-west-2:123456789012:thing/hydraulic-pump-press-02"
            ... )
        """
        return self._request(
            'PUT',
            f'/security-profiles/{profile_name}/targets',
            {'targetArn': target_arn}
        )
    
    def detach_target(self, profile_name: str, target_arn: str) -> Dict:
        """
        Detach a target from a security profile.
        
        Args:
            profile_name: Name of the profile.
            target_arn: ARN of the target to detach.
        
        Returns:
            API response confirming detachment.
        """
        return self._request(
            'DELETE',
            f'/security-profiles/{profile_name}/targets',
            {'targetArn': target_arn}
        )
    
    # =========================================================================
    # Violations
    # =========================================================================
    
    def list_violations(
        self,
        status: Optional[str] = None,
        limit: int = 100
    ) -> Dict:
        """
        List violations with optional filtering.
        
        Args:
            status: Filter by status ('ACTIVE', 'ACKNOWLEDGED').
            limit: Maximum number of violations to return.
        
        Returns:
            Dictionary with 'violations' list.
        """
        params = {'limit': str(limit)}
        if status:
            params['status'] = status
        
        return self._request('GET', '/violations', params=params)
    
    def list_active_violations(self) -> Dict:
        """
        List only active (unacknowledged) violations.
        
        Returns:
            Dictionary with 'violations' list.
        """
        return self._request('GET', '/violations/active')
    
    def acknowledge_violation(self, device_id: str, violation_id: str) -> Dict:
        """
        Acknowledge a violation.
        
        Args:
            device_id: Device ID associated with the violation.
            violation_id: Unique violation identifier.
        
        Returns:
            API response confirming acknowledgment.
        
        Example:
            >>> # Acknowledge a violation from a temperature sensor
            >>> client.acknowledge_violation(
            ...     "temp-sensor-boiler-01",
            ...     "v-abc123def456"
            ... )
        """
        return self._request(
            'POST',
            f'/violations/{device_id}/{violation_id}/acknowledge'
        )
    
    # =========================================================================
    # Devices
    # =========================================================================
    
    def get_device_violations(
        self,
        device_id: str,
        status: Optional[str] = None
    ) -> Dict:
        """
        Get violations for a specific device.
        
        Args:
            device_id: Device identifier.
            status: Optional status filter.
        
        Returns:
            Dictionary with device ID and violations list.
        
        Example:
            >>> # Get violations for a PLC controller
            >>> violations = client.get_device_violations("plc-assembly-01")
            >>> for v in violations.get('violations', []):
            ...     print(f"Behavior: {v['behaviorName']}, Status: {v['status']}")
        """
        params = {'status': status} if status else None
        return self._request(
            'GET',
            f'/devices/{device_id}/violations',
            params=params
        )
    
    def get_device_metrics(self, device_id: str, limit: int = 50) -> Dict:
        """
        Get metrics history for a specific device.
        
        Args:
            device_id: Device identifier.
            limit: Maximum number of metric records to return.
        
        Returns:
            Dictionary with device ID and metrics list.
        
        Example:
            >>> # Get metrics for a pressure sensor
            >>> metrics = client.get_device_metrics("pressure-sensor-tank-01")
            >>> for m in metrics.get('metrics', []):
            ...     print(f"Messages sent: {m.get('messages_sent')}")
        """
        return self._request(
            'GET',
            f'/devices/{device_id}/metrics',
            params={'limit': str(limit)}
        )
    
    # =========================================================================
    # Thing Groups
    # =========================================================================
    
    def get_group_violations(
        self,
        group_name: str,
        status: Optional[str] = None
    ) -> Dict:
        """
        Get violations for all devices in a thing group.
        
        Args:
            group_name: Name of the IoT thing group.
            status: Optional status filter.
        
        Returns:
            Dictionary with group info and violations list.
        
        Example:
            >>> # Get violations for all factory floor pumps
            >>> violations = client.get_group_violations("factory-floor-pumps")
            >>> print(f"Found {len(violations.get('violations', []))} violations")
        """
        params = {'status': status} if status else None
        return self._request(
            'GET',
            f'/thinggroups/{group_name}/violations',
            params=params
        )
    
    def get_group_metrics(self, group_name: str, limit: int = 10) -> Dict:
        """
        Get aggregated metrics for all devices in a thing group.
        
        Args:
            group_name: Name of the IoT thing group.
            limit: Maximum metrics per device.
        
        Returns:
            Dictionary with aggregates and per-device metrics.
        
        Example:
            >>> # Get metrics for all assembly line motors
            >>> metrics = client.get_group_metrics("assembly-line-motors")
            >>> print(f"Total devices: {metrics.get('deviceCount')}")
        """
        return self._request(
            'GET',
            f'/thinggroups/{group_name}/metrics',
            params={'limit': str(limit)}
        )
    
    
    # =========================================================================
    # Helper Methods
    # =========================================================================
    
    def wait_for_metrics(
        self,
        device_ids: list,
        timeout_seconds: int = 360,
        poll_interval: int = 15
    ) -> bool:
        """
        Poll API for metrics until all devices have metrics or timeout.
        
        Args:
            device_ids: List of devices to check metrics for
            timeout_seconds: Maximum wait time
            poll_interval: Seconds between polls
        
        Returns:
            True if all devices have metrics, False if timeout
        """
        import time
        start_time = time.time()
        pending = set(device_ids)
        
        while time.time() - start_time < timeout_seconds and pending:
            print(f"  Waiting for metrics ({len(pending)} devices pending)...")
            
            for device_id in list(pending):
                try:
                    response = self.get_device_metrics(device_id, limit=1)
                    if response.get('metrics'):
                        pending.discard(device_id)
                except APIError:
                    pass  # Continue polling
            
            if pending:
                time.sleep(poll_interval)
        
        return len(pending) == 0
    
    def wait_for_violations(
        self,
        device_ids: list,
        timeout_seconds: int = 360,
        poll_interval: int = 5
    ) -> bool:
        """
        Poll API for violations until all devices have violations or timeout.
        
        Args:
            device_ids: List of devices to check violations for
            timeout_seconds: Maximum wait time
            poll_interval: Seconds between polls
        
        Returns:
            True if all devices have violations, False if timeout
        """
        import time
        start_time = time.time()
        pending = set(device_ids)
        
        while time.time() - start_time < timeout_seconds and pending:
            print(f"  Polling for violations ({len(pending)} devices pending)...")
            
            for device_id in list(pending):
                try:
                    response = self.get_device_violations(device_id)
                    violations = response.get('violations', [])
                    if violations:
                        pending.discard(device_id)
                except APIError:
                    pass  # Continue polling
            
            if pending:
                time.sleep(poll_interval)
        
        return len(pending) == 0


class APIError(Exception):
    """Exception raised for API errors."""
    
    def __init__(self, status_code: int, message: str):
        self.status_code = status_code
        self.message = message
        super().__init__(f"API Error {status_code}: {message}")
