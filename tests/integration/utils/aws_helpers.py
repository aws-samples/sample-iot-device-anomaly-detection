# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
AWS Helper Utilities for E2E Tests

Provides configuration constants and helper functions for AWS service interactions.
"""
import os
import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

# Configuration constants
REGION = os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION') or 'us-west-2'
STACK_NAME = os.environ.get('STACK_NAME', 'iot-device-anomaly-detection')


def get_account_id() -> str:
    """Get the AWS account ID from STS."""
    sts = boto3.client('sts', region_name=REGION,
                       endpoint_url=f"https://sts.{REGION}.amazonaws.com")
    return sts.get_caller_identity()['Account']


# Lazily evaluated account ID
_account_id = None


def _get_cached_account_id() -> str:
    """Get cached account ID, fetching from STS on first call."""
    global _account_id
    if _account_id is None:
        _account_id = get_account_id()
    return _account_id


class _AccountIdProxy:
    """Proxy class that fetches account ID on first access."""
    def __str__(self):
        return _get_cached_account_id()
    
    def __repr__(self):
        return _get_cached_account_id()
    
    def __eq__(self, other):
        return str(self) == str(other)


# ACCOUNT_ID is fetched at runtime from STS
ACCOUNT_ID = _AccountIdProxy()


def get_stack_outputs() -> dict:
    """
    Get CloudFormation stack outputs.
    
    Returns:
        dict: Dictionary mapping output keys to their values
    """
    cf = boto3.client('cloudformation', region_name=REGION)
    response = cf.describe_stacks(StackName=STACK_NAME)
    outputs = {}
    for output in response['Stacks'][0].get('Outputs', []):
        outputs[output['OutputKey']] = output['OutputValue']
    return outputs


def sign_request(method: str, url: str, body: str = None, headers: dict = None) -> dict:
    """
    Sign a request with AWS SigV4 for IAM authentication.
    
    Args:
        method: HTTP method (GET, POST, PUT, DELETE)
        url: The URL to sign
        body: Optional request body
        headers: Optional headers dict
        
    Returns:
        dict: Headers with SigV4 authentication added
    """
    session = boto3.Session()
    credentials = session.get_credentials()
    
    if headers is None:
        headers = {}
    headers['Content-Type'] = 'application/json'
    
    request = AWSRequest(method=method, url=url, data=body, headers=headers)
    SigV4Auth(credentials, 'execute-api', REGION).add_auth(request)
    
    return dict(request.headers)
