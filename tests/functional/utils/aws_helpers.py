# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
AWS Helper Utilities for Functional Tests

Provides configuration constants and helper functions for AWS service interactions.
"""
import os
import boto3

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


# =============================================================================
# ARN Builder Functions
# =============================================================================

def build_thing_arn(thing_name: str) -> str:
    """
    Build an IoT thing ARN.
    
    Args:
        thing_name: Name of the IoT thing
    
    Returns:
        Full ARN for the IoT thing
    
    Example:
        >>> arn = build_thing_arn("coolant-pump-line-01")
    """
    return f"arn:aws:iot:{REGION}:{_get_cached_account_id()}:thing/{thing_name}"


def build_thinggroup_arn(group_name: str) -> str:
    """
    Build an IoT thing group ARN.
    
    Args:
        group_name: Name of the IoT thing group
    
    Returns:
        Full ARN for the IoT thing group
    
    Example:
        >>> arn = build_thinggroup_arn("factory-floor-pumps")
    """
    return f"arn:aws:iot:{REGION}:{_get_cached_account_id()}:thinggroup/{group_name}"


def build_all_things_arn() -> str:
    """Build the 'all things' ARN for targeting all devices."""
    return f"arn:aws:iot:{REGION}:{_get_cached_account_id()}:all/things"


def build_all_registered_things_arn() -> str:
    """Build the 'all registered things' ARN for targeting registered devices."""
    return f"arn:aws:iot:{REGION}:{_get_cached_account_id()}:all/registered-things"


def build_all_unregistered_things_arn() -> str:
    """Build the 'all unregistered things' ARN for targeting unregistered devices."""
    return f"arn:aws:iot:{REGION}:{_get_cached_account_id()}:all/unregistered-things"
