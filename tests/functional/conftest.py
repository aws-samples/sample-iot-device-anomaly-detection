# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Functional Test Configuration

Provides shared pytest fixtures for functional tests:
- stack_outputs: Session-scoped fixture for CloudFormation stack outputs
- api_url: Class-scoped fixture for the API Gateway endpoint URL
- api_client: Class-scoped fixture for the AnomalyDetectionClient
- sns_test_queue: Session-scoped fixture for SNS verification via SQS
- sqs_client: Class-scoped fixture for SQS client
- sns_client: Class-scoped fixture for SNS client
- simulator: Class-scoped fixture for IoT device simulation

**Validates: Requirements 1.1, 1.2, 9.1, 9.2**
"""
import json
import sys
import os
import uuid
import pytest
import boto3

# Add examples directory to path for api_client import
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from examples.utils.api_client import AnomalyDetectionClient
from .utils import get_stack_outputs, IoTDeviceSimulator

# Configuration
REGION = os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION') or 'us-west-2'
STACK_NAME = os.environ.get('STACK_NAME', 'iot-device-anomaly-detection')


@pytest.fixture(scope='session')
def stack_outputs():
    """
    Session-scoped fixture to get CloudFormation stack outputs.
    
    Returns a dictionary of stack output keys to values.
    This is cached for the entire test session to avoid repeated API calls.
    """
    return get_stack_outputs()


@pytest.fixture(scope='class')
def api_url(stack_outputs):
    """
    Class-scoped fixture to get the API Gateway endpoint URL.
    
    Returns the API endpoint URL with trailing slash removed.
    """
    return stack_outputs['ApiEndpoint'].rstrip('/')


@pytest.fixture(scope='class')
def api_client(api_url):
    """
    Class-scoped fixture for the anomaly detection API client.
    
    Returns an AnomalyDetectionClient instance configured with the API endpoint.
    """
    return AnomalyDetectionClient(api_endpoint=api_url, region=REGION)


@pytest.fixture(scope='session')
def sqs_client():
    """
    Session-scoped fixture for SQS client.
    
    Returns a boto3 SQS client for the configured region.
    """
    return boto3.client('sqs', region_name=REGION)


@pytest.fixture(scope='session')
def sns_client():
    """
    Session-scoped fixture for SNS client.
    
    Returns a boto3 SNS client for the configured region.
    """
    return boto3.client('sns', region_name=REGION)


@pytest.fixture(scope='session')
def sns_test_queue(sqs_client, sns_client, stack_outputs):
    """
    Session-scoped fixture that creates a temporary SQS queue subscribed to the SNS alert topic.
    
    This allows tests to verify that SNS notifications are published when violations occur.
    The queue is automatically cleaned up after the test session.
    
    **Validates: Requirements 9.1, 9.2**
    
    Yields:
        str: The SQS queue URL for receiving SNS notifications
    """
    # Create a unique queue name for this test session
    queue_name = f"func-test-{uuid.uuid4().hex[:8]}"
    
    # Create the SQS queue
    create_response = sqs_client.create_queue(
        QueueName=queue_name,
        Attributes={
            'MessageRetentionPeriod': '300',  # 5 minutes
            'VisibilityTimeout': '30'
        }
    )
    queue_url = create_response['QueueUrl']
    
    # Get queue ARN
    queue_attrs = sqs_client.get_queue_attributes(
        QueueUrl=queue_url,
        AttributeNames=['QueueArn']
    )
    queue_arn = queue_attrs['Attributes']['QueueArn']
    
    # Get the SNS topic ARN from stack outputs
    topic_arn = stack_outputs['AlertTopicArn']
    
    # Set queue policy to allow SNS to send messages
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {
                    "ArnEquals": {"aws:SourceArn": topic_arn}
                }
            }
        ]
    }
    
    sqs_client.set_queue_attributes(
        QueueUrl=queue_url,
        Attributes={'Policy': json.dumps(policy)}
    )
    
    # Subscribe the queue to the SNS topic
    subscription_response = sns_client.subscribe(
        TopicArn=topic_arn,
        Protocol='sqs',
        Endpoint=queue_arn,
        ReturnSubscriptionArn=True
    )
    subscription_arn = subscription_response['SubscriptionArn']
    
    yield queue_url
    
    # Cleanup: unsubscribe and delete queue
    try:
        sns_client.unsubscribe(SubscriptionArn=subscription_arn)
    except Exception:
        pass  # Best effort cleanup
    
    try:
        sqs_client.delete_queue(QueueUrl=queue_url)
    except Exception:
        pass  # Best effort cleanup


@pytest.fixture(scope='class')
def simulator():
    """
    Class-scoped fixture for IoT device simulation.
    
    Returns an IoTDeviceSimulator instance configured for the test region.
    Used to publish MQTT messages and simulate device behavior.
    """
    return IoTDeviceSimulator(region=REGION)


@pytest.fixture(scope='function')
def auth_test_cert(simulator):
    """
    Function-scoped fixture for certificate-based auth testing.
    
    Creates an IoT certificate with a restrictive policy for auth_failures testing.
    The policy only allows publishing to device/{thingName}/* topics, so any
    publish to other topics will generate actual authorization failures.
    
    Yields:
        dict: Certificate info with keys: certificateArn, certificateId, 
              cert_path, key_path, policy_name, thing_name
    
    Cleanup:
        Automatically deletes the certificate, policy, and thing after the test.
    """
    import uuid
    
    thing_name = f"auth-test-{uuid.uuid4().hex[:8]}"
    cert_info = simulator.create_auth_test_certificate(thing_name)
    
    yield cert_info
    
    # Cleanup
    simulator.delete_auth_test_certificate(cert_info)
