# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Unit Test Configuration

Pytest fixtures for unit testing Lambda functions with mocked AWS services.
"""
import os
import pytest
import boto3
from moto import mock_aws
from unittest.mock import MagicMock

# Set fake AWS credentials and environment variables for unit tests
os.environ['AWS_DEFAULT_REGION'] = 'us-west-2'
os.environ['AWS_ACCESS_KEY_ID'] = 'testing'  # nosec B105 - dummy moto credential, not a real secret
os.environ['AWS_SECRET_ACCESS_KEY'] = 'testing'  # nosec B105 - dummy moto credential, not a real secret
os.environ['PROFILES_TABLE'] = 'test-profiles'
os.environ['METRICS_TABLE'] = 'test-metrics'
os.environ['VIOLATIONS_TABLE'] = 'test-violations'
os.environ['DEVICE_GROUPS_TABLE'] = 'test-device-groups'
os.environ['DEVICE_STATE_TABLE'] = 'test-device-state'
os.environ['ML_BUCKET'] = 'amzn-s3-demo-test-ml-bucket'
os.environ['ALERT_TOPIC_ARN'] = 'arn:aws:sns:us-west-2:123456789012:test-alerts'
os.environ['EVENTS_STREAM'] = 'test-events'
os.environ['SAGEMAKER_ROLE_ARN'] = 'arn:aws:iam::123456789012:role/test-sagemaker-role'


@pytest.fixture
def aws_credentials():
    """Mocked AWS Credentials for moto."""
    os.environ['AWS_ACCESS_KEY_ID'] = 'testing'  # nosec B105 - dummy moto credential
    os.environ['AWS_SECRET_ACCESS_KEY'] = 'testing'  # nosec B105 - dummy moto credential
    os.environ['AWS_SECURITY_TOKEN'] = 'testing'  # nosec B105 - dummy moto credential
    os.environ['AWS_SESSION_TOKEN'] = 'testing'  # nosec B105 - dummy moto credential
    os.environ['AWS_DEFAULT_REGION'] = 'us-west-2'


@pytest.fixture
def dynamodb_client(aws_credentials):
    """Create mocked DynamoDB client."""
    with mock_aws():
        yield boto3.client('dynamodb', region_name='us-west-2')


@pytest.fixture
def dynamodb_resource(aws_credentials):
    """Create mocked DynamoDB resource."""
    with mock_aws():
        yield boto3.resource('dynamodb', region_name='us-west-2')


@pytest.fixture
def profiles_table(dynamodb_resource):
    """Create mocked profiles DynamoDB table."""
    with mock_aws():
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-profiles',
            KeySchema=[
                {'AttributeName': 'profileName', 'KeyType': 'HASH'}
            ],
            AttributeDefinitions=[
                {'AttributeName': 'profileName', 'AttributeType': 'S'}
            ],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        yield table


@pytest.fixture
def metrics_table(dynamodb_resource):
    """Create mocked metrics DynamoDB table."""
    with mock_aws():
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-metrics',
            KeySchema=[
                {'AttributeName': 'deviceId', 'KeyType': 'HASH'},
                {'AttributeName': 'windowEnd', 'KeyType': 'RANGE'}
            ],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                {'AttributeName': 'windowEnd', 'AttributeType': 'S'}
            ],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        yield table


@pytest.fixture
def violations_table(dynamodb_resource):
    """Create mocked violations DynamoDB table."""
    with mock_aws():
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-violations',
            KeySchema=[
                {'AttributeName': 'deviceId', 'KeyType': 'HASH'},
                {'AttributeName': 'violationId', 'KeyType': 'RANGE'}
            ],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                {'AttributeName': 'violationId', 'AttributeType': 'S'},
                {'AttributeName': 'status', 'AttributeType': 'S'},
                {'AttributeName': 'createdAt', 'AttributeType': 'S'},
                {'AttributeName': 'groupArn', 'AttributeType': 'S'}
            ],
            GlobalSecondaryIndexes=[
                {
                    'IndexName': 'status-index',
                    'KeySchema': [
                        {'AttributeName': 'status', 'KeyType': 'HASH'},
                        {'AttributeName': 'createdAt', 'KeyType': 'RANGE'}
                    ],
                    'Projection': {'ProjectionType': 'ALL'}
                },
                {
                    'IndexName': 'group-index',
                    'KeySchema': [
                        {'AttributeName': 'groupArn', 'KeyType': 'HASH'},
                        {'AttributeName': 'createdAt', 'KeyType': 'RANGE'}
                    ],
                    'Projection': {'ProjectionType': 'ALL'}
                }
            ],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        yield table


@pytest.fixture
def device_groups_table(dynamodb_resource):
    """Create mocked device-groups DynamoDB table."""
    with mock_aws():
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-groups',
            KeySchema=[
                {'AttributeName': 'deviceId', 'KeyType': 'HASH'}
            ],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                {'AttributeName': 'groupArn', 'AttributeType': 'S'}
            ],
            GlobalSecondaryIndexes=[
                {
                    'IndexName': 'group-index',
                    'KeySchema': [
                        {'AttributeName': 'groupArn', 'KeyType': 'HASH'}
                    ],
                    'Projection': {'ProjectionType': 'ALL'}
                }
            ],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        yield table


@pytest.fixture
def device_state_table(dynamodb_resource):
    """Create mocked device-state DynamoDB table for lifecycle enricher."""
    with mock_aws():
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[
                {'AttributeName': 'deviceId', 'KeyType': 'HASH'}
            ],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'}
            ],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        yield table


@pytest.fixture
def sns_client(aws_credentials):
    """Create mocked SNS client."""
    with mock_aws():
        client = boto3.client('sns', region_name='us-west-2')
        client.create_topic(Name='test-alerts')
        yield client


@pytest.fixture
def kinesis_client(aws_credentials):
    """Create mocked Kinesis client."""
    with mock_aws():
        client = boto3.client('kinesis', region_name='us-west-2')
        client.create_stream(StreamName='test-events', ShardCount=1)
        yield client


@pytest.fixture
def s3_client(aws_credentials):
    """Create mocked S3 client."""
    with mock_aws():
        client = boto3.client('s3', region_name='us-west-2')
        client.create_bucket(
            Bucket='amzn-s3-demo-test-ml-bucket',
            CreateBucketConfiguration={'LocationConstraint': 'us-west-2'}
        )
        yield client


@pytest.fixture
def iot_client(aws_credentials):
    """Create mocked IoT client."""
    with mock_aws():
        yield boto3.client('iot', region_name='us-west-2')


@pytest.fixture
def mock_sts():
    """Mock STS get_caller_identity."""
    mock = MagicMock()
    mock.get_caller_identity.return_value = {'Account': '123456789012'}
    return mock
