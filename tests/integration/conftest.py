# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - E2E Test Configuration

E2E tests use real AWS credentials from ~/.aws/credentials or environment.
No fake credentials are set here.

This module provides shared pytest fixtures for all E2E tests:
- stack_outputs: Session-scoped fixture for CloudFormation stack outputs
- api_url: Class-scoped fixture for the API Gateway endpoint URL
- dynamodb_resource: Class-scoped fixture for DynamoDB resource
- kinesis_client: Class-scoped fixture for Kinesis client
- lambda_client: Class-scoped fixture for Lambda client
- sagemaker_client: Class-scoped fixture for SageMaker client
- iot_client: Class-scoped fixture for IoT Data client

**Validates: Requirements 1.4, 1.5**
"""
import os
import time
import pytest
import boto3

# Configuration
REGION = os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION') or 'us-west-2'
STACK_NAME = os.environ.get('STACK_NAME', 'iot-device-anomaly-detection')


@pytest.fixture(scope='session', autouse=True)
def ensure_metrics_write_capacity():
    """Keep the metrics table from throttling under the full suite's write load.

    Why this exists: across the suite, Flink continuously upserts a metric per
    device per window-slide to the <stack>-metrics table. With a low write-capacity
    floor (the default base is 5 WCU) the cumulative load briefly exceeds capacity;
    DynamoDB auto-scaling reacts with a lag, so the table throttles and an individual
    device's metric write is delayed past a test's wait window. That is the sole
    cause of the intermittent test_min_message_size_aggregation timeout (the computed
    value is correct, verified in isolation) - a capacity/timing issue, not a logic
    or test-ordering bug; it surfaces on whichever metric-timing test runs while the
    table is most loaded.

    Fix: raise the write auto-scaling FLOOR for the duration of the suite so the
    table never throttles, then restore it. Best-effort - if the table has no
    auto-scaling target or the API calls fail, we proceed (the tests' long waits
    still tolerate mild throttle)."""
    aas = boto3.client('application-autoscaling', region_name=REGION)
    resource_id = f"table/{STACK_NAME}-metrics"
    dimension = "dynamodb:table:WriteCapacityUnits"
    floor = 50  # ~2x the observed peak suite demand (~25 WCU)
    original = None
    try:
        targets = aas.describe_scalable_targets(
            ServiceNamespace='dynamodb', ResourceIds=[resource_id],
            ScalableDimension=dimension).get('ScalableTargets', [])
        if targets:
            original = (targets[0]['MinCapacity'], targets[0]['MaxCapacity'])
            if original[0] < floor:
                aas.register_scalable_target(
                    ServiceNamespace='dynamodb', ResourceId=resource_id,
                    ScalableDimension=dimension,
                    MinCapacity=floor, MaxCapacity=max(floor, original[1]))
                print(f"\n[conftest] Raised {resource_id} write floor {original[0]} -> {floor} for the suite")
                time.sleep(60)  # let auto-scaling apply the new floor before load builds
    except Exception as e:  # best-effort; never block the suite on this
        print(f"\n[conftest] Could not raise metrics write capacity ({e}); proceeding")
    yield
    try:
        if original and original[0] < floor:
            aas.register_scalable_target(
                ServiceNamespace='dynamodb', ResourceId=resource_id,
                ScalableDimension=dimension,
                MinCapacity=original[0], MaxCapacity=original[1])
            print(f"\n[conftest] Restored {resource_id} write floor to {original[0]}")
    except Exception as e:
        print(f"\n[conftest] Could not restore metrics write capacity ({e})")


def get_stack_outputs():
    """Get CloudFormation stack outputs."""
    cf = boto3.client('cloudformation', region_name=REGION)
    response = cf.describe_stacks(StackName=STACK_NAME)
    outputs = {}
    for output in response['Stacks'][0].get('Outputs', []):
        outputs[output['OutputKey']] = output['OutputValue']
    return outputs


@pytest.fixture(scope='session')
def stack_outputs():
    """
    Session-scoped fixture to get CloudFormation stack outputs.
    
    Returns a dictionary of stack output keys to values.
    This is cached for the entire test session to avoid repeated API calls.
    """
    return get_stack_outputs()


def get_stack_parameters():
    """Get CloudFormation stack input parameter values."""
    cf = boto3.client('cloudformation', region_name=REGION)
    response = cf.describe_stacks(StackName=STACK_NAME)
    return {
        p['ParameterKey']: p['ParameterValue']
        for p in response['Stacks'][0].get('Parameters', [])
    }


@pytest.fixture(scope='session')
def stack_parameters():
    """Session-scoped fixture for CloudFormation stack input parameters."""
    return get_stack_parameters()


@pytest.fixture(scope='class')
def require_basic_ingest_create(stack_parameters):
    """
    Gate fixture: skip the test class unless the stack is deployed with
    BasicIngestMode=create (the managed Basic Ingest rule, Path B).

    When the stack is deployed with BasicIngestMode=off (the default), the
    managed rule does not exist, so these E2E tests cannot run and are skipped.
    """
    mode = stack_parameters.get('BasicIngestMode', 'off')
    if mode != 'create':
        pytest.skip(
            "Basic Ingest Path B tests require the stack deployed with "
            f"BasicIngestMode=create (current: '{mode}'). Redeploy with "
            'PARAM_OVERRIDES="BasicIngestMode=create" make deploy.'
        )
    return mode


@pytest.fixture(scope='class')
def require_basic_ingest_append(stack_parameters):
    """
    Gate fixture: skip the test class unless the stack is deployed with
    BasicIngestMode=append (the Path A transform Lambda).

    With other modes the transform Lambda and its BasicIngestProcessorFunctionArn
    output do not exist, so these E2E tests cannot run and are skipped.
    """
    mode = stack_parameters.get('BasicIngestMode', 'off')
    if mode != 'append':
        pytest.skip(
            "Basic Ingest Path A tests require the stack deployed with "
            f"BasicIngestMode=append (current: '{mode}'). Redeploy with "
            'PARAM_OVERRIDES="BasicIngestMode=append" make deploy.'
        )
    return mode


@pytest.fixture(scope='class')
def api_url(stack_outputs):
    """
    Class-scoped fixture to get the API Gateway endpoint URL.
    
    Returns the API endpoint URL with trailing slash removed.
    """
    return stack_outputs['ApiEndpoint'].rstrip('/')


@pytest.fixture(scope='class')
def dynamodb_resource():
    """
    Class-scoped fixture for DynamoDB resource.
    
    Returns a boto3 DynamoDB resource for the configured region.
    """
    return boto3.resource('dynamodb', region_name=REGION)


@pytest.fixture(scope='class')
def kinesis_client():
    """
    Class-scoped fixture for Kinesis client.
    
    Returns a boto3 Kinesis client for the configured region.
    """
    return boto3.client('kinesis', region_name=REGION)


@pytest.fixture(scope='class')
def lambda_client():
    """
    Class-scoped fixture for Lambda client.
    
    Returns a boto3 Lambda client for the configured region.
    """
    return boto3.client('lambda', region_name=REGION)


@pytest.fixture(scope='class')
def sagemaker_client():
    """
    Class-scoped fixture for SageMaker client.
    
    Returns a boto3 SageMaker client for the configured region.
    """
    return boto3.client('sagemaker', region_name=REGION)


@pytest.fixture(scope='class')
def iot_client():
    """
    Class-scoped fixture for IoT Data client.
    
    Returns a boto3 IoT Data client for the configured region.
    Used for publishing MQTT messages and interacting with IoT Core.
    """
    return boto3.client('iot-data', region_name=REGION)
