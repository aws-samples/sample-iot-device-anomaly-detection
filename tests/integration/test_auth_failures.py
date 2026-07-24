# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Auth Failures Integration Tests

These tests verify the auth_failures Lambda processing flow:
- Lambda correctly parses CloudWatch Logs subscription filter events
- Events are sent to Kinesis with correct schema (ts field, not timestamp)
- Flink aggregates auth_failure events into authFailures metric

Prerequisites:
- Stack deployed to AWS account in us-west-2
- AWS credentials configured with appropriate permissions
- Stack name: iot-device-anomaly-detection

Run with: pytest tests/integration/test_auth_failures.py -v -s
"""
import json
import time
import uuid
import gzip
import base64
import pytest
import boto3
from datetime import datetime, timezone, timedelta

from .utils.aws_helpers import (
    REGION,
    STACK_NAME,
    ACCOUNT_ID,
    get_stack_outputs,
)


def create_cloudwatch_logs_event(device_id: str, timestamp_ms: int) -> dict:
    """
    Create a simulated CloudWatch Logs subscription filter event.
    
    This mimics what CloudWatch Logs sends to the auth_failures Lambda
    when an IoT auth failure is logged.
    """
    # Simulate an IoT auth failure log message
    log_message = json.dumps({
        'clientId': device_id,
        'timestamp': timestamp_ms,
        'eventType': 'AUTHORIZATION_FAILURE',
        'reason': 'AUTHORIZATION_FAILURE',
        'ipAddress': '192.168.1.100',
        'protocol': 'MQTT'
    })
    
    # Create the log event structure
    log_data = {
        'messageType': 'DATA_MESSAGE',
        'owner': str(ACCOUNT_ID),  # Convert proxy to string
        'logGroup': 'AWSIotLogsV2',
        'logStream': f'test-stream-{uuid.uuid4().hex[:8]}',
        'subscriptionFilters': [f'{STACK_NAME}-auth-failures'],
        'logEvents': [
            {
                'id': str(uuid.uuid4()),
                'timestamp': timestamp_ms,
                'message': log_message
            }
        ]
    }
    
    # Compress and encode like CloudWatch Logs does
    compressed = gzip.compress(json.dumps(log_data).encode('utf-8'))
    encoded = base64.b64encode(compressed).decode('utf-8')
    
    return {
        'awslogs': {
            'data': encoded
        }
    }


class TestAuthFailuresLambda:
    """
    Integration tests for the auth_failures Lambda function.
    
    Tests verify:
    1. Lambda correctly parses CloudWatch Logs events
    2. Events are sent to Kinesis with correct 'ts' field (not 'timestamp')
    3. Device ID is correctly extracted from log messages
    """
    
    @pytest.fixture(scope='class')
    def lambda_client(self):
        """Create Lambda client."""
        return boto3.client('lambda', region_name=REGION)
    
    @pytest.fixture(scope='class')
    def kinesis_client(self):
        """Create Kinesis client."""
        return boto3.client('kinesis', region_name=REGION)
    
    @pytest.fixture(scope='class')
    def dynamodb_resource(self):
        """Create DynamoDB resource."""
        return boto3.resource('dynamodb', region_name=REGION)
    
    def test_auth_failures_lambda_exists(self, lambda_client):
        """Verify the auth_failures Lambda exists and is active."""
        response = lambda_client.get_function(
            FunctionName=f'{STACK_NAME}-auth-failures'
        )
        assert response['Configuration']['State'] == 'Active'
        print(f"\n{STACK_NAME}-auth-failures: Active")
    
    def test_lambda_processes_auth_failure_event(self, lambda_client):
        """
        Test that Lambda correctly processes a CloudWatch Logs auth failure event.
        
        Verifies:
        - Lambda returns 200 status
        - Event is parsed correctly
        - Response indicates event was processed
        """
        device_id = f"auth-test-{uuid.uuid4().hex[:8]}"
        timestamp_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        
        print(f"\n=== Testing Auth Failures Lambda Processing ===")
        print(f"Device ID: {device_id}")
        print(f"Timestamp: {timestamp_ms}")
        
        # Create simulated CloudWatch Logs event
        event = create_cloudwatch_logs_event(device_id, timestamp_ms)
        
        print(f"\n1. Invoking auth_failures Lambda...")
        response = lambda_client.invoke(
            FunctionName=f'{STACK_NAME}-auth-failures',
            InvocationType='RequestResponse',
            Payload=json.dumps(event)
        )
        
        payload = json.loads(response['Payload'].read())
        print(f"   Response: {payload}")
        
        assert payload.get('statusCode') == 200, f"Lambda failed: {payload}"
        
        body = json.loads(payload.get('body', '{}'))
        assert body.get('processed') == 1, "Expected 1 event processed"
        assert body.get('parsed') == 1, "Expected 1 event parsed"
        assert body.get('sent') == 1, "Expected 1 event sent to Kinesis"
        
        print(f"\n✓ Lambda processed auth failure event successfully")
        print(f"  Processed: {body.get('processed')}")
        print(f"  Parsed: {body.get('parsed')}")
        print(f"  Sent: {body.get('sent')}")
    
    def test_auth_failure_event_sent_to_kinesis_with_ts_field(
        self, lambda_client, kinesis_client
    ):
        """
        Test that auth failure events are sent to Kinesis with correct 'ts' field.
        
        This is critical because Flink expects 'ts' not 'timestamp'.
        The bug was that the Lambda was sending 'timestamp' which Flink ignored.
        """
        device_id = f"auth-kinesis-{uuid.uuid4().hex[:8]}"
        timestamp_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        stream_name = f'{STACK_NAME}-events'
        
        print(f"\n=== Testing Auth Failure Event in Kinesis ===")
        print(f"Device ID: {device_id}")
        print(f"Stream: {stream_name}")
        
        # Get shard iterators before sending event
        stream_desc = kinesis_client.describe_stream(StreamName=stream_name)
        shards = stream_desc['StreamDescription']['Shards']
        
        shard_iterators = {}
        for shard in shards:
            shard_id = shard['ShardId']
            shard_iterators[shard_id] = kinesis_client.get_shard_iterator(
                StreamName=stream_name,
                ShardId=shard_id,
                ShardIteratorType='LATEST'
            )['ShardIterator']
        
        print(f"   Monitoring {len(shards)} shards")
        
        # Create and send auth failure event
        event = create_cloudwatch_logs_event(device_id, timestamp_ms)
        
        print(f"\n1. Invoking auth_failures Lambda...")
        response = lambda_client.invoke(
            FunctionName=f'{STACK_NAME}-auth-failures',
            InvocationType='RequestResponse',
            Payload=json.dumps(event)
        )
        
        payload = json.loads(response['Payload'].read())
        assert payload.get('statusCode') == 200, f"Lambda failed: {payload}"
        print(f"   Lambda response: OK")
        
        # Poll Kinesis for the auth failure event
        print(f"\n2. Polling Kinesis for auth_failure event...")
        auth_failure_event = None
        max_attempts = 15
        
        for attempt in range(max_attempts):
            time.sleep(1)
            
            for shard_id, shard_iterator in list(shard_iterators.items()):
                if not shard_iterator:
                    continue
                
                records_response = kinesis_client.get_records(
                    ShardIterator=shard_iterator,
                    Limit=100
                )
                
                for record in records_response.get('Records', []):
                    try:
                        data = json.loads(record['Data'])
                        if data.get('deviceId') == device_id:
                            auth_failure_event = data
                            print(f"   Found event in shard {shard_id}")
                            break
                    except:
                        continue
                
                shard_iterators[shard_id] = records_response.get('NextShardIterator')
                
                if auth_failure_event:
                    break
            
            if auth_failure_event:
                break
            
            if attempt % 5 == 4:
                print(f"   Still searching... ({attempt + 1}s)")
        
        assert auth_failure_event is not None, "Auth failure event not found in Kinesis"
        
        print(f"\n3. Verifying event schema...")
        print(f"   Event: {json.dumps(auth_failure_event, indent=2)}")
        
        # CRITICAL: Verify 'ts' field exists (not 'timestamp')
        assert 'ts' in auth_failure_event, \
            "Event missing 'ts' field - Flink will not process this correctly!"
        assert 'timestamp' not in auth_failure_event, \
            "Event has 'timestamp' field instead of 'ts' - this is the bug!"
        
        # Verify other required fields
        assert auth_failure_event['eventType'] == 'auth_failure'
        assert auth_failure_event['deviceId'] == device_id
        assert auth_failure_event['ts'] == timestamp_ms
        
        print(f"\n✓ Auth failure event has correct schema!")
        print(f"  eventType: {auth_failure_event['eventType']}")
        print(f"  deviceId: {auth_failure_event['deviceId']}")
        print(f"  ts: {auth_failure_event['ts']} (CORRECT - not 'timestamp')")
    
    def test_multiple_auth_failures_in_single_batch(self, lambda_client):
        """
        Test that Lambda correctly processes multiple auth failures in a single batch.
        
        CloudWatch Logs can batch multiple log events in a single invocation.
        """
        device_ids = [f"auth-batch-{uuid.uuid4().hex[:8]}" for _ in range(3)]
        timestamp_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        
        print(f"\n=== Testing Batch Auth Failure Processing ===")
        print(f"Device IDs: {device_ids}")
        
        # Create log events for multiple devices
        log_events = []
        for i, device_id in enumerate(device_ids):
            log_message = json.dumps({
                'clientId': device_id,
                'timestamp': timestamp_ms + (i * 1000),
                'eventType': 'AUTHORIZATION_FAILURE',
                'reason': 'AUTHORIZATION_FAILURE',
                'ipAddress': f'192.168.1.{100 + i}',
                'protocol': 'MQTT'
            })
            log_events.append({
                'id': str(uuid.uuid4()),
                'timestamp': timestamp_ms + (i * 1000),
                'message': log_message
            })
        
        log_data = {
            'messageType': 'DATA_MESSAGE',
            'owner': str(ACCOUNT_ID),  # Convert proxy to string
            'logGroup': 'AWSIotLogsV2',
            'logStream': f'test-stream-{uuid.uuid4().hex[:8]}',
            'subscriptionFilters': [f'{STACK_NAME}-auth-failures'],
            'logEvents': log_events
        }
        
        compressed = gzip.compress(json.dumps(log_data).encode('utf-8'))
        encoded = base64.b64encode(compressed).decode('utf-8')
        event = {'awslogs': {'data': encoded}}
        
        print(f"\n1. Invoking Lambda with {len(device_ids)} auth failures...")
        response = lambda_client.invoke(
            FunctionName=f'{STACK_NAME}-auth-failures',
            InvocationType='RequestResponse',
            Payload=json.dumps(event)
        )
        
        payload = json.loads(response['Payload'].read())
        print(f"   Response: {payload}")
        
        assert payload.get('statusCode') == 200
        
        body = json.loads(payload.get('body', '{}'))
        assert body.get('processed') == 3, f"Expected 3 processed, got {body.get('processed')}"
        assert body.get('parsed') == 3, f"Expected 3 parsed, got {body.get('parsed')}"
        assert body.get('sent') == 3, f"Expected 3 sent, got {body.get('sent')}"
        
        print(f"\n✓ Batch processing successful!")
        print(f"  Processed: {body.get('processed')}")
        print(f"  Parsed: {body.get('parsed')}")
        print(f"  Sent: {body.get('sent')}")


class TestAuthFailuresFlinkAggregation:
    """
    Integration tests for auth_failures aggregation by Flink.
    
    These tests verify that auth_failure events sent to Kinesis
    are correctly aggregated into the authFailures metric in DynamoDB.
    
    NOTE: The heartbeat Lambda keeps Flink watermarks advancing during quiet periods.
    """
    
    @pytest.fixture(scope='class')
    def lambda_client(self):
        """Create Lambda client."""
        return boto3.client('lambda', region_name=REGION)
    
    @pytest.fixture(scope='class')
    def kinesis_client(self):
        """Create Kinesis client."""
        return boto3.client('kinesis', region_name=REGION)
    
    @pytest.fixture(scope='class')
    def dynamodb_resource(self):
        """Create DynamoDB resource."""
        return boto3.resource('dynamodb', region_name=REGION)
    
    def test_auth_failures_aggregated_in_metrics(
        self, lambda_client, kinesis_client, dynamodb_resource
    ):
        """
        Test that auth_failure events are aggregated into authFailures metric.
        
        Flow:
        1. Send multiple auth_failure events for a device
        2. Wait for Flink to aggregate (heartbeat Lambda advances watermark)
        3. Verify authFailures > 0 in DynamoDB metrics
        """
        device_id = f"auth-flink-{uuid.uuid4().hex[:8]}"
        metrics_table = dynamodb_resource.Table(f'{STACK_NAME}-metrics')
        
        print(f"\n=== Testing Auth Failures Flink Aggregation ===")
        print(f"Device ID: {device_id}")
        
        # Step 1: Send auth_failure events via Lambda
        print(f"\n1. Sending auth_failure events...")
        num_failures = 5
        
        for i in range(num_failures):
            timestamp_ms = int(datetime.now(timezone.utc).timestamp() * 1000) + (i * 100)
            event = create_cloudwatch_logs_event(device_id, timestamp_ms)
            
            response = lambda_client.invoke(
                FunctionName=f'{STACK_NAME}-auth-failures',
                InvocationType='RequestResponse',
                Payload=json.dumps(event)
            )
            payload = json.loads(response['Payload'].read())
            assert payload.get('statusCode') == 200
        
        print(f"   Sent {num_failures} auth_failure events")
        
        # Step 2: Wait for Flink to aggregate (up to 7 minutes)
        # Heartbeat Lambda keeps watermark advancing
        print(f"\n2. Waiting for Flink to aggregate metrics...")
        print(f"   (Flink window: 5 min size, 1 min slide)")
        print(f"   (Heartbeat Lambda advances watermark)")
        
        max_wait = 420  # 7 minutes
        poll_interval = 15
        elapsed = 0
        metrics_found = False
        auth_failures_count = 0
        
        while elapsed < max_wait:
            # Query metrics for this device
            response = metrics_table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id},
                ScanIndexForward=False,  # Most recent first
                Limit=5
            )
            
            items = response.get('Items', [])
            if items:
                # Check the most recent metric
                latest = items[0]
                auth_failures_count = int(latest.get('authFailures', 0))
                
                print(f"   [{elapsed}s] Found metrics: authFailures={auth_failures_count}")
                
                if auth_failures_count > 0:
                    metrics_found = True
                    print(f"\n   ✓ authFailures metric is being aggregated!")
                    break
            else:
                print(f"   [{elapsed}s] No metrics yet...")
            
            time.sleep(poll_interval)
            elapsed += poll_interval
        
        # Step 3: Verify results
        print(f"\n3. Verification...")
        
        if metrics_found:
            print(f"   ✓ SUCCESS: authFailures = {auth_failures_count}")
            print(f"   The ts field fix is working - Flink is counting auth_failure events!")
        else:
            # Query one more time to show current state
            response = metrics_table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id},
                ScanIndexForward=False,
                Limit=1
            )
            items = response.get('Items', [])
            
            if items:
                latest = items[0]
                print(f"   Current metrics: {json.dumps({k: str(v) for k, v in latest.items()}, indent=2)}")
            
            pytest.fail(
                f"authFailures metric is still 0 after {max_wait}s. "
                f"Expected > 0 after sending {num_failures} auth_failure events. "
                f"Check Flink logs for JSON parsing errors."
            )
        
        # Cleanup
        print(f"\n4. Cleanup...")
        try:
            response = metrics_table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id}
            )
            for item in response.get('Items', []):
                metrics_table.delete_item(Key={
                    'deviceId': device_id,
                    'windowEnd': item['windowEnd']
                })
            print(f"   Deleted metrics for {device_id}")
        except Exception as e:
            print(f"   Cleanup warning: {e}")
