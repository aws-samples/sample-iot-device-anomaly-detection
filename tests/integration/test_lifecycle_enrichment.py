# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Lifecycle Enrichment End-to-End Tests

These tests verify the lifecycle enrichment flow against the actual deployed system:
- Lifecycle Enricher Lambda processes disconnect/connect events
- Device state is persisted in DynamoDB
- Disconnect duration is calculated correctly
- Violations are created when maxDisconnectDuration exceeds threshold

Prerequisites:
- Stack deployed to AWS account 123456789012 in us-west-2
- AWS credentials configured with appropriate permissions
- Stack name: iot-device-anomaly-detection

Run with: pytest tests/e2e/test_lifecycle_enrichment.py -v -s

**Validates: Requirements 2.1, 3.1, 3.2, 3.3**
"""
import json
import time
import uuid
import pytest
import boto3
from datetime import datetime, timezone, timedelta
import requests

from .utils.aws_helpers import (
    REGION,
    STACK_NAME,
    ACCOUNT_ID,
    get_stack_outputs,
    sign_request,
)


class TestE2ELifecycleEnrichment:
    """
    End-to-end tests for the lifecycle event enrichment flow.
    
    Tests the complete flow:
    1. Invoke Lifecycle Enricher Lambda with disconnect event
    2. Invoke Lifecycle Enricher Lambda with connect event
    3. Verify duration calculation
    4. Verify state persistence in DynamoDB
    5. Verify violation creation when threshold exceeded
    
    **Validates: Requirements 2.1, 3.1, 3.2, 3.3**
    """
    
    @pytest.fixture(scope='class')
    def api_url(self):
        """Get the API endpoint URL."""
        outputs = get_stack_outputs()
        return outputs['ApiEndpoint'].rstrip('/')
    
    @pytest.fixture(scope='class')
    def lambda_client(self):
        """Create Lambda client."""
        return boto3.client('lambda', region_name=REGION)
    
    @pytest.fixture(scope='class')
    def dynamodb_resource(self):
        """Create DynamoDB resource."""
        return boto3.resource('dynamodb', region_name=REGION)
    
    @pytest.fixture(scope='class')
    def kinesis_client(self):
        """Create Kinesis client."""
        return boto3.client('kinesis', region_name=REGION)
    
    def test_device_state_table_exists(self, dynamodb_resource):
        """Verify the device state table exists."""
        table = dynamodb_resource.Table(f'{STACK_NAME}-device-state')
        assert table.table_status == 'ACTIVE'
        print(f"\n{STACK_NAME}-device-state: ACTIVE")

    
    def test_lifecycle_enricher_lambda_exists(self, lambda_client):
        """Verify the Lifecycle Enricher Lambda exists."""
        response = lambda_client.get_function(
            FunctionName=f'{STACK_NAME}-lifecycle-enricher'
        )
        assert response['Configuration']['State'] == 'Active'
        print(f"\n{STACK_NAME}-lifecycle-enricher: Active")
    
    def test_disconnect_connect_sequence_with_duration_calculation(
        self, lambda_client, dynamodb_resource
    ):
        """
        Test disconnect → connect sequence calculates duration correctly.
        
        **Validates: Requirements 2.1, 3.1, 3.2**
        
        Flow:
        1. Invoke Lambda with disconnect event at T1
        2. Verify state stored in DynamoDB
        3. Invoke Lambda with connect event at T2
        4. Verify duration = T2 - T1 in response
        5. Verify state updated in DynamoDB
        """
        device_id = f"e2e-lifecycle-test-{uuid.uuid4().hex[:8]}"
        device_state_table = dynamodb_resource.Table(f'{STACK_NAME}-device-state')
        
        print(f"\n=== Testing Disconnect → Connect Sequence ===")
        print(f"Device ID: {device_id}")
        
        # Timestamps (5 minutes apart)
        disconnect_time = int(datetime.now(timezone.utc).timestamp() * 1000)
        connect_time = disconnect_time + 300000  # 5 minutes later
        expected_duration = 300000  # 5 minutes in ms
        
        try:
            # Step 1: Send disconnect event
            print(f"\n1. Sending disconnect event at {disconnect_time}")
            disconnect_event = {
                'eventType': 'disconnected',
                'deviceId': device_id,
                'ts': disconnect_time,
                'sourceIp': '192.168.1.100'
            }
            
            response = lambda_client.invoke(
                FunctionName=f'{STACK_NAME}-lifecycle-enricher',
                InvocationType='RequestResponse',
                Payload=json.dumps(disconnect_event)
            )
            
            payload = json.loads(response['Payload'].read())
            print(f"   Response: {payload}")
            
            assert payload.get('statusCode') == 200, f"Disconnect failed: {payload}"
            body = json.loads(payload.get('body', '{}'))
            assert body.get('disconnectDuration') == 0, "Disconnect should have 0 duration"
            
            # Step 2: Verify state stored in DynamoDB
            print(f"\n2. Verifying state in DynamoDB")
            time.sleep(1)  # Allow for eventual consistency
            
            state_response = device_state_table.get_item(Key={'deviceId': device_id})
            assert 'Item' in state_response, "Device state not found in DynamoDB"
            
            state = state_response['Item']
            assert state['connectionState'] == 'disconnected'
            assert int(state['lastDisconnectTime']) == disconnect_time
            print(f"   State: connectionState={state['connectionState']}, lastDisconnectTime={state['lastDisconnectTime']}")
            
            # Step 3: Send connect event
            print(f"\n3. Sending connect event at {connect_time} (5 min later)")
            connect_event = {
                'eventType': 'connected',
                'deviceId': device_id,
                'ts': connect_time,
                'sourceIp': '192.168.1.100'
            }
            
            response = lambda_client.invoke(
                FunctionName=f'{STACK_NAME}-lifecycle-enricher',
                InvocationType='RequestResponse',
                Payload=json.dumps(connect_event)
            )
            
            payload = json.loads(response['Payload'].read())
            print(f"   Response: {payload}")
            
            assert payload.get('statusCode') == 200, f"Connect failed: {payload}"
            body = json.loads(payload.get('body', '{}'))
            
            # Step 4: Verify duration calculated correctly
            actual_duration = body.get('disconnectDuration')
            print(f"\n4. Verifying duration calculation")
            print(f"   Expected duration: {expected_duration}ms (5 minutes)")
            print(f"   Actual duration: {actual_duration}ms")
            
            assert actual_duration == expected_duration, \
                f"Duration mismatch: expected {expected_duration}, got {actual_duration}"
            
            # Step 5: Verify state updated in DynamoDB
            print(f"\n5. Verifying updated state in DynamoDB")
            time.sleep(1)
            
            state_response = device_state_table.get_item(Key={'deviceId': device_id})
            state = state_response['Item']
            
            assert state['connectionState'] == 'connected'
            assert int(state.get('lastDisconnectDuration', 0)) == expected_duration
            print(f"   State: connectionState={state['connectionState']}, lastDisconnectDuration={state.get('lastDisconnectDuration')}")
            
            print(f"\n✓ Disconnect → Connect sequence test PASSED!")
            
        finally:
            # Cleanup: Delete device state
            print(f"\n6. Cleanup: Deleting device state")
            try:
                device_state_table.delete_item(Key={'deviceId': device_id})
                print(f"   Deleted state for {device_id}")
            except Exception as e:
                print(f"   Cleanup warning: {e}")

    
    def test_enriched_event_sent_to_kinesis(self, lambda_client, kinesis_client):
        """
        Test that enriched events are sent to Kinesis stream.
        
        **Validates: Requirements 3.1, 3.2, 3.3**
        """
        device_id = f"e2e-kinesis-test-{uuid.uuid4().hex[:8]}"
        stream_name = f'{STACK_NAME}-events'
        
        print(f"\n=== Testing Enriched Event to Kinesis ===")
        print(f"Device ID: {device_id}")
        print(f"Stream: {stream_name}")
        
        # Get shard iterators for ALL shards before sending event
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
        
        # Send connect event
        timestamp = int(datetime.now(timezone.utc).timestamp() * 1000)
        event = {
            'eventType': 'connected',
            'deviceId': device_id,
            'ts': timestamp,
            'sourceIp': '10.0.0.1',
            'customField': 'test-value'
        }
        
        print(f"\n1. Invoking Lambda with event")
        response = lambda_client.invoke(
            FunctionName=f'{STACK_NAME}-lifecycle-enricher',
            InvocationType='RequestResponse',
            Payload=json.dumps(event)
        )
        
        payload = json.loads(response['Payload'].read())
        assert payload.get('statusCode') == 200, f"Lambda failed: {payload}"
        print(f"   Lambda response: {payload}")
        
        # Poll Kinesis for the enriched event across ALL shards
        print(f"\n2. Polling Kinesis for enriched event...")
        enriched_event = None
        max_attempts = 10
        
        for attempt in range(max_attempts):
            time.sleep(1)
            
            # Check all shards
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
                            enriched_event = data
                            print(f"   Found event in shard {shard_id}")
                            break
                    except:
                        continue
                
                # Update shard iterator for next poll
                shard_iterators[shard_id] = records_response.get('NextShardIterator')
                
                if enriched_event:
                    break
            
            if enriched_event:
                break
        
        assert enriched_event is not None, "Enriched event not found in Kinesis"
        
        print(f"\n3. Verifying enriched event")
        print(f"   Event: {json.dumps(enriched_event, indent=2)}")
        
        # Verify all original fields preserved
        assert enriched_event['eventType'] == event['eventType']
        assert enriched_event['deviceId'] == event['deviceId']
        assert enriched_event['ts'] == event['ts']
        assert enriched_event['sourceIp'] == event['sourceIp']
        assert enriched_event['customField'] == event['customField']
        
        # Verify enrichment field added
        assert 'disconnectDuration' in enriched_event
        assert isinstance(enriched_event['disconnectDuration'], int)
        
        print(f"\n✓ Enriched event to Kinesis test PASSED!")
    
    def test_violation_created_for_max_disconnect_duration(
        self, api_url, lambda_client, dynamodb_resource
    ):
        """
        Test that a violation is created when maxDisconnectDuration exceeds threshold.
        
        **Validates: Requirements 2.1, 3.1, 3.2, 3.3**
        
        Flow:
        1. Create profile with disconnect_duration behavior (threshold: 60s)
        2. Attach profile to test device
        3. Send disconnect event
        4. Send connect event (5 minutes later - exceeds threshold)
        5. Insert metrics with maxDisconnectDuration (simulating Flink aggregation)
        6. Wait for Analyzer to process
        7. Verify violation created
        """
        device_id = f"e2e-violation-test-{uuid.uuid4().hex[:8]}"
        profile_name = f"e2e-disconnect-profile-{uuid.uuid4().hex[:8]}"
        
        print(f"\n=== Testing Violation Creation for maxDisconnectDuration ===")
        print(f"Device ID: {device_id}")
        print(f"Profile: {profile_name}")
        
        metrics_table = dynamodb_resource.Table(f'{STACK_NAME}-metrics')
        violations_table = dynamodb_resource.Table(f'{STACK_NAME}-violations')
        device_state_table = dynamodb_resource.Table(f'{STACK_NAME}-device-state')
        
        try:
            # Step 1: Create profile with disconnect_duration behavior
            print(f"\n1. Creating profile with disconnect_duration behavior")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E test profile for disconnect duration',
                'behaviors': [
                    {
                        'name': 'max-disconnect-time',
                        'metric': 'disconnect_duration',
                        'operator': 'greater-than',
                        'threshold': 60000  # Violation when disconnect > 1 minute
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
            assert response.status_code == 200, f"Failed to attach target: {response.text}"
            print(f"   Target attached: {target_arn}")
            
            # Wait for profile cache to refresh
            # The Analyzer Lambda caches profiles for 60 seconds. We need to wait
            # to ensure the newly created profile is visible to the Analyzer.
            print(f"\n   Waiting for profile cache to refresh (65s)...")
            time.sleep(65)
            
            # Step 3: Process disconnect → connect sequence via Lambda
            print(f"\n3. Processing disconnect → connect sequence")
            disconnect_time = int(datetime.now(timezone.utc).timestamp() * 1000)
            connect_time = disconnect_time + 300000  # 5 minutes later
            disconnect_duration = 300000  # 5 minutes in ms
            
            # Disconnect
            disconnect_event = {
                'eventType': 'disconnected',
                'deviceId': device_id,
                'ts': disconnect_time,
                'sourceIp': '192.168.1.100'
            }
            lambda_client.invoke(
                FunctionName=f'{STACK_NAME}-lifecycle-enricher',
                InvocationType='RequestResponse',
                Payload=json.dumps(disconnect_event)
            )
            print(f"   Disconnect event processed")
            
            # Connect
            connect_event = {
                'eventType': 'connected',
                'deviceId': device_id,
                'ts': connect_time,
                'sourceIp': '192.168.1.100'
            }
            response = lambda_client.invoke(
                FunctionName=f'{STACK_NAME}-lifecycle-enricher',
                InvocationType='RequestResponse',
                Payload=json.dumps(connect_event)
            )
            payload = json.loads(response['Payload'].read())
            body = json.loads(payload.get('body', '{}'))
            
            assert body.get('disconnectDuration') == disconnect_duration
            print(f"   Connect event processed, duration: {disconnect_duration}ms")
            
            # Step 4: Insert metrics (simulating Flink aggregation)
            print(f"\n4. Inserting metrics with maxDisconnectDuration")
            window_end = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
            
            metrics_table.put_item(Item={
                'deviceId': device_id,
                'windowEnd': window_end,
                'messagesSent': 10,
                'messagesReceived': 5,
                'bytesSent': 1000,
                'bytesReceived': 500,
                'maxMessageSize': 256,
                'connectionAttempts': 1,
                'disconnects': 1,
                'authFailures': 0,
                'maxDisconnectDuration': disconnect_duration,  # 5 min > 1 min threshold
                'lastSourceIp': '192.168.1.100',
                'ttl': int((datetime.now(timezone.utc) + timedelta(days=1)).timestamp())
            })
            print(f"   Metrics inserted: maxDisconnectDuration={disconnect_duration}ms")
            
            # Step 5: Wait for Analyzer to process (triggered by DynamoDB stream)
            print(f"\n5. Waiting for Analyzer to process...")
            
            # Step 6: Poll for violations with timeout
            print(f"\n6. Checking for violations (polling up to 30s)...")
            
            disconnect_violation = None
            max_wait = 300
            poll_interval = 3
            elapsed = 0
            
            while elapsed < max_wait:
                # Query violations for this device
                response = violations_table.query(
                    KeyConditionExpression='deviceId = :did',
                    ExpressionAttributeValues={':did': device_id}
                )
                
                violations = response.get('Items', [])
                
                # Find disconnect_duration violation
                for v in violations:
                    if v.get('metric') == 'disconnect_duration':
                        disconnect_violation = v
                        break
                
                if disconnect_violation:
                    print(f"   Found violation after {elapsed}s")
                    print(f"   Violation: {disconnect_violation.get('behaviorName')} - {disconnect_violation.get('metric')}")
                    print(f"     Actual: {disconnect_violation.get('actualValue')}ms, Threshold: {disconnect_violation.get('threshold')}ms")
                    print(f"     Status: {disconnect_violation.get('status')}")
                    break
                
                print(f"   No violations yet ({elapsed}s elapsed)...")
                time.sleep(poll_interval)
                elapsed += poll_interval
            
            print(f"   Found {len(violations)} total violations")
            
            assert disconnect_violation is not None, \
                f"Expected disconnect_duration violation, found: {[v.get('metric') for v in violations]}"
            
            assert disconnect_violation['behaviorName'] == 'max-disconnect-time'
            assert disconnect_violation['status'] == 'ACTIVE'
            assert int(disconnect_violation['actualValue']) == disconnect_duration
            
            print(f"\n✓ Violation creation test PASSED!")
            print(f"  Violation ID: {disconnect_violation.get('violationId')}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup")
            
            # Delete profile
            try:
                delete_url = f"{api_url}/security-profiles/{profile_name}"
                headers = sign_request('DELETE', delete_url)
                requests.delete(delete_url, headers=headers)
                print(f"   Deleted profile: {profile_name}")
            except Exception as e:
                print(f"   Profile cleanup warning: {e}")
            
            # Delete device state
            try:
                device_state_table.delete_item(Key={'deviceId': device_id})
                print(f"   Deleted device state")
            except Exception as e:
                print(f"   Device state cleanup warning: {e}")
            
            # Delete metrics
            try:
                metrics_table.delete_item(Key={
                    'deviceId': device_id,
                    'windowEnd': window_end
                })
                print(f"   Deleted metrics")
            except Exception as e:
                print(f"   Metrics cleanup warning: {e}")
            
            # Delete violations
            try:
                response = violations_table.query(
                    KeyConditionExpression='deviceId = :did',
                    ExpressionAttributeValues={':did': device_id}
                )
                for v in response.get('Items', []):
                    violations_table.delete_item(Key={
                        'deviceId': device_id,
                        'violationId': v['violationId']
                    })
                print(f"   Deleted violations")
            except Exception as e:
                print(f"   Violations cleanup warning: {e}")

    
    def test_state_persistence_across_multiple_cycles(
        self, lambda_client, dynamodb_resource
    ):
        """
        Test that device state persists correctly across multiple disconnect/connect cycles.
        
        **Validates: Requirements 2.1, 3.1**
        """
        device_id = f"e2e-multi-cycle-{uuid.uuid4().hex[:8]}"
        device_state_table = dynamodb_resource.Table(f'{STACK_NAME}-device-state')
        
        print(f"\n=== Testing State Persistence Across Multiple Cycles ===")
        print(f"Device ID: {device_id}")
        
        try:
            # Cycle 1: disconnect → connect (60s duration)
            print(f"\n1. Cycle 1: 60 second disconnect")
            t1_disconnect = int(datetime.now(timezone.utc).timestamp() * 1000)
            t1_connect = t1_disconnect + 60000
            
            lambda_client.invoke(
                FunctionName=f'{STACK_NAME}-lifecycle-enricher',
                InvocationType='RequestResponse',
                Payload=json.dumps({
                    'eventType': 'disconnected',
                    'deviceId': device_id,
                    'ts': t1_disconnect
                })
            )
            
            response = lambda_client.invoke(
                FunctionName=f'{STACK_NAME}-lifecycle-enricher',
                InvocationType='RequestResponse',
                Payload=json.dumps({
                    'eventType': 'connected',
                    'deviceId': device_id,
                    'ts': t1_connect
                })
            )
            payload = json.loads(response['Payload'].read())
            body = json.loads(payload.get('body', '{}'))
            
            assert body.get('disconnectDuration') == 60000
            print(f"   Duration: {body.get('disconnectDuration')}ms ✓")
            
            # Cycle 2: disconnect → connect (120s duration)
            print(f"\n2. Cycle 2: 120 second disconnect")
            t2_disconnect = t1_connect + 10000
            t2_connect = t2_disconnect + 120000
            
            lambda_client.invoke(
                FunctionName=f'{STACK_NAME}-lifecycle-enricher',
                InvocationType='RequestResponse',
                Payload=json.dumps({
                    'eventType': 'disconnected',
                    'deviceId': device_id,
                    'ts': t2_disconnect
                })
            )
            
            response = lambda_client.invoke(
                FunctionName=f'{STACK_NAME}-lifecycle-enricher',
                InvocationType='RequestResponse',
                Payload=json.dumps({
                    'eventType': 'connected',
                    'deviceId': device_id,
                    'ts': t2_connect
                })
            )
            payload = json.loads(response['Payload'].read())
            body = json.loads(payload.get('body', '{}'))
            
            assert body.get('disconnectDuration') == 120000
            print(f"   Duration: {body.get('disconnectDuration')}ms ✓")
            
            # Verify final state
            print(f"\n3. Verifying final state")
            time.sleep(1)
            
            state_response = device_state_table.get_item(Key={'deviceId': device_id})
            state = state_response['Item']
            
            assert state['connectionState'] == 'connected'
            assert int(state.get('lastDisconnectDuration', 0)) == 120000
            print(f"   Final state: connected, lastDisconnectDuration=120000ms ✓")
            
            print(f"\n✓ Multiple cycles test PASSED!")
            
        finally:
            # Cleanup
            print(f"\n4. Cleanup")
            try:
                device_state_table.delete_item(Key={'deviceId': device_id})
                print(f"   Deleted device state")
            except Exception as e:
                print(f"   Cleanup warning: {e}")
