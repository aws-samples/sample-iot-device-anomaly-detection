# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Kinesis to Flink Flow E2E Tests

Tests for the Kinesis → Flink → DynamoDB data flow.
Verifies that events sent to Kinesis are processed by Flink
and aggregated metrics are written to DynamoDB.

**Validates: Requirements 4.1, 4.2, 4.3, 4.4**
"""
import json
import time
import uuid
import pytest
from datetime import datetime, timezone

from tests.integration.utils.aws_helpers import REGION


class TestE2EKinesisToFlink:
    """End-to-end tests for Kinesis → Flink → DynamoDB flow."""
    
    def test_send_event_to_kinesis(self, kinesis_client):
        """Test sending an event directly to Kinesis."""
        device_id = f"e2e-test-device-{uuid.uuid4().hex[:8]}"
        event = {
            'eventType': 'message',
            'deviceId': device_id,
            'ts': int(datetime.now(timezone.utc).timestamp() * 1000),
            'topic': 'test/topic',
            'msgSize': 256,
            'sourceIp': '192.168.1.100'
        }
        
        response = kinesis_client.put_record(
            StreamName='iot-device-anomaly-detection-events',
            Data=json.dumps(event),
            PartitionKey=device_id
        )
        
        print(f"\nSent event to Kinesis: {response['ShardId']}")
        assert response['ResponseMetadata']['HTTPStatusCode'] == 200
        print(f"Sequence number: {response['SequenceNumber']}")
    
    def test_flink_processes_events(self, kinesis_client, dynamodb_resource):
        """
        Test that Flink processes events and writes to DynamoDB.
        
        Note: This test requires a healthy Flink application with working checkpoints.
        The heartbeat Lambda keeps Flink watermarks advancing during quiet periods.
        
        Flink uses a 5-minute HOP window with 1-minute slide and 30s watermark delay.
        """
        device_id = f"e2e-flink-test-{uuid.uuid4().hex[:8]}"
        
        print(f"\nSending initial events for device: {device_id}")
        print(f"Note: Heartbeat Lambda keeps Flink watermark advancing")
        
        # Send initial batch of events
        for i in range(10):
            event = {
                'eventType': 'message',
                'deviceId': device_id,
                'ts': int(datetime.now(timezone.utc).timestamp() * 1000),
                'topic': f'devices/{device_id}/data',
                'msgSize': 100 + (i % 10) * 10,
                'sourceIp': '10.0.0.1'
            }
            kinesis_client.put_record(
                StreamName='iot-device-anomaly-detection-events',
                Data=json.dumps(event),
                PartitionKey=device_id
            )
        
        # Also send connection events
        for event_type in ['connected', 'disconnected']:
            event = {
                'eventType': event_type,
                'deviceId': device_id,
                'ts': int(datetime.now(timezone.utc).timestamp() * 1000),
                'sourceIp': '10.0.0.1'
            }
            kinesis_client.put_record(
                StreamName='iot-device-anomaly-detection-events',
                Data=json.dumps(event),
                PartitionKey=device_id
            )
        
        print(f"Sent 12 events, waiting for Flink to process...")
        
        metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
        metrics_found = False
        start_time = time.time()
        max_duration = 420  # 7 minutes max
        
        # Poll for metrics
        while time.time() - start_time < max_duration and not metrics_found:
            time.sleep(15)
            
            elapsed = int(time.time() - start_time)
            response = metrics_table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id},
                Limit=5
            )
            
            if response.get('Items'):
                metrics_found = True
                print(f"\nMetrics found after {elapsed} seconds!")
                for item in response['Items']:
                    print(f"  Window: {item.get('windowEnd')}")
                    print(f"  Messages sent: {item.get('messagesSent')}")
                    print(f"  Connection attempts: {item.get('connectionAttempts')}")
                    print(f"  Disconnects: {item.get('disconnects')}")
            else:
                print(f"  No metrics yet ({elapsed}s elapsed)...")
        
        # This assertion ensures Flink is actually writing to DynamoDB
        # If Flink has permission issues (e.g., missing BatchWriteItem), this will fail
        assert metrics_found, (
            f"Flink did not write metrics to DynamoDB within {int(time.time() - start_time)}s. "
            "This likely indicates Flink checkpoint failures or IAM permission issues. "
            "Check CloudWatch logs for the Flink application."
        )
