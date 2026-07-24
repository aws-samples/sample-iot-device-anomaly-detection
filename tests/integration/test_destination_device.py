# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - E2E Destination Device (Bidirectional Messaging) Tests

Tests for destinationDeviceId tracking (messagesReceived/bytesReceived) using the
complete IoT pipeline: IoT Core → Kinesis → Flink → DynamoDB

These tests verify that:
1. Sender devices correctly track messagesSent/bytesSent
2. Receiver devices correctly track messagesReceived/bytesReceived
3. Bidirectional messaging metrics are aggregated correctly by Flink

Architecture (two separate IoT Rules):
- MessagesRule: Captures all MQTT publishes with eventType='message', deviceId=clientid()
- ReceivedRule: Captures messages to 'devices/+/commands' with eventType='received_message', deviceId=topic(2)

Prerequisites:
- Stack deployed to AWS account in us-west-2
- AWS credentials configured with appropriate permissions
- Flink application running with healthy checkpoints

Run with: pytest tests/e2e/test_destination_device.py -v -s

**Validates: Requirements 5.1, 5.2, 5.3, 5.4**
"""
import json
import time
import uuid
import pytest
from datetime import datetime, timezone

from .utils.aws_helpers import REGION, get_stack_outputs, sign_request


class TestE2EDestinationDeviceId:
    """
    End-to-end tests for destinationDeviceId tracking (messagesReceived/bytesReceived).
    
    **Validates: Requirements 5.1, 5.2, 5.3, 5.4**
    """
    
    def test_bidirectional_messaging_metrics(self, kinesis_client, dynamodb_resource, iot_client):
        """
        Test that bidirectional messaging correctly tracks sent and received messages.
        
        Architecture (two separate IoT Rules):
        - MessagesRule: Captures all MQTT publishes with eventType='message', deviceId=clientid()
        - ReceivedRule: Captures messages to 'devices/+/commands' with eventType='received_message', deviceId=topic(2)
        
        When device-A publishes to "devices/device-B/commands":
        - MessagesRule fires: eventType='message', deviceId=device-A → increments messagesSent for device-A
        - ReceivedRule fires: eventType='received_message', deviceId=device-B → increments messagesReceived for device-B
        
        This test simulates both IoT rules by sending two events to Kinesis per message.
        
        **Validates: Requirements 5.1, 5.2, 5.3, 5.4**
        """
        sender_device = f"e2e-sender-{uuid.uuid4().hex[:8]}"
        receiver_device = f"e2e-receiver-{uuid.uuid4().hex[:8]}"
        
        print(f"\n=== Testing Bidirectional Messaging Metrics ===")
        print(f"Sender: {sender_device}")
        print(f"Receiver: {receiver_device}")
        print(f"Topic pattern: devices/{receiver_device}/commands")
        print(f"\nSimulating two IoT rules:")
        print(f"  - MessagesRule: eventType='message' for sender")
        print(f"  - ReceivedRule: eventType='received_message' for receiver")
        print(f"Note: Heartbeat Lambda keeps Flink watermark advancing")
        
        metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
        
        # Send initial batch of events simulating both IoT rules
        for i in range(10):
            ts = int(datetime.now(timezone.utc).timestamp() * 1000)
            msg_size = 100 + (i % 10) * 10
            topic = f'devices/{receiver_device}/commands'
            
            # Event 1: MessagesRule - sender publishes (eventType='message')
            sender_event = {
                'eventType': 'message',
                'deviceId': sender_device,
                'ts': ts,
                'topic': topic,
                'msgSize': msg_size,
                'sourceIp': '10.0.0.1'
            }
            kinesis_client.put_record(
                StreamName='iot-device-anomaly-detection-events',
                Data=json.dumps(sender_event),
                PartitionKey=sender_device
            )
            
            # Event 2: ReceivedRule - receiver gets message (eventType='received_message')
            receiver_event = {
                'eventType': 'received_message',
                'deviceId': receiver_device,
                'ts': ts,
                'topic': topic,
                'msgSize': msg_size,
                'sourceIp': '10.0.0.1'
            }
            kinesis_client.put_record(
                StreamName='iot-device-anomaly-detection-events',
                Data=json.dumps(receiver_event),
                PartitionKey=receiver_device
            )
        
        print(f"Sent 20 events (10 sender + 10 receiver), waiting for Flink to process...")
        
        sender_metrics_found = False
        receiver_metrics_found = False
        start_time = time.time()
        max_duration = 420  # 7 minutes max
        
        while time.time() - start_time < max_duration and not (sender_metrics_found and receiver_metrics_found):
            time.sleep(15)
            
            elapsed = int(time.time() - start_time)
            
            # Check sender metrics (should have messagesSent > 0)
            if not sender_metrics_found:
                response = metrics_table.query(
                    KeyConditionExpression='deviceId = :did',
                    ExpressionAttributeValues={':did': sender_device},
                    Limit=5
                )
                if response.get('Items'):
                    for item in response['Items']:
                        if item.get('messagesSent', 0) > 0:
                            sender_metrics_found = True
                            print(f"\n✓ Sender metrics found after {elapsed}s!")
                            print(f"  deviceId: {sender_device}")
                            print(f"  messagesSent: {item.get('messagesSent')}")
                            print(f"  bytesSent: {item.get('bytesSent')}")
                            break
            
            # Check receiver metrics (should have messagesReceived > 0)
            if not receiver_metrics_found:
                response = metrics_table.query(
                    KeyConditionExpression='deviceId = :did',
                    ExpressionAttributeValues={':did': receiver_device},
                    Limit=5
                )
                if response.get('Items'):
                    for item in response['Items']:
                        if item.get('messagesReceived', 0) > 0:
                            receiver_metrics_found = True
                            print(f"\n✓ Receiver metrics found after {elapsed}s!")
                            print(f"  deviceId: {receiver_device}")
                            print(f"  messagesReceived: {item.get('messagesReceived')}")
                            print(f"  bytesReceived: {item.get('bytesReceived')}")
                            break
            
            if not sender_metrics_found or not receiver_metrics_found:
                print(f"  Waiting... ({elapsed}s)")
                print(f"    Sender metrics: {'✓' if sender_metrics_found else '...'}")
                print(f"    Receiver metrics: {'✓' if receiver_metrics_found else '...'}")
        
        # Assertions
        assert sender_metrics_found, (
            f"Sender device {sender_device} did not get messagesSent metrics."
        )
        
        assert receiver_metrics_found, (
            f"Receiver device {receiver_device} did not get messagesReceived metrics. "
            f"Check that Flink correctly aggregates 'received_message' events."
        )
        
        print(f"\n✓ Bidirectional messaging metrics working correctly!")
        print(f"  - Sender ({sender_device}) has messagesSent")
        print(f"  - Receiver ({receiver_device}) has messagesReceived")


if __name__ == '__main__':
    import pytest
    pytest.main([__file__, '-v', '-s'])
