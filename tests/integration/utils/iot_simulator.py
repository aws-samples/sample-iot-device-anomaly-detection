# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Simulator for E2E Tests

Simulates IoT devices publishing MQTT messages to AWS IoT Core.
"""
import os
import json
import time
import random
import threading
import boto3
from datetime import datetime, timezone
from awscrt import io, mqtt, auth
from awsiot import mqtt_connection_builder


class IoTDeviceSimulator:
    """
    Simulates IoT devices publishing MQTT messages to AWS IoT Core.
    
    Handles IoT Core authentication, connection management, and provides
    methods to publish messages and wait for Flink to process them.
    """
    
    def __init__(self, region: str = 'us-west-2', endpoint: str = None):
        """Initialize the IoT device simulator."""
        self.region = os.environ.get('AWS_REGION', region)
        self.iot_client = boto3.client('iot', region_name=self.region)
        
        if endpoint is None:
            response = self.iot_client.describe_endpoint(endpointType='iot:Data-ATS')
            self.endpoint = response['endpointAddress']
        else:
            self.endpoint = endpoint
        
        print(f"IoT Simulator initialized")
        print(f"  Region: {self.region}")
        print(f"  Endpoint: {self.endpoint}")
    
    def _create_mqtt_connection(self, device_id: str) -> mqtt.Connection:
        """Create an MQTT connection for a simulated device."""
        event_loop_group = io.EventLoopGroup(1)
        host_resolver = io.DefaultHostResolver(event_loop_group)
        client_bootstrap = io.ClientBootstrap(event_loop_group, host_resolver)
        
        credentials_provider = auth.AwsCredentialsProvider.new_default_chain(client_bootstrap)
        
        mqtt_connection = mqtt_connection_builder.websockets_with_default_aws_signing(
            endpoint=self.endpoint,
            client_bootstrap=client_bootstrap,
            region=self.region,
            credentials_provider=credentials_provider,
            client_id=device_id,
            clean_session=False,
            keep_alive_secs=30
        )
        
        return mqtt_connection
    
    def publish_messages(
        self,
        device_id: str,
        num_messages: int = 10,
        topic_prefix: str = "devices",
        message_size: int = 256,
        delay_ms: int = 100
    ) -> int:
        """Publish a series of MQTT messages from a simulated device."""
        mqtt_connection = self._create_mqtt_connection(device_id)
        
        try:
            print(f"\nConnecting device: {device_id}")
            connect_future = mqtt_connection.connect()
            connect_future.result()
            print(f"  ✓ Connected")
            
            topic = f"{topic_prefix}/{device_id}/data"
            published = 0
            
            print(f"  Publishing {num_messages} messages to topic: {topic}")
            
            pending = []
            for i in range(num_messages):
                payload = {
                    "deviceId": device_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "sequence": i,
                    "temperature": 20.0 + random.uniform(-5, 5),
                    "humidity": 50.0 + random.uniform(-10, 10),
                    "pressure": 1013.25 + random.uniform(-5, 5),
                    "padding": "x" * max(0, message_size - 200)
                }
                
                # QoS 1: keep the PUBACK future. Without awaiting it, an in-flight
                # publish can be dropped when the connection closes right after the
                # loop - the message gets counted as "sent" but is never routed,
                # which intermittently zeroed out send-side metrics under load.
                pub_future, _ = mqtt_connection.publish(
                    topic=topic,
                    payload=json.dumps(payload),
                    qos=mqtt.QoS.AT_LEAST_ONCE
                )
                pending.append(pub_future)
                
                if (i + 1) % 10 == 0:
                    print(f"    Progress: {i + 1}/{num_messages}")
                
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)
            
            # Block until every QoS-1 PUBACK is received so no message is lost on
            # disconnect. A missing PUBACK raises here (clear, immediate failure)
            # instead of silently passing the count and failing later on absent metrics.
            for f in pending:
                f.result(timeout=15)
                published += 1
            
            print(f"  ✓ Published {published} messages (all PUBACKs received)")
            return published
            
        finally:
            print(f"  Disconnecting...")
            disconnect_future = mqtt_connection.disconnect()
            disconnect_future.result()
            print(f"  ✓ Disconnected")
    
    def wait_for_metrics(
        self,
        device_id: str,
        timeout_seconds: int = 360,
        poll_interval: int = 15
    ) -> bool:
        """
        Wait for Flink to process events and write metrics to DynamoDB.
        """
        dynamodb = boto3.resource('dynamodb', region_name=self.region)
        metrics_table = dynamodb.Table('iot-device-anomaly-detection-metrics')
        
        print(f"\nWaiting for Flink to process events...")
        print(f"  Device: {device_id}")
        print(f"  Timeout: {timeout_seconds}s ({timeout_seconds // 60} minutes)")
        print(f"  Note: Flink uses 5-minute windows, first results take ~5.5 minutes")
        
        elapsed = 0
        while elapsed < timeout_seconds:
            time.sleep(poll_interval)
            elapsed += poll_interval
            
            response = metrics_table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id},
                Limit=1
            )
            
            if response.get('Items'):
                print(f"  ✓ Metrics found after {elapsed} seconds!")
                return True
            else:
                print(f"    No metrics yet ({elapsed}s elapsed)...")
        
        print(f"  ✗ Timeout: No metrics found after {timeout_seconds} seconds")
        return False
