# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - MQTT Publisher

Publishes MQTT messages to AWS IoT Core for IoT Device Anomaly Detection examples.
This demonstrates the proper customer-facing usage pattern where events flow
through the complete pipeline: IoT Core → processing → DynamoDB.

Uses the AWS IoT Device SDK v2 (awsiot/awscrt, Apache-2.0) with X.509 certificate
authentication over standard MQTT/TLS (port 8883) for IoT Core connectivity.

Usage:
    from utils.mqtt_publisher import MQTTPublisher
    
    publisher = MQTTPublisher(
        cert_path="/path/to/cert.pem",
        key_path="/path/to/key.pem",
        ca_path="/path/to/AmazonRootCA1.pem"
    )
    publisher.publish_messages("coolant-pump-line-01", num_messages=100)
"""

import os
import json
import time
import random
from datetime import datetime, timezone
from typing import Optional

import boto3
from awscrt import mqtt
from awsiot import mqtt_connection_builder


class MQTTPublisher:
    """
    Publishes MQTT messages to AWS IoT Core for IoT Device Anomaly Detection examples.
    
    This class provides methods to publish MQTT messages that flow through
    the IoT Device Anomaly Detection pipeline:
    
    1. Device publishes MQTT message to IoT Core
    2. Events are processed and aggregated into metrics
    3. Metrics are written to DynamoDB
    4. Analyzer detects violations
    
    The publisher handles IoT Core authentication via X.509 certificates
    over standard MQTT/TLS (port 8883), connection management, and provides
    various traffic patterns (normal, high-rate, large messages, etc.).
    
    Example:
        >>> publisher = MQTTPublisher(
        ...     cert_path="/path/to/cert.pem",
        ...     key_path="/path/to/key.pem",
        ...     ca_path="/path/to/AmazonRootCA1.pem"
        ... )
        >>> 
        >>> # Publish normal industrial device telemetry
        >>> publisher.publish_messages("coolant-pump-line-01", num_messages=50)
        >>> 
        >>> # Simulate high message rate (potential attack or malfunction)
        >>> publisher.publish_high_rate_traffic("conveyor-motor-A1", messages_per_second=100)
    """
    
    def __init__(
        self,
        cert_path: str,
        key_path: str,
        ca_path: str,
        endpoint: Optional[str] = None,
        region: str = 'us-west-2'
    ):
        """
        Initialize the MQTT publisher with certificate authentication.
        
        Args:
            cert_path: Path to device certificate PEM file.
            key_path: Path to private key PEM file.
            ca_path: Path to Amazon Root CA PEM file.
            endpoint: IoT Core ATS endpoint (auto-discovered if not provided).
            region: AWS region for IoT Core.
        """
        self.cert_path = cert_path
        self.key_path = key_path
        self.ca_path = ca_path
        self.region = os.environ.get('AWS_REGION', region)
        self.iot_client = boto3.client('iot', region_name=self.region)
        
        # Get IoT endpoint if not provided
        if endpoint is None:
            response = self.iot_client.describe_endpoint(endpointType='iot:Data-ATS')
            self.endpoint = response['endpointAddress']
        else:
            self.endpoint = endpoint
        
        print(f"MQTT Publisher initialized")
        print(f"  Region: {self.region}")
        print(f"  Endpoint: {self.endpoint}")
        print(f"  Certificate: {self.cert_path}")

    def _build_connection(self, client_id: str) -> mqtt.Connection:
        """
        Build an AWS IoT Device SDK v2 MQTT connection for AWS IoT Core.
        
        Uses standard MQTT over TLS (port 8883) with X.509 certificate
        authentication - the recommended approach for IoT devices. On networks
        that block outbound 8883, set IOT_MQTT_PORT=443 to use the same
        mutual-TLS authentication over port 443 with ALPN (enabled
        automatically by the SDK). The returned connection is not yet
        connected; call connect().result() to establish it.
        
        Args:
            client_id: Client identifier for the MQTT connection.
        
        Returns:
            An unconnected awscrt mqtt.Connection configured for mTLS.
        """
        return mqtt_connection_builder.mtls_from_path(
            endpoint=self.endpoint,
            cert_filepath=self.cert_path,
            pri_key_filepath=self.key_path,
            ca_filepath=self.ca_path,
            client_id=client_id,
            clean_session=False,
            keep_alive_secs=30,
            port=int(os.environ.get('IOT_MQTT_PORT', '8883')),
        )
    
    def publish_messages(
        self,
        device_id: str,
        num_messages: int = 10,
        topic_prefix: str = "industrial",
        message_size: int = 256,
        delay_ms: int = 100
    ) -> int:
        """
        Publish telemetry messages from an industrial device.
        
        This publishes MQTT messages with industrial telemetry data
        (temperature, pressure, flow rate, motor RPM) at regular intervals.
        
        Args:
            device_id: Device identifier (e.g., "coolant-pump-line-01").
            num_messages: Number of messages to publish.
            topic_prefix: MQTT topic prefix (default: "industrial").
            message_size: Approximate message payload size in bytes.
            delay_ms: Delay between messages in milliseconds.
        
        Returns:
            Number of messages published.
        
        Example:
            >>> publisher.publish_messages(
            ...     "temp-sensor-boiler-01",
            ...     num_messages=50,
            ...     topic_prefix="sensors/temperature"
            ... )
        """
        connection = self._build_connection(device_id)
        
        # Connect to IoT Core. connect().result() blocks until CONNACK or raises.
        print(f"\nConnecting device: {device_id}")
        connection.connect().result(timeout=10)
        print(f"  ✓ Connected")
        
        try:
            # Publish messages
            topic = f"{topic_prefix}/{device_id}/data"
            published = 0
            
            print(f"  Publishing {num_messages} messages to topic: {topic}")
            
            for i in range(num_messages):
                # Create industrial telemetry payload
                payload = {
                    "deviceId": device_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "sequence": i,
                    # Industrial telemetry fields
                    "temperature": 45.0 + random.uniform(-10, 15),      # Celsius
                    "pressure": 2.5 + random.uniform(-0.5, 1.0),        # Bar
                    "flowRate": 120.0 + random.uniform(-20, 30),        # L/min
                    "motorRpm": 1450 + random.randint(-50, 100),        # RPM
                    # Pad to reach desired message size
                    "padding": "x" * max(0, message_size - 250)
                }
                
                # Publish with QoS 1 and wait for the PUBACK before continuing.
                pub_future, _ = connection.publish(
                    topic=topic,
                    payload=json.dumps(payload),
                    qos=mqtt.QoS.AT_LEAST_ONCE
                )
                pub_future.result(timeout=15)
                published += 1
                
                # Progress indicator
                if (i + 1) % 10 == 0:
                    print(f"    Progress: {i + 1}/{num_messages}")
                
                # Delay between messages
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)
            
            print(f"  ✓ Published {published} messages")
            return published
            
        finally:
            # Disconnect
            print(f"  Disconnecting...")
            connection.disconnect().result(timeout=10)
            print(f"  ✓ Disconnected")

    def publish_high_rate_traffic(
        self,
        device_id: str,
        messages_per_second: int = 100,
        duration_seconds: int = 10,
        topic_prefix: str = "industrial"
    ) -> int:
        """
        Simulate high-rate traffic (potential attack or malfunction).
        
        This generates a burst of messages at a high rate, which should trigger
        message rate violations if the security profile threshold is exceeded.
        
        Args:
            device_id: Device identifier (e.g., "conveyor-motor-A1").
            messages_per_second: Target message rate.
            duration_seconds: How long to sustain the high rate.
            topic_prefix: MQTT topic prefix.
        
        Returns:
            Number of messages published.
        
        Example:
            >>> # Simulate malfunctioning motor sending excessive telemetry
            >>> publisher.publish_high_rate_traffic(
            ...     "mixer-motor-tank-02",
            ...     messages_per_second=200,
            ...     duration_seconds=30
            ... )
        """
        total_messages = messages_per_second * duration_seconds
        delay_ms = 1000.0 / messages_per_second
        
        print(f"\n⚠️  Simulating HIGH RATE traffic:")
        print(f"  Device: {device_id}")
        print(f"  Rate: {messages_per_second} msg/sec")
        print(f"  Duration: {duration_seconds} seconds")
        print(f"  Total: {total_messages} messages")
        
        return self.publish_messages(
            device_id=device_id,
            num_messages=total_messages,
            topic_prefix=topic_prefix,
            message_size=128,  # Smaller messages for higher throughput
            delay_ms=int(delay_ms)
        )
    
    def publish_to_device(
        self,
        sender_device_id: str,
        receiver_device_id: str,
        num_messages: int = 10,
        message_size: int = 256,
        delay_ms: int = 100
    ) -> int:
        """
        Publish commands from one device to another.
        
        This publishes to the topic pattern: devices/{receiver_device_id}/commands
        
        The IoT Rule extracts the destinationDeviceId from this topic pattern:
        - sender_device_id gets messagesSent/bytesSent incremented
        - receiver_device_id gets messagesReceived/bytesReceived incremented
        
        Args:
            sender_device_id: Device identifier of the sender (e.g., "plc-assembly-01").
            receiver_device_id: Device identifier of the receiver (e.g., "actuator-arm-01").
            num_messages: Number of messages to publish.
            message_size: Approximate message payload size in bytes.
            delay_ms: Delay between messages in milliseconds.
        
        Returns:
            Number of messages published.
        
        Example:
            >>> # PLC sends commands to actuator
            >>> publisher.publish_to_device(
            ...     sender_device_id="plc-assembly-01",
            ...     receiver_device_id="actuator-arm-01",
            ...     num_messages=50
            ... )
            >>> # plc-assembly-01 gets messagesSent incremented
            >>> # actuator-arm-01 gets messagesReceived incremented
        """
        connection = self._build_connection(sender_device_id)
        
        # Connect to IoT Core. connect().result() blocks until CONNACK or raises.
        print(f"\nConnecting sender device: {sender_device_id}")
        connection.connect().result(timeout=10)
        print(f"  ✓ Connected")
        
        try:
            # Publish to command topic pattern: devices/{receiver}/commands
            topic = f"devices/{receiver_device_id}/commands"
            published = 0
            
            print(f"  Publishing {num_messages} messages to: {topic}")
            print(f"  Sender: {sender_device_id} → Receiver: {receiver_device_id}")
            
            for i in range(num_messages):
                # Create command payload
                payload = {
                    "senderId": sender_device_id,
                    "receiverId": receiver_device_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "sequence": i,
                    "command": "update",
                    "data": {
                        "value": random.uniform(0, 100),
                        "unit": "percent"
                    },
                    # Pad to reach desired message size
                    "padding": "x" * max(0, message_size - 250)
                }
                
                # Publish with QoS 1 and wait for the PUBACK before continuing.
                pub_future, _ = connection.publish(
                    topic=topic,
                    payload=json.dumps(payload),
                    qos=mqtt.QoS.AT_LEAST_ONCE
                )
                pub_future.result(timeout=15)
                published += 1
                
                # Progress indicator
                if (i + 1) % 10 == 0:
                    print(f"    Progress: {i + 1}/{num_messages}")
                
                # Delay between messages
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)
            
            print(f"  ✓ Published {published} messages")
            print(f"    {sender_device_id} → messagesSent += {published}")
            print(f"    {receiver_device_id} → messagesReceived += {published}")
            return published
            
        finally:
            # Disconnect
            print(f"  Disconnecting...")
            connection.disconnect().result(timeout=10)
            print(f"  ✓ Disconnected")

    def publish_large_messages(
        self,
        device_id: str,
        num_messages: int = 10,
        message_size: int = 100000,  # 100 KB
        topic_prefix: str = "industrial"
    ) -> int:
        """
        Publish large messages (potential data exfiltration).
        
        This simulates a device sending large payloads, which should trigger
        bandwidth or message size violations.
        
        Args:
            device_id: Device identifier (e.g., "data-logger-plant-01").
            num_messages: Number of large messages to publish.
            message_size: Message payload size in bytes.
            topic_prefix: MQTT topic prefix.
        
        Returns:
            Number of messages published.
        
        Example:
            >>> # Simulate suspicious large data transfer from data logger
            >>> publisher.publish_large_messages(
            ...     "data-logger-plant-01",
            ...     num_messages=20,
            ...     message_size=200000  # 200 KB messages
            ... )
        """
        print(f"\n⚠️  Simulating LARGE MESSAGE traffic:")
        print(f"  Device: {device_id}")
        print(f"  Message size: {message_size / 1024:.1f} KB")
        print(f"  Count: {num_messages}")
        
        return self.publish_messages(
            device_id=device_id,
            num_messages=num_messages,
            topic_prefix=topic_prefix,
            message_size=message_size,
            delay_ms=1000  # 1 second between large messages
        )


    def publish_to_denied_topic(
        self,
        device_id: str,
        denied_topic: str,
        num_attempts: int = 5
    ) -> int:
        """
        Attempt to publish to a topic denied by policy.
        
        This method demonstrates the auth_failures metric. When a device attempts
        to publish to a topic that its policy explicitly denies, IoT Core:
        1. Records an authorization failure (auth_failures metric)
        2. Disconnects the client
        
        Since IoT Core disconnects the client after a policy denial, this method
        reconnects before each attempt to generate multiple auth failures.
        
        Note: The publish attempts are expected to fail due to policy denial.
        This is intentional behavior for demonstrating auth failure detection.
        
        Args:
            device_id: Device identifier (e.g., "sensor-restricted-01").
            denied_topic: Topic that the device's policy denies access to.
            num_attempts: Number of publish attempts to make.
        
        Returns:
            Number of attempts made (not successful publishes, since all should fail).
        
        Example:
            >>> # Device has policy that denies "restricted/secrets" topic
            >>> publisher.publish_to_denied_topic(
            ...     device_id="sensor-restricted-01",
            ...     denied_topic="restricted/secrets",
            ...     num_attempts=10
            ... )
            >>> # This triggers auth_failures metric increments
        """
        print(f"\n⚠️  Simulating POLICY DENIAL attempts:")
        print(f"  Device: {device_id}")
        print(f"  Denied topic: {denied_topic}")
        print(f"  Attempts: {num_attempts}")
        print(f"  Note: IoT Core disconnects client after each denial, so we reconnect")
        
        attempts_made = 0
        
        for attempt in range(num_attempts):
            # Reconnect each attempt: IoT Core disconnects after a policy denial.
            connection = self._build_connection(device_id)
            
            try:
                connection.connect().result(timeout=10)
                
                # Create payload
                payload = {
                    "deviceId": device_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "attempt": attempt + 1,
                    "message": "This message should be denied by policy"
                }
                
                # Attempt to publish - this should be rejected by policy and IoT Core
                # will disconnect us, so we don't await the PUBACK.
                connection.publish(
                    topic=denied_topic,
                    payload=json.dumps(payload),
                    qos=mqtt.QoS.AT_LEAST_ONCE
                )
                
                # Wait for disconnect (IoT Core disconnects after policy denial)
                time.sleep(1.0)
                
                attempts_made += 1
                print(f"    Attempt {attempt + 1}: Published to denied topic (will be rejected)")
                
            except Exception as e:
                print(f"    Attempt {attempt + 1}: {type(e).__name__}")
                attempts_made += 1
                
            finally:
                # Clean up (best effort - the connection may already be torn down)
                try:
                    connection.disconnect().result(timeout=5)
                except Exception:
                    pass
            
            # Small delay between attempts
            time.sleep(0.5)
        
        print(f"  ✓ Made {attempts_made} publish attempts to denied topic")
        print(f"    Each denial triggers an auth_failure and disconnection")
        return attempts_made

    def simulate_connection_cycle(
        self,
        device_id: str,
        num_cycles: int = 5,
        connect_duration_sec: int = 2,
        disconnect_duration_sec: int = 1
    ) -> int:
        """
        Simulate repeated connect/disconnect cycles.
        
        This simulates unstable connectivity or a connection storm attack,
        which should trigger connection attempt violations.
        
        Args:
            device_id: Device identifier (e.g., "temp-sensor-furnace-01").
            num_cycles: Number of connect/disconnect cycles.
            connect_duration_sec: How long to stay connected.
            disconnect_duration_sec: How long to stay disconnected.
        
        Returns:
            Number of cycles completed.
        
        Example:
            >>> # Simulate unstable temperature sensor connection
            >>> publisher.simulate_connection_cycle(
            ...     "temp-sensor-furnace-01",
            ...     num_cycles=20,
            ...     connect_duration_sec=1,
            ...     disconnect_duration_sec=2
            ... )
        """
        print(f"\n⚠️  Simulating CONNECTION CYCLES:")
        print(f"  Device: {device_id}")
        print(f"  Cycles: {num_cycles}")
        print(f"  Pattern: {connect_duration_sec}s connected, {disconnect_duration_sec}s disconnected")
        
        completed_cycles = 0
        
        for cycle in range(num_cycles):
            connection = self._build_connection(device_id)
            
            try:
                # Connect
                print(f"  Cycle {cycle + 1}/{num_cycles}: Connecting...")
                connection.connect().result(timeout=10)
                
                # Stay connected
                time.sleep(connect_duration_sec)
                
                # Disconnect
                print(f"  Cycle {cycle + 1}/{num_cycles}: Disconnecting...")
                connection.disconnect().result(timeout=10)
                
                completed_cycles += 1
                
                # Stay disconnected
                time.sleep(disconnect_duration_sec)
                
            except Exception as e:
                print(f"  ✗ Cycle {cycle + 1} failed: {e}")
                try:
                    connection.disconnect().result(timeout=5)
                except Exception:
                    pass
        
        print(f"  ✓ Completed {completed_cycles} connection cycles")
        return completed_cycles
