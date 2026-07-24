#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Example 04: Received Messages Monitoring

This example demonstrates how IoT Device Anomaly Detection tracks messages received by
devices using the `messages_received` metric and the destination device topic
pattern `devices/{destinationDeviceId}/commands`.

Industrial Use Case:
    In a factory assembly line, PLCs (Programmable Logic Controllers) send
    commands to actuators. Monitoring received messages helps detect:
    - Unauthorized command injection to actuators
    - Compromised PLCs flooding actuators with commands
    - Asymmetric traffic patterns indicating anomalies

MQTT Topic Pattern for Destination Tracking:
    devices/{destinationDeviceId}/commands
    
When plc-assembly-01 publishes to "devices/actuator-arm-01/commands":
    - plc-assembly-01 gets messagesSent/bytesSent incremented
    - actuator-arm-01 gets messagesReceived/bytesReceived incremented

This enables monitoring of device-to-device communication where the sender
and receiver are tracked separately.

Metrics covered:
    - messages_sent: Number of messages published by the device
    - messages_received: Number of messages received by the device (via topic pattern)
    - bytes_sent: Total bytes transmitted by the device
    - bytes_received: Total bytes received by the device (via topic pattern)

Prerequisites:
    - IoT Device Anomaly Detection stack deployed
    - AWS credentials configured

Usage:
    python examples/04_received_messages_monitoring.py
"""

import sys
import uuid
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from utils.api_client import AnomalyDetectionClient, APIError
from utils.mqtt_publisher import MQTTPublisher
from utils.iot_resources import IoTResourceManager


def main():
    """Demonstrate received messages monitoring for industrial devices."""
    
    print("=" * 60)
    print("IoT Device Anomaly Detection - Received Messages Monitoring")
    print("=" * 60)
    
    # Initialize clients
    client = AnomalyDetectionClient()
    resources = IoTResourceManager()
    
    # Generate unique identifiers with industrial naming
    run_id = uuid.uuid4().hex[:6]
    profile_name = f"assembly-line-monitoring-{run_id}"
    plc_device = f"plc-assembly-{run_id}"
    actuator_device = f"actuator-arm-{run_id}"
    
    try:
        # =================================================================
        # Step 1: Create IoT Things with Certificates
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 1: Creating IoT Things with certificates")
        print("-" * 60)
        
        # Download Amazon Root CA for TLS connections
        ca_path = resources.download_root_ca()
        
        # Device-to-device policy: in addition to the device's own topics,
        # each device is explicitly granted publish access to its peer's
        # command topic (devices/<peer>/commands) - the exact topic used in
        # Steps 5 and 6 below. The peer topic is named literally rather than
        # with a wildcard.
        def device_to_device_policy(peer_device: str) -> dict:
            return {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["iot:Connect"],
                        "Resource": "arn:aws:iot:*:*:client/${iot:Connection.Thing.ThingName}"
                    },
                    {
                        "Effect": "Allow",
                        "Action": ["iot:Publish", "iot:Receive"],
                        "Resource": [
                            "arn:aws:iot:*:*:topic/*/${iot:Connection.Thing.ThingName}/*",
                            f"arn:aws:iot:*:*:topic/devices/{peer_device}/commands"
                        ]
                    }
                ]
            }
        
        # Create PLC thing with certificate (sender)
        print(f"\nCreating PLC (sender): {plc_device}")
        plc_thing_info = resources.create_thing_with_certificate(
            plc_device, policy_document=device_to_device_policy(actuator_device))
        
        # Create Actuator thing with certificate (receiver)
        print(f"\nCreating Actuator (receiver): {actuator_device}")
        actuator_thing_info = resources.create_thing_with_certificate(
            actuator_device, policy_document=device_to_device_policy(plc_device))
        
        # =================================================================
        # Step 2: Explain the Topic Pattern
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 2: Understanding the MQTT topic pattern")
        print("-" * 60)
        
        print(f"""
  IoT Device Anomaly Detection extracts the destination device from MQTT topics.
  
  Topic pattern: devices/{{destinationDeviceId}}/commands
  
  Example:
    - PLC publishes to: devices/{actuator_device}/commands
    - PLC gets: messagesSent += 1, bytesSent += msgSize
    - Actuator gets: messagesReceived += 1, bytesReceived += msgSize
  
  This enables monitoring of:
    - Command-and-control traffic between PLCs and actuators
    - Device-to-device communication patterns
    - Asymmetric traffic (devices receiving more than they send)
    - Potential command injection attacks
        """)
        
        # =================================================================
        # Step 3: Create Received Messages Monitoring Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 3: Creating received messages monitoring profile")
        print("-" * 60)
        
        # Define behaviors for monitoring received messages
        # The "greater-than" operator triggers when value EXCEEDS threshold
        behaviors = [
            {
                # Monitor outbound commands from PLC
                "name": "excessive-commands-sent",
                "metric": "messages_sent",
                "operator": "greater-than",
                "threshold": 500
            },
            {
                # Monitor inbound commands to actuator - detect:
                # - Unauthorized command injection
                # - Compromised PLCs flooding actuators
                "name": "excessive-commands-received",
                "metric": "messages_received",
                "operator": "greater-than",
                "threshold": 500
            },
            {
                # Monitor bytes received - detect large payloads
                "name": "excessive-bytes-received",
                "metric": "bytes_received",
                "operator": "greater-than",
                "threshold": 100000  # 100 KB
            }
        ]
        
        client.create_profile(
            profile_name=profile_name,
            description="Monitor PLC-actuator communication with received messages tracking",
            behaviors=behaviors
        )
        
        print(f"✓ Profile created: {profile_name}")
        print(f"  Behaviors:")
        for b in behaviors:
            print(f"    - {b['name']}: {b['metric']} {b['operator']} {b['threshold']}")
        
        # =================================================================
        # Step 4: Attach Industrial Devices to Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 4: Attaching industrial devices to the profile")
        print("-" * 60)
        
        # Use the thing ARNs from create_thing_with_certificate()
        client.attach_target(profile_name, plc_thing_info['thingArn'])
        print(f"✓ Attached PLC: {plc_device}")
        
        client.attach_target(profile_name, actuator_thing_info['thingArn'])
        print(f"✓ Attached Actuator: {actuator_device}")
        
        # =================================================================
        # Step 5: Simulate PLC → Actuator Commands (High Volume)
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 5: Simulating PLC → Actuator commands (high volume)")
        print("-" * 60)
        
        # Initialize MQTT publisher for PLC with certificate auth
        plc_publisher = MQTTPublisher(
            cert_path=plc_thing_info['certPath'],
            key_path=plc_thing_info['keyPath'],
            ca_path=ca_path
        )
        
        print(f"\n  Scenario: PLC sends excessive commands to Actuator")
        print(f"  PLC (sender):      {plc_device}")
        print(f"  Actuator (receiver): {actuator_device}")
        print(f"  Topic:    devices/{actuator_device}/commands")
        print(f"")
        print(f"  Sending 1000 commands (EXCEEDS threshold of 500)")
        print(f"  This simulates a malfunctioning or compromised PLC")
        print(f"  Note: Sending 1000 ensures 500+ land in a single 5-minute window")
        print(f"")
        print(f"  Expected metrics:")
        print(f"    - PLC: messagesSent > 500 (EXCEEDS threshold)")
        print(f"    - Actuator: messagesReceived > 500 (EXCEEDS threshold)")
        
        # PLC sends excessive commands to actuator - should trigger violations
        # Send 1000 messages to ensure 500+ land in a single 5-minute window
        plc_publisher.publish_to_device(
            sender_device_id=plc_device,
            receiver_device_id=actuator_device,
            num_messages=1000,
            message_size=256,
            delay_ms=10
        )
        
        # =================================================================
        # Step 6: Simulate Actuator → PLC Status Updates (Normal)
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 6: Simulating Actuator → PLC status updates (normal)")
        print("-" * 60)
        
        # Initialize MQTT publisher for Actuator with certificate auth
        actuator_publisher = MQTTPublisher(
            cert_path=actuator_thing_info['certPath'],
            key_path=actuator_thing_info['keyPath'],
            ca_path=ca_path
        )
        
        print(f"\n  Scenario: Actuator sends status updates back to PLC")
        print(f"  Actuator (sender): {actuator_device}")
        print(f"  PLC (receiver):    {plc_device}")
        print(f"  Topic:    devices/{plc_device}/commands")
        print(f"")
        print(f"  Sending 50 status updates (within threshold)")
        print(f"")
        print(f"  Expected metrics:")
        print(f"    - Actuator: messagesSent = 50 (within threshold)")
        print(f"    - PLC: messagesReceived = 50 (within threshold)")
        
        # Actuator sends normal status updates back to PLC
        actuator_publisher.publish_to_device(
            sender_device_id=actuator_device,
            receiver_device_id=plc_device,
            num_messages=50,
            message_size=128,
            delay_ms=100
        )
        
        # =================================================================
        # Step 7: List and Acknowledge Violations
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 7: Listing and acknowledging violations")
        print("-" * 60)
        
        # Note: In production, you can also receive violation notifications by:
        # - Subscribing to the SNS topic for real-time alerts
        # - Setting up CloudWatch alarms on violation metrics
        # This example uses polling for demonstration purposes.
        
        # Poll for violations until they appear or timeout
        print(f"\n🚨 Waiting for violations...")
        violations_ready = client.wait_for_violations(
            device_ids=[plc_device, actuator_device]
        )
        
        if not violations_ready:
            print("\n⚠️  Timeout waiting for violations")
        
        # Check violations for PLC (excessive messages sent)
        print(f"\n🚨 Violations for PLC ({plc_device}):")
        plc_violations_response = client.get_device_violations(plc_device)
        plc_violations = plc_violations_response.get('violations', [])
        
        if plc_violations:
            print(f"✓ Found {len(plc_violations)} violation(s):")
            for v in plc_violations:
                print(f"\n  Violation ID: {v.get('violationId', 'N/A')[:16]}...")
                print(f"    Behavior: {v.get('behaviorName')}")
                print(f"    Metric: {v.get('metricName')}")
                print(f"    Value: {v.get('metricValue')}")
                print(f"    Threshold: {v.get('threshold')}")
                print(f"    Status: {v.get('status')}")
            
            # Acknowledge the first PLC violation
            first_violation = plc_violations[0]
            violation_id = first_violation.get('violationId')
            if violation_id:
                print(f"\n  Acknowledging violation: {violation_id[:16]}...")
                client.acknowledge_violation(plc_device, violation_id)
                print(f"  ✓ Violation acknowledged")
        else:
            print(f"  No violations found yet")
        
        # Check violations for Actuator (excessive messages received)
        print(f"\n🚨 Violations for Actuator ({actuator_device}):")
        actuator_violations_response = client.get_device_violations(actuator_device)
        actuator_violations = actuator_violations_response.get('violations', [])
        
        if actuator_violations:
            print(f"✓ Found {len(actuator_violations)} violation(s):")
            for v in actuator_violations:
                print(f"\n  Violation ID: {v.get('violationId', 'N/A')[:16]}...")
                print(f"    Behavior: {v.get('behaviorName')}")
                print(f"    Metric: {v.get('metricName')}")
                print(f"    Value: {v.get('metricValue')}")
                print(f"    Threshold: {v.get('threshold')}")
                print(f"    Status: {v.get('status')}")
            
            # Acknowledge the first Actuator violation
            first_violation = actuator_violations[0]
            violation_id = first_violation.get('violationId')
            if violation_id:
                print(f"\n  Acknowledging violation: {violation_id[:16]}...")
                client.acknowledge_violation(actuator_device, violation_id)
                print(f"  ✓ Violation acknowledged")
        else:
            print(f"  No violations found yet")
        
        # =================================================================
        # Step 8: Review Metrics That Triggered Violations
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 8: Reviewing metrics that triggered violations")
        print("-" * 60)
        
        # PLC metrics (sender of excessive commands, receiver of status updates)
        print(f"\n📊 PLC ({plc_device}):")
        print(f"   Role: Sender of commands, Receiver of status updates")
        metrics = client.get_device_metrics(plc_device, limit=3)
        metric_items = metrics.get('metrics', [])
        
        if metric_items:
            for m in metric_items[:2]:
                msg_sent = m.get('messagesSent', 0)
                msg_recv = m.get('messagesReceived', 0)
                sent_status = "⚠️ EXCEEDS THRESHOLD" if msg_sent > 500 else "✓"
                recv_status = "⚠️ EXCEEDS THRESHOLD" if msg_recv > 500 else "✓"
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    messagesSent:     {msg_sent} {sent_status}")
                print(f"    messagesReceived: {msg_recv} {recv_status}")
                print(f"    bytesSent:        {m.get('bytesSent', 0)}")
                print(f"    bytesReceived:    {m.get('bytesReceived', 0)}")
        else:
            print(f"  No metrics found yet")
        
        # Actuator metrics (receiver of excessive commands, sender of status updates)
        print(f"\n📊 Actuator ({actuator_device}):")
        print(f"   Role: Receiver of commands, Sender of status updates")
        metrics = client.get_device_metrics(actuator_device, limit=3)
        metric_items = metrics.get('metrics', [])
        
        if metric_items:
            for m in metric_items[:2]:
                msg_sent = m.get('messagesSent', 0)
                msg_recv = m.get('messagesReceived', 0)
                sent_status = "⚠️ EXCEEDS THRESHOLD" if msg_sent > 500 else "✓"
                recv_status = "⚠️ EXCEEDS THRESHOLD" if msg_recv > 500 else "✓"
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    messagesSent:     {msg_sent} {sent_status}")
                print(f"    messagesReceived: {msg_recv} {recv_status}")
                print(f"    bytesSent:        {m.get('bytesSent', 0)}")
                print(f"    bytesReceived:    {m.get('bytesReceived', 0)}")
        else:
            print(f"  No metrics found yet")
        
    except APIError as e:
        print(f"\n✗ API Error: {e}")
        raise
    except Exception as e:
        print(f"\n✗ Error: {e}")
        raise
    
    finally:
        # =================================================================
        # Cleanup
        # =================================================================
        print("\n" + "-" * 60)
        print("Cleanup: Removing example resources")
        print("-" * 60)
        
        # Delete profile (also detaches targets automatically)
        try:
            client.delete_profile(profile_name)
            print(f"  ✓ Deleted profile: {profile_name}")
        except APIError as e:
            print(f"  ⚠️ Could not delete profile: {e}")
        
        # Clean up IoT resources (things, certificates, policies, temp files)
        resources.cleanup()
        
        # Metrics expire automatically via TTL (24 hours)
        print(f"  Metrics will expire automatically (TTL: 24 hours)")
    
    print("\n" + "=" * 60)
    print("Example completed!")
    print("=" * 60)
    print("\n📚 Key takeaways:")
    print("  - Topic pattern: devices/{destinationDeviceId}/commands")
    print("  - Sender gets: messagesSent, bytesSent incremented")
    print("  - Receiver gets: messagesReceived, bytesReceived incremented")
    print("  - Use 'messages_received' to detect command injection attacks")
    print("  - Monitor both directions to detect asymmetric traffic anomalies")
    print("  - The 'greater-than' operator triggers when value EXCEEDS threshold")
    print("  - The 'less-than' operator triggers when value DROPS BELOW threshold")
    print("  - Metrics use 5-minute sliding windows with 1-minute hop interval")
    print("  - Violations can be received via SNS topic or CloudWatch metrics")


if __name__ == "__main__":
    main()
