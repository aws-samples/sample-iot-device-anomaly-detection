#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Example 02: Message Rate Monitoring

This example demonstrates how to monitor device message rates using the
`messages_sent` and `messages_received` metrics to detect anomalous behavior.

Industrial Use Case:
    Factory floor motors and conveyors send telemetry at predictable rates.
    A compromised or malfunctioning motor might suddenly flood the network
    with excessive messages, indicating a security breach or equipment failure.

Metrics covered:
    - messages_sent: Number of messages published by the device
    - messages_received: Number of messages received by the device

Prerequisites:
    - IoT Device Anomaly Detection stack deployed
    - AWS credentials configured

Usage:
    python examples/02_message_rate_monitoring.py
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
    """Demonstrate message rate monitoring for industrial motors."""
    
    print("=" * 60)
    print("IoT Device Anomaly Detection - Message Rate Monitoring")
    print("=" * 60)
    
    # Initialize clients
    client = AnomalyDetectionClient()
    resources = IoTResourceManager()
    
    # Generate unique identifiers with industrial naming
    run_id = uuid.uuid4().hex[:6]
    profile_name = f"motor-rate-monitoring-{run_id}"
    normal_device = f"conveyor-motor-A1-{run_id}"
    anomalous_device = f"mixer-motor-tank-02-{run_id}"
    
    try:
        # =================================================================
        # Step 1: Create IoT Things with Certificates
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 1: Creating IoT Things with certificates")
        print("-" * 60)
        
        # Download Amazon Root CA for TLS connections
        ca_path = resources.download_root_ca()
        
        # Create normal motor thing with certificate
        print(f"\nCreating normal motor: {normal_device}")
        normal_thing_info = resources.create_thing_with_certificate(normal_device)
        
        # Create anomalous motor thing with certificate
        print(f"\nCreating anomalous motor: {anomalous_device}")
        anomalous_thing_info = resources.create_thing_with_certificate(anomalous_device)
        
        # =================================================================
        # Step 2: Create a Message Rate Monitoring Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 2: Creating message rate monitoring profile")
        print("-" * 60)
        
        # Define behaviors for message rate monitoring
        # The "greater-than" operator triggers when value EXCEEDS threshold
        behaviors = [
            {
                "name": "excessive-messages-sent",
                "metric": "messages_sent",
                "operator": "greater-than",
                "threshold": 500
            },
            {
                "name": "excessive-messages-received",
                "metric": "messages_received",
                "operator": "greater-than",
                "threshold": 200
            }
        ]
        
        client.create_profile(
            profile_name=profile_name,
            description="Monitor industrial motor message rates for anomalies",
            behaviors=behaviors
        )
        
        print(f"✓ Profile created: {profile_name}")
        print(f"  Behaviors:")
        for b in behaviors:
            print(f"    - {b['name']}: {b['metric']} {b['operator']} {b['threshold']}")
        
        # =================================================================
        # Step 3: Attach Industrial Devices to the Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 3: Attaching industrial devices to the profile")
        print("-" * 60)
        
        # Use the thing ARNs from create_thing_with_certificate()
        client.attach_target(profile_name, normal_thing_info['thingArn'])
        print(f"✓ Attached: {normal_device}")
        
        client.attach_target(profile_name, anomalous_thing_info['thingArn'])
        print(f"✓ Attached: {anomalous_device}")
        
        # =================================================================
        # Step 4: Simulate Normal Motor Traffic
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 4: Simulating normal conveyor motor traffic")
        print("-" * 60)
        
        # Initialize MQTT publisher for normal motor with certificate auth
        normal_publisher = MQTTPublisher(
            cert_path=normal_thing_info['certPath'],
            key_path=normal_thing_info['keyPath'],
            ca_path=ca_path
        )
        
        print(f"\nDevice: {normal_device}")
        print(f"  Sending ~50 messages (well below threshold of 500)")
        
        # Normal traffic - 50 messages, should NOT trigger violations
        normal_publisher.publish_messages(
            device_id=normal_device,
            num_messages=50,
            topic_prefix="industrial/motors",
            message_size=256,
            delay_ms=100
        )
        
        # =================================================================
        # Step 5: Simulate Anomalous Motor Traffic (High Rate)
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 5: Simulating anomalous mixer motor (high message rate)")
        print("-" * 60)
        
        # Initialize MQTT publisher for anomalous motor with certificate auth
        anomalous_publisher = MQTTPublisher(
            cert_path=anomalous_thing_info['certPath'],
            key_path=anomalous_thing_info['keyPath'],
            ca_path=ca_path
        )
        
        print(f"\nDevice: {anomalous_device}")
        print(f"  Sending 1000 messages (EXCEEDS threshold of 500)")
        print(f"  This simulates a malfunctioning or compromised motor")
        
        # High-rate traffic - 1000 messages, SHOULD trigger violations
        anomalous_publisher.publish_high_rate_traffic(
            device_id=anomalous_device,
            messages_per_second=100,
            duration_seconds=10,
            topic_prefix="industrial/motors"
        )
        
        # =================================================================
        # Step 6: List and Acknowledge Violations
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 6: Listing and acknowledging violations")
        print("-" * 60)
        
        # Note: In production, you can also receive violation notifications by:
        # - Subscribing to the SNS topic for real-time alerts
        # - Setting up CloudWatch alarms on violation metrics
        # This example uses polling for demonstration purposes.
        
        # Poll for violations until they appear or timeout
        print(f"\n🚨 Waiting for violations...")
        violations_ready = client.wait_for_violations(
            device_ids=[anomalous_device]
        )
        
        if not violations_ready:
            print("\n⚠️  Timeout waiting for violations")

        violations_response = client.get_device_violations(anomalous_device)
        violations = violations_response.get('violations', [])
        if violations:
            print(f"\n✓ Found {len(violations)} violation(s):")
            for v in violations:
                print(f"\n  Violation ID: {v.get('violationId', 'N/A')[:16]}...")
                print(f"    Behavior: {v.get('behaviorName')}")
                print(f"    Metric: {v.get('metricName')}")
                print(f"    Value: {v.get('metricValue')}")
                print(f"    Threshold: {v.get('threshold')}")
                print(f"    Status: {v.get('status')}")
                print(f"    Detected: {v.get('violationStartTime', 'N/A')}")
            
            # Acknowledge the first violation to demonstrate the workflow
            first_violation = violations[0]
            violation_id = first_violation.get('violationId')
            if violation_id:
                print(f"\n  Acknowledging violation: {violation_id[:16]}...")
                client.acknowledge_violation(anomalous_device, violation_id)
                print(f"  ✓ Violation acknowledged")
        else:
            print(f"  No violations found yet")
            print(f"  Note: Events may still be processing")
        
        # Verify normal motor has no violations
        print(f"\n✓ Violations for normal motor ({normal_device}):")
        normal_violations = client.get_device_violations(normal_device)
        if not normal_violations.get('violations'):
            print(f"  No violations (as expected - motor is within thresholds)")
        else:
            print(f"  ⚠️ Violations found")
        
        # =================================================================
        # Step 7: Review Metrics That Triggered Violations
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 7: Reviewing metrics that triggered violations")
        print("-" * 60)
        
        # Check normal motor metrics
        print(f"\n📊 Normal motor ({normal_device}):")
        metrics = client.get_device_metrics(normal_device, limit=3)
        metric_items = metrics.get('metrics', [])
        
        if metric_items:
            for m in metric_items:
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    messages_sent: {m.get('messagesSent')} ✓ (within threshold)")
        else:
            print(f"  No metrics found yet")
        
        # Check anomalous motor metrics
        print(f"\n📊 Anomalous motor ({anomalous_device}):")
        metrics = client.get_device_metrics(anomalous_device, limit=3)
        metric_items = metrics.get('metrics', [])
        
        if metric_items:
            for m in metric_items:
                msg_sent = m.get('messagesSent', 0)
                exceeds = "⚠️ EXCEEDS THRESHOLD" if msg_sent > 500 else ""
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    messages_sent: {msg_sent} {exceeds}")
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
    print("  - Use 'messages_sent' to detect motors sending excessive traffic")
    print("  - Use 'messages_received' to detect motors being targeted")
    print("  - Set thresholds based on normal motor behavior patterns")
    print("  - The 'greater-than' operator triggers when value EXCEEDS threshold")
    print("  - The 'less-than' operator triggers when value DROPS BELOW threshold")
    print("  - Metrics use 5-minute sliding windows with 1-minute hop interval")
    print("  - Violations can be received via SNS topic or CloudWatch metrics")


if __name__ == "__main__":
    main()
