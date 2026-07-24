#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Example 05: Connection Pattern Monitoring

This example demonstrates how to monitor device connection patterns using the
`connection_attempts`, `disconnects`, and `disconnect_duration` metrics.

Industrial Use Case:
    In a factory with temperature sensors monitoring furnaces, connection
    stability is critical for safety. Frequent disconnects or connection
    storms can indicate:
    - Network infrastructure issues affecting sensor reliability
    - Brute force attacks attempting to compromise sensor credentials
    - Hardware failures causing sensors to repeatedly reconnect
    - Electromagnetic interference in industrial environments

Metrics covered:
    - connection_attempts: Number of connection attempts in the window
    - disconnects: Number of disconnect events

Prerequisites:
    - IoT Device Anomaly Detection stack deployed
    - AWS credentials configured

Usage:
    python examples/05_connection_monitoring.py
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
    """Demonstrate connection pattern monitoring for industrial sensors."""
    
    print("=" * 60)
    print("IoT Device Anomaly Detection - Connection Pattern Monitoring")
    print("=" * 60)
    
    # Initialize clients
    client = AnomalyDetectionClient()
    resources = IoTResourceManager()
    
    # Generate unique identifiers with industrial naming
    run_id = uuid.uuid4().hex[:6]
    profile_name = f"furnace-sensor-monitoring-{run_id}"
    stable_sensor = f"temp-sensor-furnace-{run_id}"
    unstable_sensor = f"temp-sensor-boiler-{run_id}"
    
    try:
        # =================================================================
        # Step 1: Create IoT Things with Certificates
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 1: Creating IoT Things with certificates")
        print("-" * 60)
        
        # Download Amazon Root CA for TLS connections
        ca_path = resources.download_root_ca()
        
        # Create stable sensor thing with certificate
        print(f"\nCreating stable sensor: {stable_sensor}")
        stable_thing_info = resources.create_thing_with_certificate(stable_sensor)
        
        # Create unstable sensor thing with certificate
        print(f"\nCreating unstable sensor: {unstable_sensor}")
        unstable_thing_info = resources.create_thing_with_certificate(unstable_sensor)
        
        # =================================================================
        # Step 2: Create Connection Monitoring Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 2: Creating connection monitoring profile")
        print("-" * 60)
        
        # Define behaviors for connection pattern monitoring
        # The "greater-than" operator triggers when value EXCEEDS threshold
        behaviors = [
            {
                # Alert if device makes more than 10 connection attempts per window
                # Could indicate brute force attack or credential stuffing
                "name": "excessive-connection-attempts",
                "metric": "connection_attempts",
                "operator": "greater-than",
                "threshold": 10
            },
            {
                # Alert if device disconnects more than 5 times per window
                # Could indicate network issues or device malfunction
                "name": "frequent-disconnects",
                "metric": "disconnects",
                "operator": "greater-than",
                "threshold": 5
            }
        ]
        
        client.create_profile(
            profile_name=profile_name,
            description="Monitor temperature sensor connection stability",
            behaviors=behaviors
        )
        
        print(f"✓ Profile created: {profile_name}")
        print(f"  Behaviors:")
        for b in behaviors:
            print(f"    - {b['name']}: {b['metric']} {b['operator']} {b['threshold']}")
        
        # =================================================================
        # Step 3: Attach Industrial Sensors to Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 3: Attaching temperature sensors to the profile")
        print("-" * 60)
        
        # Use the thing ARNs from create_thing_with_certificate()
        client.attach_target(profile_name, stable_thing_info['thingArn'])
        print(f"✓ Attached: {stable_sensor}")
        
        client.attach_target(profile_name, unstable_thing_info['thingArn'])
        print(f"✓ Attached: {unstable_sensor}")
        
        # =================================================================
        # Step 4: Simulate Stable Sensor (Normal Connection Pattern)
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 4: Simulating stable sensor (normal connection pattern)")
        print("-" * 60)
        
        # Initialize MQTT publisher for stable sensor with certificate auth
        stable_publisher = MQTTPublisher(
            cert_path=stable_thing_info['certPath'],
            key_path=stable_thing_info['keyPath'],
            ca_path=ca_path
        )
        
        print(f"\n  Scenario: Stable furnace temperature sensor")
        print(f"  Device: {stable_sensor}")
        print(f"  Pattern: Single connection, steady telemetry")
        print(f"  Connection attempts: 1 (well below threshold of 10)")
        
        # Publish normal traffic - single connection, steady messages
        stable_publisher.publish_messages(
            device_id=stable_sensor,
            num_messages=50,
            topic_prefix="sensors/temperature",
            message_size=256,
            delay_ms=100
        )
        
        # =================================================================
        # Step 5: Simulate Unstable Sensor (Connection Storm)
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 5: Simulating unstable sensor (connection storm)")
        print("-" * 60)
        
        # Initialize MQTT publisher for unstable sensor with certificate auth
        unstable_publisher = MQTTPublisher(
            cert_path=unstable_thing_info['certPath'],
            key_path=unstable_thing_info['keyPath'],
            ca_path=ca_path
        )
        
        print(f"\n  Scenario: Unstable boiler temperature sensor")
        print(f"  Device: {unstable_sensor}")
        print(f"  Pattern: Rapid connect/disconnect cycles")
        print(f"  Connection attempts: 15 cycles (EXCEEDS threshold of 10)")
        print(f"")
        print(f"  This simulates:")
        print(f"    - Network instability in industrial environment")
        print(f"    - Electromagnetic interference near boiler")
        print(f"    - Potential brute force attack on sensor credentials")
        
        # Simulate connection storm - rapid connect/disconnect cycles
        unstable_publisher.simulate_connection_cycle(
            device_id=unstable_sensor,
            num_cycles=15,  # Exceeds threshold of 10
            connect_duration_sec=1,
            disconnect_duration_sec=1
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
            device_ids=[unstable_sensor]
        )
        
        if not violations_ready:
            print("\n⚠️  Timeout waiting for violations")

        violations_response = client.get_device_violations(unstable_sensor)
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
            
            # Acknowledge the first violation
            first_violation = violations[0]
            violation_id = first_violation.get('violationId')
            if violation_id:
                print(f"\n  Acknowledging violation: {violation_id[:16]}...")
                client.acknowledge_violation(unstable_sensor, violation_id)
                print(f"  ✓ Violation acknowledged")
        else:
            print(f"  No violations found yet")
            print(f"  Note: Violations may still be processing")
        
        # Check that stable sensor has no violations
        print(f"\n✓ Violations for stable sensor ({stable_sensor}):")
        stable_violations_response = client.get_device_violations(stable_sensor)
        stable_violations = stable_violations_response.get('violations', [])
        
        if not stable_violations:
            print(f"  No violations (as expected - sensor is within thresholds)")
        else:
            print(f"  ⚠️ Unexpected violations found:")
            for v in stable_violations:
                print(f"    - {v.get('behaviorName')}: {v.get('status')}")
        
        # =================================================================
        # Step 7: Review Metrics That Triggered Violations
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 7: Reviewing metrics that triggered violations")
        print("-" * 60)
        
        # Stable sensor metrics
        print(f"\n📊 Stable sensor ({stable_sensor}):")
        metrics = client.get_device_metrics(stable_sensor, limit=3)
        metric_items = metrics.get('metrics', [])
        
        if metric_items:
            for m in metric_items[:2]:
                conn_attempts = m.get('connectionAttempts', 0)
                disconnects = m.get('disconnects', 0)
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    connection_attempts: {conn_attempts} ✓ (within threshold)")
                print(f"    disconnects: {disconnects} ✓")
        else:
            print(f"  No metrics found yet")
        
        # Unstable sensor metrics
        print(f"\n📊 Unstable sensor ({unstable_sensor}):")
        metrics = client.get_device_metrics(unstable_sensor, limit=3)
        metric_items = metrics.get('metrics', [])
        
        if metric_items:
            for m in metric_items[:2]:
                conn_attempts = m.get('connectionAttempts', 0)
                disconnects = m.get('disconnects', 0)
                conn_status = "⚠️ EXCEEDS THRESHOLD" if conn_attempts > 10 else "✓"
                disc_status = "⚠️ EXCEEDS THRESHOLD" if disconnects > 5 else "✓"
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    connection_attempts: {conn_attempts} {conn_status}")
                print(f"    disconnects: {disconnects} {disc_status}")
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
    print("  - Use 'connection_attempts' to detect brute force attacks")
    print("  - Use 'disconnects' to identify unstable devices")
    print("  - Connection storms can indicate network issues or attacks")
    print("  - The 'greater-than' operator triggers when value EXCEEDS threshold")
    print("  - The 'less-than' operator triggers when value DROPS BELOW threshold")
    print("  - Metrics use 5-minute sliding windows with 1-minute hop interval")
    print("  - Violations can be received via SNS topic or CloudWatch metrics")


if __name__ == "__main__":
    main()
