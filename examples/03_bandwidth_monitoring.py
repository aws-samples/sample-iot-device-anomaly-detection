#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Example 03: Bandwidth Monitoring

This example demonstrates how to monitor device data transfer using the
`bytes_sent`, `bytes_received`, and `max_message_size` metrics.

Industrial Use Case:
    Data loggers and PLCs in manufacturing plants transfer telemetry at
    predictable rates. A compromised device might suddenly exfiltrate large
    amounts of data, or receive unauthorized firmware updates. Bandwidth
    monitoring helps detect these anomalies.

Metrics covered:
    - bytes_sent: Total bytes transmitted by the device
    - bytes_received: Total bytes received by the device
    - max_message_size: Largest single message in the window

Prerequisites:
    - IoT Device Anomaly Detection stack deployed
    - AWS credentials configured

Usage:
    python examples/03_bandwidth_monitoring.py
"""

import sys
import uuid
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from utils.api_client import AnomalyDetectionClient, APIError
from utils.mqtt_publisher import MQTTPublisher
from utils.iot_resources import IoTResourceManager


def format_bytes(value: float) -> str:
    """Format byte value to human-readable string."""
    if value > 1024 * 1024:
        return f"{value / (1024 * 1024):.2f} MB"
    elif value > 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value:.0f} bytes"


def main():
    """Demonstrate bandwidth monitoring for industrial data loggers."""
    
    print("=" * 60)
    print("IoT Device Anomaly Detection - Bandwidth Monitoring")
    print("=" * 60)
    
    # Initialize clients
    client = AnomalyDetectionClient()
    resources = IoTResourceManager()
    
    # Generate unique identifiers with industrial naming
    run_id = uuid.uuid4().hex[:6]
    profile_name = f"data-logger-bandwidth-{run_id}"
    normal_device = f"data-logger-plant-01-{run_id}"
    exfil_device = f"data-logger-plant-02-{run_id}"
    
    try:
        # =================================================================
        # Step 1: Create IoT Things with Certificates
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 1: Creating IoT Things with certificates")
        print("-" * 60)
        
        # Download Amazon Root CA for TLS connections
        ca_path = resources.download_root_ca()
        
        # Create normal data logger thing with certificate
        print(f"\nCreating normal data logger: {normal_device}")
        normal_thing_info = resources.create_thing_with_certificate(normal_device)
        
        # Create exfiltration data logger thing with certificate
        print(f"\nCreating exfiltration data logger: {exfil_device}")
        exfil_thing_info = resources.create_thing_with_certificate(exfil_device)
        
        # =================================================================
        # Step 2: Create a Bandwidth Monitoring Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 2: Creating bandwidth monitoring profile")
        print("-" * 60)
        
        # Define behaviors for bandwidth monitoring
        # The "greater-than" operator triggers when value EXCEEDS threshold
        behaviors = [
            {
                # Alert if device sends more than 100KB per window
                # Could indicate data exfiltration
                "name": "excessive-bytes-sent",
                "metric": "bytes_sent",
                "operator": "greater-than",
                "threshold": 100000  # 100 KB
            },
            {
                # Alert if device receives more than 500KB per window
                # Could indicate unauthorized firmware download
                "name": "excessive-bytes-received",
                "metric": "bytes_received",
                "operator": "greater-than",
                "threshold": 500000  # 500 KB
            },
            {
                # Alert if any single message exceeds 64KB
                # Enforces protocol message size limits
                "name": "oversized-message",
                "metric": "max_message_size",
                "operator": "greater-than",
                "threshold": 65536  # 64 KB
            }
        ]
        
        client.create_profile(
            profile_name=profile_name,
            description="Monitor industrial data logger bandwidth and message sizes",
            behaviors=behaviors
        )
        
        print(f"✓ Profile created: {profile_name}")
        print(f"  Behaviors:")
        for b in behaviors:
            threshold_kb = b['threshold'] / 1024
            print(f"    - {b['name']}: {b['metric']} {b['operator']} {threshold_kb:.1f} KB")
        
        # =================================================================
        # Step 3: Attach Industrial Devices to the Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 3: Attaching industrial data loggers to the profile")
        print("-" * 60)
        
        # Use the thing ARNs from create_thing_with_certificate()
        client.attach_target(profile_name, normal_thing_info['thingArn'])
        print(f"✓ Attached: {normal_device}")
        
        client.attach_target(profile_name, exfil_thing_info['thingArn'])
        print(f"✓ Attached: {exfil_device}")
        
        # =================================================================
        # Step 4: Simulate Normal Data Logger Traffic
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 4: Simulating normal data logger traffic")
        print("-" * 60)
        
        # Initialize MQTT publisher for normal data logger with certificate auth
        normal_publisher = MQTTPublisher(
            cert_path=normal_thing_info['certPath'],
            key_path=normal_thing_info['keyPath'],
            ca_path=ca_path
        )
        
        print(f"\nDevice: {normal_device}")
        print(f"  Message size: ~256 bytes")
        print(f"  Total: 20 messages = ~5 KB (well below 100 KB threshold)")
        
        # Normal traffic - small messages, should NOT trigger violations
        normal_publisher.publish_messages(
            device_id=normal_device,
            num_messages=20,
            topic_prefix="industrial/data-loggers",
            message_size=256,
            delay_ms=200
        )
        
        # =================================================================
        # Step 5: Simulate Data Exfiltration (Large Messages)
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 5: Simulating data exfiltration attempt")
        print("-" * 60)
        
        # Initialize MQTT publisher for exfiltration data logger with certificate auth
        exfil_publisher = MQTTPublisher(
            cert_path=exfil_thing_info['certPath'],
            key_path=exfil_thing_info['keyPath'],
            ca_path=ca_path
        )
        
        print(f"\nDevice: {exfil_device}")
        print(f"  Message size: 100 KB each")
        print(f"  Total: 20 messages = 2 MB (EXCEEDS 100 KB threshold)")
        print(f"  This simulates a compromised data logger exfiltrating data")
        
        # Large messages - SHOULD trigger violations
        # Also exceeds max_message_size threshold of 64 KB
        exfil_publisher.publish_large_messages(
            device_id=exfil_device,
            num_messages=20,
            message_size=100000,  # 100 KB per message
            topic_prefix="industrial/data-loggers"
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
            device_ids=[exfil_device]
        )
        
        if not violations_ready:
            print("\n⚠️  Timeout waiting for violations")

        violations_response = client.get_device_violations(exfil_device)
        violations = violations_response.get('violations', [])
        if violations:
            print(f"\n✓ Found {len(violations)} violation(s):")
            for v in violations:
                print(f"\n  Violation ID: {v.get('violationId', 'N/A')[:16]}...")
                print(f"    Behavior: {v.get('behaviorName')}")
                print(f"    Metric: {v.get('metricName')}")
                print(f"    Value: {format_bytes(float(v.get('metricValue', 0)))}")
                print(f"    Threshold: {format_bytes(float(v.get('threshold', 0)))}")
                print(f"    Status: {v.get('status')}")
                print(f"    Detected: {v.get('violationStartTime', 'N/A')}")
            
            # Acknowledge the first violation to demonstrate the workflow
            first_violation = violations[0]
            violation_id = first_violation.get('violationId')
            if violation_id:
                print(f"\n  Acknowledging violation: {violation_id[:16]}...")
                client.acknowledge_violation(exfil_device, violation_id)
                print(f"  ✓ Violation acknowledged")
        else:
            print(f"  No violations found yet")
            print(f"  Note: Events may still be processing")
        
        # Verify normal data logger has no violations
        print(f"\n✓ Violations for normal data logger ({normal_device}):")
        normal_violations = client.get_device_violations(normal_device)
        if not normal_violations.get('violations'):
            print(f"  No violations (as expected - data logger is within thresholds)")
        else:
            print(f"  ⚠️ Unexpected violations found")
        
        # =================================================================
        # Step 7: Review Metrics That Triggered Violations
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 7: Reviewing metrics that triggered violations")
        print("-" * 60)
        
        # Check normal data logger metrics
        print(f"\n📊 Normal data logger ({normal_device}):")
        metrics = client.get_device_metrics(normal_device, limit=3)
        metric_items = metrics.get('metrics', [])
        
        if metric_items:
            for m in metric_items[:2]:
                bytes_sent_kb = m.get('bytesSent', 0) / 1024
                max_msg_kb = m.get('maxMessageSize', 0) / 1024
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    bytes_sent: {bytes_sent_kb:.1f} KB ✓ (within threshold)")
                print(f"    max_message_size: {max_msg_kb:.1f} KB ✓")
        else:
            print(f"  No metrics found yet")
        
        # Check exfiltration data logger metrics
        print(f"\n📊 Exfiltration data logger ({exfil_device}):")
        metrics = client.get_device_metrics(exfil_device, limit=3)
        metric_items = metrics.get('metrics', [])
        
        if metric_items:
            for m in metric_items[:2]:
                bytes_sent = m.get('bytesSent', 0)
                bytes_sent_mb = bytes_sent / (1024 * 1024)
                max_msg_kb = m.get('maxMessageSize', 0) / 1024
                
                sent_exceeds = "⚠️ EXCEEDS 100KB THRESHOLD" if bytes_sent > 100000 else ""
                msg_exceeds = "⚠️ EXCEEDS 64KB THRESHOLD" if m.get('maxMessageSize', 0) > 65536 else ""
                
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    bytes_sent: {bytes_sent_mb:.2f} MB {sent_exceeds}")
                print(f"    max_message_size: {max_msg_kb:.1f} KB {msg_exceeds}")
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
    print("  - Use 'bytes_sent' to detect data exfiltration attempts")
    print("  - Use 'bytes_received' to detect unauthorized downloads")
    print("  - Use 'max_message_size' to enforce protocol limits")
    print("  - Set thresholds based on expected data logger behavior")
    print("  - The 'greater-than' operator triggers when value EXCEEDS threshold")
    print("  - The 'less-than' operator triggers when value DROPS BELOW threshold")
    print("  - Metrics use 5-minute sliding windows with 1-minute hop interval")
    print("  - Violations can be received via SNS topic or CloudWatch metrics")


if __name__ == "__main__":
    main()
