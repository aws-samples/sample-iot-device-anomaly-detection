#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Example 06: Authentication Failure Detection

Demonstrates monitoring authentication failures using the `auth_failures` metric.
Authentication failure monitoring is critical for detecting policy violations
and potential attacks on device credentials.

The auth_failures metric tracks policy denials - when a device attempts to
publish to a topic that its IoT policy explicitly denies. When this happens,
IoT Core records the failure and disconnects the client.

Industrial Use Case:
    A chemical plant monitors pressure sensors and valve controllers for
    authentication failures. Even a few failures could indicate an attack
    on critical safety systems or a misconfigured device policy.

Prerequisites:
    - IoT Device Anomaly Detection stack deployed
    - AWS credentials configured

Usage:
    python examples/06_auth_failure_detection.py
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
    """Demonstrate authentication failure detection for industrial sensors."""
    
    print("=" * 60)
    print("IoT Device Anomaly Detection - Authentication Failure Detection")
    print("=" * 60)
    
    # Initialize clients
    client = AnomalyDetectionClient()
    resources = IoTResourceManager()
    
    # Industrial device naming: pressure sensors in a tank farm
    run_id = uuid.uuid4().hex[:6]
    profile_name = f"auth-monitor-tankfarm-{run_id}"
    device_id = f"pressure-sensor-tank-{run_id}"
    
    # Define allowed and denied topics for the restricted policy
    allowed_topic = f"sensors/pressure/{device_id}/data"
    denied_topic = f"admin/commands/{device_id}"
    
    try:
        # =================================================================
        # Step 1: Create IoT Thing with Restricted Policy
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 1: Creating IoT Thing with restricted policy")
        print("-" * 60)
        
        # Download Amazon Root CA for TLS connections
        ca_path = resources.download_root_ca()
        
        # Create the IoT Thing
        thing_arn = resources.create_thing(device_id)
        
        # Create certificate for the device
        cert_info = resources.create_certificate()
        
        # Create a restricted policy that:
        # - Allows publishing to the sensor data topic
        # - Explicitly DENIES publishing to the admin commands topic
        policy_name = f"{device_id}-restricted-policy"
        resources.create_restricted_policy(
            policy_name=policy_name,
            allowed_topics=[allowed_topic],
            denied_topics=[denied_topic]
        )
        
        # Attach certificate to thing and policy to certificate
        resources.attach_certificate_to_thing(cert_info['certArn'], device_id)
        resources.attach_policy_to_certificate(policy_name, cert_info['certArn'])
        
        print(f"\n  Policy configuration:")
        print(f"    ✓ ALLOWED: {allowed_topic}")
        print(f"    ✗ DENIED:  {denied_topic}")
        
        # =================================================================
        # Step 2: Create Authentication Monitoring Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 2: Creating authentication monitoring profile")
        print("-" * 60)
        
        # Auth failure thresholds should be very low - even a few failures
        # could indicate credential theft, brute force attack, or policy violation
        # The "greater-than" operator triggers when value EXCEEDS threshold
        behaviors = [
            {
                "name": "auth-failure-threshold",
                "metric": "auth_failures",
                "operator": "greater-than",
                "threshold": 3  # Alert if more than 3 failures per window
            }
        ]
        
        client.create_profile(
            profile_name=profile_name,
            description="Monitor pressure sensors for authentication failures",
            behaviors=behaviors
        )
        
        print(f"✓ Profile created: {profile_name}")
        print(f"  Behavior: auth_failures < 3 per window")
        print(f"  Why threshold of 3?")
        print(f"    - Legitimate sensors rarely have auth failures")
        print(f"    - Even 1-2 failures warrant investigation")
        print(f"    - 3+ failures indicates attack or misconfiguration")
        
        # =================================================================
        # Step 3: Attach Device to Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 3: Attaching pressure sensor to profile")
        print("-" * 60)
        
        client.attach_target(profile_name, thing_arn)
        print(f"✓ Attached: {device_id}")
        
        # =================================================================
        # Step 4: Simulate Healthy Device Traffic
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 4: Simulating healthy sensor traffic")
        print("-" * 60)
        
        # Initialize MQTT publisher with certificate auth
        publisher = MQTTPublisher(
            cert_path=cert_info['certPath'],
            key_path=cert_info['keyPath'],
            ca_path=ca_path
        )
        
        print(f"\nPublishing from: {device_id}")
        print(f"  Topic: {allowed_topic}")
        print(f"  This sensor authenticates successfully (no auth failures)")
        
        # Publish normal telemetry to allowed topic
        publisher.publish_messages(
            device_id=device_id,
            num_messages=20,
            topic_prefix="sensors/pressure",
            message_size=256,
            delay_ms=100
        )
        
        # =================================================================
        # Step 5: Trigger Auth Failures via Policy Denial
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 5: Triggering auth failures via policy denial")
        print("-" * 60)
        
        print(f"""
  The auth_failures metric tracks policy denials:
  
  When a device attempts to publish to a topic that its policy
  explicitly DENIES, IoT Core:
  1. Records an authorization failure (auth_failures metric)
  2. Disconnects the client
  
  We will now attempt to publish to a DENIED topic:
    Topic: {denied_topic}
  
  Each attempt requires a reconnection because IoT Core
  disconnects the client after a policy denial.
        """)
        
        # Attempt to publish to the denied topic
        # This triggers auth_failures because the policy explicitly denies this topic
        publisher.publish_to_denied_topic(
            device_id=device_id,
            denied_topic=denied_topic,
            num_attempts=10  # Exceeds threshold of 3
        )
        
        print(f"\n  ⚠️  Made 10 publish attempts to denied topic")
        print(f"  These policy denials should trigger auth_failures metric")
        
        # =================================================================
        # Step 6: Check for Violations
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 6: Checking for violations")
        print("-" * 60)
        
        # Note: In production, you can also receive violation notifications by:
        # - Subscribing to the SNS topic for real-time alerts
        # - Setting up CloudWatch alarms on violation metrics
        # This example uses polling for demonstration purposes.
        
        # Poll for violations until they appear or timeout
        print(f"\n🚨 Waiting for violations...")
        violations_ready = client.wait_for_violations(
            device_ids=[device_id]
        )
        
        if not violations_ready:
            print("\n⚠️  Timeout waiting for violations")

        violations_response = client.get_device_violations(device_id)
        violations = violations_response.get('violations', [])
        if violations:
            print(f"\n🚨 SECURITY ALERT: {len(violations)} violation(s) detected!")
            for v in violations:
                print(f"\n  Violation ID: {v.get('violationId', 'N/A')[:16]}...")
                print(f"    Behavior: {v.get('behaviorName')}")
                print(f"    Metric: {v.get('metricName')}")
                print(f"    Value: {v.get('metricValue')}")
                print(f"    Threshold: {v.get('threshold')}")
                print(f"    Status: {v.get('status')}")
            
            # Acknowledge the first violation to demonstrate the workflow
            first_violation = violations[0]
            violation_id = first_violation.get('violationId')
            if violation_id:
                print(f"\n  Acknowledging violation: {violation_id[:16]}...")
                client.acknowledge_violation(device_id, violation_id)
                print(f"  ✓ Violation acknowledged")
        else:
            print(f"\n  No violations found yet")
            print(f"  Note: Violations may still be processing")
            print(f"  The auth failures from policy denials should trigger violations")
        
        # =================================================================
        # Step 7: Review Metrics That Triggered Violations
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 7: Reviewing metrics that triggered violations")
        print("-" * 60)
        
        print(f"\n🔒 Sensor metrics ({device_id}):")
        metrics = client.get_device_metrics(device_id, limit=5)
        metric_items = metrics.get('metrics', [])
        
        if metric_items:
            for m in metric_items[:3]:
                auth_failures = m.get('authFailures', 0)
                status = "✓ SECURE" if auth_failures <= 3 else "⚠️ EXCEEDS THRESHOLD"
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    auth_failures: {auth_failures} {status}")
                print(f"    messages_sent: {m.get('messagesSent', 0)}")
        else:
            print("  No metrics found yet")
        
        # =================================================================
        # Step 8: Security Best Practices
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 8: Security best practices")
        print("-" * 60)
        
        print("""
  What triggers auth_failures:
  
  POLICY DENIALS
    - Device attempts to publish to a topic denied by its policy
    - IoT Core records the failure and disconnects the client
    - This example demonstrated this scenario
  
  Recommended actions when auth failures are detected:
  
  1. INVESTIGATE
     - Review device logs and CloudWatch Logs
     - Check for policy misconfigurations
     - Verify the device is not compromised
  
  2. RESPOND
     - Consider revoking device certificate if compromised
     - Block device at network level if needed
     - Alert security team
  
  3. PREVENT
     - Use least-privilege IoT policies
     - Regularly audit device policies
     - Set up SNS alerts for auth failure violations
        """)
        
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
    print("  - auth_failures includes policy denials and prohibited topic access")
    print("  - Set auth_failures threshold very low (1-3)")
    print("  - Legitimate devices rarely have auth failures")
    print("  - Any auth failures warrant immediate investigation")
    print("  - Use restricted policies to control device topic access")
    print("  - The 'greater-than' operator triggers when value EXCEEDS threshold")
    print("  - The 'less-than' operator triggers when value DROPS BELOW threshold")
    print("  - Metrics use 5-minute sliding windows with 1-minute hop interval")
    print("  - Violations can be received via SNS topic or CloudWatch metrics")


if __name__ == "__main__":
    main()
