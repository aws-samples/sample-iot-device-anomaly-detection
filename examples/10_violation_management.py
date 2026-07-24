#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Example 10: Violation Management

Demonstrates how to manage security violations including listing, filtering,
querying device-specific violations, and acknowledging violations.
Industrial IoT scenario: managing alerts from pressure sensors.

Violation States:
    - ACTIVE: New violation requiring attention
    - ACKNOWLEDGED: Reviewed by security team

Industrial use cases:
    - Security operations center (SOC) workflows
    - Incident response for industrial equipment
    - Compliance reporting for factory systems
    - Alert triage and prioritization

Prerequisites:
    - IoT Device Anomaly Detection stack deployed
    - AWS credentials configured

Usage:
    python examples/10_violation_management.py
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
    """Demonstrate violation management workflows for industrial equipment."""
    
    print("=" * 60)
    print("IoT Device Anomaly Detection - Violation Management")
    print("Industrial Scenario: Pressure Sensor Fleet Monitoring")
    print("=" * 60)
    
    # Initialize clients
    client = AnomalyDetectionClient()
    resources = IoTResourceManager()
    
    # Generate unique identifiers
    run_id = uuid.uuid4().hex[:8]
    profile_name = f"pressure-sensor-profile-{run_id}"
    normal_device = f"pressure-sensor-tank-{run_id}-01"
    violating_device = f"pressure-sensor-tank-{run_id}-02"
    
    # Track device info for MQTT publishing
    device_things = []
    
    try:
        # =====================================================================
        # Step 1: Create IoT Things with Certificates
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 1: Creating IoT Things with certificates")
        print("-" * 60)
        
        # Download Amazon Root CA for TLS connections
        ca_path = resources.download_root_ca()
        
        # Create IoT Things for both devices
        for device_name in [normal_device, violating_device]:
            thing_info = resources.create_thing_with_certificate(device_name)
            device_things.append(thing_info)
            print(f"  ✓ Created: {device_name}")
        
        print(f"\n✓ Created {len(device_things)} IoT Things with certificates")
        
        # =====================================================================
        # Step 2: Create Security Profile with Strict Thresholds
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 2: Creating security profile with strict thresholds")
        print("-" * 60)
        
        # The "greater-than" operator triggers when value EXCEEDS threshold
        behaviors = [
            {
                "name": "sensor-message-rate",
                "metric": "messages_sent",
                "operator": "greater-than",
                "threshold": 100  # Strict threshold to trigger violations
            },
            {
                "name": "sensor-bandwidth",
                "metric": "bytes_sent",
                "operator": "greater-than",
                "threshold": 50000
            }
        ]
        
        response = client.create_profile(
            profile_name=profile_name,
            description="Profile for pressure sensor violation management demo",
            behaviors=behaviors
        )
        
        print(f"✓ Profile created: {profile_name}")
        print("  Thresholds set low to demonstrate violations")
        
        # Attach devices using their Thing ARNs
        for thing_info in device_things:
            client.attach_target(profile_name, thing_info['thingArn'])
            print(f"✓ Attached: {thing_info['thingName']}")
        
        # =====================================================================
        # Step 3: Generate Normal Traffic
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 3: Generating normal sensor traffic")
        print("-" * 60)
        
        normal_thing = device_things[0]
        print(f"\nPublishing from normal sensor: {normal_thing['thingName']}")
        print("  Sending 50 messages (within threshold of 100)")
        
        # Initialize MQTT publisher with certificate auth for normal device
        normal_publisher = MQTTPublisher(
            cert_path=normal_thing['certPath'],
            key_path=normal_thing['keyPath'],
            ca_path=ca_path
        )
        
        normal_publisher.publish_messages(
            device_id=normal_thing['thingName'],
            num_messages=50,
            topic_prefix="factory/pressure",
            message_size=256,
            delay_ms=100
        )
        
        # =====================================================================
        # Step 4: Generate Violating Traffic
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 4: Generating violating sensor traffic")
        print("-" * 60)
        
        violating_thing = device_things[1]
        print(f"\nPublishing from violating sensor: {violating_thing['thingName']}")
        print("  Sending 500 messages (EXCEEDS threshold of 100)")
        
        # Initialize MQTT publisher with certificate auth for violating device
        violating_publisher = MQTTPublisher(
            cert_path=violating_thing['certPath'],
            key_path=violating_thing['keyPath'],
            ca_path=ca_path
        )
        
        violating_publisher.publish_high_rate_traffic(
            device_id=violating_thing['thingName'],
            messages_per_second=50,
            duration_seconds=10,  # 500 messages total
            topic_prefix="factory/pressure"
        )
        
        # =====================================================================
        # Step 5: Wait for and List All Violations
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 5: Waiting for and listing all violations")
        print("-" * 60)
        
        # Poll for violations until they appear or timeout
        print(f"\n🚨 Waiting for violations...")
        violations_ready = client.wait_for_violations(
            device_ids=[violating_device]
        )
        
        if not violations_ready:
            print("\n⚠️  Timeout waiting for violations")
        
        response = client.list_violations(limit=50)
        all_violations = response.get('violations', [])
        
        print(f"\n  Total violations in system: {len(all_violations)}")
        
        # Filter to our test devices
        our_violations = [v for v in all_violations 
                        if v.get('deviceId') in [normal_device, violating_device]]
        print(f"  Violations for our test sensors: {len(our_violations)}")
        
        # =====================================================================
        # Step 6: List Active Violations
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 6: Listing active (unacknowledged) violations")
        print("-" * 60)
        
        response = client.list_active_violations()
        active_violations = response.get('violations', [])
        
        our_active = [v for v in active_violations 
                     if v.get('deviceId') in [normal_device, violating_device]]
        
        print(f"\n  Active violations for our sensors: {len(our_active)}")
        
        for v in our_active:
            print(f"\n  🚨 {v.get('behaviorName')}")
            print(f"     Sensor: {v.get('deviceId')}")
            print(f"     Metric: {v.get('metricName')} = {v.get('metricValue')}")
            print(f"     Threshold: {v.get('threshold')}")
            print(f"     Status: {v.get('status')}")
        
        # =====================================================================
        # Step 7: Query Device-Specific Violations
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 7: Querying violations for specific sensor")
        print("-" * 60)
        
        response = client.get_device_violations(violating_device)
        device_violations = response.get('violations', [])
        
        print(f"\n  Sensor: {violating_device}")
        print(f"  Total violations: {len(device_violations)}")
        
        if device_violations:
            # Group by behavior
            by_behavior = {}
            for v in device_violations:
                behavior = v.get('behaviorName', 'unknown')
                by_behavior[behavior] = by_behavior.get(behavior, 0) + 1
            
            print("\n  Violations by behavior:")
            for behavior, count in by_behavior.items():
                print(f"    - {behavior}: {count}")
        
        # =====================================================================
        # Step 8: Acknowledge a Violation
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 8: Acknowledging a violation (incident response)")
        print("-" * 60)
        
        if device_violations:
            v = device_violations[0]
            violation_id = v.get('violationId')
            
            print(f"\n  Acknowledging violation: {violation_id}")
            print(f"  Behavior: {v.get('behaviorName')}")
            print()
            print("  In a real SOC workflow, this would indicate:")
            print("    - Security analyst has reviewed the alert")
            print("    - Investigation is underway")
            print("    - Appropriate action is being taken")
            
            try:
                client.acknowledge_violation(violating_device, violation_id)
                print("\n  ✓ Violation acknowledged")
            except APIError as e:
                print(f"\n  Could not acknowledge: {e}")
        else:
            print("  No violations to acknowledge")
            print("  (Violations may take additional time to appear)")
        
        # =====================================================================
        # Step 9: Verify Acknowledgment
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 9: Verifying violation status change")
        print("-" * 60)
        
        # Re-query active violations
        response = client.list_active_violations()
        still_active = [v for v in response.get('violations', []) 
                       if v.get('deviceId') == violating_device]
        
        print(f"\n  Active violations remaining: {len(still_active)}")
        
        # Query all violations to see acknowledged ones
        response = client.get_device_violations(violating_device)
        all_device_violations = response.get('violations', [])
        
        acknowledged = [v for v in all_device_violations 
                       if v.get('status') == 'ACKNOWLEDGED']
        
        print(f"  Acknowledged violations: {len(acknowledged)}")
        
        # =====================================================================
        # Step 10: Violation Management Best Practices
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 10: Violation management best practices")
        print("-" * 60)
        
        print("""
  Recommended SOC Workflow for Industrial IoT:
  
  1. TRIAGE
     - Review active violations dashboard
     - Prioritize by severity (CRITICAL > HIGH > MEDIUM > LOW)
     - Group related violations by equipment type
  
  2. INVESTIGATE
     - Query device metrics history
     - Check for patterns across multiple sensors
     - Review device logs and network traffic
  
  3. RESPOND
     - Acknowledge violation to indicate ownership
     - Take appropriate action:
       * Isolate compromised sensor
       * Revoke credentials
       * Update security profile
       * Contact plant operator
  
  4. DOCUMENT
     - Record investigation findings
     - Update runbooks if needed
     - Track metrics for compliance reporting
  
  API Endpoints for SOC Integration:
  
    GET  /violations              - List all violations
    GET  /violations/active       - List unacknowledged violations
    GET  /devices/{id}/violations - Device-specific violations
    POST /violations/{deviceId}/{violationId}/acknowledge
  
  💡 TIP: For production, configure SNS notifications or
     CloudWatch alarms instead of polling for violations.
        """)
        
    except APIError as e:
        print(f"\n✗ API Error: {e}")
        raise
    except Exception as e:
        print(f"\n✗ Error: {e}")
        raise
    
    finally:
        # =====================================================================
        # Cleanup
        # =====================================================================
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
    print("  - Use /violations/active for SOC dashboards")
    print("  - Acknowledge violations to track incident response")
    print("  - Query by device for focused investigation")
    print("  - Integrate with ticketing systems via SNS alerts")
    print("  - The 'greater-than' operator triggers when value EXCEEDS threshold")
    print("  - The 'less-than' operator triggers when value DROPS BELOW threshold")
    print("  - Metrics use 5-minute sliding windows with 1-minute hop interval")
    print("  - Violations can be received via SNS topic or CloudWatch metrics")


if __name__ == "__main__":
    main()
