#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Example 09: Device Group Monitoring

Demonstrates monitoring devices at the group level using IoT Thing Groups.
Industrial IoT scenario: monitoring a fleet of factory floor pumps.

Group-level monitoring provides:
- Aggregated metrics across multiple devices
- Single profile for entire device fleets
- Simplified management for large deployments
- Group-wide violation tracking

Industrial use cases:
    - Monitor all pumps in a factory
    - Apply security policies to motor categories
    - Track fleet-wide health metrics
    - Detect coordinated attacks across PLCs

Prerequisites:
    - IoT Device Anomaly Detection stack deployed
    - AWS credentials configured

Usage:
    python examples/09_device_groups.py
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
    """Demonstrate device group monitoring for industrial equipment."""
    
    print("=" * 60)
    print("IoT Device Anomaly Detection - Device Group Monitoring")
    print("Industrial Scenario: Factory Floor Pump Fleet")
    print("=" * 60)
    
    # Initialize clients
    client = AnomalyDetectionClient()
    resources = IoTResourceManager()
    
    # Generate unique identifiers
    run_id = uuid.uuid4().hex[:6]
    profile_name = f"pump-fleet-profile-{run_id}"
    group_name = f"factory-floor-pumps-{run_id}"
    
    # Industrial pump fleet - multiple pumps in the group
    device_names = [
        f"coolant-pump-line-{run_id}-01",
        f"coolant-pump-line-{run_id}-02",
        f"hydraulic-pump-press-{run_id}",
        f"coolant-pump-anomalous-{run_id}",  # This one will have high traffic
    ]
    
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
        
        # Create IoT Things for all pump devices
        print(f"\nCreating {len(device_names)} pump devices...")
        
        for device_name in device_names:
            thing_info = resources.create_thing_with_certificate(device_name)
            device_things.append(thing_info)
            print(f"  ✓ Created: {device_name}")
        
        print(f"\n✓ Created {len(device_things)} IoT Things with certificates")
        
        # =====================================================================
        # Step 2: Create Device Group
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 2: Creating pump fleet group")
        print("-" * 60)
        
        # Create the thing group
        group_arn = resources.create_thing_group(group_name)
        
        print(f"  Group: {group_name}")
        print(f"  ARN: {group_arn}")
        
        # Add all pump devices to the group
        print(f"\n  Adding pumps to fleet group:")
        for thing_info in device_things:
            resources.add_thing_to_group(thing_info['thingName'], group_name)
            print(f"    - {thing_info['thingName']}")
        
        print(f"\n✓ Created group with {len(device_things)} pumps")
        
        # =====================================================================
        # Step 2b: Wait for Group Sync
        # =====================================================================
        # The group sync Lambda runs every 5 minutes to synchronize device-to-group
        # mappings from IoT Registry to DynamoDB. This is required for:
        # - Profile resolution based on thing group membership
        # - Group-level metrics and violation queries
        # 
        # We wait 6 minutes to ensure at least one sync cycle completes after
        # the group was created. In production, this delay is not needed since
        # groups are typically created ahead of time.
        print(f"\n  ⏱️  Waiting 6 minutes for group sync to run...")
        print(f"     (Group sync runs every 5 minutes to update device-group mappings)")
        for remaining in range(360, 0, -30):
            print(f"     {remaining // 60}:{remaining % 60:02d} remaining...")
            time.sleep(30)
        print(f"  ✓ Group sync should have completed")
        
        # =====================================================================
        # Step 3: Create Group Security Profile
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 3: Creating security profile for pump fleet")
        print("-" * 60)
        
        # Define behaviors appropriate for industrial pumps
        # The "greater-than" operator triggers when value EXCEEDS threshold
        behaviors = [
            {
                "name": "pump-telemetry-rate",
                "metric": "messages_sent",
                "operator": "greater-than",
                "threshold": 200  # Pumps send periodic readings
            },
            {
                "name": "pump-data-volume",
                "metric": "bytes_sent",
                "operator": "greater-than",
                "threshold": 50000  # 50KB per window
            },
            {
                "name": "pump-connectivity",
                "metric": "disconnects",
                "operator": "greater-than",
                "threshold": 3
            }
        ]
        
        response = client.create_profile(
            profile_name=profile_name,
            description=f"Security profile for {group_name} pump fleet",
            behaviors=behaviors
        )
        
        print(f"✓ Profile created: {profile_name}")
        print(f"  Behaviors:")
        for b in behaviors:
            print(f"    - {b['name']}: {b['metric']} {b['operator']} {b['threshold']}")
        
        # =====================================================================
        # Step 4: Attach Profile to Group
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 4: Attaching profile to pump fleet group")
        print("-" * 60)
        
        client.attach_target(profile_name, group_arn)
        
        print(f"✓ Profile attached to group: {group_name}")
        print(f"  All {len(device_things)} pumps in the fleet are now monitored")
        print()
        print("  Benefits of group-level attachment:")
        print("    - Single profile manages entire pump fleet")
        print("    - New pumps automatically inherit profile")
        print("    - Simplified policy management")
        
        # =====================================================================
        # Step 5: Generate Normal Traffic for Most Pumps
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 5: Generating normal telemetry from pump fleet")
        print("-" * 60)
        
        # Normal traffic for first 3 pumps
        for thing_info in device_things[:3]:
            print(f"\n  Publishing telemetry from {thing_info['thingName']}...")
            
            # Initialize MQTT publisher with certificate auth for this device
            publisher = MQTTPublisher(
                cert_path=thing_info['certPath'],
                key_path=thing_info['keyPath'],
                ca_path=ca_path
            )
            
            publisher.publish_messages(
                device_id=thing_info['thingName'],
                num_messages=30,
                topic_prefix="factory/pumps",
                message_size=256,
                delay_ms=100
            )
        
        # =====================================================================
        # Step 6: Generate Anomalous Traffic for One Pump
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 6: Simulating anomalous pump (high message rate)")
        print("-" * 60)
        
        anomalous_thing = device_things[3]
        print(f"\n  Publishing HIGH RATE traffic from {anomalous_thing['thingName']}...")
        print(f"  This pump will send 500 messages (EXCEEDS threshold of 200)")
        
        # Initialize MQTT publisher with certificate auth for anomalous device
        anomalous_publisher = MQTTPublisher(
            cert_path=anomalous_thing['certPath'],
            key_path=anomalous_thing['keyPath'],
            ca_path=ca_path
        )
        
        anomalous_publisher.publish_high_rate_traffic(
            device_id=anomalous_thing['thingName'],
            messages_per_second=50,
            duration_seconds=10,  # 500 messages total
            topic_prefix="factory/pumps"
        )
        
        # =====================================================================
        # Step 7: Query Group Violations via API
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 7: Checking fleet-level violations via API")
        print("-" * 60)
        
        # Note: In production, you can also receive violation notifications by:
        # - Subscribing to the SNS topic for real-time alerts
        # - Setting up CloudWatch alarms on violation metrics
        # This example uses polling for demonstration purposes.
        
        # Poll for violations until they appear or timeout
        # Only wait for the anomalous device - normal devices won't have violations
        print(f"\n🚨 Waiting for violations from anomalous pump...")
        anomalous_device_id = anomalous_thing['thingName']
        violations_ready = client.wait_for_violations(
            device_ids=[anomalous_device_id]
        )
        
        if not violations_ready:
            print("\n⚠️  Timeout waiting for violations")
        
        group_violations = []
        for thing_info in device_things:
            device_id = thing_info['thingName']
            violations_response = client.get_device_violations(device_id)
            device_violations = violations_response.get('violations', [])
            if device_violations:
                group_violations.extend([
                    {**v, 'deviceId': device_id} 
                    for v in device_violations
                ])
        
        if group_violations:
            print(f"\n🚨 Found {len(group_violations)} violation(s) in pump fleet:")
            for v in group_violations:
                print(f"\n  Pump: {v.get('deviceId')}")
                print(f"  Behavior: {v.get('behaviorName')}")
                print(f"  Value: {v.get('metricValue')} (threshold: {v.get('threshold')})")
                print(f"  Status: {v.get('status')}")
            
            # Acknowledge first violation
            if group_violations:
                v = group_violations[0]
                print(f"\n  Acknowledging violation for {v.get('deviceId')}...")
                try:
                    client.acknowledge_violation(v.get('deviceId'), v.get('violationId'))
                    print("  ✓ Violation acknowledged")
                except APIError as e:
                    print(f"  Could not acknowledge: {e}")
        else:
            print("\n  No violations found in pump fleet")
            print("  (Violations may take additional time to appear)")
        
        # =====================================================================
        # Step 8: Review Metrics That Triggered Violations
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 8: Reviewing metrics that triggered violations")
        print("-" * 60)
        
        print(f"\n📊 Pump Fleet Metrics Summary for {group_name}:")
        
        total_messages = 0
        total_bytes = 0
        
        for thing_info in device_things:
            device_id = thing_info['thingName']
            metrics = client.get_device_metrics(device_id, limit=5)
            device_metrics = metrics.get('metrics', [])
            
            if device_metrics:
                latest = device_metrics[0]
                msgs = latest.get('messagesSent', 0)
                bytes_sent = latest.get('bytesSent', 0)
                
                total_messages += msgs
                total_bytes += bytes_sent
                
                status = "⚠️ EXCEEDS" if msgs > 200 else "✓"
                print(f"\n  {device_id}:")
                print(f"    messages_sent: {msgs} {status}")
                print(f"    bytes_sent: {bytes_sent}")
        
        print(f"\n  Fleet Totals:")
        print(f"    Total messages: {total_messages}")
        print(f"    Total bytes: {total_bytes}")
        
        # =====================================================================
        # Step 9: Explain Target Types
        # =====================================================================
        print("\n" + "-" * 60)
        print("Step 9: Understanding target types")
        print("-" * 60)
        
        print(f"""
  IoT Device Anomaly Detection supports three target types:
  
  1. Individual Thing:
     ARN: arn:aws:iot:REGION:ACCOUNT:thing/THING_NAME
     Use: Specific device monitoring (e.g., critical pump)
  
  2. Thing Group:
     ARN: arn:aws:iot:REGION:ACCOUNT:thinggroup/GROUP_NAME
     Use: Fleet monitoring (e.g., all factory pumps)
  
  3. All Things:
     ARN: arn:aws:iot:REGION:ACCOUNT:all/things
     Use: Account-wide default policy
  
        """)
        
        # Note about notifications
        print("  💡 TIP: For production, configure SNS notifications or")
        print("     CloudWatch alarms instead of polling for violations.")
        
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
        
        # Clean up IoT resources (things, certificates, policies, groups, temp files)
        resources.cleanup()
        
        # Metrics expire automatically via TTL (24 hours)
        print(f"  Metrics will expire automatically (TTL: 24 hours)")
    
    print("\n" + "=" * 60)
    print("Example completed!")
    print("=" * 60)
    print("\n📚 Key takeaways:")
    print("  - Use thing groups for fleet-wide monitoring")
    print("  - Single profile can protect thousands of devices")
    print("  - Attach profile to group ARN for automatic coverage")
    print("  - Query group metrics for fleet health overview")
    print("  - The 'greater-than' operator triggers when value EXCEEDS threshold")
    print("  - The 'less-than' operator triggers when value DROPS BELOW threshold")
    print("  - Metrics use 5-minute sliding windows with 1-minute hop interval")
    print("  - Violations can be received via SNS topic or CloudWatch metrics")


if __name__ == "__main__":
    main()
