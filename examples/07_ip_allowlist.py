#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Example 07: IP Allowlist and Blocklist Enforcement

Demonstrates enforcing IP-based access control using the `source_ip` metric
with both CIDR operators:

  - `in-cidr-set`: Triggers violation if IP IS in the CIDR set (blocklist)
  - `not-in-cidr-set`: Triggers violation if IP is NOT in the CIDR set (allowlist)

Industrial Use Case:
    A building automation system monitors HVAC controllers and lighting
    controllers. These devices should only connect from the building's
    internal network. Connections from external IPs could indicate
    device theft or unauthorized remote access attempts.

    Additionally, certain IP ranges may be explicitly blocked (e.g., known
    malicious ranges or deprecated network segments).

Prerequisites:
    - IoT Device Anomaly Detection stack deployed
    - AWS credentials configured

Usage:
    python examples/07_ip_allowlist.py
"""

import sys
import uuid
import socket
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from utils.api_client import AnomalyDetectionClient, APIError
from utils.mqtt_publisher import MQTTPublisher
from utils.iot_resources import IoTResourceManager


def get_public_ip():
    """Get the public IP address of this machine."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def main():
    """Demonstrate IP allowlist and blocklist enforcement."""
    
    print("=" * 60)
    print("IoT Device Anomaly Detection - IP Allowlist & Blocklist Enforcement")
    print("=" * 60)
    
    # Initialize clients
    client = AnomalyDetectionClient()
    resources = IoTResourceManager()
    
    # Industrial device naming: building automation controllers
    run_id = uuid.uuid4().hex[:6]
    allowlist_profile = f"ip-allowlist-{run_id}"
    blocklist_profile = f"ip-blocklist-{run_id}"
    allowlist_device = f"controller-hvac-{run_id}"
    blocklist_device = f"controller-lighting-{run_id}"
    
    try:
        # =================================================================
        # Step 1: Create IoT Things with Certificates
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 1: Creating IoT Things with certificates")
        print("-" * 60)
        
        # Download Amazon Root CA for TLS connections
        ca_path = resources.download_root_ca()
        
        # Create HVAC controller (will use allowlist profile)
        print(f"\nCreating HVAC controller: {allowlist_device}")
        hvac_info = resources.create_thing_with_certificate(allowlist_device)
        
        # Create lighting controller (will use blocklist profile)
        print(f"Creating lighting controller: {blocklist_device}")
        lighting_info = resources.create_thing_with_certificate(blocklist_device)
        
        # =================================================================
        # Step 2: Explain CIDR Operator Semantics
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 2: Understanding CIDR operator semantics")
        print("-" * 60)
        
        print("""
  CIDR Operators for source_ip metric:
  
  1. in-cidr-set (BLOCKLIST behavior)
     - Triggers violation if IP IS in the CIDR set
     - Use case: Block connections from known bad networks
     - Example: Block 192.168.100.0/24 → violation if IP is 192.168.100.5
  
  2. not-in-cidr-set (ALLOWLIST behavior)
     - Triggers violation if IP is NOT in the CIDR set
     - Use case: Only allow connections from trusted networks
     - Example: Allow only 10.0.0.0/8 → violation if IP is 203.0.113.50
        """)
        
        # =================================================================
        # Step 3: Create Allowlist Profile (not-in-cidr-set)
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 3: Creating ALLOWLIST profile (not-in-cidr-set)")
        print("-" * 60)
        
        # Define CIDR ranges for trusted networks
        # Include 0.0.0.0/0 to allow ALL IPv4 addresses (demonstration purposes)
        # In production, you would use specific trusted ranges
        allowed_cidrs = [
            "0.0.0.0/0",        # Allow all IPv4 (for demonstration)
        ]
        
        print("  Allowed CIDR ranges (allowlist):")
        for cidr in allowed_cidrs:
            print(f"    ✓ {cidr}")
        
        print("\n  Behavior: not-in-cidr-set")
        print("  → Violation if device IP is NOT in these ranges")
        print("  → Expected: NO violation (all IPs are allowed)")
        
        allowlist_behaviors = [
            {
                "name": "ip-allowlist",
                "metric": "source_ip",
                "operator": "not-in-cidr-set",
                "cidrSet": allowed_cidrs
            }
        ]
        
        client.create_profile(
            profile_name=allowlist_profile,
            description="Allow connections from all networks (demonstration)",
            behaviors=allowlist_behaviors
        )
        
        print(f"\n✓ Profile created: {allowlist_profile}")
        
        # =================================================================
        # Step 4: Create Blocklist Profile (in-cidr-set)
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 4: Creating BLOCKLIST profile (in-cidr-set)")
        print("-" * 60)
        
        # Define CIDR ranges to BLOCK
        # Block 0.0.0.0/0 - any IPv4 address will trigger a violation
        blocked_cidrs = [
            "0.0.0.0/0",        # Block all IPv4 (for demonstration)
        ]
        
        print("  Blocked CIDR ranges (blocklist):")
        for cidr in blocked_cidrs:
            print(f"    ✗ {cidr}")
        
        print("\n  Behavior: in-cidr-set")
        print("  → Violation if device IP IS in these ranges")
        print("  → Expected: VIOLATION (all IPs are blocked)")
        
        blocklist_behaviors = [
            {
                "name": "ip-blocklist",
                "metric": "source_ip",
                "operator": "in-cidr-set",
                "cidrSet": blocked_cidrs
            }
        ]
        
        client.create_profile(
            profile_name=blocklist_profile,
            description="Block connections from all networks (demonstration)",
            behaviors=blocklist_behaviors
        )
        
        print(f"\n✓ Profile created: {blocklist_profile}")
        
        # =================================================================
        # Step 5: Attach Devices to Profiles
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 5: Attaching devices to profiles")
        print("-" * 60)
        
        client.attach_target(allowlist_profile, hvac_info['thingArn'])
        print(f"✓ Attached {allowlist_device} to ALLOWLIST profile")
        
        client.attach_target(blocklist_profile, lighting_info['thingArn'])
        print(f"✓ Attached {blocklist_device} to BLOCKLIST profile")
        
        # =================================================================
        # Step 6: Simulate Device Traffic
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 6: Simulating device traffic")
        print("-" * 60)
        
        # Get local IP for reference
        local_ip = get_public_ip()
        if local_ip:
            print(f"\n  Local IP detected: {local_ip}")
            print(f"  (IoT Core will record the actual source IP)")
        
        # Simulate HVAC controller (allowlist profile)
        print(f"\n📡 HVAC Controller ({allowlist_device}):")
        print(f"   Profile: {allowlist_profile} (not-in-cidr-set)")
        print(f"   Expected: NO violation (IP is in allowed 0.0.0.0/0 range)")
        
        hvac_publisher = MQTTPublisher(
            cert_path=hvac_info['certPath'],
            key_path=hvac_info['keyPath'],
            ca_path=ca_path
        )
        
        hvac_publisher.publish_messages(
            device_id=allowlist_device,
            num_messages=30,
            topic_prefix="building/hvac",
            message_size=256,
            delay_ms=100
        )
        
        # Simulate lighting controller (blocklist profile)
        print(f"\n📡 Lighting Controller ({blocklist_device}):")
        print(f"   Profile: {blocklist_profile} (in-cidr-set)")
        print(f"   Expected: VIOLATION (IP is in blocked 0.0.0.0/0 range)")
        
        lighting_publisher = MQTTPublisher(
            cert_path=lighting_info['certPath'],
            key_path=lighting_info['keyPath'],
            ca_path=ca_path
        )
        
        lighting_publisher.publish_messages(
            device_id=blocklist_device,
            num_messages=30,
            topic_prefix="building/lighting",
            message_size=256,
            delay_ms=100
        )
        
        # =================================================================
        # Step 7: Wait for Violations (blocklist device only)
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 7: Waiting for violations")
        print("-" * 60)
        
        print("\n  Expected results:")
        print(f"    {allowlist_device}: NO violation (not-in-cidr-set, IP is in 0.0.0.0/0)")
        print(f"    {blocklist_device}: VIOLATION (in-cidr-set, IP is in 0.0.0.0/0)")
        
        # Only wait for violations from the blocklist device
        print(f"\n🚨 Waiting for violations from blocklist device...")
        violations_ready = client.wait_for_violations(
            device_ids=[blocklist_device]
        )
        
        if not violations_ready:
            print("\n⚠️  Timeout waiting for violations")
        
        # =================================================================
        # Step 8: Check Violations for Both Devices
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 8: Checking violations")
        print("-" * 60)
        
        # Check allowlist device (should have NO violations)
        print(f"\n🏢 HVAC Controller ({allowlist_device}) - ALLOWLIST profile:")
        allowlist_violations = client.get_device_violations(allowlist_device)
        allowlist_v = allowlist_violations.get('violations', [])
        
        if not allowlist_v:
            print(f"   ✓ No violations - IP is in allowed 0.0.0.0/0 range")
        else:
            print(f"   ⚠️ Unexpected: {len(allowlist_v)} violation(s) found")
            for v in allowlist_v:
                print(f"      Behavior: {v.get('behaviorName')}")
                print(f"      Value: {v.get('actualValue')}")
        
        # Check blocklist device (should have violations)
        print(f"\n💡 Lighting Controller ({blocklist_device}) - BLOCKLIST profile:")
        blocklist_violations = client.get_device_violations(blocklist_device)
        blocklist_v = blocklist_violations.get('violations', [])
        
        if blocklist_v:
            print(f"   🚨 VIOLATION DETECTED: {len(blocklist_v)} violation(s)")
            print(f"   → Device IP is in blocked 0.0.0.0/0 range")
            
            for v in blocklist_v:
                print(f"\n   Violation: {v.get('violationId', 'N/A')[:16]}...")
                print(f"     Behavior: {v.get('behaviorName')}")
                print(f"     Actual Value: {v.get('actualValue')}")
                print(f"     Status: {v.get('status')}")
            
            # Acknowledge the violation
            first_v = blocklist_v[0]
            vid = first_v.get('violationId')
            if vid:
                print(f"\n   Acknowledging violation...")
                client.acknowledge_violation(blocklist_device, vid)
                print(f"   ✓ Violation acknowledged")
        else:
            print(f"   ⚠️ No violations found (unexpected)")
            print(f"   → Device may be connecting from a public IP")
        
        # =================================================================
        # Step 9: Review Metrics That Triggered Violations
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 9: Reviewing metrics that triggered violations")
        print("-" * 60)
        
        # Show metrics for both devices
        print(f"\n🏢 HVAC Controller metrics ({allowlist_device}):")
        hvac_metrics = client.get_device_metrics(allowlist_device, limit=3)
        hvac_items = hvac_metrics.get('metrics', [])
        if hvac_items:
            for m in hvac_items[:2]:
                ip = m.get('lastSourceIp', 'N/A')
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    source_ip: {ip}")
        
        print(f"\n💡 Lighting Controller metrics ({blocklist_device}):")
        lighting_metrics = client.get_device_metrics(blocklist_device, limit=3)
        lighting_items = lighting_metrics.get('metrics', [])
        if lighting_items:
            for m in lighting_items[:2]:
                ip = m.get('lastSourceIp', 'N/A')
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    source_ip: {ip}")
        
        # =================================================================
        # Summary
        # =================================================================
        print("\n" + "-" * 60)
        print("Summary: CIDR Operator Comparison")
        print("-" * 60)
        
        print("""
  ┌─────────────────┬──────────────────────────────────────────┐
  │ Operator        │ Behavior                                 │
  ├─────────────────┼──────────────────────────────────────────┤
  │ in-cidr-set     │ Violation if IP IS in the set           │
  │                 │ Use case: BLOCKLIST (banned networks)    │
  ├─────────────────┼──────────────────────────────────────────┤
  │ not-in-cidr-set │ Violation if IP is NOT in the set       │
  │                 │ Use case: ALLOWLIST (trusted networks)   │
  └─────────────────┴──────────────────────────────────────────┘
  
  This example demonstrated:
    1. HVAC controller with not-in-cidr-set (allowlist 0.0.0.0/0)
       → No violation because IP is in allowed range
    
    2. Lighting controller with in-cidr-set (blocklist 0.0.0.0/0)
       → Violation because IP is in blocked range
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
        
        # Delete profiles
        for profile in [allowlist_profile, blocklist_profile]:
            try:
                client.delete_profile(profile)
                print(f"  ✓ Deleted profile: {profile}")
            except APIError as e:
                print(f"  ⚠️ Could not delete profile {profile}: {e}")
        
        # Clean up IoT resources
        resources.cleanup()
        
        print(f"  Metrics will expire automatically (TTL: 24 hours)")
    
    print("\n" + "=" * 60)
    print("Example completed!")
    print("=" * 60)
    print("\n📚 Key takeaways:")
    print("  - in-cidr-set: Blocklist behavior (violation if IN set)")
    print("  - not-in-cidr-set: Allowlist behavior (violation if NOT in set)")
    print("  - Use allowlists (not-in-cidr-set) to restrict to trusted networks")
    print("  - Use blocklists (in-cidr-set) to ban known malicious ranges")
    print("  - Combine both for defense-in-depth")


if __name__ == "__main__":
    main()
