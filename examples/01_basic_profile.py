#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Example 01: Basic Security Profile Management

Demonstrates fundamental CRUD operations for security profiles - the foundation
of IoT Device Anomaly Detection. Security profiles define behaviors (rules) that determine
what constitutes normal vs. anomalous device activity.

This example creates a REAL IoT Thing with X.509 certificate to demonstrate
the complete device provisioning and profile attachment workflow.

Industrial Use Case:
    A factory floor manager creates a security profile to monitor coolant pumps.
    The profile defines acceptable message rates and authentication failure limits.

Prerequisites:
    - IoT Device Anomaly Detection stack deployed
    - AWS credentials configured

Usage:
    python examples/01_basic_profile.py
"""

import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from utils.api_client import AnomalyDetectionClient, APIError
from utils.iot_resources import IoTResourceManager


def main():
    """Demonstrate basic security profile CRUD operations."""
    
    print("=" * 60)
    print("IoT Device Anomaly Detection - Basic Profile Management")
    print("=" * 60)
    
    # Initialize the API client and IoT resource manager
    client = AnomalyDetectionClient()
    resources = IoTResourceManager()
    
    print(f"\nAPI Endpoint: {client.api_endpoint}")
    
    # Generate unique names with industrial context
    profile_name = f"pump-monitoring-{uuid.uuid4().hex[:6]}"
    device_id = f"coolant-pump-line-{uuid.uuid4().hex[:4]}"
    
    try:
        # Step 1: Create a REAL IoT Thing with certificate
        print("\n" + "-" * 60)
        print("Step 1: Create IoT Thing with certificate")
        print("-" * 60)
        
        # Create a real IoT Thing with X.509 certificate for authentication
        # This demonstrates the complete device provisioning workflow
        thing_info = resources.create_thing_with_certificate(device_id)
        print(f"✓ Created IoT Thing: {device_id}")
        print(f"  Thing ARN: {thing_info['thingArn']}")
        print(f"  Certificate: {thing_info['certId'][:8]}...")
        
        # Step 2: Create a security profile for pump monitoring
        print("\n" + "-" * 60)
        print("Step 2: Create security profile")
        print("-" * 60)
        
        # Define behaviors - rules that detect anomalous pump operation
        # "greater-than" triggers when value EXCEEDS threshold (excessive activity)
        # "less-than" triggers when value DROPS BELOW threshold (insufficient activity)
        behaviors = [
            {
                "name": "pump-message-rate",
                "metric": "messages_sent",
                "operator": "greater-than",
                "threshold": 1000  # Alert if pump sends more than 1000 msgs/window
            },
            {
                "name": "pump-auth-failures",
                "metric": "auth_failures",
                "operator": "greater-than",
                "threshold": 5  # Alert if auth failures exceed 5
            }
        ]
        
        response = client.create_profile(
            profile_name=profile_name,
            description="Security profile for factory coolant pump monitoring",
            behaviors=behaviors
        )
        print(f"✓ Created profile: {profile_name}")
        
        # Step 3: List all profiles
        print("\n" + "-" * 60)
        print("Step 3: List all profiles")
        print("-" * 60)
        
        response = client.list_profiles()
        profiles = response.get('profiles', [])
        print(f"✓ Found {len(profiles)} profile(s)")
        for p in profiles:
            print(f"  - {p['profileName']}")
        
        # Step 4: Get profile details
        print("\n" + "-" * 60)
        print("Step 4: Get profile details")
        print("-" * 60)
        
        profile = client.get_profile(profile_name)
        print(f"✓ Profile: {profile['profileName']}")
        print(f"  Description: {profile.get('description', 'N/A')}")
        print(f"  Behaviors: {len(profile.get('behaviors', []))}")
        for b in profile.get('behaviors', []):
            print(f"    - {b['name']}: {b['metric']} {b['operator']} {b.get('threshold')}")
        
        # Step 5: Update the profile (add connection monitoring)
        print("\n" + "-" * 60)
        print("Step 5: Update profile")
        print("-" * 60)
        
        updated_behaviors = behaviors + [
            {
                "name": "pump-connection-limit",
                "metric": "connection_attempts",
                "operator": "greater-than",
                "threshold": 20  # Alert if pump reconnects too frequently
            }
        ]
        
        client.update_profile(
            profile_name=profile_name,
            description="Updated pump monitoring with connection tracking",
            behaviors=updated_behaviors
        )
        print(f"✓ Updated profile with connection monitoring behavior")
        
        # Step 6: Attach the IoT Thing to the profile
        print("\n" + "-" * 60)
        print("Step 6: Attach target device")
        print("-" * 60)
        
        # Use the real thing ARN from create_thing_with_certificate()
        client.attach_target(profile_name, thing_info['thingArn'])
        print(f"✓ Attached: {device_id}")
        
        # Verify attachment
        profile = client.get_profile(profile_name)
        print(f"  Targets: {len(profile.get('targets', []))}")
        
        # Step 7: Detach the target
        print("\n" + "-" * 60)
        print("Step 7: Detach target")
        print("-" * 60)
        
        client.detach_target(profile_name, thing_info['thingArn'])
        print(f"✓ Detached: {device_id}")
        
    except APIError as e:
        print(f"\n✗ API Error: {e}")
        raise
    
    finally:
        # Cleanup: Delete the profile and IoT resources
        print("\n" + "-" * 60)
        print("Cleanup: Delete profile and IoT resources")
        print("-" * 60)
        
        try:
            client.delete_profile(profile_name)
            print(f"✓ Deleted profile: {profile_name}")
        except APIError as e:
            print(f"  Warning: Could not delete profile: {e}")
        
        # Clean up IoT resources (thing, certificate, policy, temp files)
        resources.cleanup()
    
    print("\n" + "=" * 60)
    print("Example completed!")
    print("=" * 60)
    print("\nKey takeaways:")
    print("  - IoT Things are created with X.509 certificates for authentication")
    print("  - Security profiles define expected device behavior")
    print("  - Behaviors specify metrics, operators, and thresholds")
    print("  - The 'greater-than' operator triggers when value EXCEEDS threshold")
    print("  - The 'less-than' operator triggers when value DROPS BELOW threshold")
    print("  - Profiles can be attached to individual devices or groups")
    print("  - Always clean up IoT resources (things, certificates, policies)")


if __name__ == "__main__":
    main()
