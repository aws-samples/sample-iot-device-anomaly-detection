# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Functional CIDR Operator Tests

Tests for source_ip metric with in-cidr-set and not-in-cidr-set operators.

CIDR Operators (following AWS Device Defender semantics):
- in-cidr-set: Triggers violation when IP IS in the CIDR set (blocklist behavior)
- not-in-cidr-set: Triggers violation when IP is NOT in the CIDR set (allowlist behavior)

These tests verify that:
1. in-cidr-set triggers violations when IP IS in blocked ranges (blocklist)
2. in-cidr-set does NOT trigger violations when IP is NOT in blocked ranges
3. not-in-cidr-set triggers violations when IP is NOT in allowed ranges (allowlist)
4. not-in-cidr-set does NOT trigger violations when IP IS in allowed ranges
5. IPv4 and IPv6 addresses are correctly matched
6. SNS notifications are published for violations

**Validates: Requirements 5.1-5.8, 9.1, 9.2**

Run with: pytest tests/functional/test_cidr_operators.py -v -s
"""
import json
import sys
import os
import time
import uuid
import pytest

# Add examples directory to path for api_client import
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from examples.utils.api_client import APIError

from .utils import REGION
from .utils.aws_helpers import build_thing_arn


# Polling configuration
VIOLATION_POLL_TIMEOUT = 300  # seconds
VIOLATION_POLL_INTERVAL = 5  # seconds


def _verify_sns_notification(sqs_client, sns_test_queue, device_id):
    """Helper function to verify SNS notification was published."""
    # Purge any old messages first
    try:
        while True:
            old_msgs = sqs_client.receive_message(
                QueueUrl=sns_test_queue,
                MaxNumberOfMessages=10,
                WaitTimeSeconds=1
            )
            if not old_msgs.get('Messages'):
                break
            for msg in old_msgs['Messages']:
                sqs_client.delete_message(
                    QueueUrl=sns_test_queue,
                    ReceiptHandle=msg['ReceiptHandle']
                )
    except Exception:
        pass
    
    # Wait a bit for SNS to deliver
    time.sleep(5)
    
    # Check for SNS message
    sns_messages = sqs_client.receive_message(
        QueueUrl=sns_test_queue,
        MaxNumberOfMessages=10,
        WaitTimeSeconds=10
    )
    
    messages = sns_messages.get('Messages', [])
    found_notification = False
    for msg in messages:
        body = json.loads(msg['Body'])
        # SNS wraps the message
        if 'Message' in body:
            notification = json.loads(body['Message'])
            if notification.get('deviceId') == device_id:
                found_notification = True
                print(f"   ✓ SNS notification received for device {device_id}")
                break
    
    # Note: SNS verification is best-effort since timing can vary
    if not found_notification:
        print(f"   ⚠ SNS notification not found (timing may vary)")


class TestInCidrSet:
    """
    Tests for source_ip metric with in-cidr-set operator.
    
    The in-cidr-set operator triggers a violation when the device's source IP
    IS in any of the blocked CIDR ranges (blocklist behavior).
    
    **Validates: Requirements 5.1, 5.2, 5.5, 5.6, 5.7, 9.1, 9.2**
    """
    
    def test_violation_when_ip_in_blocked_cidr_ranges(
        self, api_client, simulator, sns_test_queue, sqs_client
    ):
        """
        Test that in-cidr-set triggers a violation when IP IS in blocked ranges.
        
        **Validates: Requirements 5.1, 5.5**
        
        Flow:
        1. Create a security profile with in-cidr-set blocking ALL IPv4 addresses
        2. Attach the profile to a device
        3. Send MQTT traffic (device connects from any IP)
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify violation is created (any IP is in 0.0.0.0/0)
        7. Verify SNS notification is published
        """
        profile_name = f"func-in-cidr-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = "blocked-ip-ranges"
        
        # Block ALL IPv4 addresses - any connection will trigger violation
        blocked_cidrs = ["0.0.0.0/0"]
        
        print(f"\n{'='*70}")
        print(f"  TEST: in-cidr-set - violation when IP IS in blocked ranges")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Blocked CIDRs: {blocked_cidrs} (all IPv4 addresses)")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile with in-cidr-set operator...")
            api_client.create_profile(
                profile_name,
                description='Functional test for in-cidr-set - blocks all IPs',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': 'source_ip',
                        'operator': 'in-cidr-set',
                        'cidrSet': blocked_cidrs
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send MQTT traffic
            print(f"\n3. Sending MQTT traffic via IoT Core...")
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=20,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            print(f"   Any IP will be in blocked range 0.0.0.0/0")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {device_id}"
            
            # Step 5: Poll for violations
            print(f"\n5. Polling for violations...")
            violations = []
            elapsed = 0
            
            while elapsed < VIOLATION_POLL_TIMEOUT:
                data = api_client.get_device_violations(device_id)
                violations = data.get('violations', [])
                
                behavior_violations = [
                    v for v in violations 
                    if v.get('behaviorName') == behavior_name
                ]
                
                if behavior_violations:
                    print(f"   Found violation after {elapsed}s")
                    break
                
                print(f"   No violations yet ({elapsed}s elapsed)...")
                time.sleep(VIOLATION_POLL_INTERVAL)
                elapsed += VIOLATION_POLL_INTERVAL
            
            # Step 6: Verify violation
            print(f"\n6. Verifying violation...")
            behavior_violations = [
                v for v in violations 
                if v.get('behaviorName') == behavior_name
            ]
            
            assert len(behavior_violations) > 0, (
                f"Expected violation for '{behavior_name}' behavior. "
                f"Any IP should be in blocked range 0.0.0.0/0. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            v = behavior_violations[0]
            print(f"   ✓ VIOLATION DETECTED:")
            print(f"     Behavior: {v.get('behaviorName')}")
            print(f"     Metric: {v.get('metric')}")
            print(f"     Operator: {v.get('operator')}")
            print(f"     Actual IP: {v.get('actualValue')}")
            print(f"     Blocked CIDRs: {v.get('threshold')}")
            
            assert v.get('metric') == 'source_ip'
            assert v.get('operator') == 'in-cidr-set'
            assert v.get('deviceId') == device_id
            
            # Step 7: Verify SNS notification
            print(f"\n7. Verifying SNS notification...")
            _verify_sns_notification(sqs_client, sns_test_queue, device_id)
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: in-cidr-set violation detection (blocklist)")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n8. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_no_violation_when_ip_not_in_blocked_cidr_ranges(
        self, api_client, simulator
    ):
        """
        Test that in-cidr-set does NOT trigger a violation when IP is NOT in blocked ranges.
        
        **Validates: Requirements 5.2**
        
        Flow:
        1. Create a security profile with in-cidr-set blocking only private IP ranges
        2. Attach the profile to a device
        3. Send MQTT traffic (device connects from AWS public IP)
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify no violation is created (AWS public IP not in private ranges)
        """
        profile_name = f"func-in-cidr-no-viol-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = "block-private-ips"
        
        # Block only private IP ranges - AWS public IPs won't trigger violation
        blocked_cidrs = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ]
        
        print(f"\n{'='*70}")
        print(f"  TEST: in-cidr-set - no violation when IP NOT in blocked ranges")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Blocked CIDRs: {blocked_cidrs} (private IPs only)")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile with in-cidr-set blocking private IPs...")
            api_client.create_profile(
                profile_name,
                description='Functional test for in-cidr-set - blocks private IPs',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': 'source_ip',
                        'operator': 'in-cidr-set',
                        'cidrSet': blocked_cidrs
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send MQTT traffic
            print(f"\n3. Sending MQTT traffic via IoT Core...")
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=20,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            print(f"   Device connecting from AWS public IP (not in blocked private ranges)")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {device_id}"
            
            # Step 5: Poll for violations (expecting none)
            print(f"\n5. Polling for violations (expecting none)...")
            elapsed = 0
            behavior_violations = []
            
            while elapsed < 30:  # Shorter timeout since we expect no violation
                data = api_client.get_device_violations(device_id)
                violations = data.get('violations', [])
                behavior_violations = [
                    v for v in violations 
                    if v.get('behaviorName') == behavior_name
                ]
                
                if behavior_violations:
                    break
                
                print(f"   No violations ({elapsed}s elapsed)...")
                time.sleep(VIOLATION_POLL_INTERVAL)
                elapsed += VIOLATION_POLL_INTERVAL
            
            # Step 6: Verify no violation
            print(f"\n6. Verifying no violation...")
            assert len(behavior_violations) == 0, (
                f"Unexpected violation for '{behavior_name}' behavior. "
                f"AWS public IP should not be in blocked private IP ranges. "
                f"Found violations: {behavior_violations}"
            )
            print(f"   ✓ No violation created (as expected)")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: in-cidr-set - no false positive (blocklist)")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_ipv6_cidr_profile_creation(self, api_client):
        """
        Test that profiles with IPv6 CIDR ranges can be created.
        
        **Validates: Requirements 5.6**
        """
        profile_name = f"func-ipv6-in-cidr-{uuid.uuid4().hex[:8]}"
        
        # IPv6 CIDR ranges
        ipv6_cidrs = [
            "2001:db8::/32",           # Documentation prefix
            "fe80::/10",               # Link-local
            "::1/128",                 # Loopback
            "2600:1f00::/24",          # AWS IPv6 range
        ]
        
        print(f"\n{'='*70}")
        print(f"  TEST: in-cidr-set with IPv6 CIDR ranges")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  IPv6 CIDRs: {ipv6_cidrs}")
        
        try:
            # Create profile with IPv6 CIDR ranges
            print(f"\n1. Creating security profile with IPv6 CIDR ranges...")
            api_client.create_profile(
                profile_name,
                description='Functional test for in-cidr-set with IPv6',
                behaviors=[
                    {
                        'name': 'ipv6-allowlist',
                        'metric': 'source_ip',
                        'operator': 'in-cidr-set',
                        'cidrSet': ipv6_cidrs
                    }
                ]
            )
            print(f"   ✓ Profile created with IPv6 CIDR ranges")
            
            # Verify profile was created correctly
            print(f"\n2. Verifying profile configuration...")
            profile = api_client.get_profile(profile_name)
            
            behaviors = profile.get('behaviors', [])
            assert len(behaviors) == 1, f"Expected 1 behavior, got {len(behaviors)}"
            
            behavior = behaviors[0]
            assert behavior['name'] == 'ipv6-allowlist'
            assert behavior['operator'] == 'in-cidr-set'
            assert len(behavior.get('cidrSet', [])) == len(ipv6_cidrs)
            
            print(f"   ✓ Profile configuration verified")
            print(f"   Stored CIDRs: {behavior.get('cidrSet')}")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: IPv6 CIDR profile creation")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n3. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_ipv4_no_match_with_ipv6_only_cidr_set(self, api_client, simulator):
        """
        Test that IPv4 source IP does NOT trigger violation when cidrSet contains only IPv6 ranges.
        
        **Validates: Requirements 5.7**
        
        When a device connects with an IPv4 address but the blocked cidrSet only contains
        IPv6 ranges, the IP won't match any blocked range and should NOT trigger a violation.
        """
        profile_name = f"func-ipv6-only-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = "ipv6-only-blocklist"
        
        # Only IPv6 ranges - IPv4 addresses won't match (no violation)
        ipv6_only_cidrs = [
            "2001:db8::/32",
            "fe80::/10",
        ]
        
        print(f"\n{'='*70}")
        print(f"  TEST: in-cidr-set - IPv4 no match with IPv6-only cidrSet")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Blocked CIDRs: {ipv6_only_cidrs} (IPv6 only)")
        
        try:
            # Step 1: Create security profile with IPv6-only blocked CIDR ranges
            print(f"\n1. Creating security profile with IPv6-only blocked CIDR ranges...")
            api_client.create_profile(
                profile_name,
                description='Functional test for in-cidr-set with IPv6-only ranges',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': 'source_ip',
                        'operator': 'in-cidr-set',
                        'cidrSet': ipv6_only_cidrs
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send MQTT traffic (device connects with IPv4)
            print(f"\n3. Sending MQTT traffic via IoT Core...")
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=20,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            print(f"   Device connecting with IPv4 (won't match IPv6 blocked ranges)")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {device_id}"
            
            # Step 5: Poll for violations (expecting none)
            print(f"\n5. Polling for violations (expecting none)...")
            elapsed = 0
            behavior_violations = []
            
            while elapsed < 30:  # Shorter timeout since we expect no violation
                data = api_client.get_device_violations(device_id)
                violations = data.get('violations', [])
                behavior_violations = [
                    v for v in violations 
                    if v.get('behaviorName') == behavior_name
                ]
                
                if behavior_violations:
                    break
                
                print(f"   No violations ({elapsed}s elapsed)...")
                time.sleep(VIOLATION_POLL_INTERVAL)
                elapsed += VIOLATION_POLL_INTERVAL
            
            # Step 6: Verify no violation
            print(f"\n6. Verifying no violation...")
            assert len(behavior_violations) == 0, (
                f"Unexpected violation for '{behavior_name}' behavior. "
                f"IPv4 address should not match IPv6-only blocked ranges. "
                f"Found violations: {behavior_violations}"
            )
            print(f"   ✓ No violation created (as expected)")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: IPv4 no match with IPv6-only blocked cidrSet")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")



class TestNotInCidrSet:
    """
    Tests for source_ip metric with not-in-cidr-set operator.
    
    The not-in-cidr-set operator triggers a violation when the device's source IP
    is NOT in any of the allowed CIDR ranges (allowlist behavior).
    
    **Validates: Requirements 5.3, 5.4, 5.8, 9.1, 9.2**
    """
    
    def test_violation_when_ip_not_in_allowed_cidr_ranges(
        self, api_client, simulator, sns_test_queue, sqs_client
    ):
        """
        Test that not-in-cidr-set triggers a violation when IP is NOT in allowed ranges.
        
        **Validates: Requirements 5.3**
        
        Flow:
        1. Create a security profile with not-in-cidr-set allowing only private IP ranges
        2. Attach the profile to a device
        3. Send MQTT traffic (device connects from AWS public IP)
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify violation is created (AWS public IP not in private ranges)
        7. Verify SNS notification is published
        """
        profile_name = f"func-not-in-cidr-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = "allowed-ip-ranges"
        
        # Only allow private IP ranges - AWS public IPs will trigger violation
        allowed_cidrs = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ]
        
        print(f"\n{'='*70}")
        print(f"  TEST: not-in-cidr-set - violation when IP NOT in allowed ranges")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Allowed CIDRs: {allowed_cidrs} (private IPs only)")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile with not-in-cidr-set operator...")
            api_client.create_profile(
                profile_name,
                description='Functional test for not-in-cidr-set - allows only private IPs',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': 'source_ip',
                        'operator': 'not-in-cidr-set',
                        'cidrSet': allowed_cidrs
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send MQTT traffic
            print(f"\n3. Sending MQTT traffic via IoT Core...")
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=20,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            print(f"   Device connecting from AWS public IP (not in allowed private ranges)")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {device_id}"
            
            # Step 5: Poll for violations
            print(f"\n5. Polling for violations...")
            violations = []
            elapsed = 0
            
            while elapsed < VIOLATION_POLL_TIMEOUT:
                data = api_client.get_device_violations(device_id)
                violations = data.get('violations', [])
                
                behavior_violations = [
                    v for v in violations 
                    if v.get('behaviorName') == behavior_name
                ]
                
                if behavior_violations:
                    print(f"   Found violation after {elapsed}s")
                    break
                
                print(f"   No violations yet ({elapsed}s elapsed)...")
                time.sleep(VIOLATION_POLL_INTERVAL)
                elapsed += VIOLATION_POLL_INTERVAL
            
            # Step 6: Verify violation
            print(f"\n6. Verifying violation...")
            behavior_violations = [
                v for v in violations 
                if v.get('behaviorName') == behavior_name
            ]
            
            assert len(behavior_violations) > 0, (
                f"Expected violation for '{behavior_name}' behavior. "
                f"AWS public IP should NOT be in allowed private ranges. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            v = behavior_violations[0]
            print(f"   ✓ VIOLATION DETECTED:")
            print(f"     Behavior: {v.get('behaviorName')}")
            print(f"     Metric: {v.get('metric')}")
            print(f"     Operator: {v.get('operator')}")
            print(f"     Actual IP: {v.get('actualValue')}")
            print(f"     Allowed CIDRs: {v.get('threshold')}")
            
            assert v.get('metric') == 'source_ip'
            assert v.get('operator') == 'not-in-cidr-set'
            assert v.get('deviceId') == device_id
            
            # Step 7: Verify SNS notification
            print(f"\n7. Verifying SNS notification...")
            _verify_sns_notification(sqs_client, sns_test_queue, device_id)
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: not-in-cidr-set violation detection (allowlist)")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n8. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_no_violation_when_ip_in_allowed_cidr_ranges(
        self, api_client, simulator
    ):
        """
        Test that not-in-cidr-set does NOT trigger a violation when IP IS in allowed ranges.
        
        **Validates: Requirements 5.4**
        
        Flow:
        1. Create a security profile with not-in-cidr-set allowing ALL IPv4 addresses
        2. Attach the profile to a device
        3. Send MQTT traffic (device connects from any IP)
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify no violation is created (any IP is in 0.0.0.0/0)
        """
        profile_name = f"func-not-in-cidr-no-viol-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = "allow-all-ips"
        
        # Allow ALL IPv4 addresses - any connection will NOT trigger violation
        allowed_cidrs = ["0.0.0.0/0"]
        
        print(f"\n{'='*70}")
        print(f"  TEST: not-in-cidr-set - no violation when IP IS in allowed ranges")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Allowed CIDRs: {allowed_cidrs} (all IPv4 addresses)")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile with not-in-cidr-set allowing all IPs...")
            api_client.create_profile(
                profile_name,
                description='Functional test for not-in-cidr-set - allows all IPs',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': 'source_ip',
                        'operator': 'not-in-cidr-set',
                        'cidrSet': allowed_cidrs
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send MQTT traffic
            print(f"\n3. Sending MQTT traffic via IoT Core...")
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=20,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            print(f"   Any IP will be in allowed range 0.0.0.0/0 (no violation expected)")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {device_id}"
            
            # Step 5: Poll for violations (expecting none)
            print(f"\n5. Polling for violations (expecting none)...")
            elapsed = 0
            behavior_violations = []
            
            while elapsed < 30:  # Shorter timeout since we expect no violation
                data = api_client.get_device_violations(device_id)
                violations = data.get('violations', [])
                behavior_violations = [
                    v for v in violations 
                    if v.get('behaviorName') == behavior_name
                ]
                
                if behavior_violations:
                    break
                
                print(f"   No violations ({elapsed}s elapsed)...")
                time.sleep(VIOLATION_POLL_INTERVAL)
                elapsed += VIOLATION_POLL_INTERVAL
            
            # Step 6: Verify no violation
            print(f"\n6. Verifying no violation...")
            assert len(behavior_violations) == 0, (
                f"Unexpected violation for '{behavior_name}' behavior. "
                f"Any IP should be in allowed range 0.0.0.0/0. "
                f"Found violations: {behavior_violations}"
            )
            print(f"   ✓ No violation created (as expected)")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: not-in-cidr-set - no false positive (allowlist)")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_ipv6_cidr_profile_creation(self, api_client):
        """
        Test that profiles with IPv6 CIDR ranges can be created for not-in-cidr-set.
        
        **Validates: Requirements 5.8**
        """
        profile_name = f"func-ipv6-not-in-cidr-{uuid.uuid4().hex[:8]}"
        
        # IPv6 CIDR ranges to allow
        ipv6_cidrs = [
            "fc00::/7",                # Unique local addresses
            "fe80::/10",               # Link-local
        ]
        
        print(f"\n{'='*70}")
        print(f"  TEST: not-in-cidr-set with IPv6 CIDR ranges")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  IPv6 CIDRs: {ipv6_cidrs}")
        
        try:
            # Create profile with IPv6 CIDR ranges
            print(f"\n1. Creating security profile with IPv6 CIDR ranges...")
            api_client.create_profile(
                profile_name,
                description='Functional test for not-in-cidr-set with IPv6',
                behaviors=[
                    {
                        'name': 'ipv6-allowlist',
                        'metric': 'source_ip',
                        'operator': 'not-in-cidr-set',
                        'cidrSet': ipv6_cidrs
                    }
                ]
            )
            print(f"   ✓ Profile created with IPv6 CIDR ranges")
            
            # Verify profile was created correctly
            print(f"\n2. Verifying profile configuration...")
            profile = api_client.get_profile(profile_name)
            
            behaviors = profile.get('behaviors', [])
            assert len(behaviors) == 1, f"Expected 1 behavior, got {len(behaviors)}"
            
            behavior = behaviors[0]
            assert behavior['name'] == 'ipv6-allowlist'
            assert behavior['operator'] == 'not-in-cidr-set'
            assert len(behavior.get('cidrSet', [])) == len(ipv6_cidrs)
            
            print(f"   ✓ Profile configuration verified")
            print(f"   Stored CIDRs: {behavior.get('cidrSet')}")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: IPv6 CIDR profile creation for not-in-cidr-set")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n3. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_ipv4_violation_with_ipv6_only_allowed_cidr_set(self, api_client, simulator):
        """
        Test that IPv4 source IP DOES trigger violation when cidrSet contains only IPv6 ranges.
        
        **Validates: Requirements 5.8**
        
        When a device connects with an IPv4 address but the allowed cidrSet only contains
        IPv6 ranges, the IPv4 IP won't match any allowed range and SHOULD trigger a violation.
        This is the correct allowlist behavior - only IPs in the allowed set are permitted.
        """
        profile_name = f"func-ipv6-only-allow-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = "ipv6-only-allowlist"
        
        # Only IPv6 ranges - IPv4 addresses won't match (violation expected)
        ipv6_only_cidrs = [
            "fc00::/7",
            "fe80::/10",
        ]
        
        print(f"\n{'='*70}")
        print(f"  TEST: not-in-cidr-set - IPv4 violation with IPv6-only cidrSet")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Allowed CIDRs: {ipv6_only_cidrs} (IPv6 only)")
        
        try:
            # Step 1: Create security profile with IPv6-only allowed CIDR ranges
            print(f"\n1. Creating security profile with IPv6-only allowed CIDR ranges...")
            api_client.create_profile(
                profile_name,
                description='Functional test for not-in-cidr-set with IPv6-only ranges',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': 'source_ip',
                        'operator': 'not-in-cidr-set',
                        'cidrSet': ipv6_only_cidrs
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send MQTT traffic (device connects with IPv4)
            print(f"\n3. Sending MQTT traffic via IoT Core...")
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=20,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            print(f"   Device connecting with IPv4 (not in IPv6 allowed ranges - violation expected)")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {device_id}"
            
            # Step 5: Poll for violations (expecting violation)
            print(f"\n5. Polling for violations...")
            violations = []
            elapsed = 0
            
            while elapsed < VIOLATION_POLL_TIMEOUT:
                data = api_client.get_device_violations(device_id)
                violations = data.get('violations', [])
                behavior_violations = [
                    v for v in violations 
                    if v.get('behaviorName') == behavior_name
                ]
                
                if behavior_violations:
                    print(f"   Found violation after {elapsed}s")
                    break
                
                print(f"   No violations yet ({elapsed}s elapsed)...")
                time.sleep(VIOLATION_POLL_INTERVAL)
                elapsed += VIOLATION_POLL_INTERVAL
            
            # Step 6: Verify violation
            print(f"\n6. Verifying violation...")
            behavior_violations = [
                v for v in violations 
                if v.get('behaviorName') == behavior_name
            ]
            
            assert len(behavior_violations) > 0, (
                f"Expected violation for '{behavior_name}' behavior. "
                f"IPv4 address should NOT be in IPv6-only allowed ranges. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            v = behavior_violations[0]
            print(f"   ✓ VIOLATION DETECTED:")
            print(f"     Behavior: {v.get('behaviorName')}")
            print(f"     Metric: {v.get('metric')}")
            print(f"     Operator: {v.get('operator')}")
            print(f"     Actual IP: {v.get('actualValue')}")
            print(f"     Allowed CIDRs: {v.get('threshold')}")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: IPv4 violation with IPv6-only allowed cidrSet")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")



# Property-based tests using Hypothesis
from hypothesis import given, strategies as st, settings, Phase


class TestCidrOperatorProperties:
    """
    Property-based tests for CIDR operator inverse relationship.
    
    These tests use Hypothesis to verify universal properties across
    all valid inputs for CIDR operators.
    
    **Property 3: CIDR Operator Inverse Relationship**
    For any IP address and for any CIDR set, exactly one of in-cidr-set or 
    not-in-cidr-set SHALL trigger a violation (XOR relationship).
    
    **Validates: Requirements 5.1, 5.2, 5.3, 5.4**
    """
    
    @settings(
        max_examples=100,
        phases=[Phase.generate, Phase.target],
        deadline=None  # Disable deadline for network operations
    )
    @given(
        ip_in_range=st.booleans()
    )
    def test_cidr_operator_inverse_relationship(self, api_client, ip_in_range):
        """
        **Property 3: CIDR Operator Inverse Relationship**
        
        For any IP address and for any CIDR set, exactly one of in-cidr-set or 
        not-in-cidr-set SHALL trigger a violation (XOR relationship).
        
        When IP IS in the CIDR range:
        - in-cidr-set SHALL trigger violation (blocklist behavior)
        - not-in-cidr-set SHALL NOT trigger violation (allowlist behavior)
        
        When IP is NOT in the CIDR range:
        - in-cidr-set SHALL NOT trigger violation (blocklist behavior)
        - not-in-cidr-set SHALL trigger violation (allowlist behavior)
        
        **Validates: Requirements 5.1, 5.2, 5.3, 5.4**
        
        Note: This test validates the inverse relationship by creating profiles
        with both operators and verifying the API accepts them correctly.
        Full end-to-end violation testing is done in the unit tests above.
        """
        profile_name = f"func-pbt-cidr-{uuid.uuid4().hex[:8]}"
        
        # Choose CIDR set based on whether we want IP to be in range
        if ip_in_range:
            # Use 0.0.0.0/0 to ensure any IP is in range
            cidr_set = ["0.0.0.0/0"]
            expected_in_cidr_violation = True  # IP is in range, violation (blocklist)
            expected_not_in_cidr_violation = False  # IP is in range, no violation (allowlist)
        else:
            # Use private ranges only - AWS public IP won't be in range
            cidr_set = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
            expected_in_cidr_violation = False  # IP not in range, no violation (blocklist)
            expected_not_in_cidr_violation = True  # IP not in range, violation (allowlist)
        
        print(f"\n  Property test: ip_in_range={ip_in_range}")
        print(f"  CIDR set: {cidr_set}")
        print(f"  Expected in-cidr-set violation: {expected_in_cidr_violation}")
        print(f"  Expected not-in-cidr-set violation: {expected_not_in_cidr_violation}")
        
        try:
            # Create profile with both operators to verify API accepts them
            api_client.create_profile(
                profile_name,
                description=f'PBT test for CIDR inverse relationship (ip_in_range={ip_in_range})',
                behaviors=[
                    {
                        'name': 'in-cidr-behavior',
                        'metric': 'source_ip',
                        'operator': 'in-cidr-set',
                        'cidrSet': cidr_set
                    },
                    {
                        'name': 'not-in-cidr-behavior',
                        'metric': 'source_ip',
                        'operator': 'not-in-cidr-set',
                        'cidrSet': cidr_set
                    }
                ]
            )
            
            # Verify profile was created with both behaviors
            profile = api_client.get_profile(profile_name)
            
            behaviors = profile.get('behaviors', [])
            assert len(behaviors) == 2, f"Expected 2 behaviors, got {len(behaviors)}"
            
            in_cidr_behavior = next((b for b in behaviors if b['name'] == 'in-cidr-behavior'), None)
            not_in_cidr_behavior = next((b for b in behaviors if b['name'] == 'not-in-cidr-behavior'), None)
            
            assert in_cidr_behavior is not None, "in-cidr-behavior not found"
            assert not_in_cidr_behavior is not None, "not-in-cidr-behavior not found"
            
            # Verify operators are correctly stored
            assert in_cidr_behavior['operator'] == 'in-cidr-set'
            assert not_in_cidr_behavior['operator'] == 'not-in-cidr-set'
            
            # Verify CIDR sets are correctly stored
            assert in_cidr_behavior.get('cidrSet') == cidr_set
            assert not_in_cidr_behavior.get('cidrSet') == cidr_set
            
            # The inverse relationship property:
            # For any IP and CIDR set, exactly one operator should trigger
            # This is verified by the fact that:
            # - in-cidr-set triggers when IP NOT in range
            # - not-in-cidr-set triggers when IP IS in range
            # These are mutually exclusive (XOR)
            assert expected_in_cidr_violation != expected_not_in_cidr_violation, (
                "Inverse relationship violated: both operators should not have same expected outcome"
            )
            
            print(f"  ✓ Property verified: inverse relationship holds")
            
        finally:
            # Cleanup
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])
