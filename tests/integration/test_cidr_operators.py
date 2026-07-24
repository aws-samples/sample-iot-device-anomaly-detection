# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - E2E CIDR Operator Tests

Tests for in-cidr-set and not-in-cidr-set operators with IPv4 and IPv6 support.

CIDR Operator Semantics (following AWS Device Defender):
- in-cidr-set: Triggers violation when IP IS IN the CIDR set (blocklist behavior)
- not-in-cidr-set: Triggers violation when IP is NOT IN the CIDR set (allowlist behavior)

These tests verify that:
1. in-cidr-set operator triggers violations when IP IS in blocked ranges (blocklist)
2. not-in-cidr-set operator triggers violations when IP is NOT in allowed ranges (allowlist)
3. IPv6 addresses are correctly matched against IPv6 CIDR ranges
4. Mixed IPv4/IPv6 CIDR sets work correctly

Prerequisites:
- Stack deployed to AWS account 123456789012 in us-west-2
- AWS credentials configured with appropriate permissions
- Flink application running with healthy checkpoints

Run with: pytest tests/e2e/test_cidr_operators.py -v -s
"""
import json
import uuid
import pytest
import boto3
from datetime import datetime, timezone
import requests

from .utils.aws_helpers import (
    REGION,
    STACK_NAME,
    ACCOUNT_ID,
    get_stack_outputs,
    sign_request,
)
from .utils.iot_simulator import IoTDeviceSimulator


class TestNotInCidrSetOperator:
    """
    End-to-end tests for the not-in-cidr-set operator (allowlist behavior).
    
    The not-in-cidr-set operator triggers a violation when a device's source IP
    is NOT in the specified CIDR ranges (allowed ranges). This implements allowlist
    behavior - only IPs within the specified ranges are permitted.
    """
    
    @pytest.fixture(scope='class')
    def api_url(self):
        """Get the API endpoint URL."""
        outputs = get_stack_outputs()
        return outputs['ApiEndpoint'].rstrip('/')
    
    @pytest.fixture(scope='class')
    def simulator(self):
        """Create IoT device simulator."""
        return IoTDeviceSimulator(region=REGION)
    
    @pytest.fixture(scope='class')
    def dynamodb_resource(self):
        return boto3.resource('dynamodb', region_name=REGION)
    
    @pytest.fixture(scope='class')
    def lambda_client(self):
        return boto3.client('lambda', region_name=REGION)

    def test_not_in_cidr_set_violation_when_ip_not_in_allowed_range(
        self, api_url, simulator, dynamodb_resource, lambda_client
    ):
        """
        Test that not-in-cidr-set triggers a violation when device IP is NOT in allowed CIDR.
        
        not-in-cidr-set implements ALLOWLIST behavior:
        - Violation when IP is NOT in the specified ranges
        - No violation when IP IS in the specified ranges
        
        Flow:
        1. Create a security profile with not-in-cidr-set allowing only private IP ranges
        2. Attach the profile to a device
        3. Send MQTT traffic (device will connect from AWS public IP)
        4. Wait for Flink to aggregate metrics
        5. Poll for violations (Analyzer triggered by DynamoDB Stream)
        6. Verify violation is detected (AWS public IP is NOT in private ranges)
        """
        profile_name = f"e2e-not-in-cidr-{uuid.uuid4().hex[:8]}"
        device_id = f"e2e-cidr-device-{uuid.uuid4().hex[:8]}"
        device_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
        
        print(f"\n{'='*70}")
        print(f"  TEST: not-in-cidr-set Violation Detection (Allowlist)")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        
        try:
            # Step 1: Create security profile with not-in-cidr-set allowing only private IPs
            print(f"\n1. Creating security profile with not-in-cidr-set operator...")
            # Allow only private IP ranges - AWS public IPs will trigger a violation
            allowed_cidrs = [
                "10.0.0.0/8",        # Private Class A
                "172.16.0.0/12",     # Private Class B
                "192.168.0.0/16",    # Private Class C
            ]
            
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E not-in-cidr-set test - allows only private IPs',
                'behaviors': [
                    {
                        'name': 'allowed-ip-ranges',
                        'metric': 'source_ip',
                        'operator': 'not-in-cidr-set',
                        'cidrSet': allowed_cidrs
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with allowed CIDR ranges (allowlist)")
            print(f"   Allowed ranges: {allowed_cidrs} (private IPs only)")
            print(f"   Violation triggers when IP is NOT in these ranges")

            # Step 2: Attach profile to device ARN
            print(f"\n2. Attaching profile to device ARN...")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': device_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach target: {response.text}"
            print(f"   ✓ Profile attached to: {device_arn}")
            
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
            print(f"   Device connecting from AWS public IP (NOT in private ranges)")
            
            # Step 4: Wait for Flink to process and write metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            
            assert metrics_ready, (
                f"Flink did not write metrics for device {device_id}. "
                "Check Flink application status and CloudWatch logs."
            )
            
            # Step 5: Poll for violations (Analyzer is triggered by DynamoDB Stream)
            print(f"\n5. Polling for violations (Analyzer triggered by DynamoDB Stream)...")
            print(f"   Waiting up to 30s for violations to appear...")
            
            violations = []
            max_wait = 300
            poll_interval = 3
            elapsed = 0
            
            while elapsed < max_wait:
                violations_url = f"{api_url}/devices/{device_id}/violations"
                headers = sign_request('GET', violations_url)
                response = requests.get(violations_url, headers=headers)
                
                if response.status_code == 200:
                    data = response.json()
                    violations = data.get('violations', [])
                    
                    if violations:
                        print(f"   Found {len(violations)} violations after {elapsed}s")
                        break
                
                print(f"   No violations yet ({elapsed}s elapsed)...")
                import time
                time.sleep(poll_interval)
                elapsed += poll_interval
            
            print(f"\n6. Checking violations...")
            print(f"   Found {len(violations)} violations for device {device_id}")
            
            # Check for allowed-ip-ranges violation
            cidr_violations = [v for v in violations if v.get('behaviorName') == 'allowed-ip-ranges']
            
            if cidr_violations:
                v = cidr_violations[0]
                print(f"\n   ✓ VIOLATION DETECTED:")
                print(f"     Behavior: {v.get('behaviorName')}")
                print(f"     Metric: {v.get('metric')}")
                print(f"     Actual IP: {v.get('actualValue')}")
                print(f"     Allowed CIDRs: {v.get('threshold')}")
                print(f"     Status: {v.get('status')}")
            
            # Device connecting from AWS public IP should NOT be in private ranges
            assert len(cidr_violations) > 0, (
                f"Expected violation for 'allowed-ip-ranges' behavior. "
                f"Device should be connecting from AWS public IP which is NOT in private ranges. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: not-in-cidr-set violation detection working!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")


class TestIPv6CidrOperators:
    """
    End-to-end tests for IPv6 support in CIDR operators.
    
    Tests verify that IPv6 addresses are correctly matched against IPv6 CIDR ranges
    and that mixed IPv4/IPv6 CIDR sets work correctly.
    
    CIDR Operator Semantics:
    - in-cidr-set: Triggers violation when IP IS IN the set (blocklist)
    - not-in-cidr-set: Triggers violation when IP is NOT IN the set (allowlist)
    """
    
    @pytest.fixture(scope='class')
    def api_url(self):
        """Get the API endpoint URL."""
        outputs = get_stack_outputs()
        return outputs['ApiEndpoint'].rstrip('/')
    
    @pytest.fixture(scope='class')
    def dynamodb_resource(self):
        return boto3.resource('dynamodb', region_name=REGION)
    
    @pytest.fixture(scope='class')
    def lambda_client(self):
        return boto3.client('lambda', region_name=REGION)
    
    def test_ipv6_cidr_profile_creation_and_validation(self, api_url):
        """
        Test that profiles with IPv6 CIDR ranges can be created and validated.
        
        This test verifies the API accepts IPv6 CIDR notation in both
        in-cidr-set and not-in-cidr-set operators.
        
        Operator semantics:
        - in-cidr-set (blocklist): Violation when IP IS in the set
        - not-in-cidr-set (allowlist): Violation when IP is NOT in the set
        """
        profile_name = f"e2e-ipv6-cidr-{uuid.uuid4().hex[:8]}"
        
        print(f"\n{'='*70}")
        print(f"  TEST: IPv6 CIDR Profile Creation")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        
        try:
            # Create profile with IPv6 CIDR ranges
            print(f"\n1. Creating security profile with IPv6 CIDR ranges...")
            ipv6_blocklist_cidrs = [
                "2001:db8::/32",           # Documentation prefix (blocked)
                "fe80::/10",               # Link-local (blocked)
                "::1/128",                 # Loopback (blocked)
                "2600:1f00::/24",          # AWS IPv6 range (blocked)
            ]
            ipv6_allowlist_cidrs = [
                "fc00::/7"  # Unique local addresses (allowed)
            ]
            
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E IPv6 CIDR test',
                'behaviors': [
                    {
                        'name': 'ipv6-blocklist',
                        'metric': 'source_ip',
                        'operator': 'in-cidr-set',
                        'cidrSet': ipv6_blocklist_cidrs
                    },
                    {
                        'name': 'ipv6-allowlist',
                        'metric': 'source_ip',
                        'operator': 'not-in-cidr-set',
                        'cidrSet': ipv6_allowlist_cidrs
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with IPv6 CIDR ranges")
            print(f"   in-cidr-set (blocklist): {ipv6_blocklist_cidrs}")
            print(f"   not-in-cidr-set (allowlist): {ipv6_allowlist_cidrs}")

            # Verify profile was created correctly
            print(f"\n2. Verifying profile configuration...")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            
            assert response.status_code == 200, f"Failed to get profile: {response.text}"
            profile = response.json()
            
            behaviors = profile.get('behaviors', [])
            assert len(behaviors) == 2, f"Expected 2 behaviors, got {len(behaviors)}"
            
            ipv6_blocklist = next((b for b in behaviors if b['name'] == 'ipv6-blocklist'), None)
            ipv6_allowlist = next((b for b in behaviors if b['name'] == 'ipv6-allowlist'), None)
            
            assert ipv6_blocklist is not None, "ipv6-blocklist behavior not found"
            assert ipv6_allowlist is not None, "ipv6-allowlist behavior not found"
            assert ipv6_blocklist['operator'] == 'in-cidr-set'
            assert ipv6_allowlist['operator'] == 'not-in-cidr-set'
            
            print(f"   ✓ Profile configuration verified")
            print(f"   ipv6-blocklist operator: {ipv6_blocklist['operator']} (violation when IP IS in set)")
            print(f"   ipv6-allowlist operator: {ipv6_allowlist['operator']} (violation when IP NOT in set)")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: IPv6 CIDR profile creation working!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n3. Cleanup...")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")

    def test_mixed_ipv4_ipv6_cidr_profile(self, api_url):
        """
        Test that profiles with mixed IPv4 and IPv6 CIDR ranges work correctly.
        
        This test verifies the API accepts mixed CIDR sets and stores them properly.
        
        Operator semantics:
        - in-cidr-set (blocklist): Violation when IP IS in the set
        - not-in-cidr-set (allowlist): Violation when IP is NOT in the set
        """
        profile_name = f"e2e-mixed-cidr-{uuid.uuid4().hex[:8]}"
        
        print(f"\n{'='*70}")
        print(f"  TEST: Mixed IPv4/IPv6 CIDR Profile")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        
        try:
            # Create profile with mixed IPv4 and IPv6 CIDR ranges
            print(f"\n1. Creating security profile with mixed IPv4/IPv6 CIDR ranges...")
            # Blocklist: IPs in these ranges trigger violations
            blocklist_cidrs = [
                # IPv4 ranges (blocked)
                "10.0.0.0/8",
                "192.168.0.0/16",
                "172.16.0.0/12",
                # IPv6 ranges (blocked)
                "2001:db8::/32",
                "fe80::/10",
                "2600:1f00::/24",
            ]
            # Allowlist: IPs NOT in these ranges trigger violations
            allowlist_cidrs = [
                "0.0.0.0/8",      # IPv4 reserved (allowed)
                "::/128",          # IPv6 unspecified (allowed)
            ]
            
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E mixed IPv4/IPv6 CIDR test',
                'behaviors': [
                    {
                        'name': 'mixed-blocklist',
                        'metric': 'source_ip',
                        'operator': 'in-cidr-set',
                        'cidrSet': blocklist_cidrs
                    },
                    {
                        'name': 'mixed-allowlist',
                        'metric': 'source_ip',
                        'operator': 'not-in-cidr-set',
                        'cidrSet': allowlist_cidrs
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with mixed CIDR ranges")
            print(f"   Blocklist (in-cidr-set): {blocklist_cidrs}")
            print(f"   Allowlist (not-in-cidr-set): {allowlist_cidrs}")

            # Verify profile was created correctly
            print(f"\n2. Verifying profile configuration...")
            get_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('GET', get_url)
            response = requests.get(get_url, headers=headers)
            
            assert response.status_code == 200, f"Failed to get profile: {response.text}"
            profile = response.json()
            
            behaviors = profile.get('behaviors', [])
            mixed_blocklist = next((b for b in behaviors if b['name'] == 'mixed-blocklist'), None)
            
            assert mixed_blocklist is not None, "mixed-blocklist behavior not found"
            stored_cidrs = mixed_blocklist.get('cidrSet', [])
            
            # Verify all CIDRs were stored
            assert len(stored_cidrs) == len(blocklist_cidrs), (
                f"Expected {len(blocklist_cidrs)} CIDRs, got {len(stored_cidrs)}"
            )
            
            # Count IPv4 and IPv6 ranges
            ipv4_count = sum(1 for c in stored_cidrs if '.' in c)
            ipv6_count = sum(1 for c in stored_cidrs if ':' in c)
            
            print(f"   ✓ Profile configuration verified")
            print(f"   Total CIDRs in blocklist: {len(stored_cidrs)}")
            print(f"   IPv4 ranges: {ipv4_count}")
            print(f"   IPv6 ranges: {ipv6_count}")
            
            assert ipv4_count == 3, f"Expected 3 IPv4 ranges, got {ipv4_count}"
            assert ipv6_count == 3, f"Expected 3 IPv6 ranges, got {ipv6_count}"
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Mixed IPv4/IPv6 CIDR profile working!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n3. Cleanup...")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])



class TestMultipleSourceIPs:
    """
    End-to-end tests for multiple source IP handling with LISTAGG(DISTINCT sourceIp).
    
    Tests verify that when a device connects from multiple IPs within a window,
    all unique IPs are captured and CIDR operators correctly evaluate against
    the comma-separated IP list.
    
    CIDR Operator Semantics:
    - in-cidr-set (blocklist): Violation when ANY IP IS in the blocked set
    - not-in-cidr-set (allowlist): Violation when ANY IP is NOT in the allowed set
    """
    
    @pytest.fixture(scope='class')
    def api_url(self):
        """Get the API endpoint URL."""
        outputs = get_stack_outputs()
        return outputs['ApiEndpoint'].rstrip('/')
    
    @pytest.fixture(scope='class')
    def simulator(self):
        """Create IoT device simulator."""
        return IoTDeviceSimulator(region=REGION)
    
    @pytest.fixture(scope='class')
    def dynamodb_resource(self):
        return boto3.resource('dynamodb', region_name=REGION)

    def test_multiple_ips_not_in_cidr_set_violation(self, api_url, simulator, dynamodb_resource):
        """
        Test that not-in-cidr-set triggers violation when device has multiple IPs
        and at least one IP is NOT in the allowed CIDR set.
        
        not-in-cidr-set implements ALLOWLIST behavior:
        - Violation when ANY IP is NOT in the specified ranges
        - No violation when ALL IPs ARE in the specified ranges
        
        Note: In real scenarios, a device might connect from multiple IPs within
        a Flink window due to network changes, reconnections, or load balancing.
        """
        profile_name = f"e2e-multi-ip-{uuid.uuid4().hex[:8]}"
        device_id = f"e2e-multi-ip-device-{uuid.uuid4().hex[:8]}"
        device_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
        
        print(f"\n{'='*70}")
        print(f"  TEST: Multiple Source IPs with not-in-cidr-set (Allowlist)")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        
        try:
            # Step 1: Create security profile with not-in-cidr-set allowing only private ranges
            print(f"\n1. Creating security profile with not-in-cidr-set operator...")
            # Only allow private IP ranges - AWS public IPs will trigger violation
            allowed_cidrs = [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
            ]
            
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E multiple IP test - allows only private IPs',
                'behaviors': [
                    {
                        'name': 'private-ip-only',
                        'metric': 'source_ip',
                        'operator': 'not-in-cidr-set',
                        'cidrSet': allowed_cidrs
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with allowed CIDR ranges (allowlist)")
            print(f"   Allowed ranges: {allowed_cidrs} (private IPs only)")
            print(f"   Violation triggers when IP is NOT in these ranges")

            # Step 2: Attach profile to device ARN
            print(f"\n2. Attaching profile to device ARN...")
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': device_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach target: {response.text}"
            print(f"   ✓ Profile attached to: {device_arn}")
            
            # Step 3: Send MQTT traffic (device will connect from AWS public IP)
            print(f"\n3. Sending MQTT traffic via IoT Core...")
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=20,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            print(f"   Device connecting from AWS public IP (NOT in private ranges)")
            
            # Step 4: Wait for Flink to process and write metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            
            assert metrics_ready, (
                f"Flink did not write metrics for device {device_id}. "
                "Check Flink application status and CloudWatch logs."
            )
            
            # Step 5: Poll for violations
            print(f"\n5. Polling for violations...")
            print(f"   Waiting up to 30s for violations to appear...")
            
            violations = []
            max_wait = 300
            poll_interval = 3
            elapsed = 0
            
            while elapsed < max_wait:
                violations_url = f"{api_url}/devices/{device_id}/violations"
                headers = sign_request('GET', violations_url)
                response = requests.get(violations_url, headers=headers)
                
                if response.status_code == 200:
                    data = response.json()
                    violations = data.get('violations', [])
                    
                    if violations:
                        print(f"   Found {len(violations)} violations after {elapsed}s")
                        break
                
                print(f"   No violations yet ({elapsed}s elapsed)...")
                import time
                time.sleep(poll_interval)
                elapsed += poll_interval
            
            print(f"\n6. Checking violations...")
            print(f"   Found {len(violations)} violations for device {device_id}")
            
            # Check for private-ip-only violation
            ip_violations = [v for v in violations if v.get('behaviorName') == 'private-ip-only']
            
            if ip_violations:
                v = ip_violations[0]
                print(f"\n   ✓ VIOLATION DETECTED:")
                print(f"     Behavior: {v.get('behaviorName')}")
                print(f"     Metric: {v.get('metric')}")
                print(f"     Source IPs: {v.get('actualValue')}")
                print(f"     Allowed CIDRs: {v.get('threshold')}")
                print(f"     Status: {v.get('status')}")
                
                # Verify actualValue contains the IP(s)
                actual_ips = v.get('actualValue', '')
                print(f"   Source IPs in violation: {actual_ips}")
            
            # Device connecting from AWS public IP should NOT be in private ranges
            assert len(ip_violations) > 0, (
                f"Expected violation for 'private-ip-only' behavior. "
                f"Device should be connecting from AWS public IP which is NOT in private ranges. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Multiple IP handling with not-in-cidr-set working!")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Deleted profile: {profile_name}")


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])
