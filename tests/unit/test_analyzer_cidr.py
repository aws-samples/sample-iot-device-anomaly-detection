# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Analyzer CIDR Tests

Property-based and unit tests for CIDR matching and IP address handling.
"""
import os
import pytest
from unittest.mock import MagicMock, patch
from hypothesis import given, strategies as st, settings, assume

# Set environment variables before importing analyzer
os.environ['PROFILES_TABLE'] = 'test-profiles'
os.environ['VIOLATIONS_TABLE'] = 'test-violations'
os.environ['DEVICE_GROUPS_TABLE'] = 'test-device-groups'
os.environ['ALERT_TOPIC_ARN'] = 'arn:aws:sns:us-west-2:123456789012:test-topic'
os.environ['AWS_REGION'] = 'us-west-2'
os.environ['AWS_ACCOUNT_ID'] = '123456789012'

from src.analyzer import is_ip_in_cidr_set, check_rule_behaviors


# =============================================================================
# STRATEGIES
# =============================================================================

ipv4_st = st.tuples(
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255)
).map(lambda t: f"{t[0]}.{t[1]}.{t[2]}.{t[3]}")

cidr_st = st.tuples(
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=8, max_value=32)
).map(lambda t: f"{t[0]}.{t[1]}.{t[2]}.{t[3]}/{t[4]}")

behavior_name_st = st.text(
    min_size=1, max_size=32,
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='_-')
).filter(lambda x: x.strip() == x and len(x) > 0)


# =============================================================================
# Unit Tests: CIDR Matching
# =============================================================================

class TestIsIpInCidrSet:
    """Unit tests for CIDR matching."""
    
    def test_ip_in_single_cidr(self):
        """IP within a single CIDR range returns True."""
        assert is_ip_in_cidr_set('192.168.1.100', ['192.168.1.0/24']) is True
    
    def test_ip_not_in_single_cidr(self):
        """IP outside a single CIDR range returns False."""
        assert is_ip_in_cidr_set('10.0.0.1', ['192.168.1.0/24']) is False
    
    def test_ip_in_one_of_multiple_cidrs(self):
        """IP within one of multiple CIDR ranges returns True."""
        cidrs = ['192.168.1.0/24', '10.0.0.0/8', '172.16.0.0/12']
        assert is_ip_in_cidr_set('10.0.0.1', cidrs) is True
    
    def test_ip_not_in_any_cidr(self):
        """IP outside all CIDR ranges returns False."""
        cidrs = ['192.168.1.0/24', '10.0.0.0/8']
        assert is_ip_in_cidr_set('8.8.8.8', cidrs) is False
    
    def test_empty_cidr_set(self):
        """Empty CIDR set returns False."""
        assert is_ip_in_cidr_set('192.168.1.1', []) is False
    
    def test_exact_network_address(self):
        """Network address itself is in the CIDR range."""
        assert is_ip_in_cidr_set('192.168.1.0', ['192.168.1.0/24']) is True
    
    def test_broadcast_address(self):
        """Broadcast address is in the CIDR range."""
        assert is_ip_in_cidr_set('192.168.1.255', ['192.168.1.0/24']) is True


# =============================================================================
# In-CIDR-Set Operator Tests
# =============================================================================

class TestInCidrSetOperatorIPv4:
    """
    Property 5: In-CIDR-Set Operator Semantics (IPv4)
    
    in-cidr-set triggers violation when IP IS in the CIDR set (blocklist behavior).
    
    **Validates: Requirements 6.4**
    """
    
    @given(
        ip=ipv4_st,
        cidr_list=st.lists(cidr_st, min_size=1, max_size=5),
        behavior_name=behavior_name_st,
    )
    @settings(max_examples=100)
    def test_in_cidr_set_violation_when_in_range(self, ip, cidr_list, behavior_name):
        """in-cidr-set creates violation when IP IS in any CIDR range (blocklist)."""
        metrics = {'sourceIps': ip}
        behaviors = [{
            'name': behavior_name,
            'metric': 'source_ip',
            'operator': 'in-cidr-set',
            'cidrSet': cidr_list
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        ip_in_range = is_ip_in_cidr_set(ip, cidr_list)
        
        if ip_in_range:
            # IP is in blocked range - violation
            assert len(violations) == 1
            assert violations[0][0]['name'] == behavior_name
        else:
            # IP is not in blocked range - no violation
            assert len(violations) == 0


class TestNotInCidrSetViolationDetection:
    """
    Property 3: Not-In-CIDR-Set Operator Semantics
    
    not-in-cidr-set triggers violation when IP is NOT in the CIDR set (allowlist behavior).
    
    **Validates: Requirements 8.1, 8.2**
    """
    
    @given(
        ip=ipv4_st,
        cidr_list=st.lists(cidr_st, min_size=1, max_size=5),
        behavior_name=behavior_name_st,
    )
    @settings(max_examples=100)
    def test_not_in_cidr_set_violation_when_not_in_range(self, ip, cidr_list, behavior_name):
        """not-in-cidr-set creates violation when IP is NOT in any CIDR range (allowlist)."""
        metrics = {'sourceIps': ip}
        behaviors = [{
            'name': behavior_name,
            'metric': 'source_ip',
            'operator': 'not-in-cidr-set',
            'cidrSet': cidr_list
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        ip_in_range = is_ip_in_cidr_set(ip, cidr_list)
        
        if not ip_in_range:
            # IP is not in allowed range - violation
            assert len(violations) == 1
            assert violations[0][0]['name'] == behavior_name
        else:
            # IP is in allowed range - no violation
            assert len(violations) == 0


class TestCidrSetOperatorInverseRelationship:
    """
    Property 6: Inverse Relationship Between Operators
    
    **Validates: Requirements 8.3**
    """
    
    @given(
        ip=ipv4_st,
        cidr_list=st.lists(cidr_st, min_size=1, max_size=5),
        behavior_name=behavior_name_st,
    )
    @settings(max_examples=100)
    def test_operators_are_inverse(self, ip, cidr_list, behavior_name):
        """in-cidr-set and not-in-cidr-set are inverse operations."""
        metrics = {'sourceIps': ip}
        
        in_cidr_behaviors = [{
            'name': behavior_name,
            'metric': 'source_ip',
            'operator': 'in-cidr-set',
            'cidrSet': cidr_list
        }]
        
        not_in_cidr_behaviors = [{
            'name': behavior_name,
            'metric': 'source_ip',
            'operator': 'not-in-cidr-set',
            'cidrSet': cidr_list
        }]
        
        in_violations = check_rule_behaviors(metrics, in_cidr_behaviors)
        not_in_violations = check_rule_behaviors(metrics, not_in_cidr_behaviors)
        
        # Exactly one should have a violation
        assert (len(in_violations) > 0) != (len(not_in_violations) > 0)


# =============================================================================
# Edge Cases
# =============================================================================

class TestInCidrSetEdgeCases:
    """Unit tests for in-cidr-set operator edge cases (blocklist behavior)."""
    
    def test_empty_cidr_set_never_violates(self):
        """Empty cidrSet means no IP is blocked, so never violates."""
        metrics = {'sourceIps': '192.168.1.1'}
        behaviors = [{
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'in-cidr-set',
            'cidrSet': []
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        assert len(violations) == 0
    
    def test_single_host_cidr(self):
        """Single host CIDR (/32) blocks exactly one IP."""
        metrics = {'sourceIps': '192.168.1.1'}
        behaviors = [{
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'in-cidr-set',
            'cidrSet': ['192.168.1.1/32']
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        assert len(violations) == 1  # IP is in blocked set, violation
    
    def test_single_host_cidr_no_match(self):
        """Single host CIDR (/32) doesn't match different IP."""
        metrics = {'sourceIps': '192.168.1.2'}
        behaviors = [{
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'in-cidr-set',
            'cidrSet': ['192.168.1.1/32']
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        assert len(violations) == 0  # IP is not in blocked set, no violation


class TestNotInCidrSetEdgeCases:
    """Unit tests for not-in-cidr-set operator edge cases (allowlist behavior)."""
    
    def test_empty_cidr_set_always_violates(self):
        """Empty cidrSet means no IP is allowed, so always violates."""
        metrics = {'sourceIps': '192.168.1.1'}
        behaviors = [{
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'not-in-cidr-set',
            'cidrSet': []
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        assert len(violations) == 1
    
    def test_single_host_cidr_allowed(self):
        """Single host CIDR (/32) allows exactly one IP."""
        metrics = {'sourceIps': '192.168.1.1'}
        behaviors = [{
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'not-in-cidr-set',
            'cidrSet': ['192.168.1.1/32']
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        assert len(violations) == 0  # IP is in allowed set, no violation


# =============================================================================
# Multiple IP Address Handling
# =============================================================================

class TestMultipleIPAddressHandling:
    """
    Property: Multiple IP Address Handling
    
    Tests for comma-separated IP addresses in sourceIps field.
    
    For in-cidr-set (blocklist): violation if ANY IP is in blocked set
    For not-in-cidr-set (allowlist): violation if ANY IP is NOT in allowed set
    """
    
    def test_multiple_ips_all_in_cidr_blocklist(self):
        """All IPs in blocked CIDR set - violation (blocklist)."""
        metrics = {'sourceIps': '192.168.1.1,192.168.1.2,192.168.1.3'}
        behaviors = [{
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'in-cidr-set',
            'cidrSet': ['192.168.1.0/24']
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        assert len(violations) == 1  # IPs are in blocked set
    
    def test_multiple_ips_one_in_cidr_blocklist(self):
        """One IP in blocked CIDR set - violation (blocklist)."""
        metrics = {'sourceIps': '192.168.1.1,10.0.0.1,8.8.8.8'}
        behaviors = [{
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'in-cidr-set',
            'cidrSet': ['192.168.1.0/24']
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        assert len(violations) == 1  # One IP is in blocked set
    
    def test_multiple_ips_none_in_cidr_blocklist(self):
        """No IPs in blocked CIDR set - no violation (blocklist)."""
        metrics = {'sourceIps': '10.0.0.1,8.8.8.8'}
        behaviors = [{
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'in-cidr-set',
            'cidrSet': ['192.168.1.0/24']
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        assert len(violations) == 0  # No IPs in blocked set
    
    def test_multiple_ips_all_in_cidr_allowlist(self):
        """All IPs in allowed CIDR set - no violation (allowlist)."""
        metrics = {'sourceIps': '192.168.1.1,192.168.1.2'}
        behaviors = [{
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'not-in-cidr-set',
            'cidrSet': ['192.168.1.0/24']
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        assert len(violations) == 0  # All IPs in allowed set
    
    def test_multiple_ips_one_not_in_cidr_allowlist(self):
        """One IP not in allowed CIDR set - violation (allowlist)."""
        metrics = {'sourceIps': '192.168.1.1,10.0.0.1'}
        behaviors = [{
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'not-in-cidr-set',
            'cidrSet': ['192.168.1.0/24']
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        assert len(violations) == 1  # One IP not in allowed set
