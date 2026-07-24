# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Functional API Validation Tests

Tests for API validation of behavior configurations.

These tests verify that:
1. API accepts all valid metric/operator combinations
2. API rejects invalid metric/operator combinations with 400 Bad Request
3. API rejects missing required fields (threshold, cidrSet)
4. Update validation matches create validation

**Validates: Requirements 6.1-6.8**

Run with: pytest tests/functional/test_api_validation.py -v -s
"""
import uuid
import pytest
from hypothesis import given, strategies as st, settings

from examples.utils.api_client import APIError


# Metric categories
COUNTER_METRICS = [
    'messages_sent',
    'messages_received',
    'bytes_sent',
    'bytes_received',
    'connection_attempts',
    'disconnects',
    'auth_failures',
]

GAUGE_METRICS = [
    'max_message_size',
    'min_message_size',
    'disconnect_duration',
]

# All numeric metrics (valid for less-than/greater-than)
NUMERIC_METRICS = COUNTER_METRICS + GAUGE_METRICS

# Numeric operators
NUMERIC_OPERATORS = ['less-than', 'greater-than']

# CIDR operators (valid only for source_ip)
CIDR_OPERATORS = ['in-cidr-set', 'not-in-cidr-set']


class TestValidCombinations:
    """
    Tests that API accepts all valid metric/operator combinations.
    
    Valid combinations:
    - All numeric metrics with less-than and greater-than operators
    - source_ip with in-cidr-set and not-in-cidr-set operators
    
    **Validates: Requirements 6.1, 6.2, 6.3**
    """
    
    @pytest.mark.parametrize("metric", NUMERIC_METRICS)
    @pytest.mark.parametrize("operator", NUMERIC_OPERATORS)
    def test_numeric_metric_with_numeric_operator_accepted(
        self, api_client, metric, operator
    ):
        """
        Test that API accepts numeric metrics with less-than and greater-than operators.
        
        **Validates: Requirement 6.1**
        """
        profile_name = f"func-valid-{metric[:8]}-{operator[:2]}-{uuid.uuid4().hex[:6]}"
        behavior_name = f"{metric}-behavior"
        
        print(f"\n  Testing: {metric} with {operator} operator")
        
        try:
            # Create profile with valid combination
            response = api_client.request_raw(
                'POST',
                '/security-profiles',
                body={
                    'profileName': profile_name,
                    'description': f'API validation test for {metric} with {operator}',
                    'behaviors': [
                        {
                            'name': behavior_name,
                            'metric': metric,
                            'operator': operator,
                            'threshold': 100
                        }
                    ]
                }
            )
            
            assert response.status_code == 200, (
                f"Expected 200 for valid combination {metric}/{operator}, "
                f"got {response.status_code}: {response.text}"
            )
            print(f"   ✓ API accepted {metric} with {operator}")
            
        finally:
            # Cleanup
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
    
    def test_source_ip_with_in_cidr_set_accepted(self, api_client):
        """
        Test that API accepts source_ip metric with in-cidr-set operator.
        
        **Validates: Requirement 6.2**
        """
        profile_name = f"func-valid-ip-in-cidr-{uuid.uuid4().hex[:8]}"
        
        print(f"\n  Testing: source_ip with in-cidr-set operator")
        
        try:
            response = api_client.request_raw(
                'POST',
                '/security-profiles',
                body={
                    'profileName': profile_name,
                    'description': 'API validation test for source_ip with in-cidr-set',
                    'behaviors': [
                        {
                            'name': 'ip-allowlist',
                            'metric': 'source_ip',
                            'operator': 'in-cidr-set',
                            'cidrSet': ['10.0.0.0/8', '192.168.0.0/16']
                        }
                    ]
                }
            )
            
            assert response.status_code == 200, (
                f"Expected 200 for source_ip with in-cidr-set, "
                f"got {response.status_code}: {response.text}"
            )
            print(f"   ✓ API accepted source_ip with in-cidr-set")
            
        finally:
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
    
    def test_source_ip_with_not_in_cidr_set_accepted(self, api_client):
        """
        Test that API accepts source_ip metric with not-in-cidr-set operator.
        
        **Validates: Requirement 6.3**
        """
        profile_name = f"func-valid-ip-not-in-cidr-{uuid.uuid4().hex[:8]}"
        
        print(f"\n  Testing: source_ip with not-in-cidr-set operator")
        
        try:
            response = api_client.request_raw(
                'POST',
                '/security-profiles',
                body={
                    'profileName': profile_name,
                    'description': 'API validation test for source_ip with not-in-cidr-set',
                    'behaviors': [
                        {
                            'name': 'ip-blocklist',
                            'metric': 'source_ip',
                            'operator': 'not-in-cidr-set',
                            'cidrSet': ['192.168.1.0/24']
                        }
                    ]
                }
            )
            
            assert response.status_code == 200, (
                f"Expected 200 for source_ip with not-in-cidr-set, "
                f"got {response.status_code}: {response.text}"
            )
            print(f"   ✓ API accepted source_ip with not-in-cidr-set")
            
        finally:
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
    
    def test_profile_with_multiple_valid_behaviors(self, api_client):
        """
        Test that API accepts a profile with multiple valid behaviors.
        
        **Validates: Requirements 6.1, 6.2, 6.3**
        """
        profile_name = f"func-multi-behavior-{uuid.uuid4().hex[:8]}"
        
        print(f"\n  Testing: Profile with multiple valid behaviors")
        
        try:
            response = api_client.request_raw(
                'POST',
                '/security-profiles',
                body={
                    'profileName': profile_name,
                    'description': 'API validation test with multiple behaviors',
                    'behaviors': [
                        {
                            'name': 'messages-limit',
                            'metric': 'messages_sent',
                            'operator': 'greater-than',
                            'threshold': 1000
                        },
                        {
                            'name': 'bytes-min',
                            'metric': 'bytes_received',
                            'operator': 'less-than',
                            'threshold': 100
                        },
                        {
                            'name': 'ip-allowlist',
                            'metric': 'source_ip',
                            'operator': 'in-cidr-set',
                            'cidrSet': ['10.0.0.0/8']
                        }
                    ]
                }
            )
            
            assert response.status_code == 200, (
                f"Expected 200 for profile with multiple valid behaviors, "
                f"got {response.status_code}: {response.text}"
            )
            print(f"   ✓ API accepted profile with multiple valid behaviors")
            
            # Verify all behaviors were stored
            profile = api_client.get_profile(profile_name)
            assert len(profile.get('behaviors', [])) == 3
            print(f"   ✓ All 3 behaviors stored correctly")
            
        finally:
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass



class TestInvalidCombinations:
    """
    Tests that API rejects invalid metric/operator combinations.
    
    Invalid combinations:
    - CIDR operators (in-cidr-set, not-in-cidr-set) with numeric metrics
    
    **Validates: Requirements 6.4, 6.5**
    """
    
    @pytest.mark.parametrize("metric", NUMERIC_METRICS)
    def test_in_cidr_set_rejected_for_numeric_metrics(self, api_client, metric):
        """
        Test that API rejects in-cidr-set operator for numeric metrics.
        
        **Validates: Requirement 6.4**
        """
        profile_name = f"func-invalid-{metric[:8]}-in-cidr-{uuid.uuid4().hex[:6]}"
        
        print(f"\n  Testing: {metric} with in-cidr-set (should be rejected)")
        
        response = api_client.request_raw(
            'POST',
            '/security-profiles',
            body={
                'profileName': profile_name,
                'description': f'Invalid combination test for {metric} with in-cidr-set',
                'behaviors': [
                    {
                        'name': f'{metric}-invalid',
                        'metric': metric,
                        'operator': 'in-cidr-set',
                        'cidrSet': ['10.0.0.0/8']
                    }
                ]
            }
        )
        
        assert response.status_code == 400, (
            f"Expected 400 Bad Request for {metric} with in-cidr-set, "
            f"got {response.status_code}: {response.text}"
        )
        
        # Verify error message mentions the invalid combination
        error_response = response.json() if response.text else {}
        error_message = error_response.get('message', response.text).lower()
        
        # Check that error message is informative
        assert 'in-cidr-set' in error_message or 'cidr' in error_message or 'source_ip' in error_message or 'invalid' in error_message, (
            f"Error message should mention the invalid operator/metric combination. "
            f"Got: {error_response}"
        )
        
        print(f"   ✓ API rejected {metric} with in-cidr-set (400 Bad Request)")
    
    @pytest.mark.parametrize("metric", NUMERIC_METRICS)
    def test_not_in_cidr_set_rejected_for_numeric_metrics(self, api_client, metric):
        """
        Test that API rejects not-in-cidr-set operator for numeric metrics.
        
        **Validates: Requirement 6.5**
        """
        profile_name = f"func-invalid-{metric[:8]}-not-cidr-{uuid.uuid4().hex[:6]}"
        
        print(f"\n  Testing: {metric} with not-in-cidr-set (should be rejected)")
        
        response = api_client.request_raw(
            'POST',
            '/security-profiles',
            body={
                'profileName': profile_name,
                'description': f'Invalid combination test for {metric} with not-in-cidr-set',
                'behaviors': [
                    {
                        'name': f'{metric}-invalid',
                        'metric': metric,
                        'operator': 'not-in-cidr-set',
                        'cidrSet': ['192.168.0.0/16']
                    }
                ]
            }
        )
        
        assert response.status_code == 400, (
            f"Expected 400 Bad Request for {metric} with not-in-cidr-set, "
            f"got {response.status_code}: {response.text}"
        )
        
        # Verify error message mentions the invalid combination
        error_response = response.json() if response.text else {}
        error_message = error_response.get('message', response.text).lower()
        
        assert 'not-in-cidr-set' in error_message or 'cidr' in error_message or 'source_ip' in error_message or 'invalid' in error_message, (
            f"Error message should mention the invalid operator/metric combination. "
            f"Got: {error_response}"
        )
        
        print(f"   ✓ API rejected {metric} with not-in-cidr-set (400 Bad Request)")
    
    def test_profile_rejected_if_any_behavior_invalid(self, api_client):
        """
        Test that API rejects entire profile if any behavior has invalid combination.
        
        **Validates: Requirements 6.4, 6.5**
        """
        profile_name = f"func-mixed-invalid-{uuid.uuid4().hex[:8]}"
        
        print(f"\n  Testing: Profile with one valid and one invalid behavior")
        
        response = api_client.request_raw(
            'POST',
            '/security-profiles',
            body={
                'profileName': profile_name,
                'description': 'Profile with mixed valid/invalid behaviors',
                'behaviors': [
                    {
                        'name': 'valid-behavior',
                        'metric': 'messages_sent',
                        'operator': 'greater-than',
                        'threshold': 100
                    },
                    {
                        'name': 'invalid-behavior',
                        'metric': 'bytes_sent',  # Numeric metric
                        'operator': 'in-cidr-set',  # CIDR operator - invalid!
                        'cidrSet': ['10.0.0.0/8']
                    }
                ]
            }
        )
        
        assert response.status_code == 400, (
            f"Expected 400 Bad Request for profile with invalid behavior, "
            f"got {response.status_code}: {response.text}"
        )
        
        print(f"   ✓ API rejected profile with invalid behavior combination")
        
        # Verify profile was not created
        get_response = api_client.request_raw('GET', f'/security-profiles/{profile_name}')
        
        assert get_response.status_code == 404, (
            f"Profile should not exist after rejected creation, "
            f"got {get_response.status_code}"
        )
        print(f"   ✓ Profile was not created")



class TestRequiredFields:
    """
    Tests that API rejects behaviors with missing required fields.
    
    Required fields:
    - threshold: Required for less-than and greater-than operators
    - cidrSet: Required for in-cidr-set and not-in-cidr-set operators
    
    **Validates: Requirements 6.6, 6.7, 6.8**
    """
    
    @pytest.mark.parametrize("operator", NUMERIC_OPERATORS)
    def test_missing_threshold_rejected_for_numeric_operators(self, api_client, operator):
        """
        Test that API rejects behaviors with numeric operators but missing threshold.
        
        **Validates: Requirement 6.6**
        """
        profile_name = f"func-no-threshold-{operator[:2]}-{uuid.uuid4().hex[:8]}"
        
        print(f"\n  Testing: {operator} operator without threshold (should be rejected)")
        
        response = api_client.request_raw(
            'POST',
            '/security-profiles',
            body={
                'profileName': profile_name,
                'description': f'Missing threshold test for {operator}',
                'behaviors': [
                    {
                        'name': 'missing-threshold',
                        'metric': 'messages_sent',
                        'operator': operator
                        # threshold is missing!
                    }
                ]
            }
        )
        
        assert response.status_code == 400, (
            f"Expected 400 Bad Request for {operator} without threshold, "
            f"got {response.status_code}: {response.text}"
        )
        
        # Verify error message mentions threshold
        error_response = response.json() if response.text else {}
        error_message = error_response.get('message', response.text).lower()
        
        assert 'threshold' in error_message or 'required' in error_message, (
            f"Error message should mention missing threshold. Got: {error_response}"
        )
        
        print(f"   ✓ API rejected {operator} without threshold (400 Bad Request)")
    
    @pytest.mark.parametrize("operator", CIDR_OPERATORS)
    def test_missing_cidr_set_rejected_for_cidr_operators(self, api_client, operator):
        """
        Test that API rejects behaviors with CIDR operators but missing cidrSet.
        
        **Validates: Requirement 6.7**
        """
        profile_name = f"func-no-cidrset-{operator[:6]}-{uuid.uuid4().hex[:8]}"
        
        print(f"\n  Testing: {operator} operator without cidrSet (should be rejected)")
        
        response = api_client.request_raw(
            'POST',
            '/security-profiles',
            body={
                'profileName': profile_name,
                'description': f'Missing cidrSet test for {operator}',
                'behaviors': [
                    {
                        'name': 'missing-cidrset',
                        'metric': 'source_ip',
                        'operator': operator
                        # cidrSet is missing!
                    }
                ]
            }
        )
        
        assert response.status_code == 400, (
            f"Expected 400 Bad Request for {operator} without cidrSet, "
            f"got {response.status_code}: {response.text}"
        )
        
        # Verify error message mentions cidrSet
        error_response = response.json() if response.text else {}
        error_message = error_response.get('message', response.text).lower()
        
        assert 'cidrset' in error_message or 'cidr' in error_message or 'required' in error_message, (
            f"Error message should mention missing cidrSet. Got: {error_response}"
        )
        
        print(f"   ✓ API rejected {operator} without cidrSet (400 Bad Request)")
    
    def test_update_validation_matches_create_validation(self, api_client):
        """
        Test that PUT validation matches POST validation for invalid combinations.
        
        **Validates: Requirement 6.8**
        
        Flow:
        1. Create a valid profile
        2. Try to update it with an invalid behavior
        3. Verify update is rejected with 400 Bad Request
        """
        profile_name = f"func-update-validation-{uuid.uuid4().hex[:8]}"
        
        print(f"\n  Testing: Update validation matches create validation")
        
        try:
            # Step 1: Create a valid profile
            print(f"\n  1. Creating valid profile...")
            response = api_client.request_raw(
                'POST',
                '/security-profiles',
                body={
                    'profileName': profile_name,
                    'description': 'Valid profile for update validation test',
                    'behaviors': [
                        {
                            'name': 'valid-behavior',
                            'metric': 'messages_sent',
                            'operator': 'greater-than',
                            'threshold': 100
                        }
                    ]
                }
            )
            
            assert response.status_code == 200, (
                f"Failed to create valid profile: {response.text}"
            )
            print(f"   ✓ Valid profile created")
            
            # Step 2: Try to update with invalid behavior (CIDR operator on numeric metric)
            print(f"\n  2. Attempting update with invalid behavior...")
            response = api_client.request_raw(
                'PUT',
                f'/security-profiles/{profile_name}',
                body={
                    'description': 'Updated with invalid behavior',
                    'behaviors': [
                        {
                            'name': 'invalid-behavior',
                            'metric': 'bytes_sent',  # Numeric metric
                            'operator': 'in-cidr-set',  # CIDR operator - invalid!
                            'cidrSet': ['10.0.0.0/8']
                        }
                    ]
                }
            )
            
            assert response.status_code == 400, (
                f"Expected 400 Bad Request for update with invalid behavior, "
                f"got {response.status_code}: {response.text}"
            )
            print(f"   ✓ Update with invalid behavior rejected (400 Bad Request)")
            
            # Step 3: Try to update with missing threshold
            print(f"\n  3. Attempting update with missing threshold...")
            response = api_client.request_raw(
                'PUT',
                f'/security-profiles/{profile_name}',
                body={
                    'description': 'Updated with missing threshold',
                    'behaviors': [
                        {
                            'name': 'missing-threshold',
                            'metric': 'messages_sent',
                            'operator': 'greater-than'
                            # threshold is missing!
                        }
                    ]
                }
            )
            
            assert response.status_code == 400, (
                f"Expected 400 Bad Request for update with missing threshold, "
                f"got {response.status_code}: {response.text}"
            )
            print(f"   ✓ Update with missing threshold rejected (400 Bad Request)")
            
            # Step 4: Verify original profile is unchanged
            print(f"\n  4. Verifying original profile unchanged...")
            profile = api_client.get_profile(profile_name)
            behaviors = profile.get('behaviors', [])
            
            assert len(behaviors) == 1
            assert behaviors[0]['name'] == 'valid-behavior'
            assert behaviors[0]['metric'] == 'messages_sent'
            assert behaviors[0]['operator'] == 'greater-than'
            assert behaviors[0]['threshold'] == 100
            
            print(f"   ✓ Original profile unchanged after rejected updates")
            
        finally:
            # Cleanup
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
    
    def test_empty_cidr_set_rejected(self, api_client):
        """
        Test that API rejects empty cidrSet array.
        
        **Validates: Requirement 6.7**
        """
        profile_name = f"func-empty-cidrset-{uuid.uuid4().hex[:8]}"
        
        print(f"\n  Testing: Empty cidrSet array (should be rejected)")
        
        response = api_client.request_raw(
            'POST',
            '/security-profiles',
            body={
                'profileName': profile_name,
                'description': 'Empty cidrSet test',
                'behaviors': [
                    {
                        'name': 'empty-cidrset',
                        'metric': 'source_ip',
                        'operator': 'in-cidr-set',
                        'cidrSet': []  # Empty array
                    }
                ]
            }
        )
        
        assert response.status_code == 400, (
            f"Expected 400 Bad Request for empty cidrSet, "
            f"got {response.status_code}: {response.text}"
        )
        
        print(f"   ✓ API rejected empty cidrSet (400 Bad Request)")
    
    def test_null_threshold_rejected(self, api_client):
        """
        Test that API rejects null threshold value.
        
        **Validates: Requirement 6.6**
        """
        profile_name = f"func-null-threshold-{uuid.uuid4().hex[:8]}"
        
        print(f"\n  Testing: Null threshold value (should be rejected)")
        
        response = api_client.request_raw(
            'POST',
            '/security-profiles',
            body={
                'profileName': profile_name,
                'description': 'Null threshold test',
                'behaviors': [
                    {
                        'name': 'null-threshold',
                        'metric': 'messages_sent',
                        'operator': 'greater-than',
                        'threshold': None  # Null value
                    }
                ]
            }
        )
        
        assert response.status_code == 400, (
            f"Expected 400 Bad Request for null threshold, "
            f"got {response.status_code}: {response.text}"
        )
        
        print(f"   ✓ API rejected null threshold (400 Bad Request)")



# =============================================================================
# Property-Based Tests
# =============================================================================

class TestAPIValidationProperties:
    """
    Property-based tests for API validation using Hypothesis.
    
    These tests verify universal properties across all valid inputs.
    
    **Validates: Requirements 6.1-6.8**
    """
    
    @settings(max_examples=50, deadline=30000)
    @given(
        metric=st.sampled_from(NUMERIC_METRICS),
        operator=st.sampled_from(NUMERIC_OPERATORS),
        threshold=st.integers(min_value=0, max_value=1000000)
    )
    def test_property_valid_numeric_combinations_accepted(
        self, api_client, metric, operator, threshold
    ):
        """
        **Property 5: API Validation - Valid Combinations**
        
        For any valid metric/operator combination (numeric metrics with 
        less-than/greater-than), the API SHALL accept the profile creation 
        request and return 200 success.
        
        **Validates: Requirement 6.1**
        """
        profile_name = f"pbt-valid-{uuid.uuid4().hex[:12]}"
        
        try:
            response = api_client.request_raw(
                'POST',
                '/security-profiles',
                body={
                    'profileName': profile_name,
                    'description': f'PBT: {metric} with {operator}',
                    'behaviors': [
                        {
                            'name': 'pbt-behavior',
                            'metric': metric,
                            'operator': operator,
                            'threshold': threshold
                        }
                    ]
                }
            )
            
            assert response.status_code == 200, (
                f"Property violation: Valid combination {metric}/{operator} "
                f"with threshold={threshold} should be accepted. "
                f"Got {response.status_code}: {response.text}"
            )
            
        finally:
            # Cleanup
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
    
    @settings(max_examples=50, deadline=30000)
    @given(
        metric=st.sampled_from(NUMERIC_METRICS),
        operator=st.sampled_from(CIDR_OPERATORS),
        cidr=st.sampled_from(['10.0.0.0/8', '192.168.0.0/16', '172.16.0.0/12'])
    )
    def test_property_invalid_cidr_on_numeric_rejected(
        self, api_client, metric, operator, cidr
    ):
        """
        **Property 6: API Validation - Invalid Combinations**
        
        For any invalid metric/operator combination (CIDR operators with 
        numeric metrics), the API SHALL reject the profile creation request 
        and return 400 Bad Request.
        
        **Validates: Requirements 6.4, 6.5**
        """
        profile_name = f"pbt-invalid-{uuid.uuid4().hex[:12]}"
        
        response = api_client.request_raw(
            'POST',
            '/security-profiles',
            body={
                'profileName': profile_name,
                'description': f'PBT: Invalid {metric} with {operator}',
                'behaviors': [
                    {
                        'name': 'pbt-invalid-behavior',
                        'metric': metric,
                        'operator': operator,
                        'cidrSet': [cidr]
                    }
                ]
            }
        )
        
        assert response.status_code == 400, (
            f"Property violation: Invalid combination {metric}/{operator} "
            f"should be rejected with 400. Got {response.status_code}: {response.text}"
        )
    
    @settings(max_examples=20, deadline=30000)
    @given(
        operator=st.sampled_from(CIDR_OPERATORS),
        cidrs=st.lists(
            st.sampled_from([
                '10.0.0.0/8', '192.168.0.0/16', '172.16.0.0/12',
                '0.0.0.0/0', '192.168.1.0/24', '10.10.0.0/16'
            ]),
            min_size=1,
            max_size=5
        )
    )
    def test_property_valid_cidr_combinations_accepted(
        self, api_client, operator, cidrs
    ):
        """
        **Property 5: API Validation - Valid Combinations (CIDR)**
        
        For any valid source_ip/CIDR operator combination with non-empty cidrSet,
        the API SHALL accept the profile creation request and return 200 success.
        
        **Validates: Requirements 6.2, 6.3**
        """
        profile_name = f"pbt-cidr-valid-{uuid.uuid4().hex[:12]}"
        
        try:
            response = api_client.request_raw(
                'POST',
                '/security-profiles',
                body={
                    'profileName': profile_name,
                    'description': f'PBT: source_ip with {operator}',
                    'behaviors': [
                        {
                            'name': 'pbt-cidr-behavior',
                            'metric': 'source_ip',
                            'operator': operator,
                            'cidrSet': cidrs
                        }
                    ]
                }
            )
            
            assert response.status_code == 200, (
                f"Property violation: Valid combination source_ip/{operator} "
                f"with cidrSet={cidrs} should be accepted. "
                f"Got {response.status_code}: {response.text}"
            )
            
        finally:
            # Cleanup
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
    
    @settings(max_examples=20, deadline=30000)
    @given(
        metric=st.sampled_from(NUMERIC_METRICS),
        operator=st.sampled_from(NUMERIC_OPERATORS)
    )
    def test_property_missing_threshold_rejected(self, api_client, metric, operator):
        """
        **Property 7: API Validation - Required Fields (Threshold)**
        
        For any behavior with less-than or greater-than operator missing threshold,
        the API SHALL reject the request with 400 Bad Request.
        
        **Validates: Requirement 6.6**
        """
        profile_name = f"pbt-no-thresh-{uuid.uuid4().hex[:12]}"
        
        response = api_client.request_raw(
            'POST',
            '/security-profiles',
            body={
                'profileName': profile_name,
                'description': f'PBT: {metric} with {operator} missing threshold',
                'behaviors': [
                    {
                        'name': 'pbt-missing-threshold',
                        'metric': metric,
                        'operator': operator
                        # threshold intentionally missing
                    }
                ]
            }
        )
        
        assert response.status_code == 400, (
            f"Property violation: {metric}/{operator} without threshold "
            f"should be rejected with 400. Got {response.status_code}: {response.text}"
        )
    
    @settings(max_examples=10, deadline=30000)
    @given(operator=st.sampled_from(CIDR_OPERATORS))
    def test_property_missing_cidr_set_rejected(self, api_client, operator):
        """
        **Property 7: API Validation - Required Fields (cidrSet)**
        
        For any behavior with CIDR operator missing cidrSet,
        the API SHALL reject the request with 400 Bad Request.
        
        **Validates: Requirement 6.7**
        """
        profile_name = f"pbt-no-cidr-{uuid.uuid4().hex[:12]}"
        
        response = api_client.request_raw(
            'POST',
            '/security-profiles',
            body={
                'profileName': profile_name,
                'description': f'PBT: source_ip with {operator} missing cidrSet',
                'behaviors': [
                    {
                        'name': 'pbt-missing-cidrset',
                        'metric': 'source_ip',
                        'operator': operator
                        # cidrSet intentionally missing
                    }
                ]
            }
        )
        
        assert response.status_code == 400, (
            f"Property violation: source_ip/{operator} without cidrSet "
            f"should be rejected with 400. Got {response.status_code}: {response.text}"
        )
