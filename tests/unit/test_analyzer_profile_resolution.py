# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Analyzer Profile Resolution Tests

Property-based and unit tests for profile resolution priority logic.
"""
import os
import pytest
from unittest.mock import patch
from hypothesis import given, strategies as st, settings, assume

# Set environment variables before importing analyzer
os.environ['PROFILES_TABLE'] = 'test-profiles'
os.environ['VIOLATIONS_TABLE'] = 'test-violations'
os.environ['DEVICE_GROUPS_TABLE'] = 'test-device-groups'
os.environ['ALERT_TOPIC_ARN'] = 'arn:aws:sns:us-west-2:123456789012:test-topic'
os.environ['AWS_REGION'] = 'us-west-2'
os.environ['AWS_ACCOUNT_ID'] = '123456789012'

from src.analyzer import get_profile_for_device, is_registered_device, invalidate_profiles_cache


# =============================================================================
# STRATEGIES
# =============================================================================

device_id_st = st.text(
    min_size=1, max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_')
).filter(lambda x: x.strip() == x and len(x) > 0)

profile_name_st = st.text(
    min_size=1, max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N'))
).filter(lambda x: x.strip() == x and len(x) > 0)


# =============================================================================
# PROPERTY 4: Profile Resolution Priority
# =============================================================================

class TestProfileResolutionPriority:
    """
    Property 4: Profile Resolution Priority
    
    For any device with group memberships and profiles attached at device, 
    group, and all/things levels, the Analyzer SHALL select the profile 
    with highest priority (device > group > all/things).
    
    **Validates: Requirements 2.3**
    """
    
    @given(
        device_id=device_id_st,
        group_name=st.text(min_size=1, max_size=32, alphabet=st.characters(whitelist_categories=('L', 'N'))),
        device_profile_name=profile_name_st,
        group_profile_name=profile_name_st,
        all_things_profile_name=profile_name_st,
    )
    @settings(max_examples=100)
    def test_device_profile_has_highest_priority(
        self, device_id, group_name, device_profile_name, group_profile_name, all_things_profile_name
    ):
        """Device-specific profile takes priority over group and all/things."""
        assume(device_profile_name != group_profile_name != all_things_profile_name)
        assume(group_name.strip())
        
        # Invalidate cache to ensure fresh profiles for each test
        invalidate_profiles_cache()
        
        region = 'us-west-2'
        account_id = '123456789012'
        
        device_arn = f"arn:aws:iot:{region}:{account_id}:thing/{device_id}"
        group_arn = f"arn:aws:iot:{region}:{account_id}:thinggroup/{group_name}"
        all_things_arn = f"arn:aws:iot:{region}:{account_id}:all/things"
        
        groups = [{'groupName': group_name, 'groupArn': group_arn}]
        
        profiles = [
            {'profileName': device_profile_name, 'targets': [device_arn], 'behaviors': []},
            {'profileName': group_profile_name, 'targets': [group_arn], 'behaviors': []},
            {'profileName': all_things_profile_name, 'targets': [all_things_arn], 'behaviors': []},
        ]
        
        with patch('src.analyzer.profiles_table') as mock_table:
            with patch('src.analyzer.REGION', region):
                with patch('src.analyzer.ACCOUNT_ID', account_id):
                    mock_table.scan.return_value = {'Items': profiles}
                    
                    result = get_profile_for_device(device_id, groups, True)
                    
                    assert result is not None
                    assert result['profileName'] == device_profile_name
    
    @given(
        device_id=device_id_st,
        group_name=st.text(min_size=1, max_size=32, alphabet=st.characters(whitelist_categories=('L', 'N'))),
        group_profile_name=profile_name_st,
        all_things_profile_name=profile_name_st,
    )
    @settings(max_examples=100)
    def test_group_profile_priority_over_all_things(
        self, device_id, group_name, group_profile_name, all_things_profile_name
    ):
        """Group profile takes priority over all/things when no device profile."""
        assume(group_profile_name != all_things_profile_name)
        assume(group_name.strip())
        
        # Invalidate cache to ensure fresh profiles for each test
        invalidate_profiles_cache()
        
        region = 'us-west-2'
        account_id = '123456789012'
        
        group_arn = f"arn:aws:iot:{region}:{account_id}:thinggroup/{group_name}"
        all_things_arn = f"arn:aws:iot:{region}:{account_id}:all/things"
        
        groups = [{'groupName': group_name, 'groupArn': group_arn}]
        
        profiles = [
            {'profileName': group_profile_name, 'targets': [group_arn], 'behaviors': []},
            {'profileName': all_things_profile_name, 'targets': [all_things_arn], 'behaviors': []},
        ]
        
        with patch('src.analyzer.profiles_table') as mock_table:
            with patch('src.analyzer.REGION', region):
                with patch('src.analyzer.ACCOUNT_ID', account_id):
                    mock_table.scan.return_value = {'Items': profiles}
                    
                    result = get_profile_for_device(device_id, groups, True)
                    
                    assert result is not None
                    assert result['profileName'] == group_profile_name
    
    @given(
        device_id=device_id_st,
        all_things_profile_name=profile_name_st,
    )
    @settings(max_examples=100)
    def test_all_things_profile_when_no_specific_match(
        self, device_id, all_things_profile_name
    ):
        """All/things profile is used when no device or group profile matches."""
        # Invalidate cache to ensure fresh profiles for each test
        invalidate_profiles_cache()
        
        region = 'us-west-2'
        account_id = '123456789012'
        
        all_things_arn = f"arn:aws:iot:{region}:{account_id}:all/things"
        
        groups = []
        
        profiles = [
            {'profileName': all_things_profile_name, 'targets': [all_things_arn], 'behaviors': []},
        ]
        
        with patch('src.analyzer.profiles_table') as mock_table:
            with patch('src.analyzer.REGION', region):
                with patch('src.analyzer.ACCOUNT_ID', account_id):
                    mock_table.scan.return_value = {'Items': profiles}
                    
                    result = get_profile_for_device(device_id, groups, True)
                    
                    assert result is not None
                    assert result['profileName'] == all_things_profile_name


# =============================================================================
# Registration Status Tests
# =============================================================================

class TestIsRegisteredDevice:
    """
    Unit tests for is_registered_device function.
    """
    
    @given(device_id=device_id_st)
    @settings(max_examples=50)
    def test_registered_device_returns_true(self, device_id):
        """Device with entry in device_groups_table is registered."""
        with patch('src.analyzer.device_groups_table') as mock_table:
            mock_table.get_item.return_value = {'Item': {'deviceId': device_id}}
            
            result = is_registered_device(device_id)
            
            assert result is True
    
    @given(device_id=device_id_st)
    @settings(max_examples=50)
    def test_unregistered_device_returns_false(self, device_id):
        """Device without entry in device_groups_table is unregistered."""
        with patch('src.analyzer.device_groups_table') as mock_table:
            mock_table.get_item.return_value = {}
            
            result = is_registered_device(device_id)
            
            assert result is False
