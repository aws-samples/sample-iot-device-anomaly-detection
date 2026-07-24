# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Analyzer Violation Record Tests

Property-based and unit tests for violation record completeness.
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

from src.analyzer import store_violation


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

numeric_metric_st = st.sampled_from([
    'messages_sent', 'messages_received', 'bytes_sent', 'bytes_received',
    'max_message_size', 'connection_attempts', 'disconnects',
    'auth_failures', 'disconnect_duration'
])

numeric_operator_st = st.sampled_from(['less-than', 'greater-than'])
threshold_st = st.integers(min_value=0, max_value=1000000)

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
# PROPERTY 9: Violation Record Completeness
# =============================================================================

class TestViolationRecordCompleteness:
    """
    Property 9: Violation Record Completeness
    
    For any detected violation (rule-based or ML-based), the stored violation 
    record SHALL contain: deviceId, violationId, behaviorName, metric, operator, 
    threshold, actualValue, violationType, profileName, windowEnd, status=ACTIVE, 
    and createdAt.
    
    **Validates: Requirements 6.5**
    """
    
    @given(
        device_id=device_id_st,
        behavior_name=behavior_name_st,
        metric=numeric_metric_st,
        operator=numeric_operator_st,
        threshold=threshold_st,
        actual_value=st.integers(min_value=0, max_value=1000000),
        profile_name=profile_name_st,
        window_end=st.just('2024-01-01T00:00:00Z'),
    )
    @settings(max_examples=100)
    def test_rule_violation_contains_all_required_fields(
        self, device_id, behavior_name, metric, operator, threshold, 
        actual_value, profile_name, window_end
    ):
        """Rule violations contain all required fields."""
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': operator,
            'threshold': threshold
        }
        groups = []
        
        captured_items = []
        
        def capture_transact_write(TransactItems):
            for item in TransactItems:
                if 'Put' in item:
                    # Deserialize DynamoDB format back to Python
                    raw_item = item['Put']['Item']
                    deserialized = {}
                    for k, v in raw_item.items():
                        if 'S' in v:
                            deserialized[k] = v['S']
                        elif 'N' in v:
                            deserialized[k] = int(v['N']) if '.' not in v['N'] else float(v['N'])
                        elif 'BOOL' in v:
                            deserialized[k] = v['BOOL']
                        elif 'M' in v:
                            deserialized[k] = v['M']  # Keep as-is for nested
                        elif 'L' in v:
                            deserialized[k] = v['L']
                    captured_items.append(deserialized)
        
        with patch('src.analyzer.dynamodb_client') as mock_dynamodb_client:
            mock_dynamodb_client.transact_write_items = MagicMock(side_effect=capture_transact_write)
            
            with patch('src.analyzer.violations_table') as mock_table:
                mock_table.name = 'test-violations'
                
                violation_id = store_violation(
                    device_id=device_id,
                    behavior=behavior,
                    actual_value=actual_value,
                    profile_name=profile_name,
                    window_end=window_end,
                    groups=groups,
                    violation_type='RULE'
                )
        
        # Find the violation item (not the lock)
        violation_items = [i for i in captured_items if not i.get('violationId', '').startswith('__lock__')]
        assert len(violation_items) == 1
        item = violation_items[0]
        
        assert item['deviceId'] == device_id
        assert 'violationId' in item and len(item['violationId']) > 0
        assert item['behaviorName'] == behavior_name
        assert item['metric'] == metric
        assert item['operator'] == operator
        assert item['threshold'] == threshold
        assert item['actualValue'] == actual_value
        assert item['violationType'] == 'RULE'
        assert item['profileName'] == profile_name
        assert item['windowEnd'] == window_end
        assert item['status'] == 'ACTIVE'
        assert 'createdAt' in item
    
    @given(
        device_id=device_id_st,
        profile_name=profile_name_st,
        window_end=st.just('2024-01-01T00:00:00Z'),
        anomaly_score=st.floats(min_value=0.0, max_value=10.0),
        confidence_level=st.sampled_from(['LOW', 'MEDIUM', 'HIGH']),
    )
    @settings(max_examples=100)
    def test_ml_violation_contains_all_required_fields_plus_ml_details(
        self, device_id, profile_name, window_end, anomaly_score, confidence_level
    ):
        """ML violations contain all required fields plus mlDetails."""
        behavior = {
            'name': 'ml_anomaly',
            'metric': 'anomaly_score',
            'operator': 'ml-threshold',
            'threshold': 3.0
        }
        
        ml_details = {
            'confidenceLevel': confidence_level,
            'featureVector': {
                'authFailures': 1,
                'connectionAttempts': 2,
                'disconnects': 3,
                'maxMessageSize': 4,
                'messagesSent': 5,
                'messagesReceived': 6
            }
        }
        
        groups = []
        
        captured_items = []
        
        def parse_number(n_str):
            """Parse DynamoDB number string, handling scientific notation."""
            if '.' in n_str or 'e' in n_str.lower():
                return float(n_str)
            return int(n_str)
        
        def capture_transact_write(TransactItems):
            for item in TransactItems:
                if 'Put' in item:
                    raw_item = item['Put']['Item']
                    deserialized = {}
                    for k, v in raw_item.items():
                        if 'S' in v:
                            deserialized[k] = v['S']
                        elif 'N' in v:
                            deserialized[k] = parse_number(v['N'])
                        elif 'BOOL' in v:
                            deserialized[k] = v['BOOL']
                        elif 'M' in v:
                            # Recursively deserialize nested maps
                            def deserialize_map(m):
                                result = {}
                                for mk, mv in m.items():
                                    if 'S' in mv:
                                        result[mk] = mv['S']
                                    elif 'N' in mv:
                                        result[mk] = parse_number(mv['N'])
                                    elif 'M' in mv:
                                        result[mk] = deserialize_map(mv['M'])
                                return result
                            deserialized[k] = deserialize_map(v['M'])
                        elif 'L' in v:
                            deserialized[k] = v['L']
                    captured_items.append(deserialized)
        
        with patch('src.analyzer.dynamodb_client') as mock_dynamodb_client:
            mock_dynamodb_client.transact_write_items = MagicMock(side_effect=capture_transact_write)
            
            with patch('src.analyzer.violations_table') as mock_table:
                mock_table.name = 'test-violations'
                
                violation_id = store_violation(
                    device_id=device_id,
                    behavior=behavior,
                    actual_value=anomaly_score,
                    profile_name=profile_name,
                    window_end=window_end,
                    groups=groups,
                    violation_type='ML',
                    ml_details=ml_details
                )
        
        # Find the violation item (not the lock)
        violation_items = [i for i in captured_items if not i.get('violationId', '').startswith('__lock__')]
        assert len(violation_items) == 1
        item = violation_items[0]
        
        assert item['violationType'] == 'ML'
        assert 'mlDetails' in item
        assert item['mlDetails']['confidenceLevel'] == confidence_level
        assert 'featureVector' in item['mlDetails']
    
    @given(
        device_id=device_id_st,
        behavior_name=behavior_name_st,
        cidr_list=st.lists(cidr_st, min_size=1, max_size=5),
        ip_address=ipv4_st,
        profile_name=profile_name_st,
        window_end=st.just('2024-01-01T00:00:00Z'),
        operator=st.sampled_from(['in-cidr-set', 'not-in-cidr-set']),
    )
    @settings(max_examples=100)
    def test_cidr_operator_violation_contains_cidr_set_in_threshold(
        self, device_id, behavior_name, cidr_list, ip_address, 
        profile_name, window_end, operator
    ):
        """CIDR operator violations contain cidrSet in threshold field."""
        behavior = {
            'name': behavior_name,
            'metric': 'source_ip',
            'operator': operator,
            'cidrSet': cidr_list
        }
        groups = []
        
        captured_items = []
        
        def capture_transact_write(TransactItems):
            for item in TransactItems:
                if 'Put' in item:
                    raw_item = item['Put']['Item']
                    deserialized = {}
                    for k, v in raw_item.items():
                        if 'S' in v:
                            deserialized[k] = v['S']
                        elif 'N' in v:
                            deserialized[k] = int(v['N']) if '.' not in v['N'] else float(v['N'])
                        elif 'BOOL' in v:
                            deserialized[k] = v['BOOL']
                        elif 'M' in v:
                            deserialized[k] = v['M']
                        elif 'L' in v:
                            # Deserialize list of strings
                            deserialized[k] = [i['S'] if 'S' in i else i for i in v['L']]
                    captured_items.append(deserialized)
        
        with patch('src.analyzer.dynamodb_client') as mock_dynamodb_client:
            mock_dynamodb_client.transact_write_items = MagicMock(side_effect=capture_transact_write)
            
            with patch('src.analyzer.violations_table') as mock_table:
                mock_table.name = 'test-violations'
                
                violation_id = store_violation(
                    device_id=device_id,
                    behavior=behavior,
                    actual_value=ip_address,
                    profile_name=profile_name,
                    window_end=window_end,
                    groups=groups,
                    violation_type='RULE'
                )
        
        # Find the violation item (not the lock)
        violation_items = [i for i in captured_items if not i.get('violationId', '').startswith('__lock__')]
        assert len(violation_items) == 1
        item = violation_items[0]
        
        assert item['deviceId'] == device_id
        assert 'violationId' in item and len(item['violationId']) > 0
        assert item['behaviorName'] == behavior_name
        assert item['metric'] == 'source_ip'
        assert item['operator'] == operator
        assert item['threshold'] == cidr_list
        assert item['actualValue'] == ip_address
        assert item['violationType'] == 'RULE'
        assert item['profileName'] == profile_name
        assert item['windowEnd'] == window_end
        assert item['status'] == 'ACTIVE'
        assert 'createdAt' in item


# =============================================================================
# Group ARN Tests
# =============================================================================

class TestViolationRecordGroupArn:
    """Tests for groupArn field in violation records."""
    
    @given(
        device_id=device_id_st,
        behavior_name=behavior_name_st,
        metric=numeric_metric_st,
        operator=numeric_operator_st,
        threshold=threshold_st,
        actual_value=st.integers(min_value=0, max_value=1000000),
        profile_name=profile_name_st,
        window_end=st.just('2024-01-01T00:00:00Z'),
        group_name=st.text(min_size=1, max_size=32, alphabet=st.characters(whitelist_categories=('L', 'N'))),
    )
    @settings(max_examples=100)
    def test_groupArn_present_when_device_in_group(
        self, device_id, behavior_name, metric, operator, threshold, 
        actual_value, profile_name, window_end, group_name
    ):
        """groupArn is present in violation record when device belongs to a group."""
        assume(group_name.strip())
        
        region = 'us-west-2'
        account_id = '123456789012'
        group_arn = f"arn:aws:iot:{region}:{account_id}:thinggroup/{group_name}"
        
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': operator,
            'threshold': threshold
        }
        groups = [{'groupName': group_name, 'groupArn': group_arn}]
        
        captured_items = []
        
        def capture_transact_write(TransactItems):
            for item in TransactItems:
                if 'Put' in item:
                    raw_item = item['Put']['Item']
                    deserialized = {}
                    for k, v in raw_item.items():
                        if 'S' in v:
                            deserialized[k] = v['S']
                        elif 'N' in v:
                            deserialized[k] = int(v['N']) if '.' not in v['N'] else float(v['N'])
                        elif 'BOOL' in v:
                            deserialized[k] = v['BOOL']
                        elif 'M' in v:
                            deserialized[k] = v['M']
                        elif 'L' in v:
                            deserialized[k] = [i['S'] if 'S' in i else i for i in v['L']]
                    captured_items.append(deserialized)
        
        with patch('src.analyzer.dynamodb_client') as mock_dynamodb_client:
            mock_dynamodb_client.transact_write_items = MagicMock(side_effect=capture_transact_write)
            
            with patch('src.analyzer.violations_table') as mock_table:
                mock_table.name = 'test-violations'
                
                violation_id = store_violation(
                    device_id=device_id,
                    behavior=behavior,
                    actual_value=actual_value,
                    profile_name=profile_name,
                    window_end=window_end,
                    groups=groups,
                    violation_type='RULE'
                )
        
        # Find the violation item (not the lock)
        violation_items = [i for i in captured_items if not i.get('violationId', '').startswith('__lock__')]
        assert len(violation_items) == 1
        item = violation_items[0]
        
        assert 'groupArn' in item
        assert item['groupArn'] == group_arn
        assert 'allGroups' in item
        assert group_arn in item['allGroups']
    
    @given(
        device_id=device_id_st,
        behavior_name=behavior_name_st,
        metric=numeric_metric_st,
        operator=numeric_operator_st,
        threshold=threshold_st,
        actual_value=st.integers(min_value=0, max_value=1000000),
        profile_name=profile_name_st,
        window_end=st.just('2024-01-01T00:00:00Z'),
    )
    @settings(max_examples=100)
    def test_groupArn_absent_when_device_not_in_group(
        self, device_id, behavior_name, metric, operator, threshold, 
        actual_value, profile_name, window_end
    ):
        """groupArn is absent in violation record when device does not belong to any group."""
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': operator,
            'threshold': threshold
        }
        groups = []
        
        captured_items = []
        
        def capture_transact_write(TransactItems):
            for item in TransactItems:
                if 'Put' in item:
                    raw_item = item['Put']['Item']
                    deserialized = {}
                    for k, v in raw_item.items():
                        if 'S' in v:
                            deserialized[k] = v['S']
                        elif 'N' in v:
                            deserialized[k] = int(v['N']) if '.' not in v['N'] else float(v['N'])
                        elif 'BOOL' in v:
                            deserialized[k] = v['BOOL']
                        elif 'M' in v:
                            deserialized[k] = v['M']
                        elif 'L' in v:
                            deserialized[k] = [i['S'] if 'S' in i else i for i in v['L']]
                    captured_items.append(deserialized)
        
        with patch('src.analyzer.dynamodb_client') as mock_dynamodb_client:
            mock_dynamodb_client.transact_write_items = MagicMock(side_effect=capture_transact_write)
            
            with patch('src.analyzer.violations_table') as mock_table:
                mock_table.name = 'test-violations'
                
                violation_id = store_violation(
                    device_id=device_id,
                    behavior=behavior,
                    actual_value=actual_value,
                    profile_name=profile_name,
                    window_end=window_end,
                    groups=groups,
                    violation_type='RULE'
                )
        
        # Find the violation item (not the lock)
        violation_items = [i for i in captured_items if not i.get('violationId', '').startswith('__lock__')]
        assert len(violation_items) == 1
        item = violation_items[0]
        
        assert 'groupArn' not in item
        assert 'allGroups' not in item
