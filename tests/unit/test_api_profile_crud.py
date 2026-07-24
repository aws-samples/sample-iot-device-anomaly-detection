# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - API Profile CRUD Tests

Unit tests and property-based tests for profile CRUD operations.
"""
import os
import sys
import json
import pytest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from hypothesis import given, strategies as st, assume, settings
from moto import mock_aws
import boto3


# Test data generators
profile_name_strategy = st.text(
    min_size=1, 
    max_size=64, 
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_')
).filter(lambda x: x.strip() == x and len(x) > 0 and x.isascii())

metric_name_strategy = st.sampled_from([
    'messages_sent', 'messages_received', 'bytes_sent', 'bytes_received',
    'max_message_size', 'connection_attempts', 'disconnects',
    'auth_failures', 'disconnect_duration', 'source_ip'
])

operator_strategy = st.sampled_from(['less-than', 'greater-than', 'in-cidr-set'])
threshold_strategy = st.integers(min_value=0, max_value=1000000)

cidr_strategy = st.builds(
    lambda a, b, c, d, mask: f"{a}.{b}.{c}.{d}/{mask}",
    st.integers(1, 223),
    st.integers(0, 255),
    st.integers(0, 255),
    st.integers(0, 255),
    st.integers(8, 32)
)


@st.composite
def behavior_strategy(draw):
    """Generate a valid behavior definition."""
    name = draw(st.text(min_size=1, max_size=32, alphabet=st.characters(whitelist_categories=('L', 'N'))))
    metric = draw(metric_name_strategy)
    
    if metric == 'source_ip':
        operator = draw(operator_strategy)
    else:
        operator = draw(st.sampled_from(['less-than', 'greater-than']))
    
    behavior = {
        'name': name,
        'metric': metric,
        'operator': operator
    }
    
    if operator == 'in-cidr-set':
        behavior['cidrSet'] = draw(st.lists(cidr_strategy, min_size=1, max_size=5))
    else:
        behavior['threshold'] = draw(threshold_strategy)
    
    return behavior


@st.composite
def valid_profile_strategy(draw):
    """Generate a valid security profile."""
    return {
        'profileName': draw(profile_name_strategy),
        'description': draw(st.text(max_size=256)),
        'behaviors': draw(st.lists(behavior_strategy(), min_size=0, max_size=5, unique_by=lambda b: b['name']))
    }


class TestProfileCRUD:
    """Tests for profile CRUD operations using mocked DynamoDB."""
    
    @mock_aws
    def test_create_profile_success(self):
        """Test successful profile creation."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-profiles',
            KeySchema=[{'AttributeName': 'profileName', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'profileName', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.api.profiles_table', table):
            with patch('src.api.sts') as mock_sts:
                mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                
                from src.api import app
                
                event = {
                    'httpMethod': 'POST',
                    'path': '/security-profiles',
                    'body': json.dumps({
                        'profileName': 'test-profile',
                        'description': 'Test description',
                        'behaviors': [
                            {'name': 'high-messages', 'metric': 'messages_sent', 'operator': 'less-than', 'threshold': 100}
                        ]
                    }),
                    'headers': {'Content-Type': 'application/json'},
                    'requestContext': {'stage': 'test'}
                }
                
                response = app.resolve(event, None)
                
                assert response['statusCode'] == 200
                body = json.loads(response['body'])
                assert body['profileName'] == 'test-profile'
    
    @mock_aws
    def test_create_profile_duplicate(self):
        """Test that creating duplicate profile returns error."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-profiles',
            KeySchema=[{'AttributeName': 'profileName', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'profileName', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        table.put_item(Item={'profileName': 'existing-profile'})
        
        with patch('src.api.profiles_table', table):
            from src.api import app
            
            event = {
                'httpMethod': 'POST',
                'path': '/security-profiles',
                'body': json.dumps({'profileName': 'existing-profile'}),
                'headers': {'Content-Type': 'application/json'},
                'requestContext': {'stage': 'test'}
            }
            
            response = app.resolve(event, None)
            
            assert response['statusCode'] == 400
            assert 'already exists' in response['body']
    
    @mock_aws
    def test_get_profile_not_found(self):
        """Test that getting non-existent profile returns 404."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-profiles',
            KeySchema=[{'AttributeName': 'profileName', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'profileName', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.api.profiles_table', table):
            from src.api import app
            
            event = {
                'httpMethod': 'GET',
                'path': '/security-profiles/nonexistent',
                'pathParameters': {'profileName': 'nonexistent'},
                'headers': {},
                'requestContext': {'stage': 'test'}
            }
            
            response = app.resolve(event, None)
            
            assert response['statusCode'] == 404


class TestPropertyBasedProfileCRUD:
    """
    Property-based tests for profile CRUD operations.
    
    **Property 1: Profile CRUD Round-Trip**
    
    **Validates: Requirements 1.1, 1.3, 1.4, 1.5**
    """
    
    @mock_aws
    @given(profile=valid_profile_strategy())
    @settings(max_examples=20, deadline=None)
    def test_profile_crud_round_trip(self, profile):
        """Profile CRUD round-trip maintains data integrity."""
        assume(profile['profileName'].strip())
        
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.create_table(
                TableName='test-profiles',
                KeySchema=[{'AttributeName': 'profileName', 'KeyType': 'HASH'}],
                AttributeDefinitions=[{'AttributeName': 'profileName', 'AttributeType': 'S'}],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        except dynamodb.meta.client.exceptions.ResourceInUseException:
            table = dynamodb.Table('test-profiles')
            scan = table.scan()
            for item in scan.get('Items', []):
                table.delete_item(Key={'profileName': item['profileName']})
        
        with patch('src.api.profiles_table', table):
            with patch('src.api.sts') as mock_sts:
                mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                
                from src.api import app
                
                # CREATE
                create_event = {
                    'httpMethod': 'POST',
                    'path': '/security-profiles',
                    'body': json.dumps(profile),
                    'headers': {'Content-Type': 'application/json'},
                    'requestContext': {'stage': 'test'}
                }
                create_response = app.resolve(create_event, None)
                assert create_response['statusCode'] == 200
                
                # READ
                get_event = {
                    'httpMethod': 'GET',
                    'path': f"/security-profiles/{profile['profileName']}",
                    'pathParameters': {'profileName': profile['profileName']},
                    'headers': {},
                    'requestContext': {'stage': 'test'}
                }
                get_response = app.resolve(get_event, None)
                assert get_response['statusCode'] == 200
                
                retrieved = json.loads(get_response['body'])
                assert retrieved['profileName'] == profile['profileName']
                assert retrieved['description'] == profile['description']
                assert len(retrieved['behaviors']) == len(profile['behaviors'])
                
                # UPDATE
                new_description = "Updated description"
                update_event = {
                    'httpMethod': 'PUT',
                    'path': f"/security-profiles/{profile['profileName']}",
                    'pathParameters': {'profileName': profile['profileName']},
                    'body': json.dumps({'description': new_description}),
                    'headers': {'Content-Type': 'application/json'},
                    'requestContext': {'stage': 'test'}
                }
                update_response = app.resolve(update_event, None)
                assert update_response['statusCode'] == 200
                
                # READ AGAIN
                get_response2 = app.resolve(get_event, None)
                assert get_response2['statusCode'] == 200
                retrieved2 = json.loads(get_response2['body'])
                assert retrieved2['description'] == new_description
                
                # DELETE
                delete_event = {
                    'httpMethod': 'DELETE',
                    'path': f"/security-profiles/{profile['profileName']}",
                    'pathParameters': {'profileName': profile['profileName']},
                    'headers': {},
                    'requestContext': {'stage': 'test'}
                }
                delete_response = app.resolve(delete_event, None)
                assert delete_response['statusCode'] == 200
                
                # VERIFY DELETED
                get_response3 = app.resolve(get_event, None)
                assert get_response3['statusCode'] == 404


class TestAPIErrorHandling:
    """Unit tests for API error handling."""
    
    @mock_aws
    def test_create_profile_missing_name(self):
        """Test creating profile without name returns 400."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-profiles',
            KeySchema=[{'AttributeName': 'profileName', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'profileName', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.api.profiles_table', table):
            from src.api import app
            
            event = {
                'httpMethod': 'POST',
                'path': '/security-profiles',
                'body': json.dumps({'description': 'No name provided'}),
                'headers': {'Content-Type': 'application/json'},
                'requestContext': {'stage': 'test'}
            }
            
            response = app.resolve(event, None)
            assert response['statusCode'] == 400
            assert "'profileName' required" in response['body']
    
    @mock_aws
    def test_update_profile_not_found(self):
        """Test updating non-existent profile returns 404."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-profiles',
            KeySchema=[{'AttributeName': 'profileName', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'profileName', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.api.profiles_table', table):
            from src.api import app
            
            event = {
                'httpMethod': 'PUT',
                'path': '/security-profiles/nonexistent',
                'pathParameters': {'profileName': 'nonexistent'},
                'body': json.dumps({'description': 'Updated'}),
                'headers': {'Content-Type': 'application/json'},
                'requestContext': {'stage': 'test'}
            }
            
            response = app.resolve(event, None)
            assert response['statusCode'] == 404
    
    @mock_aws
    def test_delete_profile_not_found(self):
        """Test deleting non-existent profile returns 404."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-profiles',
            KeySchema=[{'AttributeName': 'profileName', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'profileName', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.api.profiles_table', table):
            from src.api import app
            
            event = {
                'httpMethod': 'DELETE',
                'path': '/security-profiles/nonexistent',
                'pathParameters': {'profileName': 'nonexistent'},
                'headers': {},
                'requestContext': {'stage': 'test'}
            }
            
            response = app.resolve(event, None)
            assert response['statusCode'] == 404


# =============================================================================
# ML-DETECT PROFILE STORAGE PROPERTY TESTS
# =============================================================================

# Strategies for ml-detect profile storage tests
ml_valid_metrics_strategy = st.sampled_from([
    'messages_sent', 'messages_received', 'bytes_sent', 'bytes_received',
    'max_message_size', 'min_message_size', 'connection_attempts',
    'disconnects', 'auth_failures', 'disconnect_duration'
])

confidence_level_strategy = st.sampled_from(['LOW', 'MEDIUM', 'HIGH'])

ml_behavior_name_strategy = st.text(
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_'),
    min_size=1,
    max_size=30
).filter(lambda x: len(x.strip()) > 0)

simple_profile_name_strategy = st.text(
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_'),
    min_size=1,
    max_size=30
).filter(lambda x: len(x.strip()) > 0)


@st.composite
def ml_detect_behavior_strategy(draw):
    """Generate a valid ml-detect behavior definition."""
    return {
        'name': draw(ml_behavior_name_strategy),
        'metric': draw(ml_valid_metrics_strategy),
        'operator': 'ml-detect',
        'confidenceLevel': draw(confidence_level_strategy)
    }


@st.composite
def rule_based_behavior_strategy(draw):
    """Generate a valid rule-based behavior definition."""
    metric = draw(st.sampled_from([
        'messages_sent', 'messages_received', 'bytes_sent', 'bytes_received',
        'max_message_size', 'connection_attempts', 'disconnects', 'auth_failures'
    ]))
    return {
        'name': draw(ml_behavior_name_strategy),
        'metric': metric,
        'operator': draw(st.sampled_from(['less-than', 'greater-than'])),
        'threshold': draw(st.integers(min_value=1, max_value=10000))
    }


@st.composite
def profile_with_ml_behaviors_strategy(draw):
    """Generate a profile with ml-detect behaviors."""
    ml_behaviors = draw(st.lists(
        ml_detect_behavior_strategy(),
        min_size=1,
        max_size=3,
        unique_by=lambda b: b['name']
    ))
    return {
        'profileName': draw(simple_profile_name_strategy),
        'description': draw(st.text(max_size=100)),
        'behaviors': ml_behaviors
    }


@st.composite
def mixed_behaviors_profile_strategy(draw):
    """Generate a profile with both ml-detect and rule-based behaviors."""
    ml_behaviors = draw(st.lists(
        ml_detect_behavior_strategy(),
        min_size=1,
        max_size=2,
        unique_by=lambda b: b['name']
    ))
    rule_behaviors = draw(st.lists(
        rule_based_behavior_strategy(),
        min_size=1,
        max_size=2,
        unique_by=lambda b: b['name']
    ))
    
    # Ensure unique names across all behaviors
    all_behaviors = ml_behaviors + rule_behaviors
    seen_names = set()
    unique_behaviors = []
    for b in all_behaviors:
        if b['name'] not in seen_names:
            seen_names.add(b['name'])
            unique_behaviors.append(b)
    
    return {
        'profileName': draw(simple_profile_name_strategy),
        'description': draw(st.text(max_size=100)),
        'behaviors': unique_behaviors
    }


class TestPerBehaviorMLStatusTracking:
    """
    Property 4: Per-Behavior ML Status Tracking
    
    *For any* profile with multiple `ml-detect` behaviors, the `mlBehaviorStatus` map 
    SHALL contain an entry for each `ml-detect` behavior, keyed by behavior name, 
    with independent status tracking.
    
    **Validates: Requirements 3.2, 5.1**
    """
    
    @mock_aws
    @given(profile=profile_with_ml_behaviors_strategy())
    @settings(max_examples=50, deadline=None)
    def test_per_behavior_ml_status_tracking(self, profile):
        """
        Property 4: Per-Behavior ML Status Tracking
        
        **Validates: Requirements 3.2, 5.1**
        """
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.create_table(
                TableName='test-profiles-ml',
                KeySchema=[{'AttributeName': 'profileName', 'KeyType': 'HASH'}],
                AttributeDefinitions=[{'AttributeName': 'profileName', 'AttributeType': 'S'}],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        except dynamodb.meta.client.exceptions.ResourceInUseException:
            table = dynamodb.Table('test-profiles-ml')
            scan = table.scan()
            for item in scan.get('Items', []):
                table.delete_item(Key={'profileName': item['profileName']})
        
        with patch('src.api.profiles_table', table):
            with patch('src.api.sts') as mock_sts:
                mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                
                from src.api import app
                
                # CREATE profile with ml-detect behaviors
                create_event = {
                    'httpMethod': 'POST',
                    'path': '/security-profiles',
                    'body': json.dumps(profile),
                    'headers': {'Content-Type': 'application/json'},
                    'requestContext': {'stage': 'test'}
                }
                create_response = app.resolve(create_event, None)
                assert create_response['statusCode'] == 200
                
                # READ and verify mlBehaviorStatus
                get_event = {
                    'httpMethod': 'GET',
                    'path': f"/security-profiles/{profile['profileName']}",
                    'pathParameters': {'profileName': profile['profileName']},
                    'headers': {},
                    'requestContext': {'stage': 'test'}
                }
                get_response = app.resolve(get_event, None)
                assert get_response['statusCode'] == 200
                
                retrieved = json.loads(get_response['body'])
                
                # Get ml-detect behavior names
                ml_behavior_names = {
                    b['name'] for b in profile['behaviors'] 
                    if b.get('operator') == 'ml-detect'
                }
                
                # Verify mlBehaviorStatus exists and has entry for each ml-detect behavior
                assert 'mlBehaviorStatus' in retrieved
                ml_status = retrieved['mlBehaviorStatus']
                
                for name in ml_behavior_names:
                    assert name in ml_status, f"Missing mlBehaviorStatus for behavior '{name}'"
                
                # Verify no extra entries
                assert set(ml_status.keys()) == ml_behavior_names


class TestMlBehaviorStatusStructureCompleteness:
    """
    Property 7: mlBehaviorStatus Structure Completeness
    
    *For any* behavior with `ml-detect` operator added to a profile, the corresponding 
    `mlBehaviorStatus` entry SHALL include all required fields (`state`, `dataPoints`, 
    `learningStartedAt`, `lastTrainedAt`, `endpointName`, `lastError`) with `state` 
    initialized to `LEARNING`.
    
    **Validates: Requirements 5.2, 5.3**
    """
    
    @mock_aws
    @given(profile=profile_with_ml_behaviors_strategy())
    @settings(max_examples=50, deadline=None)
    def test_ml_behavior_status_structure_completeness(self, profile):
        """
        Property 7: mlBehaviorStatus Structure Completeness
        
        **Validates: Requirements 5.2, 5.3**
        """
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.create_table(
                TableName='test-profiles-structure',
                KeySchema=[{'AttributeName': 'profileName', 'KeyType': 'HASH'}],
                AttributeDefinitions=[{'AttributeName': 'profileName', 'AttributeType': 'S'}],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        except dynamodb.meta.client.exceptions.ResourceInUseException:
            table = dynamodb.Table('test-profiles-structure')
            scan = table.scan()
            for item in scan.get('Items', []):
                table.delete_item(Key={'profileName': item['profileName']})
        
        with patch('src.api.profiles_table', table):
            with patch('src.api.sts') as mock_sts:
                mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                
                from src.api import app
                
                # CREATE profile with ml-detect behaviors
                create_event = {
                    'httpMethod': 'POST',
                    'path': '/security-profiles',
                    'body': json.dumps(profile),
                    'headers': {'Content-Type': 'application/json'},
                    'requestContext': {'stage': 'test'}
                }
                create_response = app.resolve(create_event, None)
                assert create_response['statusCode'] == 200
                
                # READ and verify mlBehaviorStatus structure
                get_event = {
                    'httpMethod': 'GET',
                    'path': f"/security-profiles/{profile['profileName']}",
                    'pathParameters': {'profileName': profile['profileName']},
                    'headers': {},
                    'requestContext': {'stage': 'test'}
                }
                get_response = app.resolve(get_event, None)
                assert get_response['statusCode'] == 200
                
                retrieved = json.loads(get_response['body'])
                ml_status = retrieved.get('mlBehaviorStatus', {})
                
                required_fields = ['state', 'dataPoints', 'learningStartedAt', 
                                   'lastTrainedAt', 'endpointName', 'lastError']
                
                for behavior_name, status in ml_status.items():
                    # Verify all required fields exist
                    for field in required_fields:
                        assert field in status, f"Missing field '{field}' in mlBehaviorStatus for '{behavior_name}'"
                    
                    # Verify initial state is LEARNING
                    assert status['state'] == 'LEARNING', f"Initial state should be LEARNING for '{behavior_name}'"
                    
                    # Verify dataPoints is 0
                    assert status['dataPoints'] == 0, f"Initial dataPoints should be 0 for '{behavior_name}'"
                    
                    # Verify learningStartedAt is set
                    assert status['learningStartedAt'] is not None, f"learningStartedAt should be set for '{behavior_name}'"


class TestProfileRoundTripConsistency:
    """
    Property 10: Profile Round-Trip Consistency
    
    *For any* valid profile configuration with `ml-detect` behaviors, storing the profile 
    and then retrieving it SHALL produce an equivalent configuration with all behavior 
    fields preserved including `confidenceLevel`.
    
    **Validates: Requirements 7.1, 7.2, 7.3**
    """
    
    @mock_aws
    @given(profile=profile_with_ml_behaviors_strategy())
    @settings(max_examples=50, deadline=None)
    def test_profile_round_trip_consistency(self, profile):
        """
        Property 10: Profile Round-Trip Consistency
        
        **Validates: Requirements 7.1, 7.2, 7.3**
        """
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.create_table(
                TableName='test-profiles-roundtrip',
                KeySchema=[{'AttributeName': 'profileName', 'KeyType': 'HASH'}],
                AttributeDefinitions=[{'AttributeName': 'profileName', 'AttributeType': 'S'}],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        except dynamodb.meta.client.exceptions.ResourceInUseException:
            table = dynamodb.Table('test-profiles-roundtrip')
            scan = table.scan()
            for item in scan.get('Items', []):
                table.delete_item(Key={'profileName': item['profileName']})
        
        with patch('src.api.profiles_table', table):
            with patch('src.api.sts') as mock_sts:
                mock_sts.get_caller_identity.return_value = {'Account': '123456789012'}
                
                from src.api import app
                
                # CREATE profile
                create_event = {
                    'httpMethod': 'POST',
                    'path': '/security-profiles',
                    'body': json.dumps(profile),
                    'headers': {'Content-Type': 'application/json'},
                    'requestContext': {'stage': 'test'}
                }
                create_response = app.resolve(create_event, None)
                assert create_response['statusCode'] == 200
                
                # READ profile
                get_event = {
                    'httpMethod': 'GET',
                    'path': f"/security-profiles/{profile['profileName']}",
                    'pathParameters': {'profileName': profile['profileName']},
                    'headers': {},
                    'requestContext': {'stage': 'test'}
                }
                get_response = app.resolve(get_event, None)
                assert get_response['statusCode'] == 200
                
                retrieved = json.loads(get_response['body'])
                
                # Verify profile name and description
                assert retrieved['profileName'] == profile['profileName']
                assert retrieved['description'] == profile['description']
                
                # Verify behaviors are preserved
                assert len(retrieved['behaviors']) == len(profile['behaviors'])
                
                # Create lookup for original behaviors
                original_behaviors = {b['name']: b for b in profile['behaviors']}
                
                for retrieved_behavior in retrieved['behaviors']:
                    name = retrieved_behavior['name']
                    assert name in original_behaviors, f"Unexpected behavior '{name}'"
                    
                    original = original_behaviors[name]
                    
                    # Verify all fields are preserved
                    assert retrieved_behavior['metric'] == original['metric']
                    assert retrieved_behavior['operator'] == original['operator']
                    
                    if original['operator'] == 'ml-detect':
                        assert retrieved_behavior['confidenceLevel'] == original['confidenceLevel']
                    elif 'threshold' in original:
                        assert retrieved_behavior['threshold'] == original['threshold']
