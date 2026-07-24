# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - API Target Attachment Tests

Unit tests and property-based tests for target attachment operations.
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
    alphabet=st.characters(whitelist_categories=('L', 'N', 'Pd'))
).filter(lambda x: x.strip() == x and len(x) > 0)


class TestPropertyBasedTargetAttachment:
    """
    Property-based tests for target attachment.
    
    **Property 3: Target Attachment Idempotence**
    
    **Validates: Requirements 2.1, 2.2**
    """
    
    @mock_aws
    @given(
        profile_name=profile_name_strategy,
        target_type=st.sampled_from(['thing', 'thinggroup']),
        target_id=st.text(min_size=1, max_size=32, alphabet=st.characters(whitelist_categories=('L', 'N')))
    )
    @settings(max_examples=20, deadline=None)
    def test_target_attachment_idempotence(self, profile_name, target_type, target_id):
        """Target attachment is idempotent."""
        assume(profile_name.strip() and target_id.strip())
        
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
                
                from src.api import app, REGION
                
                table.put_item(Item={
                    'profileName': profile_name,
                    'targets': [],
                    'behaviors': []
                })
                
                target_arn = f"arn:aws:iot:{REGION}:123456789012:{target_type}/{target_id}"
                
                # Attach target multiple times
                for _ in range(3):
                    attach_event = {
                        'httpMethod': 'PUT',
                        'path': f"/security-profiles/{profile_name}/targets",
                        'pathParameters': {'profileName': profile_name},
                        'body': json.dumps({'targetArn': target_arn}),
                        'headers': {'Content-Type': 'application/json'},
                        'requestContext': {'stage': 'test'}
                    }
                    response = app.resolve(attach_event, None)
                    assert response['statusCode'] == 200
                
                # Verify target appears exactly once
                item = table.get_item(Key={'profileName': profile_name})['Item']
                assert item['targets'].count(target_arn) == 1
                
                # Detach target
                detach_event = {
                    'httpMethod': 'DELETE',
                    'path': f"/security-profiles/{profile_name}/targets",
                    'pathParameters': {'profileName': profile_name},
                    'body': json.dumps({'targetArn': target_arn}),
                    'headers': {'Content-Type': 'application/json'},
                    'requestContext': {'stage': 'test'}
                }
                response = app.resolve(detach_event, None)
                assert response['statusCode'] == 200
                
                # Verify target is removed
                item = table.get_item(Key={'profileName': profile_name})['Item']
                assert target_arn not in item['targets']


class TestRegisteredUnregisteredThingsARNValidation:
    """
    Unit tests for all/registered-things and all/unregistered-things ARN validation.
    
    **Validates: Requirements 1.1, 1.2, 2.1, 2.2**
    """
    
    def test_valid_registered_things_arn_accepted(self):
        """Test that valid all/registered-things ARN is accepted."""
        from src.api import validate_target_arn
        
        with patch('src.api.get_account_id', return_value='123456789012'):
            with patch('src.api.REGION', 'us-west-2'):
                validate_target_arn('arn:aws:iot:us-west-2:123456789012:all/registered-things')
    
    def test_valid_unregistered_things_arn_accepted(self):
        """Test that valid all/unregistered-things ARN is accepted."""
        from src.api import validate_target_arn
        
        with patch('src.api.get_account_id', return_value='123456789012'):
            with patch('src.api.REGION', 'us-west-2'):
                validate_target_arn('arn:aws:iot:us-west-2:123456789012:all/unregistered-things')
    
    def test_invalid_arn_format_rejected(self):
        """Test that invalid ARN formats are rejected."""
        from src.api import validate_target_arn
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        with patch('src.api.get_account_id', return_value='123456789012'):
            with patch('src.api.REGION', 'us-west-2'):
                with pytest.raises(BadRequestError) as exc:
                    validate_target_arn('invalid-arn')
                assert "Invalid targetArn" in str(exc.value)
    
    def test_existing_target_types_still_work(self):
        """Test that existing target types (thing, thinggroup, all/things) still work."""
        from src.api import validate_target_arn
        
        with patch('src.api.get_account_id', return_value='123456789012'):
            with patch('src.api.REGION', 'us-west-2'):
                validate_target_arn('arn:aws:iot:us-west-2:123456789012:thing/my-device')
                validate_target_arn('arn:aws:iot:us-west-2:123456789012:thinggroup/my-group')
                validate_target_arn('arn:aws:iot:us-west-2:123456789012:all/things')


class TestPropertyBasedARNValidation:
    """
    Property-based tests for ARN validation.
    """
    
    @given(
        all_target_type=st.sampled_from(['all/things', 'all/registered-things', 'all/unregistered-things'])
    )
    @settings(max_examples=50, deadline=None)
    def test_property_valid_all_target_arns_accepted(self, all_target_type):
        """Valid all/* ARN formats are accepted."""
        from src.api import validate_target_arn
        
        with patch('src.api.get_account_id', return_value='123456789012'):
            with patch('src.api.REGION', 'us-west-2'):
                target_arn = f"arn:aws:iot:us-west-2:123456789012:{all_target_type}"
                validate_target_arn(target_arn)
    
    @given(
        target_id=st.text(min_size=1, max_size=32, alphabet=st.characters(whitelist_categories=('L', 'N')))
    )
    @settings(max_examples=30, deadline=None)
    def test_property_valid_thing_arns_accepted(self, target_id):
        """Valid thing ARN formats are accepted."""
        assume(target_id.strip())
        
        from src.api import validate_target_arn
        
        with patch('src.api.get_account_id', return_value='123456789012'):
            with patch('src.api.REGION', 'us-west-2'):
                target_arn = f"arn:aws:iot:us-west-2:123456789012:thing/{target_id}"
                validate_target_arn(target_arn)
