# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Group Sync Handler

Synchronizes device-to-thinggroup mappings from IoT Registry to DynamoDB.
Supports scheduled full sync and EventBridge-triggered incremental updates.
"""
import os
from typing import Dict, Any, List, Optional

import boto3
from aws_lambda_powertools import Logger, Tracer
from log_config import get_log_level

logger = Logger(level=get_log_level())
tracer = Tracer()

dynamodb = boto3.resource('dynamodb')
iot = boto3.client('iot')

device_groups_table = dynamodb.Table(os.environ.get('DEVICE_GROUPS_TABLE', 'test-device-groups'))

REGION = os.environ.get('AWS_REGION', 'us-west-2')
ACCOUNT_ID = None


def get_account_id() -> str:
    """Get AWS account ID, cached for performance."""
    global ACCOUNT_ID
    if ACCOUNT_ID is None:
        sts = boto3.client('sts')
        ACCOUNT_ID = sts.get_caller_identity()['Account']
    return ACCOUNT_ID


def build_group_arn(group_name: str) -> str:
    """Build an IoT thing group ARN."""
    return f"arn:aws:iot:{REGION}:{get_account_id()}:thinggroup/{group_name}"


def get_all_things() -> List[Dict[str, Any]]:
    """
    Get all things from IoT Registry using paginator.
    
    Returns a list of thing dictionaries with thingName and thingArn.
    """
    things = []
    paginator = iot.get_paginator('list_things')
    
    for page in paginator.paginate():
        for thing in page.get('things', []):
            things.append({
                'thingName': thing['thingName'],
                'thingArn': thing.get('thingArn', '')
            })
    
    logger.info(f"Retrieved {len(things)} things from IoT Registry")
    return things


def get_thing_groups(thing_name: str) -> List[Dict[str, str]]:
    """
    Get all thing groups for a specific thing.
    
    Returns a list of group dictionaries with groupName and groupArn.
    """
    groups = []
    paginator = iot.get_paginator('list_thing_groups_for_thing')
    
    try:
        for page in paginator.paginate(thingName=thing_name):
            for group in page.get('thingGroups', []):
                groups.append({
                    'groupName': group['groupName'],
                    'groupArn': group.get('groupArn', build_group_arn(group['groupName']))
                })
    except iot.exceptions.ResourceNotFoundException:
        logger.warning(f"Thing '{thing_name}' not found in IoT Registry")
    except Exception as e:
        logger.error(f"Error getting groups for thing '{thing_name}': {e}")
    
    return groups


def sync_device(device_id: str, groups: List[Dict[str, str]]) -> bool:
    """
    Update DynamoDB with device-to-group mapping.
    
    Stores deviceId, list of groups, groupArns, and primary groupArn.
    Returns True if successful, False otherwise.
    """
    try:
        group_arns = [g['groupArn'] for g in groups]
        primary_group_arn = group_arns[0] if group_arns else None
        
        item = {
            'deviceId': device_id,
            'groups': groups,
            'groupArns': group_arns,
        }
        
        # Only set groupArn if there's at least one group (for GSI)
        if primary_group_arn:
            item['groupArn'] = primary_group_arn
        
        device_groups_table.put_item(Item=item)
        logger.debug(f"Synced device '{device_id}' with {len(groups)} groups")
        return True
        
    except Exception as e:
        logger.error(f"Error syncing device '{device_id}': {e}")
        return False


def delete_device(device_id: str) -> bool:
    """
    Remove device-to-group mapping from DynamoDB.
    
    Returns True if successful, False otherwise.
    """
    try:
        device_groups_table.delete_item(Key={'deviceId': device_id})
        logger.info(f"Deleted device '{device_id}' from device-groups table")
        return True
    except Exception as e:
        logger.error(f"Error deleting device '{device_id}': {e}")
        return False


def full_sync() -> Dict[str, int]:
    """
    Perform full synchronization of all things from IoT Registry.
    
    Returns statistics about the sync operation.
    """
    stats = {
        'total': 0,
        'synced': 0,
        'failed': 0
    }
    
    things = get_all_things()
    stats['total'] = len(things)
    
    for thing in things:
        thing_name = thing['thingName']
        groups = get_thing_groups(thing_name)
        
        if sync_device(thing_name, groups):
            stats['synced'] += 1
        else:
            stats['failed'] += 1
    
    logger.info(f"Full sync completed: {stats}")
    return stats


def handle_membership_change(event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Handle EventBridge events for thing group membership changes.
    
    Supports events:
    - aws.iot.thing.created
    - aws.iot.thing.deleted
    - aws.iot.thing.addedToThingGroup
    - aws.iot.thing.removedFromThingGroup
    """
    detail_type = event.get('detail-type', '')
    detail = event.get('detail', {})
    
    # Extract thing name from various event formats
    thing_name = detail.get('thingName') or detail.get('thingId')
    
    if not thing_name:
        logger.warning(f"Could not extract thing name from event: {event}")
        return {'status': 'skipped', 'reason': 'no thing name'}
    
    logger.info(f"Processing {detail_type} for thing '{thing_name}'")
    
    if detail_type == 'Thing Deleted' or 'deleted' in detail_type.lower():
        # Thing was deleted - remove from device-groups table
        success = delete_device(thing_name)
        return {
            'status': 'success' if success else 'failed',
            'action': 'delete',
            'thingName': thing_name
        }
    
    # For all other events (created, added to group, removed from group),
    # refresh the device's group memberships
    groups = get_thing_groups(thing_name)
    success = sync_device(thing_name, groups)
    
    return {
        'status': 'success' if success else 'failed',
        'action': 'sync',
        'thingName': thing_name,
        'groupCount': len(groups)
    }


@logger.inject_lambda_context
@tracer.capture_lambda_handler
def handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for Group Sync.
    
    Handles two types of triggers:
    1. Scheduled event (EventBridge schedule) - performs full sync
    2. EventBridge event (thing/group changes) - performs incremental sync
    """
    # Check if this is a scheduled event
    source = event.get('source', '')
    detail_type = event.get('detail-type', '')
    
    if source == 'aws.events' or detail_type == 'Scheduled Event':
        # Scheduled full sync
        logger.info("Starting scheduled full sync")
        stats = full_sync()
        return {
            'statusCode': 200,
            'body': {
                'type': 'full_sync',
                'stats': stats
            }
        }
    
    if source == 'aws.iot':
        # EventBridge event for thing/group changes
        result = handle_membership_change(event)
        return {
            'statusCode': 200,
            'body': {
                'type': 'membership_change',
                'result': result
            }
        }
    
    # Unknown event type - log and return
    logger.warning(f"Unknown event type: source={source}, detail-type={detail_type}")
    return {
        'statusCode': 400,
        'body': {
            'error': 'Unknown event type',
            'source': source,
            'detail_type': detail_type
        }
    }
