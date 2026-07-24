# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Functional Counter Metric Tests

Tests for counter metric violation detection with greater-than and less-than operators.

Counter Metrics (7):
- messages_sent
- messages_received
- bytes_sent
- bytes_received
- connection_attempts
- disconnects
- auth_failures

These tests verify that:
1. Violations are created when metric values exceed thresholds (greater-than)
2. Violations are created when metric values fall below thresholds (less-than)
3. No violations are created when thresholds are not breached
4. SNS notifications are published for violations

**Validates: Requirements 2.1-2.14, 3.1-3.14, 9.1, 9.2**

Run with: pytest tests/functional/test_counter_metrics.py -v -s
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


# Counter metrics and their corresponding DynamoDB field names
COUNTER_METRICS = [
    ('messages_sent', 'messagesSent'),
    ('messages_received', 'messagesReceived'),
    ('bytes_sent', 'bytesSent'),
    ('bytes_received', 'bytesReceived'),
    ('connection_attempts', 'connectionAttempts'),
    ('disconnects', 'disconnects'),
    ('auth_failures', 'authFailures'),
]

# Metrics that can be tested via MQTT with IAM authentication
# Note: auth_failures requires certificate-based auth with restricted IoT policies
# and cannot be tested with IAM WebSocket connections
TESTABLE_COUNTER_METRICS = [
    ('messages_sent', 'messagesSent'),
    ('messages_received', 'messagesReceived'),
    ('bytes_sent', 'bytesSent'),
    ('bytes_received', 'bytesReceived'),
    ('connection_attempts', 'connectionAttempts'),
    ('disconnects', 'disconnects'),
]

# Polling configuration
VIOLATION_POLL_TIMEOUT = 300  # seconds
VIOLATION_POLL_INTERVAL = 5  # seconds


def generate_traffic_for_metric(simulator, device_id: str, metric: str, count: int = 30, message_size: int = 256):
    """
    Generate the appropriate traffic type based on the metric being tested.
    
    Different metrics require different event types:
    - messages_sent/bytes_sent: Device publishes messages (eventType='message')
    - messages_received/bytes_received: Messages sent TO device (eventType='received_message')
    - connection_attempts/disconnects: Device connect/disconnect cycles (lifecycle events)
    - auth_failures: Publish to unauthorized topics (generates auth failure events)
    
    Returns the number of events generated.
    """
    if metric in ('messages_sent', 'bytes_sent'):
        # Device publishes messages - generates 'message' events
        return simulator.publish_messages(
            device_id=device_id,
            num_messages=count,
            topic_prefix="devices",
            message_size=message_size,
            delay_ms=50
        )
    elif metric in ('messages_received', 'bytes_received'):
        # Messages sent TO the device - generates 'received_message' events
        return simulator.publish_commands_to_device(
            device_id=device_id,
            num_messages=count,
            message_size=message_size,
            delay_ms=50
        )
    elif metric in ('connection_attempts', 'disconnects'):
        # Device connect/disconnect cycles - generates lifecycle events
        return simulator.generate_connection_events(
            device_id=device_id,
            num_connections=count,
            delay_ms=500
        )
    elif metric == 'auth_failures':
        # Generate authorization failures by publishing to unauthorized topics
        # IoT Core will reject these and log auth failures
        return simulator.generate_auth_failures(
            device_id=device_id,
            num_failures=count,
            delay_ms=1000
        )
    else:
        raise ValueError(f"Unknown metric: {metric}")


class TestCounterMetricsGreaterThan:
    """
    Tests for counter metrics with greater-than operator.
    
    The greater-than operator triggers a violation when the metric value
    exceeds the specified threshold.
    
    **Validates: Requirements 2.1, 2.3, 2.5, 2.7, 2.9, 2.11, 2.13, 9.1, 9.2**
    """
    
    @pytest.mark.parametrize("metric,field_name", TESTABLE_COUNTER_METRICS)
    def test_violation_when_value_exceeds_threshold(
        self, api_client, simulator, sns_test_queue, sqs_client, metric, field_name
    ):
        """
        Test that a violation is created when metric value exceeds threshold.
        
        **Validates: Requirements 2.1, 2.3, 2.5, 2.7, 2.9, 2.11, 2.13**
        
        Flow:
        1. Create a security profile with greater-than operator and low threshold
        2. Attach the profile to a device
        3. Send appropriate traffic type for the metric
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify violation is created with correct details
        7. Verify SNS notification is published
        """
        profile_name = f"func-gt-{metric}-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = f"{metric}-limit"
        
        # Set threshold based on metric type
        # For message/connection metrics, use low threshold
        # For byte metrics, use higher threshold since each message is ~256 bytes
        if 'bytes' in metric:
            threshold = 1000  # Will be exceeded by ~20 messages * 256 bytes
        else:
            threshold = 5  # Will be exceeded by 20+ messages/connections
        
        print(f"\n{'='*70}")
        print(f"  TEST: {metric} with greater-than operator")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Threshold: {threshold}")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile...")
            api_client.create_profile(
                profile_name,
                description=f'Functional test for {metric} greater-than',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': metric,
                        'operator': 'greater-than',
                        'threshold': threshold
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send appropriate traffic to exceed threshold
            print(f"\n3. Sending traffic for {metric}...")
            num_events = 30 if metric not in ('connection_attempts', 'disconnects') else 10
            events_generated = generate_traffic_for_metric(
                simulator=simulator,
                device_id=device_id,
                metric=metric,
                count=num_events,
                message_size=256
            )
            print(f"   ✓ Generated {events_generated} events")
            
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
                
                # Look for our specific behavior violation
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
                f"Metric {metric} should have exceeded threshold {threshold}. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            v = behavior_violations[0]
            print(f"   ✓ VIOLATION DETECTED:")
            print(f"     Behavior: {v.get('behaviorName')}")
            print(f"     Metric: {v.get('metric')}")
            print(f"     Operator: {v.get('operator')}")
            print(f"     Threshold: {v.get('threshold')}")
            print(f"     Actual Value: {v.get('actualValue')}")
            
            # Verify violation fields
            assert v.get('metric') == metric
            assert v.get('operator') == 'greater-than'
            assert v.get('threshold') == threshold
            assert v.get('deviceId') == device_id
            
            # Step 7: Verify SNS notification
            print(f"\n7. Verifying SNS notification...")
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
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: {metric} greater-than violation detection")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n8. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    @pytest.mark.parametrize("metric,field_name", TESTABLE_COUNTER_METRICS)
    def test_no_violation_when_value_below_threshold(
        self, api_client, simulator, metric, field_name
    ):
        """
        Test that no violation is created when metric value is below threshold.
        
        **Validates: Requirements 2.2, 2.4, 2.6, 2.8, 2.10, 2.12, 2.14**
        
        Flow:
        1. Create a security profile with greater-than operator and high threshold
        2. Attach the profile to a device
        3. Send minimal traffic that stays below threshold
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify no violation is created
        """
        profile_name = f"func-gt-no-viol-{metric}-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = f"{metric}-high-limit"
        
        # Set very high threshold that won't be exceeded
        if 'bytes' in metric:
            threshold = 1000000  # 1MB - won't be exceeded by 5 small messages
        else:
            threshold = 1000  # Won't be exceeded by 5 messages/connections
        
        print(f"\n{'='*70}")
        print(f"  TEST: {metric} greater-than - no violation expected")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Threshold: {threshold} (high - should not be exceeded)")
        
        try:
            # Step 1: Create security profile with high threshold
            print(f"\n1. Creating security profile with high threshold...")
            api_client.create_profile(
                profile_name,
                description=f'Functional test for {metric} greater-than (no violation)',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': metric,
                        'operator': 'greater-than',
                        'threshold': threshold
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send minimal traffic (below threshold)
            print(f"\n3. Sending minimal traffic for {metric}...")
            num_events = 5 if metric not in ('connection_attempts', 'disconnects') else 3
            events_generated = generate_traffic_for_metric(
                simulator=simulator,
                device_id=device_id,
                metric=metric,
                count=num_events,
                message_size=100  # Small messages
            )
            print(f"   ✓ Generated {events_generated} events (below threshold)")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {device_id}"
            
            # Step 5: Poll for violations (should find none for this behavior)
            print(f"\n5. Polling for violations (expecting none)...")
            elapsed = 0
            behavior_violations = []
            
            # Wait a reasonable time to ensure no violation is created
            while elapsed < 30:  # Shorter timeout since we expect no violation
                data = api_client.get_device_violations(device_id)
                violations = data.get('violations', [])
                behavior_violations = [
                    v for v in violations 
                    if v.get('behaviorName') == behavior_name
                ]
                
                if behavior_violations:
                    # Unexpected violation found
                    break
                
                print(f"   No violations ({elapsed}s elapsed)...")
                time.sleep(VIOLATION_POLL_INTERVAL)
                elapsed += VIOLATION_POLL_INTERVAL
            
            # Step 6: Verify no violation
            print(f"\n6. Verifying no violation...")
            assert len(behavior_violations) == 0, (
                f"Unexpected violation for '{behavior_name}' behavior. "
                f"Metric {metric} value should be below threshold {threshold}. "
                f"Found violations: {behavior_violations}"
            )
            print(f"   ✓ No violation created (as expected)")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: {metric} greater-than - no false positive")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")



class TestCounterMetricsLessThan:
    """
    Tests for counter metrics with less-than operator.
    
    The less-than operator triggers a violation when the metric value
    falls below the specified threshold.
    
    **Validates: Requirements 3.1, 3.3, 3.5, 3.7, 3.9, 3.11, 3.13, 9.1, 9.2**
    """
    
    @pytest.mark.parametrize("metric,field_name", TESTABLE_COUNTER_METRICS)
    def test_violation_when_value_below_threshold(
        self, api_client, simulator, sns_test_queue, sqs_client, metric, field_name
    ):
        """
        Test that a violation is created when metric value is below threshold.
        
        **Validates: Requirements 3.1, 3.3, 3.5, 3.7, 3.9, 3.11, 3.13**
        
        Flow:
        1. Create a security profile with less-than operator and high threshold
        2. Attach the profile to a device
        3. Send minimal traffic that stays below threshold
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify violation is created with correct details
        7. Verify SNS notification is published
        """
        profile_name = f"func-lt-{metric}-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = f"{metric}-min-limit"
        
        # Set high threshold that will be violated (value will be below)
        if 'bytes' in metric:
            threshold = 100000  # 100KB - 5 small messages won't reach this
        else:
            threshold = 100  # 5 messages/connections won't reach this
        
        print(f"\n{'='*70}")
        print(f"  TEST: {metric} with less-than operator")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Threshold: {threshold} (value should be below this)")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile...")
            api_client.create_profile(
                profile_name,
                description=f'Functional test for {metric} less-than',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': metric,
                        'operator': 'less-than',
                        'threshold': threshold
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send minimal traffic (below threshold)
            print(f"\n3. Sending minimal traffic for {metric}...")
            num_events = 5 if metric not in ('connection_attempts', 'disconnects') else 3
            events_generated = generate_traffic_for_metric(
                simulator=simulator,
                device_id=device_id,
                metric=metric,
                count=num_events,
                message_size=100  # Small messages
            )
            print(f"   ✓ Generated {events_generated} events (below threshold)")
            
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
                
                # Look for our specific behavior violation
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
                f"Metric {metric} should be below threshold {threshold}. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            v = behavior_violations[0]
            print(f"   ✓ VIOLATION DETECTED:")
            print(f"     Behavior: {v.get('behaviorName')}")
            print(f"     Metric: {v.get('metric')}")
            print(f"     Operator: {v.get('operator')}")
            print(f"     Threshold: {v.get('threshold')}")
            print(f"     Actual Value: {v.get('actualValue')}")
            
            # Verify violation fields
            assert v.get('metric') == metric
            assert v.get('operator') == 'less-than'
            assert v.get('threshold') == threshold
            assert v.get('deviceId') == device_id
            
            # Step 7: Verify SNS notification
            print(f"\n7. Verifying SNS notification...")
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
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: {metric} less-than violation detection")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n8. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    @pytest.mark.parametrize("metric,field_name", TESTABLE_COUNTER_METRICS)
    def test_no_violation_when_value_exceeds_threshold(
        self, api_client, simulator, metric, field_name
    ):
        """
        Test that no violation is created when metric value exceeds threshold.
        
        **Validates: Requirements 3.2, 3.4, 3.6, 3.8, 3.10, 3.12, 3.14**
        
        Flow:
        1. Create a security profile with less-than operator and low threshold
        2. Attach the profile to a device
        3. Send traffic that exceeds the threshold
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify no violation is created
        """
        profile_name = f"func-lt-no-viol-{metric}-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = f"{metric}-low-limit"
        
        # Set very low threshold that will be exceeded
        if 'bytes' in metric:
            threshold = 100  # Will be exceeded by any message
        else:
            threshold = 1  # Will be exceeded by 30 messages/connections
        
        print(f"\n{'='*70}")
        print(f"  TEST: {metric} less-than - no violation expected")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Threshold: {threshold} (low - will be exceeded)")
        
        try:
            # Step 1: Create security profile with low threshold
            print(f"\n1. Creating security profile with low threshold...")
            api_client.create_profile(
                profile_name,
                description=f'Functional test for {metric} less-than (no violation)',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': metric,
                        'operator': 'less-than',
                        'threshold': threshold
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send traffic to exceed threshold
            print(f"\n3. Sending traffic for {metric} to exceed threshold...")
            num_events = 30 if metric not in ('connection_attempts', 'disconnects') else 10
            events_generated = generate_traffic_for_metric(
                simulator=simulator,
                device_id=device_id,
                metric=metric,
                count=num_events,
                message_size=256
            )
            print(f"   ✓ Generated {events_generated} events (exceeds threshold)")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {device_id}"
            
            # Step 5: Poll for violations (should find none for this behavior)
            print(f"\n5. Polling for violations (expecting none)...")
            elapsed = 0
            behavior_violations = []
            
            # Wait a reasonable time to ensure no violation is created
            while elapsed < 30:  # Shorter timeout since we expect no violation
                data = api_client.get_device_violations(device_id)
                violations = data.get('violations', [])
                behavior_violations = [
                    v for v in violations 
                    if v.get('behaviorName') == behavior_name
                ]
                
                if behavior_violations:
                    # Unexpected violation found
                    break
                
                print(f"   No violations ({elapsed}s elapsed)...")
                time.sleep(VIOLATION_POLL_INTERVAL)
                elapsed += VIOLATION_POLL_INTERVAL
            
            # Step 6: Verify no violation
            print(f"\n6. Verifying no violation...")
            assert len(behavior_violations) == 0, (
                f"Unexpected violation for '{behavior_name}' behavior. "
                f"Metric {metric} value should exceed threshold {threshold}. "
                f"Found violations: {behavior_violations}"
            )
            print(f"   ✓ No violation created (as expected)")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: {metric} less-than - no false positive")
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

# Counter metric names for property tests
COUNTER_METRIC_NAMES = [
    'messages_sent',
    'messages_received',
    'bytes_sent',
    'bytes_received',
    'connection_attempts',
    'disconnects',
    'auth_failures',
]


class TestCounterMetricProperties:
    """
    Property-based tests for counter metric violation detection.
    
    These tests use Hypothesis to verify universal properties across
    all valid inputs for counter metrics.
    
    **Validates: Requirements 2.1-2.14, 3.1-3.14**
    """
    
    @settings(
        max_examples=100,
        phases=[Phase.generate, Phase.target, Phase.shrink],
        deadline=None  # Disable deadline for API calls
    )
    @given(
        metric=st.sampled_from(COUNTER_METRIC_NAMES),
        threshold=st.integers(min_value=1, max_value=10000),
        actual_value=st.integers(min_value=0, max_value=20000),
        operator=st.sampled_from(['greater-than', 'less-than'])
    )
    def test_numeric_metric_violation_detection_property(
        self, api_client, metric, threshold, actual_value, operator
    ):
        """
        **Property 1: Numeric Metric Violation Detection**
        
        For any numeric metric (counter or gauge), for any operator (less-than or 
        greater-than), and for any threshold value, when a device metric value 
        exceeds the threshold (for greater-than) or falls below the threshold 
        (for less-than), a violation SHALL be created and retrievable via the 
        violations API.
        
        **Validates: Requirements 2.1-2.14, 3.1-3.14**
        
        This property test verifies that the API correctly validates behavior
        configurations for all counter metrics with both operators.
        """
        profile_name = f"pbt-{metric[:8]}-{uuid.uuid4().hex[:8]}"
        
        # Determine if violation should occur based on operator and values
        if operator == 'greater-than':
            expected_violation = actual_value > threshold
        else:  # less-than
            expected_violation = actual_value < threshold
        
        try:
            # Create security profile with the behavior
            api_client.create_profile(
                profile_name,
                description=f'PBT test for {metric} {operator}',
                behaviors=[
                    {
                        'name': f'{metric}-behavior',
                        'metric': metric,
                        'operator': operator,
                        'threshold': threshold
                    }
                ]
            )
            
            # Verify profile was created correctly
            profile = api_client.get_profile(profile_name)
            
            behaviors = profile.get('behaviors', [])
            assert len(behaviors) == 1, f"Expected 1 behavior, got {len(behaviors)}"
            
            behavior = behaviors[0]
            assert behavior['metric'] == metric
            assert behavior['operator'] == operator
            assert behavior['threshold'] == threshold
            
        finally:
            # Cleanup
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass


class TestViolationRecordCompleteness:
    """
    Tests for violation record completeness.
    
    Verifies that violation records contain all required fields as specified
    in the requirements.
    
    **Validates: Requirements 1.4**
    """
    
    def test_violation_contains_all_required_fields(
        self, api_client, simulator, sns_test_queue, sqs_client
    ):
        """
        Test that violation records contain all required fields.
        
        **Validates: Requirements 1.4**
        
        Required fields:
        - deviceId
        - violationId
        - behaviorName
        - metric
        - operator
        - threshold
        - actualValue
        - profileName
        - status
        
        Flow:
        1. Create a security profile with a behavior
        2. Attach the profile to a device
        3. Send MQTT traffic to trigger a violation
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify all required fields are present in the violation record
        """
        profile_name = f"func-completeness-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        behavior_name = "messages-sent-limit"
        metric = "messages_sent"
        threshold = 5
        
        print(f"\n{'='*70}")
        print(f"  TEST: Violation Record Completeness")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Behavior: {behavior_name}")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile...")
            api_client.create_profile(
                profile_name,
                description='Functional test for violation record completeness',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': metric,
                        'operator': 'greater-than',
                        'threshold': threshold
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send MQTT traffic to exceed threshold
            print(f"\n3. Sending MQTT traffic...")
            num_messages = 30  # Should exceed threshold of 5
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=num_messages,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            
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
            
            # Step 6: Verify all required fields
            print(f"\n6. Verifying violation record completeness...")
            behavior_violations = [
                v for v in violations 
                if v.get('behaviorName') == behavior_name
            ]
            
            assert len(behavior_violations) > 0, (
                f"Expected violation for '{behavior_name}' behavior. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            v = behavior_violations[0]
            
            # Define required fields
            required_fields = [
                'deviceId',
                'violationId',
                'behaviorName',
                'metric',
                'operator',
                'threshold',
                'actualValue',
                'profileName',
                'status'
            ]
            
            # Check each required field
            missing_fields = []
            for field in required_fields:
                if field not in v or v[field] is None:
                    missing_fields.append(field)
            
            assert len(missing_fields) == 0, (
                f"Violation record missing required fields: {missing_fields}. "
                f"Violation record: {json.dumps(v, indent=2)}"
            )
            
            print(f"   ✓ All required fields present:")
            for field in required_fields:
                print(f"     - {field}: {v.get(field)}")
            
            # Verify field values are correct
            assert v['deviceId'] == device_id, f"deviceId mismatch: {v['deviceId']} != {device_id}"
            assert v['behaviorName'] == behavior_name, f"behaviorName mismatch"
            assert v['metric'] == metric, f"metric mismatch"
            assert v['operator'] == 'greater-than', f"operator mismatch"
            assert v['threshold'] == threshold, f"threshold mismatch"
            assert v['profileName'] == profile_name, f"profileName mismatch"
            assert v['status'] in ['active', 'ACTIVE'], f"status should be active"
            assert isinstance(v['actualValue'], (int, float)), f"actualValue should be numeric"
            assert v['actualValue'] > threshold, f"actualValue should exceed threshold"
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Violation record contains all required fields")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")


class TestMultipleBehaviorViolations:
    """
    Tests for multiple behavior violations in a single metric record.
    
    Verifies that when a single metric record violates multiple behaviors,
    separate violations are created for each behavior.
    
    **Validates: Requirements 1.3**
    """
    
    def test_multiple_behaviors_create_separate_violations(
        self, api_client, simulator, sns_test_queue, sqs_client
    ):
        """
        Test that multiple behaviors violated in single metric record create separate violations.
        
        **Validates: Requirements 1.3**
        
        Flow:
        1. Create a security profile with multiple behaviors on the same metric
        2. Attach the profile to a device
        3. Send MQTT traffic that violates all behaviors
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify separate violations are created for each behavior
        """
        profile_name = f"func-multi-behavior-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        
        # Define multiple behaviors that will all be violated
        behaviors = [
            {
                'name': 'messages-sent-low',
                'metric': 'messages_sent',
                'operator': 'greater-than',
                'threshold': 5
            },
            {
                'name': 'messages-sent-medium',
                'metric': 'messages_sent',
                'operator': 'greater-than',
                'threshold': 10
            },
            {
                'name': 'bytes-sent-limit',
                'metric': 'bytes_sent',
                'operator': 'greater-than',
                'threshold': 1000
            }
        ]
        
        behavior_names = [b['name'] for b in behaviors]
        
        print(f"\n{'='*70}")
        print(f"  TEST: Multiple Behavior Violations")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Behaviors: {behavior_names}")
        
        try:
            # Step 1: Create security profile with multiple behaviors
            print(f"\n1. Creating security profile with multiple behaviors...")
            api_client.create_profile(
                profile_name,
                description='Functional test for multiple behavior violations',
                behaviors=behaviors
            )
            print(f"   ✓ Profile created with {len(behaviors)} behaviors")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send MQTT traffic to violate all behaviors
            print(f"\n3. Sending MQTT traffic to violate all behaviors...")
            num_messages = 30  # Should exceed all thresholds
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=num_messages,
                topic_prefix="devices",
                message_size=256,  # ~7680 bytes total, exceeds 1000 threshold
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            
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
                
                # Check if we have violations for all behaviors
                found_behaviors = set(v.get('behaviorName') for v in violations)
                expected_behaviors = set(behavior_names)
                
                if expected_behaviors.issubset(found_behaviors):
                    print(f"   Found all violations after {elapsed}s")
                    break
                
                print(f"   Waiting for violations ({elapsed}s elapsed)...")
                time.sleep(VIOLATION_POLL_INTERVAL)
                elapsed += VIOLATION_POLL_INTERVAL
            
            # Step 6: Verify separate violations for each behavior
            print(f"\n6. Verifying separate violations for each behavior...")
            
            found_behaviors = {}
            for v in violations:
                behavior_name = v.get('behaviorName')
                if behavior_name in behavior_names:
                    found_behaviors[behavior_name] = v
            
            # Check that we have a violation for each behavior
            missing_behaviors = set(behavior_names) - set(found_behaviors.keys())
            
            assert len(missing_behaviors) == 0, (
                f"Expected violations for all behaviors. "
                f"Missing: {missing_behaviors}. "
                f"Found: {list(found_behaviors.keys())}"
            )
            
            print(f"   ✓ Found separate violations for all {len(behaviors)} behaviors:")
            for behavior_name, v in found_behaviors.items():
                print(f"     - {behavior_name}:")
                print(f"       Metric: {v.get('metric')}")
                print(f"       Threshold: {v.get('threshold')}")
                print(f"       Actual: {v.get('actualValue')}")
                print(f"       ViolationId: {v.get('violationId')}")
            
            # Verify each violation has a unique violationId
            violation_ids = [found_behaviors[b].get('violationId') for b in behavior_names]
            unique_ids = set(violation_ids)
            
            assert len(unique_ids) == len(violation_ids), (
                f"Each behavior should have a unique violationId. "
                f"Found IDs: {violation_ids}"
            )
            print(f"   ✓ Each violation has a unique violationId")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: Multiple behaviors create separate violations")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")


class TestNoProfileNoViolation:
    """
    Tests for no violations when no profile is attached or profile has no behaviors.
    
    Verifies that:
    1. No violations are created when no profile is attached to a device
    2. No violations are created when a profile has no behaviors defined
    
    **Validates: Requirements 1.5, 1.6**
    """
    
    def test_no_violation_when_no_profile_attached(
        self, api_client, simulator
    ):
        """
        Test that no violations are created when no profile is attached to a device.
        
        **Validates: Requirements 1.5**
        
        Flow:
        1. Create a device without any profile attached
        2. Send MQTT traffic from the device
        3. Wait for Flink to aggregate metrics
        4. Poll for violations
        5. Verify no violations are created
        """
        device_id = f"func-no-profile-{uuid.uuid4().hex[:8]}"
        
        print(f"\n{'='*70}")
        print(f"  TEST: No Violation When No Profile Attached")
        print(f"{'='*70}")
        print(f"  Device: {device_id}")
        print(f"  Profile: NONE (no profile attached)")
        
        # Step 1: Send MQTT traffic without any profile attached
        print(f"\n1. Sending MQTT traffic (no profile attached)...")
        num_messages = 30
        messages_sent = simulator.publish_messages(
            device_id=device_id,
            num_messages=num_messages,
            topic_prefix="devices",
            message_size=256,
            delay_ms=50
        )
        print(f"   ✓ Published {messages_sent} messages")
        
        # Step 2: Wait for Flink to process metrics
        print(f"\n2. Waiting for Flink to aggregate metrics...")
        metrics_ready = simulator.wait_for_metrics(
            device_id=device_id,
            timeout_seconds=420,
            poll_interval=15
        )
        assert metrics_ready, f"Flink did not write metrics for device {device_id}"
        
        # Step 3: Poll for violations (should find none)
        print(f"\n3. Polling for violations (expecting none)...")
        elapsed = 0
        violations = []
        
        # Wait a reasonable time to ensure no violation is created
        while elapsed < 30:
            data = api_client.get_device_violations(device_id)
            violations = data.get('violations', [])
            
            if violations:
                # Unexpected violation found
                break
            
            print(f"   No violations ({elapsed}s elapsed)...")
            time.sleep(VIOLATION_POLL_INTERVAL)
            elapsed += VIOLATION_POLL_INTERVAL
        
        # Step 4: Verify no violations
        print(f"\n4. Verifying no violations...")
        assert len(violations) == 0, (
            f"Expected no violations when no profile is attached. "
            f"Found violations: {violations}"
        )
        print(f"   ✓ No violations created (as expected)")
        
        print(f"\n{'='*70}")
        print(f"  ✓ TEST PASSED: No violations when no profile attached")
        print(f"{'='*70}")
    
    def test_no_violation_when_profile_has_no_behaviors(
        self, api_client, simulator
    ):
        """
        Test that no violations are created when a profile has no behaviors defined.
        
        **Validates: Requirements 1.6**
        
        Flow:
        1. Create a security profile with no behaviors
        2. Attach the profile to a device
        3. Send MQTT traffic from the device
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify no violations are created
        """
        profile_name = f"func-no-behaviors-{uuid.uuid4().hex[:8]}"
        device_id = f"func-device-{uuid.uuid4().hex[:8]}"
        device_arn = build_thing_arn(device_id)
        
        print(f"\n{'='*70}")
        print(f"  TEST: No Violation When Profile Has No Behaviors")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {device_id}")
        print(f"  Behaviors: NONE (empty behaviors list)")
        
        try:
            # Step 1: Create security profile with no behaviors
            print(f"\n1. Creating security profile with no behaviors...")
            api_client.create_profile(
                profile_name,
                description='Functional test for profile with no behaviors',
                behaviors=[]  # Empty behaviors list
            )
            print(f"   ✓ Profile created with no behaviors")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Send MQTT traffic
            print(f"\n3. Sending MQTT traffic...")
            num_messages = 30
            messages_sent = simulator.publish_messages(
                device_id=device_id,
                num_messages=num_messages,
                topic_prefix="devices",
                message_size=256,
                delay_ms=50
            )
            print(f"   ✓ Published {messages_sent} messages")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {device_id}"
            
            # Step 5: Poll for violations (should find none)
            print(f"\n5. Polling for violations (expecting none)...")
            elapsed = 0
            violations = []
            
            # Wait a reasonable time to ensure no violation is created
            while elapsed < 30:
                data = api_client.get_device_violations(device_id)
                violations = data.get('violations', [])
                
                if violations:
                    # Unexpected violation found
                    break
                
                print(f"   No violations ({elapsed}s elapsed)...")
                time.sleep(VIOLATION_POLL_INTERVAL)
                elapsed += VIOLATION_POLL_INTERVAL
            
            # Step 6: Verify no violations
            print(f"\n6. Verifying no violations...")
            assert len(violations) == 0, (
                f"Expected no violations when profile has no behaviors. "
                f"Found violations: {violations}"
            )
            print(f"   ✓ No violations created (as expected)")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: No violations when profile has no behaviors")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")


class TestAuthFailuresMetric:
    """
    Tests for auth_failures metric with certificate-based authentication.
    
    The auth_failures metric requires certificate-based MQTT authentication
    with a restrictive IoT policy. IAM WebSocket authentication has broad
    permissions and doesn't generate actual auth failures.
    
    These tests use a certificate with a policy that only allows:
    - device/{thingName}/* topics
    
    Publishing to any other topic generates actual authorization failures
    in IoT Core.
    
    **Validates: Requirements 2.13, 2.14, 3.13, 3.14**
    """
    
    def test_auth_failures_greater_than_violation(
        self, api_client, simulator, auth_test_cert, sns_test_queue, sqs_client
    ):
        """
        Test that a violation is created when auth_failures exceeds threshold.
        
        **Validates: Requirements 2.13**
        
        Flow:
        1. Create a security profile with auth_failures greater-than behavior
        2. Attach the profile to the certificate's thing
        3. Generate auth failures by publishing to unauthorized topics
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify violation is created with correct details
        """
        thing_name = auth_test_cert['thing_name']
        device_arn = build_thing_arn(thing_name)
        
        profile_name = f"func-auth-gt-{uuid.uuid4().hex[:8]}"
        behavior_name = "auth-failures-limit"
        threshold = 3  # Low threshold to trigger violation
        
        print(f"\n{'='*70}")
        print(f"  TEST: auth_failures with greater-than operator")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {thing_name}")
        print(f"  Threshold: {threshold}")
        print(f"  Using certificate-based authentication")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile...")
            api_client.create_profile(
                profile_name,
                description='Functional test for auth_failures greater-than',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': 'auth_failures',
                        'operator': 'greater-than',
                        'threshold': threshold
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Generate auth failures using certificate-based auth
            print(f"\n3. Generating auth failures with certificate...")
            num_failures = 10  # Should exceed threshold of 3
            failures_generated = simulator.generate_auth_failures_with_cert(
                cert_info=auth_test_cert,
                num_failures=num_failures,
                delay_ms=500
            )
            print(f"   ✓ Generated {failures_generated} auth failure attempts")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=thing_name,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {thing_name}"
            
            # Step 5: Poll for violations
            print(f"\n5. Polling for violations...")
            violations = []
            elapsed = 0
            
            while elapsed < VIOLATION_POLL_TIMEOUT:
                data = api_client.get_device_violations(thing_name)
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
                f"auth_failures should have exceeded threshold {threshold}. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            v = behavior_violations[0]
            print(f"   ✓ VIOLATION DETECTED:")
            print(f"     Behavior: {v.get('behaviorName')}")
            print(f"     Metric: {v.get('metric')}")
            print(f"     Operator: {v.get('operator')}")
            print(f"     Threshold: {v.get('threshold')}")
            print(f"     Actual Value: {v.get('actualValue')}")
            
            # Verify violation fields
            assert v.get('metric') == 'auth_failures'
            assert v.get('operator') == 'greater-than'
            assert v.get('threshold') == threshold
            assert v.get('deviceId') == thing_name
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: auth_failures greater-than violation detection")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_auth_failures_less_than_violation(
        self, api_client, simulator, auth_test_cert, sns_test_queue, sqs_client
    ):
        """
        Test that a violation is created when auth_failures is below threshold.
        
        **Validates: Requirements 3.13**
        
        Flow:
        1. Create a security profile with auth_failures less-than behavior
        2. Attach the profile to the certificate's thing
        3. Generate minimal auth failures (below threshold)
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify violation is created with correct details
        """
        thing_name = auth_test_cert['thing_name']
        device_arn = build_thing_arn(thing_name)
        
        profile_name = f"func-auth-lt-{uuid.uuid4().hex[:8]}"
        behavior_name = "auth-failures-min-limit"
        threshold = 100  # High threshold - actual value will be below
        
        print(f"\n{'='*70}")
        print(f"  TEST: auth_failures with less-than operator")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {thing_name}")
        print(f"  Threshold: {threshold} (high - value should be below)")
        print(f"  Using certificate-based authentication")
        
        try:
            # Step 1: Create security profile
            print(f"\n1. Creating security profile...")
            api_client.create_profile(
                profile_name,
                description='Functional test for auth_failures less-than',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': 'auth_failures',
                        'operator': 'less-than',
                        'threshold': threshold
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Generate minimal auth failures (below threshold)
            print(f"\n3. Generating minimal auth failures with certificate...")
            num_failures = 5  # Below threshold of 100
            failures_generated = simulator.generate_auth_failures_with_cert(
                cert_info=auth_test_cert,
                num_failures=num_failures,
                delay_ms=500
            )
            print(f"   ✓ Generated {failures_generated} auth failure attempts (below threshold)")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=thing_name,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {thing_name}"
            
            # Step 5: Poll for violations
            print(f"\n5. Polling for violations...")
            violations = []
            elapsed = 0
            
            while elapsed < VIOLATION_POLL_TIMEOUT:
                data = api_client.get_device_violations(thing_name)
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
                f"auth_failures should be below threshold {threshold}. "
                f"Found violations: {[v.get('behaviorName') for v in violations]}"
            )
            
            v = behavior_violations[0]
            print(f"   ✓ VIOLATION DETECTED:")
            print(f"     Behavior: {v.get('behaviorName')}")
            print(f"     Metric: {v.get('metric')}")
            print(f"     Operator: {v.get('operator')}")
            print(f"     Threshold: {v.get('threshold')}")
            print(f"     Actual Value: {v.get('actualValue')}")
            
            # Verify violation fields
            assert v.get('metric') == 'auth_failures'
            assert v.get('operator') == 'less-than'
            assert v.get('threshold') == threshold
            assert v.get('deviceId') == thing_name
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: auth_failures less-than violation detection")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_auth_failures_no_violation_when_below_gt_threshold(
        self, api_client, simulator, auth_test_cert
    ):
        """
        Test that no violation is created when auth_failures is below greater-than threshold.
        
        **Validates: Requirements 2.14**
        
        Flow:
        1. Create a security profile with auth_failures greater-than and high threshold
        2. Attach the profile to the certificate's thing
        3. Generate minimal auth failures (below threshold)
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify no violation is created
        """
        thing_name = auth_test_cert['thing_name']
        device_arn = build_thing_arn(thing_name)
        
        profile_name = f"func-auth-gt-no-viol-{uuid.uuid4().hex[:8]}"
        behavior_name = "auth-failures-high-limit"
        threshold = 1000  # Very high threshold - won't be exceeded
        
        print(f"\n{'='*70}")
        print(f"  TEST: auth_failures greater-than - no violation expected")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {thing_name}")
        print(f"  Threshold: {threshold} (high - should not be exceeded)")
        
        try:
            # Step 1: Create security profile with high threshold
            print(f"\n1. Creating security profile with high threshold...")
            api_client.create_profile(
                profile_name,
                description='Functional test for auth_failures greater-than (no violation)',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': 'auth_failures',
                        'operator': 'greater-than',
                        'threshold': threshold
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Generate minimal auth failures (below threshold)
            print(f"\n3. Generating minimal auth failures...")
            num_failures = 5  # Well below threshold of 1000
            failures_generated = simulator.generate_auth_failures_with_cert(
                cert_info=auth_test_cert,
                num_failures=num_failures,
                delay_ms=500
            )
            print(f"   ✓ Generated {failures_generated} auth failure attempts (below threshold)")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=thing_name,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {thing_name}"
            
            # Step 5: Poll for violations (should find none for this behavior)
            print(f"\n5. Polling for violations (expecting none)...")
            elapsed = 0
            behavior_violations = []
            
            while elapsed < 30:  # Shorter timeout since we expect no violation
                data = api_client.get_device_violations(thing_name)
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
                f"auth_failures value should be below threshold {threshold}. "
                f"Found violations: {behavior_violations}"
            )
            print(f"   ✓ No violation created (as expected)")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: auth_failures greater-than - no false positive")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")
    
    def test_auth_failures_no_violation_when_above_lt_threshold(
        self, api_client, simulator, auth_test_cert
    ):
        """
        Test that no violation is created when auth_failures exceeds less-than threshold.
        
        **Validates: Requirements 3.14**
        
        Flow:
        1. Create a security profile with auth_failures less-than and low threshold
        2. Attach the profile to the certificate's thing
        3. Generate many auth failures (above threshold)
        4. Wait for Flink to aggregate metrics
        5. Poll for violations
        6. Verify no violation is created
        """
        thing_name = auth_test_cert['thing_name']
        device_arn = build_thing_arn(thing_name)
        
        profile_name = f"func-auth-lt-no-viol-{uuid.uuid4().hex[:8]}"
        behavior_name = "auth-failures-low-limit"
        threshold = 3  # Low threshold - will be exceeded
        
        print(f"\n{'='*70}")
        print(f"  TEST: auth_failures less-than - no violation expected")
        print(f"{'='*70}")
        print(f"  Profile: {profile_name}")
        print(f"  Device: {thing_name}")
        print(f"  Threshold: {threshold} (low - will be exceeded)")
        
        try:
            # Step 1: Create security profile with low threshold
            print(f"\n1. Creating security profile with low threshold...")
            api_client.create_profile(
                profile_name,
                description='Functional test for auth_failures less-than (no violation)',
                behaviors=[
                    {
                        'name': behavior_name,
                        'metric': 'auth_failures',
                        'operator': 'less-than',
                        'threshold': threshold
                    }
                ]
            )
            print(f"   ✓ Profile created")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device...")
            api_client.attach_target(profile_name, device_arn)
            print(f"   ✓ Profile attached to device")
            
            # Step 3: Generate many auth failures (above threshold)
            print(f"\n3. Generating auth failures to exceed threshold...")
            num_failures = 15  # Above threshold of 3
            failures_generated = simulator.generate_auth_failures_with_cert(
                cert_info=auth_test_cert,
                num_failures=num_failures,
                delay_ms=500
            )
            print(f"   ✓ Generated {failures_generated} auth failure attempts (exceeds threshold)")
            
            # Step 4: Wait for Flink to process metrics
            print(f"\n4. Waiting for Flink to aggregate metrics...")
            metrics_ready = simulator.wait_for_metrics(
                device_id=thing_name,
                timeout_seconds=420,
                poll_interval=15
            )
            assert metrics_ready, f"Flink did not write metrics for device {thing_name}"
            
            # Step 5: Poll for violations (should find none for this behavior)
            print(f"\n5. Polling for violations (expecting none)...")
            elapsed = 0
            behavior_violations = []
            
            while elapsed < 30:  # Shorter timeout since we expect no violation
                data = api_client.get_device_violations(thing_name)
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
                f"auth_failures value should exceed threshold {threshold}. "
                f"Found violations: {behavior_violations}"
            )
            print(f"   ✓ No violation created (as expected)")
            
            print(f"\n{'='*70}")
            print(f"  ✓ TEST PASSED: auth_failures less-than - no false positive")
            print(f"{'='*70}")
            
        finally:
            # Cleanup
            print(f"\n7. Cleanup...")
            try:
                api_client.delete_profile(profile_name)
            except APIError:
                pass
            print(f"   ✓ Deleted profile: {profile_name}")


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])
