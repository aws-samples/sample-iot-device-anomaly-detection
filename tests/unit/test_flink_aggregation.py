# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Flink Aggregation Logic Tests

Property-based tests for metrics aggregation logic.
These tests verify the aggregation functions without running Flink.
"""
import os
import sys
import re
import pytest
from typing import List, Dict, Any
from datetime import datetime, timezone

from hypothesis import given, strategies as st, assume, settings

# Add flink to path for testing aggregation logic
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'flink'))


# Test data generators
event_type_strategy = st.sampled_from(['connected', 'disconnected', 'message', 'auth_failure'])

device_id_strategy = st.text(
    min_size=1,
    max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N', 'Pd'))
).filter(lambda x: x.strip() == x and len(x) > 0)

ip_address_strategy = st.from_regex(
    r'(10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}',
    fullmatch=True
)

msg_size_strategy = st.integers(min_value=1, max_value=100000)

# Topic patterns that match receiver patterns
receiver_topic_strategy = st.one_of(
    st.builds(lambda d: f'devices/{d}/commands/test', device_id_strategy),
    st.builds(lambda d: f'devices/{d}/inbox/msg', device_id_strategy),
    st.builds(lambda d: f'cmd/{d}/action', device_id_strategy),
)

# Topic patterns that don't match receiver patterns
sender_topic_strategy = st.one_of(
    st.builds(lambda d: f'devices/{d}/telemetry', device_id_strategy),
    st.builds(lambda d: f'sensors/{d}/data', device_id_strategy),
    st.builds(lambda d: f'{d}/status', device_id_strategy),
)


# Disconnect duration strategy (0 to 24 hours in milliseconds)
disconnect_duration_strategy = st.integers(min_value=0, max_value=86400000)


@st.composite
def iot_event_strategy(draw, event_type=None):
    """Generate a random IoT event."""
    if event_type is None:
        event_type = draw(event_type_strategy)
    
    event = {
        'eventType': event_type,
        'deviceId': draw(device_id_strategy),
        'ts': draw(st.integers(min_value=1700000000000, max_value=1800000000000)),
        'sourceIp': draw(ip_address_strategy),
    }
    
    if event_type == 'message':
        # Randomly choose sender or receiver topic
        if draw(st.booleans()):
            event['topic'] = draw(receiver_topic_strategy)
        else:
            event['topic'] = draw(sender_topic_strategy)
        event['msgSize'] = draw(msg_size_strategy)
    
    if event_type == 'connected':
        # Connected events may have disconnectDuration (time since last disconnect)
        if draw(st.booleans()):
            event['disconnectDuration'] = draw(disconnect_duration_strategy)
    
    if event_type == 'auth_failure':
        event['failureType'] = draw(st.sampled_from(['AUTHENTICATION', 'AUTHORIZATION']))
        event['action'] = draw(st.sampled_from(['CONNECT', 'PUBLISH', 'SUBSCRIBE']))
    
    return event


@st.composite
def event_batch_strategy(draw, min_size=1, max_size=50):
    """Generate a batch of IoT events for a single device."""
    device_id = draw(device_id_strategy)
    num_events = draw(st.integers(min_value=min_size, max_value=max_size))
    
    events = []
    for _ in range(num_events):
        event = draw(iot_event_strategy())
        event['deviceId'] = device_id  # Override to ensure same device
        events.append(event)
    
    return events


# Receiver pattern regex (same as in app.py)
RECEIVER_PATTERNS = [
    r'devices/([^/]+)/commands.*',
    r'devices/([^/]+)/inbox.*',
    r'cmd/([^/]+)/.*'
]
RECEIVER_REGEX = '|'.join(RECEIVER_PATTERNS)


def extract_receiver_device_id(topic: str) -> str:
    """Extract device ID from receiver topic pattern."""
    if not topic:
        return None
    
    for pattern in RECEIVER_PATTERNS:
        match = re.match(pattern, topic)
        if match:
            return match.group(1)
    return None


def is_receiver_topic(topic: str) -> bool:
    """Check if topic matches receiver patterns."""
    return extract_receiver_device_id(topic) is not None


def aggregate_metrics(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Aggregate metrics from a list of events.
    
    This mirrors the Flink SQL aggregation logic for testing.
    """
    if not events:
        return None
    
    device_id = events[0].get('deviceId')
    
    metrics = {
        'deviceId': device_id,
        'messagesSent': 0,
        'messagesReceived': 0,
        'bytesSent': 0,
        'bytesReceived': 0,
        'maxMessageSize': 0,
        'minMessageSize': None,
        'connectionAttempts': 0,
        'disconnects': 0,
        'authFailures': 0,
        'maxDisconnectDuration': 0,
        'sourceIps': set(),  # Use set for unique IPs
    }
    
    for event in events:
        event_type = event.get('eventType')
        
        if event_type == 'message':
            metrics['messagesSent'] += 1
            msg_size = event.get('msgSize', 0)
            metrics['bytesSent'] += msg_size
            metrics['maxMessageSize'] = max(metrics['maxMessageSize'], msg_size)
            
            # Track minMessageSize (only positive values, excludes zeros)
            if msg_size > 0:
                if metrics['minMessageSize'] is None:
                    metrics['minMessageSize'] = msg_size
                else:
                    metrics['minMessageSize'] = min(metrics['minMessageSize'], msg_size)
            
            # Check if this is a receiver topic
            topic = event.get('topic')
            if is_receiver_topic(topic):
                metrics['messagesReceived'] += 1
                metrics['bytesReceived'] += msg_size
        
        elif event_type == 'connected':
            metrics['connectionAttempts'] += 1
            # Track maxDisconnectDuration from connected events
            disconnect_duration = event.get('disconnectDuration', 0) or 0
            metrics['maxDisconnectDuration'] = max(metrics['maxDisconnectDuration'], disconnect_duration)
        
        elif event_type == 'disconnected':
            metrics['disconnects'] += 1
        
        elif event_type == 'auth_failure':
            metrics['authFailures'] += 1
        
        # Track source IPs (collect unique IPs)
        source_ip = event.get('sourceIp')
        if source_ip:
            metrics['sourceIps'].add(source_ip)
    
    # Convert sourceIps set to comma-separated string
    metrics['sourceIps'] = ','.join(sorted(metrics['sourceIps'])) if metrics['sourceIps'] else None
    
    return metrics


class TestReceiverPatternExtraction:
    """
    Tests for receiver pattern extraction.
    
    **Property 7: Receiver Pattern Extraction**
    **Validates: Requirements 5.3**
    """
    
    def test_devices_commands_pattern(self):
        """Test devices/{id}/commands/* pattern."""
        assert extract_receiver_device_id('devices/sensor-001/commands/on') == 'sensor-001'
        assert extract_receiver_device_id('devices/abc123/commands') == 'abc123'
        assert extract_receiver_device_id('devices/test/commands/nested/path') == 'test'
    
    def test_devices_inbox_pattern(self):
        """Test devices/{id}/inbox/* pattern."""
        assert extract_receiver_device_id('devices/sensor-001/inbox/msg') == 'sensor-001'
        assert extract_receiver_device_id('devices/abc123/inbox') == 'abc123'
    
    def test_cmd_pattern(self):
        """Test cmd/{id}/* pattern."""
        assert extract_receiver_device_id('cmd/sensor-001/action') == 'sensor-001'
        assert extract_receiver_device_id('cmd/abc123/test') == 'abc123'
    
    def test_non_receiver_patterns(self):
        """Test topics that don't match receiver patterns."""
        assert extract_receiver_device_id('devices/sensor-001/telemetry') is None
        assert extract_receiver_device_id('sensors/abc123/data') is None
        assert extract_receiver_device_id('status/device-001') is None
        assert extract_receiver_device_id(None) is None
        assert extract_receiver_device_id('') is None
    
    @given(device_id=device_id_strategy)
    @settings(max_examples=50)
    def test_receiver_topic_extracts_device_id(self, device_id):
        """
        Property: For any device ID, receiver topics extract that ID.
        
        **Validates: Requirements 5.3**
        """
        assume(device_id.strip())
        
        # Test all receiver patterns
        topics = [
            f'devices/{device_id}/commands/test',
            f'devices/{device_id}/inbox/msg',
            f'cmd/{device_id}/action',
        ]
        
        for topic in topics:
            extracted = extract_receiver_device_id(topic)
            assert extracted == device_id, f"Expected {device_id}, got {extracted} for topic {topic}"


class TestMetricsAggregation:
    """
    Tests for metrics aggregation logic.
    
    **Property 6: Metrics Aggregation Correctness**
    **Validates: Requirements 5.2**
    """
    
    def test_empty_events(self):
        """Test aggregation with no events."""
        assert aggregate_metrics([]) is None
    
    def test_single_message_event(self):
        """Test aggregation with single message event."""
        events = [{
            'eventType': 'message',
            'deviceId': 'device-001',
            'ts': 1700000000000,
            'topic': 'sensors/device-001/data',
            'msgSize': 100,
            'sourceIp': '10.0.0.1'
        }]
        
        metrics = aggregate_metrics(events)
        
        assert metrics['deviceId'] == 'device-001'
        assert metrics['messagesSent'] == 1
        assert metrics['messagesReceived'] == 0  # Not a receiver topic
        assert metrics['bytesSent'] == 100
        assert metrics['bytesReceived'] == 0
        assert metrics['maxMessageSize'] == 100
        assert '10.0.0.1' in metrics['sourceIps']
    
    def test_receiver_message_event(self):
        """Test aggregation with receiver message event."""
        events = [{
            'eventType': 'message',
            'deviceId': 'device-001',
            'ts': 1700000000000,
            'topic': 'devices/device-002/commands/on',
            'msgSize': 50,
            'sourceIp': '10.0.0.1'
        }]
        
        metrics = aggregate_metrics(events)
        
        assert metrics['messagesSent'] == 1
        assert metrics['messagesReceived'] == 1  # Receiver topic
        assert metrics['bytesSent'] == 50
        assert metrics['bytesReceived'] == 50
    
    def test_connection_events(self):
        """Test aggregation with connection events."""
        events = [
            {'eventType': 'connected', 'deviceId': 'device-001', 'ts': 1700000000000, 'sourceIp': '10.0.0.1'},
            {'eventType': 'disconnected', 'deviceId': 'device-001', 'ts': 1700000001000, 'sourceIp': '10.0.0.1'},
            {'eventType': 'connected', 'deviceId': 'device-001', 'ts': 1700000002000, 'sourceIp': '10.0.0.2'},
        ]
        
        metrics = aggregate_metrics(events)
        
        assert metrics['connectionAttempts'] == 2
        assert metrics['disconnects'] == 1
        assert '10.0.0.2' in metrics['sourceIps']
    
    def test_auth_failure_events(self):
        """Test aggregation with auth failure events."""
        events = [
            {'eventType': 'auth_failure', 'deviceId': 'device-001', 'ts': 1700000000000, 
             'sourceIp': '10.0.0.1', 'failureType': 'AUTHENTICATION', 'action': 'CONNECT'},
            {'eventType': 'auth_failure', 'deviceId': 'device-001', 'ts': 1700000001000,
             'sourceIp': '10.0.0.1', 'failureType': 'AUTHORIZATION', 'action': 'PUBLISH'},
        ]
        
        metrics = aggregate_metrics(events)
        
        assert metrics['authFailures'] == 2
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_messages_sent_equals_message_event_count(self, events):
        """
        Property: messagesSent equals count of message events.
        
        **Property 6: Metrics Aggregation Correctness**
        **Validates: Requirements 5.2**
        """
        metrics = aggregate_metrics(events)
        
        expected_messages_sent = sum(1 for e in events if e.get('eventType') == 'message')
        assert metrics['messagesSent'] == expected_messages_sent
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_connection_attempts_equals_connected_count(self, events):
        """
        Property: connectionAttempts equals count of connected events.
        
        **Property 6: Metrics Aggregation Correctness**
        **Validates: Requirements 5.2**
        """
        metrics = aggregate_metrics(events)
        
        expected_connections = sum(1 for e in events if e.get('eventType') == 'connected')
        assert metrics['connectionAttempts'] == expected_connections
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_disconnects_equals_disconnected_count(self, events):
        """
        Property: disconnects equals count of disconnected events.
        
        **Property 6: Metrics Aggregation Correctness**
        **Validates: Requirements 5.2**
        """
        metrics = aggregate_metrics(events)
        
        expected_disconnects = sum(1 for e in events if e.get('eventType') == 'disconnected')
        assert metrics['disconnects'] == expected_disconnects
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_auth_failures_equals_auth_failure_count(self, events):
        """
        Property: authFailures equals count of auth_failure events.
        
        **Property 6: Metrics Aggregation Correctness**
        **Validates: Requirements 5.2**
        """
        metrics = aggregate_metrics(events)
        
        expected_auth_failures = sum(1 for e in events if e.get('eventType') == 'auth_failure')
        assert metrics['authFailures'] == expected_auth_failures
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_bytes_sent_equals_sum_of_msg_size(self, events):
        """
        Property: bytesSent equals sum of msgSize for message events.
        
        **Property 6: Metrics Aggregation Correctness**
        **Validates: Requirements 5.2**
        """
        metrics = aggregate_metrics(events)
        
        expected_bytes = sum(
            e.get('msgSize', 0) 
            for e in events 
            if e.get('eventType') == 'message'
        )
        assert metrics['bytesSent'] == expected_bytes
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_max_message_size_is_max_of_msg_size(self, events):
        """
        Property: maxMessageSize equals max of msgSize for message events.
        
        **Property 6: Metrics Aggregation Correctness**
        **Validates: Requirements 5.2**
        """
        metrics = aggregate_metrics(events)
        
        message_sizes = [
            e.get('msgSize', 0) 
            for e in events 
            if e.get('eventType') == 'message'
        ]
        expected_max = max(message_sizes) if message_sizes else 0
        assert metrics['maxMessageSize'] == expected_max
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_min_message_size_excludes_zeros(self, events):
        """
        Property: minMessageSize equals min of positive msgSize values, excluding zeros.
        
        **Property 1: Minimum Aggregation Excludes Zeros**
        **Validates: Requirements 1.1, 1.4**
        """
        metrics = aggregate_metrics(events)
        
        # Get all positive message sizes (excluding zeros)
        positive_sizes = [
            e.get('msgSize', 0) 
            for e in events 
            if e.get('eventType') == 'message' and e.get('msgSize', 0) > 0
        ]
        expected_min = min(positive_sizes) if positive_sizes else None
        assert metrics['minMessageSize'] == expected_min
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_messages_received_counts_receiver_topics(self, events):
        """
        Property: messagesReceived counts only messages to receiver patterns.
        
        **Property 7: Receiver Pattern Extraction**
        **Validates: Requirements 5.3**
        """
        metrics = aggregate_metrics(events)
        
        expected_received = sum(
            1 for e in events 
            if e.get('eventType') == 'message' and is_receiver_topic(e.get('topic'))
        )
        assert metrics['messagesReceived'] == expected_received
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_bytes_received_sums_receiver_msg_sizes(self, events):
        """
        Property: bytesReceived sums msgSize for receiver topic messages.
        
        **Property 7: Receiver Pattern Extraction**
        **Validates: Requirements 5.3**
        """
        metrics = aggregate_metrics(events)
        
        expected_bytes = sum(
            e.get('msgSize', 0) 
            for e in events 
            if e.get('eventType') == 'message' and is_receiver_topic(e.get('topic'))
        )
        assert metrics['bytesReceived'] == expected_bytes
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_max_disconnect_duration_is_max_of_disconnect_durations(self, events):
        """
        Property: maxDisconnectDuration equals max of disconnectDuration for connected events.
        
        **Property 8: Flink MAX Aggregation**
        **Validates: Requirements 5.2**
        """
        metrics = aggregate_metrics(events)
        
        # Get all disconnect durations from connected events (treating None/missing as 0)
        disconnect_durations = [
            e.get('disconnectDuration', 0) or 0
            for e in events 
            if e.get('eventType') == 'connected'
        ]
        expected_max = max(disconnect_durations) if disconnect_durations else 0
        assert metrics['maxDisconnectDuration'] == expected_max


class TestAggregationEdgeCases:
    """Edge case tests for aggregation logic."""
    
    def test_mixed_event_types(self):
        """Test aggregation with all event types."""
        events = [
            {'eventType': 'connected', 'deviceId': 'd1', 'ts': 1, 'sourceIp': '10.0.0.1'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 2, 'topic': 't1', 'msgSize': 100, 'sourceIp': '10.0.0.1'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 3, 'topic': 'devices/x/commands/y', 'msgSize': 50, 'sourceIp': '10.0.0.1'},
            {'eventType': 'auth_failure', 'deviceId': 'd1', 'ts': 4, 'sourceIp': '10.0.0.2'},
            {'eventType': 'disconnected', 'deviceId': 'd1', 'ts': 5, 'sourceIp': '10.0.0.2'},
        ]
        
        metrics = aggregate_metrics(events)
        
        assert metrics['connectionAttempts'] == 1
        assert metrics['disconnects'] == 1
        assert metrics['messagesSent'] == 2
        assert metrics['messagesReceived'] == 1
        assert metrics['bytesSent'] == 150
        assert metrics['bytesReceived'] == 50
        assert metrics['maxMessageSize'] == 100
        assert metrics['authFailures'] == 1
        assert '10.0.0.2' in metrics['sourceIps']
    
    def test_no_source_ip(self):
        """Test aggregation when sourceIp is missing."""
        events = [
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 1, 'topic': 't1', 'msgSize': 100},
        ]
        
        metrics = aggregate_metrics(events)
        
        assert metrics['sourceIps'] is None
    
    def test_zero_msg_size(self):
        """Test aggregation with zero message size."""
        events = [
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 1, 'topic': 't1', 'msgSize': 0, 'sourceIp': '10.0.0.1'},
        ]
        
        metrics = aggregate_metrics(events)
        
        assert metrics['messagesSent'] == 1
        assert metrics['bytesSent'] == 0
        assert metrics['maxMessageSize'] == 0
        assert metrics['minMessageSize'] is None  # Zero is excluded
    
    def test_min_message_size_with_mixed_sizes(self):
        """Test minMessageSize with mix of zero and positive sizes."""
        events = [
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 1, 'topic': 't1', 'msgSize': 0, 'sourceIp': '10.0.0.1'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 2, 'topic': 't2', 'msgSize': 100, 'sourceIp': '10.0.0.1'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 3, 'topic': 't3', 'msgSize': 50, 'sourceIp': '10.0.0.1'},
        ]
        
        metrics = aggregate_metrics(events)
        
        assert metrics['minMessageSize'] == 50  # Minimum of positive values only
        assert metrics['maxMessageSize'] == 100
    
    def test_min_message_size_all_zeros(self):
        """Test minMessageSize when all message sizes are zero."""
        events = [
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 1, 'topic': 't1', 'msgSize': 0, 'sourceIp': '10.0.0.1'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 2, 'topic': 't2', 'msgSize': 0, 'sourceIp': '10.0.0.1'},
        ]
        
        metrics = aggregate_metrics(events)
        
        assert metrics['minMessageSize'] is None  # No positive values


class TestMultipleSourceIPs:
    """Tests for LISTAGG(DISTINCT sourceIp) aggregation."""
    
    def test_multiple_unique_ips_aggregated(self):
        """Multiple unique source IPs are collected."""
        events = [
            {'eventType': 'connected', 'deviceId': 'd1', 'ts': 1, 'sourceIp': '10.0.0.1'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 2, 'topic': 't1', 'msgSize': 100, 'sourceIp': '10.0.0.2'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 3, 'topic': 't2', 'msgSize': 50, 'sourceIp': '10.0.0.3'},
            {'eventType': 'disconnected', 'deviceId': 'd1', 'ts': 4, 'sourceIp': '10.0.0.1'},
        ]
        
        metrics = aggregate_metrics(events)
        
        # Should have all 3 unique IPs
        source_ips = metrics['sourceIps'].split(',')
        assert len(source_ips) == 3
        assert '10.0.0.1' in source_ips
        assert '10.0.0.2' in source_ips
        assert '10.0.0.3' in source_ips
    
    def test_duplicate_ips_deduplicated(self):
        """Duplicate source IPs are deduplicated (DISTINCT)."""
        events = [
            {'eventType': 'connected', 'deviceId': 'd1', 'ts': 1, 'sourceIp': '10.0.0.1'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 2, 'topic': 't1', 'msgSize': 100, 'sourceIp': '10.0.0.1'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 3, 'topic': 't2', 'msgSize': 50, 'sourceIp': '10.0.0.1'},
            {'eventType': 'disconnected', 'deviceId': 'd1', 'ts': 4, 'sourceIp': '10.0.0.1'},
        ]
        
        metrics = aggregate_metrics(events)
        
        # Should have only 1 unique IP
        assert metrics['sourceIps'] == '10.0.0.1'
    
    def test_mixed_unique_and_duplicate_ips(self):
        """Mix of unique and duplicate IPs results in unique list."""
        events = [
            {'eventType': 'connected', 'deviceId': 'd1', 'ts': 1, 'sourceIp': '10.0.0.1'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 2, 'topic': 't1', 'msgSize': 100, 'sourceIp': '10.0.0.2'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 3, 'topic': 't2', 'msgSize': 50, 'sourceIp': '10.0.0.1'},
            {'eventType': 'message', 'deviceId': 'd1', 'ts': 4, 'topic': 't3', 'msgSize': 75, 'sourceIp': '10.0.0.2'},
            {'eventType': 'disconnected', 'deviceId': 'd1', 'ts': 5, 'sourceIp': '10.0.0.3'},
        ]
        
        metrics = aggregate_metrics(events)
        
        # Should have 3 unique IPs
        source_ips = metrics['sourceIps'].split(',')
        assert len(source_ips) == 3
        assert '10.0.0.1' in source_ips
        assert '10.0.0.2' in source_ips
        assert '10.0.0.3' in source_ips
    
    @given(events=event_batch_strategy(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_source_ips_contains_all_unique_ips(self, events):
        """
        Property: sourceIps contains all unique source IPs from events.
        
        **Property: LISTAGG(DISTINCT sourceIp) Aggregation**
        """
        metrics = aggregate_metrics(events)
        
        # Get all unique source IPs from events
        expected_ips = set()
        for e in events:
            source_ip = e.get('sourceIp')
            if source_ip:
                expected_ips.add(source_ip)
        
        if expected_ips:
            actual_ips = set(metrics['sourceIps'].split(','))
            assert actual_ips == expected_ips, (
                f"Expected IPs {expected_ips}, got {actual_ips}"
            )
        else:
            assert metrics['sourceIps'] is None
