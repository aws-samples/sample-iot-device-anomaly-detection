# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Unit tests for the heartbeat Lambda function.

The heartbeat Lambda sends periodic events to Kinesis to keep Flink watermarks
advancing during quiet periods.
"""
import json
import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime, timezone


class MockLambdaContext:
    """Mock Lambda context for testing."""
    def __init__(self):
        self.function_name = 'test-heartbeat'
        self.memory_limit_in_mb = 128
        self.invoked_function_arn = 'arn:aws:lambda:us-west-2:123456789012:function:test-heartbeat'
        self.aws_request_id = 'test-request-id'


class TestHeartbeatHandler:
    """Tests for the heartbeat Lambda handler."""
    
    @pytest.fixture
    def mock_context(self):
        """Mock Lambda context."""
        return MockLambdaContext()
    
    @pytest.fixture
    def mock_kinesis(self):
        """Mock Kinesis client (one open shard)."""
        with patch('src.heartbeat.kinesis') as mock:
            mock.put_record.return_value = {
                'ShardId': 'shardId-000000000000',
                'SequenceNumber': '12345'
            }
            mock.list_shards.return_value = {
                'Shards': [
                    {
                        'ShardId': 'shardId-000000000000',
                        'HashKeyRange': {
                            'StartingHashKey': '0',
                            'EndingHashKey': '340282366920938463463374607431768211455'
                        },
                        'SequenceNumberRange': {'StartingSequenceNumber': '49590000000000000000000000000000000000000000000000000001'}
                    }
                ]
            }
            yield mock
    
    @pytest.fixture
    def mock_env(self, monkeypatch):
        """Set up environment variables and reload module."""
        monkeypatch.setenv('EVENTS_STREAM', 'test-events-stream')
        # Reload module to pick up new env var
        import importlib
        import src.heartbeat
        importlib.reload(src.heartbeat)
    
    def test_handler_sends_heartbeat_to_kinesis(self, mock_env, mock_kinesis, mock_context):
        """Test that handler sends heartbeat event to Kinesis."""
        from src.heartbeat import handler
        
        result = handler({}, mock_context)
        
        assert result['statusCode'] == 200
        mock_kinesis.put_record.assert_called_once()
        
        # Verify the call arguments
        call_args = mock_kinesis.put_record.call_args
        assert call_args.kwargs['StreamName'] == 'test-events-stream'
        assert call_args.kwargs['PartitionKey'] == '__heartbeat__'
        
        # Verify the event data
        event_data = json.loads(call_args.kwargs['Data'].decode('utf-8'))
        assert event_data['eventType'] == 'message'
        assert event_data['deviceId'] == '__heartbeat__'
        assert event_data['topic'] == '__heartbeat__'
        assert event_data['msgSize'] == 0
        assert event_data['sourceIp'] == '127.0.0.1'
        assert 'ts' in event_data
    
    def test_handler_returns_timestamp_in_response(self, mock_env, mock_kinesis, mock_context):
        """Test that handler returns timestamp in response body."""
        from src.heartbeat import handler
        
        result = handler({}, mock_context)
        
        body = json.loads(result['body'])
        assert 'timestamp' in body
        assert 'shards' in body
        assert body['message'] == 'Heartbeat sent'
    
    def test_handler_fails_without_events_stream(self, monkeypatch, mock_context):
        """Test that handler returns error when EVENTS_STREAM not set."""
        monkeypatch.setenv('EVENTS_STREAM', '')
        
        # Need to reimport to pick up the empty env var
        import importlib
        import src.heartbeat
        importlib.reload(src.heartbeat)
        
        with patch('src.heartbeat.kinesis') as mock_kinesis:
            result = src.heartbeat.handler({}, mock_context)
        
            assert result['statusCode'] == 500
            assert 'EVENTS_STREAM not configured' in result['body']
            mock_kinesis.put_record.assert_not_called()
    
    def test_handler_handles_kinesis_error(self, mock_env, mock_kinesis, mock_context):
        """Test that handler handles Kinesis errors gracefully."""
        from src.heartbeat import handler
        
        mock_kinesis.put_record.side_effect = Exception('Kinesis error')
        
        result = handler({}, mock_context)
        
        assert result['statusCode'] == 500
        body = json.loads(result['body'])
        assert 'error' in body
        assert 'Kinesis error' in body['error']
    
    def test_heartbeat_event_has_correct_format(self, mock_env, mock_kinesis, mock_context):
        """Test that heartbeat event matches expected Flink input format."""
        from src.heartbeat import handler
        
        handler({}, mock_context)
        
        call_args = mock_kinesis.put_record.call_args
        event_data = json.loads(call_args.kwargs['Data'].decode('utf-8'))
        
        # Verify all required fields for Flink processing
        required_fields = ['eventType', 'deviceId', 'ts', 'topic', 'msgSize', 'sourceIp']
        for field in required_fields:
            assert field in event_data, f"Missing required field: {field}"
        
        # Verify ts is a valid millisecond timestamp
        ts = event_data['ts']
        assert isinstance(ts, int)
        assert ts > 0
        # Should be within last minute (reasonable for test)
        now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
        assert abs(now_ms - ts) < 60000  # Within 60 seconds

    def test_handler_fans_out_to_all_open_shards(self, mock_env, mock_kinesis, mock_context):
        """Heartbeat is sent once per OPEN shard so no quiet shard stalls the watermark."""
        from src.heartbeat import handler

        mock_kinesis.list_shards.return_value = {
            'Shards': [
                {'ShardId': 's-0',
                 'HashKeyRange': {'StartingHashKey': '0', 'EndingHashKey': '1'},
                 'SequenceNumberRange': {'StartingSequenceNumber': '1'}},
                {'ShardId': 's-1',
                 'HashKeyRange': {'StartingHashKey': '170141183460469231731687303715884105728', 'EndingHashKey': '2'},
                 'SequenceNumberRange': {'StartingSequenceNumber': '2'}},
                # closed shard (has EndingSequenceNumber) must be skipped
                {'ShardId': 's-closed',
                 'HashKeyRange': {'StartingHashKey': '4', 'EndingHashKey': '5'},
                 'SequenceNumberRange': {'StartingSequenceNumber': '0', 'EndingSequenceNumber': '9'}},
            ]
        }

        result = handler({}, mock_context)

        assert result['statusCode'] == 200
        assert json.loads(result['body'])['shards'] == 2  # only the 2 open shards
        assert mock_kinesis.put_record.call_count == 2
        explicit_hashes = {c.kwargs['ExplicitHashKey'] for c in mock_kinesis.put_record.call_args_list}
        assert explicit_hashes == {'0', '170141183460469231731687303715884105728'}

    def test_handler_also_paces_raw_ingest_when_enabled(self, monkeypatch, mock_context):
        """When Basic Ingest is on, the heartbeat also advances the raw-ingest source."""
        monkeypatch.setenv('EVENTS_STREAM', 'test-events-stream')
        monkeypatch.setenv('RAW_INGEST_STREAM', 'test-raw-ingest')
        import importlib
        import src.heartbeat
        importlib.reload(src.heartbeat)
        with patch('src.heartbeat.kinesis') as mock_k:
            mock_k.list_shards.return_value = {
                'Shards': [{'ShardId': 's0',
                            'HashKeyRange': {'StartingHashKey': '0', 'EndingHashKey': '1'},
                            'SequenceNumberRange': {'StartingSequenceNumber': '1'}}]
            }
            result = src.heartbeat.handler({}, mock_context)
        assert result['statusCode'] == 200
        body = json.loads(result['body'])
        assert body['shards'] == 1 and body['rawShards'] == 1
        streams = {c.kwargs['StreamName'] for c in mock_k.put_record.call_args_list}
        assert streams == {'test-events-stream', 'test-raw-ingest'}


class TestHeartbeatConstants:
    """Tests for heartbeat module constants."""
    
    def test_heartbeat_device_id_constant(self):
        """Test that HEARTBEAT_DEVICE_ID is correctly defined."""
        from src.heartbeat import HEARTBEAT_DEVICE_ID
        
        assert HEARTBEAT_DEVICE_ID == '__heartbeat__'
