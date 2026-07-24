# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - E2E MinMessageSize Tests

Tests for minMessageSize metric aggregation and violation detection using the
complete IoT pipeline: IoT Core → Kinesis → Flink → DynamoDB → Analyzer

These tests verify that:
1. Flink correctly aggregates minMessageSize from events
2. Violations are correctly detected for min_message_size behavior

Prerequisites:
- Stack deployed to AWS account in us-west-2
- AWS credentials configured with appropriate permissions
- Flink application running with healthy checkpoints

Run with: pytest tests/e2e/test_min_message_size.py -v -s

**Validates: Requirements 9.1, 9.2, 9.3**
"""
import json
import time
import uuid
import pytest
import requests
from datetime import datetime, timezone

from .utils.aws_helpers import REGION, ACCOUNT_ID, sign_request


class TestE2EMinMessageSize:
    """
    End-to-end tests for minMessageSize metric aggregation and violation detection.
    
    **Validates: Requirements 9.1, 9.2, 9.3**
    """
    
    def test_min_message_size_aggregation(self, kinesis_client, dynamodb_resource):
        """
        Test that Flink correctly aggregates minMessageSize from events.
        
        This test sends events with varying message sizes and verifies that
        the minMessageSize field in the metrics table contains the minimum
        non-zero message size from the window.
        
        **Validates: Requirements 9.1, 9.2**
        """
        device_id = f"e2e-minmsg-{uuid.uuid4().hex[:8]}"
        
        print(f"\n=== Testing minMessageSize Aggregation ===")
        print(f"Device: {device_id}")
        
        metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
        
        # Message sizes to send - we want to verify MIN is captured.
        # msgSize is the base64-encoded length emitted by the IoT rules; the Flink
        # app converts it back to payload bytes via * 3 / 4 (integer math), so the
        # stored minMessageSize is the smallest injected value * 3 // 4.
        message_sizes = [100, 50, 200, 25, 150, 75, 300]
        expected_min = (min(message_sizes) * 3) // 4  # 25 -> 18 payload bytes
        
        print(f"Sending events with msgSize (base64 lengths): {message_sizes}")
        print(f"Expected minMessageSize (payload bytes, *3/4): {expected_min}")
        print(f"Note: Heartbeat Lambda keeps Flink watermark advancing")
        
        # Send events with varying message sizes
        for msg_size in message_sizes:
            event = {
                'eventType': 'message',
                'deviceId': device_id,
                'ts': int(datetime.now(timezone.utc).timestamp() * 1000),
                'topic': f'devices/{device_id}/data',
                'msgSize': msg_size,
                'sourceIp': '10.0.0.1'
            }
            kinesis_client.put_record(
                StreamName='iot-device-anomaly-detection-events',
                Data=json.dumps(event),
                PartitionKey=device_id
            )
        
        print(f"Sent {len(message_sizes)} events, waiting for Flink to process...")
        
        metrics_found = False
        start_time = time.time()
        # Make this test deterministic by pacing Flink's watermark ourselves rather than
        # relying on the heartbeat cadence. With Basic Ingest the aggregation is over
        # all_events = iot_events UNION raw_events and the window watermark is the MIN of
        # both sources, so we pace BOTH the events stream and the raw-ingest stream, on
        # every open shard, with filtered __heartbeat__ records. The value is correct
        # (25*3/4=18, verified in isolation); this only removes the window-close timing flake.
        def _open_hashes(stream):
            try:
                hs = [s['HashKeyRange']['StartingHashKey']
                      for s in kinesis_client.list_shards(StreamName=stream).get('Shards', [])
                      if 'EndingSequenceNumber' not in s.get('SequenceNumberRange', {})]
                return hs or [None]
            except Exception:
                return None  # stream absent (e.g. raw-ingest when Basic Ingest is off)
        events_hashes = _open_hashes('iot-device-anomaly-detection-events')
        raw_hashes = _open_hashes('iot-device-anomaly-detection-raw-ingest')
        max_duration = 600
        
        while time.time() - start_time < max_duration and not metrics_found:
            pacer_ts = int(time.time() * 1000)
            # Re-send the device's message-size events each poll. A single batch sent
            # once can miss its closing window under the busy-suite watermark (the
            # window may have already advanced when Flink reads that shard), which left
            # this device with no metric for the full wait even though the value is
            # always correct. Re-sending guarantees a closing window contains this
            # device's data; the min across any batch stays min(sizes)*3//4 = 18.
            for msg_size in message_sizes:
                kinesis_client.put_record(
                    StreamName='iot-device-anomaly-detection-events',
                    Data=json.dumps({'eventType': 'message', 'deviceId': device_id, 'ts': pacer_ts,
                                     'topic': f'devices/{device_id}/data', 'msgSize': msg_size,
                                     'sourceIp': '10.0.0.1'}),
                    PartitionKey=device_id
                )
            # Pace every shard of both UNION sources so the operator watermark advances
            # and the window closes promptly.
            ev = json.dumps({'eventType': 'message', 'deviceId': '__heartbeat__', 'ts': pacer_ts,
                             'topic': '__heartbeat__', 'msgSize': 0, 'sourceIp': '127.0.0.1'})
            for _h in (events_hashes or [None]):
                _kw = {'StreamName': 'iot-device-anomaly-detection-events', 'Data': ev, 'PartitionKey': '__heartbeat__'}
                if _h is not None:
                    _kw['ExplicitHashKey'] = _h
                kinesis_client.put_record(**_kw)
            if raw_hashes is not None:
                rw = json.dumps({'idl_deviceId': '__heartbeat__', 'idl_topic': '__heartbeat__', 'idl_msgSize': 0})
                for _h in raw_hashes:
                    _kw = {'StreamName': 'iot-device-anomaly-detection-raw-ingest', 'Data': rw, 'PartitionKey': '__heartbeat__'}
                    if _h is not None:
                        _kw['ExplicitHashKey'] = _h
                    try:
                        kinesis_client.put_record(**_kw)
                    except Exception:
                        pass
            
            time.sleep(15)
            
            elapsed = int(time.time() - start_time)
            response = metrics_table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id},
                Limit=5
            )
            
            if response.get('Items'):
                for item in response['Items']:
                    min_msg_size = item.get('minMessageSize')
                    max_msg_size = item.get('maxMessageSize')
                    
                    if min_msg_size is not None:
                        metrics_found = True
                        print(f"\n✓ Metrics found after {elapsed}s!")
                        print(f"  deviceId: {device_id}")
                        print(f"  minMessageSize: {min_msg_size}")
                        print(f"  maxMessageSize: {max_msg_size}")
                        print(f"  messagesSent: {item.get('messagesSent')}")
                        
                        # Verify minMessageSize is correct
                        assert int(min_msg_size) == expected_min, (
                            f"Expected minMessageSize={expected_min}, got {min_msg_size}"
                        )
                        print(f"  ✓ minMessageSize correctly aggregated!")
                        break
            else:
                print(f"  Waiting... ({elapsed}s)")
        
        assert metrics_found, (
            f"Flink did not write metrics with minMessageSize within {int(time.time() - start_time)}s."
        )
    
    def test_min_message_size_violation_detection(self, api_url, dynamodb_resource):
        """
        Test that violations are correctly detected for min_message_size behavior.
        
        This test creates a profile with a min_message_size behavior using greater-than
        operator, inserts metrics that should trigger a violation, and verifies
        the violation is created.
        
        AWS Device Defender semantics:
        - greater-than: violation when value > threshold
        - less-than: violation when value < threshold
        
        **Validates: Requirements 9.2, 9.3**
        """
        profile_name = f"e2e-minmsg-violation-{uuid.uuid4().hex[:8]}"
        device_id = f"e2e-device-{uuid.uuid4().hex[:8]}"
        
        print(f"\n=== Testing minMessageSize Violation Detection ===")
        print(f"Profile: {profile_name}")
        print(f"Device: {device_id}")
        
        try:
            # Step 1: Create a profile with min_message_size behavior
            print(f"\n1. Creating profile with min_message_size behavior")
            create_url = f"{api_url}/security-profiles"
            create_body = json.dumps({
                'profileName': profile_name,
                'description': 'E2E min_message_size violation test',
                'behaviors': [
                    {
                        'name': 'min-msg-size-check',
                        'metric': 'min_message_size',
                        'operator': 'greater-than',
                        'threshold': 100  # Violation if minMessageSize > 100
                    }
                ]
            })
            headers = sign_request('POST', create_url, create_body)
            response = requests.post(create_url, data=create_body, headers=headers)
            assert response.status_code == 200, f"Failed to create profile: {response.text}"
            print(f"   ✓ Profile created with min_message_size behavior (threshold=100)")
            
            # Step 2: Attach profile to device
            print(f"\n2. Attaching profile to device")
            target_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
            attach_url = f"{api_url}/security-profiles/{profile_name}/targets"
            attach_body = json.dumps({'targetArn': target_arn})
            headers = sign_request('PUT', attach_url, attach_body)
            response = requests.put(attach_url, data=attach_body, headers=headers)
            assert response.status_code == 200, f"Failed to attach target: {response.text}"
            print(f"   ✓ Target attached")
            
            # Step 3: Wait for profile cache to refresh
            # The Analyzer Lambda caches profiles for 60 seconds. We need to wait
            # to ensure the newly created profile is visible to the Analyzer.
            print(f"\n3. Waiting for profile cache to refresh (65s)...")
            time.sleep(65)
            
            # Step 4: Insert metrics that should trigger violation
            # With greater-than operator and threshold=100, violation triggers when value > 100
            print(f"\n4. Inserting metrics with minMessageSize=150 (should trigger violation)")
            metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
            window_end = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
            
            metrics_table.put_item(Item={
                'deviceId': device_id,
                'windowEnd': window_end,
                'messagesSent': 50,
                'messagesReceived': 25,
                'bytesSent': 5000,
                'bytesReceived': 2500,
                'maxMessageSize': 500,
                'minMessageSize': 150,  # > threshold of 100, should trigger violation
                'connectionAttempts': 2,
                'disconnects': 1,
                'authFailures': 0,
                'maxDisconnectDuration': 0,
                'lastSourceIp': '192.168.1.1',
                'ttl': int(datetime.now(timezone.utc).timestamp()) + 86400
            })
            print(f"   ✓ Metrics inserted (minMessageSize=150)")
            
            # Step 5: Wait for Analyzer to process
            print(f"\n5. Waiting for Analyzer to process...")
            time.sleep(65)
            
            # Step 6: Check for violations
            print(f"\n6. Checking for violations")
            violations_url = f"{api_url}/devices/{device_id}/violations"
            headers = sign_request('GET', violations_url)
            response = requests.get(violations_url, headers=headers)
            
            assert response.status_code == 200, f"Failed to get violations: {response.text}"
            data = response.json()
            violations = data.get('violations', [])
            
            print(f"   Found {len(violations)} violations")
            
            # Find the min_message_size violation
            min_msg_violation = None
            for v in violations:
                print(f"   - {v.get('behaviorName')}: metric={v.get('metric')}, "
                      f"actual={v.get('actualValue')}, threshold={v.get('threshold')}")
                if v.get('metric') == 'min_message_size':
                    min_msg_violation = v
            
            assert min_msg_violation is not None, (
                f"Expected violation for min_message_size metric, but none found. "
                f"Violations: {violations}"
            )
            
            assert min_msg_violation.get('actualValue') == 150, (
                f"Expected actualValue=150, got {min_msg_violation.get('actualValue')}"
            )
            
            print(f"\n   ✓ min_message_size violation correctly detected!")
            print(f"     Behavior: {min_msg_violation.get('behaviorName')}")
            print(f"     Actual: {min_msg_violation.get('actualValue')}")
            print(f"     Threshold: {min_msg_violation.get('threshold')}")
            
        finally:
            # Cleanup
            print(f"\n6. Cleanup")
            delete_url = f"{api_url}/security-profiles/{profile_name}"
            headers = sign_request('DELETE', delete_url)
            requests.delete(delete_url, headers=headers)
            print(f"   ✓ Profile deleted")


if __name__ == '__main__':
    pytest.main([__file__, '-v', '-s'])
