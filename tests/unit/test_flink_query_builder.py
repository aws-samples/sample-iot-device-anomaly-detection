# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Flink query builder tests

Verifies the metrics-aggregation SQL is generated correctly — in particular that
the DynamoDB row TTL is derived from the configured retention
(MetricsRetentionHours -> metrics.ttl.hours -> ttl_seconds) rather than a
hardcoded 24h value, and that the window intervals are wired through.

pyflink is imported lazily inside app.main(), so importing app here does NOT
require the Managed Flink runtime.
"""
import os
import sys

# Make the Flink app importable (package_root/flink/app.py).
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'flink'))

from app import (build_aggregation_query, build_raw_normalized_view,  # noqa: E402
                 build_all_events_view)


def test_ttl_default_24h_preserves_previous_behavior():
    q = build_aggregation_query(window_size=5, window_slide=1, ttl_seconds=24 * 3600)
    assert "UNIX_TIMESTAMP() + 86400 AS ttl" in q


def test_ttl_honors_non_default_retention_168h():
    # 7 days (the prod setting that was previously ignored when TTL was hardcoded)
    q = build_aggregation_query(window_size=5, window_slide=5, ttl_seconds=168 * 3600)
    assert "UNIX_TIMESTAMP() + 604800 AS ttl" in q
    assert "+ 86400 AS ttl" not in q


def test_ttl_one_hour():
    q = build_aggregation_query(window_size=5, window_slide=1, ttl_seconds=1 * 3600)
    assert "UNIX_TIMESTAMP() + 3600 AS ttl" in q


def test_window_intervals_present():
    q = build_aggregation_query(window_size=5, window_slide=1, ttl_seconds=86400)
    assert "INTERVAL '1' MINUTE" in q   # slide
    assert "INTERVAL '5' MINUTE" in q   # size
    assert "HOP(TABLE iot_events" in q


def test_wider_slide_intervals():
    q = build_aggregation_query(window_size=5, window_slide=15, ttl_seconds=86400)
    assert "INTERVAL '15' MINUTE" in q
    assert "INTERVAL '5' MINUTE" in q


def test_query_shape_unchanged():
    q = build_aggregation_query(window_size=15, window_slide=15, ttl_seconds=86400)
    assert "INSERT INTO device_metrics" in q
    assert "GROUP BY deviceId, window_start, window_end" in q
    assert "distinct_concat(sourceIp) AS sourceIps" in q


# ── Window type: HOP (default) vs TUMBLE (A4) ────────────────────────

def test_hop_is_default():
    q = build_aggregation_query(window_size=5, window_slide=1, ttl_seconds=86400)
    assert "HOP(TABLE iot_events" in q
    assert "TUMBLE" not in q


def test_tumble_window_sql():
    q = build_aggregation_query(window_size=5, window_slide=1, ttl_seconds=86400, window_type="TUMBLE")
    assert "TUMBLE(TABLE iot_events" in q
    assert "HOP(TABLE iot_events" not in q
    assert "INTERVAL '5' MINUTE" in q          # size
    assert "INTERVAL '1' MINUTE" not in q      # TUMBLE ignores slide
    # TTL and grouping unchanged
    assert "UNIX_TIMESTAMP() + 86400 AS ttl" in q
    assert "GROUP BY deviceId, window_start, window_end" in q


def test_window_type_case_insensitive():
    q = build_aggregation_query(window_size=5, window_slide=2, ttl_seconds=86400, window_type="tumble")
    assert "TUMBLE(TABLE iot_events" in q


# ── Byte metrics: base64 length -> payload bytes (* 3 / 4) ───────────

def test_byte_metrics_convert_base64_to_payload_bytes():
    q = build_aggregation_query(window_size=5, window_slide=1, ttl_seconds=86400)
    # msgSize from the IoT rules is the base64-encoded length (~4/3 of the raw
    # payload); * 3 / 4 recovers payload bytes (base64 len is a multiple of 4).
    assert "* 3) / 4 AS bytesSent" in q
    assert "* 3) / 4 AS bytesReceived" in q
    assert "* 3) / 4 AS maxMessageSize" in q
    assert "* 3) / 4 AS minMessageSize" in q


def test_source_table_defaults_to_iot_events():
    q = build_aggregation_query(window_size=5, window_slide=1, ttl_seconds=86400)
    assert "TABLE iot_events" in q


def test_source_table_all_events_for_basic_ingest():
    q = build_aggregation_query(window_size=5, window_slide=1, ttl_seconds=86400, source_table="all_events")
    assert "HOP(TABLE all_events" in q
    assert "TABLE iot_events" not in q


def test_raw_normalized_create_uses_idl_fields():
    v = build_raw_normalized_view("")  # create: idl_deviceId always present, no body path
    assert "JSON_VALUE(payload, '$.idl_deviceId')" in v
    assert "'message' AS eventType" in v
    assert "arrival_time AS event_time" in v


def test_raw_normalized_append_coalesces_body_path():
    v = build_raw_normalized_view("meta.id")  # append: fall back to body path
    assert "COALESCE(JSON_VALUE(payload, '$.idl_deviceId')" in v
    assert "JSON_VALUE(payload, '$.meta.id')" in v


def test_all_events_unions_iot_events_and_raw():
    v = build_all_events_view()
    assert "FROM iot_events" in v and "UNION ALL" in v and "FROM raw_normalized" in v
