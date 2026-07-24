# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Flink Sliding Window Aggregation

This PyFlink application aggregates IoT device metrics over sliding windows:
- Window size: 5 minutes (configurable)
- Window slide: 1 minute (configurable)

Metrics aggregated per device per window:
- messagesSent: COUNT of 'message' events (device sent a message)
- messagesReceived: COUNT of 'received_message' events (device received a message)
- bytesSent: payload bytes for 'message' events (msgSize is base64 length, so * 3 / 4)
- bytesReceived: payload bytes for 'received_message' events (msgSize * 3 / 4)
- maxMessageSize: MAX payload bytes (msgSize * 3 / 4)
- connectionAttempts: COUNT of 'connected' events
- disconnects: COUNT of 'disconnected' events
- authFailures: COUNT of 'auth_failure' events
- maxDisconnectDuration: MAX of disconnectDuration (enriched by lifecycle_enricher Lambda)
- sourceIps: comma-separated list of unique IPs (via DistinctConcat Java UDAF)

Input: Kinesis events stream (from IoT Rules)
Output: DynamoDB metrics table with TTL

Event Types:
- 'message': Device sent a message (from MessagesRule)
- 'received_message': Device received a message (from ReceivedRule)
- 'connected': Device connected (from LifecycleRule via lifecycle_enricher Lambda)
- 'disconnected': Device disconnected (from LifecycleRule via lifecycle_enricher Lambda)
- 'auth_failure': Authentication failure (from AuthFailuresFunction)

Disconnect Duration Tracking:
- The lifecycle_enricher Lambda tracks device connection state in DynamoDB
- On disconnect: stores lastDisconnectTime
- On connect: calculates disconnectDuration = connectTime - lastDisconnectTime
- Events are enriched with disconnectDuration before being sent to Kinesis

Metrics TTL:
- The DynamoDB row TTL is UNIX_TIMESTAMP() + (metrics.ttl.hours * 3600).
- metrics.ttl.hours is supplied from the MetricsRetentionHours stack parameter
  (default 24h). This makes retention configurable rather than hardcoded.
"""

import os
import json
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("IoTDeviceAnomalyDetectionFlink")


def get_application_properties():
    properties_file = '/etc/flink/application_properties.json'
    if os.path.isfile(properties_file):
        with open(properties_file, 'r') as f:
            return json.loads(f.read())
    return []


def get_property(properties, group_id, key, default=None):
    for group in properties:
        if group.get("PropertyGroupId") == group_id:
            return group.get("PropertyMap", {}).get(key, default)
    return default


def build_window_function(window_type, window_size, window_slide, source_table="iot_events"):
    """Return the Flink windowing table-function clause.

    HOP (sliding) overlaps by ``window_slide``; TUMBLE (non-overlapping) ignores
    slide and emits one row per ``window_size`` period (less Flink state, simpler
    semantics). Both expose window_start/window_end for GROUP BY.

    ``source_table`` is the canonical ``iot_events`` by default; when Basic Ingest
    is enabled it is the ``all_events`` view (iot_events UNION ALL the normalized
    raw stream), so the broker/Standard/Full path is byte-identical when off.
    """
    if (window_type or "HOP").upper() == "TUMBLE":
        return (f"TUMBLE(TABLE {source_table}, DESCRIPTOR(event_time), "
                f"INTERVAL '{window_size}' MINUTE)")
    return (f"HOP(TABLE {source_table}, DESCRIPTOR(event_time), "
            f"INTERVAL '{window_slide}' MINUTE, "
            f"INTERVAL '{window_size}' MINUTE)")


def build_aggregation_query(window_size, window_slide, ttl_seconds, window_type="HOP", source_table="iot_events"):
    """Build the windowed aggregation INSERT…SELECT statement.

    Extracted as a pure (pyflink-free) function so the SQL — TTL expression,
    window type, and intervals — can be unit tested without the Managed Flink
    runtime.

    ``ttl_seconds`` is added to ``UNIX_TIMESTAMP()`` to set each DynamoDB row's
    TTL (configurable via MetricsRetentionHours -> metrics.ttl.hours).
    ``window_type`` selects HOP (sliding, default) or TUMBLE (non-overlapping).

    Byte metrics convert msgSize — the base64-encoded length emitted by the IoT
    rules (~4/3 of the raw payload) — back to payload bytes via ``* 3 / 4``.
    Base64 length is always a multiple of 4, so this integer division is exact.
    """
    window_fn = build_window_function(window_type, window_size, window_slide, source_table)
    return f"""
        INSERT INTO device_metrics
        SELECT
            deviceId,
            DATE_FORMAT(window_end, 'yyyy-MM-dd''T''HH:mm:ss''Z''') AS windowEnd,
            SUM(CASE WHEN eventType = 'message' THEN 1 ELSE 0 END) AS messagesSent,
            SUM(CASE WHEN eventType = 'received_message' THEN 1 ELSE 0 END) AS messagesReceived,
            (SUM(CASE WHEN eventType = 'message' THEN COALESCE(msgSize, 0) ELSE 0 END) * 3) / 4 AS bytesSent,
            (SUM(CASE WHEN eventType = 'received_message' THEN COALESCE(msgSize, 0) ELSE 0 END) * 3) / 4 AS bytesReceived,
            (MAX(COALESCE(msgSize, 0)) * 3) / 4 AS maxMessageSize,
            (MIN(CASE WHEN msgSize > 0 THEN msgSize ELSE NULL END) * 3) / 4 AS minMessageSize,
            SUM(CASE WHEN eventType = 'connected' THEN 1 ELSE 0 END) AS connectionAttempts,
            SUM(CASE WHEN eventType = 'disconnected' THEN 1 ELSE 0 END) AS disconnects,
            SUM(CASE WHEN eventType = 'auth_failure' THEN 1 ELSE 0 END) AS authFailures,
            MAX(COALESCE(disconnectDuration, 0)) AS maxDisconnectDuration,
            distinct_concat(sourceIp) AS sourceIps,
            UNIX_TIMESTAMP() + {ttl_seconds} AS ttl
        FROM TABLE(
            {window_fn}
        )
        WHERE deviceId IS NOT NULL AND deviceId <> ''
        GROUP BY deviceId, window_start, window_end
    """  # nosec B608 - SQL built from validated deploy-time config (window type/size, internal source table, int TTL), not runtime/device input


def build_raw_source_ddl(raw_stream, region):
    """DDL for the Basic Ingest raw stream source.

    The whole record is read as a single ``payload`` STRING (format=raw); device
    id / size are extracted in :func:`build_raw_normalized_view`. Event time is
    the Kinesis record arrival time (raw records carry no trusted ``ts``).
    """
    return f"""
        CREATE TABLE raw_events (
            payload STRING,
            arrival_time TIMESTAMP_LTZ(3) METADATA FROM 'timestamp' VIRTUAL,
            WATERMARK FOR arrival_time AS arrival_time - INTERVAL '30' SECOND
        ) WITH (
            'connector' = 'kinesis',
            'stream' = '{raw_stream}',
            'aws.region' = '{region}',
            'scan.stream.initpos' = 'LATEST',
            'format' = 'raw'
        )
    """  # nosec B608 - DDL built from deploy-time config (stream name, region), not runtime/device input


def build_raw_normalized_view(body_device_id_path=""):
    """Normalize raw forwarded Basic Ingest records into the canonical event shape.

    create projects idl_* fields (reliable clientid() id + base64 size); append
    (no SQL change) falls back to the configured body device-id path and a
    payload-length size estimate (base64-equivalent, so the downstream * 3 / 4 is
    consistent). Rows with no resolvable device id are dropped by the aggregation.
    """
    bp = (body_device_id_path or "").strip()
    # bp is operator-configured deploy-time config; allow only JSON-path-safe
    # characters so it cannot alter the surrounding SQL.
    if bp and not all(c.isalnum() or c in "_.[]" for c in bp):
        raise ValueError(f"Unsafe BasicIngestBodyDeviceIdPath: {body_device_id_path!r}")
    if bp:
        device_expr = ("COALESCE(JSON_VALUE(payload, '$.idl_deviceId'), "
                       f"JSON_VALUE(payload, '$.{bp}'))")
    else:
        device_expr = "JSON_VALUE(payload, '$.idl_deviceId')"
    size_expr = ("COALESCE(CAST(JSON_VALUE(payload, '$.idl_msgSize') AS INT), "
                 "CHAR_LENGTH(payload) * 4 / 3)")
    return f"""
        CREATE TEMPORARY VIEW raw_normalized AS
        SELECT
            'message' AS eventType,
            {device_expr} AS deviceId,
            CAST(NULL AS BIGINT) AS ts,
            COALESCE(JSON_VALUE(payload, '$.idl_topic'), '') AS topic,
            {size_expr} AS msgSize,
            COALESCE(JSON_VALUE(payload, '$.idl_sourceIp'), '') AS sourceIp,
            CAST(NULL AS INT) AS disconnectDuration,
            arrival_time AS event_time
        FROM raw_events
    """  # nosec B608 - device-id JSON path is validated (JSON-path-safe chars only) above


def build_all_events_view():
    """UNION ALL the canonical events with the normalized raw stream.

    The first branch is the existing iot_events source verbatim, so canonical
    (broker/lifecycle/auth) processing is unchanged; the raw branch is additive.
    """
    cols = "eventType, deviceId, ts, topic, msgSize, sourceIp, disconnectDuration, event_time"
    return f"""
        CREATE TEMPORARY VIEW all_events AS
        SELECT {cols} FROM iot_events
        UNION ALL
        SELECT {cols} FROM raw_normalized
    """  # nosec B608 - column list is a fixed in-module constant, not user input


def main():
    logger.info("=" * 70)
    logger.info("Starting IoT Device Anomaly Detection Flink Application")
    logger.info("=" * 70)

    # PyFlink is provided by the Managed Flink runtime. Import lazily so this
    # module can be imported by unit tests without pyflink installed.
    from pyflink.datastream import StreamExecutionEnvironment
    from pyflink.table import StreamTableEnvironment, EnvironmentSettings

    properties = get_application_properties()
    is_local = not os.path.isfile('/etc/flink/application_properties.json')

    env = StreamExecutionEnvironment.get_execution_environment()
    env.set_parallelism(1)

    settings = EnvironmentSettings.new_instance().in_streaming_mode().build()
    t_env = StreamTableEnvironment.create(env, environment_settings=settings)

    # ── Idleness watermark strategy ─────────────────────────────────────
    # If a Kinesis shard (source partition) receives no records within this
    # timeout, Flink marks it as idle so that watermarks can still advance
    # from the remaining active shards.  Without this, a single quiet shard
    # holds back the global watermark and no windows ever fire.
    t_env.get_config().set("table.exec.source.idle-timeout", "60000")  # 60 s

    # ── Register Java UDAF ──────────────────────────────────────────────
    # DistinctConcat runs natively in the JVM — zero Python serialization.
    # It implements merge(), so two-phase aggregation works (no ONE_PHASE needed).
    t_env.execute_sql("CREATE TEMPORARY FUNCTION distinct_concat AS 'iotdeviceanomalydetection.DistinctConcat'")
    logger.info("✓ Registered distinct_concat Java UDAF")

    if is_local:
        events_stream = 'iot-device-anomaly-detection-events'
        metrics_table = 'iot-device-anomaly-detection-metrics'
        region = 'us-west-2'
        window_size = 5
        window_slide = 1
        metrics_ttl_hours = 24
        window_type = 'HOP'
        raw_enabled = False
        raw_stream = ''
        body_path = ''
    else:
        events_stream = get_property(properties, 'FlinkAppProperties', 'events.stream.name', 'iot-device-anomaly-detection-events')
        metrics_table = get_property(properties, 'FlinkAppProperties', 'metrics.table.name', 'iot-device-anomaly-detection-metrics')
        region = get_property(properties, 'FlinkAppProperties', 'aws.region', 'us-west-2')
        window_size = int(get_property(properties, 'FlinkAppProperties', 'window.size.minutes', '5'))
        window_slide = int(get_property(properties, 'FlinkAppProperties', 'window.slide.minutes', '1'))
        metrics_ttl_hours = int(get_property(properties, 'FlinkAppProperties', 'metrics.ttl.hours', '24'))
        window_type = get_property(properties, 'FlinkAppProperties', 'window.type', 'HOP')
        raw_enabled = str(get_property(properties, 'FlinkAppProperties', 'raw.ingest.enabled', 'false')).lower() == 'true'
        raw_stream = get_property(properties, 'FlinkAppProperties', 'raw.stream.name', '')
        body_path = get_property(properties, 'FlinkAppProperties', 'body.device.id.path', '')

    ttl_seconds = metrics_ttl_hours * 3600

    logger.info(f"Events stream: {events_stream}")
    logger.info(f"Metrics table: {metrics_table}")
    logger.info(f"Window: {window_size} min size, {window_slide} min slide")
    logger.info(f"Metrics TTL: {metrics_ttl_hours} h ({ttl_seconds} s)")
    logger.info(f"Source idle timeout: 60000 ms")

    # Create Kinesis source
    logger.info("Creating Kinesis source...")
    t_env.execute_sql(f"""
        CREATE TABLE iot_events (
            eventType STRING,
            deviceId STRING,
            ts BIGINT,
            topic STRING,
            msgSize INT,
            sourceIp STRING,
            disconnectDuration INT,
            event_time AS TO_TIMESTAMP_LTZ(ts, 3),
            WATERMARK FOR event_time AS event_time - INTERVAL '30' SECOND
        ) WITH (
            'connector' = 'kinesis',
            'stream' = '{events_stream}',
            'aws.region' = '{region}',
            'scan.stream.initpos' = 'LATEST',
            'format' = 'json',
            'json.ignore-parse-errors' = 'true'
        )
    """)
    logger.info("✓ Kinesis source created")

    # Basic Ingest raw stream (additive): second source -> normalize -> UNION ALL
    # into the aggregation. When disabled the aggregation reads iot_events verbatim,
    # so the broker/Standard/Full path is byte-identical.
    source_table = "iot_events"
    if raw_enabled and raw_stream:
        logger.info(f"Basic Ingest raw stream enabled: {raw_stream}")
        t_env.execute_sql(build_raw_source_ddl(raw_stream, region))
        t_env.execute_sql(build_raw_normalized_view(body_path))
        t_env.execute_sql(build_all_events_view())
        source_table = "all_events"
        logger.info("✓ Raw ingest source + normalization + UNION created")

    # Create DynamoDB sink
    logger.info("Creating DynamoDB sink...")
    t_env.execute_sql(f"""
        CREATE TABLE device_metrics (
            deviceId STRING,
            windowEnd STRING,
            messagesSent BIGINT,
            messagesReceived BIGINT,
            bytesSent BIGINT,
            bytesReceived BIGINT,
            maxMessageSize INT,
            minMessageSize INT,
            connectionAttempts BIGINT,
            disconnects BIGINT,
            authFailures BIGINT,
            maxDisconnectDuration INT,
            sourceIps STRING,
            ttl BIGINT,
            PRIMARY KEY (deviceId, windowEnd) NOT ENFORCED
        ) WITH (
            'connector' = 'dynamodb',
            'table-name' = '{metrics_table}',
            'aws.region' = '{region}',
            'sink.batch.max-size' = '25',
            'sink.requests.max-inflight' = '50',
            'sink.buffer-flush.max-rows' = '100',
            'sink.buffer-flush.interval' = '1s'
        )
    """)
    logger.info("✓ DynamoDB sink created")

    # Windowed aggregation (HOP sliding by default; TUMBLE non-overlapping option)
    # Event types are distinct: 'message' for sent, 'received_message' for received
    logger.info("=" * 70)
    logger.info(f"Executing {str(window_type).upper()} window aggregation")
    logger.info(f"Window: {window_size} min size, {window_slide} min slide")
    logger.info("=" * 70)

    query = build_aggregation_query(window_size, window_slide, ttl_seconds, window_type, source_table)

    logger.info("Submitting job...")
    table_result = t_env.execute_sql(query)
    logger.info("✓ Job submitted successfully!")

    job_client = table_result.get_job_client()
    if job_client:
        logger.info(f"Job ID: {job_client.get_job_id()}")

    logger.info("Job running in AWS Managed Flink")


if __name__ == '__main__':
    main()
