#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Example 08: ML-Based Anomaly Detection

Demonstrates machine learning-based anomaly detection using the `ml-detect`
operator with per-metric models. Each ml-detect behavior trains its own
single-feature Random Cut Forest (RCF) model (feature_dim=1).

Industrial Use Case:
    A water treatment facility monitors flow sensors and pressure sensors
    on critical pipelines. ML detection learns normal flow patterns and
    detects subtle anomalies that fixed thresholds might miss - such as
    gradual degradation or unusual patterns indicating equipment wear.

Per-Metric ML Model Architecture:
    - Each ml-detect behavior trains its OWN single-feature model (feature_dim=1)
    - Each behavior gets its own SageMaker endpoint
    - Endpoint naming: iot-anomaly-{profile}-{behavior}
    - Independent training, deployment, and inference per metric

ML State Machine:
    LEARNING → TRAINING → DEPLOYING → ACTIVE
        ↑                                 │
        └─────────── (retraining) ────────┘

Requirements for ML Training:
    - Minimum 10,000 data points per behavior
    - Data spanning at least 7 days
    - ML-enabled profile with confidenceLevel set
    - Devices MUST be attached to the profile before metrics are counted

Confidence Levels:
    - LOW: Anomaly score threshold 4.0 (fewer alerts)
    - MEDIUM: Anomaly score threshold 3.0 (balanced)
    - HIGH: Anomaly score threshold 2.0 (more sensitive)

DATA FLOW PATTERNS:
    This example demonstrates two distinct data flow patterns:
    
    1. HISTORICAL BACKFILL (DynamoDB):
       For ML training, we need 10,000+ data points over 7+ days.
       Since accumulating real data would take weeks, we backfill
       synthetic historical data directly to DynamoDB. This is
       acceptable for training data preparation.
    
    2. LIVE TRAFFIC (MQTT):
       For anomaly detection and injection, we use MQTT to send
       messages through IoT Core. This is the proper customer-facing
       pattern that flows through the complete pipeline.

Prerequisites:
    - IoT Device Anomaly Detection stack deployed
    - AWS credentials configured

Usage:
    python examples/08_ml_anomaly_detection.py
"""

import sys
import uuid
import time
import random
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from utils.api_client import AnomalyDetectionClient, APIError
from utils.mqtt_publisher import MQTTPublisher
from utils.iot_resources import IoTResourceManager
from utils.metrics_backfill import MetricsBackfill


# Configuration
REGION = 'us-west-2'
NUM_DEVICES = 12  # Number of devices to spread data across
RECORDS_PER_DEVICE = 1100  # Records per device (12 * 1100 = 13,200 total)
DAYS_SPAN = 10


def format_bytes(value: float) -> str:
    """Format byte value to human-readable string."""
    if value > 1024 * 1024:
        return f"{value / (1024 * 1024):.2f} MB"
    elif value > 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value:.0f} bytes"


def main():
    """Demonstrate ML-based anomaly detection for industrial flow sensors."""
    
    print("=" * 60)
    print("IoT Device Anomaly Detection - ML Anomaly Detection")
    print("=" * 60)
    
    # Initialize clients
    client = AnomalyDetectionClient()
    resources = IoTResourceManager()
    backfill = MetricsBackfill()
    
    # Industrial device naming: water treatment flow and pressure sensors
    run_id = uuid.uuid4().hex[:6]
    profile_name = f"ml-pipeline-monitoring-{run_id}"
    device_base = f"flow-sensor-pipe-{run_id}"
    
    # Track device info for cleanup
    device_ids = [f"{device_base}-{i:02d}" for i in range(NUM_DEVICES)]
    device_things = []  # Will store thing info for MQTT publishing
    
    try:
        # =================================================================
        # Step 1: Create IoT Things with Certificates
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 1: Creating IoT Things with certificates")
        print("-" * 60)
        
        # Download Amazon Root CA for TLS connections
        ca_path = resources.download_root_ca()
        
        # Create IoT Things for all devices
        # We'll use the first device for live traffic demonstration
        print(f"\nCreating {NUM_DEVICES} flow sensor devices...")
        
        for device_id in device_ids:
            thing_info = resources.create_thing_with_certificate(device_id)
            device_things.append(thing_info)
        
        print(f"\n✓ Created {NUM_DEVICES} IoT Things with certificates")
        print(f"  Devices: {device_base}-00 through {device_base}-{NUM_DEVICES-1:02d}")
        
        # =================================================================
        # Step 2: Create ML-enabled Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 2: Creating ML-enabled security profile")
        print("-" * 60)
        
        # Create profile with BOTH ML and rule-based behaviors
        # This demonstrates mixing detection types in the same profile
        behaviors = [
            # ML-based detection for message rate anomalies
            # Each ml-detect behavior trains its own single-feature model (feature_dim=1)
            {
                "name": "flow-rate-ml",
                "metric": "messages_sent",
                "operator": "ml-detect",
                "confidenceLevel": "MEDIUM"
            },
            # ML-based detection for bandwidth anomalies (more sensitive)
            {
                "name": "data-volume-ml",
                "metric": "bytes_sent",
                "operator": "ml-detect",
                "confidenceLevel": "HIGH"
            },
            # Rule-based behavior as a safety net (mixed with ML)
            # This catches extreme cases even if ML hasn't trained yet
            {
                "name": "auth-failures-rule",
                "metric": "auth_failures",
                "operator": "greater-than",
                "threshold": 10
            }
        ]
        
        client.create_profile(
            profile_name=profile_name,
            description="ML-based anomaly detection for water treatment pipeline sensors",
            behaviors=behaviors
        )
        
        print(f"✓ Profile created: {profile_name}")
        print(f"  ")
        print(f"  Behaviors configured:")
        print(f"    - flow-rate-ml: ml-detect with MEDIUM confidence")
        print(f"    - data-volume-ml: ml-detect with HIGH confidence")
        print(f"    - auth-failures-rule: rule-based (greater-than 10)")
        print(f"  ")
        print(f"  Per-Metric ML Model Architecture:")
        print(f"    - Each ml-detect behavior trains its OWN model (feature_dim=1)")
        print(f"    - Each behavior gets its own SageMaker endpoint")
        print(f"    - Endpoint naming: iot-anomaly-{{profile}}-{{behavior}}")
        print(f"  ")
        print(f"  Benefits of mixing ML and rule-based behaviors:")
        print(f"    - ML detects subtle anomalies rules might miss")
        print(f"    - Rules provide immediate protection before ML trains")
        print(f"    - Different confidence levels per metric")
        
        # =================================================================
        # Step 3: Attach Devices to Profile
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 3: Attaching flow sensors to profile")
        print("-" * 60)
        
        print(f"  IMPORTANT: The ML processor only counts metrics for devices")
        print(f"  that are attached to the profile. We must attach devices")
        print(f"  BEFORE backfilling metrics data.")
        
        for thing_info in device_things:
            client.attach_target(profile_name, thing_info['thingArn'])
        
        print(f"\n✓ Attached {NUM_DEVICES} flow sensors to profile")
        
        # =================================================================
        # Step 4: Check Initial ML Status
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 4: Checking initial ML status")
        print("-" * 60)
        
        profile = client.get_profile(profile_name)
        
        # Check per-behavior ML status using mlBehaviorStatus field
        ml_behavior_status = profile.get('mlBehaviorStatus', {})
        
        print(f"  Per-Behavior ML Status (mlBehaviorStatus):")
        if ml_behavior_status:
            for behavior_name, status in ml_behavior_status.items():
                print(f"    {behavior_name}:")
                print(f"      Metric: {status.get('metricName', 'N/A')}")
                print(f"      State: {status.get('state', 'N/A')}")
                print(f"      Data Points: {status.get('dataPoints', 0)}")
        else:
            print(f"    No mlBehaviorStatus yet (populated after first ML processor run)")
        
        print(f"  ")
        print(f"  ML Training Requirements:")
        print(f"    - 10,000+ data points per behavior")
        print(f"    - Data spanning 7+ days")
        print(f"    - Devices must be attached to profile first")
        
        # =================================================================
        # Step 5: Backfill Historical Data for ML Training (DynamoDB)
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 5: Backfilling historical data for ML training")
        print("-" * 60)
        
        print(f"""
  ┌─────────────────────────────────────────────────────────────┐
  │  DATA FLOW: HISTORICAL BACKFILL.                            │
  │                                                             │
  │  For ML training, we need 10,000+ data points over 7+ days. │
  │  Since accumulating real data would take weeks, we backfill │
  │  synthetic historical data directly to DynamoDB.            │
  │                                                             │
  │  This is acceptable for training data preparation.          │
  └─────────────────────────────────────────────────────────────┘
        """)
        
        print(f"  Backfill configuration:")
        print(f"    - {NUM_DEVICES} devices × {RECORDS_PER_DEVICE} records = {NUM_DEVICES * RECORDS_PER_DEVICE} total")
        print(f"    - Data spanning {DAYS_SPAN} days (exceeds 7-day minimum)")
        print(f"    - ~2% anomalous records for model training")
        
        # Backfill data for each device
        total_records = 0
        for i, device_id in enumerate(device_ids):
            records = backfill.backfill_for_ml_training(
                device_id=device_id,
                num_records=RECORDS_PER_DEVICE,
                days_span=DAYS_SPAN,
                include_anomalies=True,
                anomaly_percentage=0.02
            )
            total_records += records
            print(f"  Device {i+1}/{NUM_DEVICES}: {records} records")
        
        print(f"\n✓ Backfilled {total_records} historical records")
        
        # =================================================================
        # Step 6: Trigger ML Processor
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 6: Triggering ML Processor Lambda")
        print("-" * 60)
        
        print(f"  The ML Processor runs automatically every 15 minutes in production.")
        print(f"  We'll invoke it manually to check data readiness.")
        
        processed = backfill.force_train()
        print(f"  ML Processor: processed {processed} profiles")
        
        # =================================================================
        # Step 7: Check Updated ML Status
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 7: Checking updated ML status")
        print("-" * 60)
        
        profile = client.get_profile(profile_name)
        ml_behavior_status = profile.get('mlBehaviorStatus', {})
        
        print(f"  Per-Behavior ML Status:")
        for behavior_name, status in ml_behavior_status.items():
            metric = status.get('metricName', 'N/A')
            state = status.get('state', 'N/A')
            points = status.get('dataPoints', 0)
            print(f"    {behavior_name} ({metric}): {state} ({points} points)")
        
        # Determine overall state
        states = [s.get('state', 'LEARNING') for s in ml_behavior_status.values()]
        state = 'ACTIVE' if all(s == 'ACTIVE' for s in states) else (states[0] if states else 'LEARNING')
        
        if state == 'LEARNING':
            print(f"  ")
            print(f"  Still in LEARNING state - waiting for data to be counted")
        elif state == 'TRAINING':
            print(f"  ")
            print(f"  ✓ Training job started! SageMaker training takes ~5-15 minutes")
        
        # =================================================================
        # Step 8: Wait for ML Models to Become ACTIVE
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 8: Waiting for ML models to become ACTIVE")
        print("-" * 60)
        
        print(f"  State transitions: LEARNING → TRAINING → DEPLOYING → ACTIVE")
        print(f"  ")
        print(f"  Timing:")
        print(f"    - Training: ~5-10 minutes per model")
        print(f"    - Deploying: ~5-10 minutes per endpoint")
        print(f"  ")
        print(f"  Polling every 30 seconds...")
        
        max_wait = 1200  # 20 minutes
        poll_interval = 30
        start_time = time.time()
        
        while time.time() - start_time < max_wait:
            # Re-invoke ML processor to advance state machine
            backfill.force_train()
            
            profile = client.get_profile(profile_name)
            ml_behavior_status = profile.get('mlBehaviorStatus', {})
            
            states = {name: s.get('state', 'LEARNING') for name, s in ml_behavior_status.items()}
            all_active = all(s == 'ACTIVE' for s in states.values()) if states else False
            
            elapsed = int(time.time() - start_time)
            print(f"  [{elapsed}s] States: {states}")
            
            if all_active:
                print(f"\n  ✓ All ML behaviors are now ACTIVE!")
                for behavior_name, status in ml_behavior_status.items():
                    print(f"    {behavior_name}: {status.get('endpointName')}")
                state = 'ACTIVE'
                break
            
            time.sleep(poll_interval)
        else:
            print(f"\n  ⚠ Timeout waiting for ACTIVE state")
            print(f"  Models may still be training/deploying.")
        
        # =================================================================
        # Step 9: Send Live Traffic via MQTT
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 9: Sending live traffic via MQTT")
        print("-" * 60)
        
        print(f"""
  ┌─────────────────────────────────────────────────────────────┐
  │  DATA FLOW: LIVE TRAFFIC (MQTT)                             │
  │                                                             │
  │  For live anomaly detection, we use MQTT to send messages   │
  │  through IoT Core. This is the proper customer-facing       │
  │  pattern that flows through the complete pipeline:          │
  │                                                             │
  │  Device → IoT Core → Processing → DynamoDB → Analyzer       │
  └─────────────────────────────────────────────────────────────┘
        """)
        
        # Use the first device for live traffic demonstration
        primary_device = device_things[0]
        
        # Initialize MQTT publisher with certificate auth
        publisher = MQTTPublisher(
            cert_path=primary_device['certPath'],
            key_path=primary_device['keyPath'],
            ca_path=ca_path
        )
        
        print(f"\nSending normal traffic from: {primary_device['thingName']}")
        
        # Publish normal telemetry
        publisher.publish_messages(
            device_id=primary_device['thingName'],
            num_messages=30,
            topic_prefix="industrial/flow",
            message_size=256,
            delay_ms=100
        )
        
        # =================================================================
        # Step 10: Inject Anomalous Traffic via MQTT (if model is ACTIVE)
        # =================================================================
        profile = client.get_profile(profile_name)
        ml_behavior_status = profile.get('mlBehaviorStatus', {})
        any_active = any(s.get('state') == 'ACTIVE' for s in ml_behavior_status.values())
        
        if any_active:
            print("\n" + "-" * 60)
            print("Step 10: Injecting anomalous traffic via MQTT")
            print("-" * 60)
            
            print(f"""
  ┌─────────────────────────────────────────────────────────────┐
  │  ANOMALY INJECTION (MQTT)                                   │
  │                                                             │
  │  To trigger ML anomaly detection, we send high-rate traffic │
  │  through MQTT. This simulates a real anomaly scenario where │
  │  a device suddenly starts sending excessive messages.       │
  └─────────────────────────────────────────────────────────────┘
            """)
            
            print(f"  Injecting high-rate traffic to trigger ML detection:")
            print(f"    - Normal rate: ~50 messages/window")
            print(f"    - Anomalous rate: 500+ messages/window")
            
            # Use high-rate traffic to trigger anomaly detection
            # This sends messages through MQTT (proper customer pattern)
            publisher.publish_high_rate_traffic(
                device_id=primary_device['thingName'],
                messages_per_second=50,
                duration_seconds=15,
                topic_prefix="industrial/flow"
            )
            
            # Also send large messages to trigger bandwidth anomaly
            print(f"\n  Injecting large messages to trigger bandwidth anomaly:")
            publisher.publish_large_messages(
                device_id=primary_device['thingName'],
                num_messages=10,
                message_size=100000,  # 100 KB messages
                topic_prefix="industrial/flow"
            )
            
            print(f"\n  ✓ Injected anomalous traffic via MQTT")
        else:
            print("\n" + "-" * 60)
            print("Step 10: Skipping anomaly injection (no behaviors ACTIVE)")
            print("-" * 60)
            print(f"  ML violations require ACTIVE state")
        
        # =================================================================
        # Step 11: Wait for Metrics and Review
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 11: Waiting for metrics")
        print("-" * 60)
        
        # Events are aggregated in 5-minute sliding windows with 1-minute hop interval
        print("\n⏱️  Metrics use 5-minute sliding windows with 1-minute hop interval")
        
        metrics_ready = client.wait_for_metrics(
            device_ids=[primary_device['thingName']]
        )
        
        if not metrics_ready:
            print("\n⚠️  Timeout waiting for metrics")
        
        # =================================================================
        # Step 12: Check for Violations via API
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 12: Checking for ML violations via API")
        print("-" * 60)
        
        # Note: In production, you can also receive violation notifications by:
        # - Subscribing to the SNS topic for real-time alerts
        # - Setting up CloudWatch alarms on violation metrics
        # This example uses polling for demonstration purposes.
        
        if any_active:
            # Poll for violations until they appear or timeout
            print(f"\n🚨 Waiting for violations...")
            violations_ready = client.wait_for_violations(
                device_ids=[primary_device['thingName']]
            )
            
            if not violations_ready:
                print("\n⚠️  Timeout waiting for violations")
            
            violations_response = client.get_device_violations(primary_device['thingName'])
            violations = violations_response.get('violations', [])
            
            # Filter for ML violations
            ml_violations = [v for v in violations if v.get('violationType') == 'ML' or v.get('mlDetails')]
            
            if ml_violations:
                print(f"  Found {len(ml_violations)} ML violation(s):")
                for v in ml_violations[:5]:
                    print(f"  ")
                    print(f"    Violation: {v.get('violationId', 'N/A')[:12]}...")
                    print(f"    Behavior: {v.get('behaviorName')}")
                    print(f"    Metric Value: {v.get('metricValue')}")
                    print(f"    Threshold: {v.get('threshold')}")
                    print(f"    Status: {v.get('status')}")
                    ml_details = v.get('mlDetails', {})
                    if ml_details:
                        print(f"    Anomaly Score: {v.get('actualValue', 'N/A')}")
                        print(f"    Confidence Level: {ml_details.get('confidenceLevel', 'N/A')}")
                
                # Acknowledge the first violation
                first_violation = ml_violations[0]
                violation_id = first_violation.get('violationId')
                if violation_id:
                    client.acknowledge_violation(primary_device['thingName'], violation_id)
                    print(f"\n  ✓ Acknowledged violation: {violation_id[:12]}...")
            else:
                print(f"  No ML violations found yet")
                print(f"  The analyzer may still be processing")
        else:
            print(f"  Skipping - no behaviors ACTIVE")
        
        # =================================================================
        # Step 13: Review Metrics via API
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 13: Reviewing metrics via API")
        print("-" * 60)
        
        print(f"\n📊 Device metrics ({primary_device['thingName']}):")
        metrics = client.get_device_metrics(primary_device['thingName'], limit=5)
        metric_items = metrics.get('metrics', [])
        
        if metric_items:
            for m in metric_items[:3]:
                print(f"  Window: {m.get('windowEnd')}")
                print(f"    messages_sent: {m.get('messagesSent', 0)}")
                print(f"    bytes_sent: {m.get('bytesSent', 0)}")
                print(f"    max_message_size: {m.get('maxMessageSize', 0)}")
        else:
            print("  No metrics found yet")
        
        # =================================================================
        # Step 14: Explain Confidence Levels
        # =================================================================
        print("\n" + "-" * 60)
        print("Step 14: Understanding confidence levels")
        print("-" * 60)
        
        print(f"  ")
        print(f"  ┌─────────────┬───────────┬─────────────────────────┐")
        print(f"  │ Level       │ Threshold │ Use Case                │")
        print(f"  ├─────────────┼───────────┼─────────────────────────┤")
        print(f"  │ LOW         │ 4.0       │ Critical systems only   │")
        print(f"  │ MEDIUM      │ 3.0       │ General monitoring      │")
        print(f"  │ HIGH        │ 2.0       │ High-security devices   │")
        print(f"  └─────────────┴───────────┴─────────────────────────┘")
        print(f"  ")
        print(f"  With per-metric ml-detect, set different levels per metric:")
        print(f"  ")
        print(f"    behaviors = [")
        print(f"        {{'name': 'flow-rate-ml', 'metric': 'messages_sent',")
        print(f"         'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}},")
        print(f"        {{'name': 'data-volume-ml', 'metric': 'bytes_sent',")
        print(f"         'operator': 'ml-detect', 'confidenceLevel': 'HIGH'}},")
        print(f"    ]")
        
    except APIError as e:
        print(f"\n✗ API Error: {e}")
        raise
    except Exception as e:
        print(f"\n✗ Error: {e}")
        raise
    
    finally:
        # =================================================================
        # Cleanup
        # =================================================================
        print("\n" + "-" * 60)
        print("Cleanup: Removing example resources")
        print("-" * 60)
        
        # Clean up metrics for all devices
        print(f"  Cleaning up metrics for {NUM_DEVICES} devices...")
        total_deleted = 0
        for device_id in device_ids:
            deleted = backfill.cleanup_device_metrics(device_id)
            total_deleted += deleted
        print(f"  Deleted {total_deleted} metrics records")
        
        # Delete profile (also detaches targets automatically)
        try:
            client.delete_profile(profile_name)
            print(f"  ✓ Deleted profile: {profile_name}")
        except APIError as e:
            print(f"  ⚠️ Could not delete profile: {e}")
        
        # Clean up IoT resources (things, certificates, policies, temp files)
        resources.cleanup()
        
        print(f"  ")
        print(f"  Note: SageMaker resources (endpoints, models) are cleaned")
        print(f"  up automatically when profiles are deleted.")
        
        # Metrics expire automatically via TTL (24 hours)
        print(f"  Metrics will expire automatically (TTL: 24 hours)")
    
    print("\n" + "=" * 60)
    print("Example completed!")
    print("=" * 60)
    print("\n📚 Key takeaways:")
    print("  - Use ml-detect operator on individual behaviors")
    print("  - Each ml-detect behavior trains its own single-feature model")
    print("  - Each behavior gets its own SageMaker endpoint")
    print("  - Requires 10,000+ data points over 7+ days per behavior")
    print("  - CRITICAL: Devices must be attached to profile first!")
    print("  - Mix ML and rule-based behaviors for defense in depth")
    print("  - Use different confidence levels per metric")
    print("  - The 'greater-than' operator triggers when value EXCEEDS threshold")
    print("  - The 'less-than' operator triggers when value DROPS BELOW threshold")
    print("  - Metrics use 5-minute sliding windows with 1-minute hop interval")
    print("  - Violations can be received via SNS topic or CloudWatch metrics")
    print("\nData Flow Patterns:")
    print("  - Historical backfill: DynamoDB (acceptable for training)")
    print("  - Live traffic: MQTT through IoT Core (customer pattern)")
    print("  - Anomaly injection: MQTT high-rate traffic")
    print("\nML vs Rule-Based Detection:")
    print("  - Rules: Known bad patterns, explicit thresholds")
    print("  - ML: Unknown anomalies, learned baselines")
    print("  - Best practice: Use both together in the same profile")


if __name__ == "__main__":
    main()
