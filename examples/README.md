# IoT Device Anomaly Detection - Examples

This directory contains comprehensive examples demonstrating how to use IoT Device Anomaly Detection for IoT security monitoring. Each example is self-contained with proper resource creation and cleanup.

## Industrial IoT Theme

All examples use an industrial IoT theme with realistic device naming conventions:

| Equipment Type | Example Device Names |
|---------------|---------------------|
| Pumps | `coolant-pump-line-01`, `hydraulic-pump-press-01` |
| Motors | `conveyor-motor-A1`, `mixer-motor-tank-02` |
| PLCs | `plc-assembly-01`, `plc-packaging-line-02` |
| Sensors | `temp-sensor-boiler-01`, `pressure-sensor-tank-01`, `flow-sensor-pipe-01` |
| Controllers | `controller-hvac-01`, `controller-lighting-zone-A` |

## Prerequisites

Before running these examples, ensure you have:

1. **AWS CLI** configured with appropriate credentials
2. **Python 3.11+** installed
3. **IoT Device Anomaly Detection stack** deployed (see main README.md)
4. **Required Python packages**:
   ```bash
   pip install -r examples/requirements.txt
   ```

## MQTT Authentication

The examples use **standard MQTT over TLS with X.509 certificate authentication** - the same pattern used by real IoT devices in production. Each example:

1. **Creates real IoT Things** in AWS IoT Core
2. **Generates X.509 certificates** for device authentication
3. **Attaches IoT policies** granting appropriate MQTT permissions
4. **Connects via port 8883** using certificate-based TLS authentication
5. **Cleans up all resources** automatically when complete

This approach demonstrates the complete device provisioning workflow that you would use in a real IoT deployment.

### Certificate-Based Authentication Flow

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Example Script │────▶│ IoTResourceManager│────▶│  AWS IoT Core   │
└─────────────────┘     └──────────────────┘     └─────────────────┘
        │                        │                        │
        │                        │  1. create_thing()     │
        │                        │───────────────────────▶│
        │                        │                        │
        │                        │  2. create_certificate()
        │                        │───────────────────────▶│
        │                        │                        │
        │                        │  3. create_policy()    │
        │                        │───────────────────────▶│
        │                        │                        │
        │                        │  4. attach_certificate │
        │                        │───────────────────────▶│
        │                        │                        │
        │  cert_path, key_path   │                        │
        │◀───────────────────────│                        │
        │                        │                        │
        ▼                        │                        │
┌─────────────────┐              │                        │
│  MQTTPublisher  │──────────────┼───────────────────────▶│
│  (awsiotsdk)    │   TLS + X.509 Certificate (port 8883) │
└─────────────────┘              │                        │
```

## API Authentication

All IoT Device Anomaly Detection API calls require AWS IAM authentication using SigV4 signing. The examples include a helper module (`utils/api_client.py`) that handles this automatically.

## Examples Overview

| Example | Description | Metrics Covered |
|---------|-------------|-----------------|
| `01_basic_profile.py` | Create and manage security profiles | - |
| `02_message_rate_monitoring.py` | Monitor device message rates | `messages_sent`, `messages_received` |
| `03_bandwidth_monitoring.py` | Track data transfer volumes | `bytes_sent`, `bytes_received`, `max_message_size` |
| `04_received_messages_monitoring.py` | Track messages received by devices | `messages_received` (via `devices/{id}/commands` topic) |
| `05_connection_monitoring.py` | Monitor connection patterns | `connection_attempts`, `disconnects`, `disconnect_duration` |
| `06_auth_failure_detection.py` | Detect authentication anomalies | `auth_failures` (includes policy denials) |
| `07_ip_allowlist.py` | Enforce IP-based access control | `source_ip` (CIDR operators) |
| `08_ml_anomaly_detection.py` | ML-based anomaly detection | Per-metric ML models |
| `09_device_groups.py` | Group-level monitoring | All metrics (aggregated) |
| `10_violation_management.py` | Handle and acknowledge violations | - |

## Quick Start

```bash
# Install dependencies (includes awsiotsdk for MQTT communication)
pip install -r examples/requirements.txt

# Configure AWS credentials (any standard method works)
aws configure   # or use environment variables / an attached IAM role

# Run any example
python examples/01_basic_profile.py
python examples/02_message_rate_monitoring.py
```

## Directory Structure

```
examples/
├── README.md                           # This file
├── requirements.txt                    # Python dependencies (includes awsiotsdk)
├── utils/
│   ├── __init__.py
│   ├── api_client.py                   # SigV4-authenticated API client
│   ├── mqtt_publisher.py               # MQTT publisher with X.509 certificate auth
│   └── iot_resources.py                # IoT Thing/Certificate/Policy manager
├── 01_basic_profile.py                 # Basic profile CRUD operations
├── 02_message_rate_monitoring.py       # Message rate thresholds
├── 03_bandwidth_monitoring.py          # Bandwidth monitoring
├── 04_received_messages_monitoring.py  # Received messages tracking
├── 05_connection_monitoring.py         # Connection pattern detection
├── 06_auth_failure_detection.py        # Auth failure monitoring (policy denials)
├── 07_ip_allowlist.py                  # IP-based access control
├── 08_ml_anomaly_detection.py          # ML-based detection
├── 09_device_groups.py                 # Group-level operations
└── 10_violation_management.py          # Violation handling
```

## Key Concepts

### Messages Received Tracking

The `messages_received` metric tracks messages sent TO a device using the topic pattern:
```
devices/{destinationDeviceId}/commands
```

When Device A publishes to `devices/device-B/commands`:
- Device A gets `messages_sent` incremented
- Device B gets `messages_received` incremented

See `04_received_messages_monitoring.py` for a complete demonstration.

### Auth Failures Detection

The `auth_failures` metric tracks authentication and authorization failures, including:
- Failed connection attempts
- **Policy denials** (attempting to publish to denied topics)
- Prohibited topic access

See `06_auth_failure_detection.py` for a demonstration using restricted IoT policies.

## Metrics Reference

| Metric | Type | Description | Typical Threshold |
|--------|------|-------------|-------------------|
| `messages_sent` | Counter | Messages published by device | < 1000/window |
| `messages_received` | Counter | Messages received by device | < 500/window |
| `bytes_sent` | Counter | Total bytes transmitted | < 1MB/window |
| `bytes_received` | Counter | Total bytes received | < 500KB/window |
| `max_message_size` | Gauge | Largest message in window | < 128KB |
| `connection_attempts` | Counter | Connection attempts | < 10/window |
| `disconnects` | Counter | Disconnect events | < 5/window |
| `auth_failures` | Counter | Failed auth attempts | < 3/window |
| `disconnect_duration` | Gauge | Max disconnect time (ms) | < 300000 |
| `source_ip` | String | Device source IP | CIDR allowlist |

## Operators

| Operator | Description | Use Case |
|----------|-------------|----------|
| `greater-than` | Value > threshold | Detect excessive activity |
| `less-than` | Value < threshold | Detect insufficient activity |
| `in-cidr-set` | IP IS in CIDR ranges (violation) | IP blocklisting |
| `not-in-cidr-set` | IP NOT in CIDR ranges (violation) | IP allowlisting |
| `ml-detect` | ML-based anomaly detection | Adaptive monitoring |

## ML Detection Architecture

IoT Device Anomaly Detection uses a per-metric ML model architecture:

- Each `ml-detect` behavior trains its own single-feature Random Cut Forest (RCF) model
- Each behavior gets its own SageMaker endpoint
- Endpoint naming: `iot-anomaly-{profile}-{behavior}`
- Use `confidenceLevel` (LOW, MEDIUM, HIGH) to tune sensitivity
- Check ML status via `profile.get('mlBehaviorStatus', {})` dict keyed by behavior name

Example ML behavior configuration:
```python
{
    "name": "ml-message-rate",
    "metric": "messages_sent",
    "operator": "ml-detect",
    "confidenceLevel": "MEDIUM"
}
```

## Violation Notifications

Examples demonstrate polling for violations, but for production use:

- **SNS Notifications**: Subscribe to the violations SNS topic for real-time alerts
- **CloudWatch Alarms**: Set up alarms on violation metrics for automated response
- **Integration**: Connect to ticketing systems (ServiceNow, PagerDuty, etc.)

## Resource Cleanup

All examples include automatic cleanup of created resources in a `finally` block. This ensures that IoT Things, certificates, and policies are deleted even if an example fails mid-execution.

If an example fails and resources aren't cleaned up, you can manually clean up using:

```bash
# List all test profiles
python -c "from examples.utils.api_client import AnomalyDetectionClient; c = AnomalyDetectionClient(); print([p['profileName'] for p in c.list_profiles()['profiles'] if p['profileName'].startswith('example-') or '-profile-' in p['profileName']])"

# Delete a specific profile
python -c "from examples.utils.api_client import AnomalyDetectionClient; c = AnomalyDetectionClient(); c.delete_profile('example-profile-name')"
```

For IoT resources (things, certificates, policies), use the AWS Console or CLI:
```bash
# List things created by examples
aws iot list-things --query "things[?contains(thingName, 'example-') || contains(thingName, 'pump-') || contains(thingName, 'motor-')]"
```

## Troubleshooting

### API Returns 403 Forbidden
- Verify AWS credentials are configured: `aws sts get-caller-identity`
- Ensure credentials have `execute-api:Invoke` permission

### Profile Creation Fails
- Check that profile name is unique (max 128 characters)
- Verify behavior metrics and operators are valid

### No Violations Generated
- Ensure profile is attached to a target (device or group)
- Verify metrics data exists by checking `client.get_device_metrics(device_id)`
- Wait for events to be processed (may take a few minutes)

### MQTT Connection Fails
- Verify certificate and key files exist and are valid
- Check that the IoT policy allows the required MQTT operations
- Ensure the IoT endpoint is correct for your region

### ML Not Training
- Minimum 10,000 data points required
- Data must span at least 7 days
- Check ML status via the profile's `mlBehaviorStatus` field

### Metrics Not Appearing
- Events are processed in windows; first results may take a few minutes
- Verify the device is publishing messages to IoT Core
- Check that the profile is attached to the correct device/group
