# IoT Device Anomaly Detection - API Reference

Complete REST API documentation for IoT Device Anomaly Detection.

## Overview

IoT Device Anomaly Detection provides a REST API for managing security profiles, monitoring device metrics, and handling security violations. The API is deployed via Amazon API Gateway with AWS IAM authentication.

### Base URL

```
https://{api-id}.execute-api.{region}.amazonaws.com/Prod
```

Get your API endpoint:
```bash
aws cloudformation describe-stacks \
  --stack-name iot-device-anomaly-detection \
  --query 'Stacks[0].Outputs[?OutputKey==`ApiEndpoint`].OutputValue' \
  --output text
```

### Authentication

All API requests require AWS IAM authentication using SigV4 request signing.

**Required IAM Permission:**
```json
{
  "Effect": "Allow",
  "Action": "execute-api:Invoke",
  "Resource": "arn:aws:execute-api:{region}:{account}:{api-id}/*"
}
```

**Example with Python (boto3 + requests):**
```python
import boto3
import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

session = boto3.Session()
credentials = session.get_credentials()

request = AWSRequest(method='GET', url=url, headers={'Content-Type': 'application/json'})
SigV4Auth(credentials, 'execute-api', 'us-west-2').add_auth(request)

response = requests.get(url, headers=dict(request.headers))
```

### Response Format

All responses are JSON.

**Success Response:**
```json
{
  "message": "Profile created",
  "profileName": "my-profile"
}
```

**Error Response:**
```json
{
  "statusCode": 400,
  "message": "Error description"
}
```

### HTTP Status Codes

| Code | Description |
|------|-------------|
| 200 | Success |
| 400 | Bad Request — Invalid input |
| 403 | Forbidden — Authentication failed |
| 404 | Not Found — Resource doesn't exist |
| 500 | Internal Server Error |

---

## Security Profiles

Security profiles define the rules and ML configuration for detecting anomalous device behavior.

### Create Profile

Create a new security profile with rule-based behaviors and/or ML detection.

```
POST /security-profiles
```

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `profileName` | string | Yes | Unique profile name (max 128 chars) |
| `description` | string | No | Human-readable description |
| `behaviors` | array | No | List of behavior rules |

**Behavior Object:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | Yes | Unique behavior name within profile |
| `metric` | string | Yes | Metric to monitor (see [Metrics Reference](#metrics)) |
| `operator` | string | Yes | Comparison operator (see [Operators Reference](#operators)) |
| `threshold` | number | Conditional | Threshold value (required for `less-than` and `greater-than`; **not allowed** for `ml-detect`) |
| `cidrSet` | array | Conditional | CIDR ranges (required for `in-cidr-set` and `not-in-cidr-set`) |
| `confidenceLevel` | string | Conditional | ML sensitivity: `LOW`, `MEDIUM`, or `HIGH` (required for `ml-detect`) |

**Example Request (Rule-Based Only):**
```json
{
  "profileName": "production-devices",
  "description": "Security profile for production IoT devices",
  "behaviors": [
    {
      "name": "low-message-rate",
      "metric": "messages_sent",
      "operator": "less-than",
      "threshold": 10
    },
    {
      "name": "high-message-rate",
      "metric": "messages_sent",
      "operator": "greater-than",
      "threshold": 1000
    },
    {
      "name": "auth-failures",
      "metric": "auth_failures",
      "operator": "greater-than",
      "threshold": 5
    },
    {
      "name": "blocked-ips",
      "metric": "source_ip",
      "operator": "in-cidr-set",
      "cidrSet": ["192.168.100.0/24", "10.200.0.0/16"]
    }
  ]
}
```

**Example Request (ML Detection with ml-detect operator):**
```json
{
  "profileName": "ml-enabled-devices",
  "description": "Profile using per-behavior ML detection",
  "behaviors": [
    {
      "name": "messages-ml",
      "metric": "messages_sent",
      "operator": "ml-detect",
      "confidenceLevel": "MEDIUM"
    },
    {
      "name": "bytes-ml",
      "metric": "bytes_sent",
      "operator": "ml-detect",
      "confidenceLevel": "HIGH"
    },
    {
      "name": "auth-failures-rule",
      "metric": "auth_failures",
      "operator": "greater-than",
      "threshold": 5
    }
  ]
}
```

**Example Response:**
```json
{
  "message": "Profile created",
  "profileName": "production-devices"
}
```

**Notes:**
- If the profile contains `ml-detect` behaviors, `mlBehaviorStatus` is automatically initialized in LEARNING state for each ml-detect behavior.
- Behavior names must be unique within a profile.

---

### List Profiles

Retrieve all security profiles.

```
GET /security-profiles
```

**Example Response:**
```json
{
  "profiles": [
    {
      "profileName": "production-devices",
      "description": "Security profile for production IoT devices",
      "behaviors": [
        {
          "name": "messages-ml",
          "metric": "messages_sent",
          "operator": "ml-detect",
          "confidenceLevel": "MEDIUM"
        }
      ],
      "targets": ["arn:aws:iot:us-west-2:123456789:thinggroup/production"],
      "createdAt": "2024-01-15T10:30:00Z",
      "updatedAt": "2024-01-15T10:30:00Z",
      "mlBehaviorStatus": {
        "messages-ml": {
          "state": "ACTIVE",
          "dataPoints": 15000,
          "learningStartedAt": "2024-01-01T00:00:00Z",
          "lastTrainedAt": "2024-01-14T00:00:00Z",
          "endpointName": "iot-anomaly-production-devices-messages-ml",
          "lastError": null,
          "metricName": "messages_sent"
        }
      }
    }
  ],
  "count": 1
}
```

---

### Get Profile

Retrieve a specific security profile by name.

```
GET /security-profiles/{profileName}
```

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `profileName` | string | Profile name |

**Example Response:**
```json
{
  "profileName": "production-devices",
  "description": "Security profile for production IoT devices",
  "behaviors": [
    {
      "name": "high-message-rate",
      "metric": "messages_sent",
      "operator": "greater-than",
      "threshold": 1000
    },
    {
      "name": "messages-ml",
      "metric": "messages_sent",
      "operator": "ml-detect",
      "confidenceLevel": "MEDIUM"
    }
  ],
  "targets": [
    "arn:aws:iot:us-west-2:123456789:thinggroup/production"
  ],
  "createdAt": "2024-01-15T10:30:00Z",
  "updatedAt": "2024-01-15T10:30:00Z",
  "mlBehaviorStatus": {
    "messages-ml": {
      "state": "ACTIVE",
      "dataPoints": 15000,
      "learningStartedAt": "2024-01-01T00:00:00Z",
      "lastTrainedAt": "2024-01-14T00:00:00Z",
      "endpointName": "iot-anomaly-production-devices-messages-ml",
      "lastError": null,
      "metricName": "messages_sent"
    }
  }
}
```

---

### Update Profile

Update an existing security profile. The `behaviors` array replaces the existing behaviors entirely.

```
PUT /security-profiles/{profileName}
```

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `profileName` | string | Profile name |

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `description` | string | No | New description |
| `behaviors` | array | No | New behavior list (replaces existing) |

**Example Request:**
```json
{
  "description": "Updated production profile",
  "behaviors": [
    {
      "name": "high-message-rate",
      "metric": "messages_sent",
      "operator": "greater-than",
      "threshold": 500
    },
    {
      "name": "messages-ml",
      "metric": "messages_sent",
      "operator": "ml-detect",
      "confidenceLevel": "HIGH"
    }
  ]
}
```

**Example Response:**
```json
{
  "message": "Profile updated"
}
```

**Notes:**
- Existing ml-detect behaviors that remain in the updated list keep their `mlBehaviorStatus` (training progress is preserved).
- New ml-detect behaviors are initialized in LEARNING state.
- Removed ml-detect behaviors have their SageMaker resources (endpoint, config, model) automatically cleaned up.

---

### Delete Profile

Delete a security profile and all associated SageMaker resources.

```
DELETE /security-profiles/{profileName}
```

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `profileName` | string | Profile name |

**Example Response:**
```json
{
  "message": "Profile deleted"
}
```

**Notes:**
- All SageMaker endpoints, endpoint configurations, and models associated with ml-detect behaviors are automatically deleted.

---

### Attach Target

Attach a device or device group to a security profile. Idempotent — attaching the same target twice has no effect.

```
PUT /security-profiles/{profileName}/targets
```

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `profileName` | string | Profile name |

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `targetArn` | string | Yes | IoT thing, thing group, or all/things ARN |

**Valid Target ARN Formats:**

| Target Type | ARN Format |
|-------------|------------|
| Thing | `arn:aws:iot:{region}:{account}:thing/{thingName}` |
| Thing Group | `arn:aws:iot:{region}:{account}:thinggroup/{groupName}` |
| All Things | `arn:aws:iot:{region}:{account}:all/things` |
| Registered Things | `arn:aws:iot:{region}:{account}:all/registered-things` |
| Unregistered Things | `arn:aws:iot:{region}:{account}:all/unregistered-things` |

**Profile Resolution Priority:**

When a device is evaluated, profiles are matched in the following priority order (highest to lowest):

1. **Device-specific** (`thing/{thingName}`) — Exact match for the device
2. **Thing Group** (`thinggroup/{groupName}`) — Device belongs to the group
3. **Registration-specific** (`all/registered-things` or `all/unregistered-things`) — Based on device registration status
4. **All Things** (`all/things`) — Catch-all for any device

A device is considered "registered" if it has an entry in the device groups table (synced from IoT Registry). Unregistered devices are those with no entry.

**Example Request:**
```json
{
  "targetArn": "arn:aws:iot:us-west-2:123456789:thinggroup/production"
}
```

**Example Response:**
```json
{
  "message": "Target attached"
}
```

---

### Detach Target

Detach a target from a security profile.

```
DELETE /security-profiles/{profileName}/targets
```

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `profileName` | string | Profile name |

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `targetArn` | string | Yes | Target ARN to detach |

**Example Request:**
```json
{
  "targetArn": "arn:aws:iot:us-west-2:123456789:thinggroup/production"
}
```

**Example Response:**
```json
{
  "message": "Target detached"
}
```

---

## Violations

Violations are generated when device behavior exceeds defined thresholds or ML anomaly scores.

### Violation Object

| Field | Type | Description |
|-------|------|-------------|
| `deviceId` | string | Device identifier |
| `violationId` | string | Unique violation ID (UUID) |
| `profileName` | string | Security profile that was violated |
| `behaviorName` | string | Name of the violated behavior |
| `metric` | string | Metric that triggered the violation |
| `operator` | string | Operator that was evaluated |
| `threshold` | number/array | Configured threshold or CIDR set |
| `actualValue` | number/string | Actual metric value that triggered the violation |
| `violationType` | string | `RULE` or `ML` |
| `status` | string | `ACTIVE` or `ACKNOWLEDGED` |
| `windowEnd` | string | Window end timestamp (ISO 8601) |
| `createdAt` | string | Violation creation timestamp (ISO 8601) |
| `groupArn` | string | Primary thing group ARN (if device belongs to a group) |
| `allGroups` | array | All group ARNs the device belongs to |
| `mlDetails` | object | ML-specific details (only for ML violations) |
| `acknowledgedAt` | string | Acknowledgement timestamp (only if acknowledged) |

**mlDetails Object (ML violations only):**

| Field | Type | Description |
|-------|------|-------------|
| `confidenceLevel` | string | Configured confidence level |
| `anomalyScore` | number | Anomaly score from the RCF model |
| `threshold` | number | Anomaly score threshold for this confidence level |
| `metricValue` | number | Actual metric value sent to the model |
| `metricName` | string | Name of the metric evaluated |

---

### List Violations

List all violations with optional filtering.

```
GET /violations
```

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `status` | string | No | Filter by status: `ACTIVE` or `ACKNOWLEDGED` |
| `limit` | integer | No | Max results (default: 100, max: 1000) |

**Example Response:**
```json
{
  "violations": [
    {
      "deviceId": "sensor-001",
      "violationId": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "profileName": "production-devices",
      "behaviorName": "high-message-rate",
      "metric": "messages_sent",
      "operator": "greater-than",
      "threshold": 1000,
      "actualValue": 1500,
      "violationType": "RULE",
      "status": "ACTIVE",
      "windowEnd": "2024-01-15T14:30:00Z",
      "createdAt": "2024-01-15T14:30:05Z",
      "groupArn": "arn:aws:iot:us-west-2:123456789:thinggroup/production",
      "allGroups": ["arn:aws:iot:us-west-2:123456789:thinggroup/production"]
    }
  ]
}
```

---

### List Active Violations

List only active (unacknowledged) violations.

```
GET /violations/active
```

**Example Response:**
```json
{
  "violations": [
    {
      "deviceId": "sensor-001",
      "violationId": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "status": "ACTIVE",
      "behaviorName": "high-message-rate",
      "violationType": "RULE",
      "createdAt": "2024-01-15T14:30:05Z"
    }
  ]
}
```

---

### Acknowledge Violation

Mark a violation as acknowledged. Idempotent — acknowledging an already-acknowledged violation has no additional effect. Emits a `ViolationsCleared` CloudWatch metric when transitioning from ACTIVE.

```
POST /violations/{deviceId}/{violationId}/acknowledge
```

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `deviceId` | string | Device identifier |
| `violationId` | string | Violation identifier |

**Example Response:**
```json
{
  "message": "Violation acknowledged"
}
```

---

## Devices

Device-specific endpoints for metrics and violations.

### Get Device Violations

Get all violations for a specific device.

```
GET /devices/{deviceId}/violations
```

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `deviceId` | string | Device identifier |

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `status` | string | No | Filter by status: `ACTIVE` or `ACKNOWLEDGED` |

**Example Response:**
```json
{
  "deviceId": "sensor-001",
  "violations": [
    {
      "violationId": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "profileName": "production-devices",
      "behaviorName": "high-message-rate",
      "metric": "messages_sent",
      "operator": "greater-than",
      "threshold": 1000,
      "actualValue": 1500,
      "violationType": "RULE",
      "status": "ACTIVE",
      "createdAt": "2024-01-15T14:30:05Z"
    }
  ]
}
```

---

### Get Device Metrics

Get metrics history for a specific device. Returns most recent windows first.

```
GET /devices/{deviceId}/metrics
```

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `deviceId` | string | Device identifier |

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `limit` | integer | No | Max results (default: 50, max: 500) |

**Example Response:**
```json
{
  "deviceId": "sensor-001",
  "metrics": [
    {
      "deviceId": "sensor-001",
      "windowEnd": "2024-01-15T14:30:00Z",
      "messagesSent": 45,
      "messagesReceived": 12,
      "bytesSent": 4500,
      "bytesReceived": 1200,
      "connectionAttempts": 1,
      "disconnects": 0,
      "authFailures": 0,
      "maxMessageSize": 256,
      "minMessageSize": 50,
      "maxDisconnectDuration": 0,
      "sourceIps": "10.0.1.50",
      "ttl": 1705330200
    }
  ]
}
```

**Notes:**
- `sourceIps` is a comma-separated string of unique source IPs seen during the window (e.g., `"10.0.1.50,10.0.1.51"`).
- `maxDisconnectDuration` is in milliseconds.
- `ttl` is a Unix epoch timestamp after which the record is automatically deleted.

---

## Thing Groups

Group-level endpoints for aggregated monitoring.

### Get Group Violations

Get violations for all devices in a thing group.

```
GET /thinggroups/{groupName}/violations
```

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `groupName` | string | IoT thing group name |

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `status` | string | No | Filter by status: `ACTIVE` or `ACKNOWLEDGED` |

**Example Response:**
```json
{
  "groupName": "production",
  "groupArn": "arn:aws:iot:us-west-2:123456789:thinggroup/production",
  "violations": [
    {
      "deviceId": "sensor-001",
      "violationId": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "status": "ACTIVE",
      "behaviorName": "high-message-rate",
      "createdAt": "2024-01-15T14:30:05Z"
    },
    {
      "deviceId": "sensor-002",
      "violationId": "b2c3d4e5-f6a7-8901-bcde-f12345678901",
      "status": "ACTIVE",
      "behaviorName": "auth-failures",
      "createdAt": "2024-01-15T14:28:00Z"
    }
  ]
}
```

---

### Get Group Metrics

Get aggregated metrics for all devices in a thing group.

```
GET /thinggroups/{groupName}/metrics
```

**Path Parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `groupName` | string | IoT thing group name |

**Query Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `limit` | integer | No | Max metrics per device (default: 10, max: 100) |

**Example Response:**
```json
{
  "groupName": "production",
  "deviceCount": 5,
  "aggregates": {
    "totalMessagesSent": 2500,
    "totalMessagesReceived": 800,
    "totalBytesSent": 250000,
    "totalBytesReceived": 80000,
    "totalConnections": 5,
    "totalDisconnects": 1
  },
  "deviceMetrics": [
    {
      "deviceId": "sensor-001",
      "latest": {
        "deviceId": "sensor-001",
        "windowEnd": "2024-01-15T14:30:00Z",
        "messagesSent": 500,
        "messagesReceived": 160,
        "bytesSent": 50000,
        "bytesReceived": 16000,
        "connectionAttempts": 1,
        "disconnects": 0,
        "authFailures": 0,
        "maxMessageSize": 256,
        "minMessageSize": 50,
        "maxDisconnectDuration": 0,
        "sourceIps": "10.0.1.50"
      }
    }
  ]
}
```

**Notes:**
- `aggregates` are computed from the latest metrics window of each device.
- `deviceMetrics` contains per-device latest metrics for devices that have data.

---

## Reference

### Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `messages_sent` | Counter | Messages published by device per window |
| `messages_received` | Counter | Messages received by device per window |
| `bytes_sent` | Counter | Total bytes transmitted per window |
| `bytes_received` | Counter | Total bytes received per window |
| `max_message_size` | Gauge | Largest message size in window (bytes) |
| `min_message_size` | Gauge | Smallest non-zero message size in window (bytes) |
| `connection_attempts` | Counter | Connection attempts per window |
| `disconnects` | Counter | Disconnect events per window |
| `auth_failures` | Counter | Authentication failures per window |
| `disconnect_duration` | Gauge | Maximum disconnect duration in window (ms) |
| `source_ip` | String | Comma-separated list of unique source IPs in window |

### Operators

| Operator | Description | Applicable Metrics |
|----------|-------------|-------------------|
| `less-than` | Triggers when value is below threshold | All numeric metrics |
| `greater-than` | Triggers when value exceeds threshold | All numeric metrics |
| `in-cidr-set` | Triggers when IP **is** in blocked ranges (blocklist) | `source_ip` only |
| `not-in-cidr-set` | Triggers when IP is **not** in allowed ranges (allowlist) | `source_ip` only |
| `ml-detect` | Uses ML model to detect anomalies based on learned behavior | All numeric metrics (not `source_ip`) |

**`ml-detect` Operator:**

The `ml-detect` operator enables per-behavior ML-based anomaly detection. Instead of using static thresholds, it uses a trained Random Cut Forest model to detect anomalies based on learned device behavior patterns.

| Field | Required | Description |
|-------|----------|-------------|
| `confidenceLevel` | Yes | Sensitivity level: `LOW`, `MEDIUM`, or `HIGH` |
| `threshold` | — | **Not allowed** — thresholds are determined by confidence level |

**Example ml-detect behavior:**
```json
{
  "name": "messages-anomaly",
  "metric": "messages_sent",
  "operator": "ml-detect",
  "confidenceLevel": "MEDIUM"
}
```

**Valid metrics for ml-detect:**
- `messages_sent`, `messages_received`
- `bytes_sent`, `bytes_received`
- `max_message_size`, `min_message_size`
- `connection_attempts`, `disconnects`
- `auth_failures`, `disconnect_duration`

> **Note:** The `source_ip` metric is NOT supported with `ml-detect` as it is a string value, not numeric.

**CIDR Operator Comparison:**

| Operator | Behavior | Use Case |
|----------|----------|----------|
| `in-cidr-set` | Violation when IP is **inside** the CIDR ranges | Blocklist: block connections from known bad IP ranges |
| `not-in-cidr-set` | Violation when IP is **outside** the CIDR ranges | Allowlist: only permit connections from known good IP ranges |

**IPv6 Support:**

Both `in-cidr-set` and `not-in-cidr-set` support IPv4 and IPv6 CIDR ranges:
- IPv4 example: `"10.0.0.0/8"`, `"192.168.1.0/24"`
- IPv6 example: `"2001:db8::/32"`, `"fe80::/10"`
- Mixed sets are supported: IPv4 addresses match against IPv4 ranges, IPv6 addresses match against IPv6 ranges

**Example with IPv6:**
```json
{
  "name": "allowed-networks",
  "metric": "source_ip",
  "operator": "not-in-cidr-set",
  "cidrSet": [
    "10.0.0.0/8",
    "2001:db8:good::/48",
    "192.168.1.0/24"
  ]
}
```

### ML Detection States

| State | Description |
|-------|-------------|
| `LEARNING` | Collecting data (requires 10,000+ points over 7+ days) |
| `TRAINING` | Training Random Cut Forest model on SageMaker |
| `DEPLOYING` | Creating SageMaker endpoint |
| `ACTIVE` | ML detection operational — endpoint ready for inference |

### Per-Behavior ML Detection

The `ml-detect` operator enables ML-based anomaly detection on individual behaviors, providing granular control over which metrics use machine learning.

**Key Features:**
- Each behavior trains its own RCF model with `feature_dim=1`
- Configure different confidence levels per metric
- Mix ML and rule-based detection in the same profile
- Independent ML status tracking per behavior
- SageMaker resources are per-behavior (isolated failures)

**mlBehaviorStatus Response:**

When a profile contains `ml-detect` behaviors, the response includes `mlBehaviorStatus`:

```json
{
  "profileName": "ml-enabled-devices",
  "behaviors": [
    {
      "name": "messages-ml",
      "metric": "messages_sent",
      "operator": "ml-detect",
      "confidenceLevel": "MEDIUM"
    }
  ],
  "mlBehaviorStatus": {
    "messages-ml": {
      "state": "LEARNING",
      "dataPoints": 5000,
      "learningStartedAt": "2024-01-15T10:30:00Z",
      "lastTrainedAt": null,
      "endpointName": null,
      "lastError": null,
      "metricName": "messages_sent"
    }
  }
}
```

**mlBehaviorStatus Fields:**

| Field | Type | Description |
|-------|------|-------------|
| `state` | string | Current ML state: `LEARNING`, `TRAINING`, `DEPLOYING`, `ACTIVE` |
| `dataPoints` | integer | Number of data points collected for this behavior |
| `learningStartedAt` | string | ISO timestamp when learning started |
| `lastTrainedAt` | string | ISO timestamp of last successful training (null if never trained) |
| `endpointName` | string | SageMaker endpoint name (null until deployed) |
| `lastError` | string | Last error message (null if no error) |
| `metricName` | string | The metric this behavior's model is trained on |
| `lastTrainingJobName` | string | Name of the last SageMaker training job |

### ML Confidence Levels

| Level | Anomaly Score Threshold | Description |
|-------|------------------------|-------------|
| `LOW` | 4.0 | Fewer alerts — only flag extreme anomalies |
| `MEDIUM` | 3.0 | Balanced sensitivity (recommended default) |
| `HIGH` | 2.0 | More sensitive — flag moderate anomalies |

### Violation Status

| Status | Description |
|--------|-------------|
| `ACTIVE` | Violation detected, not yet acknowledged |
| `ACKNOWLEDGED` | Violation reviewed and acknowledged |

### Violation Types

| Type | Description |
|------|-------------|
| `RULE` | Generated by rule-based detection (threshold/CIDR operators) |
| `ML` | Generated by ML-based detection (ml-detect operator) |

---

## Error Codes

| Code | Message | Resolution |
|------|---------|------------|
| 400 | `'profileName' required` | Include profileName in request body |
| 400 | `'profileName' must be a string with max 128 characters` | Use a shorter string for profile name |
| 400 | `Profile 'X' already exists` | Use a unique profile name |
| 400 | `'behaviors' must be a list` | Provide behaviors as a JSON array |
| 400 | `Behavior N: 'name' required` | Include name for each behavior |
| 400 | `Behavior N: duplicate name 'X'` | Use unique names within a profile |
| 400 | `Behavior N: Invalid metric` | Use a valid metric from the [Metrics Reference](#metrics) |
| 400 | `Behavior N: Invalid operator` | Use `less-than`, `greater-than`, `in-cidr-set`, `not-in-cidr-set`, or `ml-detect` |
| 400 | `Behavior N: 'threshold' required` | Include threshold for `less-than` / `greater-than` |
| 400 | `Behavior N: 'threshold' must be a number` | Provide a numeric threshold |
| 400 | `Behavior N: 'cidrSet' required for 'X' operator` | Include cidrSet for CIDR operators |
| 400 | `Behavior N: 'cidrSet' must be a list` | Provide cidrSet as a JSON array |
| 400 | `Behavior N: 'X' operator is only valid for 'source_ip' metric` | CIDR operators only work with `source_ip` |
| 400 | `Behavior N: 'ml-detect' operator not valid for 'source_ip' metric` | Use ml-detect only with numeric metrics |
| 400 | `Behavior N: 'confidenceLevel' required for 'ml-detect' operator` | Include confidenceLevel (`LOW`, `MEDIUM`, or `HIGH`) |
| 400 | `Behavior N: confidenceLevel must be one of ['LOW', 'MEDIUM', 'HIGH']` | Use a valid confidence level |
| 400 | `Behavior N: 'threshold' not allowed for 'ml-detect' operator` | Remove threshold field when using ml-detect |
| 400 | `'targetArn' required` | Include targetArn in request body |
| 400 | `Invalid targetArn` | Use a valid thing, thinggroup, all/things, all/registered-things, or all/unregistered-things ARN |
| 403 | `Forbidden` | Check IAM permissions and SigV4 signing |
| 404 | `Profile 'X' not found` | Verify profile exists |
| 404 | `Violation not found` | Verify deviceId and violationId |

---

## Rate Limits

| Endpoint | Limit |
|----------|-------|
| All endpoints | 10,000 requests/second (API Gateway default) |
| DynamoDB operations | Provisioned capacity with auto-scaling |

---

## Examples

See the [`examples/`](../examples/) directory for complete working examples:

- `01_basic_profile.py` — Create and manage security profiles
- `02_message_rate_monitoring.py` — Monitor device message rates
- `03_bandwidth_monitoring.py` — Track data transfer volumes
- `04_received_messages_monitoring.py` — Track messages received by devices
- `05_connection_monitoring.py` — Monitor connection patterns
- `06_auth_failure_detection.py` — Detect authentication anomalies
- `07_ip_allowlist.py` — Enforce IP-based access control
- `08_ml_anomaly_detection.py` — ML-based anomaly detection
- `09_device_groups.py` — Group-level monitoring
- `10_violation_management.py` — Handle and acknowledge violations