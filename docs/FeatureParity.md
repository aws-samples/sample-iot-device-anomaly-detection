# IoT Device Anomaly Detection vs. AWS IoT Device Defender Detect

## Feature Comparison

---

## Feature Parity

Features fully implemented in IoT Device Anomaly Detection with equivalent or improved functionality.

### Security Profile Management

| Feature | Device Defender Detect | IoT Device Anomaly Detection | Notes |
|---|---|---|---|
| Create / update / delete profiles | ✓ | ✓ | |
| Behavior definitions with named rules | ✓ | ✓ | |
| Attach profiles to Thing Groups | ✓ | ✓ | |
| Attach profiles to individual Things | ✓ | ✓ | |
| `all/things` catch-all target | ✓ | ✓ | |
| `all/registered-things` target | ✓ | ✓ | |
| `all/unregistered-things` target | ✓ | ✓ | |
| Profile resolution priority (device > group > registration > all) | ✓ | ✓ | |

### Detection Capabilities

| Feature | Device Defender Detect | IoT Device Anomaly Detection | Notes |
|---|---|---|---|
| Rule-based threshold detection | ✓ | ✓ | |
| ML-based anomaly detection | ✓ | ✓ | Lite uses per-metric RCF models (`feature_dim=1`) vs Detect's multi-feature approach |
| Automatic ML training | ✓ | ✓ | 10K+ data points, 7+ days |
| Automatic ML retraining | ✓ | ✓ | Weekly |
| ML confidence levels (LOW/MEDIUM/HIGH) | ✓ | ✓ | |
| Mixed rule + ML behaviors in one profile | ✓ | ✓ | |

### Behavior Operators

| Operator | Device Defender Detect | IoT Device Anomaly Detection | Notes |
|---|---|---|---|
| `greater-than` | ✓ | ✓ | |
| `less-than` | ✓ | ✓ | |
| `in-cidr-set` | ✓ | ✓ | IPv4 + IPv6 |
| `not-in-cidr-set` | ✓ | ✓ | IPv4 + IPv6 |

### Cloud-Side Metrics

All top customer cloud-side metrics are covered:

| Metric | Device Defender Detect | IoT Device Anomaly Detection | Customer Adoption |
|---|---|---|---|
| Connection attempts | ✓ | ✓ (`connection_attempts`) | 100% |
| Authorization failures | ✓ | ✓ (`auth_failures`) | 70% |
| Messages sent | ✓ | ✓ (`messages_sent`) | 70% |
| Disconnects | ✓ | ✓ (`disconnects`) | 50% |
| Messages received | ✓ | ✓ (`messages_received`) | 50% |
| Message byte size | ✓ | ✓ (`max_message_size`, `min_message_size`) | 40% |
| Disconnect duration | ✓ | ✓ (`disconnect_duration`) | — |
| Source IP address | ✓ | ✓ (`source_ip` via CIDR operators) | — |
| Bytes sent / received | ✓ | ✓ (`bytes_sent`, `bytes_received`) | — |

### Violation Management

| Feature | Device Defender Detect | IoT Device Anomaly Detection | Notes |
|---|---|---|---|
| Active violation tracking | ✓ | ✓ | |
| Violation acknowledgment | ✓ | ✓ | |
| Query violations by device | ✓ | ✓ | |
| Query violations by Thing Group | ✓ | ✓ | |
| Query violations by status | ✓ | ✓ | GSI on status + createdAt |

### Alerting & Observability

| Feature | Device Defender Detect | IoT Device Anomaly Detection | Notes |
|---|---|---|---|
| SNS violation alerts | ✓ | ✓ | |
| CloudWatch metrics | ✓ | ✓ | `IoTDeviceAnomalyDetection/Violations` namespace |
| REST API | ✓ | ✓ | IAM authenticated |

---

## Improvements Over Device Defender Detect

Features where IoT Device Anomaly Detection provides enhanced capability.

| Capability | Device Defender Detect | IoT Device Anomaly Detection |
|---|---|---|
| **ML model granularity** | Single model per profile | Per-metric model per behavior — each behavior gets its own RCF endpoint, enabling isolated failures and metric-specific anomaly baselines |
| **Window configurability** | Fixed 5-minute evaluation periods | Configurable window size (default 5 min) and slide interval (default 1 min) |
| **Cost at scale** | Per-datapoint pricing (linear cost growth) | Fixed infrastructure + fixed ML endpoint cost (sublinear cost growth) — typically lower at large fleets |
| **Metrics aggregation** | Per-device CloudWatch metrics | Single Flink application — eliminates O(n) metric/alarm explosion |
| **Infrastructure ownership** | Managed, opaque | Full SAM template — customizable detection logic, metrics, and ML pipeline |
| **Basic Ingest support** | N/A | Send-side metrics for Basic Ingest fleets via an appended Lambda (existing rule) or a managed rule (fresh) — see CustomizationGuide §5 |
| **Deployment customization** | Fixed | Feature tiers, topic scoping, window type/slide, and scaling knobs as parameters; guided wizard + cost-scenario presets |

> **Basic Ingest note:** lifecycle, auth, and source-IP metrics work for Basic
> Ingest fleets unchanged. `messagesReceived` is **not** available for Basic
> Ingest (it is publish/send-only; reserved `$aws/rules/...` topics can't be
> subscribed).

---

## Missing Features

### Not Implemented — Device-Side Metrics

Device-side metrics require an agent running on the IoT device to collect operating system and network-level telemetry. IoT Device Anomaly Detection is **cloud-side only** — it observes device behavior from IoT Core without requiring any device-side software.

| Metric | Device Defender Detect | IoT Device Anomaly Detection | Description |
|---|---|---|---|
| Listening TCP ports | ✓ | ✗ | Open TCP ports on the device |
| Listening UDP ports | ✓ | ✗ | Open UDP ports on the device |
| TCP connections established | ✓ | ✗ | Active TCP connections count |
| Destination IP addresses | ✓ | ✗ | Remote IPs the device connects to |
| Packets in | ✓ | ✗ | Network packets received at OS level |
| Packets out | ✓ | ✗ | Network packets sent at OS level |
| Bytes in (device-side) | ✓ | ✗ | Network bytes received at OS level |
| Bytes out (device-side) | ✓ | ✗ | Network bytes sent at OS level |

**Impact**: Device-side metrics are used by customers to detect compromised devices (e.g., unexpected open ports, connections to unknown IPs). Implementing these would require a device-side agent or SDK that collects OS-level telemetry and publishes it to a reserved MQTT topic — a significant scope expansion beyond cloud-side monitoring.

### Not Implemented — Behavioral Operators

| Feature | Device Defender Detect | IoT Device Anomaly Detection | Notes |
|---|---|---|---|
| `greater-than-equals` | ✓ | ✗ | Trivial to add |
| `less-than-equals` | ✓ | ✗ | Trivial to add |
| `in-port-set` | ✓ | ✗ | Only applicable to device-side port metrics |
| `not-in-port-set` | ✓ | ✗ | Only applicable to device-side port metrics |
| `statistical-threshold` | ✓ | ✗ | Percentile/mean/stddev-based thresholds — partially replaced by `ml-detect` |

### Not Implemented — Violation & Alert Management

| Feature | Device Defender Detect | IoT Device Anomaly Detection | Notes |
|---|---|---|---|
| Violation suppression | ✓ | ✗ | Suppress specific violations for maintenance windows or known exceptions |
| Alert suppression | ✓ | ✗ | Suppress SNS alerts without suppressing violation records |
| Managed mitigation actions | ✓ | Partial | Detect offers built-in actions (quarantine to Thing Group, replace certificate, enable IoT logging, publish to topic). Lite provides SNS → customers wire their own Lambda for remediation |

### Not Implemented — Custom & Advanced Features

| Feature | Device Defender Detect | IoT Device Anomaly Detection | Notes |
|---|---|---|---|
| Custom metrics | ✓ | ✗ | Device-published custom metric values via reserved MQTT topic (`$aws/things/{thingName}/defender/metrics`) |
| Console UI | ✓ | ✗ | Detect has AWS Console integration; Lite is API-only |
| Per-profile CloudWatch dimensions | ✓ | ✗ | Detect emits metrics per security profile; Lite emits global aggregate metrics |
| Integration with Device Defender Audit | ✓ | ✗ | Audit is a separate service; no integration in Lite |

---

## Summary

| Category | Parity | Missing | Notes |
|---|---|---|---|
| **Security profile management** | ✅ Full | — | All targeting types supported |
| **Cloud-side metrics** | ✅ Full | — | All top customer metrics covered |
| **Rule-based detection** | ✅ Full | 2 trivial operators | `<=` and `>=` not yet added |
| **ML detection** | ✅ Full | — | Per-metric architecture is an improvement |
| **Violation management** | ✅ Full | Suppression | No maintenance window / suppression support |
| **Alerting** | ✅ Full | — | SNS + CloudWatch metrics |
| **Device-side metrics** | ❌ None | 8 metrics | Requires device-side agent — significant scope |
| **Mitigation actions** | ⚠️ Partial | Built-in actions | SNS-based; customers implement their own |
| **Custom metrics** | ❌ None | Custom metric ingestion | Requires reserved MQTT topic support |
| **Console UI** | ❌ None | UI | API-only; no AWS Console integration |

**Bottom line**: IoT Device Anomaly Detection achieves full feature parity on cloud-side behavioral monitoring — the primary use case for the majority of Device Defender Detect customers. The main gaps are device-side metrics (requires agent development), managed mitigation actions (partially covered via SNS), and console UI. For customers whose monitoring relies on cloud-side metrics (which covers 100% of the top customer metrics by adoption), Lite is a functionally complete replacement at significantly lower cost at scale.