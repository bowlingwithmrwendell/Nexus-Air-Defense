# Killette Industries — Nexus Air Defense: Technical Architecture Blueprint

## 1. System Overview & Deployment Topology

- **Classification & Environment**: Air-gapped, geo-distributed private cloud network completely segregated from the public internet.
- **Regional Edge Nodes**: Hardened edge compute clusters deployed at radar/sensor sites and regional control centers. Each edge node processes raw sensor telemetry locally to achieve sub-50ms fault isolation and intrusion neutralization before forwarding encrypted summaries to central aggregation nodes.
- **Central Aggregation & Command Core**: Multi-region active-active private cloud core providing global airspace visibility, cross-sensor correlation, and persistent operator command interfaces.
- **Operating Modes**: Every edge and core runs in exactly one mode, set by signed configuration and audited when changed. **Operational** mode processes live sensor feeds; any report marked simulated (ASTERIX SIM flag) is refused, counted and raised as a Caution, and never reaches a track. **Training** mode processes simulated feeds only; every track and console is marked TRAINING, and nothing from a training node enters the operational picture. A node never mixes the two.
- **Source Control & CI/CD**: All source code, infrastructure-as-code (IaC), and configuration manifests are hosted in a **private GitHub repository** with strict branch protection, signed commits, and offline artifact mirroring for air-gapped deployment.

### Design Principle: Strict Access by Default

Nexus Air Defense ships with the strictest access rules. Logins are never cached, and any session the system cannot verify loses control access immediately. Losing control never stops tracking: radar processing and the track display keep running in view-only mode. Any relaxation of these rules happens only at a customer's written request, through formal change control, and is documented, risk-assessed and approved before it takes effect.

1. **No cached logins.** No login is ever accepted from cached or stored credentials.
2. **Fail closed.** If a login or session can't be verified against the core, it gets no control access.
3. **Seeing never stops.** Tracking and the track display never depend on a login.
4. **Control needs two people on-site.** While an edge site is cut off, control actions require the operator's hardware card plus a co-sign from an on-site supervisor, valid 15 minutes at most.
5. **Everything is logged.** Every login, co-sign and control action is written to the permanent security log.
6. **Changes by customer request only.** Loosening any of the rules above requires a written customer request, a risk assessment and approval through change control.

## 2. Functional Requirements

### 2.1 Telemetry Ingestion & Edge Processing

- **FR-1.1 Multi-Sensor Ingestion**: Ingest radar tracks, ADS-B/IFF transponders, RF spectrum monitors, and environmental telemetry via deterministic low-latency message buses. First live feeds: radar (ASTERIX CAT048) and ADS-B (ASTERIX CAT021) from sensors on the site network; each sensor is bound to its network source, and reports from any other source are refused and counted. IFF, RF and environmental feeds follow.
- **FR-1.2 Local Edge Filtering & Correlation**: Deduplicate tracks, apply Kalman filtering for trajectory smoothing, and detect anomalies locally at the edge node within ≤ 50 ms.
- **FR-1.3 Encrypted Backhaul**: Transmit compressed, AES-256-GCM encrypted telemetry payloads over dedicated private fiber/microwave links using mutual TLS (mTLS) with hardware-backed certificates (HSM/TPM).
- **FR-1.4 Aeronautical Reference Data**: Maintain an air-gapped register of every US aerodrome in the FAA NASR publication, keyed by FAA location identifier, with ICAO code as a second key and IATA code kept as a display label only. Load it through a signed, two-person import each 28-day cycle; the core and every edge refuse any unsigned, altered or older bundle. Each edge keeps its last good copy while isolated. When the current cycle expires without a new import, the last data stays in use and consoles raise a Caution "Aeronautical data out of date". Used by FR-2.1 (protected zones) and FR-4.1 (map layer and labels).

### 2.2 Predictive Analytics & Threat Assessment

- **FR-2.1 Trajectory Prediction**: Execute ML inference models at edge and core tiers to forecast target flight paths 30–300 seconds ahead and flag airspace incursion vectors.
- **FR-2.2 System Health Forecasting**: Continuously analyze node CPU, memory, thermal, and link-latency metrics to predict hardware or network degradation prior to failure.

### 2.3 Zero-Trust Identity, Access Control & Auditing

- **FR-3.1 Integrated Directory & IAM**: Centralized air-gapped directory service (LDAP/OIDC) enforcing strict Role-Based Access Control (RBAC) and Attribute-Based Access Control (ABAC) across operators, engineers, and automated services.
- **FR-3.2 Continuous Verification**: Every user session, API call, and inter-node RPC requires short-lived cryptographic tokens (≤ 15 min TTL) validated against device posture and hardware attestation.
- **FR-3.3 Intrusion Detection & Automated Lockdown**: Unauthorized access attempts, anomalous privilege escalations, or tampered binaries immediately trigger automated node/session quarantine, write immutable WORM (Write-Once-Read-Many) security logs, and raise Priority-1 alarms on operator consoles. Security log records are kept for 3 years at the core; an edge keeps its records for at least 72 hours and until the core confirms it has them.

### 2.4 Operator Dashboards & Air Traffic / Tactical UI

- **FR-4.1 Persistent Situational Awareness**: High-contrast, low-glare dark-mode tactical displays engineered for Air Traffic Control (ATC) and defense operations, updating track positions at ≥ 10 Hz.
- **FR-4.2 Tiered Alerting & Ergonomics**: Standardized visual and auditory alert hierarchy (Advisory, Caution, Warning/Critical) with single-action acknowledgment and declutter filters to prevent operator cognitive overload.

## 3. Core Data Schemas

### 3.1 Airspace Track Telemetry Schema (telemetry.track.v3)

```json
{
  "schema_version": "3.0.0",
  "event_id": "uuid-v7",
  "timestamp_utc": "2026-11-14T12:30:00.123456Z",
  "edge_node_id": "string (e.g., EDGE-US-SW-04)",
  "track_id": "string (unique correlated track identifier)",
  "classification": "enum [FRIENDLY, NEUTRAL, UNKNOWN, HOSTILE]",
  "iff": {
    "mode1": "string (2-digit octal) or null",
    "mode2": "string (4-digit octal) or null",
    "mode3a": "string (4-digit octal) or null",
    "mode_c_fl": "int16 (flight level) or null",
    "mode_s_address": "string (6 hex digits) or null",
    "mode4": "enum [NO_MODE4, POSSIBLY_FRIENDLY, PROBABLY_FRIENDLY, FRIENDLY] or null (the interrogator's result only)",
    "mode5": "{interrogated, authenticated_id_reply, authenticated_data_reply}: booleans, or null (summary only)"
  },
  "kinematics": {
    "latitude_deg": "float64",
    "longitude_deg": "float64",
    "altitude_baro_ft": "float32 or null when no pressure altitude has been received",
    "altitude_geo_ft": "float32 or null when no GPS (geometric) height has been received",
    "ground_speed_kts": "float32",
    "heading_deg": "float32",
    "vertical_rate_fpm": "float32"
  },
  "sensor_fusion": {
    "source_count": "uint8",
    "confidence_score": "float32 (0.0 - 1.0)",
    "covariance_matrix_3x3": ["float32"]
  },
  "signature_hmac": "string (SHA-384 payload signature)"
}
```

A null value means the sensors have not reported it; the system never fills it with an estimate or a default. Version 2 replaces version 1 (Product Owner, 2026-11-25).

Version 3 (FD-1, #468; SP-5 Q1) replaces `iff_squawk` with the `iff` block; the Mode 3/A code moves to `iff.mode3a`. A null `iff` field means that item was not received; it is never filled with a default (no `0000`). IFF is evidence only: it never sets `classification` (SP-5 Q2). NAD never interrogates, never holds an IFF key, and never decodes a Mode 5 PIN, national origin or mission code (Q3). Version 3 replaces version 2. Readers accept both during the change, and writers send v3.

### 3.2 Node Health & Telemetry Schema (system.health.v2)

```json
{
  "schema_version": "2.0.0",
  "timestamp_utc": "2026-11-14T12:30:00.000Z",
  "node_id": "string",
  "region": "string",
  "status": "enum [HEALTHY, DEGRADED, ISOLATED, FAILOVER_ACTIVE]",
  "metrics": {
    "cpu_utilization_pct": "float32",
    "memory_utilization_pct": "float32",
    "thermal_c": "float32 (hottest sensor, °C) or null when the node has no thermal sensor",
    "packet_loss_pct": "float32",
    "backhaul_latency_ms": "float32 or null while the backhaul is down",
    "hsm_attestation_valid": "boolean"
  },
  "predicted_failure_probability_1h": "float32 (0.0 - 1.0) or null until the FR-2.2 predictor runs"
}
```

A null value means it was not measured or not predicted; the node never fills it with an estimate or a default. Version 2 replaces version 1 for periodic health reports (Product Owner, 2026-11-26).

### 3.3 Security & Zero-Trust Audit Event Schema (security.audit.v1)

```json
{
  "schema_version": "1.0.0",
  "audit_id": "uuid-v7",
  "timestamp_utc": "2026-11-14T12:30:00.000Z",
  "actor": {
    "principal_id": "string",
    "role": "string",
    "device_fingerprint": "string",
    "source_ip": "string"
  },
  "action": "string (e.g., TRACK_OVERRIDE, CONFIG_PUSH, AUTH_CHALLENGE)",
  "resource": "string",
  "decision": "enum [ALLOW, DENY, QUARANTINE]",
  "threat_indicators": ["string"],
  "automated_response_taken": "string"
}
```

### 3.4 System Scalability

Concurrent track capacity is not fixed and scales dynamically based on available edge and core hardware resources, designed to support a baseline threshold of 5,500 US standard concurrent tracks (the FAA's count of aircraft at peak operational times) and a maximum of 7,500 concurrent tracks system-wide, with up to 750 tracks per edge node and edge processing still within 50 ms per update.

## 4. Failover, High Availability & Resilience Protocols

### 4.1 Edge Node Autonomous Islanding (Link-Loss Protocol)

- **Trigger**: Backhaul packet loss > 5% for 500 ms, backhaul latency > 250 ms for 1 s, complete WAN severance to Central Core, or the link monitor itself reporting nothing for more than 50 ms.
- **Action**: Edge node automatically transitions to ISOLATED autonomous mode within ≤ 100 ms. Local radar tracking, Kalman filtering, and local console displays continue uninterrupted in view-only mode; no cached credentials are used. All sessions drop to read-only on islanding, and control actions require the on-site hardware card plus supervisor co-sign (see Design Principle: Strict Access by Default). Telemetry is buffered in an encrypted local ring buffer (72-hour capacity) and reconciled via chronological replay once backhaul is restored.
- On reconnect, the edge applies the core's revocation list before replaying telemetry or accepting any non-local session. Backhaul latency between 100 and 250 ms for 1 s or more marks the edge DEGRADED with a Caution alert, without islanding. An isolated edge rejoins only after latency stays at or below 100 ms for 10 s.
- An edge isolated by a severed link or packet loss above 5 % rejoins once the link has been healthy (connected, loss ≤ 5 %) for 200 ms without a break (any bad reading restarts the 200 ms); the revocation list is applied first and sessions stay read-only until the operator signs in again.

### 4.2 Regional Edge Cluster N+1 Failover

- **Trigger**: Missed heartbeats (3 consecutive misses at 50 ms intervals) or HSM attestation failure on a primary edge compute host.
- **Action**: Standby edge node assumes virtual IP (VIP) and sensor ingestion streams within ≤ 150 ms via deterministic state replication. Compromised or failed host is electrically/logically fenced via out-of-band BMC/IPMI.

### 4.3 Multi-Region Command Core Failover

- **Trigger**: Regional core degradation, site outage, or predicted critical failure score > 0.85 from predictive analytics, sustained for 3 consecutive evaluations spanning at least 30 s and corroborated by an independent health signal (DEGRADED status or a metric past its alarm threshold). A failure score alone never triggers failover: an uncorroborated score raises a Caution alert with a single-action "Fail over now" control for the operator. A regional core is **degraded** when it has lost one of its three consensus nodes for more than 5 s, or its write-commit latency exceeds 50 ms for 10 s.
- **Action**: Global traffic managers shift active operator sessions and edge backhaul tunnels to the secondary regional core (RTO ≤ 5 seconds, RPO = 0 via synchronous Raft consensus across core state stores).

### 4.4 Security Breach Containment Protocol

- **Trigger**: Invalid mTLS certificate, failed continuous zero-trust verification, or unauthorized binary execution.
- **Action**: Immediate revocation of short-lived tokens, network micro-segmentation isolating the offending host/port, snapshot of volatile memory for forensics, and Priority-1 alert dispatch to Security Operations and ATC Shift Supervisors.

### 4.5 Dual Edge Node Loss (Neighbor Re-homing)

- **Trigger**: Both the primary and standby edge nodes at a site are lost.
- **Action**: The site's sensors re-home to their designated neighbor edge site over a secondary feed path within ≤ 2 seconds, subject to the neighbor's capacity under Section 3.4. If no neighbor can take the feeds in time, the core marks the affected airspace sector NO COVERAGE on every console within ≤ 1 second, raises a Warning/Critical alert, and shows that site's last-known tracks as stale rather than live. Both outcomes are logged, and the Priority-1 alert to Security Operations and ATC Shift Supervisors still applies.
