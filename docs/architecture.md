# Architecture

## Network topology

```mermaid
flowchart LR
    INTERNET((Internet)) --- ASA[ASA-FW<br/>ASA 5505<br/>NAT/PAT]
    ASA --- DMZ[DMZ · VLAN 100<br/>DMZ-WEB · DMZ-API]
    ASA --- R1[R1-EDGE]
    R1 <-->|OSPF| R2[R2-INTERNE]
    R2 <-->|OSPF| CORE[SW-CORE<br/>L3 switch · inter-VLAN ACL]
    CORE --- TRD[SW-TRADING<br/>VLAN 10 · Port-Security]
    CORE --- ADM[SW-ADMIN<br/>VLAN 20 · SSH only]
    CORE --- SRV[SW-SERVERS<br/>VLAN 30]
    SRV --- ENGINE[SRV-TRADING-ENGINE]
    SRV --- AAA[SRV-AAA-RADIUS]
    SRV --- SYSLOG[(SRV-SYSLOG)]
    ASA -. syslog .-> SYSLOG
    R1 -. syslog .-> SYSLOG
    R2 -. syslog .-> SYSLOG
    CORE -. syslog .-> SYSLOG
    TRD -. syslog .-> SYSLOG
```

Management interfaces sit in VLAN 99 (192.168.99.0/24). The addresses used by the
detector are listed in [`src/bourseshield/topology.py`](../src/bourseshield/topology.py).

## Data flow

```mermaid
flowchart LR
    A[Syslog file] --> B[parser<br/>typed events]
    B --> C[features<br/>entity × 1 min]
    C --> D1[Isolation Forest<br/>unusual combinations]
    C --> D2[Baseline profile<br/>beyond normal max]
    D1 --> E{anomaly?}
    D2 --> E
    C --> F[Signatures<br/>attack type · severity · MITRE]
    E --> G[Alerts]
    F --> G
    G --> H[CLI · CSV/JSON]
    G --> I[Streamlit dashboard]
```

## Design choices

- **Novelty detection on normal traffic only.** Labelled attacks are rare in practice,
  so the model learns what normal traffic looks like and does not need attack examples.
  The labels serve only for evaluation.
- **Entity × window.** Attribution by source IP makes the alert actionable: it points
  to the host to isolate. Events that carry no source IP, such as Port-Security or link
  flaps, are attributed to the reporting switch.
- **Two complementary detectors.** An Isolation Forest only splits on features that vary
  in its training sample. Behaviours that never occur in normal traffic, such as failed
  logins or Port-Security violations, are therefore invisible to it. The baseline profile
  flags any feature above its normal maximum (margin: 1 standard deviation, at least 1)
  and covers that blind spot.
- **Calibrated threshold.** The forest threshold is the 99.9th percentile of the
  training scores. No contamination rate is guessed.
- **Explainability.** Each alert carries the description of the signature that matched,
  a MITRE ATT&CK technique and its two scores. The dashboard shows the raw log lines
  behind each alert.
