# 🏦 BourseShield — Network Anomaly Detection for a Stock Exchange

[![CI](https://github.com/taiebdabbech-ops/BourseShield/actions/workflows/ci.yml/badge.svg)](https://github.com/taiebdabbech-ops/BourseShield/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Code style](https://img.shields.io/badge/code%20style-ruff-black)

BourseShield pairs a **secured Cisco network** that models a stock exchange with a
**machine-learning detection engine** that reads the network's Syslog and raises
explained, prioritised security alerts.

![Dashboard](docs/img/overview.png)

---

## Contents

1. [Overview](#-overview)
2. [Network architecture](#-network-architecture)
3. [Detection pipeline](#-detection-pipeline)
4. [Results](#-results)
5. [Getting started](#-getting-started)
6. [Command-line usage](#-command-line-usage)
7. [Project structure](#-project-structure)
8. [Limitations and roadmap](#-limitations-and-roadmap)

## 📌 Overview

| Layer | What it does | Technologies |
|-------|--------------|--------------|
| **1 — Network infrastructure** | Secured exchange network: firewall, dynamic routing, VLAN segmentation, SSH, ACLs, Port-Security, AAA and centralised Syslog | Cisco Packet Tracer, IOS, ASA 5505 |
| **2 — AI detection engine** | Parses the Syslog, builds behavioural features, scores them with an unsupervised model, names the attack and maps it to MITRE ATT&CK | Python, pandas, scikit-learn, Streamlit, Plotly |

## 🏗️ Network architecture

The lab is in [`network/BOURSE_DE_TIBO.pkt`](network/BOURSE_DE_TIBO.pkt). See
[`docs/architecture.md`](docs/architecture.md) for the topology diagram and the data flow.

| Zone | VLAN | Subnet | Security |
|------|------|--------|----------|
| Trading | 10 | 192.168.10.0/24 | Port-Security + ACL |
| Administration | 20 | 192.168.20.0/24 | SSH only |
| Servers | 30 | 192.168.30.0/24 | Strict ACL |
| Management | 99 | 192.168.99.0/24 | Native VLAN |
| DMZ | 100 | 192.168.100.0/24 | ASA firewall |

| Mechanism | Description |
|-----------|-------------|
| Firewall ASA 5505 | inside / outside / DMZ zones, NAT/PAT |
| OSPF | Dynamic routing R1-EDGE ↔ R2-INTERNE ↔ SW-CORE |
| SSH v2 | Encrypted administration, Telnet disabled |
| Extended ACLs | Inter-VLAN traffic filtering with `log` |
| Port-Security | Sticky MAC addresses, `shutdown` on violation |
| AAA / RADIUS | Centralised authentication |
| Syslog | Every device logs to SRV-SYSLOG |

## 🤖 Detection pipeline

```
 Syslog file ─► parser ─► features ─► model ─────────► alerts ─► CLI / dashboard
               (Cisco     (entity ×   (Isolation        (signatures,
               IOS+ASA)    1-minute    Forest +          severity,
                           window)     baseline          MITRE ATT&CK)
                                       profile)
```

| Step | Module | Role |
|------|--------|------|
| 1 | [`parser.py`](src/bourseshield/parser.py) | Reads Cisco IOS / ASA Syslog lines (ISO or RFC 3164 timestamps, optional `<PRI>` and sequence numbers) into a typed DataFrame: ACL hits, logins, Port-Security, config changes, link flaps, ASA connections. Lines it cannot parse are kept, not dropped. |
| 2 | [`features.py`](src/bourseshield/features.py) | Groups events by **entity** (source IP, or the reporting device) and **1-minute window**, then computes 15 features: events, denies, deny ratio, failed and successful logins, Port-Security events, ICMP, distinct destinations and ports, Trading→Admin/Servers denies, config changes, severity ≤ 3, external source. |
| 3 | [`model.py`](src/bourseshield/model.py) | Unsupervised novelty detection trained on **normal traffic only**. An **Isolation Forest** catches unusual feature combinations. A **baseline profile** flags any feature that goes beyond its normal maximum, because an Isolation Forest never splits on a feature that is constant in training, such as failed logins. |
| 4 | [`alerts.py`](src/bourseshield/alerts.py) | Signatures name the attack, set its severity and map it to MITRE ATT&CK. An alert is raised when the model flags a window **or** a HIGH/CRITICAL signature matches. |
| 5 | [`dashboard.py`](src/bourseshield/dashboard.py) | Streamlit SOC console: KPIs, timeline, alerts, evidence lines for each alert, log explorer, evaluation. |

### Detected attacks

| Attack | Signal in the logs | Severity | MITRE ATT&CK |
|--------|--------------------|----------|--------------|
| Port-Security violation | Unknown MAC on a Trading port → `PSECURE_VIOLATION`, err-disable | CRITICAL | T1200 Hardware Additions |
| SSH brute force | ≥ 5 `LOGIN_FAILED` from one source in one minute | HIGH | T1110 Brute Force |
| ICMP network scan | Echo requests to ≥ 10 distinct hosts | HIGH | T1018 Remote System Discovery |
| ACL violation flood | ≥ 30 ACL denies in one minute | HIGH | T1046 Network Service Discovery |
| Unauthorized inter-VLAN access | ≥ 3 denied flows Trading → Admin/Servers | MEDIUM | T1021 Remote Services |
| Unknown anomaly | Flagged by the model, no signature matches | from the score | — |

## 📊 Results

### On real traffic (CSE-CIC-IDS2018)

The detector was evaluated on **real, labelled traffic** from
[CSE-CIC-IDS2018](experiments/cic_ids2018/README.md), the successor of CIC-IDS2017 by
the Canadian Institute for Cybersecurity. The test covers 3.7 million flows over 4 days
and 7 attack types, evaluated **leave-one-day-out**: for each day, the model is trained
on the benign traffic of the other 3 days only. The flows carry no source IP, so the
entity is the targeted service (destination port) × 1 minute.

**Overall, 4 days, 16,835 windows of which 1,674 contain an attack:**

| Metric | One global baseline | **One baseline per service** |
|--------|---------------------|------------------------------|
| Precision | 54.5 % | **71.3 %** |
| Recall (attack windows) | 1.4 % | **38.1 %** |
| F1-score | 0.03 | **0.50** |
| False-positive rate | 0.13 % | **1.69 %** |
| Attack flows in a flagged window | — | **90.4 %** |

**By attack:**

| Attack | Window recall | False-positive rate of the day | Verdict |
|--------|---------------|--------------------------------|---------|
| FTP + SSH brute force | 100 % | 0.21 % | ✅ detected |
| Botnet (Ares) | 90 % | 0.14 % | ✅ detected |
| DoS GoldenEye | 74 % | 0.29 % | 🟡 partly detected |
| DoS Slowloris | 2 % | (same day) | ❌ missed: low and slow |
| Infiltration | 8 % | 6.13 % | ❌ missed, noisy day |

What this shows:

- **Volume-based attacks are caught**: brute force, botnet and HTTP DoS floods.
- **Low-and-slow attacks are missed**: Slowloris keeps a few connections open and barely
  changes per-minute volumes. Connection-state features would be needed.
- **One global baseline does not work on real traffic**: 2,000 flows a minute is normal for
  DNS and an attack on SSH. Baselines per service (`PerEntityDetector`) raise the F1-score
  from 0.03 to 0.50.
- The overall recall (38 %) is pulled down by the infiltration day, which holds 62 % of the
  attack windows and whose labels are known to be noisy.

Details, method and limits: [`experiments/cic_ids2018`](experiments/cic_ids2018/README.md).

### Functional test on simulated Syslog

Packet Tracer only exports a few logs, so the Cisco Syslog chain (parser → alerts →
dashboard) is tested end to end on logs generated by
[`simulator.py`](src/bourseshield/simulator.py) on the same topology: 15 injected
incidents in a 4-hour session. Every incident raises an alert and 4 of 5,944 normal
windows are false positives. Because the attacks are simulated, these figures only prove
that the chain works. **They are not a measure of real-world performance**: the results
on real traffic above are.

## 🚀 Getting started

Requirements: Python ≥ 3.10.

```bash
git clone https://github.com/taiebdabbech-ops/BourseShield.git
```

```bash
cd BourseShield
```

```bash
python -m venv .venv && source .venv/bin/activate
```

```bash
pip install -e ".[dashboard,dev]"
```

```bash
make all          # simulate data, train, evaluate, run the tests
```

```bash
make dashboard    # open http://localhost:8501
```

Without `make`, run `bourseshield simulate`, `bourseshield train`, `bourseshield evaluate`
and `streamlit run src/bourseshield/dashboard.py`. Sample logs are already in `data/`. If no
trained model exists, the dashboard trains one on first launch.

### Docker

```bash
docker build -t bourseshield .
```

```bash
docker run --rm -p 8501:8501 bourseshield
```

## 💻 Command-line usage

```text
bourseshield simulate  [--out-dir data] [--minutes 240] [--per-type 3] [--seed 7]
bourseshield train     [--logs data/logs_normal.txt] [--model models/anomaly_model.pkl]
bourseshield detect    --logs FILE [--output alerts.csv|alerts.json] [--fail-on-alert]
bourseshield evaluate  [--logs data/logs_attacks.txt] [--labels FILE] [--output metrics.json]
```

Example:

```text
$ bourseshield detect --logs data/logs_attacks.txt --limit 5
Parsed 11217 log lines -> 5967 windows -> 27 alerts {'HIGH': 17, 'LOW': 4, 'CRITICAL': 3, 'MEDIUM': 3}

    window_start severity                   title            entity  anomaly_score  profile_score detected_by
2026-12-15 10:00 CRITICAL Port-Security violation device:SW-TRADING        -0.1671            2.0    ml+rules
2026-12-15 10:15 CRITICAL Port-Security violation device:SW-TRADING        -0.1671            2.0    ml+rules
2026-12-15 11:15 CRITICAL Port-Security violation device:SW-TRADING        -0.1671            2.0    ml+rules
2026-12-15 12:05     HIGH       ICMP network scan     192.168.10.15         0.0212           32.0    ml+rules
2026-12-15 12:36     HIGH       ICMP network scan     192.168.10.29         0.0190           75.0    ml+rules
... 22 more (use --output to export all of them)
```

`--fail-on-alert` makes the command exit with code 1 when it raises an alert, so it can
run in a cron job or a CI pipeline. To analyse a real export from the Packet Tracer
SRV-SYSLOG server, pass it to `--logs`. The parser accepts the usual Cisco formats.

## 📁 Project structure

```
BourseShield/
├── network/BOURSE_DE_TIBO.pkt     # Cisco Packet Tracer lab
├── src/bourseshield/
│   ├── topology.py                # zones, VLANs, devices, servers
│   ├── parser.py                  # Syslog → structured events
│   ├── features.py                # events → (entity, window) features
│   ├── model.py                   # Isolation Forest + baseline profile, per-entity variant
│   ├── alerts.py                  # signatures, severity, MITRE ATT&CK
│   ├── pipeline.py                # end-to-end detection and evaluation
│   ├── simulator.py               # labelled synthetic Syslog generator
│   ├── flows.py                   # adapter for CICFlowMeter datasets (real traffic)
│   ├── cli.py                     # `bourseshield` command
│   └── dashboard.py               # Streamlit SOC dashboard
├── data/                          # sample logs, ground truth, feature dataset
├── experiments/cic_ids2018/       # validation on real traffic (CSE-CIC-IDS2018)
├── tests/                         # pytest suite (parser → CLI → dashboard)
├── docs/                          # architecture notes and screenshots
├── .github/workflows/ci.yml       # lint + tests on Python 3.10–3.13
├── Dockerfile · Makefile · pyproject.toml · requirements.txt
└── LICENSE
```

## 🧭 Limitations and roadmap

- The Syslog pipeline is trained and evaluated on simulated traffic. The method was
  validated on real flows (CSE-CIC-IDS2018), but not yet on real Cisco Syslog.
- Low-and-slow attacks (Slowloris) escape per-minute volume features: connection-state
  features are needed.
- The windows are 1 minute long, so an attack slower than about 5 attempts per minute
  stays under the signature thresholds. Sliding windows over several time scales would
  close this gap.
- Detection runs in batch on a file. Streaming from a UDP/514 Syslog listener is the
  natural extension.
- Alerts could be sent to email, Slack or a SIEM (Wazuh / ELK).

## 🛠️ Tech stack

**Network**: Cisco IOS · ASA 5505 · OSPF · 802.1Q · Packet Tracer
**Security**: SSH v2 · ACL · Port-Security · NAT/PAT · AAA/RADIUS · Syslog
**AI/ML**: Python · pandas · NumPy · scikit-learn (Isolation Forest)
**Visualisation**: Streamlit · Plotly
**Quality**: pytest · ruff · GitHub Actions · Docker

## 👤 Author

**Taieb Dabbech**, ICT Engineering Student at SUP'COM Tunis
📧 taiebdabbech@gmail.com · 🔗 [LinkedIn](https://linkedin.com/in/taieb-dabbech) · 🐙 [GitHub](https://github.com/taiebdabbech-ops)

## 📄 License

[MIT](LICENSE). You may use and adapt this project with attribution.
