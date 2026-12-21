# Validation on real traffic: CSE-CIC-IDS2018

The main pipeline is evaluated on simulated Syslog (see the project README). This
experiment checks whether the **method** (unsupervised baselines learned on normal
traffic only, entity × 1-minute windows) still holds on **real, labelled traffic**.

## Dataset

[CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html), by the Canadian
Institute for Cybersecurity (UNB) and the Communications Security Establishment. It is
the successor of CIC-IDS2017. Real traffic of a 450-machine network with scripted
attacks, published as CICFlowMeter flows on the AWS Open Data registry
(`s3://cse-cic-ids2018`, folder *Processed Traffic Data for ML Algorithms*).

| Day | Attacks | Flows |
|-----|---------|-------|
| 14/02/2018 | FTP brute force, SSH brute force | 1,048,575 |
| 15/02/2018 | DoS GoldenEye, DoS Slowloris | 1,048,575 |
| 28/02/2018 | Infiltration (inside scan and exfiltration) | 613,071 |
| 02/03/2018 | Botnet (Ares) | 1,048,575 |

## Method

- The flows carry no source IP, so the entity is the **targeted service**: one entity
  per common destination port (SSH, FTP, HTTP, DNS, RDP, SMB…) and `other` for the rest.
- 12 features per service and per minute: flow count, mean duration, packets and bytes
  in each direction, share of flows without reply, of short flows, with SYN, with RST,
  of UDP, and distinct ports. See [`flows.py`](../../src/bourseshield/flows.py).
- **Leave-one-day-out**: for each test day, the detector is trained on the *benign*
  windows of the other three days only, then scores every window of the test day.
  Labels are used only for this filtering and for scoring.
- Two configurations of the unchanged `AnomalyDetector`:
  - **v1, one global baseline**, as in the Syslog pipeline;
  - **v2, one baseline per service** (`PerEntityDetector`), with a global fallback for
    services seen in fewer than 50 training windows.

## Results (window level)

| Test day | Attack | v1 recall | **v2 recall** | **v2 precision** | **v2 false-positive rate** | v2 attack flows caught |
|----------|--------|-----------|---------------|------------------|----------------------------|------------------------|
| 14/02 | FTP + SSH brute force | 0 % | **100 %** | 96 % | 0.21 % | 100 % |
| 15/02 | DoS GoldenEye | 2 % (whole day) | 74 % | 56 % (whole day) | 0.29 % | 93 % |
| 15/02 | DoS Slowloris | | 2 % | | | 4 % |
| 28/02 | Infiltration | 2 % | 8 % | 26 % | 6.13 % | 11 % |
| 02/03 | Botnet | 1 % | **90 %** | 99 % | 0.14 % | 99.7 % |

Full numbers, including the Isolation Forest alone, are in [`results.json`](results.json).

## What we learn

1. **A global baseline fails on real traffic.** 2,000 flows a minute is routine for DNS
   and an attack on SSH. Compared with a single norm, the SSH brute force looks like
   ordinary DNS traffic and v1 catches almost nothing. In the simulated exchange all
   entities are workstations with similar behaviour, which is why the global baseline
   worked there. Moving to one baseline per service (contextual detection) takes the
   brute force from 0 % to 100 % recall and the botnet from 1 % to 90 %.
2. **The statistical profile does most of the work.** The Isolation Forest alone flags
   almost no attack window, even per service: the attacks push single features far
   beyond anything seen in normal traffic rather than creating unusual combinations.
3. **Volume-based features miss low-and-slow attacks.** Slowloris opens a few
   connections and keeps them open, so per-minute volumes barely change (2 % recall).
   Catching it needs connection-state features, such as the number of long half-open
   HTTP sessions.
4. **Infiltration is not detected (8 %), and that day is noisy.** Published analyses of
   CSE-CIC-IDS2018 report labelling errors, in particular for this attack. The 6 % false-positive
   rate also shows that the normal traffic of that day differs from the training days:
   a production deployment would need a rolling baseline.

## Limits

- Window labels: a window counts as an attack if it contains at least one attack flow.
- Without source IPs the detector says *which service* is attacked, not *by whom*.
- The design change from v1 to v2 was decided after inspecting the 14/02 data. The other
  days were not used for any choice, and every parameter keeps its default value.

## Reproduce

```bash
mkdir -p data/cic_ids2018 && cd data/cic_ids2018
for d in Wednesday-14-02-2018 Thursday-15-02-2018 Wednesday-28-02-2018 Friday-02-03-2018; do
  curl -o "$d.csv" "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/${d}_TrafficForML_CICFlowMeter.csv"
done
cd ../.. && python experiments/cic_ids2018/run.py --data-dir data/cic_ids2018
```

The download is about 1.3 GB; the run takes about 20 seconds once the features are cached.
