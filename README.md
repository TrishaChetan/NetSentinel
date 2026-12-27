# 🛰️ NetSentinel — Hybrid ML Network Intrusion Detection System

NetSentinel is a network IDS that turns raw packets into flows and detects attacks with **three cooperating layers**:
a supervised classifier for known attacks, an unsupervised anomaly detector for unknown ones, and stateful
window-based rules for attacks that only show up in aggregate. Alerts are mapped to **MITRE ATT&CK** and shown on a live dashboard.

![tests](https://github.com/TrishaChetan/NetSentinel/actions/workflows/tests.yml/badge.svg)

> Final-year cybersecurity project · Python · scikit-learn · Scapy · FastAPI

## Highlights

- **Packet → flow engine**: bidirectional 5-tuple flows with FIN/RST close, TIME_WAIT handling, idle/active timeouts, and 29 CIC-IDS2017-style features.
- **Layer 1 — Random Forest** multi-class classifier (6 attack families + benign).
- **Layer 2 — Isolation Forest** trained on benign traffic only, for zero-day / novel behaviour.
- **Layer 3 — Rule engine** (like Snort/Suricata thresholds): port scan, network sweep, SYN flood, SSH brute force, DNS tunnelling, and exfiltration to rare destinations.
- **Alert hygiene**: per-class evidence thresholds, de-duplication and cooldowns. With real benign traffic in training, 2.8% of real benign captures raise a false alert (see [Evaluation](#evaluation)).
- **Traffic summary**: `python -m netsentinel.cli summary capture.pcap` gives a one-screen overview — packets, bytes, rate, protocol mix, internal/external direction, top talkers and destinations, busiest ports and heaviest conversations — plus a warning on high SYN-only counts. No trained model needed; also included as `summary` in pcap analysis results.
- **Webhook alerts**: set `NETSENTINEL_WEBHOOK_URL` (Slack, Discord, Teams or any HTTP endpoint) and alerts at or above `NETSENTINEL_WEBHOOK_MIN_SEVERITY` (default `high`) are pushed as they happen — from the dashboard, pcap uploads and `live` capture. `POST /api/webhook/test` sends a sample alert to check the setup.
- **SIEM export**: download alerts as CSV or JSON Lines (with `@timestamp`, ready for Elastic, Splunk or Wazuh) from `GET /api/alerts/export?format=jsonl&min_severity=high&status=open`, or from the CLI with `analyze capture.pcap --export alerts.jsonl --min-severity high`.
- **Configurable HOME_NET**: tell NetSentinel which ranges are yours with `--home-net "10.0.0.0/8,100.64.0.0/10"` (or `NETSENTINEL_HOME_NET`), just like Snort/Suricata's `$HOME_NET`. Defaults to RFC 1918; IPv6 supported.
- **Suppressions**: silence known-good activity (the IT scanner, nightly backups, a pen-test laptop) without turning rules off. List entries in `suppressions.yml` — match on `attack`, `src`/`dst` (IP or CIDR) and `dport`, each with a `reason` and an optional `expires` date (see `suppressions.example.yml`). Applies to pcap analysis, the dashboard and `live` capture; suppressed alerts are counted (`GET /api/suppressions` shows hits per entry) rather than silently dropped. Use `--suppressions FILE` or `NETSENTINEL_SUPPRESSIONS` for another file.
- **Threat-intel blocklists (rule R7)**: point NetSentinel at IP/CIDR lists with `--intel FILE_OR_DIR` (repeatable), `NETSENTINEL_INTEL`, or by dropping files in `intel/`. Free feeds load as downloaded: abuse.ch Feodo Tracker CSV, Spamhaus DROP, FireHOL `.netset`/`.ipset`, or any list with an IP or CIDR first on each line. An internal host talking **to** a listed address is a high alert (malware calling home), traffic **from** one is medium (scanning, exploit attempts). Alerts name the list and its label, e.g. `traffic to 198.51.100.23 on blocklist feodo.csv — QakBot`. `GET /api/intel` shows what's loaded.
- **Inputs**: pcap/pcapng files, live interface sniffing, or the built-in traffic simulator.
- **Dashboard**: live KPIs, alert timeline, attack breakdown, triage workflow (open → investigating → resolved / false positive).

## Architecture

```mermaid
flowchart LR
    P1[Live interface<br/>Scapy sniff] --> FA
    P2[pcap file] --> FA
    P3[Traffic simulator] --> FA
    FA[Flow assembler<br/>5-tuple · timeouts · TIME_WAIT] --> FE[Feature extraction<br/>29 flow features]
    FE --> RF[Layer 1<br/>Random Forest<br/>known attacks]
    FE --> IF[Layer 2<br/>Isolation Forest<br/>benign profile]
    FA --> RE[Layer 3<br/>Rule engine<br/>sliding windows]
    RF --> AG[Alert manager<br/>evidence thresholds<br/>dedup · MITRE mapping]
    IF --> AG
    RE --> AG
    AG --> DB[(SQLite)] --> UI[Dashboard + REST API]
```

## Detected attacks

| Attack | MITRE ATT&CK | Primary detector |
|---|---|---|
| SYN flood (DoS) | T1498.001 | RF + rule R2 (≥100 half-open from many sources / 10 s) |
| Port scan (fast & stealthy) | T1046 | RF + rules R1 (≥25 ports on one host / 60 s) and R8 (one port on ≥10 hosts / 60 s) |
| SSH brute force | T1110.001 | RF + rule R3 (≥10 short SSH sessions / 60 s) |
| DNS tunnelling | T1071.004 | RF + rule R4 (≥20 oversized queries / 60 s) |
| Slowloris | T1499.002 | RF + Isolation Forest |
| Data exfiltration | T1048 | RF + Isolation Forest + rule R5 (large upload to rare external host) |
| Known-bad IP (blocklist) | T1071 out / T1595 in | rule R7: traffic between an internal host and an address on a loaded threat-intel list. Once an hour per pair |
| C2 beaconing | T1071 / T1573 | rule R6: an internal host checks in with one outside server on a steady timer (≥8 connections, gaps within 10% of each other, every 5 s–1 h). Alerts once an hour per beacon. Try it with `Sim().scenario(attacks=["C2-Beacon"])` |

## Quick start

```bash
git clone https://github.com/TrishaChetan/NetSentinel.git && cd NetSentinel
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m netsentinel.datasets           # downloads real traffic (~100 MB)
python -m netsentinel.train --real-benign   # leave the flag off to train offline on simulated traffic only
uvicorn netsentinel.api:app --reload     # open http://127.0.0.1:8000 → "Live attack demo"
```

### CLI

```bash
python -m netsentinel.cli simulate --out samples/demo.pcap --duration 300   # writes a real pcap (open it in Wireshark)
python -m netsentinel.cli analyze samples/demo.pcap --json alerts.json
sudo python -m netsentinel.cli live --iface eth0                            # live sniffing (root / Npcap on Windows)
```

Docker: `docker build -t netsentinel . && docker run -p 8000:8000 netsentinel`

### REST API

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/pcap` | upload a pcap, returns flows + alerts |
| GET | `/api/alerts?since_id=` | alert feed |
| PATCH | `/api/alerts/{id}` | triage status |
| GET | `/api/stats` | KPIs, counts by type/severity, top sources |
| POST | `/api/demo/start` / `stop` | live replay of a simulated attack scenario |

Interactive docs at `/docs`.

## Evaluation

Results on real data come first. The simulated results further down show that the pipeline works, not how well it does on a real network.

### Real flows: CIC-IDS2017

56,580 labelled flows from the [OC2 Lab sample](https://github.com/Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning) of CIC-IDS2017, five-fold cross-validation, ML layers only (the CSV has no packets for the rules to see).

**Macro F1 0.892 ± 0.021**, against 0.736 for a logistic-regression baseline.

| Class | Precision | Recall | F1 | Flows |
|---|---|---|---|---|
| BENIGN | 0.886 | 0.967 | 0.925 | 22719 |
| Bot | 0.810 | 0.762 | 0.785 | 1956 |
| BruteForce | 0.919 | 0.816 | 0.864 | 2767 |
| DoS | 0.990 | 0.914 | 0.951 | 18984 |
| Infiltration | 1.000 | 0.667 | 0.800 | 36 |
| PortScan | 0.999 | 0.998 | 0.998 | 7938 |
| WebAttack | 0.976 | 0.900 | 0.936 | 2180 |

- 3.3% of benign flows are flagged as an attack. That is too many for flow-level alerts on a busy network, which is why the pipeline wants several flows as evidence before alerting on scans, floods, brute force and DNS tunnels.
- **Duplicates matter.** 27% of these flows are copies of another flow's features, so folds are split by feature vector and never by row.
- **10% of flows have features that also occur under a different label.** They stay in. Dropping them raised macro F1 to about 0.97 in a single-split check, but only by removing the hard cases.
- Destination port is not a feature here. Attacks in this dataset hit fixed ports, so a model would learn the lab setup.

**Attacks the model was never trained on** are mostly missed at flow level:

| Unseen attack | Flagged by anomaly layer | Flagged as another attack |
|---|---|---|
| Bot | 1.4% | 0.0% |
| BruteForce | 0.0% | 2.5% |
| DoS | 32.5% | 0.2% |
| Infiltration | 69.4% | 0.0% |
| PortScan | 0.1% | 0.1% |
| WebAttack | 0.0% | 1.8% |

### Real packets: nDPI captures

The whole pipeline on 610 benign captures of real apps and protocols and 11 attack captures from [ntop's nDPI](https://github.com/ntop/nDPI). The benign result is cross-validated by capture family.

| | Trained on simulation only | + real benign traffic |
|---|---|---|
| Benign captures with a false alert | 69 (11.3%) | **17 (2.8%)** |
| False alerts in total | 865 | **45** |
| Macro F1 on simulated attacks | 0.998 | 0.998 |

Detected, 6 of 11: `synscan`, `massscan`, `zmap`, and the DNS tunnels `dns-tunnel-iodine`, `dns_exfiltration` and `bad-dns-traffic`. **All six were caught by the rules, not the ML layers.**
Missed, 5 of 11: `slowloris` (one connection), `slowdos`, `tcp_scan` (7 ports), `dns-exf` (one query) and `dnsteal` (5 queries). Most are too short to cross any sensible threshold.

**The trade-off:** a wider idea of "normal" makes the anomaly layer less sensitive. In the simulated leave-one-attack-out test, Slowloris drops from 3/3 incidents detected to 0/3 when it is missing from training; the other five families stay at 3/3. Train without `--real-benign` if catching novel attacks matters more than false alerts.

These captures also exposed three faults that simulated traffic had hidden, now fixed:

1. R4 counted DNS *flows*. Real tunnels send hundreds of queries over one socket, so none were detected. It now counts queries.
2. R1 mistook passive FTP for a port scan. It now ignores connections that carried data.
3. Nothing in the rules covered one port tried on many hosts. R8 does.

The attack captures were used to find and fix these faults, and R8's threshold of 10 hosts matches the size of the two sweep captures. Treat 6 of 11 as a development result, not an independent test.

Reproduce it:

```bash
python -m netsentinel.datasets     # ~100 MB, pinned to exact commits
python -m netsentinel.benchmark    # ~6 min, writes reports/real_metrics.md
```

For the full CIC-IDS2017 set, download the *MachineLearningCVE* CSVs from the [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html) and add `--cicids path/to/MachineLearningCVE/`.

### Simulated traffic

Train and test sets come from different simulation seeds, so no flow appears in both. These figures are for the simulation-only model.

#### Experiment 1 — known attacks (flow-level)

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| BENIGN | 0.999 | 0.998 | 0.999 | 14600 |
| DNS-Tunneling | 0.983 | 0.987 | 0.985 | 1437 |
| DoS-SYNFlood | 1.000 | 1.000 | 1.000 | 4800 |
| Exfiltration | 1.000 | 1.000 | 1.000 | 12 |
| PortScan | 1.000 | 1.000 | 1.000 | 2373 |
| SSH-BruteForce | 1.000 | 1.000 | 1.000 | 720 |
| Slowloris | 1.000 | 0.998 | 0.999 | 644 |

Macro F1 0.998. DNS tunnelling is the hardest class because legitimate long DNS names (CDN, DKIM lookups) overlap with it — that's intentional in the simulator.

#### Experiment 2 — zero-day simulation (leave-one-attack-out)

Each attack family is removed from training in turn; then we check what still catches it.

| Unseen attack | Flagged by Isolation Forest (per flow) | Incident detected by full pipeline |
|---|---|---|
| DNS-Tunneling | 0.1% | 3/3 |
| DoS-SYNFlood | 50.2% | 3/3 |
| Exfiltration | 100.0% | 3/3 |
| PortScan | 0.9% | 3/3 |
| SSH-BruteForce | 0.0% | 3/3 |
| Slowloris | 90.4% | 3/3 |

**In simulation,** flow-level anomaly detection catches attacks whose individual flows are *unusual in shape* (exfiltration, Slowloris) but misses attacks made of *many normal-looking flows* (scans, brute force, tunnelling). The window-based rule layer closes exactly that gap, so every unseen family was still detected end-to-end. The simulator's attacks were designed alongside those rules, so expect less on real traffic (see above).

#### Experiment 3 — false alerts

**0 alerts per hour** on 30 minutes of attack-free traffic that includes deliberately tricky benign activity (cloud backups, git-over-SSH, refused connections, websocket keep-alives, long DNS names).

Figures: `reports/confusion_matrix.png`, `reports/feature_importance.png`; full numbers in `reports/metrics.json`.

## Tests

```bash
pytest -q     # 55 tests: flow assembly, TIME_WAIT, every rule, classifier accuracy, all attacks alerted,
              # zero alerts on benign traffic, pcap upload API end-to-end
```

## Project structure

```
netsentinel/
  flows.py       packet → flow assembly, 29 features
  simulator.py   labelled traffic generator (benign, hard negatives, 6 attacks) + pcap writer
  capture.py     pcap reader, live sniffer (Scapy)
  rules.py       sliding-window rule engine (R1–R8)
  detector.py    RF + Isolation Forest + rules, alert manager, MITRE mapping
  train.py       training + simulated experiments, plots
  datasets.py    real data: download, checks, CIC-IDS2017 loader
  benchmark.py   evaluation on real flows and real captures
  store.py       SQLite alert store
  api.py         FastAPI service       templates/dashboard.html   live dashboard
  cli.py         simulate / analyze / live
tests/           pytest suite
docs/            architecture + report outline
```

## Ethics & safe use

The simulator only *generates labelled packet records* for training and testing; it does not send traffic on any network.
Run live capture only on networks you own or are authorised to monitor.

## Limitations & future work

- Encrypted payloads aren't inspected (flow statistics only) — JA3/TLS fingerprinting would add signal.
- Attack training data is still simulated; only the benign side of the live model has seen real traffic. On real captures the ML attack classifier adds little beyond the rules.
- CIC-IDS2017 is real traffic from a 2017 lab network, and the sample has no timestamps, so training on earlier days and testing on later ones wasn't possible.
- Throughput is Python-bound (a few hundred flows/s including pcap parsing); a production version would use Zeek or CICFlowMeter for flow extraction.

## License

MIT
