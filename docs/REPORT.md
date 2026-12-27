# Project Report Outline — NetSentinel

## Abstract
Signature-based intrusion detection cannot recognise new attacks, while purely anomaly-based detection produces too many false
alarms to be usable. This project presents NetSentinel, a hybrid network IDS combining a Random Forest classifier, an Isolation
Forest trained only on benign traffic, and window-based correlation rules. On real CIC-IDS2017
flows the machine-learning layers reach a macro F1 of 0.892 ± 0.021 (five-fold, split by identical feature vector). On 610 real
benign captures, adding real traffic to the training data cut captures with a false alert from 11.3% to 2.8%, and the full pipeline
detected 6 of 11 real attack captures.

## 1. Introduction
- Motivation: growth of network attacks; limits of signature IDS (Snort/Suricata) and of anomaly IDS
- Objectives: detect known + unknown attacks, low false-alarm rate, explainable alerts mapped to MITRE ATT&CK
- Scope: flow-level analysis (no payload inspection)

## 2. Literature survey
- Signature IDS: Snort, Suricata, Zeek
- ML IDS on KDD'99 / NSL-KDD / CIC-IDS2017 / UNSW-NB15 (Random Forest, SVM, deep learning)
- Anomaly detection: Isolation Forest, autoencoders, one-class SVM
- Known issues: dataset bias, high false-positive rates, poor generalisation to unseen attacks
- Gap addressed: layered detection with an explicit zero-day evaluation and alert-level (not just flow-level) metrics

## 3. System design
- Architecture diagram and layer responsibilities (README, docs/ARCHITECTURE.md)
- Flow model and feature list
- Rule definitions R1–R8 and MITRE mapping

## 4. Implementation
- Python, Scapy, scikit-learn, FastAPI, SQLite
- Traffic simulator design, including hard negatives (cloud backup vs exfiltration, git-over-SSH vs brute force…)
- Hyper-parameters: RF 250 trees, balanced class weights, confidence threshold 0.6; IF 300 trees, 2048 samples, 99th-percentile cut-off

## 5. Results
- Experiment 1: per-class precision/recall/F1 + confusion matrix
- Experiment 2: leave-one-attack-out table — discuss *why* the anomaly layer catches some families and not others
- Experiment 3: false alerts per hour; show the improvement from alert aggregation (214/h → 0/h)
- Real data: CIC-IDS2017 per-class table, unseen-attack table, nDPI captures before and after (`reports/real_metrics.md`)
- What real traffic exposed that the simulator had hidden (R1, R4 and the missing sweep rule)
- Dashboard screenshots during the live demo

## 6. Conclusion & future work
- TLS/JA3 fingerprinting, deep-learning sequence models, Zeek integration, distributed sensors, automatic threshold tuning

## References
[datasets, papers, MITRE ATT&CK]
