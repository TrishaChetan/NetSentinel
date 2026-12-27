"""Real datasets: download, checks and loading.

    python -m netsentinel.datasets            # fetch everything into data/ (~100 MB)

Two public sources, each published by its own authors and pinned to a commit so
a re-run always sees the same bytes. Nothing is redistributed in this repo.

  * CIC-IDS2017 sample (56,661 labelled flows) from Western University's OC2 Lab,
    https://github.com/Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning
    Original data: Sharafaldin, Lashkari, Ghorbani, ICISSP 2018 (UNB / CIC).
  * nDPI regression captures (~700 real pcaps of apps, protocols and some attacks),
    https://github.com/ntop/nDPI, LGPL-3.0.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
import urllib.request
from pathlib import Path

import numpy as np
import pandas as pd

DATA = Path(__file__).resolve().parent.parent / "data"

CIC_COMMIT = "502ba86173a8aae5a9b2973fa4e0a42de69fa6ba"
CIC_URL = ("https://raw.githubusercontent.com/Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning/"
           f"{CIC_COMMIT}/data/CICIDS2017_sample.csv")
CIC_SHA256 = "03ba3626a0f9bb73b90c56772893e68b0577285130891cd7d811542c17b032dd"
CIC_FILE = DATA / "CICIDS2017_sample.csv"

NDPI_REPO = "https://github.com/ntop/nDPI"
NDPI_COMMIT = "01c3c3919a693149ca44897f76083f9bbc6c761a"
NDPI_SUBDIR = "tests/cfgs/default/pcap"
NDPI_DIR = DATA / "ndpi"

# CICFlowMeter column -> our name, limited to what NetSentinel's flow engine also measures.
# Destination port is left out on purpose: in CIC-IDS2017 each attack hits fixed
# ports, so a model given the port learns the lab setup instead of the behaviour.
CIC_MAP = {
    "Flow Duration": "duration",
    "Total Fwd Packets": "fwd_pkts", "Total Backward Packets": "bwd_pkts",
    "Total Length of Fwd Packets": "fwd_bytes", "Total Length of Bwd Packets": "bwd_bytes",
    "Packet Length Mean": "pkt_len_mean", "Packet Length Std": "pkt_len_std",
    "Max Packet Length": "pkt_len_max", "Min Packet Length": "pkt_len_min",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean", "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Flow Bytes/s": "flow_bytes_s", "Flow Packets/s": "flow_pkts_s",
    "Flow IAT Mean": "iat_mean", "Flow IAT Std": "iat_std", "Flow IAT Max": "iat_max", "Flow IAT Min": "iat_min",
    "SYN Flag Count": "syn_cnt", "FIN Flag Count": "fin_cnt", "RST Flag Count": "rst_cnt",
    "PSH Flag Count": "psh_cnt", "ACK Flag Count": "ack_cnt", "Down/Up Ratio": "down_up_ratio",
    "Average Packet Size": "avg_pkt_size",
}
MICROSECOND_COLUMNS = ["duration", "iat_mean", "iat_std", "iat_max", "iat_min"]

# Raw CIC-IDS2017 labels -> the seven families used by the OC2 sample.
_FAMILIES = [(r"^benign$", "BENIGN"), (r"^(d?dos|heartbleed)", "DoS"), (r"portscan", "PortScan"),
             (r"^web ?attack", "WebAttack"), (r"patator|bruteforce", "BruteForce"),
             (r"^bot$", "Bot"), (r"infiltration", "Infiltration")]

# Captures that contain an attack, and what the pipeline should say about them.
# Chosen from the file names and packet contents, not from which ones the detector got right.
# (The list was written after a first baseline run, so treat results on it as development results.)
ATTACK_CAPTURES = {
    "synscan.pcap": "PortScan", "massscan.pcap": "PortScan", "zmap.pcap": "PortScan", "tcp_scan.pcapng": "PortScan",
    "dns-tunnel-iodine.pcap": "DNS-Tunneling", "dns_exfiltration.pcap": "DNS-Tunneling",
    "bad-dns-traffic.pcap": "DNS-Tunneling", "dnsteal.pcap": "DNS-Tunneling", "dns-exf.pcap": "DNS-Tunneling",
    "slowloris.pcap": "Slowloris", "slowdos.pcap": "Slowloris",
}
# Neither clean nor a covered attack: malware and exploit payloads (invisible to flow
# statistics), covert tunnels, and fuzzed, crafted or crash-reproducer files.
NOT_BENIGN = re.compile(
    r"fuzz|crash|segv|malformed|badpackets|crafted|synthetic|garbage|invalid|overflow|error|craziness|fake_traces|"
    r"emotet|trickbot|malware|malicious|webattack|xss|sql_injection|exploit|cve_|scanner|dga|exfil|tunnel|chisel|"
    r"exe_download|portable_executable|powershell|smb_(atexec|psexec|schtasks|smbexec)|shell|win98|mining|^bot\.|^elf\.", re.I)


def _download(url: str, dest: Path, sha256: str):
    if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() == sha256:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"[data] downloading {dest.name}")
    with urllib.request.urlopen(url, timeout=120) as r:
        blob = r.read()
    if hashlib.sha256(blob).hexdigest() != sha256:
        raise SystemExit(f"{dest.name}: checksum mismatch, refusing to use it")
    dest.write_bytes(blob)


def fetch_cicids() -> Path:
    _download(CIC_URL, CIC_FILE, CIC_SHA256)
    return CIC_FILE


def fetch_captures() -> Path:
    """Sparse checkout of just the pcap folder (needs git >= 2.25)."""
    pcaps = NDPI_DIR / NDPI_SUBDIR
    git = ["git", "-C", str(NDPI_DIR)]
    if not (NDPI_DIR / ".git").exists():
        NDPI_DIR.mkdir(parents=True, exist_ok=True)
        subprocess.run(git + ["init", "-q"], check=True)
        subprocess.run(git + ["remote", "add", "origin", NDPI_REPO], check=True)
    if not pcaps.exists():
        print("[data] downloading nDPI captures")
        subprocess.run(git + ["sparse-checkout", "set", "--no-cone", f"/{NDPI_SUBDIR}/", "/COPYING"], check=True)
        subprocess.run(git + ["fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", NDPI_COMMIT], check=True)
        subprocess.run(git + ["checkout", "-q", NDPI_COMMIT], check=True)
    return pcaps


def _family(label: str) -> str:
    s = str(label).strip().lower()
    for rx, fam in _FAMILIES:
        if re.search(rx, s):
            return fam
    raise ValueError(f"unknown CIC-IDS2017 label: {label!r}")


def load_cicids(path: str | Path) -> tuple[pd.DataFrame, np.ndarray, np.ndarray]:
    """Load one CSV or a folder (the OC2 sample or the full MachineLearningCVE set).

    Returns (X, y, groups). Rows with identical features share a group: split by
    group, never by row, or copies of a training flow end up in the test set.
    Identical flows that carry different labels are kept, since that ambiguity is real.
    """
    path = Path(path)
    files = sorted(path.glob("*.csv")) if path.is_dir() else [path]
    if not files or not files[0].exists():
        raise SystemExit(f"No CSV files at {path}")
    df = pd.concat((pd.read_csv(f, low_memory=False, encoding="latin-1") for f in files), ignore_index=True)
    df.columns = [c.strip() for c in df.columns]
    missing = [c for c in CIC_MAP if c not in df]
    if missing:
        raise SystemExit(f"not a CICFlowMeter CSV, missing columns: {missing}")
    df = df[list(CIC_MAP) + ["Label"]].replace([np.inf, -np.inf], np.nan).dropna()
    X = df[list(CIC_MAP)].rename(columns=CIC_MAP).astype(float).reset_index(drop=True)
    X[MICROSECOND_COLUMNS] /= 1e6      # CICFlowMeter writes microseconds, our flows use seconds
    groups = X.groupby(list(X.columns), sort=False).ngroup().to_numpy()
    return X, df["Label"].map(_family).to_numpy(dtype=object).astype(str), groups


def capture_family(name: str) -> str:
    """'quic-23.pcap' and 'quic_q39.pcap' -> 'quic': related captures stay in one fold."""
    return re.match(r"[a-z]*", name.lower()).group() or name.lower()


def list_captures(folder: str | Path) -> tuple[list[Path], list[Path]]:
    """(benign captures, attack captures) in an nDPI pcap folder."""
    files = sorted(p for p in Path(folder).iterdir() if p.suffix in (".pcap", ".pcapng", ".cap"))
    attacks = [p for p in files if p.name in ATTACK_CAPTURES]
    return [p for p in files if p.name not in ATTACK_CAPTURES and not NOT_BENIGN.search(p.name)], attacks


if __name__ == "__main__":
    print("CIC-IDS2017 sample ->", fetch_cicids())
    print("nDPI captures      ->", fetch_captures())
