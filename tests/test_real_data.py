"""Loader and rule behaviour that real data showed to be wrong. Small hand-made inputs, no download."""
import numpy as np
import pandas as pd
import pytest

from netsentinel import datasets
from netsentinel.flows import TCP, UDP, Packet, assemble
from netsentinel.rules import RuleEngine


def _csv(tmp_path, rows):
    base = {c: 1.0 for c in datasets.CIC_MAP}
    pd.DataFrame([base | r for r in rows]).rename(columns={"Flow Duration": " Flow Duration"}).to_csv(tmp_path / "d.csv", index=False)
    return tmp_path


def test_cicids_loader_units_labels_and_groups(tmp_path):
    X, y, g = datasets.load_cicids(_csv(tmp_path, [
        {"Flow Duration": 2_000_000, "Flow IAT Mean": 500_000, "Label": "BENIGN"},
        {"Flow Duration": 2_000_000, "Flow IAT Mean": 500_000, "Label": "PortScan"},
        {"Flow Duration": 7, "Label": "DoS Hulk"}, {"Flow Duration": 8, "Label": "SSH-Patator"},
        {"Flow Duration": 9, "Label": "Web Attack \x96 XSS"}, {"Flow Duration": 9, "Flow Bytes/s": np.inf, "Label": "Bot"}]))
    assert X.duration[0] == 2.0 and X.iat_mean[0] == 0.5            # both in seconds
    assert list(y) == ["BENIGN", "PortScan", "DoS", "BruteForce", "WebAttack"]   # the inf row is dropped
    assert g[0] == g[1] and len(set(g)) == 4                         # ambiguous twins are kept, in one group
    assert "dst_port" not in X


def test_cicids_loader_rejects_other_files(tmp_path):
    (tmp_path / "x.csv").write_text("a,b\n1,2\n")
    with pytest.raises(SystemExit, match="missing columns"):
        datasets.load_cicids(tmp_path)


def test_capture_lists(tmp_path):
    for n in ("quic-23.pcap", "zmap.pcap", "emotet.pcap", "http2.pcapng", "notes.txt"):
        (tmp_path / n).touch()
    benign, attacks = datasets.list_captures(tmp_path)
    assert [p.name for p in benign] == ["http2.pcapng", "quic-23.pcap"] and [p.name for p in attacks] == ["zmap.pcap"]
    assert datasets.capture_family("quic-23.pcap") == datasets.capture_family("quic_q39.pcap") == "quic"


def _hits(pkts):
    eng = RuleEngine()
    return [h.rule for f in assemble(pkts) for h in eng.observe(f)]


def test_dns_tunnel_on_one_socket():
    tunnel = [Packet(i * .1, "10.0.0.5", "10.0.0.2", 40000, 53, UDP, 230, payload=200) for i in range(40)]
    assert _hits(tunnel) == ["R4-DNSTUNNEL"]
    normal = [Packet(i * .1, "10.0.0.5", "10.0.0.2", 40000, 53, UDP, 68, payload=40) for i in range(40)]
    assert _hits(normal) == []


def _session(t, port, payload):
    c, s = "10.0.0.5", "203.0.113.9"
    return [Packet(t, c, s, 50000 + port, port, TCP, 60, "S"), Packet(t + .01, s, c, port, 50000 + port, TCP, 60, "SA"),
            Packet(t + .02, s, c, port, 50000 + port, TCP, 40 + payload, "PA" if payload else "A", payload),
            Packet(t + .03, c, s, 50000 + port, port, TCP, 40, "R")]


def test_passive_ftp_is_not_a_port_scan():
    assert "R1-PORTSCAN" not in _hits([p for i in range(40) for p in _session(i, 1100 + i, 900)])
    assert "R1-PORTSCAN" in _hits([p for i in range(40) for p in _session(i, 1100 + i, 0)])


def test_horizontal_sweep():
    syn = [Packet(i * .01, "10.0.0.5", f"10.0.1.{i}", 41000, 445, TCP, 40, "S") for i in range(1, 21)]
    assert _hits(syn) == ["R8-SWEEP"]
    assert _hits(syn[:8]) == []
