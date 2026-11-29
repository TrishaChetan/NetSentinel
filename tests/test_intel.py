"""R7 threat-intel blocklists, and rule hits through the full detector."""
import pytest

from netsentinel.detector import analyse_packets
from netsentinel.flows import TCP, Flow, Packet
from netsentinel.intel import ThreatIntel
from netsentinel.rules import RuleEngine
from netsentinel.simulator import Sim

FEODO = '''################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (CSV)            #
################################################################
"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"
"2026-11-20 10:00:00","198.51.100.23","443","online","2026-11-28","QakBot"
"2026-11-21 10:00:00","2001:db8:bad::1","8080","online","2026-11-28","Emotet"
'''
DROP = '''; Spamhaus DROP List 2026/11/28
203.0.113.0/24 ; SBL000001
192.0.2.128/25 ; SBL000002
'''
PLAIN = '''# my own list
100.64.9.9
not-an-ip
45.33.0.0/16,known scanner range
'''


def flow(src, dst, dport=443, t=1_700_000_000.0):
    f = Flow((src, dst, 50000, dport, TCP), src, dst, 50000, dport, TCP, t, t)
    f.add(Packet(t, src, dst, 50000, dport, TCP, 60, "S", 0))
    f.add(Packet(t + .01, dst, src, dport, 50000, TCP, 60, "SA", 0))
    return f


@pytest.fixture()
def intel(tmp_path):
    (tmp_path / "feodo.csv").write_text(FEODO)
    (tmp_path / "drop.txt").write_text(DROP)
    (tmp_path / "mine.list").write_text(PLAIN)
    (tmp_path / "README.md").write_text("ignored: not a list suffix")
    return ThreatIntel.load([tmp_path])


def test_formats_and_lookup(intel):
    assert intel.sources == {"drop.txt": 2, "feodo.csv": 2, "mine.list": 2}
    assert intel.skipped == 1                                  # "not-an-ip"
    m = intel.lookup("198.51.100.23")
    assert (m.label, m.source, m.network) == ("QakBot", "feodo.csv", "198.51.100.23/32")
    assert intel.lookup("203.0.113.77").network == "203.0.113.0/24"
    assert intel.lookup("203.0.113.77").label == "SBL000001"
    assert intel.lookup("45.33.12.1").label == "known scanner range"
    assert intel.lookup("2001:db8:bad::1").label == "Emotet"
    assert intel.lookup("192.0.2.1") is None                   # outside 192.0.2.128/25
    assert intel.lookup("8.8.8.8") is None and intel.lookup("garbage") is None


def test_most_specific_network_wins():
    ti = ThreatIntel()
    ti.add("10.0.0.0/8", "broad")
    ti.add("10.1.2.3", "exact")
    assert ti.lookup("10.1.2.3").label == "exact" and ti.lookup("10.9.9.9").label == "broad"


def test_r7_outbound_inbound_and_cooldown(intel):
    r = RuleEngine(intel=intel)
    out = r.observe(flow("10.0.0.5", "198.51.100.23"))
    assert [(h.rule, h.attack, h.severity) for h in out] == [("R7-BLOCKLIST", "Blocklist-Outbound", "high")]
    assert "QakBot" in out[0].detail and "feodo.csv" in out[0].detail
    assert r.observe(flow("10.0.0.5", "198.51.100.23", t=1_700_000_600.0)) == []      # once an hour per pair
    assert r.observe(flow("10.0.0.5", "198.51.100.23", t=1_700_004_000.0))[0].rule == "R7-BLOCKLIST"
    inbound = r.observe(flow("203.0.113.9", "10.0.0.7", dport=22))
    assert inbound[0].attack == "Blocklist-Inbound" and inbound[0].severity == "medium"
    assert "in 203.0.113.0/24" in inbound[0].detail
    assert r.observe(flow("10.0.0.5", "8.8.8.8")) == []
    assert RuleEngine().observe(flow("10.0.0.5", "198.51.100.23")) == []   # no lists: R7 off


def test_rule_hits_reach_full_detector_with_mitre(detector, intel):
    """Every rule hit must go through Detector.run: R6 used to crash it with a KeyError."""
    pkts = Sim(8).scenario(duration=900, attacks=["C2-Beacon"], attack_count=1)
    beacon_dst = next(p.dst for p in pkts if p.label == "C2-Beacon" and p.flags == "S")
    intel.add(beacon_dst, "test C2", "unit")
    res = analyse_packets(detector, pkts, rules=RuleEngine(intel=intel))
    by_attack = {a["attack"]: a for a in res["alerts"]}
    assert by_attack["C2-Beacon"]["mitre_id"] == "T1071"
    assert by_attack["Blocklist-Outbound"]["mitre_id"] == "T1071"
    assert "test C2" in by_attack["Blocklist-Outbound"]["detail"]


def test_env_and_cli(tmp_path, monkeypatch, capsys):
    (tmp_path / "drop.txt").write_text(DROP)
    monkeypatch.setenv("NETSENTINEL_INTEL", str(tmp_path / "drop.txt"))
    assert len(ThreatIntel.load()) == 2
    with pytest.raises(OSError):
        ThreatIntel.load([tmp_path / "missing.txt"])
