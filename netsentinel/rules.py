"""Stateful, window-based detection rules.

Some attacks are invisible at the single-flow level (one SYN to one port looks
harmless) and only appear in aggregate: one source touching hundreds of ports,
thousands of half-open connections to one host, dozens of short SSH sessions.
These rules watch sliding windows over finished flows and complement the ML
models. Each rule has a cooldown so a single attack produces one alert, not
thousands.
"""
from __future__ import annotations

import ipaddress
from collections import defaultdict, deque
from dataclasses import dataclass

from .flows import TCP, UDP, Flow


# HOME_NET, like Snort/Suricata's $HOME_NET variable (RFC 1918 by default)
DEFAULT_HOME_NET = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def parse_home_net(spec) -> list:
    """Parse a HOME_NET definition into a list of networks.

    Accepts a comma/space separated string ("10.0.0.0/8, 100.64.0.0/10"),
    a Snort-style bracketed list ("[10.0.0.0/8,192.168.1.0/24]"), single IPs,
    or any iterable of those. Raises ValueError on an invalid entry.
    """
    if spec is None:
        spec = DEFAULT_HOME_NET
    if isinstance(spec, str):
        spec = spec.strip().strip("[]").replace(",", " ").split()
    nets = [ipaddress.ip_network(str(s).strip(), strict=False) for s in spec if str(s).strip()]
    if not nets:
        raise ValueError("HOME_NET must contain at least one network")
    return nets


@dataclass
class RuleHit:
    rule: str
    attack: str
    src: str
    dst: str
    ts: float
    detail: str
    severity: str


class RuleEngine:
    def __init__(self, scan_ports=25, scan_window=60, flood_flows=100, flood_window=10,
                 brute_flows=10, brute_window=60, dns_len=150, dns_count=20, cooldown=120,
                 exfil_bytes=1_000_000, exfil_ratio=10.0, rare_peers=2, warmup_flows=200,
                 beacon_min=8, beacon_jitter=0.1, beacon_interval=(5, 3600), sweep_hosts=10,
                 home_net=None, intel=None):
        self.cfg = dict(scan_ports=scan_ports, scan_window=scan_window, flood_flows=flood_flows,
                        flood_window=flood_window, brute_flows=brute_flows, brute_window=brute_window,
                        dns_len=dns_len, dns_count=dns_count, exfil_bytes=exfil_bytes,
                        exfil_ratio=exfil_ratio, rare_peers=rare_peers, warmup_flows=warmup_flows,
                        beacon_min=beacon_min, beacon_jitter=beacon_jitter, beacon_interval=beacon_interval,
                        sweep_hosts=sweep_hosts)
        self.home_net = parse_home_net(home_net)
        self.intel = intel                     # ThreatIntel blocklists for R7 (None = off)
        self.peers: dict[str, set] = defaultdict(set)  # external dst -> internal hosts that talked to it
        self.seen_flows = 0
        self.cooldown = cooldown
        self.scan: dict[tuple, deque] = defaultdict(deque)     # (src,dst) -> (ts, port)
        self.sweep: dict[tuple, deque] = defaultdict(deque)    # (src,dport) -> (ts, dst)
        self.halfopen: dict[str, deque] = defaultdict(deque)   # dst -> ts
        self.ssh: dict[tuple, deque] = defaultdict(deque)      # (src,dst) -> ts
        self.dns: dict[str, deque] = defaultdict(deque)        # src -> ts
        self.beacons: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=32))  # (src,dst,dport) -> starts
        self.last_fired: dict[tuple, float] = {}

    def _fire(self, key, ts, hit: RuleHit) -> list[RuleHit]:
        if ts - self.last_fired.get(key, -1e18) < self.cooldown:
            return []
        self.last_fired[key] = ts
        return [hit]

    @staticmethod
    def _trim(d: deque, now: float, window: float):
        while d and now - (d[0][0] if isinstance(d[0], tuple) else d[0]) > window:
            d.popleft()

    def _internal(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a.version == n.version and a in n for n in self.home_net)

    def _beacon(self, f: Flow) -> list[RuleHit]:
        """R6: command-and-control beaconing.

        Malware "phones home" on a timer (every 60 s, every 5 min...), so the
        gaps between its connections to one server are almost identical. People
        and normal apps are bursty. Fires when the last `beacon_min` connections
        from one internal host to one external host:port have a mean gap inside
        `beacon_interval` and a coefficient of variation (stdev / mean) below
        `beacon_jitter`.
        """
        c = self.cfg
        d = self.beacons[(f.src, f.dst, f.dport)]
        if d and f.start - d[-1] < 1.0:      # same burst (e.g. parallel requests): not a new beat
            return []
        d.append(f.start)
        if len(d) < c["beacon_min"]:
            return []
        recent = list(d)[-c["beacon_min"]:]
        gaps = [b - a for a, b in zip(recent, recent[1:])]
        mean = sum(gaps) / len(gaps)
        lo, hi = c["beacon_interval"]
        if not lo <= mean <= hi:
            return []
        cv = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5 / mean
        if cv > c["beacon_jitter"]:
            return []
        key = ("beacon", f.src, f.dst, f.dport)
        if f.start - self.last_fired.get(key, -1e18) < 3600:  # a beacon keeps beating; alert once an hour
            return []
        return self._fire(key, f.start, RuleHit(
            "R6-BEACON", "C2-Beacon", f.src, f.dst, f.start,
            f"{len(recent)} connections to port {f.dport} every {mean:.0f}s (jitter {cv:.0%})", "high"))

    def _blocklist(self, f: Flow) -> list[RuleHit]:
        """R7: traffic with an address on a threat-intel blocklist.

        Outbound (an internal host reaching a listed IP) usually means malware
        calling its C2 or a download from known-bad infrastructure: high.
        Inbound from a listed IP is mostly scanning and exploit attempts: medium.
        Alerts once an hour per pair, since one infected host talks a lot."""
        src_in, dst_in = self._internal(f.src), self._internal(f.dst)
        if src_in and not dst_in:
            m, attack, sev, way = self.intel.lookup(f.dst), "Blocklist-Outbound", "high", "to"
        elif dst_in and not src_in:
            m, attack, sev, way = self.intel.lookup(f.src), "Blocklist-Inbound", "medium", "from"
        else:
            return []
        if m is None:
            return []
        key = ("intel", f.src, f.dst)
        if f.start - self.last_fired.get(key, -1e18) < 3600:
            return []
        self.last_fired[key] = f.start
        listed = m.ip if m.network.endswith(("/32", "/128")) else f"{m.ip} (in {m.network})"
        what = f" — {m.label}" if m.label else ""
        return [RuleHit("R7-BLOCKLIST", attack, f.src, f.dst, f.start,
                        f"traffic {way} {listed} on blocklist {m.source}{what} (port {f.dport})", sev)]

    def observe(self, f: Flow) -> list[RuleHit]:
        c, ts, hits = self.cfg, f.start, []
        self.seen_flows += 1
        if self.intel is not None and len(self.intel):
            hits += self._blocklist(f)
        if self._internal(f.src) and not self._internal(f.dst):
            self.peers[f.dst].add(f.src)
            up = sum(p.length for p in f.fwd); down = sum(p.length for p in f.bwd)
            # R5: big one-way upload to a destination almost nobody else on the network uses
            if (self.seen_flows > c["warmup_flows"] and up >= c["exfil_bytes"] and up / (down + 1) >= c["exfil_ratio"]
                    and len(self.peers[f.dst]) <= c["rare_peers"]):
                hits += self._fire(("exfil", f.src, f.dst), ts, RuleHit(
                    "R5-EXFIL", "Exfiltration", f.src, f.dst, ts,
                    f"{up / 1e6:.1f} MB uploaded to rare external host (contacted by {len(self.peers[f.dst])} internal host(s))",
                    "critical"))
            hits += self._beacon(f)
        pk = f.fwd + f.bwd
        syn_only = f.proto == TCP and all(p.flags in ("S", "SA", "RA", "R") for p in pk)

        if f.proto == TCP:
            d = self.scan[(f.src, f.dst)]
            # A probe learns that a port is open and leaves without exchanging data. Flows that
            # carry payload are real use (passive FTP opens a new high port for every file).
            if not any(p.payload for p in pk):
                d.append((ts, f.dport))
            self._trim(d, ts, c["scan_window"])
            ports = {p for _, p in d}
            if len(ports) >= c["scan_ports"]:
                hits += self._fire(("scan", f.src, f.dst), ts, RuleHit(
                    "R1-PORTSCAN", "PortScan", f.src, f.dst, ts,
                    f"{len(ports)} distinct ports probed in {c['scan_window']}s", "medium"))

        # half-open: client only ever sent SYN (handshake never completed).
        # A flood needs many *distinct* sources, which separates it from a port scan.
        if syn_only and f.fwd and all(p.flags == "S" for p in f.fwd):
            d = self.halfopen[f.dst]
            d.append((ts, f.src)); self._trim(d, ts, c["flood_window"])
            if len(d) >= c["flood_flows"] and len({s for _, s in d}) >= c["flood_flows"] // 4:
                hits += self._fire(("flood", f.dst), ts, RuleHit(
                    "R2-SYNFLOOD", "DoS-SYNFlood", "multiple", f.dst, ts,
                    f"{len(d)} half-open connections in {c['flood_window']}s", "high"))

        # R8: horizontal sweep (zmap, masscan, worms): one source tries the same port on many
        # hosts and gets no answer. R1 can't see it because each host is probed on one port.
        if syn_only and f.fwd and all(p.flags == "S" for p in pk):
            d = self.sweep[(f.src, f.dport)]
            d.append((ts, f.dst)); self._trim(d, ts, c["scan_window"])
            hosts = {h for _, h in d}
            if len(hosts) >= c["sweep_hosts"]:
                hits += self._fire(("sweep", f.src, f.dport), ts, RuleHit(
                    "R8-SWEEP", "PortScan", f.src, "multiple", ts,
                    f"port {f.dport} probed on {len(hosts)} hosts in {c['scan_window']}s, no answers", "medium"))

        if f.proto == TCP and f.dport == 22 and len(pk) < 25:
            d = self.ssh[(f.src, f.dst)]
            d.append(ts); self._trim(d, ts, c["brute_window"])
            if len(d) >= c["brute_flows"]:
                hits += self._fire(("brute", f.src, f.dst), ts, RuleHit(
                    "R3-SSHBRUTE", "SSH-BruteForce", f.src, f.dst, ts,
                    f"{len(d)} short SSH sessions in {c['brute_window']}s", "high"))

        if f.proto == UDP and f.dport == 53:
            # Count queries, not flows: real tunnels (iodine, dnscat...) push hundreds of
            # queries through one socket, which is a single flow.
            d = self.dns[f.src]
            for p in f.fwd:
                if p.payload < c["dns_len"]:
                    continue
                d.append(p.ts); self._trim(d, p.ts, 60)
                if len(d) >= c["dns_count"]:
                    hits += self._fire(("dns", f.src), p.ts, RuleHit(
                        "R4-DNSTUNNEL", "DNS-Tunneling", f.src, f.dst, p.ts,
                        f"{len(d)} oversized DNS queries (≥{c['dns_len']} B) in 60s", "high"))
        return hits
