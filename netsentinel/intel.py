"""Threat-intelligence blocklists: flag traffic to and from known-bad IPs.

Behavioural rules catch attacks by how they look; a blocklist catches them by
who they talk to. Point NetSentinel at one or more IP/CIDR lists and rule R7
fires when an internal host exchanges traffic with a listed address.

    python -m netsentinel.cli analyze capture.pcap --intel feodo.csv --intel drop.txt
    NETSENTINEL_INTEL=intel/            # a directory: every *.txt, *.csv, *.netset, *.ipset in it

Formats are detected per line, so the common free feeds load as they are:

  * plain lists, one IP or CIDR per line (FireHOL *.netset / *.ipset)
  * Spamhaus DROP / EDROP:      1.10.16.0/20 ; SBL256894
  * abuse.ch Feodo Tracker CSV: "first_seen_utc","dst_ip","dst_port",...,"malware"
  * anything with an IP first:  203.0.113.7,cobalt-strike-teamserver

`#` and `;` start comments. The text after the address (or the CSV `malware`
column) becomes the label shown in the alert. Lookups are a set probe per
prefix length, so a list of 100 000 entries costs microseconds per flow.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "intel"
SUFFIXES = {".txt", ".csv", ".netset", ".ipset", ".list"}
ADDR = re.compile(r"^\s*\"?([0-9a-fA-F:.]+(?:/\d{1,3})?)\"?")


@dataclass
class Match:
    ip: str
    network: str
    label: str
    source: str


@dataclass
class ThreatIntel:
    # version -> prefix length -> {network int: (label, source file)}
    _nets: dict = field(default_factory=lambda: {4: {}, 6: {}})
    sources: dict = field(default_factory=dict)      # file name -> entries loaded
    skipped: int = 0

    def __len__(self) -> int:
        return sum(len(b) for v in self._nets.values() for b in v.values())

    def add(self, entry: str, label: str = "", source: str = "manual") -> bool:
        try:
            net = ipaddress.ip_network(entry.strip(), strict=False)
        except ValueError:
            self.skipped += 1
            return False
        bucket = self._nets[net.version].setdefault(net.prefixlen, {})
        bucket.setdefault(int(net.network_address), (label.strip(), source))
        return True

    def load_text(self, text: str, source: str) -> int:
        n = 0
        lines = text.splitlines()
        header = next((l for l in lines if l.strip() and not l.lstrip().startswith(("#", ";"))), "")
        if "dst_ip" in header or "ip_address" in header:       # abuse.ch style CSV with a header row
            body = "\n".join(l for l in lines if l.strip() and not l.lstrip().startswith("#"))
            for row in csv.DictReader(io.StringIO(body)):
                ip = row.get("dst_ip") or row.get("ip_address") or ""
                label = row.get("malware") or row.get("threat") or row.get("tags") or ""
                n += self.add(ip, label, source)
            self.sources[source] = self.sources.get(source, 0) + n
            return n
        for line in lines:
            s = line.strip()
            if not s or s.startswith(("#", ";", "//")):
                continue
            m = ADDR.match(s)
            if not m:
                self.skipped += 1
                continue
            rest = s[m.end():].lstrip(" \t,;\"#").strip().strip('"')
            n += self.add(m.group(1), rest, source)
        self.sources[source] = self.sources.get(source, 0) + n
        return n

    def load_file(self, path: str | Path) -> int:
        p = Path(path)
        return self.load_text(p.read_text(encoding="utf-8", errors="replace"), p.name)

    @classmethod
    def load(cls, paths=None) -> "ThreatIntel":
        """Files or directories; default: NETSENTINEL_INTEL, else ./intel/ if it exists."""
        if paths is None:
            env = os.environ.get("NETSENTINEL_INTEL")
            paths = [p for p in re.split(rf"[,{re.escape(os.pathsep)}]", env) if p] if env else \
                ([DEFAULT_DIR] if DEFAULT_DIR.is_dir() else [])
        ti = cls()
        for p in map(Path, paths):
            if p.is_dir():
                for f in sorted(x for x in p.iterdir() if x.suffix.lower() in SUFFIXES):
                    ti.load_file(f)
            else:
                ti.load_file(p)       # a missing file is the user's typo: let it raise
        return ti

    def lookup(self, ip: str) -> Match | None:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        width = 32 if a.version == 4 else 128
        val = int(a)
        for plen in sorted(self._nets[a.version], reverse=True):     # most specific first
            key = val >> (width - plen) << (width - plen) if plen else 0
            hit = self._nets[a.version][plen].get(key)
            if hit:
                net = ipaddress.ip_network((key, plen))
                return Match(ip, str(net), hit[0], hit[1])
        return None
