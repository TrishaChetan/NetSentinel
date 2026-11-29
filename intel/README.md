# Threat-intel blocklists

Put IP/CIDR blocklists here (`*.txt`, `*.csv`, `*.netset`, `*.ipset`, `*.list`) and NetSentinel loads them at
start-up for rule R7. This README is ignored. Useful free feeds:

| Feed | What it lists | Download |
|---|---|---|
| abuse.ch Feodo Tracker | botnet C2 servers (QakBot, Emotet, …) | https://feodotracker.abuse.ch/downloads/ipblocklist.csv |
| Spamhaus DROP | hijacked netblocks run by criminals | https://www.spamhaus.org/drop/drop.txt |
| FireHOL level 1 | a conservative aggregate of several lists | https://iplists.firehol.org/files/firehol_level1.netset |

Refresh them regularly (a daily cron job is enough) — blocklists go stale quickly. To silence a listed address you
trust, add a suppression for `Blocklist-Outbound` / `Blocklist-Inbound` rather than editing the downloaded file.
