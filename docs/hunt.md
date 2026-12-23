# Hunt export

[← strayflow](../README.md)

Found something in one capture? **Export hunt**, in a flagged conversation's details, writes queries that look for the same thing across a whole SIEM; **Export → Hunt queries for this view** does it for every flagged conversation on screen. On the command line:

```sh
node tools/strayflow.mjs hunt capture.pcap --lang spl        # or spl-zeek, kql, cql
node tools/strayflow.mjs hunt capture.pcap --lang kql --min-score high --field src_ip=LocalIP
```

| Language | Searches |
|---|---|
| `spl` | Splunk, through the CIM data models: `Network_Traffic`, `Web`, `Network_Resolution`, `Certificates` |
| `spl-zeek` | Splunk, over Zeek's conn, http, dns, ssl and x509 logs |
| `kql` | Microsoft Sentinel and Defender: `DeviceNetworkEvents`, `CommonSecurityLog`, `DnsEvents` |
| `cql` | CrowdStrike Falcon LogScale: `NetworkConnectIP4`, `DnsRequest` |

Each query hunts the pattern that made the conversation score, not just its address: a beacon becomes connections to that destination grouped by host and checked for the same interval (within strayflow's tolerance); a user agent becomes the exact string plus the rule behind it (no user agent, a scripting tool, an old browser); a certificate becomes its fingerprint plus the self-signed and brand-new rule; scans, sweeps, DNS tunnelling, bursts of made-up names and password guessing use strayflow's own thresholds. Every query starts with a comment saying what strayflow saw, the score and tags and the capture's dates, then the values to change: the address or name, the thresholds and how far back to look.

**Limits.** Field names vary between environments. Every field has a role you can rename, in the dialog's "Your field names" or with `--field role=name` (`strayflow hunt --fields` lists them). Where a source doesn't record something (JA4 isn't in the CIM, Falcon's sensor events have no user agents or certificates), the query says so in a comment rather than inventing a field. The LogScale beacon check only has the average gap to go on, not each gap's jitter.

**How they're checked.** The KQL goes through Microsoft's own parser (`node tools/check_hunt.mjs`). Splunk doesn't publish its parser, so the SPL went through two independent ones, [spl-toolkit](https://github.com/delgado-jacob/spl-toolkit) and [spl_validator](https://github.com/romain-durban/spl_validator), with no errors in any of the 48 test queries. The LogScale queries get a structural check only. None of them have been run against a live Splunk, Sentinel or LogScale, so try one on a short time range first.
