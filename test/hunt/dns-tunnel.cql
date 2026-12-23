// strayflow hunt: the same check-in rhythm to this destination
// Seen: 192.168.50.10 -> 192.168.50.1 53/udp, 40 sessions, about every 3 s
// Score 55 (medium): periodic +20, dns-tunnel +35
// Capture: rules.pcap, 2026-12-13 03:00:10 UTC to 2026-12-13 03:02:07 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// The average gap only: a steady timer and a burst followed by silence can average the same. Check jitter by eye in the events.
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="192.168.50.1"
| groupBy([aid, RemoteAddressIP4, RemotePort], function=[count(as=connections), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| avg_gap_ms := (last_seen - first_seen) / (connections - 1)
| test(connections >= 5)
| test(avg_gap_ms >= 2700)   // interval 3 s, less 10%
| test(avg_gap_ms <= 3300)   // and plus 10%
| sort(connections, order=desc)

// ----------------------------------------------------------------

// strayflow hunt: DNS tunnelling
// Seen: 192.168.50.10 -> 192.168.50.1 53/udp, 40 sessions, about every 3 s
// Score 55 (medium): periodic +20, dns-tunnel +35
// Capture: rules.pcap, 2026-12-13 03:00:10 UTC to 2026-12-13 03:02:07 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// strayflow saw it under exfil-test.net
// time range: set the picker to 30d
#event_simpleName=DnsRequest
| regex("(?<domain>[^.]+\.[^.]+)\.?$", field=DomainName)
| length(DomainName, as=query_len)
| length(domain, as=domain_len)
| sub_len := query_len - domain_len - 1
| groupBy([aid, domain], function=[count(DomainName, distinct=true, as=names), avg(sub_len, as=avg_len)])
| test(names >= 20)
| test(avg_len >= 24)   // strayflow uses the median; LogScale's avg stands in
| sort(names, order=desc)
