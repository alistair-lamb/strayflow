// strayflow hunt: bursts of lookups for names that don't exist
// Seen: 192.168.50.11 -> 192.168.50.1 53/udp, 15 sessions
// Score 30 (low): nx-burst +30
// Capture: rules.pcap, 2026-12-13 03:00:10 UTC to 2026-12-13 03:02:07 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// DnsRequest doesn't say whether the name existed. This counts made-up-looking lookups instead: many different domains in an hour.
// time range: set the picker to 30d
#event_simpleName=DnsRequest
| regex("(?<domain>[^.]+\.[^.]+)\.?$", field=DomainName)
| bucket(span=1h, field=aid, function=count(domain, distinct=true, as=domains))
| test(domains >= 100)   // ten times strayflow's 10, since these succeeded too
| sort(domains, order=desc)
