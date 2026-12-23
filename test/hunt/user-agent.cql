// strayflow hunt: the destination, from every host
// Seen: 192.168.1.23 -> 198.51.100.77 80/tcp (update-check.example), 21 sessions
// Score 65 (high): script-ua +10, old-browser +15, http +10
// Capture: demo.pcap, 2026-12-13 03:00:01 UTC to 2026-12-13 03:19:58 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="198.51.100.77"
| groupBy([aid, RemoteAddressIP4, RemotePort], function=[count(as=connections), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(connections, order=desc)

// and the names it was seen under, in DNS (run on its own)
// time range: set the picker to 30d
#event_simpleName=DnsRequest
| in(field=DomainName, values=["update-check.example"], ignoreCase=true)
| groupBy([aid, DomainName], function=[count(as=lookups), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])

// ----------------------------------------------------------------

// strayflow hunt: the user agent, and the rule behind it
// Seen: 192.168.1.23 -> 198.51.100.77 80/tcp (update-check.example), 21 sessions
// Score 65 (high): script-ua +10, old-browser +15, http +10
// Capture: demo.pcap, 2026-12-13 03:00:01 UTC to 2026-12-13 03:19:58 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// Falcon's sensor events don't carry HTTP user agents. Hunt them in proxy or firewall logs, or use the SPL or KQL version.
// strayflow saw: python-requests/2.31.0 | Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.110 Safari/537.36
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="198.51.100.77"
| groupBy([aid, RemotePort], function=count(as=connections))
