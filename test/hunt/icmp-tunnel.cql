// strayflow hunt: the destination, from every host
// Seen: 192.168.50.18 -> 203.0.113.50 icmp, 1 session
// Score 35 (low): icmp-tunnel +35
// Capture: rules.pcap, 2026-12-13 03:00:10 UTC to 2026-12-13 03:02:07 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="203.0.113.50"
| groupBy([aid, RemoteAddressIP4, RemotePort], function=[count(as=connections), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(connections, order=desc)

// ----------------------------------------------------------------

// strayflow hunt: data hidden in pings
// Seen: 192.168.50.18 -> 203.0.113.50 icmp, 1 session
// Score 35 (low): icmp-tunnel +35
// Capture: rules.pcap, 2026-12-13 03:00:10 UTC to 2026-12-13 03:02:07 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// Falcon's connection events don't count bytes or carry ICMP. Use the SPL or KQL version.
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="203.0.113.50"
| groupBy([aid, RemotePort], function=count(as=connections))
