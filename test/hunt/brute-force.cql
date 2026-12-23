// strayflow hunt: the destination, from every host
// Seen: 192.168.1.31 -> 203.0.113.22 22/tcp, 240 sessions
// Score 35 (low): brute-force +35
// Capture: demo.pcap, 2026-12-13 03:00:01 UTC to 2026-12-13 03:19:58 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="203.0.113.22"
| groupBy([aid, RemoteAddressIP4, RemotePort], function=[count(as=connections), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(connections, order=desc)

// ----------------------------------------------------------------

// strayflow hunt: password guessing
// Seen: 192.168.1.31 -> 203.0.113.22 22/tcp, 240 sessions
// Score 35 (low): brute-force +35
// Capture: demo.pcap, 2026-12-13 03:00:01 UTC to 2026-12-13 03:19:58 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemotePort=22
| bucket(span=1h, field=[aid, RemoteAddressIP4], function=count(as=tries))
| test(tries >= 20)
| sort(tries, order=desc)
