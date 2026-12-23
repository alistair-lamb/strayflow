// strayflow hunt: the attack tool's default port
// Seen: 192.168.1.31 -> 192.168.1.250 56/tcp, 1 session
// Score 55 (medium): tool-port +20, port-scan +35
// Capture: crowded.pcap, 2026-12-13 03:00:00 UTC to 2026-12-13 03:50:51 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// Havoc team server uses 40056 by default. Attackers change it, and other software may use it too.
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemotePort=40056
| groupBy([aid, RemoteAddressIP4, RemotePort], function=[count(as=connections), min(@timestamp, as=first_seen)])
| sort(connections, order=desc)

// ----------------------------------------------------------------

// strayflow hunt: port scans
// Seen: 192.168.1.31 -> 192.168.1.250 56/tcp, 1 session
// Score 55 (medium): tool-port +20, port-scan +35
// Capture: crowded.pcap, 2026-12-13 03:00:00 UTC to 2026-12-13 03:50:51 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| Protocol=6
| bucket(span=1h, field=[aid, RemoteAddressIP4], function=count(RemotePort, distinct=true, as=ports))
| test(ports >= 50)
| sort(ports, order=desc)
