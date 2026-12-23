// strayflow hunt: the destination, from every host
// Seen: 192.168.50.15 -> 192.168.50.2 88/tcp, 3 sessions
// Score 45 (medium): kerberoast +45
// Capture: rules.pcap, 2026-12-13 03:00:10 UTC to 2026-12-13 03:02:07 UTC
// What scored (kerberoast) is read from SMB, RPC, Kerberos or LDAP contents, which SIEM sources rarely keep. This hunts the two machines instead.
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="192.168.50.2"
| groupBy([aid, RemoteAddressIP4, RemotePort], function=[count(as=connections), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(connections, order=desc)
