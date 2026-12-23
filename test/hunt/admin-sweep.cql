// strayflow hunt: remote-admin sweeps
// Seen: 192.168.50.12 -> 192.168.50.100 445/tcp, 1 session
// Score 40 (medium): admin-sweep +40
// Capture: rules.pcap, 2026-12-13 03:00:10 UTC to 2026-12-13 03:02:07 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| in(field=RemotePort, values=[22, 23, 135, 139, 445, 3389, 5900, 5985, 5986])
| cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
| bucket(span=1h, field=aid, function=count(RemoteAddressIP4, distinct=true, as=hosts))
| test(hosts >= 8)
| sort(hosts, order=desc)
