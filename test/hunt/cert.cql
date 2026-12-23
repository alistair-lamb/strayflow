// strayflow hunt: the destination, from every host
// Seen: 192.168.1.23 -> 203.0.113.200 443/tcp (secure-login.example), 21 sessions
// Score 45 (medium): self-signed +25, random-name +15
// Capture: demo.pcap, 2026-12-13 03:00:01 UTC to 2026-12-13 03:19:58 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="203.0.113.200"
| groupBy([aid, RemoteAddressIP4, RemotePort], function=[count(as=connections), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(connections, order=desc)

// and the names it was seen under, in DNS (run on its own)
// time range: set the picker to 30d
#event_simpleName=DnsRequest
| in(field=DomainName, values=["secure-login.example"], ignoreCase=true)
| groupBy([aid, DomainName], function=[count(as=lookups), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])

// ----------------------------------------------------------------

// strayflow hunt: the certificate and TLS fingerprint
// Seen: 192.168.1.23 -> 203.0.113.200 443/tcp (secure-login.example), 21 sessions
// Score 45 (medium): self-signed +25, random-name +15
// Capture: demo.pcap, 2026-12-13 03:00:01 UTC to 2026-12-13 03:19:58 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// Falcon's sensor events don't carry certificates or JA4. strayflow saw: certificate SHA-256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08; JA4 t13d1516h2_8daaf6152771_e5627efa2ab1
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="203.0.113.200"
| groupBy([aid, RemotePort], function=count(as=connections))
