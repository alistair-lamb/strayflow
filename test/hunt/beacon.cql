// strayflow hunt: the destination, from every host
// Seen: 192.168.1.23 -> 203.0.113.66 8443/tcp, 21 sessions, about every 58 s
// Score 100 (high): periodic +20, no-dns +35, no-sni +20, upload +15, same-size +10
// Capture: demo.pcap, 2026-12-13 03:00:01 UTC to 2026-12-13 03:19:58 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="203.0.113.66"
| groupBy([aid, RemoteAddressIP4, RemotePort], function=[count(as=connections), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| sort(connections, order=desc)

// ----------------------------------------------------------------

// strayflow hunt: the same check-in rhythm to this destination
// Seen: 192.168.1.23 -> 203.0.113.66 8443/tcp, 21 sessions, about every 58 s
// Score 100 (high): periodic +20, no-dns +35, no-sni +20, upload +15, same-size +10
// Capture: demo.pcap, 2026-12-13 03:00:01 UTC to 2026-12-13 03:19:58 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// The average gap only: a steady timer and a burst followed by silence can average the same. Check jitter by eye in the events.
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="203.0.113.66"
| groupBy([aid, RemoteAddressIP4, RemotePort], function=[count(as=connections), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])
| avg_gap_ms := (last_seen - first_seen) / (connections - 1)
| test(connections >= 5)
| test(avg_gap_ms >= 52650)   // interval 58.5 s, less 10%
| test(avg_gap_ms <= 64350)   // and plus 10%
| sort(connections, order=desc)

// ----------------------------------------------------------------

// strayflow hunt: the certificate and TLS fingerprint
// Seen: 192.168.1.23 -> 203.0.113.66 8443/tcp, 21 sessions, about every 58 s
// Score 100 (high): periodic +20, no-dns +35, no-sni +20, upload +15, same-size +10
// Capture: demo.pcap, 2026-12-13 03:00:01 UTC to 2026-12-13 03:19:58 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// Falcon's sensor events don't carry certificates or JA4. strayflow saw: JA4 t13i050200_e133e205ac38_b0ac53b37fa7
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="203.0.113.66"
| groupBy([aid, RemotePort], function=count(as=connections))

// ----------------------------------------------------------------

// strayflow hunt: large uploads to this destination
// Seen: 192.168.1.23 -> 203.0.113.66 8443/tcp, 21 sessions, about every 58 s
// Score 100 (high): periodic +20, no-dns +35, no-sni +20, upload +15, same-size +10
// Capture: demo.pcap, 2026-12-13 03:00:01 UTC to 2026-12-13 03:19:58 UTC
// Change the values at the top to suit. Field names vary: rename with role=name (see docs/hunt.md).
// Falcon's connection events don't count bytes or carry ICMP. Use the SPL or KQL version.
// time range: set the picker to 30d
#event_simpleName=NetworkConnectIP4
| RemoteAddressIP4="203.0.113.66"
| groupBy([aid, RemotePort], function=count(as=connections))
