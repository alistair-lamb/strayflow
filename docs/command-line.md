# Command line

[← strayflow](../README.md)

## Big captures

The browser reads captures piece by piece, so size is limited by the number of packets, not the size of the file. For very large ones there is a command-line tool (Node 20 or newer, nothing to install):

```sh
node tools/strayflow.mjs big.pcap                        # print what's worth a look
node tools/strayflow.mjs big.pcap -o big.strayflow.gz     # and save it for the viewer
ssh router tcpdump -i eth0 -w - | node tools/strayflow.mjs -
```

A 5.6 GB capture took 19 seconds and 204 MB of memory, and became a 1.4 MB file. That file holds the sessions with their names, certificates and HTTP request lines, but no packet contents.

## Carving a big capture down

`strayflow carve` turns a huge, noisy capture into a small one with just what an investigator needs, as a real pcap of the original packets and timestamps that opens in Wireshark:

```sh
node tools/strayflow.mjs carve big.pcap -o carved.pcap --manifest carved.csv
node tools/strayflow.mjs carve big.pcapng -o carved.pcap --min-score high --no-dragnet
```

It runs the same rules as the viewer and keeps every session of each conversation that scores at least `--min-score` (`medium`, 40, by default; `high` is 60, or give a number). Ordinary traffic can score too, usually 25 or less, so the cut is never "anything above zero". The **dragnet**, on by default, adds two things for each flagged session: the flagged host's own traffic from `--window` before it to `--window` after it (5 minutes by default), and any other host's traffic to the same destination, by address or by a name it was seen under (popular sites' names don't count). It also keeps the few sessions the score was worked out from, such as the DNS answer that named the destination and the other attempts in a sweep or scan, so the carved file scores the same when it's opened again. carve reads the file back at the end and says whether it does.

The capture is read twice and never held in memory. pcap stays pcap with its own header; pcapng becomes pcap, unless its interfaces mix link types, which only pcapng can hold. `--manifest` writes a CSV with one row per kept session: endpoints, ports, score, tags and why it was kept (flagged, context, or dragnet with the session that pulled it in). An "export flagged as pcap" button in the viewer is planned, built on the same code (`src/carve.js`).

**Zeek logs** open in the viewer too. `conn.log` is enough; select `dns.log`, `ssl.log`, `http.log` and `x509.log` along with it for names, TLS details, requests and certificates. Tab-separated and JSON logs both work. The logs only have totals per session, so the timeline is an estimate, and check-ins inside one connection can't be seen.
