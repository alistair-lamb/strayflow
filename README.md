# strayflow

**See where a capture's traffic went, and which of it deserves a closer look. Runs offline, in one HTML file.**

Drop in a pcap, a pcapng or Zeek logs and every conversation becomes a band in an animated Sankey diagram: source, service, destination. Each one gets a triage score, so the odd ones rise to the top. Parsing happens in your browser, and the capture never leaves your machine.

![strayflow finding a beacon in the demo capture](docs/demo.gif)

**[Try the live demo](https://alistair-lamb.github.io/strayflow/dist/strayflow.html)** (it opens with a made-up home network), or download the HTML file from the [latest release](https://github.com/alistair-lamb/strayflow/releases/latest) and open it.

## Does it find anything?

**33 of 37 public malware captures raise a warning, and in all 33 the infection ranks above every ordinary conversation.** 32 reach medium and 18 reach high, on behavior alone, without the built-in threat lists. [Every capture, its score, and how it was tested](docs/test-results.md).

The rules were tuned on these captures, so the fairer numbers are these: scored with points tuned without that malware family, 31 of 37 reach medium. The last 11 captures were scored once before any tuning on them, and 9 warned but only 4 reached medium.

**What it misses:** quiet C2 on an ordinary domain. One connection to a normal-looking name with a valid certificate scores 0, and an endpoint tool is the better place to catch it. The score ranks leads. It doesn't give verdicts.

## What it does

- **Finds the odd ones:** beacons, missing DNS lookups, homemade certificates, DNS tunnels, scans, Kerberoasting, lateral movement and more. Every score shows what added up to it. [All the rules](docs/scoring.md)
- **Replays the capture:** drag across the timeline to see any slice, or press play.
- **Filters by typing or clicking:** `src:192.168.1.0/24 dport:443 !host:*github*`. [Filter syntax](docs/using.md#filter-syntax)
- **Shows one host at a time:** a graph of everything it talked to, worst at the top.
- **Turns a finding into a hunt:** queries for Splunk, Microsoft Sentinel and Defender, and CrowdStrike LogScale. [Hunt export](docs/hunt.md)
- **Knows some of the bad guys:** a small offline threat list, plus your own. [Threat intel](docs/threat-intel.md)
- **Handles big files:** the command line got through a 5.6 GB capture in 19 seconds, and can carve out just the suspicious part. [Command line](docs/command-line.md)

## Run it

**In the browser:** open the page and drag a capture onto it. There's nothing to install. To make one:

```sh
sudo tcpdump -i en0 -w home.pcap
```

**On the command line** (Node 20 or newer):

```sh
npx strayflow capture.pcap                               # what's worth a look
npx strayflow hunt capture.pcap --lang spl               # hunt queries for what scored
npx strayflow carve big.pcap -o small.pcap               # only the suspicious part
```

No capture handy? [Here are some public ones](docs/using.md#sample-captures-to-try).

## More

[Using it](docs/using.md) · [How the score works](docs/scoring.md) · [Test results](docs/test-results.md) · [Hunt export](docs/hunt.md) · [Command line](docs/command-line.md) · [Threat intel](docs/threat-intel.md) · [How it works, building it, and its limits](docs/how-it-works.md)

**Next up:** two captures side by side, to see what's new.

## Background

strayflow rebuilds an idea from traffic Sankey visualizations I made in Splunk around 2015, this time as a standalone tool that runs offline on a raw capture. It was called flowloom at first.

## License

MIT. JA4 was created by John Althouse and published by [FoxIO](https://github.com/FoxIO-LLC/ja4) under the BSD 3-Clause license; `src/ja4.js` is an independent implementation of JA4 only, not of JA4+. d3 and d3-sankey are ISC-licensed; their license files are in `vendor/`.

`lists/top-sites.txt` is derived from the [Majestic Million](https://majestic.com/reports/majestic-million) (CC BY 3.0) and Cisco Umbrella's Top 1M, by way of the [MISP warning lists](https://github.com/MISP/misp-warninglists), filtered and merged. Remote-access vendors are filtered out with the help of [LOLRMM](https://lolrmm.io/). `lists/dynamic-dns.txt` comes from the MISP warning lists (CC0). `lists/owner-networks.txt` is picked by hand from the owners' published ranges. `lists/intel.json` draws on Spamhaus DROP (c) The Spamhaus Project, abuse.ch, ESET, Volexity, Zscaler and Cisco Talos; their licenses are in [`lists/intel-sources.md`](lists/intel-sources.md).
