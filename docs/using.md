# Using strayflow

[← strayflow](../README.md)

## Everything it does

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshot-dark.png">
  <img alt="strayflow overview of the demo capture" src="screenshot.png">
</picture>

| | |
|---|---|
| **Sankey of conversations** | Each band is a conversation: same source IP, destination IP, destination port and protocol. Its width is bytes, bytes sent, bytes received, packets or sessions (you choose), on a linear, √ or log scale so small flows stay visible. |
| **Trace and drill down** | Hover any band or node to light up its full path. Click it for the details: bytes and packets in each direction, every session with its timing and TCP state, DNS names, TLS SNI and ALPN, HTTP requests and user agents, and the source MAC for local hosts. |
| **Names, not just IPs** | Destinations are labeled from DNS answers seen in the capture, falling back to TLS or QUIC SNI and HTTP `Host`. So names show up even when the browser encrypts its DNS. |
| **Timeline replay** | A mirrored sent/received histogram sits under the chart. Drag across it to pick a time window and the Sankey re-flows to show only that slice; the window goes into the filter bar as `time:03:04:01Z-03:09:01Z`. Times are in UTC by default; the button under ▶ switches to this computer's clock. Press ▶ to replay the whole capture through a sliding window. |
| **Query bar** | `src:192.168.1.0/24 dport:443 host:*github* !proto:udp bytes>1M`, with autocomplete from the capture's own values. It holds the whole filter: clicking a node writes into it, and ↶ (or the browser's Back) undoes the last change. [Clicks](#clicks-and-the-filter-bar). |
| **Built-in triage** | Conversations get tags for beaconing, missing DNS lookups, odd TLS and more. Each tag adds points, and "Worth a look" puts whatever stacks up the most at the top. [How the score works](scoring.md). |
| **Threat intel** | Checks certificates, addresses and names against a built-in list of known-bad ones, offline. Drop in a ThreatFox export to add your own. [Details](threat-intel.md). |
| **Hide what you know** | One click hides traffic to 10,000 popular sites. Add your own text file of domains, IP addresses and ranges to hide those too. Anything that scores high stays visible. |
| **Layer 2 too** | Non-IP frames are counted by type (ARP, LLDP, LLC…); hover the count for the breakdown. ARP is parsed, and an IP address claimed by more than one MAC is flagged as possible ARP spoofing. |
| **Hide the noise** | One click hides broadcast and multicast traffic, detected from the destination MAC as well as the IP range. |
| **Light or dark** | Light by default, dark one click away; the choice is remembered. |
| **Fits the screen** | A capture with more than one screen holds splits into pages instead of growing. Each page has a share of the destinations plus every source and service that talks to them, so both ends of every band are always in view, and page 1 has the highest scores. Turn pages with the arrows under the diagram or ← →. |
| **Host graph** | Click a host, then **Host graph**, to see one machine at a time: it sits in the middle with everything it talked to on a ring around it, worst at the top, filling the window. Hosts are sized by traffic and coloured by their worst score; links are coloured the same way and get thicker with traffic, both on a log scale. Labels stay level and never overlap: a link is labelled when it scores or uses something other than 443/tcp, 80/tcp or 53/udp, and anything without room shows when you hover it. Click a neighbour for its details, and **Put it in the middle** (or double-click it) to move the graph to it; the breadcrumb at the top, **‹ Back** or Backspace steps back. The timeline at the bottom works the same as for the Sankey: drag a window to see what the host was doing then, or press ▶ to slide that window through the capture and watch connections come and go. **← Sankey** goes back to where you were, with the timeline as you left it. |
| **Look it up** | A host's panel, a connection's details and a right-click on a host give links to its page on VirusTotal, AbuseIPDB, urlscan.io and Shodan, for the address and any name it was seen under, plus Copy. [Details](#look-up-links). |
| **Inside the handshake** | JA4 fingerprints for TLS and QUIC, and server certificates up to TLS 1.2. Click a fingerprint to see everything that client software talked to. |
| **Zeek logs and huge captures** | Open `conn.log` directly, or use the [command line](command-line.md) to turn gigabytes into a small file that opens in seconds. |
| **Export and share** | The diagram as PNG or SVG, the view as JSON, or a link to the view. [Links](#links-to-a-view). |

## Filter syntax

Different fields must all match. Repeating a field, or a comma between values, means either value. Put `!` in front to exclude.

| Field | Matches | Examples |
|---|---|---|
| `src` `dst` `ip` | source, destination or either address: exact, CIDR, glob, or a hostname | `src:192.168.1.0/24` `src:10.0.0.5,10.0.0.6` `dst:*.github.com` |
| `sport` `dport` `port` | ports, ranges, lists | `dport:443` `dport:8000-9000` `port:53,853` |
| `svc` | service (port/protocol or its name) | `svc:443/udp` `svc:https` |
| `proto` | `tcp`, `udp`, `icmp`, or a protocol number | `!proto:icmp` |
| `host` `sni` | DNS name, TLS SNI or HTTP Host (substring or glob) | `host:*google*` `sni:api.github.com` |
| `method` `uri` `ua` | HTTP request method, path and user agent | `method:POST` `uri:*firmware*` |
| `ja4` | TLS client fingerprint, from the start or as a glob | `ja4:t13d1516h2` |
| `cert` | certificate subject, issuer, name, SHA-256 or SHA-1 | `cert:*AsyncRAT*` |
| `bytes` `sent` `recv` `packets` `sessions` | size tests on whole conversations | `bytes>1M` `sent>500k` `sessions>=10` |
| `score` | triage score, 0 to 100 | `score>=60` |
| `tag` | triage tag (names are in the table below) | `tag:periodic` `!tag:http` |
| `time` | the time window; the timeline writes it when you drag, and typing it moves the timeline. `Z` means UTC, and a time can name its zone (`-08:00`); a bare time is in the zone the page shows (UTC, or Local). Dates appear when the capture runs past midnight; captures under two minutes get milliseconds | `time:03:04:01Z-03:09:01Z` `time:19:04-19:09-08:00` `time:2026-12-13T23:58:00Z-2026-12-14T00:03:00Z` |

A bare word searches addresses, names, SNI, and HTTP hosts and paths. Press `/` to jump to the filter bar, `Esc` to clear the selection, and `Space` to play or pause.

## Links to a view

**Copy link** (the 🔗 by the filter bar, or Export → Copy link to this view) gives an address that opens this view: the filter with its time window, the page, Bytes/Sent/…, Lin/√/Log, By source/By service, and in the host graph which host is in the middle. It all sits after the `#`, which browsers never send to a server. The time window travels as seconds from the start of the capture, so it opens on the same moment in any time zone, shown in UTC or on the reader's own clock. No traffic or capture data is in it, only an 8-digit fingerprint of the capture (from its packet count, first and last packet times and first and last sessions), so the view can wait for the right capture:

- Opened on the capture it was made from, the view applies at once.
- Opened anywhere else, it says "Load the capture this link was made from" and applies when that capture is loaded.
- Loading a different capture shows a warning and asks before applying the view.

The address bar follows the view as you change it, so the browser's Back and Forward step through your views and a bookmark keeps one. A drag or a play of the timeline is one step, written when it ends. Opening another capture is a step too: Back to a view from the capture before asks first, since that capture is no longer open, and the page asks before you leave it with a capture of your own open. A link written by hand, with no fingerprint, applies to the demo and to the first capture you open.

## Time zones

strayflow shows times in UTC, like the capture's own timestamps, Zeek and most SIEMs, so a time read off the page matches the logs and means the same to a colleague anywhere. **Local** (under ▶) switches the timeline, the panel and the time term to this computer's clock; the choice is remembered in this browser and changes only how times are shown, never the window. Links carry the window in a zone-free form, and a time term with `Z` or an offset reads the same everywhere. A bare time like `time:19:04-19:09` is read in the zone the page shows, so add the zone when you paste one to someone else.

## Clicks and the filter bar

The filter bar is the only place the filter lives, and clicks edit it, so what you see is always what's written there.

- Click a source, service or destination to filter to it. It sets `src:`, `svc:` or `dst:` and replaces only that part: with `dport:443` typed, clicking a source gives `dport:443 src:192.168.1.195`. Its panel opens too.
- Hold Shift and click several to have any of them (`src:a,b`). They apply when you let go of Shift.
- Click the same node again, or press Esc, to take out what the click added.
- ↶ by the filter bar undoes the last change, whether you clicked or typed it. It's the browser's Back, so Alt+← (⌘[ on a Mac) does the same and Forward redoes it; ↶ stops at the capture you opened. ✕ clears everything.
- In a node's panel, **Hide this** adds `!dst:…` (or the matching field) and **Clear filter** takes out only that node's part.
- Clicking anywhere on a band selects it and opens its details; it doesn't change the filter. Thin bands are easy to hit too. Click empty space, or press Esc, to let go.
- Dragging on the timeline writes the window into the bar as a `time:` term; editing or deleting the term moves the timeline, and double-clicking the timeline takes it out. A whole drag is one step for ↶. A window outside the capture, or a second `time:` term, turns the bar red and says why. On a narrow screen ↶ and 🔗 leave the bar to give it room: use the browser's Back, and Export → Copy link.

Everything follows the filter: the diagram and its pages, the panel (after every change, a click, a typed edit, Back, Esc or a new time window), and the exports. An ARP warning has an address but no ports or services, so only `ip:`, `src:`, `dst:` and plain words apply to it; the panel says when the filter leaves one out.

## Hiding popular sites

**Hide popular sites** uses a built-in list of 10,000 sites, plus networks that only Google, Apple and Microsoft 365 use, for connections with no name. Clouds and CDNs anyone can rent (AWS, Azure, Google Cloud, Cloudflare, Fastly, Akamai) are never hidden by address. **Add your own list** takes a text file, one entry per line:

```
# comments are fine
example.com          # and its subdomains
10.20.0.0/16
203.0.113.7
!docs.example.com    # never hide this one
```

Popular isn't the same as safe, so the built-in list leaves out sites where anyone can host content or run a command channel (GitHub, Dropbox, Discord, the big clouds), the makers of remote-access tools, and anything on a threat feed. A name that merely sounds like one of those is left out until someone has checked it. Hiding also has limits:

- A conversation that scores 60 or more stays visible.
- If a site's name came only from the client's own SNI or Host header, which malware can fake, a medium score keeps it visible. The same goes for matches by network. A low score still hides, so an app polling a popular site, or a browser using DNS over HTTPS, doesn't clutter the view.
- A popular site with a self-signed certificate always stays visible, because that could be someone in the middle. So does anything on a threat list.

Your list stays in the browser and is forgotten when you close the page. **Update the built-in lists**, in the same menu, downloads the newest ones from this repository. That click is the only time strayflow goes online, and it sends nothing. (The [live demo](https://alistair-lamb.github.io/strayflow/dist/strayflow.html) also gets the newest threat intel when it opens; your own copy doesn't.) The built-in lists are made by `tools/make_sitelist.py` and `tools/make_dyndns.py`, which also document the sources.

**How it all stays current:** a GitHub job refreshes the threat intel every day. Another one rebuilds everything on the 1st of each month and proposes the changes, and once a person has looked them over, that becomes a new release.

## Look-up links

The look-ups are plain links. strayflow never sends an address or a name anywhere by itself: nothing leaves your machine until you click one, and then only that one indicator, to that one site, in a new tab that isn't told which page sent it (`rel="noopener noreferrer"`). Inside addresses (private, loopback, link-local, carrier-grade NAT, multicast, IPv6 unique local) get no address look-ups, since they mean nothing outside your network; a public name seen for them still gets its own. **Copy** puts the indicator on the clipboard, for when a link can't open.

| Site | Addresses | Names |
|---|---|---|
| VirusTotal | `virustotal.com/gui/ip-address/<ip>` | `virustotal.com/gui/domain/<name>` |
| AbuseIPDB | `abuseipdb.com/check/<ip>` | |
| urlscan.io | search `ip:"<ip>"` | search `domain:"<name>"` (scans that contacted it) |
| Shodan | `shodan.io/host/<ip>` | |

Pulling reputation scores in automatically, with your own API keys, could come later as an opt-in setting. It isn't there now.

## Sample captures to try

These are real malware traffic captures published for training. They aren't included in this repo; download them from the source. They can contain live malware payloads, so open them in a VM or on a machine you don't mind, and expect your antivirus to complain.

- [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/training-exercises.html): Brad Duncan's traffic-analysis exercises and infection captures
- [Active Countermeasures, "Malware of the Day"](https://www.activecountermeasures.com/): lab captures of C2 frameworks, with 1-hour and 24-hour pcaps that make beaconing obvious
- [brett-fitz/malware-pcap](https://github.com/brett-fitz/malware-pcap): captures of common commodity malware (AgentTesla, FormBook, LokiBot, RedLine, SquirrelWaffle) with sandbox reports and IOCs
- [Wireshark sample captures](https://wiki.wireshark.org/SampleCaptures): protocol samples of every kind
