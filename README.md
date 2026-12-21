# strayflow

Formerly flowloom.

**Runs entirely offline in one HTML file. Your capture never leaves your machine.**

Drop a `.pcap`, a `.pcapng` or Zeek logs into strayflow and every conversation becomes an animated Sankey diagram: source hosts → services → destinations. Filter it, scrub through time, and click any band for the full connection details. There's no server, no install and no upload; parsing happens in your browser.

![strayflow replaying a capture](docs/demo.gif)

## Try it

- **Live demo:** open `dist/strayflow.html` (or the GitHub Pages link) and it starts with a synthetic home-network capture already loaded.
- **Your own traffic:** click **Open capture** or drag a file onto the page: a capture, Zeek logs, or either one gzipped. Parsing runs in a Web Worker in your browser, so the file never leaves your machine.

To capture your own:

```sh
sudo tcpdump -i en0 -w home.pcap          # or: tshark -i eth0 -w home.pcapng
```

### Sample captures to try

These are real malware traffic captures published for training. They aren't included in this repo; download them from the source. They can contain live malware payloads, so open them in a VM or on a machine you don't mind, and expect your antivirus to complain.

- [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/training-exercises.html): Brad Duncan's traffic-analysis exercises and infection captures
- [Active Countermeasures, "Malware of the Day"](https://www.activecountermeasures.com/): lab captures of C2 frameworks, with 1-hour and 24-hour pcaps that make beaconing obvious
- [brett-fitz/malware-pcap](https://github.com/brett-fitz/malware-pcap): captures of common commodity malware (AgentTesla, FormBook, LokiBot, RedLine, SquirrelWaffle) with sandbox reports and IOCs
- [Wireshark sample captures](https://wiki.wireshark.org/SampleCaptures): protocol samples of every kind

## What it does

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshot-dark.png">
  <img alt="strayflow overview of the demo capture" src="docs/screenshot.png">
</picture>

| | |
|---|---|
| **Sankey of conversations** | Each band is a conversation: same source IP, destination IP, destination port and protocol. Its width is bytes, bytes sent, bytes received, packets or sessions (you choose), on a linear, √ or log scale so small flows stay visible. |
| **Trace and drill down** | Hover any band or node to light up its full path. Click it for the details: bytes and packets in each direction, every session with its timing and TCP state, DNS names, TLS SNI and ALPN, HTTP requests and user agents, and the source MAC for local hosts. |
| **Names, not just IPs** | Destinations are labeled from DNS answers seen in the capture, falling back to TLS or QUIC SNI and HTTP `Host`. So names show up even when the browser encrypts its DNS. |
| **Timeline replay** | A mirrored sent/received histogram sits under the chart. Drag across it to pick a time window and the Sankey re-flows to show only that slice; the window goes into the filter bar as `time:03:04:01Z-03:09:01Z`. Times are in UTC by default; the button under ▶ switches to this computer's clock. Press ▶ to replay the whole capture through a sliding window. |
| **Query bar** | `src:192.168.1.0/24 dport:443 host:*github* !proto:udp bytes>1M`, with autocomplete from the capture's own values. It holds the whole filter: clicking a node writes into it, and ↶ (or the browser's Back) undoes the last change. [Clicks](#clicks-and-the-filter-bar). |
| **Built-in triage** | Conversations get tags for beaconing, missing DNS lookups, odd TLS and more. Each tag adds points, and "Worth a look" puts whatever stacks up the most at the top. [How the score works](#how-the-score-works). |
| **Threat intel** | Checks certificates, addresses and names against a built-in list of known-bad ones, offline. Drop in a ThreatFox export to add your own. [Details](#threat-intel). |
| **Hide what you know** | One click hides traffic to 10,000 popular sites. Add your own text file of domains, IP addresses and ranges to hide those too. Anything that scores high stays visible. |
| **Layer 2 too** | Non-IP frames are counted by type (ARP, LLDP, LLC…); hover the count for the breakdown. ARP is parsed, and an IP address claimed by more than one MAC is flagged as possible ARP spoofing. |
| **Hide the noise** | One click hides broadcast and multicast traffic, detected from the destination MAC as well as the IP range. |
| **Light or dark** | Light by default, dark one click away; the choice is remembered. |
| **Fits the screen** | A capture with more than one screen holds splits into pages instead of growing. Each page has a share of the destinations plus every source and service that talks to them, so both ends of every band are always in view, and page 1 has the highest scores. Turn pages with the arrows under the diagram or ← →. |
| **Host graph** | Click a host, then **Host graph**, to see one machine at a time: it sits in the middle with everything it talked to on a ring around it, worst at the top, filling the window. Hosts are sized by traffic and coloured by their worst score; links are coloured the same way and get thicker with traffic, both on a log scale. Labels stay level and never overlap: a link is labelled when it scores or uses something other than 443/tcp, 80/tcp or 53/udp, and anything without room shows when you hover it. Click a neighbour for its details, and **Put it in the middle** (or double-click it) to move the graph to it; the breadcrumb at the top, **‹ Back** or Backspace steps back. The timeline at the bottom works the same as for the Sankey: drag a window to see what the host was doing then, or press ▶ to slide that window through the capture and watch connections come and go. **← Sankey** goes back to where you were, with the timeline as you left it. |
| **Look it up** | A host's panel, a connection's details and a right-click on a host give links to its page on VirusTotal, AbuseIPDB, urlscan.io and Shodan, for the address and any name it was seen under, plus Copy. [Details](#look-up-links). |
| **Inside the handshake** | JA4 fingerprints for TLS and QUIC, and server certificates up to TLS 1.2. Click a fingerprint to see everything that client software talked to. |
| **Zeek logs and huge captures** | Open `conn.log` directly, or use the [command line](#big-captures-and-the-command-line) to turn gigabytes into a small file that opens in seconds. |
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

### Links to a view

**Copy link** (the 🔗 by the filter bar, or Export → Copy link to this view) gives an address that opens this view: the filter with its time window, the page, Bytes/Sent/…, Lin/√/Log, By source/By service, and in the host graph which host is in the middle. It all sits after the `#`, which browsers never send to a server. The time window travels as seconds from the start of the capture, so it opens on the same moment in any time zone, shown in UTC or on the reader's own clock. No traffic or capture data is in it, only an 8-digit fingerprint of the capture (from its packet count, first and last packet times and first and last sessions), so the view can wait for the right capture:

- Opened on the capture it was made from, the view applies at once.
- Opened anywhere else, it says "Load the capture this link was made from" and applies when that capture is loaded.
- Loading a different capture shows a warning and asks before applying the view.

The address bar follows the view as you change it, so the browser's Back and Forward step through your views and a bookmark keeps one. A drag or a play of the timeline is one step, written when it ends. Opening another capture is a step too: Back to a view from the capture before asks first, since that capture is no longer open, and the page asks before you leave it with a capture of your own open. A link written by hand, with no fingerprint, applies to the demo and to the first capture you open.

### Time zones

strayflow shows times in UTC, like the capture's own timestamps, Zeek and most SIEMs, so a time read off the page matches the logs and means the same to a colleague anywhere. **Local** (under ▶) switches the timeline, the panel and the time term to this computer's clock; the choice is remembered in this browser and changes only how times are shown, never the window. Links carry the window in a zone-free form, and a time term with `Z` or an offset reads the same everywhere. A bare time like `time:19:04-19:09` is read in the zone the page shows, so add the zone when you paste one to someone else.

### Clicks and the filter bar

The filter bar is the only place the filter lives, and clicks edit it, so what you see is always what's written there.

- Click a source, service or destination to filter to it. It sets `src:`, `svc:` or `dst:` and replaces only that part: with `dport:443` typed, clicking a source gives `dport:443 src:192.168.1.195`. Its panel opens too.
- Hold Shift and click several to have any of them (`src:a,b`). They apply when you let go of Shift.
- Click the same node again, or press Esc, to take out what the click added.
- ↶ by the filter bar undoes the last change, whether you clicked or typed it. It's the browser's Back, so Alt+← (⌘[ on a Mac) does the same and Forward redoes it; ↶ stops at the capture you opened. ✕ clears everything.
- In a node's panel, **Hide this** adds `!dst:…` (or the matching field) and **Clear filter** takes out only that node's part.
- Clicking anywhere on a band selects it and opens its details; it doesn't change the filter. Thin bands are easy to hit too. Click empty space, or press Esc, to let go.
- Dragging on the timeline writes the window into the bar as a `time:` term; editing or deleting the term moves the timeline, and double-clicking the timeline takes it out. A whole drag is one step for ↶. A window outside the capture, or a second `time:` term, turns the bar red and says why. On a narrow screen ↶ and 🔗 leave the bar to give it room: use the browser's Back, and Export → Copy link.

Everything follows the filter: the diagram and its pages, the panel (after every change, a click, a typed edit, Back, Esc or a new time window), and the exports. An ARP warning has an address but no ports or services, so only `ip:`, `src:`, `dst:` and plain words apply to it; the panel says when the filter leaves one out.

## How the score works

The score adds up a conversation's tags and stops at 100. Click a conversation to see what added up.

| Tag | Points | Set when |
|---|---|---|
| `name-poison` | 45 | one machine answered LLMNR or NetBIOS name lookups for 3 or more different names, or for `wpad`, the way Responder and Inveigh catch logins. A machine normally answers only for its own name |
| `zerologon` | 55 | one client tried to open a Netlogon secure channel 20 or more times (NetrServerAuthenticate, 2 or 3), the Zerologon exploit (CVE-2020-1472) |
| `smbghost` | 55 | an SMB 3.1.1 compression header with an impossible size, the SMBGhost exploit (CVE-2020-0796) |
| `dcsync` | 50 | a machine that isn't a domain controller asked for directory replication (DRSUAPI GetNCChanges). When the capture starts after the RPC bind, DCSync's call pattern (DRSBind, DRSCrackNames, GetNCChanges on a sealed connection to a dynamic port) counts too. Domain controllers are the hosts serving Kerberos, LDAP, Netlogon or DRSUAPI in the capture |
| `dcshadow` | 50 | a machine that isn't a domain controller registered itself as one over LDAP (an nTDSDSA object or a GC/ service name) or asked a DC to replicate from it (DRSReplicaAdd) |
| `dpapi-domain-key` | 50 | a client asked for the domain's DPAPI backup key secret (G$BCKUPKEY), as Mimikatz lsadump::backupkeys and SharpDPAPI do |
| `sigred` | 50 | a DNS reply over TCP of 60,000 bytes or more, which the SIGRed exploit (CVE-2020-1350) needs |
| `kerberoast` | 45 | a client asked the domain controller for tickets to 3 or more service accounts with only RC4 encryption on offer, the way Rubeus and Impacket's GetUserSPNs do. Windows itself asks for AES first |
| `log-clear` | 40 | a client told the Event Log service on another machine to clear a log (ElfrClearELFW, EvtRpcClearLog) |
| `printer-bug` | 40 | a client asked a domain controller's print spooler for change notices (RpcRemoteFindFirstPrinterChangeNotification), the SpoolSample coercion |
| `rc4-downgrade` | 40 | a Kerberos logon offered AES and the domain controller answered in RC4, as under Skeleton Key (or for an account with no AES keys) |
| `clear-login` | 40 | a password went to a public mail or FTP server unencrypted (SMTP or POP3 AUTH, FTP USER and PASS, IMAP LOGIN) |
| `no-ua` | 40 | an HTTP request to a public server didn't say what sent it, judged only when its headers were captured whole. Operating systems' own connectivity checks (Windows, Apple, Android, Firefox, Ubuntu) don't count |
| `admin-sweep` | 40 | one inside machine reached remote-admin ports (SMB, RPC, RDP, WinRM, SSH, Telnet, VNC) on 8 or more other inside machines, the way an attacker spreads. Admins do this too |
| `icmp-tunnel` | 35 | 20 or more pings to one address that average over 200 bytes, or add up to over 50 KB. An ordinary ping carries 32 to 56 bytes |
| `kerb-spray` | 35 | one client sent Kerberos logons (AS-REQ) for 8 or more different accounts, the way kerbrute sprays passwords or enumerates users |
| `brute-force` | 35 | one client opened 20 or more short (under 10 s), small sessions to a login service on one server: SSH, RDP, SMB, FTP, Telnet, mail, LDAP, VNC, WinRM or a database |
| `port-scan` | 35 | one client tried 50 or more TCP ports on one server |
| `no-dns` | 35 | a public IP is contacted without looking up a name first, or an HTTP request names the bare IP as its host. Not counted for public DNS resolvers like 1.1.1.1 or for video calls (STUN) |
| `dns-tunnel` | 35 | one client's plain DNS, across every resolver it used, asked for 20 or more different long names (typically 24+ characters before the domain) under one domain, or 10 or more names that are mostly TXT, NULL, CNAME or MX lookups. Popular domains are left out. DNS over HTTPS or TLS hides this |
| `nx-burst` | 30 | plain DNS got "no such domain" back for 10 or more different domains, the way malware with a domain generation algorithm (DGA) hunts for its server. Single-label names, local names and popular domains don't count |
| `ntlm-spread` | 30 | one machine signed in over SMB with NTLM to 5 or more others, the pattern of pass the hash. Domain machines normally use Kerberos. Only visible while SMB isn't encrypted |
| `admin-share` | 30 | a client opened C$, ADMIN$ or another hidden admin share on another machine, the way PsExec and its relatives start programs remotely |
| `rc4-logon` | 30 | a Kerberos logon offered only RC4, as overpass-the-hash does (Rubeus asktgt /rc4). Very old systems do too |
| `remote-wmi` | 30 | a client signed in to WMI on another machine (IWbemLevel1Login), as wmiexec does |
| `remote-service` | 30 | a client used the Service Control Manager (svcctl) on another machine, over an SMB pipe or RPC directly, the way PsExec, Impacket and Cobalt Strike start code remotely |
| `remote-task` | 30 | a client used the task scheduler (atsvc or ITaskSchedulerService) on another machine |
| `same-path` | 30 | one client asked three or more sites for the same page, the way FormBook hides among decoys |
| `plain-443` | 30 | something other than TLS on port 443 |
| `dyn-dns` | 30 | the destination has a dynamic DNS or tunnel name |
| `self-signed` | 25 | the server's certificate vouches for itself |
| `long-cert` | 25 | the certificate is valid for longer than any public authority may issue (over five years) |
| `new-cert` | 15 | the certificate was issued less than three days before the session, and the site isn't on the popular list. Only visible on TLS 1.2 and older, where the certificate isn't encrypted |
| `heartbeat` | 25 | a timer is ticking inside one open connection, TCP or QUIC. Not counted for well-known popular services, judged by name, or for encrypted DNS to a public resolver |
| `periodic` | 20 | sessions start on a steady timer |
| `jittered` | 20 | sessions start on a timer with random jitter, and each one is small |
| `no-sni` | 20 | TLS without a server name, judged only when the whole ClientHello was captured. Not counted for public DNS resolvers |
| `tls-port` | 15 | TLS on a port that rarely carries it, unless it runs inside a proxy tunnel (HTTP CONNECT) |
| `upload` | 15 | over 1 MB sent, and more than three times what came back |
| `old-browser` | 15 | the user agent claims a browser version over two years older than the capture, or one that hadn't come out yet |
| `script-ua` | 10 | the user agent is a scripting tool or library, like curl, Python or PowerShell |
| `same-size` | 10 | nearly every session sent the same small amount |
| `http` | 10 | HTTP in the clear |
| `remote-dcom` | 30 | a client created MMC20.Application, ShellWindows or ShellBrowserWindow on another machine (the classes Impacket's dcomexec uses), or drove a remote DCOM object over IDispatch |
| `spooler-callback` | 20 | a client asked a print spooler for change notices and that machine then signed in back over SMB |
| `rpc-scan` | 20 | a full RPC endpoint listing (ept_lookup) with a large answer, or 50 or more lookups, as rpcdump and scanners make. Ordinary clients ask for one service |
| `tool-port` | 20 | TCP on an attack tool's default port, named in the tag: Metasploit 4444, Cobalt Strike team server 50050, Havoc team server 40056, Sliver multiplayer 31337, AsyncRAT 6606/7707/8808, Quasar 4782, Remcos 2404 (toward the internet only, as IEC 60870-5-104 uses it inside power-grid networks) |
| `random-name` | 15 | the destination's domain looks machine-made: 8+ hex digits, or 12+ letters with almost no vowels, and not on the popular list |
| `remote-pwd-reset` | 20 | a client set another account's password over SAMR (SamrSetInformationUser), as admins and Mimikatz's lsadump::setntlm do |
| `remote-eventlog` | 5 | context: a client read another machine's event logs |
| `dpapi-backup` | 5 | context: a client used the domain's DPAPI backup key service |
| `share-enum` | 5 | context: a client asked another machine for its share list (srvsvc) |
| `account-enum` | 5 | context: a client asked about users and groups (samr), the way BloodHound and `net user /domain` do |
| `remote-registry` | 5 | context: a client used the remote registry (winreg) |
| `ping-sweep` | 5 | context: one machine pinged 10 or more inside machines |
| `known-cert` | 60 | the certificate is on a list of malware servers' certificates |
| `known-bad` | 40 | the address or name was used by malware around the time of the capture |
| `bad-network` | 30 | the address is in a network Spamhaus lists as run or hijacked by criminals |

60 and up is high, 40 and up is medium. No behavior scores high on its own; only a known malware certificate does. The last three tags come from [threat lists](#threat-intel) and only ever add to the score. No list has everything, so behavior alone can still reach 100. Tags are worked out over the whole capture, so filtering or zooming in doesn't change them.

**It ranks leads. It doesn't give verdicts.** A web app polling on a timer can score 25, and malware that blends in can score 0 (see the [blind spot](#what-it-was-tested-on)).

### What it was tested on

37 public captures of infected machines: the 26 strayflow was developed on, plus 11 from [SpiderLabs' IOC collection](https://github.com/SpiderLabs/IOCs-IDPS) added afterwards. Each was scored as if mixed into 100 minutes of everyday traffic from the author's Mac (273 conversations).

**33 of 37 raise a warning, and in all 33 the C2 is at the top of the list,** above every ordinary conversation. 32 reach medium and 18 reach high. The everyday traffic itself never scored above 25.

| Capture | What gives it away | Score |
|---|---|---|
| [QuasarRAT](https://github.com/corelight/zeek-quasarrat-detector) | TLS on port 1337, self-signed | 100 |
| [AsyncRAT family](https://github.com/corelight/zeek-asyncrat-detector), 3 captures | TLS on odd ports, homemade certificates | 90 to 100 |
| [FormBook](https://github.com/brett-fitz/malware-pcap/tree/main/formbook), 4 captures | no user agent, the same page asked of many decoy sites | 80 to 100 |
| [Amadey](https://github.com/keithjjones/zeek-amadey-detector), 2 captures | HTTP to a raw IP, no user agent | 85 |
| [MuddyWater](https://github.com/SpiderLabs/IOCs-IDPS/tree/master/Blackwater_Muddywater) | HTTP to a raw IP, no user agent | 85 |
| [Merlin](https://github.com/zeek/zeek/tree/master/testing/btest/Traces/quic) | HTTP/3 over QUIC, a check-in every 15 s in one connection | 80 |
| [SquirrelWaffle](https://github.com/brett-fitz/malware-pcap/tree/main/squirrelwaffle), 1 of 3 captures | HTTP POSTs with no user agent | 80 |
| [VjWorm](https://github.com/SpiderLabs/IOCs-IDPS/tree/master/VjWorm) | a raw IP on port 3336, a timer in one connection | 70 |
| [RedLine](https://github.com/brett-fitz/malware-pcap/tree/main/redline), 2 captures | a raw IP on a high port, steady timer | 65 |
| [Gozi](https://github.com/corelight/zeek-gozi-detector) | several servers | 60 |
| [STRRAT](https://github.com/corelight/zeek-strrat-detector) | a check-in every 5 s in one connection | 60 |
| Artemis, Graftor, Hidden Tear and an unnamed loader ([SpiderLabs](https://github.com/SpiderLabs/IOCs-IDPS)) | HTTP with no user agent | 50 |
| [LokiBot](https://github.com/brett-fitz/malware-pcap/tree/main/lokibot), [TA505](https://github.com/SpiderLabs/IOCs-IDPS/tree/master/TA505) | HTTP to a raw IP | 45 |
| [AgentTesla](https://github.com/corelight/zeek-agenttesla-detector), 5 captures | stolen data mailed or uploaded by FTP, signing in without encryption | 40 to 45 |
| [NetSupport](https://github.com/corelight/zeek-netsupport-detector) | plain HTTP on port 443 | 40 |
| [Pterodo](https://github.com/SpiderLabs/IOCs-IDPS/tree/master/Pterodo) | a dynamic DNS name | 40 |
| [WsRat](https://github.com/SpiderLabs/IOCs-IDPS/tree/master/WsRat_Houdini) | port 6789, a steady timer, same-size check-ins | 40 |
| [njRAT](https://github.com/keithjjones/zeek-njrat-detector) | an ngrok tunnel | 30 |

These scores are from behavior alone, without the threat lists.

**How the points were set.** They were tuned on all 37, then tested by leaving out one malware family at a time and scoring it with points tuned without it: 31 of 37 reach medium that way. Before any tuning on them, the 11 SpiderLabs captures were scored once, blind: 9 of 11 warned and 4 reached medium. The checks that catch FormBook, SquirrelWaffle and AgentTesla were written with those captures in hand.

**It still misses things.** Four captures raise no warning. Two are SquirrelWaffle checking in over HTTPS to hacked WordPress sites, where TLS hides the missing user agent that gives the third away. ISRStealer and Krypton check in over plain HTTP with an ordinary browser user agent, so nothing about them stands out. Connections already open when the capture began are judged on less.

**Blind spot: quiet C2 on an ordinary domain.** One connection to a normal-looking name with a valid certificate scores 0, and that's unlikely to change. TLS hides the user agent and the requests, the certificate checks out, and JA4 fingerprints vary too much on real networks to score (6 of 12 seen in everyday traffic were unique to one host). The weak clues left, like a certificate issued days before or a name only one machine ever visits, need TLS 1.2 or a capture of many machines, so they aren't scored. An endpoint tool that can see which process opened the connection is the better place to look.

For beacons, a simulated 60-second timer is caught every time at ±30% jitter and about 80% of the time at ±50%. Randomly timed traffic is mistaken for a beacon less than 2% of the time.

## Big captures and the command line

The browser reads captures piece by piece, so size is limited by the number of packets, not the size of the file. For very large ones there is a command-line tool (Node 20 or newer, nothing to install):

```sh
node tools/strayflow.mjs big.pcap                        # print what's worth a look
node tools/strayflow.mjs big.pcap -o big.strayflow.gz     # and save it for the viewer
ssh router tcpdump -i eth0 -w - | node tools/strayflow.mjs -
```

A 5.6 GB capture took 19 seconds and 204 MB of memory, and became a 1.4 MB file. That file holds the sessions with their names, certificates and HTTP request lines, but no packet contents.

### Carving a big capture down

`strayflow carve` turns a huge, noisy capture into a small one with just what an investigator needs, as a real pcap of the original packets and timestamps that opens in Wireshark:

```sh
node tools/strayflow.mjs carve big.pcap -o carved.pcap --manifest carved.csv
node tools/strayflow.mjs carve big.pcapng -o carved.pcap --min-score high --no-dragnet
```

It runs the same rules as the viewer and keeps every session of each conversation that scores at least `--min-score` (`medium`, 40, by default; `high` is 60, or give a number). Ordinary traffic can score up to about 25, so the cut is never "anything above zero". The **dragnet**, on by default, adds two things for each flagged session: the flagged host's own traffic from `--window` before it to `--window` after it (5 minutes by default), and any other host's traffic to the same destination, by address or by a name it was seen under (popular sites' names don't count). It also keeps the few sessions the score was worked out from, such as the DNS answer that named the destination and the other attempts in a sweep or scan, so the carved file scores the same when it's opened again. carve reads the file back at the end and says whether it does.

The capture is read twice and never held in memory. pcap stays pcap with its own header; pcapng becomes pcap, unless its interfaces mix link types, which only pcapng can hold. `--manifest` writes a CSV with one row per kept session: endpoints, ports, score, tags and why it was kept (flagged, context, or dragnet with the session that pulled it in). An "export flagged as pcap" button in the viewer is planned, built on the same code (`src/carve.js`).

**Zeek logs** open in the viewer too. `conn.log` is enough; select `dns.log`, `ssl.log`, `http.log` and `x509.log` along with it for names, TLS details, requests and certificates. Tab-separated and JSON logs both work. The logs only have totals per session, so the timeline is an estimate, and check-ins inside one connection can't be seen.

## Hunt export

Found something in one capture? **Export hunt**, in a flagged conversation's details, writes queries that look for the same thing across a whole SIEM; **Export → Hunt queries for this view** does it for every flagged conversation on screen. On the command line:

```sh
node tools/strayflow.mjs hunt capture.pcap --lang spl        # or spl-zeek, kql, cql
node tools/strayflow.mjs hunt capture.pcap --lang kql --min-score high --field src_ip=LocalIP
```

| Language | Searches |
|---|---|
| `spl` | Splunk, through the CIM data models: `Network_Traffic`, `Web`, `Network_Resolution`, `Certificates` |
| `spl-zeek` | Splunk, over Zeek's conn, http, dns, ssl and x509 logs |
| `kql` | Microsoft Sentinel and Defender: `DeviceNetworkEvents`, `CommonSecurityLog`, `DnsEvents` |
| `cql` | CrowdStrike Falcon LogScale: `NetworkConnectIP4`, `DnsRequest` |

Each query hunts the pattern that made the conversation score, not just its address: a beacon becomes connections to that destination grouped by host and checked for the same interval (within strayflow's tolerance); a user agent becomes the exact string plus the rule behind it (no user agent, a scripting tool, an old browser); a certificate becomes its fingerprint plus the self-signed and brand-new rule; scans, sweeps, DNS tunnelling, bursts of made-up names and password guessing use strayflow's own thresholds. Every query starts with a comment saying what strayflow saw, the score and tags and the capture's dates, then the values to change: the address or name, the thresholds and how far back to look.

**Limits.** Field names vary between environments. Every field has a role you can rename, in the dialog's "Your field names" or with `--field role=name` (`strayflow hunt --fields` lists them). Where a source doesn't record something (JA4 isn't in the CIM, Falcon's sensor events have no user agents or certificates), the query says so in a comment rather than inventing a field. The LogScale beacon check only has the average gap to go on, not each gap's jitter. The queries follow each product's documented syntax and are checked for it (the KQL with Microsoft's own parser, `node tools/check_hunt.mjs`), but they haven't been run against a live Splunk, Sentinel or LogScale, so treat them as a starting point.

## Look-up links

The look-ups are plain links. strayflow never sends an address or a name anywhere by itself: nothing leaves your machine until you click one, and then only that one indicator, to that one site, in a new tab that isn't told which page sent it (`rel="noopener noreferrer"`). Inside addresses (private, loopback, link-local, carrier-grade NAT, multicast, IPv6 unique local) get no address look-ups, since they mean nothing outside your network; a public name seen for them still gets its own. **Copy** puts the indicator on the clipboard, for when a link can't open.

| Site | Addresses | Names |
|---|---|---|
| VirusTotal | `virustotal.com/gui/ip-address/<ip>` | `virustotal.com/gui/domain/<name>` |
| AbuseIPDB | `abuseipdb.com/check/<ip>` | |
| urlscan.io | search `ip:"<ip>"` | search `domain:"<name>"` (scans that contacted it) |
| Shodan | `shodan.io/host/<ip>` | |

Pulling reputation scores in automatically, with your own API keys, could come later as an opt-in setting. It isn't there now.

## Threat intel

Behavior finds what nobody has reported yet. Lists add a name to what somebody has. strayflow carries a small one, gathered daily from sources that check their work: malware certificates from abuse.ch, criminal networks from Spamhaus, and indicators published by ESET, Volexity, Zscaler and Cisco Talos. [Where it comes from and what's left out](lists/intel-sources.md).

- **It stays offline.** Every release has the list built in. **Update the built-in lists** gets a newer one when you ask, and a note appears once your copy's list is over 45 days old.
- **Dates matter.** Addresses change hands, so one only counts if the capture is from about the same time, 30 days before it was first reported to 60 days after it was last seen. Names get 90 days before and a year after. Certificates always count.
- **Shared addresses don't count.** Neither does the rest of a site when only one page on it was reported.
- **Every match says who reported it and when,** so you can check it.

For example, one of the AsyncRAT captures above scores 80 on behavior. Its certificate had been on abuse.ch's list for eight days when the capture was taken, which takes it to 100 and gives it a name.

**Bring your own:** drop a [ThreatFox](https://threatfox.abuse.ch/export/) export (CSV or JSON) onto the page, or any CSV with a header like this one. It stays in your browser. On the command line, use `--intel file.csv`.

```
indicator,family,first,last,source
198.51.100.7:8080,ExampleRAT,2026-12-01,2026-12-14,our own sandbox
evil[.]example,ExampleRAT,2026-12-03,,ticket 1234
```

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

## On real infections

### AsyncRAT, encrypted

![strayflow on an AsyncRAT capture](docs/demo-asyncrat.gif)

Nothing here can be read: the C2 runs over TLS. It still scores 80, because of everything around the encryption. The server is a dynamic DNS name on port 4782, the client never says which site it wants, and the certificate vouches for itself and is valid until the year 9999.

*Capture credit:* [corelight/zeek-asyncrat-detector](https://github.com/corelight/zeek-asyncrat-detector), from [ANY.RUN](https://app.any.run/tasks/9596cf60-0da6-47a7-a375-1f25ae32d843/). The capture isn't redistributed here.

### LokiBot, in the clear

![strayflow on a LokiBot infection capture](docs/demo-lokibot.gif)

This is a LokiBot infection capture from 2021-09-14: one Windows host, ten minutes, 3,679 packets. Hiding popular sites leaves 6 of its 23 conversations, and "Worth a look" surfaces exactly two, both reached by raw IP with no DNS lookup and both over cleartext HTTP:

- **103.232.55.148**: a 1.5 MB download, the malware being fetched from `/service/`
- **136.243.159.53**: the capture's only HTTP POSTs, to `/~element/page.php`, the LokiBot command-and-control check-ins

Typing `method:POST` then isolates the C2 in one step.

*Capture credit:* [`2021-09-14-lokibot.pcap`](https://github.com/brett-fitz/malware-pcap/tree/main/lokibot) from [brett-fitz/malware-pcap](https://github.com/brett-fitz/malware-pcap), whose analysis identifies the download URL and the C2. The capture isn't redistributed here.

## The demo capture

`demo/demo.pcap` is **synthetic**, generated by `tools/make_demo.py`. It covers twenty minutes on a small home network: video streaming, a Zoom call, an upload-heavy IP camera, phone and smart-TV chatter, a Windows update over plain HTTP, and a workstation that beacons to a raw IP every ~60 s before pushing about 6 MB out over the same channel. Halfway through, a device starts answering ARP for the gateway with its own MAC. Try `dport:8443`, or switch the width to **Sent**.

All remote hosts use the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Bulk data segments are stored snaplen-truncated (headers only, original length preserved), which is why 244 MB of traffic fits in a ~750 KB file. `.gitignore` keeps every other capture out of the repo.

## How it works

```
pcap / pcapng ──► parser (Web Worker)                    ──► viewer (main thread)
Zeek logs ──────► ┘
                   link layer: Ethernet, VLAN, Linux SLL/SLL2,     filter ► time window ► conversations
                   loopback, raw IP                                ► one screen, or pages of destinations
                   IPv4 / IPv6 (+ extension headers)               ► d3-sankey layout ► animated SVG
                   TCP / UDP / ICMP sessions, client/server by
                   SYN direction or port heuristics
                   DNS answers, TLS ClientHello (SNI/ALPN),
                   HTTP request line + Host, ARP bindings
                                                          └──► triage and exclusion lists (main thread, once per capture)
```

- **Sessions** are TCP connections (split on a new SYN after FIN/RST, or after 15 minutes idle) and UDP/other exchanges (split after 2 minutes of silence).
- **Conversations** group sessions by source IP, destination IP, destination port and protocol. Each conversation becomes one path through the three columns, so highlighting a band always traces real end-to-end traffic.
- **ClientHellos** are pieced together across packets, because post-quantum key shares no longer fit in one.
- **QUIC** scrambles its first packets with a key derived from a published salt and a connection ID sent in the clear ([RFC 9001](https://www.rfc-editor.org/rfc/rfc9001#section-5.2)), so the ClientHello can be read offline. Nothing after the handshake starts can.
- Per-packet timestamps, lengths and directions are kept in typed arrays, so re-slicing by time window is a binary search plus a tight loop.

## Build

The shipped `dist/strayflow.html` is self-contained (d3 7.9, d3-sankey 0.12.3, parser, triage rules, site lists, threat intel, viewer and demo all inlined). To rebuild it:

```sh
npm install        # only needed if vendor/ is missing
npm run build      # -> dist/strayflow.html   (npm run build:nodemo for a version without the demo)
npm test           # all tests
npm run test:browser   # the browser checks: needs Python, Playwright and Chrome
npm run demo       # regenerate the synthetic capture
```

`dist/strayflow.html` is generated, so `.gitattributes` keeps it out of diffs and, with `git config merge.ours.driver true`, out of merge conflicts: rebuild after a merge.

Source lives in `src/`: `parser.js` (pure JS, also runs under Node), `quic.js`, `ja4.js` and `cert.js` (QUIC's first packets, fingerprints, certificates), `zeek.js` and `session.js` (the other file formats), `open.js` (works out which is which), `triage.js` (tags and score), `intel.js` (threat lists), `exclude.js` (hiding listed sites), `viewlink.js` (shared views), `pager.js` (splitting a crowded diagram into pages), `carve.js` (picking and writing packets for `strayflow carve`), `hostgraph.js` (the host graph's data and layout), `hunt.js` (SIEM hunt queries) and `lookup.js` (look-up links), `query.js` (the filter language) and `filteredit.js` (editing the filter), which also run under Node, `app/` (the viewer, in numbered parts that the build joins into one block) and `index.html` (layout and styles).

## Limits

- The threat lists are small on purpose and mostly know named malware. No match doesn't mean it's clean.
- Every packet's time, size and direction is kept in browser memory, 17 bytes each. Beyond a hundred million packets, use the command line.
- No full TCP stream reassembly. The TLS handshake is pieced together, and HTTP is read from the first segments a client sends.
- TLS 1.3 encrypts the server's certificate, so there is none to read.
- JA4 adds no points. Half the fingerprints in ordinary traffic are rare too, so a rare one says little by itself.
- Encrypted ClientHello hides the real site name. strayflow shows the public name the browser sends in its place.
- 802.11 radiotap captures aren't supported yet. Capture on the wired or monitor-decoded interface.

## Roadmap

- Two captures side by side, to see what's new
- Flow records from other tools (CSV, NetFlow)

## Background

strayflow rebuilds an idea from traffic Sankey visualizations I made in Splunk around 2015, this time as a standalone tool that runs offline on a raw capture.

## License

MIT. JA4 was created by John Althouse and published by [FoxIO](https://github.com/FoxIO-LLC/ja4) under the BSD 3-Clause license; `src/ja4.js` is an independent implementation of JA4 only, not of JA4+. d3 and d3-sankey are ISC-licensed; their license files are in `vendor/`.

`lists/top-sites.txt` is derived from the [Majestic Million](https://majestic.com/reports/majestic-million) (CC BY 3.0) and Cisco Umbrella's Top 1M, by way of the [MISP warning lists](https://github.com/MISP/misp-warninglists), filtered and merged. Remote-access vendors are filtered out with the help of [LOLRMM](https://lolrmm.io/). `lists/dynamic-dns.txt` comes from the MISP warning lists (CC0). `lists/owner-networks.txt` is picked by hand from the owners' published ranges. `lists/intel.json` draws on Spamhaus DROP (c) The Spamhaus Project, abuse.ch, ESET, Volexity, Zscaler and Cisco Talos; their licenses are in [`lists/intel-sources.md`](lists/intel-sources.md).
