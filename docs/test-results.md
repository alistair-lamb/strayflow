# What it was tested on

[← strayflow](../README.md)

37 public captures of infected machines: the 26 strayflow was developed on, plus 11 from [SpiderLabs' IOC collection](https://github.com/SpiderLabs/IOCs-IDPS) added afterwards. Last run on 0.8.1, December 22, 2026. The malware captures aren't in this repo; the table links to each source.

**33 of 37 raise a warning, and in all 33 the infection ranks above every ordinary conversation.** 32 reach medium and 18 reach high. In two of them, another request the malware made (looking up its own address or location) ranks above the C2 itself.

"Ordinary" was measured twice. In 0.7.0, each capture was scored as if mixed into 100 minutes of everyday traffic from the author's Mac (273 conversations), which never scored above 25. The 0.8.1 run gave the same 33, 32 and 18, mixed into the ordinary traffic of the demo capture instead. The author's traffic hasn't been measured again since the rules added in 0.7.3.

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

**It still misses things.** Four captures raise no warning. Two are SquirrelWaffle checking in over HTTPS to hacked WordPress sites, where TLS hides the missing user agent that gives the third away. ISRStealer and Krypton check in over plain HTTP to a named site, with a user agent of their own (Krypton's is just `Client`) that no rule knows, so they only score 10. Connections already open when the capture began are judged on less.

**Blind spot: quiet C2 on an ordinary domain.** One connection to a normal-looking name with a valid certificate scores 0, and that's unlikely to change. TLS hides the user agent and the requests, the certificate checks out, and JA4 fingerprints vary too much on real networks to score (6 of 12 seen in everyday traffic were unique to one host). The weak clues left, like a certificate issued days before or a name only one machine ever visits, need TLS 1.2 or a capture of many machines, so they aren't scored. An endpoint tool that can see which process opened the connection is the better place to look.

For beacons, a simulated 60-second timer is caught every time at ±30% jitter and about 80% of the time at ±50%. Randomly timed traffic is mistaken for a beacon less than 2% of the time.

## On real infections

### AsyncRAT, encrypted

![strayflow on an AsyncRAT capture](demo-asyncrat.gif)

Nothing here can be read: the C2 runs over TLS. It still scores 100, because of everything around the encryption. The server is a dynamic DNS name on port 4782 (the default port of another RAT, Quasar), the client never says which site it wants, and the certificate vouches for itself and is valid until the year 9999.

*Capture credit:* [corelight/zeek-asyncrat-detector](https://github.com/corelight/zeek-asyncrat-detector), from [ANY.RUN](https://app.any.run/tasks/9596cf60-0da6-47a7-a375-1f25ae32d843/). The capture isn't redistributed here.

### LokiBot, in the clear

![strayflow on a LokiBot infection capture](demo-lokibot.gif)

This is a LokiBot infection capture from 2021-09-14: one Windows host, ten minutes, 3,679 packets. Hiding popular sites leaves 6 of its 23 conversations, and "Worth a look" surfaces exactly two, both reached by raw IP with no DNS lookup and both over cleartext HTTP:

- **103.232.55.148**: a 1.5 MB download, the malware being fetched from `/service/`
- **136.243.159.53**: the capture's only HTTP POSTs, to `/~element/page.php`, the LokiBot command-and-control check-ins

Typing `method:POST` then isolates the C2 in one step.

*Capture credit:* [`2021-09-14-lokibot.pcap`](https://github.com/brett-fitz/malware-pcap/tree/main/lokibot) from [brett-fitz/malware-pcap](https://github.com/brett-fitz/malware-pcap), whose analysis identifies the download URL and the C2. The capture isn't redistributed here.
