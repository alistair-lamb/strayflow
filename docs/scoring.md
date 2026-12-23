# How the score works

[← strayflow](../README.md)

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
| `no-dns` | 35 | a public IP is contacted without looking up a name first, or an HTTP request names the bare IP as its host. Not counted for public DNS resolvers like 1.1.1.1, or for video calls, recognized by STUN or by Zoom's own media headers (calls through Zoom's servers, not direct ones between two people) |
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
| `tool-port` | 20 | TCP on an attack tool's default port, named in the tag (the client's own port counts only when the capture missed the start of the connection): Metasploit 4444, Cobalt Strike team server 50050, Havoc team server 40056, Sliver multiplayer 31337, AsyncRAT 6606/7707/8808, Quasar 4782, Remcos 2404 (toward the internet only, as IEC 60870-5-104 uses it inside power-grid networks) |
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

60 and up is high, 40 and up is medium. No behavior scores high on its own; only a known malware certificate does. The last three tags come from [threat lists](threat-intel.md) and only ever add to the score. No list has everything, so behavior alone can still reach 100. Tags are worked out over the whole capture, so filtering or zooming in doesn't change them.

**It ranks leads. It doesn't give verdicts.** A web app polling on a timer can score 25, a device that uploads on a timer can score 35, and malware that blends in can score 0 (see the [blind spot](test-results.md)).
