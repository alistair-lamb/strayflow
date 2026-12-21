  /* strayflow viewer: The side panel: what a capture, host, band or conversation is, and why it scores.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  // ------------------------------------------------------------ analysis helpers
  const TAG_TEXT = {
    'known-cert': (t, g) => 'known malicious certificate: ' + g.hit.label,
    'known-bad': (t, g) => ({ lookup: 'looked up a known bad name: ', name: 'known bad name: ', page: 'known bad page: ' }[g.hit.what] || 'known bad address: ') + g.hit.label,
    'bad-network': () => 'network on a blocklist',
    periodic: (t) => 'periodic ~' + fmtDur(t.periodic.med),
    jittered: (t) => 'periodic ~' + fmtDur(t.periodic.med) + ', jittered',
    'no-dns': () => 'no DNS lookup',
    heartbeat: (t) => 'checks in every ~' + fmtDur(t.beat.med),
    'plain-443': () => 'not TLS on port 443',
    'self-signed': () => 'self-signed certificate',
    'long-cert': () => 'certificate valid for years',
    'dns-tunnel': (t, g) => g.names + ' different names under ' + g.domain + (g.txt ? ', mostly TXT' : ''),
    'nx-burst': (t, g) => g.domains + ' domains that don\'t exist, like ' + g.examples[0],
    'admin-sweep': (t, g) => 'admin ports on ' + g.hosts + ' inside machines',
    'port-scan': (t, g) => g.ports + ' ports tried on this server',
    'name-poison': (t, g) => g.by + ' answered ' + g.via + ' for ' + g.names + (g.names === 1 ? ' name: ' : ' names, like ') + g.examples[0],
    'remote-service': () => 'remote service control (svcctl)',
    'remote-task': (t, g) => 'remote task scheduler (' + g.pipe + ')',
    'remote-wmi': () => 'remote WMI',
    'remote-dcom': (t, g) => 'remote DCOM' + (g.object ? ': ' + g.object : ' object driven over IDispatch'),
    dcshadow: (t, g) => 'registering as a domain controller (' + g.how + ')',
    'dpapi-domain-key': () => 'asked for the domain\'s DPAPI backup key',
    'log-clear': () => 'cleared an event log remotely',
    'remote-eventlog': () => 'remote event log',
    'random-name': (t, g) => 'generated-looking name: ' + g.name,
    'tool-port': (t, g) => 'port ' + g.port + ': ' + g.tool + ' default',
    dcsync: (t, g) => 'directory replication from a non-DC (DCSync' + (g.guessed ? ', by its call pattern' : '') + ')',
    zerologon: (t, g) => g.tries + ' Netlogon secure-channel attempts (Zerologon)',
    'printer-bug': () => 'print spooler asked to call back (printer bug)',
    'spooler-callback': () => 'print spooler asked to call back, and it did',
    smbghost: () => 'SMB compression header with an impossible size (SMBGhost)',
    sigred: (t, g) => 'DNS reply of ' + g.size + ' bytes over TCP (SIGRed)',
    'rc4-logon': (t, g) => 'Kerberos logon offering only RC4' + (g.account ? ' for ' + g.account : ''),
    'rc4-downgrade': (t, g) => 'logon offered AES, got RC4' + (g.account ? ' for ' + g.account : ''),
    'remote-pwd-reset': () => 'set another account\'s password over SAMR',
    'kerb-spray': (t, g) => 'Kerberos logons tried for ' + g.accounts + ' accounts',
    'rpc-scan': (t, g) => g.lookups + ' RPC endpoint lookups',
    'dpapi-backup': () => 'DPAPI backup key service',
    'share-enum': () => 'listed shares (srvsvc)',
    'account-enum': () => 'asked about users and groups (samr)',
    'remote-registry': () => 'remote registry (winreg)',
    'ping-sweep': (t, g) => 'pinged ' + g.hosts + ' inside machines',
    'ntlm-spread': (t, g) => g.account + ' signed in with NTLM on ' + g.hosts + ' machines',
    'admin-share': (t, g) => 'opened ' + g.share,
    'icmp-tunnel': (t, g) => g.echoes + ' pings, ' + g.avg + ' bytes each on average',
    kerberoast: (t, g) => 'RC4 tickets for ' + g.services + ' services, like ' + g.examples[0],
    'brute-force': (t, g) => g.tries + ' short login attempts',
    'new-cert': (t, g) => 'certificate issued ' + (g.age < 86400 ? 'under a day' : Math.floor(g.age / 86400) + (g.age < 172800 ? ' day' : ' days')) + ' earlier',
    'no-sni': () => 'TLS, no SNI',
    'tls-port': () => 'TLS on an unusual port',
    'dyn-dns': () => 'dynamic DNS or tunnel',
    upload: () => 'upload heavy',
    'same-size': () => 'same-size check-ins',
    http: () => 'cleartext HTTP',
    'no-ua': () => 'no user agent',
    'clear-login': (t, g) => g.proto + ' password sent in the clear',
    'script-ua': (t, g) => 'sent by ' + g.tool,
    'same-path': (t, g) => 'same path asked of ' + g.sites + ' sites: ' + g.path,
    'old-browser': (t, g) => 'claims ' + g.browser.name + ' ' + g.browser.v + (g.browser.future ? ', newer than the capture' : ', from ' + g.browser.year),
  };
  function tagsFor(c) {
    const t = D.triage.get(c.key);
    return t.tags.map((g) => [g.warn ? 'w' : '', TAG_TEXT[g.id](t, g)]);
  }
  function hitText(h) {   // who says so, about what, and when
    if (h.what === 'network') return h.value + ' belongs to criminals or was hijacked by them, according to ' + h.source + '.';
    const when = h.first === h.last ? 'on ' + h.first : h.first + ' to ' + h.last;
    return (h.what === 'certificate' ? 'Listed ' + when : h.value + ', seen ' + when) + '. Source: ' + h.source + '.';
  }
  const TAG_WHY = {
    periodic: 'Sessions start on a steady timer.',
    jittered: 'Sessions start on a timer with random jitter.',
    'no-dns': 'The address was contacted without looking up a name first.',
    heartbeat: 'A timer is ticking inside one open connection.',
    'plain-443': 'Port 443 is for encrypted web traffic, and this isn\'t.',
    'self-signed': 'The server vouches for itself. Normal on a home router, rare on the internet.',
    'long-cert': 'Longer than any public certificate authority may issue, so a private one made it.',
    'dns-tunnel': 'Many different long or data-carrying lookups under one domain. That\'s how data gets smuggled out through DNS.',
    'nx-burst': 'Lots of lookups for domains that don\'t exist. Malware with a domain generation algorithm tries made-up names until it finds its server.',
    'admin-sweep': 'This machine reached SMB, RDP, WinRM, SSH or similar on many other machines inside the network. That\'s how attackers spread, and how admins work, so check which it is.',
    'port-scan': 'One client tried many ports on one server, the way a port scan does.',
    'name-poison': 'One machine answered local name lookups (LLMNR or NetBIOS) for several names, or for wpad. That\'s how Responder and Inveigh trick machines into sending their logins.',
    'remote-wmi': 'Signed in to WMI on another machine, which can start processes there (wmiexec, Invoke-WmiMethod). Admin tools do too.',
    'remote-dcom': 'Created a DCOM object on another machine and called its methods, the way MMC20.Application and ShellWindows lateral movement work.',
    dcshadow: 'A machine that isn\'t a domain controller registered itself as one, or asked a DC to replicate from it. That\'s DCShadow, which pushes changes into Active Directory without logging them.',
    'dpapi-domain-key': 'Asked for the secret holding the domain\'s DPAPI backup key (G$BCKUPKEY), which decrypts every user\'s saved passwords. Mimikatz lsadump::backupkeys and SharpDPAPI do this.',
    'log-clear': 'Told the Event Log service on another machine to clear a log (ElfrClearELFW or EvtRpcClearLog). Attackers do this to hide; so do some admins.',
    'remote-eventlog': 'Read the event logs of another machine, as Event Viewer does (context, not an alarm).',
    'random-name': 'The domain looks machine-made, the way malware with a domain generation algorithm names its servers. On its own, only a nudge.',
    'tool-port': 'A port an attack tool uses by default (Metasploit, Cobalt Strike, Havoc, Sliver, AsyncRAT, Quasar, Remcos). Easy for an attacker to change, so it\'s only a nudge.',
    dcsync: 'Asked a domain controller to replicate directory data, password hashes included, from a machine that isn\'t a domain controller (DCSync).',
    zerologon: 'Tried to set up a Netlogon secure channel many times in a row. That\'s the Zerologon exploit (CVE-2020-1472) guessing until it gets in.',
    'printer-bug': 'Asked a domain controller\'s print spooler to send change notices to another machine, which makes the DC sign in there (SpoolSample).',
    'spooler-callback': 'Asked a print spooler to send change notices, and that machine then signed in back over SMB. Print servers do this for real clients; SpoolSample uses it to capture a machine\'s login.',
    smbghost: 'An SMB 3.1.1 compression header claiming a size no real message has. That\'s the SMBGhost exploit (CVE-2020-0796).',
    sigred: 'A DNS reply over TCP close to the 64 KB limit. The SIGRed exploit (CVE-2020-1350) needs one to overflow Windows DNS servers.',
    'rc4-logon': 'A Kerberos logon that offers only RC4. Windows offers AES first; overpass-the-hash (Rubeus asktgt /rc4, Mimikatz) and Skeleton Key need RC4. Very old systems do it too.',
    'rc4-downgrade': 'The client offered AES, and the domain controller answered the logon in RC4 anyway. Skeleton Key forces that on every logon; an account whose password predates AES keys gets it too.',
    'remote-pwd-reset': 'Set another account\'s password through SAMR without knowing the old one. Admin tools do this; so does Mimikatz (lsadump::setntlm, after Zerologon).',
    'kerb-spray': 'Asked the domain controller to log on many different accounts, the way kerbrute sprays passwords or checks which usernames exist.',
    'rpc-scan': 'Asked the RPC endpoint mapper for many listings, the way rpcdump and scanners map what a machine runs.',
    'dpapi-backup': 'Used the domain\'s DPAPI backup key service. Normal when a password changes, also used to decrypt stolen secrets (context, not an alarm).',
    'remote-service': 'Talked to the Service Control Manager on another machine, which can create and start a service there. PsExec, Impacket and Cobalt Strike do this to run code remotely.',
    'remote-task': 'Talked to the task scheduler on another machine, which can schedule a program to run there.',
    'share-enum': 'Asked another machine for its list of shares. Normal for Windows, and also how attackers look for data (context, not an alarm).',
    'account-enum': 'Asked about users and groups (SAMR), the way BloodHound and net user /domain do. Also normal for admins (context, not an alarm).',
    'remote-registry': 'Read or changed the registry on another machine (context, not an alarm).',
    'ping-sweep': 'Pinged many machines inside the network, to see which are up (context, not an alarm).',
    'ntlm-spread': 'One machine signed in over SMB to many others with NTLM. Domain machines normally use Kerberos, and a stolen password hash only works with NTLM (pass the hash).',
    'admin-share': 'Opened a hidden admin share (C$, ADMIN$) on another machine. PsExec and similar tools do this to copy a program over and start it. So do admins.',
    'icmp-tunnel': 'Many pings that are bigger, or add up to more, than any ordinary ping. Tools like icmpsh and ptunnel hide a connection inside them.',
    kerberoast: 'Asked the domain controller for tickets to several service accounts, taking only the old RC4 encryption. Those tickets can be cracked offline for the accounts\' passwords (Kerberoasting).',
    'brute-force': 'Many quick, small sessions to a login service, the way password guessing and spraying tools work.',
    'new-cert': 'The certificate was issued less than three days before this traffic, on a site that isn\'t on the popular list. Fresh command servers often look like this, though some real sites renew that often too.',
    'no-sni': 'The client never said which site it wanted. Browsers almost always do.',
    'tls-port': 'Encrypted traffic on a port that rarely carries it.',
    'dyn-dns': 'Anyone can point a free hostname here at their own machine.',
    upload: 'Over 1 MB sent, and more than three times what came back.',
    'same-size': 'Nearly every session sent the same small amount.',
    http: 'Requests are readable on the wire.',
    'clear-login': 'Signed in to a mail or file server without encryption. Information stealers send what they take this way.',
    'no-ua': 'A request didn\'t say what sent it. Browsers and most apps do; quick malware often doesn\'t.',
    'script-ua': 'Sent by a script or command-line tool, not a browser.',
    'same-path': 'One client asked several different sites for the same page. FormBook hides its real server among decoys this way.',
    'old-browser': 'Malware often copies a browser string once and never updates it. Old smart TVs do this too.',
  };
  function scorePill(c) {
    const t = D.triage.get(c.key);
    return t.tags.some((g) => g.warn) ? '<span class="tag s ' + t.level + '" title="Score out of 100">' + t.score + '</span>' : '';
  }
  function scoreHTML(c) {
    const t = D.triage.get(c.key);
    if (!t.tags.length) return '';
    const sum = d3.sum(t.tags, (g) => g.points);
    return '<h3>Score</h3><div class="score"><b class="' + t.level + '">' + t.score + '</b><dl>' +
      t.tags.slice().sort((a, b) => b.points - a.points).map((g) => '<dt>+' + g.points + '</dt><dd>' + esc(TAG_TEXT[g.id](t, g)) + '<span>' + (g.hit ? esc(hitText(g.hit)) : TAG_WHY[g.id]) + '</span></dd>').join('') + '</dl></div>' +
      (sum > 100 ? '<p class="note">Adds up to ' + sum + ', capped at 100.</p>' : '');
  }
  const tagHTML = (t) => t.map(([k, s]) => '<span class="tag ' + k + '">' + esc(s) + '</span>').join('');
  function convLabel(c) {
    return c.c + ' → ' + (c.name || c.s) + ' :' + c.svc;
  }
  function convRow(c, extraSub) {
    const color = S.colorBy === 'src' ? (D.colSrc.get(c.c) || 0) : (D.colSvc.get(c.svc) || 0);
    return '<div class="row" data-conv="' + esc(c.key) + '"><span class="sw" style="background:var(--c' + color + ')"></span>' +
      '<div class="m"><div>' + esc(convLabel(c)) + '</div><div>' + (extraSub || (fmtInt(c.n) + (c.n === 1 ? ' session · ↑ ' : ' sessions · ↑ ') + fmtBytes(c.bc) + ' ↓ ' + fmtBytes(c.bs))) + '</div>' +
      '<div class="tags">' + scorePill(c) + tagHTML(tagsFor(c)) + '</div></div><div class="v">' + fmtMetric(c.v) + '</div></div>';
  }

  // ------------------------------------------------------------ detail panel
  const detail = $('#detail');
  function select(sel) {
    S.sel = sel;
    if (sel.type === 'conv' && VIEW && VIEW.pages) {
      const i = StrayflowPager.pageOf(VIEW.pages, VIEW.convMap.get(sel.key));
      if (i >= 0 && i !== S.page) { S.page = i; detail.classList.add('open'); render({ anim: 300 }); return; }
    }
    applyFocus();
    refreshDetail();
    detail.classList.add('open');
  }
  function setDetail(sel) { S.sel = sel; refreshDetail(); }

  function refreshDetail() {
    if (!D || !VIEW) return;
    const s = S.sel;
    let html;
    if (!s) html = overviewHTML();
    else if (s.type === 'help') html = helpHTML();
    else if (s.type === 'conv') html = convHTML((HG.on ? HG.view : VIEW).convMap.get(s.key));
    else if (s.type === 'hnode') html = hostHTML(s.key);
    else if (s.type === 'hedge') html = edgeHTML(HG.edges.get(s.key));
    else if (s.type === 'path') html = pathHTML(VIEW.graph.paths.get(s.key));
    else if (s.type === 'node') html = nodeHTML(VIEW.graph.nodes.find((n) => n.id === s.key));
    detail.innerHTML = html || overviewHTML();
  }

  function overviewHTML() {
    const v = VIEW;
    const flagged = v.convs.map((c) => ({ c, t: D.triage.get(c.key) })).filter((x) => x.t.tags.some((g) => g.warn))
      .sort((a, b) => b.t.score - a.t.score || b.c.bc - a.c.bc);
    const notable = flagged.slice(0, 8);
    const bc = d3.sum(v.convs, (c) => c.bc), bs = d3.sum(v.convs, (c) => c.bs);
    const hosts = new Set(v.convs.map((c) => c.c)).size;
    let h = '<h2>' + (S.win ? 'Time window' : 'Capture overview') + '</h2>' +
      '<div class="kicker">' + (S.query ? 'Filtered: <code>' + esc(S.query) + '</code>' : 'All traffic') + (S.win ? ' · ' + fmtClock(new Date(S.win[0] * 1000)) + '–' + fmtClock(new Date(S.win[1] * 1000)) : '') + '</div>' +
      '<div class="grid">' +
      '<div class="stat"><div>Sent by sources</div><b>' + fmtBytes(bc) + '</b></div>' +
      '<div class="stat"><div>Received</div><b>' + fmtBytes(bs) + '</b></div>' +
      '<div class="stat"><div>Source hosts</div><b>' + fmtInt(hosts) + '</b></div>' +
      '<div class="stat"><div>Conversations</div><b>' + fmtInt(v.convs.length) + '</b></div></div>';
    h += '<h3>Worth a look</h3>';
    const arp = arpConflictHTML();
    h += notable.length || arp.rows ? arp.rows + notable.map((x) => convRow(x.c)).join('') : '<p class="note">Nothing in this view looks unusual.</p>';
    h += arp.note;
    if (flagged.length > notable.length) h += '<p class="note">' + fmtInt(flagged.length - notable.length) + ' more. <a href="#" data-act="more">Show only conversations that score 15 or higher</a></p>';
    h += '<h3>Top conversations by ' + esc({ bytes: 'bytes', sent: 'bytes sent', recv: 'bytes received', packets: 'packets', sessions: 'sessions' }[S.metric]) + '</h3>';
    h += v.convs.slice(0, 15).map((c) => convRow(c)).join('');
    h += '<p class="note" style="margin-top:16px">Hover a band to trace it, click for details. Drag across the timeline to replay a slice of time. <a href="#" data-act="help">Filter syntax</a></p>';
    h += '<p class="note credit">strayflow ' + esc(VERSION) + ' by <a href="https://github.com/alistair-lamb/strayflow" target="_blank" rel="noopener">alistair-lamb</a> · MIT License · runs entirely in this browser</p>';
    return h;
  }

  // ARP isn't IP traffic: it has addresses but no ports or services, so only the filter's address parts apply to it
  function arpConflictHTML() {
    const a = D.arp;
    if (!a || !a.conflicts.length) return { rows: '', note: '' };
    const kept = a.conflicts.filter((c) => FE.addressOnly(S.query, c.ip, D.names).keep);
    const out = a.conflicts.length - kept.length;
    const note = out ? '<p class="note">' + (out === 1 ? 'One ARP warning is' : fmtInt(out) + ' ARP warnings are') + ' outside this filter. ARP has addresses but no ports or services, so only <code>ip:</code>, <code>src:</code>, <code>dst:</code> and plain words apply to it.</p>' : '';
    return { note, rows: kept.slice(0, 5).map((c) => '<div class="row" style="cursor:default"><span class="sw" style="background:var(--warn)"></span><div class="m">' +
      '<div>ARP: ' + esc(c.ip) + ' claimed by ' + c.macs.length + ' MACs</div>' +
      c.macs.map((m) => '<div class="mono">' + esc(m.mac) + ' · ' + fmtInt(m.n) + (m.n === 1 ? ' frame' : ' frames') + ' · from ' + fmtClock(new Date(m.first * 1000)) + '</div>').join('') +
      '<div><span class="tag w">possible ARP spoofing</span></div></div></div>').join('') };
  }
  function l2TipHTML() {
    const m = D.meta, a = D.arp;
    const rows = Object.entries(m.l2 || {}).map(([k, v]) => '<div class="r"><span>' + esc(k) + '</span><b>' + fmtInt(v) + '</b></div>').join('');
    const arpLine = a && (a.requests || a.replies) ? '<div class="r" style="margin-top:6px"><span>ARP requests / replies</span><b>' + fmtInt(a.requests) + ' / ' + fmtInt(a.replies) + '</b></div>' +
      '<div class="r"><span>Gratuitous ARP</span><b>' + fmtInt(a.gratuitous) + '</b></div>' +
      '<div class="r"><span>IPs with more than one MAC</span><b>' + fmtInt(a.conflicts.length) + '</b></div>' : '';
    return '<div class="t">Frames that aren\'t IPv4 / IPv6</div>' + rows + arpLine;
  }

  function pathHTML(p) {
    if (!p) return null;
    if (p.convs.length === 1) return convHTML(p.convs[0], true);
    const bc = d3.sum(p.convs, (c) => c.bc), bs = d3.sum(p.convs, (c) => c.bs);
    return '<button class="back" data-act="overview">← Overview</button>' +
      '<h2 class="mono" style="font-size:14px">' + esc(pathTitle(p)) + '</h2>' +
      '<div class="kicker">' + p.convs.length + ' conversations grouped into this band</div>' +
      '<div class="grid"><div class="stat"><div>Sent</div><b>' + fmtBytes(bc) + '</b></div><div class="stat"><div>Received</div><b>' + fmtBytes(bs) + '</b></div></div>' +
      '<h3>Conversations</h3>' + p.convs.slice(0, 200).map((c) => convRow(c)).join('');
  }

  function nodeHTML(nd) {
    if (!nd) return null;
    const col = COLS.find((x) => x.k === nd.col);
    const convs = (nd.other ? nd.paths.flatMap((pk) => VIEW.graph.paths.get(pk).convs) : VIEW.convs.filter((c) => col.key(c) === nd.key)).sort((a, b) => b.v - a.v);
    const bc = d3.sum(convs, (c) => c.bc), bs = d3.sum(convs, (c) => c.bs);
    const field = { s: 'src', v: 'svc', d: 'dst' }[nd.col];
    const title = nd.col === 'd' && D.names[nd.key] ? D.names[nd.key][0] : nd.key;
    const kind = { s: 'Source host', v: 'Service', d: 'Destination' }[nd.col];
    let h = '<button class="back" data-act="overview">← Overview</button><h2 class="mono">' + esc(title) + '</h2><div class="kicker">' + kind + '</div>';
    h += '<dl class="kv">';
    if (nd.col !== 'v') {
      h += '<dt>Address</dt><dd class="mono">' + esc(nd.key) + '</dd>';
      if (D.names[nd.key]) h += '<dt>Names</dt><dd>' + D.names[nd.key].map(esc).join('<br>') + '</dd>';
      if (isPrivate(nd.key) && D.macs[nd.key]) h += '<dt>MAC</dt><dd class="mono">' + esc(D.macs[nd.key]) + '</dd>';
      h += '<dt>Scope</dt><dd>' + (isMulticast(nd.key) ? 'multicast / broadcast' : isPrivate(nd.key) ? 'private' : 'public') + '</dd>';
    } else {
      const p = parseInt(nd.key, 10);
      h += '<dt>Service</dt><dd>' + esc(nd.key === '443/udp' ? 'quic' : SERVICES[p] || 'unknown') + '</dd>';
    }
    h += '</dl>';
    if (nd.col !== 'v' && !nd.other) h += lookupHTML(nd.key);
    h += '<div class="grid" style="margin-top:12px"><div class="stat"><div>Sent</div><b>' + fmtBytes(bc) + '</b></div><div class="stat"><div>Received</div><b>' + fmtBytes(bs) + '</b></div></div>';
    if (!nd.other) h += '<div class="acts">' + (nd.col !== 'v' ? '<button data-act="graph" data-v="' + esc(nd.key) + '" title="Everything this host talked to, as a graph">Host graph</button>' : '') + partButtons(field, nd.key) + '</div>';
    h += '<h3>Conversations (' + convs.length + ')</h3>' + convs.slice(0, 200).map((c) => convRow(c)).join('');
    return h;
  }

  const TLS_NAME = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
  const fmtDay = (s) => new Date(s * 1000).toISOString().slice(0, 10);
  function certLife(x) {
    const days = Math.round((x.to - x.from) / 86400);
    return days < 800 ? fmtInt(days) + ' days' : fmtInt(Math.round(days / 365.25)) + ' years';
  }
  function ja4Note(id) {
    const to = new Set(D.flows.filter((f) => f.ja4 === id).map((f) => f.s)).size;
    return '<span class="note">' + (to === 1 ? 'only used for this destination' : 'used for ' + fmtInt(to) + ' destinations') + '</span>';
  }
  function convHTML(c, fromPath) {
    if (!c) return null;
    const fl = c.flows.map((i) => D.flows[i]).sort((a, b) => a.first - b.first);
    const per = D.triage.get(c.key).periodic;
    const snis = Array.from(new Set(fl.map((f) => f.sni).filter(Boolean)));
    const alpn = Array.from(new Set(fl.map((f) => f.alpn).filter(Boolean)));
    const ja4s = Array.from(new Set(fl.map((f) => f.ja4).filter(Boolean)));
    const http = fl.flatMap((f) => f.http || []);
    const dns = fl.flatMap((f) => f.dns || []);
    const names = D.names[c.s] || [];
    let h = '<button class="back" data-act="overview">← Overview</button>';
    h += '<h2 class="mono" style="font-size:14px">' + esc(c.c) + ' → ' + esc(c.s) + ' : ' + esc(c.svc) + '</h2>';
    h += '<div class="kicker">' + esc(names[0] || (isMulticast(c.s) ? 'multicast / broadcast' : 'no hostname seen')) + (c.sname ? ' · ' + esc(c.sname) : '') + '</div>';
    h += '<div>' + scorePill(c) + tagHTML(tagsFor(c)) + '</div>';
    h += '<div class="grid" style="margin-top:10px">' +
      '<div class="stat"><div>Sent ↑</div><b>' + fmtBytes(c.bc) + '</b></div>' +
      '<div class="stat"><div>Received ↓</div><b>' + fmtBytes(c.bs) + '</b></div>' +
      '<div class="stat"><div>Packets ↑ / ↓</div><b>' + fmtInt(c.pc) + ' / ' + fmtInt(c.ps) + '</b></div>' +
      '<div class="stat"><div>Sessions</div><b>' + fmtInt(c.n) + '</b></div></div>';
    h += scoreHTML(c);
    if (per) {
      const span = (D.t1 - D.t0) || 1;
      const maxB = d3.max(fl, (f) => f.bc + f.bs);
      h += '<h3>Beaconing</h3><p style="margin:0">A new session every <b>~' + fmtDur(per.med) + '</b>: ' + per.within + ' of ' + per.of + ' gaps within ±' + (per.steady ? 10 : 60) + '% of the median' +
        (per.steady ? ', jitter ' + (per.jitter * 100).toFixed(1) + '%' : '. A typical gap is ' + Math.round(per.spread * 100) + '% off it, which looks like a timer with random jitter') + '.</p>';
      h += '<div class="strip">' + fl.map((f) => '<i class="' + ((f.bc + f.bs) > maxB * 0.5 && maxB > 20 * d3.median(fl, (x) => x.bc + x.bs) ? 'big' : '') + '" style="left:' + ((f.first - D.t0) / span * 100).toFixed(2) + '%" title="' + esc(fmtClock(new Date(f.first * 1000)) + ' · ' + fmtBytes(f.bc + f.bs)) + '"></i>').join('') + '</div>';
    }
    h += '<h3>Endpoints</h3><dl class="kv">' +
      '<dt>Source</dt><dd class="mono">' + esc(c.c) + (D.names[c.c] ? ' (' + esc(D.names[c.c][0]) + ')' : '') + '</dd>' +
      (isPrivate(c.c) && D.macs[c.c] ? '<dt>Source MAC</dt><dd class="mono">' + esc(D.macs[c.c]) + '</dd>' : '') +
      '<dt>Destination</dt><dd class="mono">' + esc(c.s) + '</dd>' +
      (names.length ? '<dt>DNS / names</dt><dd>' + names.map(esc).join('<br>') + '</dd>' : '') +
      (snis.length ? '<dt>TLS SNI</dt><dd>' + snis.map(esc).join('<br>') + '</dd>' : '') +
      (ja4s.length ? '<dt>JA4</dt><dd class="mono">' + ja4s.slice(0, 6).map((x) => '<a href="#" data-act="ja4" data-v="' + esc(x) + '" title="Show everything this client software talked to">' + esc(x) + '</a>' + ja4Note(x)).join('') + (ja4s.length > 6 ? '<span class="note">and ' + (ja4s.length - 6) + ' more</span>' : '') + '</dd>' : '') +
      (alpn.length ? '<dt>ALPN</dt><dd>' + alpn.map(esc).join(', ') + '</dd>' : '') +
      '<dt>Protocol</dt><dd>' + esc(c.pn) + (c.sp ? ' port ' + c.sp : '') + '</dd>' +
      '<dt>First seen</dt><dd>' + fmtStamp(new Date(c.first * 1000)) + '</dd>' +
      '<dt>Last seen</dt><dd>' + fmtStamp(new Date(c.last * 1000)) + '</dd>' +
      '<dt>Span</dt><dd>' + fmtDur(c.last - c.first) + '</dd></dl>';
    h += lookupHTML(c.c, 'Source') + lookupHTML(c.s, 'Destination');
    const certs = Array.from(new Map(fl.filter((f) => f.cert).map((f) => [f.cert.sha256, f.cert])).values());
    const tlsv = Array.from(new Set(fl.map((f) => f.tlsv).filter(Boolean))).map((v) => TLS_NAME[v] || v.toString(16)).join(', ');
    if (certs.length || tlsv) {
      h += '<h3>Server certificate</h3>';
      h += certs.slice(0, 3).map((x) => '<dl class="kv"><dt>Subject</dt><dd>' + esc(x.subject || '(empty)') + '</dd><dt>Issuer</dt><dd>' + (x.self ? 'itself (self-signed)' : esc(x.issuer || '(empty)')) + '</dd>' +
        (x.from !== null && x.to !== null ? '<dt>Valid</dt><dd>' + fmtDay(x.from) + ' to ' + fmtDay(x.to) + ' (' + certLife(x) + ')</dd>' : '') +
        (x.names.length ? '<dt>Names</dt><dd>' + x.names.slice(0, 6).map(esc).join('<br>') + (x.names.length > 6 ? '<br>and ' + (x.names.length - 6) + ' more' : '') + '</dd>' : '') +
        (x.sha256 ? '<dt>SHA-256</dt><dd class="mono">' + esc(x.sha256) + '</dd>' : '') + (x.sha1 ? '<dt>SHA-1</dt><dd class="mono">' + esc(x.sha1) + '</dd>' : '') + '</dl>').join('');
      if (tlsv) h += '<p class="note">' + tlsv + (certs.length ? '' : fl.some((f) => f.tlsv >= 0x0304) ? '. TLS 1.3 encrypts the certificate, so it can\'t be read.' : '. No certificate seen, most likely a resumed session.') + '</p>';
    }
    if (http.length) {
      h += '<h3>HTTP requests</h3><div class="scroll"><table><tr><th>Time</th><th>Method</th><th>Host + path</th></tr>' +
        http.slice(0, 50).map((r) => '<tr><td>' + fmtClock(new Date(r.t * 1000)) + '</td><td>' + esc(r.method) + '</td><td class="wrap">' + esc((r.host || '') + r.uri) + '</td></tr>').join('') + '</table></div>';
      const uas = Array.from(new Set(http.map((r) => r.ua).filter(Boolean)));
      if (uas.length) h += '<p class="note">User agent: ' + uas.map(esc).join('<br>') + '</p>';
    }
    if (dns.length) {
      h += '<h3>DNS queries (' + dns.length + ')</h3><div class="scroll"><table><tr><th>Time</th><th>Query</th><th>Answer</th></tr>' +
        dns.slice(0, 80).map((q) => '<tr><td>' + fmtClock(new Date(q.t * 1000)) + '</td><td class="wrap">' + esc(q.qname) + ' <span class="note">' + esc(q.qtype) + '</span></td><td class="wrap">' +
          (q.rcode === 3 ? 'NXDOMAIN' : q.answers.length ? q.answers.map(esc).join('<br>') : q.done ? '—' : 'no reply') + '</td></tr>').join('') + '</table></div>';
    }
    h += '<h3>Sessions (' + fl.length + ')</h3><div class="scroll"><table><tr><th>Start</th><th>Src port</th><th>Duration</th><th>↑</th><th>↓</th><th>State</th></tr>' +
      fl.slice(0, 300).map((f) => '<tr><td>' + fmtClock(new Date(f.first * 1000)) + '</td><td>' + (f.cp || '—') + '</td><td>' + fmtDur(f.last - f.first) + '</td><td>' + fmtBytes(f.bc) + '</td><td>' + fmtBytes(f.bs) + '</td><td>' +
        (f.proto === 6 ? (f.rst ? 'reset' : f.fin ? 'closed' : f.synack ? 'open' : f.syn ? 'no reply' : 'mid-stream') : f.pn) + '</td></tr>').join('') +
      '</table></div>' + (fl.length > 300 ? '<p class="note">First 300 of ' + fl.length + ' sessions.</p>' : '');
    const inQ = [['src', c.c], ['dst', c.s], ['svc', c.svc]].some(([f, v]) => { const x = FE.has(S.query, f, v); return x.shown || x.hidden; });
    const flaggedConv = D.triage.get(c.key).tags.some((g) => g.warn);
    h += '<div class="acts">' + (flaggedConv ? '<button data-act="hunt" data-k="' + esc(c.key) + '" title="Queries to look for the same pattern across a SIEM">Export hunt</button>' : '') +
      '<button data-act="graph" data-v="' + esc(c.c) + '" title="Everything the source talked to, as a graph">Host graph: source</button><button data-act="graph" data-v="' + esc(c.s) + '" title="Everything the destination talked to, as a graph">Host graph: destination</button>' +
      '<button data-act="hide" data-f="dst" data-v="' + esc(c.s) + '" title="Add !dst:' + esc(c.s) + ' to the filter">Hide destination</button>' +
      '<button data-act="clear-conv" data-k="' + esc(c.key) + '"' + (inQ ? '' : ' disabled') + ' title="' + (inQ ? 'Take its source, service and destination out of the filter' : 'The filter doesn\'t name it') + '">Clear filter</button>' +
      '<button data-act="copy-conv" data-k="' + esc(c.key) + '">Copy as JSON</button></div>';
    return h;
  }

  // "Hide this" adds !field:value to the filter bar; "Clear filter" takes out only what the filter says about this one
  function partButtons(field, v) {
    const x = FE.has(S.query, field, v);
    return '<button data-act="hide" data-f="' + field + '" data-v="' + esc(v) + '" title="Add !' + field + ':' + esc(v) + ' to the filter">Hide this</button>' +
      '<button data-act="clear-part" data-f="' + field + '" data-v="' + esc(v) + '"' + (x.shown || x.hidden ? '' : ' disabled') + ' title="' + (x.shown || x.hidden ? 'Take ' + field + ':' + esc(v) + ' out of the filter, and nothing else' : 'The filter doesn\'t name it') + '">Clear filter</button>';
  }

  function helpHTML() {
    return '<button class="back" data-act="overview">← Overview</button><h2>Filter syntax</h2><div class="help">' +
      '<p>Type <code>field:value</code> pairs. Different fields must all match; repeating a field, or a comma between values, means either value. Put <code>!</code> in front to exclude.</p>' +
      '<p><code>src:192.168.1.42</code> <code>src:192.168.1.42,192.168.1.40</code> <code>src:192.168.1.0/24</code> <code>dst:*.github.com</code></p>' +
      '<p><code>dport:443</code> <code>dport:8000-9000</code> <code>port:53,853</code> <code>svc:443/udp</code> <code>svc:https</code></p>' +
      '<p><code>host:*google*</code> <code>sni:api.github.com</code> <code>method:POST</code> <code>uri:*firmware*</code> <code>ja4:t13d1516h2</code> <code>cert:*AsyncRAT*</code></p>' +
      '<p><code>proto:udp</code> <code>!proto:icmp</code> <code>!dst:239.255.255.250</code></p>' +
      '<p><code>time:03:04:01Z-03:09:01Z</code> (the timeline writes this one for you)</p>' +
      '<p>Size tests work on whole conversations: <code>bytes&gt;1M</code> <code>sent&gt;500k</code> <code>sessions&gt;=10</code></p>' +
      '<p>So do scores and tags: <code>score&gt;=60</code> <code>tag:periodic</code> <code>!tag:http</code>. Tags: ' + Object.keys(StrayflowTriage.POINTS).map((x) => '<code>' + x + '</code>').join(' ') + '</p>' +
      '<p>A bare word searches addresses, names, SNI, HTTP hosts and paths.</p>' +
      '<h3>Hiding what you know</h3><p><b>Hide popular sites</b> removes traffic to 10,000 well-known sites, and to networks only Google, Apple and Microsoft 365 use. <b>Add your own list</b> takes a text file with one entry per line:</p>' +
      '<p><code>example.com</code> <code>10.0.0.0/8</code> <code>203.0.113.7</code> <code>!docs.example.com</code></p>' +
      '<p>Subdomains match too, <code>!</code> means never hide, and <code>#</code> starts a comment. Anything that scores 60 or more stays visible.</p>' +
      '<h3>Threat intel</h3><p>Certificates, addresses and names are checked against a built-in list' + (INTEL.builtin ? ' from ' + INTEL.builtin.updated : '') + '. The same button takes a ThreatFox export or your own CSV. Sources: Spamhaus DROP © The Spamhaus Project, abuse.ch SSLBL, ESET, Volexity, Zscaler ThreatLabz, Cisco Talos. <a href="https://github.com/alistair-lamb/strayflow/blob/main/lists/intel-sources.md" target="_blank" rel="noopener">Details and licenses</a></p>' +
      '<h3>Try on the demo</h3>' +
      ['score>=40', 'dport:8443', 'sent>1M', 'proto:udp !dport:443', 'host:*google*', 'method:GET'].map((q) => '<p><a href="#" data-act="try" data-q="' + esc(q) + '"><code>' + esc(q) + '</code></a></p>').join('') +
      '<h3>Clicks</h3><p>The filter bar holds the whole filter, and clicks edit it. Click a source, service or destination to put it in the filter (<code>src:</code>, <code>svc:</code> or <code>dst:</code>), replacing only that part. Hold Shift and click several to have any of them (<code>src:a,b</code>); they apply when you let go of Shift. Click it again, or press Esc, to take it back out. ↶ by the filter undoes the last change, clicked or typed; it\'s the same as the browser\'s Back, and Forward redoes it. Clicking a band only opens its details. Hover a band or node to trace it. Drag on the timeline to choose a time window, double-click it to clear, ▶ to replay.</p>' +
      '<h3>Time</h3><p>The time window is part of the filter: dragging on the timeline writes <code>time:03:04:01Z-03:09:01Z</code>, and typing one moves the timeline. Times are in UTC (the <code>Z</code>) unless you switch the button under ▶ to <b>Local</b>, this computer\'s clock; then the term has no Z. A time can name its own zone, so a term pasted from someone elsewhere means the same: <code>time:19:04-19:09-08:00</code>, <code>time:08:34Z-08:39Z</code>. When the capture runs past midnight the term has dates: <code>time:2026-12-13T23:58:00Z-2026-12-14T00:03:00Z</code>. Captures under two minutes get milliseconds. Delete the term, or double-click the timeline, for the whole capture.</p>' +
      '<h3>Links</h3><p><b>Copy link</b> (🔗 by the filter, or in Export) gives an address that opens this view: the filter and time, the page, the settings and the host graph. It all sits after the <code>#</code>, which browsers never send to a server, and none of the capture is in it, only a short fingerprint of it. The window is held as seconds from the capture\'s start, so it opens on the same moment in any time zone, shown in the reader\'s choice of UTC or local. Whoever opens it loads the same capture to see the view; a different capture asks first. The address bar follows the view too, so Back, Forward and bookmarks work.</p>' +
      '<h3>Pages</h3><p>When there is more than one screen holds, the diagram splits into pages instead of growing. Each page has a share of the destinations and every source and service that talks to them, so both ends of every band are in view. Page 1 has the highest scores. Turn pages with the arrows under the diagram, or ← and →.</p></div>';
  }

  detail.addEventListener('click', (e) => {
    const a = e.target.closest('[data-act],[data-conv]');
    if (!a) return;
    e.preventDefault();
    if (a.dataset.conv) { select({ type: 'conv', key: a.dataset.conv }); return; }
    const act = a.dataset.act;
    if (act === 'overview') { S.sel = null; applyFocus(); refreshDetail(); drawHostGraph(); }
    else if (act === 'help') select({ type: 'help' });
    else if (act === 'try') setQuery(a.dataset.q);
    else if (act === 'ja4') setQuery(FE.set(qEl.value.trim(), 'ja4', a.dataset.v));
    else if (act === 'more') addToken('score>=15');
    else if (act === 'graph') openHostGraph(a.dataset.v);
    else if (act === 'hg-center') recenter(a.dataset.v);
    else if (act === 'hg-sankey') { closeHostGraph(true); S.lastClick = null; setQuery(FE.set(qEl.value.trim(), 'ip', a.dataset.v)); }
    else if (act === 'hunt') { const c = (HG.on ? HG.view : VIEW).convMap.get(a.dataset.k); if (c) openHunt([c], 'this conversation'); }
    else if (act === 'copy-ind') copyText(a.dataset.v, 'Copied ' + a.dataset.v);
    else if (act === 'hide') { S.lastClick = null; setQuery(FE.hide(qEl.value.trim(), a.dataset.f, a.dataset.v)); }
    else if (act === 'clear-part') { S.lastClick = null; setQuery(FE.clear(qEl.value.trim(), a.dataset.f, a.dataset.v)); }
    else if (act === 'clear-conv') {
      const c = VIEW.convMap.get(a.dataset.k);
      if (!c) return;
      S.lastClick = null;
      setQuery([['src', c.c], ['dst', c.s], ['svc', c.svc]].reduce((q, [f, v]) => FE.clear(q, f, v), qEl.value.trim()));
    } else if (act === 'copy-conv') {
      const c = VIEW.convMap.get(a.dataset.k);
      copyText(JSON.stringify(convJSON(c), null, 2), 'Conversation copied as JSON');
    }
  });

  const subEl = $('#sub');
  subEl.addEventListener('mouseover', (e) => { if (e.target.closest('[data-tip=l2]') && D) { tip.innerHTML = l2TipHTML(); tip.classList.add('on'); placeTip(e); } });
  subEl.addEventListener('mousemove', (e) => { if (e.target.closest('[data-tip=l2]')) placeTip(e); });
  subEl.addEventListener('mouseout', (e) => { if (e.target.closest('[data-tip=l2]')) hideTip(); });
  subEl.addEventListener('focusin', (e) => { const el = e.target.closest('[data-tip=l2]'); if (el && D) { const r = el.getBoundingClientRect(); tip.innerHTML = l2TipHTML(); tip.classList.add('on'); placeTip({ clientX: r.left, clientY: r.bottom, target: el }); } });
  subEl.addEventListener('focusout', hideTip);
  subEl.addEventListener('click', (e) => {
    if (e.target.closest('#oldintel')) { updateLists(); return; }
    if (e.target.closest('#ownintel')) { INTEL.own = null; INTEL.ownName = ''; rejudge(); return; }
    if (e.target.closest('#known')) { S.hideList = !S.hideList; resetPages(); render({ timeline: true }); syncURL(true); }
    if (e.target.closest('#ownlist')) {
      if (!LISTS.own) {
        e.stopPropagation();
        const at = e.target.getBoundingClientRect(), box = $('#listPop');
        box.style.left = Math.max(8, Math.min(at.left, window.innerWidth - 296)) + 'px';
        box.style.top = at.bottom + 6 + 'px';
        $('#listAge').textContent = INTEL.builtin ? 'Threat intel here is from ' + INTEL.builtin.updated + '.' : '';
        box.classList.toggle('on');
        return;
      }
      LISTS.own = null; LISTS.ownName = '';
      refreshLists();
    }
    if (e.target.closest('#bcast')) { S.hideGroup = !S.hideGroup; resetPages(); render({ timeline: true }); syncURL(true); }
  });
