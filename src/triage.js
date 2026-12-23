/* strayflow triage — decides which conversations look worth a closer look. No dependencies, no DOM.
 * Runs in the browser and under Node.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const Intel = root.StrayflowIntel || require('./intel.js');

  // What each tag adds to a conversation's score. Nothing a connection merely does reaches 60 ("high") by itself: it takes
  // signals stacking up. Only a certificate already known to belong to malware does, as two servers never share one by chance.
  // Threat lists only ever add: no list knows everything, so behavior alone can still reach 100.
  const KNOWN = { 'known-cert': 60, 'known-bad': 40, 'bad-network': 30 };
  const POINTS = {
    ...KNOWN, 'no-ua': 40, 'clear-login': 40, 'no-dns': 35, 'same-path': 30, 'plain-443': 30, 'dyn-dns': 30, 'self-signed': 25, 'long-cert': 25, 'new-cert': 15, 'dns-tunnel': 35, 'nx-burst': 30, 'admin-sweep': 40, 'port-scan': 35, 'brute-force': 35, kerberoast: 45, 'name-poison': 45, 'icmp-tunnel': 35, 'ntlm-spread': 30, 'admin-share': 30, 'remote-service': 30, 'remote-task': 30, 'remote-wmi': 30, 'remote-dcom': 30, dcsync: 50, zerologon: 55,
    'printer-bug': 40, 'spooler-callback': 20, 'kerb-spray': 35, smbghost: 55, sigred: 50, 'rc4-logon': 30, 'rc4-downgrade': 40, 'remote-pwd-reset': 20, dcshadow: 50, 'dpapi-domain-key': 50, 'log-clear': 40, 'remote-eventlog': 5,
    'random-name': 15, 'tool-port': 20, 'rpc-scan': 20, 'dpapi-backup': 5,
    'share-enum': 5, 'account-enum': 5, 'remote-registry': 5, 'ping-sweep': 5,
    heartbeat: 25, periodic: 20, jittered: 20, 'no-sni': 20, 'tls-port': 15, upload: 15, 'old-browser': 15, 'script-ua': 10, 'same-size': 10, http: 10,
  };
  const HIGH = 60, MEDIUM = 40;

  function isPrivate(ip) {
    return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fe80:|fc|fd|::1$)/i.test(ip);
  }

  function median(values) {
    if (!values.length) return undefined;
    const a = Float64Array.from(values).sort();
    const m = a.length >> 1;
    return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2;
  }
  function deviation(values) {
    const mean = values.reduce((s, x) => s + x, 0) / values.length;
    return Math.sqrt(values.reduce((s, x) => s + (x - mean) ** 2, 0) / (values.length - 1));
  }

  // Sessions that start on a regular interval. Two ways to qualify:
  //   steady    5+ sessions, 80% of the gaps within 10% of the median gap
  //   jittered  8+ sessions, half the gaps within 28% of the median and 80% within 60%. Holds up to about
  //             +/-50% of random jitter; random (Poisson) traffic passes under 2% of the time.
  // spread is how far a typical gap sits from the median, as a fraction of it.
  function periodicity(starts) {
    if (starts.length < 5) return null;
    const t = Float64Array.from(starts).sort();
    const gaps = [];
    for (let i = 1; i < t.length; i++) gaps.push(t[i] - t[i - 1]);
    const med = median(gaps);
    if (med < 2) return null;
    const within = (share) => gaps.filter((x) => Math.abs(x - med) <= med * share);
    const spread = median(gaps.map((x) => Math.abs(x - med))) / med;
    const close = within(0.1);
    const jitter = close.length > 1 ? deviation(close) / med : 0;
    if (close.length / gaps.length >= 0.8 && jitter <= 0.05) return { steady: true, med, within: close.length, of: gaps.length, jitter, spread };
    const near = within(0.6);
    if (starts.length >= 8 && spread <= 0.28 && near.length / gaps.length >= 0.8) return { steady: false, med, within: near.length, of: gaps.length, jitter: null, spread };
    return null;
  }

  // Public authorities have never been allowed to issue for much over five years, and since 2020 not over 398 days.
  const LONGEST = 1900 * 86400;
  const NEWEST = 3 * 86400;   // issued under three days before the session

  // A timer ticking inside one connection, possibly with other traffic in between. Looks for the longest run of beats
  // a fixed step apart, then asks how likely that run would be if the same beats fell at random.
  function rhythm(beats) {
    const n = Math.min(beats.length, 400);
    if (n < 8) return null;
    const span = beats[n - 1] - beats[0];
    const tried = new Set();
    let best = null;
    for (let i = 0; i < Math.min(n, 60); i++) {
      for (let j = i + 1; j < Math.min(n, i + 6); j++) {
        const step = beats[j] - beats[i];
        const bin = Math.round(Math.log(step) / 0.02);
        if (step < 2 || step * 7 > span || tried.has(bin)) continue;
        tried.add(bin);
        const tol = Math.max(0.25, step * 0.03);
        for (let s = i; s < n && beats[s] < beats[i] + step; s++) {
          let at = beats[s], hits = 1;
          for (let k = s + 1; k < n; k++) {
            if (beats[k] > at + step + tol) break;
            if (beats[k] >= at + step - tol) { at = beats[k]; hits++; }
          }
          // most hits wins, so a 10 s timer isn't reported as a 20 s one
          if (at - beats[s] >= span * 0.6 && (!best || hits > best.hits)) best = { step, tol, hits, length: at - beats[s] };
        }
      }
    }
    if (!best || best.hits < 8) return null;
    const chance = 1 - Math.exp(-(n / span) * 2 * best.tol);          // of a beat landing in any one slot
    const luck = n * tried.size * Math.pow(chance, best.hits - 1);
    return luck < 0.01 ? { med: best.length / (best.hits - 1), hits: best.hits } : null;
  }
  function heartbeat(c) {
    for (const f of c.flows) {
      if (!f.beats || f.bc / f.beats.length > 5000) continue;
      const p = periodicity(f.beats);
      const r = p ? { med: p.med, hits: p.within + 1 } : rhythm(f.beats);
      if (r) return r;
    }
    return null;
  }

  // Ports where TLS is expected. 3389 is there because RDP wraps itself in TLS.
  const TLS_PORTS = new Set([25, 110, 143, 443, 465, 563, 587, 636, 853, 989, 990, 993, 995, 1433, 2376, 3269, 3306, 3389, 5061, 5222, 5223,
    5228, 5229, 5230, 5269, 5432, 5671, 6443, 6514, 8443, 8883, 9443]);
  const MAIL_PORTS = new Set([25, 465, 587]);   // mail servers often skip SNI

  // True if the name, or any parent of it, is in the set: "a.b.example.com" matches "example.com".
  function inDomains(name, set) {
    for (let d = name; d;) {
      if (set.has(d)) return true;
      const dot = d.indexOf('.');
      if (dot < 0) return false;
      d = d.slice(dot + 1);
    }
    return false;
  }
  function parseDomains(text) {
    return new Set(text.split('\n').map((l) => l.trim().toLowerCase()).filter((l) => l && l[0] !== '#'));
  }

  // ------------------------------------------------------------------ user agents
  // Only plain HTTP shows them; TLS hides them.

  // When each browser version came out, to tell how old a claimed one is. Between two rows it's a straight line;
  // after the last, a new version every four weeks. IE only counts without a Trident token: Windows apps still send
  // "MSIE 7.0 ... Trident/7.0" today, but a bare MSIE 6 or 7 really is from the XP years.
  const DAY = 86400;
  const RELEASES = {
    Chrome: [[1, '2008-12-11'], [10, '2011-03-08'], [20, '2012-06-26'], [30, '2013-10-01'], [40, '2015-01-21'], [50, '2016-04-13'],
      [60, '2017-07-25'], [70, '2018-10-16'], [80, '2020-02-04'], [90, '2021-04-14'], [100, '2022-03-29'], [110, '2023-02-07'],
      [120, '2023-12-05'], [130, '2024-10-15'], [140, '2025-09-02']],
    Firefox: [[4, '2011-03-22'], [10, '2012-01-31'], [20, '2013-04-02'], [30, '2014-06-10'], [40, '2015-08-11'], [50, '2016-11-15'],
      [60, '2018-05-09'], [70, '2019-10-22'], [80, '2020-06-30'], [90, '2021-04-19'], [100, '2022-05-03'], [110, '2023-02-14'],
      [120, '2023-11-21'], [130, '2024-09-03'], [140, '2025-06-24']],
    'Internet Explorer': [[5, '1999-03-18'], [6, '2001-08-27'], [7, '2006-10-18']],
  };
  for (const rows of Object.values(RELEASES)) for (const r of rows) r[1] = Date.parse(r[1] + 'T00:00:00Z') / 1000;
  function released(name, v) {
    const rows = RELEASES[name];
    if (v < rows[0][0]) return null;
    for (let i = 1; i < rows.length; i++) {
      const [v0, t0] = rows[i - 1], [v1, t1] = rows[i];
      if (v <= v1) return t0 + (t1 - t0) * (v - v0) / (v1 - v0);
    }
    if (name === 'Internet Explorer') return null;
    const [vn, tn] = rows[rows.length - 1];
    return tn + (v - vn) * 28 * DAY;
  }
  function browserOf(ua) {
    let m = /\bFirefox\/(\d+)\./.exec(ua);
    if (m) return { name: 'Firefox', v: +m[1] };
    m = /\bChrome\/(\d+)\./.exec(ua);
    if (m) return { name: 'Chrome', v: +m[1] };
    m = /\bMSIE (\d+)\.\d/.exec(ua);
    if (m && !/Trident\//.test(ua)) return { name: 'Internet Explorer', v: +m[1] };
    return null;
  }
  // A browser version over two years older than the request, or one that hadn't come out yet.
  function oldBrowser(ua, t) {
    if (!(t > 1.2e9)) return null;   // no real clock
    const b = browserOf(ua);
    const at = b && released(b.name, b.v);
    if (!at) return null;
    if (at < t - 730 * DAY) return { ...b, year: new Date(at * 1000).getUTCFullYear() };
    if (at > t + 90 * DAY) return { ...b, future: true };
    return null;
  }

  // Scripting tools and libraries. A package manager or updater names itself instead, so it doesn't match.
  const SCRIPTS = [
    [/^curl\//i, 'curl'], [/^Wget\//i, 'Wget'], [/^python-requests\//i, 'Python'], [/^Python-urllib\//i, 'Python'], [/^python-httpx\//i, 'Python'],
    [/^aiohttp\//i, 'Python'], [/^PycURL\//i, 'Python'], [/WindowsPowerShell\//, 'PowerShell'], [/^PowerShell\//i, 'PowerShell'],
    [/WinHttp\.WinHttpRequest/i, 'a Windows script'], [/^Go-http-client\//, 'Go'], [/^Java\//, 'Java'], [/^libwww-perl\//, 'Perl'],
    [/^Ruby$/, 'Ruby'], [/^Nim httpclient/, 'Nim'], [/^AutoIt$/i, 'AutoIt'], [/HeadlessChrome\//, 'headless Chrome'],
    [/^(axios|node-fetch|undici)\b/i, 'Node.js'],
  ];
  function scriptOf(ua) {
    for (const [re, name] of SCRIPTS) if (re.test(ua)) return name;
    return null;
  }

  // Operating systems' own connectivity checks, some of which send no user agent. Exempt from that one rule only,
  // and only for the exact site and page, so a lookalike request elsewhere still counts.
  const OS_CHECKS = new Set(['www.msftconnecttest.com/connecttest.txt', 'ipv6.msftconnecttest.com/connecttest.txt', 'www.msftncsi.com/ncsi.txt',
    'captive.apple.com/hotspot-detect.html', 'www.apple.com/library/test/success.html', 'connectivitycheck.gstatic.com/generate_204',
    'connectivitycheck.android.com/generate_204', 'clients3.google.com/generate_204', 'www.google.com/gen_204', 'detectportal.firefox.com/canonical.html',
    'detectportal.firefox.com/success.txt', 'connectivity-check.ubuntu.com/', 'nmcheck.gnome.org/check_network_status.txt']);
  const osCheck = (h) => OS_CHECKS.has((h.host || '').replace(/:\d+$/, '').toLowerCase() + (h.uri || '').split('?')[0]);

  // What the requests' user agents say about a conversation to a public server.
  function userAgents(c) {
    const out = {};
    for (const f of c.flows) {
      for (const h of f.http || []) {
        if (h.method === 'CONNECT') continue;   // proxies get no user agent from many clients
        if (!h.ua) { if (!h.cut && !osCheck(h)) out.none = true; continue; }
        if (!out.script) out.script = scriptOf(h.ua);
        if (!out.old) out.old = oldBrowser(h.ua, h.t);
      }
    }
    return out;
  }

  // One client asking several different sites for the same page, the way FormBook hides its real server among
  // decoys. "/" and everyday files (icons, robots.txt, connectivity checks) don't count. Returns, per client, the
  // paths it asked of SITES or more hosts, with how many.
  const SITES = 3;
  const EVERYDAY = /(^\/$)|\.(ico|png|jpe?g|gif|svg|webp|css|js|txt|xml|crl|crt|cab)$|^\/(generate_204|hotspot-detect\.html|success\.html)$/i;
  function pathOf(uri) {
    const q = uri.search(/[?#]/);
    return q < 0 ? uri : uri.slice(0, q);
  }
  function sharedPaths(convs) {
    const seen = new Map();   // client -> path -> Set of hosts
    for (const c of convs.values()) {
      if (c.grp || isPrivate(c.s)) continue;
      for (const f of c.flows) {
        for (const h of f.http || []) {
          if (!h.uri || h.uri[0] !== '/') continue;
          const path = pathOf(h.uri);
          if (path.length < 3 || EVERYDAY.test(path)) continue;
          const host = (h.host || c.s).replace(/:\d+$/, '').toLowerCase();
          let paths = seen.get(f.c);
          if (!paths) seen.set(f.c, paths = new Map());
          let hosts = paths.get(path);
          if (!hosts) paths.set(path, hosts = new Set());
          if (hosts.size < 100) hosts.add(host);
        }
      }
    }
    const out = new Map();
    for (const [client, paths] of seen) {
      for (const [path, hosts] of paths) {
        if (hosts.size < SITES) continue;
        if (!out.has(client)) out.set(client, new Map());
        out.get(client).set(path, hosts.size);
      }
    }
    return out;
  }
  function samePath(c, shared) {
    let best = null;
    for (const f of c.flows) {
      const paths = shared.get(f.c);
      if (!paths) continue;
      for (const h of f.http || []) {
        const n = h.uri && paths.get(pathOf(h.uri));
        if (n && (!best || n > best.sites)) best = { path: pathOf(h.uri), sites: n };
      }
    }
    return best;
  }

  const PROTO = { 1: 'icmp', 2: 'igmp', 6: 'tcp', 17: 'udp', 41: 'ipv6', 47: 'gre', 50: 'esp', 51: 'ah', 58: 'icmp6', 89: 'ospf', 132: 'sctp' };
  function isGroupIP(ip) {
    return /^(22[4-9]|23\d)\./.test(ip) || ip === '255.255.255.255' || /^ff[0-9a-f]{2}:/i.test(ip);
  }
  // Gives each session its protocol name, its service, and whether it went to a broadcast or multicast address.
  function label(flows) {
    for (const f of flows) {
      f.pn = PROTO[f.proto] || String(f.proto);
      f.svc = f.proto === 6 || f.proto === 17 ? f.sp + '/' + f.pn : f.pn;
      // destination MAC group bit, group IP ranges, or x.x.x.255 when there is no MAC to go on
      f.grp = f.mcast || isGroupIP(f.s) || (!f.l2 && /\.255$/.test(f.s));
    }
    return flows;
  }

  function convKey(f) { return f.c + '|' + f.s + '|' + f.svc; }

  // A public address contacted without resolving a name first. Says nothing if the capture holds no DNS at all,
  // if the connection was already open when the capture began (its lookup would have come before), or if only part
  // of its ClientHello was captured (the name may be in the rest). A bare IP in the HTTP Host header settles it alone.
  // Public DNS resolvers, which browsers and phones reach by address for encrypted DNS (DoH, DoT). Nobody else can
  // serve from these addresses, so a missing lookup or SNI means nothing there. Their timers still count.
  const RESOLVERS = new Set(['1.1.1.1', '1.0.0.1', '1.1.1.2', '1.0.0.2', '1.1.1.3', '1.0.0.3', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112',
    '9.9.9.10', '149.112.112.10', '9.9.9.11', '149.112.112.11', '208.67.222.222', '208.67.220.220', '94.140.14.14', '94.140.15.15',
    '2606:4700:4700::1111', '2606:4700:4700::1001', '2001:4860:4860::8888', '2001:4860:4860::8844', '2620:fe::fe', '2620:fe::9']);
  const resolver = (c) => RESOLVERS.has(c.s) && (c.sp === 443 || c.sp === 853);

  const tunnel = (f) => !!(f.http && f.http.length && f.http.every((h) => h.method === 'CONNECT'));

  // The registered domain a name sits under: the last two labels, or three under a country's own second level (co.uk).
  function baseDomain(name) {
    const l = name.toLowerCase().replace(/\.$/, '').split('.');
    if (l.length < 3) return l.join('.');
    const n = l[l.length - 1].length === 2 && l[l.length - 2].length <= 3 ? 3 : 2;
    return l.slice(-n).join('.');
  }
  const LOCAL = /(^|\.)(local|lan|home|internal|localdomain|home\.arpa|in-addr\.arpa|ip6\.arpa)$/i;

  // Data smuggled out through DNS: many different long names under one domain, or most of them asking for TXT or NULL
  // records, which can carry data back. Only plain DNS shows this; DNS over HTTPS or TLS hides it. Popular domains are
  // left out, since only whoever runs a domain's own name servers can receive what's sent this way.
  const TUNNEL_NAMES = 20, TUNNEL_LABEL = 24, TUNNEL_TXT = 10;
  const CARRIERS = new Set(['TXT', 'NULL', 'CNAME', 'MX']);   // record types tunnels pull data back in
  function dnsTunnel(flows, ctx) {
    const by = new Map();
    for (const f of flows) {
      for (const q of f.dns || []) {
        const name = q.qname && q.qname.toLowerCase().replace(/\.$/, '');
        if (!name || LOCAL.test(name)) continue;
        const base = baseDomain(name);
        if (name === base || (ctx.popular && inDomains(base, ctx.popular))) continue;
        let d = by.get(base);
        if (!d) by.set(base, d = { names: new Set(), lens: [], txt: 0, n: 0 });
        d.n++;
        if (CARRIERS.has(q.qtype)) d.txt++;
        if (!d.names.has(name) && d.names.size < 5000) { d.names.add(name); d.lens.push(name.length - base.length - 1); }
      }
    }
    let best = null;
    for (const [domain, d] of by) {
      const long = d.names.size >= TUNNEL_NAMES && median(d.lens) >= TUNNEL_LABEL, txt = d.names.size >= TUNNEL_TXT && d.txt / d.n >= 0.5;
      if ((long || txt) && (!best || d.names.size > best.names)) best = { domain, names: d.names.size, txt };
    }
    return best;
  }

  // Malware with a domain generation algorithm (DGA) tries name after made-up name until one exists. Seen as many
  // different domains that don't exist. Single-label names (Chrome probes three random ones at startup), local
  // names and popular domains don't count.
  const NX_DOMAINS = 10;
  function nxBurst(c, ctx) {
    if (c.sp !== 53) return null;
    const bases = new Map();
    for (const f of c.flows) {
      for (const q of f.dns || []) {
        if (q.rcode !== 3 || !q.qname) continue;
        const name = q.qname.toLowerCase().replace(/\.$/, '');
        if (name.indexOf('.') < 0 || LOCAL.test(name)) continue;
        const base = baseDomain(name);
        if (ctx.popular && inDomains(base, ctx.popular)) continue;
        if (!bases.has(base) && bases.size < 1000) bases.set(base, name);
      }
    }
    return bases.size >= NX_DOMAINS ? { domains: bases.size, examples: Array.from(bases.values()).slice(0, 3) } : null;
  }

  // What one client did across the whole capture: which inside machines it reached on remote-admin ports (SMB, RPC,
  // RDP, WinRM, SSH, Telnet, VNC), the way an attacker moves from one machine to the next, and how many ports it tried
  // on any one server, the way a port scan does. TCP only, so discovery chatter over UDP doesn't count.
  const ADMIN = new Set([22, 23, 135, 139, 445, 3389, 5900, 5985, 5986]);

  // Password guessing: one client opening many short, small sessions to a login service on one server. Each guess
  // is a fresh connection that's over in seconds. A real login keeps its session open, or opens a handful.
  const LOGIN = new Set([21, 22, 23, 25, 110, 143, 389, 445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 5985, 5986]);
  const GUESSES = 20;

  // Kerberoasting: asking the domain controller for tickets to several service accounts, and only taking the old RC4
  // encryption, whose tickets crack offline. Windows asks for AES first; tools like Rubeus and Impacket's
  // GetUserSPNs ask for RC4. Renewing the logon ticket itself (krbtgt) doesn't count.
  const ROASTS = 3;

  // LLMNR and NetBIOS poisoning (Responder, Inveigh): one machine answering local name lookups for many different
  // names, or for "wpad", so others send it their logins. A machine normally only answers for its own name.
  const POISONED = 3;

  // Data carried inside pings (icmpsh, ptunnel, icmptunnel): lots of echo requests that are big, or add up to a lot.
  // An ordinary ping sends 32 to 56 bytes of filler.
  const ECHOES = 20;

  // Default ports of attack tools, each from a published source (see docs/scoring.md). Attackers can change them and
  // often do, so a match is a nudge. When a capture starts mid-connection either end could be the server, so both count.
  // Once the SYN was seen, the client's port is only a random one the system picked, and a busy host gets to any of
  // these by chance. Remcos's 2404 is also the IEC 60870-5-104 port in power-grid networks, so it only counts toward
  // the internet.
  const TOOL_PORTS = {
    4444: { tool: 'Metasploit' }, 50050: { tool: 'Cobalt Strike team server' }, 40056: { tool: 'Havoc team server' },
    31337: { tool: 'Sliver multiplayer' }, 6606: { tool: 'AsyncRAT' }, 7707: { tool: 'AsyncRAT' }, 8808: { tool: 'AsyncRAT' },
    4782: { tool: 'Quasar' }, 2404: { tool: 'Remcos', outside: true },
  };
  function toolPort(c) {
    for (const p of [c.sp, ...new Set(c.flows.filter((f) => !f.syn).map((f) => f.cp))]) {
      const t = TOOL_PORTS[p];
      if (t && !(t.outside && isPrivate(c.s))) return { port: p, tool: t.tool };
    }
    return null;
  }

  // A domain made up by a generator rather than a person: its own label (the part before the suffix) is 8 or more
  // hex digits with at least one digit and one letter, or 12+ letters with almost no vowels. A booster, not a verdict.
  function randomName(c, ctx) {
    for (const n of ctx.names[c.s] || []) {
      const base = baseDomain(n);
      if (ctx.popular && inDomains(base, ctx.popular)) continue;
      const label = base.split('.')[0];
      if (/^[0-9a-f]{8,}$/.test(label) && /\d/.test(label) && /[a-f]/.test(label)) return n;
      if (/^[a-z]{12,}$/.test(label) && (label.match(/[aeiou]/g) || []).length / label.length < 0.2) return n;
    }
    return null;
  }
  function icmpTunnel(c) {
    if (c.proto !== 1 && c.proto !== 58) return null;
    let echoes = 0, pc = 0;
    for (const f of c.flows) { echoes += (f.icmp && (f.icmp[8] || f.icmp[128])) || 0; pc += f.pc || 0; }
    if (echoes < ECHOES || !pc) return null;
    const avg = Math.round(c.bc / pc);
    return avg > 200 || c.bc + c.bs > 50e3 ? { echoes, avg } : null;
  }
  function poisoners(convs) {
    const by = new Map();
    for (const c of convs.values()) for (const f of c.flows) for (const a of f.answered || []) {
      if (!by.has(a.by)) by.set(a.by, new Set());
      by.get(a.by).add(a.name);
    }
    const out = new Map();
    for (const [ip, names] of by) if (names.size >= POISONED || names.has('wpad')) out.set(ip, Array.from(names));
    return out;
  }
  const weak = (etypes) => etypes.some((e) => e === 23 || e === 24) && !etypes.some((e) => e === 17 || e === 18);
  function kerberoast(c) {
    if (c.sp !== 88) return null;
    const spns = new Set();
    for (const f of c.flows) for (const k of f.krb || []) if (k.msg === 'TGS' && k.sname && !/^krbtgt\//i.test(k.sname) && weak(k.etypes)) spns.add(k.sname);
    return spns.size >= ROASTS ? { services: spns.size, examples: Array.from(spns).slice(0, 3) } : null;
  }
  function bruteForce(c) {
    if (c.proto !== 6 || !LOGIN.has(c.sp)) return null;
    const short = c.flows.filter((f) => f.last - f.first < 10 && f.bc + f.bs < 20000);
    return short.length >= GUESSES && short.length / c.flows.length >= 0.8 ? { tries: short.length } : null;
  }
  const SWEEP_HOSTS = 8, SCAN_PORTS = 50;
  // Pass the hash: signing in with NTLM over SMB to many machines. Domain machines normally use Kerberos, and a
  // stolen hash only works with NTLM. Also: opening C$ or ADMIN$ on another machine, which PsExec and its
  // relatives do to copy and start a program there.
  const NTLM_HOSTS = 5;
  const ADMIN_SHARE = /^([A-Z]|ADMIN)\$$/;
  // Remote procedure calls over SMB named pipes say what a client was after. Starting services (svcctl, as PsExec does)
  // and scheduling tasks (atsvc) on another machine score like lateral movement. Listing shares, users and groups,
  // or reading the registry, is ordinary for admins and Windows itself, so those are context with only a few points.
  const PIPE_TAGS = { svcctl: 'remote-service', atsvc: 'remote-task', tsch: 'remote-task', srvsvc: 'share-enum', samr: 'account-enum', winreg: 'remote-registry',
    'wmi-login': 'remote-wmi', backupkey: 'dpapi-backup' };
  const CONTEXT = new Set(['share-enum', 'account-enum', 'remote-registry', 'dpapi-backup', 'remote-eventlog']);
  // Directory replication (DRSGetNCChanges, opnum 3) asked for by a machine that isn't a domain controller is DCSync.
  // Domain controllers are told apart by serving Kerberos or LDAP in the capture.
  const DC_PORTS = new Set([88, 389, 3268]);
  // Zerologon: the same client trying to set up a Netlogon secure channel over and over (NetrServerAuthenticate,
  // 2 and 3), each try a 1-in-256 guess. A real machine does it once.
  const NETLOGON_AUTH = ['5', '15', '26'], ZEROLOGON = 20;
  // The printer bug (SpoolSample, PetitPotam's cousin): asking a domain controller's print spooler to report changes
  // to a path the attacker controls, which makes the DC sign in there. Opnums 62 and 65.
  // Kerberos password spraying or user enumeration (kerbrute): logon requests (AS-REQ) for many different accounts.
  const SPRAY_USERS = 8, EPM_LOOKUPS = 50;
  const SWEEP_PINGS = 10;
  function reach(convs, ctx) {
    const admin = new Map(), ports = new Map(), ntlm = new Map(), pinged = new Map();
    const dcs = new Set(), lateral = new Map(), netlogon = new Map(), users = new Map();
    const at = (m, k, make) => { if (!m.has(k)) m.set(k, make()); return m.get(k); };
    for (const c of convs.values()) if (!c.grp && (DC_PORTS.has(c.sp) && c.flows.some((f) => f.ps) || c.flows.some((f) => f.rpc && (f.rpc.netlogon || f.rpc.drsuapi)))) dcs.add(c.s);
    const pairs = new Set(Array.from(convs.values(), (c) => c.flows[0].c + '|' + c.s + '|' + c.sp));
    for (const c of convs.values()) {
      if (c.grp) continue;
      const client = c.flows[0].c, pair = client + '|' + c.s;
      // what this client did to this server over SMB and RPC, whichever connection it came by
      for (const f of c.flows) {
        const found = at(lateral, pair, () => new Map());
        const share = f.smb && f.smb.shares.find((s) => ADMIN_SHARE.test(s));
        if (share) found.set('admin-share', { share });
        for (const p of (f.smb && f.smb.pipes) || []) if (PIPE_TAGS[p]) found.set(PIPE_TAGS[p], { pipe: p });
        const rpc = f.rpc || {};
        for (const name of Object.keys(rpc)) if (PIPE_TAGS[name]) found.set(PIPE_TAGS[name], { pipe: name });
        if (rpc['dcom-activate'] || rpc.idispatch) found.set(rpc.idispatch ? 'dcom-dispatch' : 'dcom-activate', true);
        if (rpc.drsuapi && rpc.drsuapi.ops['3'] && !dcs.has(client)) found.set('dcsync', { calls: rpc.drsuapi.ops['3'] });
        // capture started after the bind: DRSBind (0), DRSCrackNames (12) and DRSGetNCChanges (3) on a sealed
        // connection to a dynamic port is DCSync's call pattern, even unnamed
        const u = rpc.unbound;
        if (u && u.sealed && c.sp >= 49152 && u.ops['0'] && u.ops['3'] && u.ops['12'] && !dcs.has(client)) found.set('dcsync', { calls: u.ops['3'], guessed: true });
        // DCShadow: a machine that isn't a DC asking a DC to add it as a replication partner (DRSReplicaAdd, 5)
        if (rpc.drsuapi && rpc.drsuapi.ops['5'] && !dcs.has(client)) found.set('dcshadow', { how: 'DRSReplicaAdd' });
        if (f.dsa && !dcs.has(client)) found.set('dcshadow', { how: f.dsa === 'GC/' ? 'a GC/ service name over LDAP' : 'an nTDSDSA object over LDAP' });
        if (f.dcom) found.set('remote-dcom', { object: f.dcom });
        if (f.dpapiKey) found.set('dpapi-domain-key', true);
        const ev = rpc.eventlog || rpc.eventlog6;
        if (ev) found.set((rpc.eventlog && rpc.eventlog.ops['0']) || (rpc.eventlog6 && rpc.eventlog6.ops['6']) ? 'log-clear' : 'remote-eventlog', true);
        // a DC never needs to be a print server; elsewhere, the server signing back in to the client is the tell
        if (rpc.spoolss && (rpc.spoolss.ops['62'] || rpc.spoolss.ops['65'])) {
          if (dcs.has(c.s)) found.set('printer-bug', true);
          else if (pairs.has(c.s + '|' + client + '|445')) found.set('spooler-callback', true);
        }
        if (rpc.samr && (rpc.samr.ops['37'] || rpc.samr.ops['58'])) found.set('remote-pwd-reset', true);
        if (f.smb && f.smb.ghost) found.set('smbghost', true);
        // ept_lookup lists everything a machine runs; ordinary clients ask for one service (ept_map) instead
        if (rpc.epm && ((rpc.epm.ops['2'] || 0) >= EPM_LOOKUPS || (rpc.epm.ops['2'] && c.bs > 10000))) found.set('rpc-scan', { lookups: rpc.epm.ops['2'] });
        if (rpc.netlogon) netlogon.set(pair, (netlogon.get(pair) || 0) + NETLOGON_AUTH.reduce((s, o) => s + (rpc.netlogon.ops[o] || 0), 0));
        for (const k of f.krb || []) if (k.msg === 'AS' && k.cname) at(users, pair, () => new Set()).add(k.cname.toLowerCase());
      }
      if ((c.proto === 1 || c.proto === 58) && isPrivate(client) && isPrivate(c.s) && c.flows.some((f) => f.icmp && (f.icmp[8] || f.icmp[128]))) {
        if (!pinged.has(client)) pinged.set(client, new Set());
        pinged.get(client).add(c.s);
      }
      if (c.proto !== 6) continue;
      if (client === c.s) continue;
      if (!ports.has(pair)) ports.set(pair, new Set());
      ports.get(pair).add(c.sp);
      if (c.sp === 445 && c.flows.some((f) => f.smb && f.smb.ntlm)) {
        if (!ntlm.has(client)) ntlm.set(client, new Set());
        ntlm.get(client).add(c.s);
      }
      if (ADMIN.has(c.sp) && isPrivate(client) && isPrivate(c.s)) {
        if (!admin.has(client)) admin.set(client, new Set());
        admin.get(client).add(c.s);
      }
    }
    for (const found of lateral.values()) if (found.has('dcom-activate') && found.has('dcom-dispatch')) found.set('remote-dcom', true);
    const dnsBy = new Map(), dnsOut = new Map();
    for (const c of convs.values()) if (c.sp === 53 && !c.grp) for (const f of c.flows) at(dnsBy, f.c, () => []).push(f);
    for (const [client, flows] of dnsBy) { const t = dnsTunnel(flows, ctx); if (t) dnsOut.set(client, t); }
    return { admin, ports, ntlm, pinged, dcs, lateral, netlogon, users, dnsOut };
  }

  const popularName = (c, ctx) => !!ctx.popular && (ctx.names[c.s] || []).some((n) => inDomains(n, ctx.popular));

  function noDns(c, ctx) {
    if (!isPrivate(c.s) && !c.grp && !ctx.names[c.s] && c.flows.some((f) => f.http && f.http.some((h) => h.host && h.host.replace(/:\d+$/, '') === c.s))) return true;
    if (resolver(c) || c.flows.some((f) => f.stun || f.zoom)) return false;   // video calls learn their addresses from the call, not DNS
    return ctx.dnsSeen && (c.proto === 6 || c.proto === 17) && !isPrivate(c.s) && !c.grp && !ctx.names[c.s] &&
      c.sp !== 53 && c.sp !== 123 && !c.flows.some((f) => f.sni) && c.flows.some((f) => f.start) && !c.flows.some((f) => f.tls === 'partial');
  }

  const SMALL = 50e3;   // a check-in moves little data; video players also fetch on a loose rhythm, but in big pieces

  // Check-ins from one implant tend to be nearly the same size: 80% of sessions within 10% of the median sent.
  function sameSize(c) {
    if (c.flows.length < 5 || c.sp === 53 || c.sp === 123) return false;
    const sent = c.flows.map((f) => f.bc);
    const med = median(sent);
    return med < 5000 && sent.filter((x) => Math.abs(x - med) <= med * 0.1).length / sent.length >= 0.8;
  }

  function triage(c, ctx, reached, shared, spread, poison) {
    let periodic = periodicity(c.flows.map((f) => f.first));
    if (periodic && !periodic.steady && median(c.flows.map((f) => f.bc + f.bs)) > SMALL) periodic = null;
    const tags = [];
    if (reached && !c.grp) {
      const known = Intel.check(c, ctx.intel, { of: ctx.names, reached });
      if (known.cert) tags.push({ id: 'known-cert', warn: true, hit: known.cert });
      if (known.bad) tags.push({ id: 'known-bad', warn: true, hit: known.bad });
      else if (known.network) tags.push({ id: 'bad-network', warn: true, hit: known.network });
    }
    if (periodic && !c.grp) tags.push({ id: periodic.steady ? 'periodic' : 'jittered', warn: true });   // broadcast and multicast are periodic by design
    if (noDns(c, ctx)) tags.push({ id: 'no-dns', warn: true });
    if (!c.grp && !isPrivate(c.s)) {
      const cert = c.flows.map((f) => f.cert).find((x) => x && (x.self || x.to - x.from > LONGEST));
      if (cert) tags.push({ id: cert.self ? 'self-signed' : 'long-cert', warn: true });
      // A certificate issued days before the traffic, on a site nobody's heard of. Sites renew every few weeks now,
      // so this only nudges the score up; it never decides anything on its own. Popular names are left out.
      else if (!popularName(c, ctx)) {
        const fresh = c.flows.find((f) => f.cert && f.cert.from != null && f.first - f.cert.from < NEWEST && f.first - f.cert.from > -86400);
        if (fresh) tags.push({ id: 'new-cert', warn: true, age: Math.max(0, fresh.first - fresh.cert.from) });
      }
      const tls = c.flows.filter((f) => f.tls);
      // only a complete hello proves the name is missing rather than cut off
      if (tls.some((f) => f.tls === 'full') && !tls.some((f) => f.sni) && !MAIL_PORTS.has(c.sp) && !resolver(c)) tags.push({ id: 'no-sni', warn: true });
      // a proxy tunnel (HTTP CONNECT, then TLS inside) is meant to carry TLS on the proxy's port
      if (tls.some((f) => !tunnel(f)) && !TLS_PORTS.has(c.sp)) tags.push({ id: 'tls-port', warn: true });
      if (ctx.dynDns && (ctx.names[c.s] || []).some((n) => inDomains(n, ctx.dynDns))) tags.push({ id: 'dyn-dns', warn: true });
      const ua = userAgents(c);
      if (ua.none) tags.push({ id: 'no-ua', warn: true });
      if (ua.script) tags.push({ id: 'script-ua', warn: true, tool: ua.script });
      if (ua.old) tags.push({ id: 'old-browser', warn: true, browser: ua.old });
      const login = c.flows.find((f) => f.login);
      if (login) tags.push({ id: 'clear-login', warn: true, proto: login.login });
      const same = samePath(c, shared);
      if (same) tags.push({ id: 'same-path', warn: true, ...same });
    }
    // judged over all of a client's lookups, whichever resolver they went to
    const leak = c.sp === 53 && spread && spread.dnsOut.get(c.flows[0].c);
    if (leak && c.flows.some((f) => (f.dns || []).some((q) => q.qname && inDomains(q.qname.toLowerCase().replace(/\.$/, ''), new Set([leak.domain]))))) tags.push({ id: 'dns-tunnel', warn: true, ...leak });
    if (c.sp === 88) {
      const rc4 = c.flows.map((f) => (f.krb || []).find((k) => k.msg === 'AS' && weak(k.etypes))).find(Boolean);
      if (rc4) tags.push({ id: 'rc4-logon', warn: true, account: rc4.cname });
      // The client offered AES and the domain controller still answered a logon in RC4: what Skeleton Key does to every
      // logon, and what an account with no AES keys gets.
      const asked = c.flows.find((f) => (f.krb || []).some((k) => k.msg === 'AS' && k.etypes.some((e) => e === 17 || e === 18)) && (f.krbRep || []).some((r) => r.msg === 'AS' && r.etype === 23));
      if (asked) tags.push({ id: 'rc4-downgrade', warn: true, account: asked.krb[0].cname });
    }
    if (c.sp === 53 && c.flows.some((f) => f.dnsBig)) tags.push({ id: 'sigred', warn: true, size: Math.max(...c.flows.map((f) => f.dnsBig || 0)) });
    const nx = nxBurst(c, ctx);
    if (nx) tags.push({ id: 'nx-burst', warn: true, ...nx });
    const liar = poison && c.flows.map((f) => (f.answered || []).find((a) => poison.has(a.by))).find(Boolean);
    if (liar) tags.push({ id: 'name-poison', warn: true, by: liar.by, via: liar.via, names: poison.get(liar.by).length, examples: poison.get(liar.by).slice(0, 3) });
    const odd = c.grp || isPrivate(c.s) ? null : randomName(c, ctx);
    if (odd) tags.push({ id: 'random-name', warn: true, name: odd });
    const tool = c.proto === 6 && toolPort(c);
    if (tool) tags.push({ id: 'tool-port', warn: true, ...tool });
    const ping = c.grp ? null : icmpTunnel(c);
    if (ping) tags.push({ id: 'icmp-tunnel', warn: true, ...ping });
    const roast = kerberoast(c);
    if (roast) tags.push({ id: 'kerberoast', warn: true, ...roast });
    const guesses = c.grp ? null : bruteForce(c);
    if (guesses) tags.push({ id: 'brute-force', warn: true, ...guesses });
    if (spread && !c.grp && (c.proto === 1 || c.proto === 58) && isPrivate(c.s)) {
      const swept = spread.pinged.get(c.flows[0].c);
      if (swept && swept.size >= SWEEP_PINGS) tags.push({ id: 'ping-sweep', warn: false, hosts: swept.size });
    }
    if (spread && !c.grp && c.flows.some((f) => f.smb || f.rpc || f.krb || f.dsa || f.dcom || f.dpapiKey)) {
      // Everything one client did to one server over SMB and RPC shows on each of those connections, so a PsExec
      // hop (admin share on 445, then the service manager over another port) reads, and scores, as one story.
      const pair = c.flows[0].c + '|' + c.s;
      for (const [id, d] of spread.lateral.get(pair) || []) {
        if (id === 'dcom-activate' || id === 'dcom-dispatch') continue;
        tags.push(Object.assign({ id, warn: !CONTEXT.has(id) }, d === true ? {} : d));
      }
      const tries = spread.netlogon.get(pair) || 0;
      if (tries >= ZEROLOGON && c.flows.some((f) => f.rpc && f.rpc.netlogon)) tags.push({ id: 'zerologon', warn: true, tries });
      const who = spread.users.get(pair);
      if (who && who.size >= SPRAY_USERS && c.sp === 88) tags.push({ id: 'kerb-spray', warn: true, accounts: who.size });
    }
    if (spread && !c.grp && c.proto === 6) {
      const client = c.flows[0].c;
      const swept = ADMIN.has(c.sp) && isPrivate(c.s) && spread.admin.get(client);
      if (swept && swept.size >= SWEEP_HOSTS) tags.push({ id: 'admin-sweep', warn: true, hosts: swept.size });
      const signed = c.sp === 445 && c.flows.map((f) => f.smb && f.smb.ntlm).find(Boolean);
      const hosts = signed && spread.ntlm.get(client);
      if (hosts && hosts.size >= NTLM_HOSTS) tags.push({ id: 'ntlm-spread', warn: true, hosts: hosts.size, account: signed });
      const tried = spread.ports.get(client + '|' + c.s);
      if (tried && tried.size >= SCAN_PORTS) tags.push({ id: 'port-scan', warn: true, ports: tried.size });
    }
    const beat = c.grp ? null : heartbeat(c);
    // A timer alone isn't risky: chat apps and mail keep one too. So it scores unless the server is a well-known
    // popular service, judged by name and never by address. Whether the name was looked up is no-dns's job.
    // encrypted DNS to a public resolver (DoH, DoT) keeps a connection ticking too
    if (beat && !popularName(c, ctx) && !resolver(c)) tags.push({ id: 'heartbeat', warn: !isPrivate(c.s) });
    if (c.sp === 443 && c.proto === 6 && !isPrivate(c.s) && c.flows.some((f) => f.opens === 'other')) tags.push({ id: 'plain-443', warn: true });
    if (c.bc >= 1e6 && c.bc > 3 * c.bs) tags.push({ id: 'upload', warn: true });
    if (!c.grp && sameSize(c)) tags.push({ id: 'same-size', warn: false });
    if (c.flows.some((f) => f.http && !tunnel(f))) tags.push({ id: 'http', warn: false });
    for (const t of tags) t.points = POINTS[t.id];
    const score = Math.min(100, tags.reduce((s, t) => s + t.points, 0));
    return { periodic, beat, tags, score, level: score >= HIGH ? 'high' : score >= MEDIUM ? 'medium' : 'low' };
  }

  // Judge every conversation once, over the whole capture, so a filter or time window can't change the verdict.
  // ctx: { names: { ip: [name, …] }, dnsSeen: boolean, dynDns: Set of domains, intel: [list, …] }. Returns a Map of convKey -> { periodic, beat, tags, score, level }.
  function analyze(flows, ctx) {
    const convs = new Map();
    for (const f of flows) {
      const key = convKey(f);
      let c = convs.get(key);
      if (!c) { c = { s: f.s, sp: f.sp, proto: f.proto, grp: f.grp, first: f.first, last: f.last, flows: [], bc: 0, bs: 0 }; convs.set(key, c); }
      c.flows.push(f);
      c.bc += f.bc; c.bs += f.bs;
      c.first = Math.min(c.first, f.first); c.last = Math.max(c.last, f.last);
    }
    let reached = null;   // every name that was really connected to, not just looked up
    if (ctx.intel && ctx.intel.length) {
      reached = new Set();
      for (const c of convs.values()) if (c.sp !== 53) for (const n of ctx.names[c.s] || []) reached.add(n);
    }
    const shared = sharedPaths(convs);
    const out = new Map();
    const spread = reach(convs, ctx), poison = poisoners(convs);
    for (const [key, c] of convs) out.set(key, triage(c, ctx, reached, shared, spread, poison));
    return out;
  }

  // the thresholds and lists the rules use, for hunt queries that look for the same thing elsewhere
  const LIMITS = { NX_DOMAINS, TUNNEL_NAMES, TUNNEL_LABEL, TUNNEL_TXT, SWEEP_HOSTS, SCAN_PORTS, GUESSES, ECHOES, NTLM_HOSTS, SPRAY_USERS };
  const api = { POINTS, KNOWN, HIGH, MEDIUM, LIMITS, ADMIN, LOGIN, TOOL_PORTS, SCRIPTS, pathOf, analyze, baseDomain, oldBrowser, scriptOf, label, isGroupIP, convKey, periodicity, rhythm, isPrivate, inDomains, parseDomains };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowTriage = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
