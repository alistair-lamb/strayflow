/* strayflow look-up links — reputation pages for an address or a name, as plain links. Nothing is looked up until
 * someone clicks one: strayflow never sends an indicator anywhere on its own. No DOM, runs under Node too.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';

  // Each site's page for one indicator (checked December 2026). urlscan.io gets a search rather than its own
  // per-host page: "ip" and "domain" match any scan that contacted it, not only scans of it.
  const SERVICES = [
    { id: 'vt', name: 'VirusTotal', ip: (v) => 'https://www.virustotal.com/gui/ip-address/' + enc(v), domain: (v) => 'https://www.virustotal.com/gui/domain/' + enc(v) },
    { id: 'abuseipdb', name: 'AbuseIPDB', ip: (v) => 'https://www.abuseipdb.com/check/' + enc(v) },
    { id: 'urlscan', name: 'urlscan.io', ip: (v) => 'https://urlscan.io/search/#' + encodeURIComponent('ip:"' + v + '"'), domain: (v) => 'https://urlscan.io/search/#' + encodeURIComponent('domain:"' + v + '"') },
    { id: 'shodan', name: 'Shodan', ip: (v) => 'https://www.shodan.io/host/' + enc(v) },
  ];
  const enc = (v) => encodeURIComponent(v).replace(/%3A/gi, ':');   // IPv6 keeps its colons, as the sites write it

  // ---- addresses
  function v4(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
    if (!m) return null;
    const b = m.slice(1).map(Number);
    return b.every((x, i) => x <= 255 && String(x) === m[i + 1]) ? b : null;
  }
  // 8 groups of 16 bits, or null. Takes "::" and a dotted IPv4 tail.
  function v6(s) {
    s = String(s).toLowerCase().replace(/%.*$/, '');
    if (!/^[0-9a-f:.]+$/.test(s) || !s.includes(':') || (s.match(/::/g) || []).length > 1) return null;
    const dot = s.lastIndexOf(':');
    if (s.slice(dot + 1).includes('.')) {   // a dotted IPv4 tail becomes the last two groups
      const b = v4(s.slice(dot + 1));
      if (!b) return null;
      s = s.slice(0, dot + 1) + ((b[0] << 8) | b[1]).toString(16) + ':' + ((b[2] << 8) | b[3]).toString(16);
    }
    const [a, z] = s.split('::');
    const part = (x) => (x ? x.split(':') : []);
    const head = part(a), back = part(z);
    if ([...head, ...back].some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
    const fill = 8 - head.length - back.length;
    if (z === undefined ? fill !== 0 : fill < 1) return null;
    return [...head, ...Array(z === undefined ? 0 : fill).fill('0'), ...back].map((g) => parseInt(g, 16));
  }

  // Why an address gets no look-ups, or null for one that does: these only mean something inside a network.
  function local(ip) {
    let b = v4(ip);
    const g = b ? null : v6(ip);
    if (g && g.slice(0, 5).every((x) => !x) && g[5] === 0xffff) b = [g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255];   // ::ffff:a.b.c.d
    if (b) {
      const [a, c] = b;
      if (a === 10 || (a === 172 && c >= 16 && c <= 31) || (a === 192 && c === 168)) return 'private';
      if (a === 127) return 'loopback';
      if (a === 169 && c === 254) return 'link-local';
      if (a === 100 && c >= 64 && c <= 127) return 'carrier-grade NAT';
      if (a >= 224 && a <= 239) return 'multicast';
      if (a === 0 || a >= 240) return 'reserved';   // this network, and 240/4 with 255.255.255.255
      return null;
    }
    if (!g) return 'not an address';
    if (g.every((x) => !x)) return 'unspecified';
    if (g.slice(0, 7).every((x) => !x) && g[7] === 1) return 'loopback';
    if ((g[0] & 0xffc0) === 0xfe80) return 'link-local';
    if ((g[0] & 0xfe00) === 0xfc00) return 'unique local';
    if ((g[0] & 0xff00) === 0xff00) return 'multicast';
    return null;
  }

  // ---- names: only a real-looking public hostname, never something only a local network resolves
  const LOCAL_NAME = /(^|\.)(local|lan|home|internal|intranet|corp|localdomain|localhost|home\.arpa|in-addr\.arpa|ip6\.arpa|test|invalid|example)$/i;
  function hostname(n) {
    const s = String(n || '').toLowerCase().replace(/\.$/, '');
    if (s.length > 253 || !s.includes('.') || v4(s) || v6(s) || LOCAL_NAME.test(s)) return null;
    if (!s.split('.').every((l) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?$/.test(l))) return null;
    if (!/[a-z]/.test(s.slice(s.lastIndexOf('.') + 1))) return null;   // a top-level domain has letters
    return s;
  }

  // Everything to offer for one host: its address (unless it's an inside one) and up to three of its names.
  // Returns [{ value, kind: 'ip' | 'domain', links: [{ service, name, url }] }] and why the address has none.
  function forHost(ip, names, max) {
    const out = [];
    const why = local(ip);
    if (!why) out.push({ value: ip, kind: 'ip', links: SERVICES.filter((s) => s.ip).map((s) => ({ service: s.id, name: s.name, url: s.ip(ip) })) });
    const seen = new Set();
    for (const n of names || []) {
      const h = hostname(n);
      if (!h || seen.has(h)) continue;
      seen.add(h);
      out.push({ value: h, kind: 'domain', links: SERVICES.filter((s) => s.domain).map((s) => ({ service: s.id, name: s.name, url: s.domain(h) })) });
      if (seen.size >= (max || 3)) break;
    }
    return { items: out, skipped: why && why !== 'not an address' ? why : null };
  }

  const api = { SERVICES, local, hostname, forHost, v6 };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowLookup = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
