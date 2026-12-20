/* strayflow threat intel — compares a capture with certificates, addresses and names known to be malicious.
 * Runs in the browser and under Node. It never goes online: the list is built in, or handed to it.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const { sha256 } = root.StrayflowQuic || require('./quic.js');

  // Bad addresses change hands within weeks, so a match only counts if the capture is from about the same time:
  // days allowed before the first sighting and after the last one.
  const WINDOW = { address: [30, 60], name: [90, 365], network: [180, 180] };
  const DAY = 86400;
  const dayOf = (s) => Date.parse(String(s).slice(0, 10) + 'T00:00:00Z') / 1000;   // NaN if it isn't a date
  const near = (c, first, last, [before, after]) => c.last >= dayOf(first) - before * DAY && c.first < dayOf(last) + (after + 1) * DAY;

  // The built-in list keeps hashes instead of plain names and addresses. A page full of malware domains would set off
  // every virus scanner. 48 bits is plenty: the odds of a chance match are about one in ten billion.
  const KEY = 12;
  const te = new TextEncoder(), seen = new Map();
  function keyOf(text) {
    let k = seen.get(text);
    if (!k) {
      k = Array.from(sha256(te.encode(text)).subarray(0, KEY / 2), (x) => x.toString(16).padStart(2, '0')).join('');
      if (seen.size > 2e5) seen.clear();
      seen.set(text, k);
    }
    return k;
  }

  const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  const NAME = /^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/;
  const toInt = (ip) => ip.split('.').reduce((a, o) => a * 256 + +o, 0);
  function ranges(cidrs) {
    return cidrs.map((v) => {
      const m = String(v).match(/^([\d.]+)\/(\d{1,2})$/);
      if (!m || !IPV4.test(m[1]) || +m[2] > 32) return null;
      const span = Math.pow(2, 32 - m[2]), lo = Math.floor(toInt(m[1]) / span) * span;
      return [lo, lo + span, m[0]];
    }).filter(Boolean).sort((a, b) => a[0] - b[0]);
  }
  function inRanges(ip, list) {   // sorted ranges; returns the network it falls in
    if (!IPV4.test(ip)) return null;
    const n = toInt(ip);
    let lo = 0, hi = list.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid][0] <= n) lo = mid + 1; else hi = mid; }
    return lo && n < list[lo - 1][1] ? list[lo - 1][2] : null;
  }

  // Thousands of unrelated sites share these addresses, so an address here says nothing: private and reserved
  // space, public DNS resolvers, Cloudflare, Fastly and GitHub Pages.
  const SHARED = ranges(('0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 ' +
    '1.1.1.0/24 1.0.0.0/24 8.8.8.0/24 8.8.4.0/24 9.9.9.0/24 208.67.220.0/22 ' +
    '173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 ' +
    '151.101.0.0/16 199.232.0.0/16 146.75.0.0/17 185.199.108.0/22').split(' '));

  // Turns a published indicator into the keys to look for. Understands defanged ones: hxxp://evil[.]com.
  // Returns { address: [..], name: [..] }, or null if it's nothing a capture can show or too widely shared to mean anything.
  // broad(name) says whether a name belongs to a popular site or a hosting service as a whole.
  const FILE = /\.(exe|dll|sys|mod|txt|png|jpe?g|gif|ico|svg|css|pdf|docx?|xlsx?|rtf|js|vbs|vbe|hta|cmd|ps1|bat|lnk|html?|php|aspx?|jsp|jar|apk|msi|cab|rar|7z|gz|iso|img|dat|bin|tmp|log|ini|cfg|json|xml|dylib|local|lan|onion|arpa)$/;
  const MAYBE_FILE = /\.(zip|py|sh|so|pl|mov)$/;   // these are also real top-level domains
  function keysFor(value, broad, isName) {
    const v = String(value).trim().replace(/\[\.\]|\(\.\)|\[dot\]|\\\./gi, '.').replace(/\[(:|\/|:\/\/)\]/g, '$1').replace(/^h(xx|tt|XX)p/i, 'http').replace(/^["'<]+|[>"',;]+$/g, '');
    const m = v.match(/^(?:([a-z][a-z0-9+.-]*):\/\/)?([^\/:?#\s@]+)(?::(\d{1,5}))?([\/?#]\S*)?$/i);
    if (!m) return null;
    const scheme = (m[1] || '').toLowerCase(), host = m[2].toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    const path = (m[4] || '').replace(/[?#].*/, '');
    const port = m[3] ? +m[3] : scheme === 'https' ? 443 : scheme === 'http' ? 80 : 0;
    if (port > 65535 || (!scheme && m[4])) return null;   // "198.51.100.0/24", "and/or"
    if (IPV4.test(host)) return inRanges(host, SHARED) ? null : { address: [port ? host + ':' + port : host], name: [] };
    if (!NAME.test(host) || FILE.test(host) || (!scheme && !isName && MAYBE_FILE.test(host))) return null;
    // A page deep inside a site doesn't make the whole site bad: it may have been hacked. Only that page counts.
    const wide = !!broad && broad(host);
    if (path.length > 1) return wide ? null : { address: [], name: [host + (port && port !== 80 && port !== 443 ? ':' + port : '') + path] };
    return wide ? null : { address: [], name: [host] };
  }

  // ---------- the built-in list ----------
  // JSON: { strayflow: "intel", version: 1, updated, credits, labels: [[what, who], …], networks: [cidr, …],
  //         certs: ["sha1 label date", …], addresses: ["key label first last", …], names: [same] }
  function read(text) {
    const o = JSON.parse(text);
    if (!o || (o.strayflow !== 'intel' && o.flowloom !== 'intel')) throw new Error('not a strayflow intel file');   // flowloom was the old name
    if (o.version !== 1) throw new Error('that list needs a newer strayflow');
    const out = { updated: String(o.updated).slice(0, 10), hashed: true, size: 0, networks: ranges(o.networks || []), certs: new Map(), addresses: new Map(), names: new Map() };
    const labels = (o.labels || []).map((l) => [String(l[0]).slice(0, 80), String(l[1]).slice(0, 40)]);
    for (const k of ['certs', 'addresses', 'names']) {
      for (const line of o[k] || []) {
        const [key, label, first, last] = String(line).split(' ');
        if (key && labels[label] && dayOf(first)) add(out[k], key, { label: labels[label][0], source: labels[label][1], first, last: last || first });
      }
      out.size += out[k].size;
    }
    out.size += out.networks.length;
    return out;
  }
  function add(map, key, e) {   // two reports of one thing become one, covering both
    const old = map.get(key);
    map.set(key, old ? { label: old.label, source: old.source, first: old.first < e.first ? old.first : e.first, last: old.last > e.last ? old.last : e.last } : e);
  }

  // ---------- a file of your own: ThreatFox export, or any CSV or JSON with an indicator column ----------
  const FIELD = {
    value: ['ioc_value', 'ioc', 'indicator', 'value'], type: ['ioc_type', 'type', 'entity_type'], label: ['malware_printable', 'family', 'malware', 'description', 'label'],
    first: ['first_seen_utc', 'first_seen', 'first', 'date'], last: ['last_seen_utc', 'last_seen', 'last'], confidence: ['confidence_level', 'confidence'], hacked: ['is_compromised'],
  };
  const heads = (row) => row.map((c) => c.replace(/^[#\s"]+|["\s]+$/g, '').toLowerCase());
  const isHead = (names) => names.length > 1 && (FIELD.value.slice(0, 3).some((k) => names.includes(k)) || (names.includes('value') && FIELD.type.some((k) => names.includes(k))));
  function looksLikeFeed(text) {
    const t = text.slice(0, 4000);
    return /^\s*[\[{]/.test(t) ? /"(ioc|ioc_value|indicator)"\s*:/.test(t) : t.split(/\r?\n/).some((l) => isHead(heads(l.split(','))));
  }

  function* csv(text) {   // rows of cells; "quoted, with ""quotes""", and spaces after the commas as ThreatFox has them
    const re = /[ \t]*(?:"((?:[^"]|"")*)"|([^,\r\n]*))[ \t]*(,|\r?\n|$)/y;
    let row = [];
    while (re.lastIndex < text.length) {
      const m = re.exec(text);
      if (!m) return;
      row.push(m[1] !== undefined ? m[1].replace(/""/g, '"') : m[2].trim());
      if (m[3] !== ',') { yield row; row = []; }
    }
  }
  function* records(text) {
    if (/^\s*[\[{]/.test(text)) {
      const walk = function* (o) {
        if (!o || typeof o !== 'object') return;
        if (!Array.isArray(o) && FIELD.value.some((k) => typeof o[k] === 'string')) { yield o; return; }
        for (const k in o) yield* walk(o[k]);
      };
      yield* walk(JSON.parse(text));
      return;
    }
    let head = null;
    for (const row of csv(text)) {
      if (!head) {
        if (isHead(heads(row))) head = heads(row);
      } else if (row.length > 1 && row[0][0] !== '#') yield Object.fromEntries(head.map((k, i) => [k, row[i]]));
    }
  }
  const pick = (o, k) => { for (const f of FIELD[k]) if (o[f] !== undefined && o[f] !== null && o[f] !== '' && o[f] !== 'None') return o[f]; return null; };
  const isoDay = (v) => { const s = String(v || '').trim().slice(0, 10); return dayOf(s) ? s : null; };

  // Same shape as read(), with plain keys. Skips what its author isn't at least 75% sure of.
  function readFeed(text, source, broad) {
    const out = { updated: '', hashed: false, size: 0, skipped: 0, networks: [], certs: new Map(), addresses: new Map(), names: new Map() };
    for (const o of records(text)) {
      const value = String(pick(o, 'value') || ''), type = String(pick(o, 'type') || '').toLowerCase(), first = isoDay(pick(o, 'first')), sure = pick(o, 'confidence');
      const e = { label: String(pick(o, 'label') || 'malware').slice(0, 80), source, first, last: isoDay(pick(o, 'last')) || first };
      if (!first || (sure !== null && +sure < 75)) { out.skipped++; continue; }
      if (/sha1/.test(type) && /cert|ssl|tls/.test(type) && /^[0-9a-f]{40}$/i.test(value)) { add(out.certs, value.toLowerCase().slice(0, KEY), e); continue; }
      const k = /hash|md5|sha|file|mail/.test(type) ? null : keysFor(value, broad, /domain|host/.test(type));
      if (!k || (/^(true|1)$/i.test(pick(o, 'hacked')) && !/\/./.test(k.name[0] || ''))) { out.skipped++; continue; }
      for (const a of k.address) add(out.addresses, a, e);
      for (const n of k.name) add(out.names, n, e);
      if (first > out.updated) out.updated = first;
    }
    out.size = out.certs.size + out.addresses.size + out.names.size;
    return out;
  }

  // ---------- looking a conversation up ----------
  function nameHit(list, name, c) {   // the name itself, or any parent of it
    for (let d = name; d.includes('.'); d = d.slice(d.indexOf('.') + 1)) {
      const e = list.names.get(list.hashed ? keyOf(d) : d);
      if (e && near(c, e.first, e.last, WINDOW.name)) return Object.assign({ what: 'name', value: d }, e);
    }
    return null;
  }
  // c: { s, sp, first, last, flows }. Returns { cert, bad, network }, each a hit or null. A hit says what matched,
  // what it's known as, who reported it and when.
  function check(c, lists, names) {
    const out = { cert: null, bad: null, network: null };
    // Names the client asked this server for. Only if there are none do we fall back on DNS, because many sites can share an address.
    const asked = new Set(), pages = new Set(), looked = new Set();
    for (const f of c.flows) {
      if (f.sni) asked.add(f.sni.toLowerCase());
      for (const h of f.http || []) if (h.host) {
        const host = h.host.toLowerCase().replace(/:(80|443)$/, '');
        asked.add(host.replace(/:\d+$/, ''));
        pages.add(host + String(h.uri).replace(/^https?:\/\/[^\/]*/, '').replace(/[?#].*/, ''));
      }
      for (const q of f.dns || []) if (q.qname) looked.add(q.qname.toLowerCase().replace(/\.$/, ''));
    }
    const mine = asked.size ? asked : new Set(names.of[c.s] || []);
    for (const list of lists) {
      const get = (map, k) => map.get(list.hashed ? keyOf(k) : k);
      for (const f of c.flows) {
        const e = !out.cert && f.cert && f.cert.sha1 && list.certs.get(f.cert.sha1.slice(0, KEY));
        if (e) out.cert = Object.assign({ what: 'certificate', value: f.cert.sha1 }, e);
      }
      if (!out.bad) for (const p of pages) { const e = get(list.names, p); if (e && near(c, e.first, e.last, WINDOW.name)) { out.bad = Object.assign({ what: 'page', value: p }, e); break; } }
      if (!out.bad) for (const n of mine) if ((out.bad = nameHit(list, n, c))) break;
      if (!out.bad || out.bad.what === 'address') {
        for (const [k, what] of [[c.s + ':' + c.sp, 'endpoint'], [c.s, 'address']]) {
          const e = get(list.addresses, k);
          if (e && near(c, e.first, e.last, WINDOW.address)) { out.bad = Object.assign({ what, value: k }, e); break; }
        }
      }
      // A lookup whose connection never came: blocked, or already taken down. If it did come, that conversation has the tag.
      if (!out.bad) for (const n of looked) if (!names.reached.has(n)) { const e = nameHit(list, n, c); if (e) { out.bad = Object.assign(e, { what: 'lookup' }); break; } }
      const net = !out.network && list.networks.length && inRanges(c.s, list.networks);
      if (net && near(c, list.updated, list.updated, WINDOW.network)) out.network = { what: 'network', value: net, label: 'criminal network', source: 'Spamhaus DROP', first: list.updated, last: list.updated };
    }
    return out;
  }

  // Whole days since the list was made, once it's old enough to be missing the servers in use now; otherwise 0.
  const OLD = 45;
  function daysOld(list, now) {
    const days = Math.floor(((now || Date.now()) / 1000 - dayOf(list.updated)) / DAY);
    return days > OLD ? days : 0;
  }

  const api = { daysOld, KEY, WINDOW, SHARED, ranges, inRanges, keyOf, keysFor, read, readFeed, looksLikeFeed, records, csv, check };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowIntel = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
