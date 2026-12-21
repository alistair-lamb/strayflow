/* strayflow carve — picks what an investigator needs out of a big capture, and writes those packets as a new one.
 * No dependencies and no file system: it works on parsed sessions and on chunks of bytes, so the command line uses it
 * now and the viewer can use it later. Scoring is triage.js's, unchanged.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const Triage = root.StrayflowTriage || require('./triage.js');
  const { convKey, isPrivate } = Triage;

  // Why a session is in the carved capture. Lower wins when there are several reasons.
  const FLAGGED = 1, CONTEXT = 2, DESTINATION = 3, HOST = 4;
  const REASONS = { [FLAGGED]: 'flagged', [CONTEXT]: 'context', [DESTINATION]: 'dragnet-destination', [HOST]: 'dragnet-host' };

  function minScore(v) {
    if (v == null || v === '' || v === 'medium') return Triage.MEDIUM;
    if (v === 'high') return Triage.HIGH;
    const n = Number(v);
    if (!Number.isFinite(n) || n < 1 || n > 100) throw new Error('--min-score is medium, high or a number from 1 to 100');
    return n;
  }
  function duration(v) {
    const m = /^(\d+(?:\.\d+)?)\s*(s|sec|m|min|h)?$/i.exec(String(v).trim());
    if (!m) throw new Error('--window is a length of time, like 90s, 5m or 1h');
    return Number(m[1]) * ({ m: 60, min: 60, h: 3600 }[(m[2] || 's').toLowerCase()] || 1);
  }

  // Rules that count across sessions: keeping the flagged session alone would change its score in the carved file.
  // These say which other sessions of the same client went into the count.
  const PAIR = new Set(['admin-share', 'remote-service', 'remote-task', 'remote-wmi', 'remote-dcom', 'dcsync', 'dcshadow', 'dpapi-domain-key', 'log-clear',
    'remote-eventlog', 'printer-bug', 'spooler-callback', 'remote-pwd-reset', 'smbghost', 'rpc-scan', 'share-enum', 'account-enum', 'remote-registry',
    'dpapi-backup', 'zerologon', 'kerb-spray', 'port-scan']);
  const DC_PORTS = new Set([88, 389, 3268]);
  function support(tag, x, f) {
    const X = x.c, Y = x.s;
    if (PAIR.has(tag.id)) {
      if (f.c === X && f.s === Y) return true;
      if (tag.id === 'spooler-callback' && f.c === Y && f.s === X && f.sp === 445) return true;
      if (tag.id === 'printer-bug' && f.s === Y && DC_PORTS.has(f.sp) && f.ps > 0) return true;   // what makes Y a domain controller
      return false;
    }
    if (f.c !== X && tag.id !== 'name-poison') return false;
    switch (tag.id) {
      case 'admin-sweep': return f.proto === 6 && Triage.ADMIN.has(f.sp) && isPrivate(f.s);
      case 'ntlm-spread': return f.proto === 6 && f.sp === 445 && !!(f.smb && f.smb.ntlm);
      case 'ping-sweep': return (f.proto === 1 || f.proto === 58) && isPrivate(f.s);
      case 'dns-tunnel': return f.sp === 53 && !f.grp;
      case 'name-poison': return (f.answered || []).some((a) => a.by === tag.by);
      case 'same-path': return (f.http || []).some((h) => h.uri && Triage.pathOf(h.uri) === tag.path);
      default: return false;
    }
  }

  // flows: labelled sessions from the parser. marks: Triage.analyze's result. names: { ip: [name] }.
  // opts: { min (score), window (seconds), dragnet (boolean), popular (Set of domains, never matched by name) }
  // Returns { reason: Uint8Array, by: Int32Array (the flagged session that pulled each one in, -1 for none),
  //           windows: Map of session -> [[from, to], ...] for sessions kept only within a time window, flagged: Set of convKeys }
  function choose(flows, marks, names, opts) {
    const n = flows.length, w = opts.window == null ? 300 : opts.window;
    const reason = new Uint8Array(n), by = new Int32Array(n).fill(-1);
    const windows = new Map();
    const mark = (i, why, from) => { if (!reason[i] || why < reason[i]) { reason[i] = why; by[i] = why === FLAGGED ? -1 : from; } };
    const scoreOf = flows.map((f) => marks.get(convKey(f)));
    const flagged = new Set();
    const hits = [];
    for (let i = 0; i < n; i++) if (scoreOf[i].score >= opts.min) { mark(i, FLAGGED); hits.push(i); flagged.add(convKey(flows[i])); }
    if (!hits.length) return { reason, by, windows, flagged };

    // indexes
    const ofHost = new Map(), toServer = new Map(), ofClient = new Map(), answered = new Map(), servers = new Map();
    const push = (m, k, i) => { let a = m.get(k); if (!a) m.set(k, a = []); a.push(i); };
    for (let i = 0; i < n; i++) {
      const f = flows[i];
      push(ofHost, f.c, i); if (f.s !== f.c) push(ofHost, f.s, i);
      push(toServer, f.s, i);
      push(ofClient, f.c, i);
      for (const q of f.dns || []) for (const a of q.answers || []) if (a.indexOf('CNAME ') !== 0) push(answered, a, i);
    }
    for (const [ip, list] of Object.entries(names || {})) for (const nm of list) push(servers, nm.toLowerCase(), ip);

    // context, always: what the flagged sessions' own scores were worked out from
    const seenConv = new Set();
    for (const i of hits) {
      const f = flows[i], key = convKey(f);
      for (const j of answered.get(f.s) || []) mark(j, CONTEXT, i);   // the lookups that named the destination
      if (seenConv.has(key)) continue;
      seenConv.add(key);
      const tags = scoreOf[i].tags;
      if (tags.some((t) => t.id === 'no-dns')) {   // show the client was resolving names then, just not this one
        let best = -1;
        for (const j of ofClient.get(f.c) || []) if (flows[j].dns && (best < 0 || Math.abs(flows[j].first - f.first) < Math.abs(flows[best].first - f.first))) best = j;
        if (best >= 0) mark(best, CONTEXT, i);
      }
      for (const t of tags) {
        if (!PAIR.has(t.id) && !['admin-sweep', 'ntlm-spread', 'ping-sweep', 'dns-tunnel', 'name-poison', 'same-path'].includes(t.id)) continue;
        const pool = t.id === 'name-poison' ? flows.keys() : PAIR.has(t.id) ? [...(ofHost.get(f.c) || []), ...(toServer.get(f.s) || [])] : ofClient.get(f.c) || [];
        for (const j of pool) if (support(t, f, flows[j])) mark(j, CONTEXT, i);
      }
    }
    if (!opts.dragnet) return { reason, by, windows, flagged };

    // dragnet 1: anyone else's traffic to the same destination, by address or by a name it was seen under
    const popular = opts.popular;
    for (const i of hits) {
      const f = flows[i];
      const dests = new Set([f.s]);
      for (const nm of (names && names[f.s]) || []) {
        if (popular && Triage.inDomains(nm.toLowerCase(), popular)) continue;   // a popular name says nothing
        for (const ip of servers.get(nm.toLowerCase()) || []) dests.add(ip);
      }
      for (const d of dests) for (const j of toServer.get(d) || []) mark(j, DESTINATION, i);
    }
    // dragnet 2: the flagged host's own traffic from `window` before each flagged session to `window` after it
    const spans = new Map();   // host -> [[from, to, session]]
    for (const i of hits) push(spans, flows[i].c, [flows[i].first - w, flows[i].last + w, i]);
    for (const [host, list] of spans) {
      list.sort((a, b) => a[0] - b[0]);
      const merged = [];
      for (const s of list) { const m = merged[merged.length - 1]; if (m && s[0] <= m[1]) m[1] = Math.max(m[1], s[1]); else merged.push(s.slice()); }
      for (const j of ofHost.get(host) || []) {
        const g = flows[j];
        const over = merged.filter((m) => g.first <= m[1] && g.last >= m[0]);
        if (!over.length) continue;
        if (reason[j] && reason[j] < HOST) continue;
        mark(j, HOST, over[0][2]);
        windows.set(j, over.map((m) => [m[0], m[1]]));
      }
    }
    return { reason, by, windows, flagged };
  }

  // ---------------------------------------------------------------------------------------------------- writing
  // Reads a pcap or pcapng the same way the parser does, numbering packets in the same order, and passes on the
  // ones keep(number, seconds) wants. The original bytes and timestamps go out unchanged. pcap stays pcap; pcapng
  // becomes pcap too unless its interfaces use different link types, which only pcapng can hold, so then it stays
  // pcapng (without the interface statistics, which would be wrong). out(bytes) receives the result in pieces.
  function createWriter(keep, out, opts) {
    const mixed = !!(opts && opts.mixed);
    let b = new Uint8Array(0), dv = null, total = 0, format = null, le = true, dead = false;
    let index = 0, ifaces = [], lastTs = 0, headed = false, nano = false;
    const stats = { packets: 0, kept: 0, bytes: 0, keptBytes: 0, format: null };

    function pcapHeader() {
      const h = new DataView(new ArrayBuffer(24));
      h.setUint32(0, nano ? 0xa1b23c4d : 0xa1b2c3d4, true);
      h.setUint16(4, 2, true); h.setUint16(6, 4, true);
      h.setUint32(16, 262144, true);
      h.setUint32(20, ifaces.length ? ifaces[0].lt : 1, true);
      out(new Uint8Array(h.buffer));
      headed = true;
    }
    // pcapng time: units of 10^-n or 2^-n seconds plus an offset, to whole seconds and a fraction
    function stamp(ifc, hi, lo) {
      const units = (BigInt(hi) << 32n) | BigInt(lo);
      const per = nano ? 1000000000n : 1000000n;
      const sub = ifc.bin ? (units % (1n << BigInt(ifc.exp))) * per >> BigInt(ifc.exp) : ifc.exp >= (nano ? 9 : 6) ? (units % 10n ** BigInt(ifc.exp)) / 10n ** BigInt(ifc.exp - (nano ? 9 : 6)) : (units % 10n ** BigInt(ifc.exp)) * 10n ** BigInt((nano ? 9 : 6) - ifc.exp);
      const sec = (ifc.bin ? units >> BigInt(ifc.exp) : units / 10n ** BigInt(ifc.exp)) + BigInt(ifc.off);
      return [Number(sec), Number(sub)];
    }
    function record(sec, frac, incl, orig, data, dataAt) {
      const r = new Uint8Array(16 + incl), h = new DataView(r.buffer);
      h.setUint32(0, sec >>> 0, true); h.setUint32(4, frac, true); h.setUint32(8, incl, true); h.setUint32(12, orig, true);
      r.set(data.subarray(dataAt, dataAt + incl), 16);
      out(r);
    }
    function packet(ts, bytes) {
      stats.packets++; stats.bytes += bytes;
      const k = keep(index++, ts, bytes);
      if (k) { stats.kept++; stats.keptBytes += bytes; }
      return k;
    }

    function readPcap(p) {
      let run = -1;   // kept records next to each other go out as one piece
      const flush = (to) => { if (run >= 0) out(b.subarray(run, to)); run = -1; };   // b is never changed, only replaced
      while (p + 16 <= total) {
        const sec = dv.getUint32(p, le), frac = dv.getUint32(p + 4, le), incl = dv.getUint32(p + 8, le), orig = dv.getUint32(p + 12, le);
        if (incl > 262144 * 4) { dead = true; break; }
        if (p + 16 + incl > total) break;
        if (packet(sec + frac / (nano ? 1e9 : 1e6), orig || incl)) { if (run < 0) run = p; } else flush(p);
        p += 16 + incl;
      }
      flush(p);
      return p;
    }
    function readPcapng(p) {
      while (p + 12 <= total) {
        let shb = false;
        if (dv.getUint32(p, false) === 0x0a0d0d0a) { le = dv.getUint32(p + 8, true) === 0x1a2b3c4d; ifaces = mixed ? [] : ifaces; shb = true; }
        const type = dv.getUint32(p, le), len = dv.getUint32(p + 4, le);
        if (len < 12) { dead = true; return p; }
        if (p + len > total) return p;
        const body = p + 8, bend = p + len - 4;
        if (shb) {
          if (mixed) { const c = b.slice(p, p + len); new DataView(c.buffer).setBigInt64(16, -1n, le); out(c); }   // section length unknown now
          if (!mixed) secBase = ifaces.length;
        } else if (type === 1) {
          let res = { bin: false, exp: 6, off: 0 };
          for (let q = body + 8; q + 4 <= bend;) {
            const code = dv.getUint16(q, le), olen = dv.getUint16(q + 2, le);
            if (code === 0) break;
            if (code === 9 && olen >= 1) { const v = b[q + 4]; res = { ...res, bin: !!(v & 0x80), exp: v & 0x7f }; }
            else if (code === 14 && olen === 8) res.off = Number(dv.getBigInt64(q + 4, le));
            q += 4 + ((olen + 3) & ~3);
          }
          ifaces.push({ lt: dv.getUint16(body, le), ...res });
          if (mixed) out(b.slice(p, p + len));
        } else if (type === 6 || type === 2) {
          const ifid = (type === 6 ? dv.getUint32(body, le) : dv.getUint16(body, le)) + (mixed ? 0 : secBase);
          const hi = dv.getUint32(body + 4, le), lo = dv.getUint32(body + 8, le);
          const caplen = dv.getUint32(body + 12, le), orig = dv.getUint32(body + 16, le);
          const ifc = ifaces[ifid] || { lt: 1, bin: false, exp: 6, off: 0 };
          const ts = (hi * 4294967296 + lo) * (ifc.bin ? Math.pow(2, -ifc.exp) : Math.pow(10, -ifc.exp)) + ifc.off;
          lastTs = ts;
          if (packet(ts, orig || caplen)) {
            if (mixed) out(b.slice(p, p + len));
            else {
              if (!headed) { nano = ifaces.some((x) => x.bin ? x.exp > 20 : x.exp > 6); pcapHeader(); }
              const [s, f] = stamp(ifc, hi, lo);
              record(s, f, Math.min(caplen, bend - body - 20), orig || caplen, b, body + 20);
            }
          }
        } else if (type === 3) {
          const orig = dv.getUint32(body, le), incl = Math.min(orig, bend - body - 4);
          if (packet(lastTs, orig)) {
            if (mixed) out(b.slice(p, p + len));
            else {
              if (!headed) { nano = ifaces.some((x) => x.bin ? x.exp > 20 : x.exp > 6); pcapHeader(); }
              const s = Math.floor(lastTs);
              record(s, Math.round((lastTs - s) * (nano ? 1e9 : 1e6)), incl, orig, b, body + 4);
            }
          }
        } else if (mixed && type !== 5) out(b.slice(p, p + len));   // names, decryption secrets, comments; not the statistics
        p += len;
      }
      return p;
    }
    let secBase = 0;

    function push(chunk) {
      if (dead) return;
      if (b.length) { const j = new Uint8Array(b.length + chunk.length); j.set(b); j.set(chunk, b.length); b = j; } else b = chunk;
      dv = new DataView(b.buffer, b.byteOffset, b.length);
      total = b.length;
      let p = 0;
      if (!format) {
        if (total < 24) return;
        const m0 = dv.getUint32(0, false);
        if (m0 === 0xa1b2c3d4 || m0 === 0xd4c3b2a1 || m0 === 0xa1b23c4d || m0 === 0x4d3cb2a1) {
          format = stats.format = 'pcap';
          le = m0 === 0xd4c3b2a1 || m0 === 0x4d3cb2a1;
          nano = m0 === 0xa1b23c4d || m0 === 0x4d3cb2a1;
          out(b.slice(0, 24));   // the original header: byte order, precision, snap length and link type
          headed = true;
          p = 24;
        } else if (m0 === 0x0a0d0d0a) format = stats.format = mixed ? 'pcapng' : 'pcap (from pcapng)';
        else throw new Error('Not a pcap or pcapng file (unrecognised magic number)');
      }
      p = format === 'pcap' ? readPcap(p) : readPcapng(p);
      b = b.slice(p);
    }
    function finish() {
      if (!headed && format && !mixed) pcapHeader();   // nothing kept: still a valid, empty capture
      return stats;
    }
    return { push, finish, stats };
  }

  // A row of the manifest, with anything from the capture kept from being read as a spreadsheet formula.
  function csvCell(v) {
    let s = String(v == null ? '' : v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }
  function csvRow(cells) { return cells.map(csvCell).join(',') + '\n'; }

  const api = { FLAGGED, CONTEXT, DESTINATION, HOST, REASONS, minScore, duration, choose, createWriter, csvRow };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowCarve = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
