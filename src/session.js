/* strayflow session files — a parsed capture without its packets' contents, so a huge one can be opened again in seconds.
 * One JSON value per line: a header, then every session, then the packet columns as base64. Usually gzipped.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const COLUMNS = { flow: Int32Array, ts: Float64Array, len: Uint32Array, dir: Uint8Array, cnt: Uint32Array };
  const PIECE = 3 * 65536;   // bytes per base64 line; a multiple of 3 needs no padding in between

  function toB64(u8) {
    if (typeof Buffer !== 'undefined') return Buffer.from(u8.buffer, u8.byteOffset, u8.length).toString('base64');
    let s = '';
    for (let i = 0; i < u8.length; i += 8192) s += String.fromCharCode.apply(null, u8.subarray(i, i + 8192));
    return btoa(s);
  }
  function fromB64(s) {
    if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(s, 'base64'));
    const bin = atob(s), out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  // Splits a big buffer into lines without ever making one huge string of it.
  function* lines(u8) {
    const dec = new TextDecoder();
    for (let at = 0; at < u8.length;) {
      let end = u8.indexOf(10, at);
      if (end < 0) end = u8.length;
      if (end > at) yield dec.decode(u8.subarray(at, end));
      at = end + 1;
    }
  }

  function* write(r, name) {
    const { meta, names, macs, arp, resolved, flows, pk } = r;
    yield JSON.stringify({ strayflow: 'session', version: 1, name, sessions: flows.length, packets: pk.ts.length, meta, names, macs, arp, resolved });
    for (const f of flows) yield JSON.stringify(f);
    for (const k of Object.keys(COLUMNS)) {
      if (!pk[k]) continue;
      const u8 = new Uint8Array(pk[k].buffer, pk[k].byteOffset, pk[k].byteLength);
      for (let i = 0; i < u8.length; i += PIECE) yield JSON.stringify({ column: k, data: toB64(u8.subarray(i, i + PIECE)) });
    }
  }

  // A session file may come from someone else, so every value is forced into the type it should have.
  // After this, a "port" can't turn out to be a piece of HTML.
  const num = (v) => (Number.isFinite(+v) ? +v : 0);
  const str = (v) => (v === null || v === undefined ? null : String(v));
  const list = (v, each, max) => (Array.isArray(v) ? v.slice(0, max || 1000).map(each) : []);
  const obj = (v) => (v && typeof v === 'object' ? v : {});
  const map = (v, each) => Object.fromEntries(Object.entries(obj(v)).map(([k, x]) => [k, each(x)]));
  const orNull = (v, f) => (v === null || v === undefined || v === false ? null : f(v));
  const hexOnly = (v) => (/^[0-9a-f]*$/i.test(v) ? String(v) : '');
  const RPC_NAMES = new Set(Object.values((root.StrayflowRPC || require('./dcerpc.js')).INTERFACES));
  function session(f, id) {
    f = obj(f);
    const out = { id };
    for (const k of ['proto', 'cp', 'sp', 'first', 'last', 'pc', 'ps', 'bc', 'bs']) out[k] = num(f[k]);
    for (const k of ['c', 's']) out[k] = String(f[k]);
    for (const k of ['syn', 'fin', 'rst', 'synack', 'l2', 'mcast', 'start']) out[k] = !!f[k];
    for (const k of ['sni', 'alpn']) out[k] = str(f[k]);
    out.tls = f.tls === 'full' || f.tls === 'partial' ? f.tls : null;
    out.opens = f.opens === 'tls' || f.opens === 'other' ? f.opens : null;
    out.stun = !!f.stun;
    out.zoom = !!f.zoom;
    out.login = ['SMTP', 'FTP', 'POP3', 'IMAP'].includes(f.login) ? f.login : null;
    out.ja4 = orNull(f.ja4, (v) => (/^[\w]{1,12}_[0-9a-f]{12}_[0-9a-f]{12}$/i.test(v) ? v : null));
    out.tlsv = orNull(f.tlsv, num);
    out.beats = orNull(f.beats, (v) => list(v, num));
    out.icmp = orNull(f.icmp, (v) => map(v, num));
    out.http = orNull(f.http, (v) => list(v, (h) => { h = obj(h); return { t: num(h.t), method: String(h.method), host: str(h.host), uri: String(h.uri), ua: str(h.ua), cut: !!h.cut }; }));
    out.dns = orNull(f.dns, (v) => list(v, (q) => { q = obj(q); return { t: num(q.t), qname: String(q.qname), qtype: String(q.qtype), answers: list(q.answers, String), rcode: num(q.rcode), done: !!q.done }; }));
    out.answered = orNull(f.answered, (v) => list(v, (a) => { a = obj(a); return { t: num(a.t), by: String(a.by), name: String(a.name), via: a.via === 'NetBIOS' ? 'NetBIOS' : 'LLMNR' }; }, 100));
    out.smb = orNull(f.smb, (v) => { v = obj(v); return { ntlm: str(v.ntlm), kerberos: !!v.kerberos, shares: list(v.shares, String, 20), pipes: list(v.pipes, String, 20), ghost: !!v.ghost }; });
    out.dnsBig = num(f.dnsBig);
    out.dcom = ['MMC20.Application', 'ShellWindows', 'ShellBrowserWindow'].includes(f.dcom) ? f.dcom : null;
    out.dsa = f.dsa === 'nTDSDSA' || f.dsa === 'GC/' ? f.dsa : null;
    out.dpapiKey = !!f.dpapiKey;
    out.krbRep = orNull(f.krbRep, (v) => list(v, (k) => { k = obj(k); return { msg: k.msg === 'AS' ? 'AS' : 'TGS', etype: num(k.etype) }; }, 50));
    out.rpc = orNull(f.rpc, (v) => { const o = {}; for (const [k, s] of Object.entries(obj(v))) if (RPC_NAMES.has(k) || k === 'unbound') o[k] = { calls: num(obj(s).calls), ops: map(obj(s).ops, num), sealed: !!obj(s).sealed }; return o; });
    out.krb = orNull(f.krb, (v) => list(v, (k) => { k = obj(k); return { t: num(k.t), msg: k.msg === 'AS' ? 'AS' : 'TGS', cname: str(k.cname), sname: str(k.sname), etypes: list(k.etypes, num, 20) }; }, 50));
    out.cert = orNull(f.cert, (v) => { v = obj(v); return { subject: String(v.subject), issuer: String(v.issuer), self: !!v.self, from: orNull(v.from, num), to: orNull(v.to, num), names: list(v.names, String, 50), sha256: hexOnly(v.sha256), sha1: hexOnly(v.sha1) }; });
    return out;
  }
  function metaOf(m) {
    m = obj(m);
    const out = { format: String(m.format), sorted: !!m.sorted, dnsSeen: !!m.dnsSeen, linktypes: list(m.linktypes, num), l2: map(m.l2, num) };
    for (const k of ['packets', 'parsed', 'unsupported', 'nonIp', 'truncated', 'bytes', 'start', 'end']) out[k] = num(m[k]);
    if (m.estimated) out.estimated = true;
    return out;
  }
  function arpOf(a) {
    a = obj(a);
    const out = {};
    for (const k of ['requests', 'replies', 'gratuitous', 'probes', 'hosts']) out[k] = num(a[k]);
    out.conflicts = list(a.conflicts, (c) => ({ ip: String(obj(c).ip), macs: list(obj(c).macs, (m) => { m = obj(m); return { mac: String(m.mac), n: num(m.n), first: num(m.first), last: num(m.last), replies: num(m.replies), frameMac: str(m.frameMac) }; }) }));
    return out;
  }

  function read(u8) {
    let head = null, left = 0;
    const flows = [], raw = {};
    for (const line of lines(u8)) {
      const o = JSON.parse(line);
      if (!head) {
        if (o.strayflow !== 'session' && o.flowloom !== 'session') throw new Error('Not a strayflow session file');   // flowloom was the old name
        if (o.version !== 1) throw new Error('This file needs a newer strayflow');
        head = o; left = num(o.sessions);
        if (!(o.packets >= 0 && o.packets < 2e9)) throw new Error('The session file is damaged');
      } else if (left) { flows.push(session(o, flows.length)); left--; }
      else if (COLUMNS[o.column]) {
        const c = raw[o.column] || (raw[o.column] = { at: 0, u8: new Uint8Array(head.packets * COLUMNS[o.column].BYTES_PER_ELEMENT) });
        const d = fromB64(o.data);
        c.u8.set(d, c.at);
        c.at += d.length;
      }
    }
    if (!head) throw new Error('The file is empty');
    const pk = { cnt: null };
    for (const [k, T] of Object.entries(COLUMNS)) {
      if (k === 'cnt' && !raw.cnt) continue;
      if (left || !raw[k] || raw[k].at !== raw[k].u8.length) throw new Error('The session file is cut short');
      pk[k] = new T(raw[k].u8.buffer);
    }
    if (pk.flow.some((i) => i < 0 || i >= flows.length)) throw new Error('The session file is damaged');
    return { meta: metaOf(head.meta), flows, names: map(head.names, (v) => list(v, String)), macs: map(head.macs, String), arp: arpOf(head.arp), resolved: list(head.resolved, String, Infinity), pk, name: str(head.name) };
  }

  const api = { write, read, lines };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowSession = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
