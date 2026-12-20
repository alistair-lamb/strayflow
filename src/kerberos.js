/* strayflow Kerberos — reads the ticket requests a client sends its domain controller (AS-REQ and TGS-REQ).
 * Kerberos isn't encrypted on the wire, so which service a client asked a ticket for, and which encryption it would
 * take, are plain to see. Runs in the browser and under Node.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';

  // One DER value at p: { tag, from, to } where from..to is its content, or null if it doesn't fit before end.
  function tlv(b, p, end) {
    if (p + 2 > end) return null;
    const tag = b[p];
    let len = b[p + 1], q = p + 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n < 1 || n > 3 || q + n > end) return null;
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + b[q + i];
      q += n;
    }
    return q + len > end ? null : { tag, from: q, to: q + len };
  }
  function kids(b, v) {
    const out = [];
    for (let p = v.from; p < v.to;) { const k = tlv(b, p, v.to); if (!k) break; out.push(k); p = k.to; }
    return out;
  }
  const field = (b, seq, n) => { const k = kids(b, seq).find((x) => x.tag === (0xa0 | n)); return k ? kids(b, k)[0] : null; };
  const text = (b, v) => String.fromCharCode.apply(null, b.subarray(v.from, Math.min(v.to, v.from + 256)));
  function int(b, v) {
    let n = b[v.from] & 0x80 ? -1 : 0;
    for (let i = v.from; i < v.to && i < v.from + 4; i++) n = n * 256 + b[i];
    return n | 0;
  }
  const principal = (b, v) => (v ? kids(b, field(b, v, 1) || { from: 0, to: 0 }).map((s) => text(b, s)).join('/') : null);

  // A KDC request starting at o: { msg: 'AS' | 'TGS', realm, cname, sname, etypes }, or null.
  function readRequest(b, o, end) {
    try {
      const app = tlv(b, o, end);
      if (!app || (app.tag !== 0x6a && app.tag !== 0x6c)) return null;
      const req = kids(b, app)[0];
      if (!req || req.tag !== 0x30) return null;
      const body = field(b, req, 4);
      if (!body || body.tag !== 0x30) return null;
      const realm = field(b, body, 2), et = field(b, body, 8);
      return {
        msg: app.tag === 0x6a ? 'AS' : 'TGS',
        realm: realm ? text(b, realm) : null,
        cname: principal(b, field(b, body, 1)),
        sname: principal(b, field(b, body, 3)),
        etypes: et ? kids(b, et).slice(0, 20).map((v) => int(b, v)) : [],
      };
    } catch (e) {
      return null;
    }
  }

  // A KDC reply starting at o: { msg: 'AS' | 'TGS', etype } with the encryption of its enc-part (the key the client
  // will use), or { msg: 'ERROR' }, or null.
  function readReply(b, o, end) {
    try {
      const app = tlv(b, o, end);
      if (!app) return null;
      if (app.tag === 0x7e) return { msg: 'ERROR' };
      if (app.tag !== 0x6b && app.tag !== 0x6d) return null;
      const rep = kids(b, app)[0];
      const enc = rep && rep.tag === 0x30 ? field(b, rep, 6) : null;
      const et = enc && enc.tag === 0x30 ? field(b, enc, 0) : null;
      return et ? { msg: app.tag === 0x6b ? 'AS' : 'TGS', etype: int(b, et) } : null;
    } catch (e) {
      return null;
    }
  }

  const api = { readRequest, readReply };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowKerberos = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
