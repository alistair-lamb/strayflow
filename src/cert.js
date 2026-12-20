/* strayflow certificates — reads the server's certificate out of a TLS handshake. No dependencies, no DOM.
 * Works up to TLS 1.2. TLS 1.3 encrypts the certificate, so there is nothing to read.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const { sha256 } = root.StrayflowQuic || require('./quic.js');
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

  // Only here because the public lists of malicious certificates still identify them by SHA-1.
  function sha1(msg) {
    const len = msg.length, b = new Uint8Array(((len + 72) >> 6) << 6), v = new DataView(b.buffer), w = new Int32Array(80);
    b.set(msg); b[len] = 0x80;
    v.setUint32(b.length - 4, len * 8);
    const h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    for (let p = 0; p < b.length; p += 64) {
      for (let i = 0; i < 80; i++) {
        if (i < 16) { w[i] = v.getInt32(p + i * 4); continue; }
        const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = (x << 1) | (x >>> 31);
      }
      let [a, c, d, e, f] = h;
      for (let i = 0; i < 80; i++) {
        const t = (i < 20 ? ((c & d) | (~c & e)) + 0x5a827999 : i < 40 ? (c ^ d ^ e) + 0x6ed9eba1 : i < 60 ? ((c & d) | (c & e) | (d & e)) + 0x8f1bbcdc : (c ^ d ^ e) + 0xca62c1d6) + ((a << 5) | (a >>> 27)) + f + w[i] | 0;
        f = e; e = d; d = (c << 30) | (c >>> 2); c = a; a = t;
      }
      [a, c, d, e, f].forEach((x, i) => { h[i] = (h[i] + x) | 0; });
    }
    return h.map((x) => (x >>> 0).toString(16).padStart(8, '0')).join('');
  }

  // ---------- just enough DER ----------
  function node(b, p, end) {   // { tag, from, to, next } of the value at p, or throws
    let len = b[p + 1], at = p + 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      if (!n || n > 3) throw new Error('length');
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + b[at++];
    }
    if (!(at + len <= end)) throw new Error('overrun');
    return { tag: b[p], start: p, from: at, to: at + len, next: at + len };
  }
  function children(b, n) {
    const out = [];
    for (let p = n.from; p < n.to;) { const c = node(b, p, n.to); out.push(c); p = c.next; }
    return out;
  }
  const text = (b, n) => {
    const v = b.subarray(n.from, n.to);
    if (n.tag === 0x1e) { let s = ''; for (let i = 0; i + 1 < v.length; i += 2) s += String.fromCharCode((v[i] << 8) | v[i + 1]); return s; }   // BMPString
    return new TextDecoder().decode(v);
  };
  const ATTR = { '550403': 'CN', '55040a': 'O', '55040b': 'OU' };
  function nameOf(b, n) {
    const parts = [];
    for (const set of children(b, n)) for (const av of children(b, set)) {
      const [oid, value] = children(b, av);
      const k = ATTR[hex(b.subarray(oid.from, oid.to))];
      if (k) parts.push([k, text(b, value).slice(0, 120)]);
    }
    const order = ['CN', 'O', 'OU'];
    return parts.sort((x, y) => order.indexOf(x[0]) - order.indexOf(y[0])).map(([k, v]) => k + '=' + v).join(', ');
  }
  function time(b, n) {   // UTCTime or GeneralizedTime -> epoch seconds
    let s = text(b, n);
    if (n.tag === 0x17) s = (+s.slice(0, 2) < 50 ? '20' : '19') + s;
    const m = s.match(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/);
    return m ? Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)) / 1000 : null;
  }

  function parseCert(der) {
    const tbs = children(der, node(der, 0, der.length))[0];
    const f = children(der, tbs);
    let i = f[0].tag === 0xa0 ? 1 : 0;   // explicit version
    i += 2;                              // serial number, signature algorithm
    const issuer = f[i], validity = children(der, f[i + 1]), subject = f[i + 2];
    const out = {
      subject: nameOf(der, subject), issuer: nameOf(der, issuer),
      self: hex(der.subarray(issuer.from, issuer.to)) === hex(der.subarray(subject.from, subject.to)),
      from: time(der, validity[0]), to: time(der, validity[1]), names: [], sha256: hex(sha256(der)), sha1: sha1(der),
    };
    const exts = f.find((n) => n.tag === 0xa3);
    if (exts) for (const e of children(der, children(der, exts)[0])) {
      const part = children(der, e);
      if (hex(der.subarray(part[0].from, part[0].to)) !== '551d11') continue;   // subjectAltName
      const octets = part[part.length - 1];
      for (const n of children(der, node(der, octets.from, octets.to))) if (n.tag === 0x82 && out.names.length < 50) out.names.push(text(der, n));
    }
    return out;
  }

  // b[0..have] is the start of what the server sent. Returns null when more is needed,
  // otherwise { version, cert }, where cert is null if it can't be seen.
  function readServer(b, have) {
    const msg = [];   // handshake bytes with the record headers taken out
    let done = false;
    for (let p = 0; p + 5 <= have && !done;) {
      if (b[p] !== 0x16 || b[p + 1] !== 0x03) { done = true; break; }
      const len = (b[p + 3] << 8) | b[p + 4];
      const part = b.subarray(p + 5, Math.min(have, p + 5 + len));
      msg.push(part);
      if (p + 5 + len > have) break;
      p += 5 + len;
    }
    const total = msg.reduce((s, x) => s + x.length, 0);
    const h = new Uint8Array(total);
    msg.reduce((at, x) => { h.set(x, at); return at + x.length; }, 0);
    let version = null;
    for (let p = 0; p + 4 <= total;) {
      const len = (h[p + 1] << 16) | (h[p + 2] << 8) | h[p + 3], body = p + 4;
      if (body + len > total) return done ? { version, cert: null } : null;
      if (h[p] === 2) {
        version = (h[body] << 8) | h[body + 1];
        let q = body + 34; q += 1 + h[q] + 3;   // random, session id, cipher, compression
        for (q += 2; q + 4 <= body + len;) {
          const type = (h[q] << 8) | h[q + 1], n = (h[q + 2] << 8) | h[q + 3];
          if (type === 43) version = (h[q + 4] << 8) | h[q + 5];
          q += 4 + n;
        }
        if (version >= 0x0304) return { version, cert: null };
      } else if (h[p] === 11) {
        const n = (h[body + 3] << 16) | (h[body + 4] << 8) | h[body + 5];
        if (!n || body + 6 + n > total) return { version, cert: null };
        try { return { version, cert: parseCert(h.slice(body + 6, body + 6 + n)) }; } catch (e) { return { version, cert: null }; }
      } else if (h[p] === 14) return { version, cert: null };   // ServerHelloDone without a certificate
      p = body + len;
    }
    return done ? { version, cert: null } : null;
  }

  const api = { readServer, parseCert, sha1 };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowCert = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
