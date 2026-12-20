/* strayflow JA4 — fingerprints the TLS client from its ClientHello.
 * JA4 was created by John Althouse and published by FoxIO under the BSD 3-Clause license (https://github.com/FoxIO-LLC/ja4).
 * This is an independent implementation of the written description. Only JA4 itself, not the JA4+ methods.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const { sha256 } = root.StrayflowQuic || require('./quic.js');

  const grease = (v) => (v & 0x0f0f) === 0x0a0a && (v >> 8) === (v & 255);
  const hex4 = (v) => v.toString(16).padStart(4, '0');
  const VERSION = { 0x0304: '13', 0x0303: '12', 0x0302: '11', 0x0301: '10', 0x0300: 's3', 0x0002: 's2' };
  const alnum = (c) => (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
  const count = (n) => String(Math.min(n, 99)).padStart(2, '0');

  function hash12(text) {
    const d = sha256(Uint8Array.from(text, (ch) => ch.charCodeAt(0)));
    return Array.from(d.subarray(0, 6), (x) => x.toString(16).padStart(2, '0')).join('');
  }
  function alpnChars(a) {
    if (!a || !a.length) return '00';
    const first = a[0], last = a[a.length - 1];
    if (alnum(first) && alnum(last)) return String.fromCharCode(first, last);
    return first.toString(16).padStart(2, '0')[0] + last.toString(16).padStart(2, '0')[1];
  }

  // b[o..end] is a complete TLS record holding a ClientHello. Returns null if it doesn't parse.
  function ja4(b, o, end, transport) {
    const u16 = (p) => (b[p] << 8) | b[p + 1];
    let p = o + 9;
    if (end - p < 38) return null;
    let version = u16(p);
    p += 34;
    p += 1 + b[p];
    const ciphers = [];
    const cEnd = p + 2 + u16(p);
    if (cEnd > end) return null;
    for (p += 2; p + 1 < cEnd; p += 2) if (!grease(u16(p))) ciphers.push(u16(p));
    p = cEnd;
    p += 1 + b[p];
    const exts = [], algs = [];
    let sni = false, alpn = null;
    if (p + 2 <= end) {
      const eEnd = Math.min(end, p + 2 + u16(p));
      for (p += 2; p + 4 <= eEnd;) {
        const type = u16(p), len = u16(p + 2), d = p + 4;
        if (d + len > eEnd) return null;
        p = d + len;
        if (grease(type)) continue;
        exts.push(type);
        if (type === 0) sni = true;
        else if (type === 16 && len >= 3) alpn = b.subarray(d + 3, d + 3 + b[d + 2]);
        else if (type === 13) { for (let i = d + 2; i + 1 < d + len; i += 2) if (!grease(u16(i))) algs.push(hex4(u16(i))); }
        else if (type === 43) {
          let top = 0;
          for (let i = d + 1; i + 1 < d + len; i += 2) if (!grease(u16(i)) && u16(i) > top) top = u16(i);
          if (top) version = top;
        }
      }
    }
    const cipherList = ciphers.map(hex4).sort().join(',');
    const extList = exts.filter((t) => t !== 0 && t !== 16).map(hex4).sort().join(',');
    return transport + (VERSION[version] || '00') + (sni ? 'd' : 'i') + count(ciphers.length) + count(exts.length) + alpnChars(alpn) +
      '_' + (cipherList ? hash12(cipherList) : '000000000000') +
      '_' + (extList ? hash12(extList + (algs.length ? '_' + algs.join(',') : '')) : '000000000000');
  }

  const api = { ja4, alpnChars };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowJA4 = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
