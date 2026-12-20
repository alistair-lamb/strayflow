/* strayflow QUIC — reads the ClientHello out of a connection's first packets. No dependencies, no DOM.
 *
 * QUIC encrypts its Initial packets, but with a key derived from a published salt and a connection ID that
 * travels in the clear (RFC 9001, section 5.2), so any observer can open them. Nothing after the handshake
 * starts can be read this way. WebCrypto is async and the parser isn't, so the few primitives needed are here.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';

  // ---------- SHA-256, HMAC, HKDF ----------
  const K = new Uint32Array(64), H0 = new Uint32Array(8);
  for (let n = 2, i = 0; i < 64; n++) {
    let prime = true;
    for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
    if (!prime) continue;
    const frac = (x) => ((x - Math.floor(x)) * 4294967296) >>> 0;
    if (i < 8) H0[i] = frac(Math.sqrt(n));
    K[i++] = frac(Math.cbrt(n));
  }
  function sha256(msg) {
    const len = msg.length, blocks = ((len + 8) >> 6) + 1;
    const m = new Uint8Array(blocks * 64);
    m.set(msg); m[len] = 0x80;
    const dv = new DataView(m.buffer);
    dv.setUint32(m.length - 4, len * 8);
    const h = Uint32Array.from(H0), w = new Uint32Array(64);
    const rr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let o = 0; o < m.length; o += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
      for (let i = 16; i < 64; i++) {
        const a = w[i - 15], b = w[i - 2];
        w[i] = w[i - 16] + (rr(a, 7) ^ rr(a, 18) ^ (a >>> 3)) + w[i - 7] + (rr(b, 17) ^ rr(b, 19) ^ (b >>> 10));
      }
      let [a, b, c, d, e, f, g, z] = h;
      for (let i = 0; i < 64; i++) {
        const t1 = (z + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
        const t2 = ((rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        z = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += z;
    }
    const out = new Uint8Array(32), od = new DataView(out.buffer);
    h.forEach((x, i) => od.setUint32(i * 4, x));
    return out;
  }
  function hmac(key, msg) {   // keys here are never longer than a block
    const i = new Uint8Array(64 + msg.length).fill(0x36, 0, 64), o = new Uint8Array(96).fill(0x5c, 0, 64);
    key.forEach((b, n) => { i[n] ^= b; o[n] ^= b; });
    i.set(msg, 64);
    o.set(sha256(i), 64);
    return sha256(o);
  }
  function expandLabel(secret, label, length) {   // TLS 1.3 HKDF-Expand-Label; one block is always enough
    const l = Array.from('tls13 ' + label, (ch) => ch.charCodeAt(0));
    return hmac(secret, Uint8Array.from([0, length, l.length, ...l, 0, 1])).subarray(0, length);
  }

  // ---------- AES-128, encrypt only ----------
  const SBOX = new Uint8Array(256);
  for (let p = 1, q = 1, first = true; first || p !== 1; first = false) {
    p = (p ^ (p << 1) ^ (p & 0x80 ? 0x11b : 0)) & 255;
    q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255;
    if (q & 0x80) q ^= 0x09;
    const r = (n) => ((q << n) | (q >> (8 - n))) & 255;
    SBOX[p] = q ^ r(1) ^ r(2) ^ r(3) ^ r(4) ^ 0x63;
  }
  SBOX[0] = 0x63;
  const xtime = (x) => ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 255;
  function expandKey(key) {
    const w = new Uint8Array(176);
    w.set(key);
    for (let i = 16, rcon = 1; i < 176; i += 4) {
      let t = [w[i - 4], w[i - 3], w[i - 2], w[i - 1]];
      if (i % 16 === 0) { t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]; rcon = xtime(rcon); }
      for (let j = 0; j < 4; j++) w[i + j] = w[i + j - 16] ^ t[j];
    }
    return w;
  }
  function encryptBlock(w, block) {
    let s = Uint8Array.from(block, (b, i) => b ^ w[i]);
    for (let round = 1; round <= 10; round++) {
      const t = new Uint8Array(16);
      for (let i = 0; i < 16; i++) t[i] = SBOX[s[(i + 4 * (i % 4)) % 16]];   // SubBytes and ShiftRows
      if (round < 10) {
        for (let c = 0; c < 16; c += 4) {
          const [a, b, d, e] = t.subarray(c, c + 4), x = a ^ b ^ d ^ e;
          t[c] ^= x ^ xtime(a ^ b); t[c + 1] ^= x ^ xtime(b ^ d); t[c + 2] ^= x ^ xtime(d ^ e); t[c + 3] ^= x ^ xtime(e ^ a);
        }
      }
      for (let i = 0; i < 16; i++) t[i] ^= w[round * 16 + i];
      s = t;
    }
    return s;
  }

  // ---------- QUIC ----------
  const hex = (s) => Uint8Array.from(s.match(/../g), (x) => parseInt(x, 16));
  const VERSIONS = {
    1: { salt: hex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a'), prefix: 'quic ', initial: 0 },
    0x6b3343cf: { salt: hex('0dede3def700a6db819381be6e269dcbf9bd2ed9'), prefix: 'quicv2 ', initial: 1 },   // RFC 9369
  };
  function keysFor(version, dcid) {
    const v = VERSIONS[version];
    const secret = expandLabel(hmac(v.salt, dcid), 'client in', 32);
    return { key: expandKey(expandLabel(secret, v.prefix + 'key', 16)), iv: expandLabel(secret, v.prefix + 'iv', 12), hp: expandKey(expandLabel(secret, v.prefix + 'hp', 16)) };
  }
  function varint(b, p) {   // [value, next position]
    const n = 1 << (b[p] >> 6);
    let v = b[p] & 0x3f;
    for (let i = 1; i < n; i++) v = v * 256 + b[p + i];
    return [v, p + n];
  }

  // The CRYPTO frames in the client's Initial packets of one datagram, as [[offset, bytes], …].
  // state belongs to the connection: the keys come from the first packet's connection ID and stay the same.
  // Returns null if there is no Initial packet here.
  function readInitial(b, o, end, state) {
    const out = [];
    let found = false;
    while (end - o > 20 && (b[o] & 0xc0) === 0xc0) {
      const version = ((b[o + 1] << 24) | (b[o + 2] << 16) | (b[o + 3] << 8) | b[o + 4]) >>> 0;
      const v = VERSIONS[version];
      if (!v || ((b[o] >> 4) & 3) !== v.initial) break;
      let p = o + 5;
      const dcid = b.slice(p + 1, p + 1 + b[p]);
      if (b[p] > 20) break;
      p += 1 + b[p];
      p += 1 + b[p];                              // source connection ID
      let n;
      [n, p] = varint(b, p); p += n;              // token
      [n, p] = varint(b, p);                      // what is left: packet number and payload
      const stop = p + n;
      if (n < 20 || stop > end) break;            // cut short by the capture
      found = true;
      if (!state.keys) state.keys = keysFor(version, dcid);
      const { key, iv, hp } = state.keys;
      const mask = encryptBlock(hp, b.subarray(p + 4, p + 20));
      const pnLen = ((b[o] ^ mask[0]) & 3) + 1;
      const nonce = new Uint8Array(16);
      nonce.set(iv);
      for (let i = 0; i < pnLen; i++) nonce[12 - pnLen + i] ^= b[p + i] ^ mask[1 + i];
      // AES-GCM without checking the tag: garbage shows itself when the frames don't parse
      const body = b.slice(p + pnLen, stop - 16);
      for (let i = 0, ctr = 2; i < body.length; i += 16, ctr++) {
        nonce[12] = ctr >>> 24; nonce[13] = ctr >>> 16; nonce[14] = ctr >>> 8; nonce[15] = ctr;
        const ks = encryptBlock(key, nonce);
        for (let j = 0; j < 16 && i + j < body.length; j++) body[i + j] ^= ks[j];
      }
      for (let q = 0; q < body.length;) {
        const type = body[q++];
        if (type === 0 || type === 1) continue;   // PADDING, PING
        if (type === 2 || type === 3) {           // ACK
          let ranges;
          [, q] = varint(body, q); [, q] = varint(body, q); [ranges, q] = varint(body, q); [, q] = varint(body, q);
          for (let i = 0; i < ranges * 2 && q < body.length; i++) [, q] = varint(body, q);
          if (type === 3) for (let i = 0; i < 3; i++) [, q] = varint(body, q);
          continue;
        }
        if (type !== 6) break;                    // anything but CRYPTO ends it
        let at, len;
        [at, q] = varint(body, q); [len, q] = varint(body, q);
        if (q + len > body.length) break;
        out.push([at, body.subarray(q, q + len)]);
        q += len;
      }
      o = stop;
    }
    return found ? out : null;
  }

  const api = { readInitial, sha256, encryptBlock, expandKey, keysFor };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowQuic = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
