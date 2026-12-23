/*
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow
 *
 * strayflow parser — pcap / pcapng -> sessions, conversations' raw material.
 * Pure JS, no DOM. Runs in a Web Worker, on the main thread, or in Node.
 *
 * Output:
 *   meta   capture summary
 *   flows  one record per transport session (TCP connection, UDP/other exchange);
 *          start is true if its beginning was captured (a SYN or a QUIC Initial);
 *          opens is what a TCP client sent first, 'tls' or 'other';
 *          beats are the times it spoke up after a second of quiet, kept when there are 8 or more;
 *          ja4 is the client's JA4 fingerprint, once its whole ClientHello was seen;
 *          tlsv and cert are the TLS version the server chose and its certificate (TLS 1.2 and older);
 *          tls is 'full' when the whole ClientHello was seen, 'partial' when only some of it was
 *   pk     per-packet columns (flow index, timestamp, wire length, direction; and how many packets, when binned)
 *   names  ip -> [hostnames] learned from DNS answers, TLS SNI and HTTP Host
 *   resolved  the IPs whose name came from a DNS answer
 *   macs   ip -> MAC address (source MACs seen on Ethernet frames)
 */
(function (root) {
  'use strict';
  const { readInitial } = root.StrayflowQuic || require('./quic.js');
  const { readServer } = root.StrayflowCert || require('./cert.js');
  const { ja4 } = root.StrayflowJA4 || require('./ja4.js');
  const { readRequest: readKerberos, readReply: readKerberosReply } = root.StrayflowKerberos || require('./kerberos.js');
  const { readPDU, lateralClass } = root.StrayflowRPC || require('./dcerpc.js');

  const SERVICE_PORTS = new Set([
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 138, 139,
    143, 161, 162, 179, 389, 443, 445, 465, 500, 514, 554, 587, 636, 853, 873, 989, 990,
    993, 995, 1194, 1433, 1521, 1723, 1883, 1900, 2049, 3268, 3306, 3389, 3478, 4500, 5000,
    5060, 5222, 5223, 5228, 5353, 5432, 5900, 6379, 6443, 8000, 8080, 8443, 8801, 8883,
    9000, 9092, 9200, 11211, 27017, 51820,
  ]);

  const UDP_IDLE = 120;   // seconds of silence before a UDP 5-tuple becomes a new session
  const TCP_IDLE = 900;   // same for TCP without a clean close

  // ---------- small helpers ----------
  function ipv4(b, o) {
    return b[o] + '.' + b[o + 1] + '.' + b[o + 2] + '.' + b[o + 3];
  }

  function ipv6(b, o) {
    const g = [];
    for (let i = 0; i < 8; i++) g.push((b[o + 2 * i] << 8) | b[o + 2 * i + 1]);
    // IPv4-mapped
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
      return '::ffff:' + ipv4(b, o + 12);
    }
    // longest zero run for :: compression
    let bs = -1, bl = 0;
    for (let i = 0; i < 8;) {
      if (g[i] !== 0) { i++; continue; }
      let j = i;
      while (j < 8 && g[j] === 0) j++;
      if (j - i > bl && j - i > 1) { bs = i; bl = j - i; }
      i = j;
    }
    const hex = g.map((x) => x.toString(16));
    if (bs < 0) return hex.join(':');
    const left = hex.slice(0, bs).join(':');
    const right = hex.slice(bs + bl).join(':');
    return left + '::' + right;
  }

  function mac(b, o) {
    let s = '';
    for (let i = 0; i < 6; i++) {
      s += (i ? ':' : '') + (b[o + i] < 16 ? '0' : '') + b[o + i].toString(16);
    }
    return s;
  }

  function ascii(b, o, n) {
    let s = '';
    const end = Math.min(b.length, o + n);
    for (let i = o; i < end; i++) s += String.fromCharCode(b[i]);
    return s;
  }

  const HELLO_MAX = 5 + 16384;   // one TLS record
  const CERT_MAX = 32768;        // plenty for a certificate chain

  // Collects the first TLS record a client sends, which can span several packets (post-quantum
  // key shares no longer fit in one). Works on sequence numbers, so order and repeats don't matter.
  function newHello(base, need) { return { base, buf: new Uint8Array(need), got: [] }; }
  function addSegment(h, seq, bytes) {
    const at = (seq - h.base) | 0;
    const from = Math.max(0, at), to = Math.min(h.buf.length, at + bytes.length);
    if (from >= to) return;
    h.buf.set(bytes.subarray(from - at, to - at), from);
    h.got.push([from, to]);
  }
  function contiguous(h) {
    let end = 0;
    for (const [from, to] of h.got.sort((x, y) => x[0] - y[0])) { if (from > end) break; if (to > end) end = to; }
    return end;
  }

  function isServicePort(p) { return p > 0 && (p < 1024 || SERVICE_PORTS.has(p)); }

  // ---------- application-layer peeks ----------
  function parseSNI(b, o, end) {
    // TLS record: 0x16 0x03 xx len(2) | handshake type 1 (ClientHello)
    if (end - o < 47 || b[o] !== 0x16 || b[o + 1] !== 0x03 || b[o + 5] !== 0x01) return null;
    let p = o + 5 + 4;          // handshake header
    p += 2 + 32;                // client_version + random
    if (p >= end) return null;
    p += 1 + b[p];              // session id
    if (p + 2 > end) return null;
    p += 2 + ((b[p] << 8) | b[p + 1]);   // cipher suites
    if (p + 1 > end) return null;
    p += 1 + b[p];              // compression methods
    if (p + 2 > end) return null;
    const extEnd = Math.min(end, p + 2 + ((b[p] << 8) | b[p + 1]));
    p += 2;
    const out = { sni: null, alpn: null };
    while (p + 4 <= extEnd) {
      const type = (b[p] << 8) | b[p + 1];
      const len = (b[p + 2] << 8) | b[p + 3];
      const d = p + 4;
      if (d + len > extEnd) break;
      if (type === 0 && len >= 5) {
        const nlen = (b[d + 3] << 8) | b[d + 4];
        if (b[d + 2] === 0 && d + 5 + nlen <= d + len) out.sni = ascii(b, d + 5, nlen).toLowerCase();
      } else if (type === 16 && len >= 3) {
        const names = [];
        let q = d + 2;
        while (q < d + len) {
          const l = b[q];
          if (!l || q + 1 + l > d + len) break;
          names.push(ascii(b, q + 1, l));
          q += 1 + l;
        }
        out.alpn = names.join(',');
      }
      p = d + len;
    }
    return out.sni || out.alpn ? out : null;
  }

  const HTTP_METHODS = ['GET ', 'POST ', 'PUT ', 'HEAD ', 'DELETE ', 'OPTIONS ', 'PATCH ', 'CONNECT '];
  function parseHTTP(b, o, end) {
    const c = b[o];
    if (c < 65 || c > 90) return null;
    const head = ascii(b, o, Math.min(end - o, 2048));
    let method = null;
    for (const m of HTTP_METHODS) if (head.startsWith(m)) { method = m.trim(); break; }
    if (!method) return null;
    const eol = head.indexOf('\r\n');
    const line = eol > 0 ? head.slice(0, eol) : head;
    const parts = line.split(' ');
    if (parts.length < 2) return null;
    const hdr = (name) => {
      const re = new RegExp('\\r\\n' + name + ':[ \\t]*([^\\r\\n]*)', 'i');
      const m = head.match(re);
      return m ? m[1].trim() : null;
    };
    // cut: the headers run past this packet, so a missing header may just be in the next one
    return { method, uri: parts[1].slice(0, 400), host: hdr('Host'), ua: hdr('User-Agent'), cut: head.indexOf('\r\n\r\n') < 0 };
  }

  // A sign-in sent in the clear: SMTP or POP3 AUTH, FTP or POP3 USER then PASS, IMAP LOGIN. A client that
  // switched to TLS first (STARTTLS) never shows these. Anonymous FTP doesn't count. f.user remembers a USER line.
  // SMB2 requests, which are readable unless the session encrypts (SMB 3 can): how the client signed in (NTLM, with
  // the account, or Kerberos) and which shares it opened.
  const utf16 = (b, o, n) => { let s = ''; for (let i = 0; i + 1 < n && s.length < 128; i += 2) s += String.fromCharCode(b[o + i] | (b[o + i + 1] << 8)); return s; };
  const KRB_OIDS = [[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02], [0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02]];
  function find(b, from, to, bytes) {
    outer: for (let i = from; i + bytes.length <= to; i++) { for (let j = 0; j < bytes.length; j++) if (b[i + j] !== bytes[j]) continue outer; return i; }
    return -1;
  }
  const PIPES = new Set(['srvsvc', 'samr', 'lsarpc', 'wkssvc', 'svcctl', 'atsvc', 'winreg', 'netlogon', 'spoolss', 'efsrpc', 'drsuapi']);
  const NTDSDSA = Array.from('nTDSDSA', (c) => c.charCodeAt(0)), GC_SPN = Array.from('GC/', (c) => c.charCodeAt(0)), SPN_ATTR = Array.from('servicePrincipalName', (c) => c.charCodeAt(0));
  const NTLMSSP = [0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00];
  // DCE/RPC PDUs from the client, back to back: binds name the service, requests say which operation it called.
  function peekRPC(f, b, o, end) {
    for (let n = 0; n < 16 && end - o >= 24 && b[o] === 5 && b[o + 1] === 0; n++) {
      const r = readPDU(b, o, end);
      if (r && r.bind) {
        if (!f.rpcCtx) f.rpcCtx = {};
        for (const [id, name] of r.bind) {
          if (!name) continue;
          f.rpcCtx[id] = name;
          if (!f.rpc) f.rpc = {};
          if (!f.rpc[name]) f.rpc[name] = { calls: 0, ops: {} };
        }
      } else if (r && f.rpcCtx && f.rpcCtx[r.ctx]) {
        const s = f.rpc[f.rpcCtx[r.ctx]];
        s.calls++;
        if (s.ops[r.opnum] || Object.keys(s.ops).length < 32) s.ops[r.opnum] = (s.ops[r.opnum] || 0) + 1;
      } else if (r && !r.bind && !f.rpcCtx) {
        // the capture began after the bind, so the service has no name: keep the calls anyway
        if (!f.rpc) f.rpc = {};
        const s = f.rpc.unbound || (f.rpc.unbound = { calls: 0, ops: {}, sealed: false });
        s.calls++;
        if (s.ops[r.opnum] || Object.keys(s.ops).length < 32) s.ops[r.opnum] = (s.ops[r.opnum] || 0) + 1;
        if (b[o + 10] | b[o + 11]) s.sealed = true;
      }
      if (f.sp === 135 && !f.dcom) f.dcom = lateralClass(b, o, end);
      const len = b[o + 8] | (b[o + 9] << 8);
      if (len < 16) return;
      o += len;
    }
  }

  const BCKUPKEY = [0x42, 0, 0x43, 0, 0x4b, 0, 0x55, 0, 0x50, 0, 0x4b, 0, 0x45, 0, 0x59, 0];   // "BCKUPKEY" in UTF-16
  // SMB1 (still spoken by Impacket and old systems): no full parse, just the RPC and the sign-in it carries
  function smb1Message(f, b, o, end) {
    const n = find(b, o, end, NTLMSSP);
    if (n >= 0 && n + 44 <= end && b[n + 8] === 3) {
      const ul = b[n + 36] | (b[n + 37] << 8), uoff = n + (b[n + 40] | (b[n + 41] << 8) | (b[n + 42] << 16));
      const dl = b[n + 28] | (b[n + 29] << 8), doff = n + (b[n + 32] | (b[n + 33] << 8) | (b[n + 34] << 16));
      if (ul && uoff + ul <= end) {
        if (!f.smb) f.smb = { ntlm: null, kerberos: false, shares: [], pipes: [] };
        f.smb.ntlm = (dl && doff + dl <= end ? utf16(b, doff, dl) + '\\' : '') + utf16(b, uoff, ul);
      }
    }
    for (let i = o + 32; i + 24 <= end; i++) {
      if (b[i] === 5 && b[i + 1] === 0 && (b[i + 2] === 0 || b[i + 2] === 11 || b[i + 2] === 14) && (b[i + 4] & 0x10)) { peekRPC(f, b, i, end); break; }
    }
  }

  function peekSMB(f, b, o, end) {   // a segment can hold several messages back to back
    if (!f.dpapiKey && find(b, o, end, BCKUPKEY) >= 0) f.dpapiKey = true;   // asking for the domain's DPAPI backup key secret
    for (let n = 0; n < 8 && o + 4 < end && b[o] === 0; n++) {
      const len = (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
      if (len < 16) return;
      smbMessage(f, b, o, Math.min(end, o + 4 + len));
      o += 4 + len;
    }
  }
  function smbMessage(f, b, o, end) {
    const h = o + 4;
    if (end - h >= 32 && b[h] === 0xff && b[h + 1] === 0x53 && b[h + 2] === 0x4d && b[h + 3] === 0x42) return smb1Message(f, b, h, end);
    // SMB 3.1.1 compression header with a size no real message has: the SMBGhost exploit (CVE-2020-0796)
    if (end - h >= 16 && b[h] === 0xfc && b[h + 1] === 0x53 && b[h + 2] === 0x4d && b[h + 3] === 0x42) {
      const u32 = (p) => (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
      const size = u32(h + 4), offset = u32(h + 12);
      if (size > 0x1000000 || offset > size) {
        if (!f.smb) f.smb = { ntlm: null, kerberos: false, shares: [], pipes: [] };
        f.smb.ghost = true;
      }
      return;
    }
    if (end - h < 72 || b[o] !== 0 || b[h] !== 0xfe || b[h + 1] !== 0x53 || b[h + 2] !== 0x4d || b[h + 3] !== 0x42) return;
    const cmd = b[h + 12] | (b[h + 13] << 8), body = h + 64;
    if (cmd === 1 && end - body >= 24) {                        // SESSION_SETUP
      const at = h + (b[body + 12] | (b[body + 13] << 8)), len = b[body + 14] | (b[body + 15] << 8);
      const stop = Math.min(end, at + len);
      if (at < body || at >= stop) return;
      const n = find(b, at, stop, NTLMSSP);
      if (n >= 0 && n + 44 <= stop && b[n + 8] === 3) {         // AUTHENTICATE
        const field = (p) => [b[p] | (b[p + 1] << 8), (b[p + 4] | (b[p + 5] << 8) | (b[p + 6] << 16)) + n];
        const [dl, doff] = field(n + 28), [ul, uoff] = field(n + 36);
        if (ul && uoff + ul <= stop) {
          if (!f.smb) f.smb = { ntlm: null, kerberos: false, shares: [], pipes: [] };
          const dom = dl && doff + dl <= stop ? utf16(b, doff, dl) : '';
          f.smb.ntlm = (dom ? dom + '\\' : '') + utf16(b, uoff, ul);
        }
      } else if (n < 0 && KRB_OIDS.some((oid) => find(b, at, stop, oid) >= 0)) {
        if (!f.smb) f.smb = { ntlm: null, kerberos: false, shares: [], pipes: [] };
        f.smb.kerberos = true;
      }
    } else if (cmd === 9 && end - body >= 16) {                 // WRITE: to a named pipe, this carries RPC
      const at = h + (b[body + 2] | (b[body + 3] << 8));
      if (at >= body && at < end) peekRPC(f, b, at, end);
    } else if (cmd === 11 && end - body >= 48) {                // IOCTL: FSCTL_PIPE_TRANSCEIVE carries RPC too
      const at = h + (b[body + 24] | (b[body + 25] << 8) | (b[body + 26] << 16));
      if (at >= body && at < end) peekRPC(f, b, at, end);
    } else if (cmd === 5 && end - body >= 56) {                 // CREATE: on IPC$ this opens a named pipe to an RPC service
      const at = h + (b[body + 44] | (b[body + 45] << 8)), len = b[body + 46] | (b[body + 47] << 8);
      if (at < body || at + len > end || !len) return;
      const pipe = utf16(b, at, len).toLowerCase();
      if (!PIPES.has(pipe)) return;
      if (!f.smb) f.smb = { ntlm: null, kerberos: false, shares: [], pipes: [] };
      if (!f.smb.pipes) f.smb.pipes = [];
      if (!f.smb.pipes.includes(pipe)) f.smb.pipes.push(pipe);
    } else if (cmd === 3 && end - body >= 8) {                  // TREE_CONNECT
      const at = h + (b[body + 4] | (b[body + 5] << 8)), len = b[body + 6] | (b[body + 7] << 8);
      if (at < body || at + len > end || !len) return;
      const share = utf16(b, at, len).split('\\').pop().toUpperCase();
      if (!f.smb) f.smb = { ntlm: null, kerberos: false, shares: [], pipes: [] };
      if (share && f.smb.shares.length < 20 && !f.smb.shares.includes(share)) f.smb.shares.push(share);
    }
  }

  function peekLogin(f, b, o, end) {
    if (b[o] < 65 || b[o] > 122) return;
    const line = ascii(b, o, Math.min(end - o, 120));
    if (/^AUTH (PLAIN|LOGIN|CRAM-MD5|XOAUTH2)\b/i.test(line)) f.login = f.sp === 110 || f.sp === 995 ? 'POP3' : 'SMTP';
    else if (/^USER \S/i.test(line)) f.user = !/^USER (anonymous|ftp)\s/i.test(line);
    else if (/^PASS /i.test(line) && f.user) f.login = f.sp === 110 ? 'POP3' : 'FTP';
    else if (/^[\w.]{1,20} LOGIN \S/i.test(line)) f.login = 'IMAP';
  }

  function dnsName(b, start, msgStart, end) {
    // returns [name, nextOffset]
    const labels = [];
    let p = start, next = -1, jumps = 0;
    while (p < end) {
      const len = b[p];
      if (len === 0) { p++; break; }
      if ((len & 0xc0) === 0xc0) {
        if (p + 1 >= end) return [null, end];
        if (next < 0) next = p + 2;
        p = msgStart + (((len & 0x3f) << 8) | b[p + 1]);
        if (++jumps > 20) return [null, end];
        continue;
      }
      if (p + 1 + len > end) return [null, end];
      labels.push(ascii(b, p + 1, len));
      p += 1 + len;
    }
    return [labels.join('.').toLowerCase(), next >= 0 ? next : p];
  }

  const QTYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 10: 'NULL', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY' };

  // An answer to a local name lookup: LLMNR (UDP 5355, DNS format) or NetBIOS name service (UDP 137, where the
  // name is spelled as 32 letters A-P). Returns the lower-case name answered for, or null.
  function nameAnswer(b, o, end, netbios) {
    if (end - o < 12) return null;
    const flags = (b[o + 2] << 8) | b[o + 3];
    const qd = (b[o + 4] << 8) | b[o + 5], an = (b[o + 6] << 8) | b[o + 7];
    if (!(flags & 0x8000) || (flags & 0xf) || !an || qd > 1) return null;
    const [name] = dnsName(b, o + 12, o, end);
    if (!name) return null;
    if (!netbios) return name.toLowerCase();
    const enc = name.split('.')[0];   // dnsName lower-cases, so the letters are a-p here
    if (enc.length !== 32 || !/^[a-p]+$/.test(enc)) return null;
    let out = '';
    for (let i = 0; i < 30; i += 2) out += String.fromCharCode(((enc.charCodeAt(i) - 97) << 4) | (enc.charCodeAt(i + 1) - 97));
    return out.replace(/[\s\0]+$/, '').toLowerCase() || null;
  }

  // Zoom's media, as sent to and from its servers: an 8-byte header (type 5, direction in the last byte), then a header
  // whose first byte says what it carries, then plain RTP. The port alone proves nothing, so all three have to fit.
  // Layout: Michel et al., "Enabling Passive Measurement of Zoom Performance in Production Networks" (IMC 2022).
  function zoomMedia(b, p, end, toServer) {
    if (end - p < 40 || b[p] !== 5 || b[p + 7] !== (toServer ? 0 : 4)) return false;
    const kind = b[p + 8], m = p + 8;
    const rtp = kind === 15 ? m + 19 : kind === 16 ? m + (b[m + 20] === 2 ? 24 : 20) : kind === 13 && b[m + 7] === 0x1e ? m + 27 : 0;
    return rtp > 0 && rtp + 12 <= end && b[rtp] >> 6 === 2;
  }

  function parseDNS(b, o, end) {
    if (end - o < 12) return null;
    const flags = (b[o + 2] << 8) | b[o + 3];
    const qd = (b[o + 4] << 8) | b[o + 5];
    const an = (b[o + 6] << 8) | b[o + 7];
    if (qd !== 1) return null;
    let [qname, p] = dnsName(b, o + 12, o, end);
    if (qname === null || p + 4 > end) return null;
    const qtype = (b[p] << 8) | b[p + 1];
    p += 4;
    const res = { response: !!(flags & 0x8000), rcode: flags & 0xf, qname, qtype: QTYPES[qtype] || String(qtype), answers: [] };
    if (!res.response) return res;
    for (let i = 0; i < an && p < end; i++) {
      const r = dnsName(b, p, o, end);
      p = r[1];
      if (p + 10 > end) break;
      const type = (b[p] << 8) | b[p + 1];
      const rdlen = (b[p + 8] << 8) | b[p + 9];
      const d = p + 10;
      if (d + rdlen > end) break;
      if (type === 1 && rdlen === 4) res.answers.push(ipv4(b, d));
      else if (type === 28 && rdlen === 16) res.answers.push(ipv6(b, d));
      else if (type === 5) { const c = dnsName(b, d, o, end)[0]; if (c) res.answers.push('CNAME ' + c); }
      p = d + rdlen;
    }
    return res;
  }

  // ---------- the parser ----------
  // Feed it a capture in pieces: push(Uint8Array) as often as needed, then finish() for the result.
  // opts.size        total bytes, for progress
  // opts.onProgress  (fraction, packets) => void
  // opts.bin         seconds; merges packets of one session and direction into steps of that length, for long captures
  // opts.onPacket    (session) => void, once per packet record in file order: the index into flows, or -1 when the
  //                  packet belongs to no session (not IP, or unreadable). strayflow carve uses it to find packets again.
  function createParser(opts) {
    const { size, onProgress, bin, onPacket } = opts || {};
    let lastFlow = -1;                                 // the session the packet being read went to
    let b = new Uint8Array(0), dv = null, total = 0;   // the piece being worked on, always starting at a record
    let base = 0;                                      // where b[0] sits in the file
    let dead = false;                                  // a broken record: nothing after it can be trusted

    // packet columns (growable)
    let cap = 1 << 16, n = 0;
    let pkFlow = new Int32Array(cap), pkTs = new Float64Array(cap), pkLen = new Uint32Array(cap), pkDir = new Uint8Array(cap), pkCnt = bin ? new Uint32Array(cap) : null;
    function grow() {
      cap *= 2;
      const f = new Int32Array(cap); f.set(pkFlow); pkFlow = f;
      const t = new Float64Array(cap); t.set(pkTs); pkTs = t;
      const l = new Uint32Array(cap); l.set(pkLen); pkLen = l;
      const d = new Uint8Array(cap); d.set(pkDir); pkDir = d;
      if (pkCnt) { const c = new Uint32Array(cap); c.set(pkCnt); pkCnt = c; }
    }

    const flows = [];
    const flowIndex = new Map();
    const names = new Map();   // ip -> Map(name -> source)
    const macs = new Map();
    const linktypes = new Set();
    const meta = { format: null, packets: 0, parsed: 0, unsupported: 0, nonIp: 0, truncated: 0, bytes: 0, start: Infinity, end: -Infinity, sorted: true, dnsSeen: false };
    let lastTs = -Infinity;
    let lastProgress = 0;
    let frameGroup = false;   // destination MAC is broadcast/multicast
    let frameEth = false;     // frame carried MAC addresses
    const l2 = new Map();     // non-IP frame type -> count
    const arp = { requests: 0, replies: 0, gratuitous: 0, probes: 0, bind: new Map() };
    const ETHERTYPES = { 0x0806: 'ARP', 0x8035: 'RARP', 0x88cc: 'LLDP', 0x888e: 'EAPOL', 0x8899: 'Realtek', 0x893a: 'IEEE 1905', 0x88e1: 'HomePlug', 0x9000: 'Loopback', 0x8809: 'Slow protocols (LACP)', 0x88f7: 'PTP', 0x8863: 'PPPoE discovery', 0x8864: 'PPPoE' };
    function countL2(name) { l2.set(name, (l2.get(name) || 0) + 1); }
    function handleARP(p, end, ts, srcMac) {
      if (p + 28 > end) return;
      if (((b[p + 2] << 8) | b[p + 3]) !== 0x0800 || b[p + 4] !== 6 || b[p + 5] !== 4) return;
      const op = (b[p + 6] << 8) | b[p + 7];
      const sha = mac(b, p + 8), spa = ipv4(b, p + 14), tpa = ipv4(b, p + 24);
      if (op === 1) arp.requests++; else if (op === 2) arp.replies++;
      if (spa === '0.0.0.0') { arp.probes++; return; }
      if (spa === tpa) arp.gratuitous++;
      let m = arp.bind.get(spa);
      if (!m) { m = new Map(); arp.bind.set(spa, m); }
      const e = m.get(sha);
      if (e) { e.n++; e.last = ts; if (op === 2) e.replies++; }
      else m.set(sha, { mac: sha, n: 1, first: ts, last: ts, replies: op === 2 ? 1 : 0, frameMac: srcMac });
    }

    function learnName(ip, name, src) {
      if (!name || !ip || name === ip || /^[\d.]+$/.test(name) || name.indexOf(':') >= 0 && /^[\da-f:.]+$/i.test(name)) return;
      let m = names.get(ip);
      if (!m) { m = new Map(); names.set(ip, m); }
      if (!m.has(name)) m.set(name, src);
    }

    function getFlow(proto, src, sport, dst, dport, ts, tcpFlags) {
      const a = src + '|' + sport, z = dst + '|' + dport;
      const key = proto + '|' + (a < z ? a + '|' + z : z + '|' + a);
      let idx = flowIndex.get(key);
      if (idx !== undefined) {
        const f = flows[idx];
        const syn = proto === 6 && (tcpFlags & 0x12) === 0x02;
        const idle = ts - f.last > (proto === 6 ? TCP_IDLE : UDP_IDLE);
        const reopened = proto === 6 && syn && (f.fin || f.rst) && (f.last < ts);
        if (!idle && !reopened) return idx;
      }
      // new session — decide who is the client
      let clientIsSrc = true;
      if (proto === 6 && (tcpFlags & 0x12) === 0x02) clientIsSrc = true;
      else if (proto === 6 && (tcpFlags & 0x12) === 0x12) clientIsSrc = false;
      else {
        const ss = isServicePort(sport), ds = isServicePort(dport);
        if (ss && !ds) clientIsSrc = false;
        else if (ss && ds && sport < dport && sport !== dport && dport >= 1024) clientIsSrc = false;
      }
      const f = {
        id: flows.length, proto,
        c: clientIsSrc ? src : dst, cp: clientIsSrc ? sport : dport,
        s: clientIsSrc ? dst : src, sp: clientIsSrc ? dport : sport,
        first: ts, last: ts, pc: 0, ps: 0, bc: 0, bs: 0,
        syn: false, fin: false, rst: false, synack: false, peek: 0, stun: false, zoom: false,
        sni: null, alpn: null, dnsBig: 0, dcom: null, dsa: null, dpapiKey: false, krbRep: null, rbuf: null, smb: null, rpc: null, rpcCtx: null, krb: null, answered: null, kbuf: null, tls: null, ja4: null, tlsv: null, cert: null, http: null, dns: null, icmp: null, l2: frameEth, mcast: false, hello: null, early: null, quic: null, binUp: -1, binDown: -1, isn: -1, sisn: -1, server: null, opens: null, beats: null, up: 0, down: 0, login: null, user: false, start: proto !== 6 && !(proto === 17 && (sport === 443 || dport === 443)),
      };
      idx = flows.length;
      flows.push(f);
      flowIndex.set(key, idx);
      return idx;
    }

    function handleIP(o, end, origLen, ts) {
      if (o >= end) return false;
      const ver = b[o] >> 4;
      let proto, src, dst, l4, l4end;
      if (ver === 4) {
        const ihl = (b[o] & 0x0f) * 4;
        if (ihl < 20 || o + ihl > end) return false;
        const totLen = (b[o + 2] << 8) | b[o + 3];
        proto = b[o + 9];
        src = ipv4(b, o + 12);
        dst = ipv4(b, o + 16);
        const frag = ((b[o + 6] & 0x1f) << 8) | b[o + 7];
        l4 = o + ihl;
        l4end = Math.min(end, totLen ? o + totLen : end);
        if (frag !== 0) { // non-first fragment: no transport header
          return account(proto, src, 0, dst, 0, ts, origLen, 0, -1, -1);
        }
      } else if (ver === 6) {
        if (o + 40 > end) return false;
        const plen = (b[o + 4] << 8) | b[o + 5];
        proto = b[o + 6];
        src = ipv6(b, o + 8);
        dst = ipv6(b, o + 24);
        l4 = o + 40;
        l4end = Math.min(end, o + 40 + plen);
        // walk common extension headers
        let guard = 0;
        while ((proto === 0 || proto === 43 || proto === 60 || proto === 44) && guard++ < 8) {
          if (l4 + 8 > end) return false;
          const nh = b[l4];
          if (proto === 44) {
            const off = ((b[l4 + 2] << 8) | b[l4 + 3]) >> 3;
            proto = nh; l4 += 8;
            if (off !== 0) return account(proto, src, 0, dst, 0, ts, origLen, 0, -1, -1);
          } else {
            const len = (b[l4 + 1] + 1) * 8;
            proto = nh; l4 += len;
          }
        }
      } else return false;

      if (proto === 6) {
        if (l4 + 20 > end) return account(proto, src, 0, dst, 0, ts, origLen, 0, -1, -1);
        const sp = (b[l4] << 8) | b[l4 + 1], dp = (b[l4 + 2] << 8) | b[l4 + 3];
        const doff = (b[l4 + 12] >> 4) * 4;
        const flags = b[l4 + 13];
        return account(6, src, sp, dst, dp, ts, origLen, flags, l4 + doff, l4end, undefined, dv.getUint32(l4 + 4));
      }
      if (proto === 17) {
        if (l4 + 8 > end) return account(proto, src, 0, dst, 0, ts, origLen, 0, -1, -1);
        const sp = (b[l4] << 8) | b[l4 + 1], dp = (b[l4 + 2] << 8) | b[l4 + 3];
        return account(17, src, sp, dst, dp, ts, origLen, 0, l4 + 8, l4end);
      }
      if (proto === 1 || proto === 58) {
        const type = l4 < end ? b[l4] : -1;
        return account(proto, src, 0, dst, 0, ts, origLen, 0, -1, -1, type);
      }
      return account(proto, src, 0, dst, 0, ts, origLen, 0, -1, -1);
    }

    // f.tls becomes 'partial' once a ClientHello starts and 'full' when all of it has been seen.
    function peekHello(f, seq, pay, payEnd) {
      if (f.tls === 'full') return false;
      if (!f.hello) {
        if (payEnd - pay < 6 || b[pay] !== 0x16 || b[pay + 1] !== 0x03 || b[pay + 5] !== 0x01) {
          // maybe the second half arriving first: keep a little of what came before any hello
          if (!f.http) { if (!f.early) f.early = []; if (f.early.length < 4) f.early.push([seq, b.slice(pay, payEnd)]); }
          return false;
        }
        f.tls = 'partial';
        f.hello = newHello(seq, Math.min(HELLO_MAX, 5 + ((b[pay + 3] << 8) | b[pay + 4])));
        for (const [q, bytes] of f.early || []) addSegment(f.hello, q, bytes);
        f.early = null;
      }
      const h = f.hello;
      const d = (seq - h.base) | 0;
      if (d < 0 || d >= h.buf.length) return false;
      addSegment(h, seq, b.subarray(pay, payEnd));
      const have = contiguous(h);
      const t = parseSNI(h.buf, 0, have);
      if (t) {
        if (t.sni && !f.sni) { f.sni = t.sni; learnName(f.s, t.sni, 'sni'); }
        if (t.alpn) f.alpn = t.alpn;
      }
      if (have === h.buf.length) { f.tls = 'full'; f.ja4 = ja4(h.buf, 0, have, 't'); f.hello = null; }
      return true;
    }

    // The server's side, up to its certificate. tlsv is the version it picked.
    // Kerberos ticket requests. Over TCP each one carries a 4-byte length first, and a request with a ticket inside
    // (TGS-REQ) often spans two packets, so it's put together the way a ClientHello is.
    function keepKerberos(f, r, ts) {
      if (!r) return;
      if (!f.krb) f.krb = [];
      if (f.krb.length < 50) f.krb.push({ t: ts, msg: r.msg, cname: r.cname, sname: r.sname, etypes: r.etypes });
    }
    function peekKerberos(f, proto, seq, pay, payEnd, ts) {
      if (proto === 17) return keepKerberos(f, readKerberos(b, pay, payEnd), ts);
      if (!f.kbuf) {
        if (payEnd - pay < 6 || (seq !== f.isn && !(f.isn === -1 && (b[pay + 4] === 0x6a || b[pay + 4] === 0x6c)))) return;   // or a capture that starts mid-connection
        const need = 4 + ((b[pay] << 24) | (b[pay + 1] << 16) | (b[pay + 2] << 8) | b[pay + 3]);
        if (need < 6 || need > 65536) return;
        f.kbuf = newHello(seq, Math.min(need, 16384));
      }
      const h = f.kbuf;
      if (h.done) return;
      addSegment(h, seq, b.subarray(pay, payEnd));
      if (contiguous(h) < h.buf.length) return;
      h.done = true;
      keepKerberos(f, readKerberos(h.buf, 4, h.buf.length), ts);
    }

    // The KDC's answer, for the encryption it actually chose. Over TCP it can span packets, with the part that
    // matters at the end, so it's put together the same way.
    function peekKerberosReply(f, proto, seq, pay, payEnd) {
      const keep = (r) => { if (r && r.etype !== undefined) { if (!f.krbRep) f.krbRep = []; if (f.krbRep.length < 50) f.krbRep.push({ msg: r.msg, etype: r.etype }); } };
      if (proto === 17) return keep(readKerberosReply(b, pay, payEnd));
      if (!f.rbuf) {
        if (payEnd - pay < 6 || !(b[pay + 4] === 0x6b || b[pay + 4] === 0x6d)) return;
        const need = 4 + ((b[pay] << 24) | (b[pay + 1] << 16) | (b[pay + 2] << 8) | b[pay + 3]);
        if (need < 6 || need > 65536) return;
        f.rbuf = newHello(seq, Math.min(need, 16384));
      }
      const h = f.rbuf;
      if (h.done) return;
      addSegment(h, seq, b.subarray(pay, payEnd));
      if (contiguous(h) < h.buf.length) return;
      h.done = true;
      keep(readKerberosReply(h.buf, 4, h.buf.length));
    }

    function peekServer(f, seq, pay, payEnd) {
      if (!f.server) {
        const opens = payEnd - pay > 5 && b[pay] === 0x16 && b[pay + 1] === 0x03 && b[pay + 5] === 0x02;
        if (f.sisn < 0 && !opens) return;
        f.server = newHello(f.sisn < 0 ? seq : f.sisn, CERT_MAX);
      }
      addSegment(f.server, seq, b.subarray(pay, payEnd));
      const r = readServer(f.server.buf, contiguous(f.server));
      if (r) { f.tlsv = r.version; f.cert = r.cert; }
      if (r || f.server.got.length > 60) f.server = false;
    }

    // The same for QUIC, whose hello comes without a record header: one is put in front so parseSNI can read it.
    function peekQuic(f, pay, payEnd) {
      if (f.tls === 'full' || f.peek++ > 12) return;
      if (!f.quic) f.quic = { keys: null, hello: newHello(0, HELLO_MAX) };
      const frames = readInitial(b, pay, payEnd, f.quic);
      if (!frames) return;
      f.start = true;
      f.tls = 'partial';
      const h = f.quic.hello;
      for (const [at, x] of frames) addSegment(h, 5 + at, x);   // Chrome cuts these up and shuffles them
      h.buf.set([0x16, 3, 1]);
      h.got.push([0, 5]);
      const have = contiguous(h);
      if (have < 9 || h.buf[5] !== 1) return;
      const need = 9 + ((h.buf[6] << 16) | (h.buf[7] << 8) | h.buf[8]);
      const t = parseSNI(h.buf, 0, Math.min(have, need));
      if (t) {
        if (t.sni && !f.sni) { f.sni = t.sni; learnName(f.s, t.sni, 'sni'); }
        if (t.alpn) f.alpn = t.alpn;
      }
      if (have >= need) { f.tls = 'full'; f.ja4 = ja4(h.buf, 0, need, 'q'); f.quic = null; }
    }

    function account(proto, src, sport, dst, dport, ts, origLen, tcpFlags, pay, payEnd, icmpType, seq) {
      const idx = getFlow(proto, src, sport, dst, dport, ts, tcpFlags);
      lastFlow = idx;
      const f = flows[idx];
      // A capture that starts mid-connection gives no SYN to tell who's the client. If the side taken for the server
      // turns out to send RPC requests or binds, it was the client: turn the session around.
      if (proto === 6 && !f.syn && !f.synack && f.pc + f.ps <= 3 && f.s === src && f.sp === sport && !isServicePort(f.sp) &&
          payEnd - pay >= 24 && b[pay] === 5 && b[pay + 1] === 0 && (b[pay + 2] === 0 || b[pay + 2] === 11 || b[pay + 2] === 14)) {
        [f.c, f.s, f.cp, f.sp, f.pc, f.ps, f.bc, f.bs] = [f.s, f.c, f.sp, f.cp, f.ps, f.pc, f.bs, f.bc];
      }
      const c2s = f.c === src && f.cp === sport;
      if (ts < f.first) f.first = ts;
      if (ts > f.last) f.last = ts;
      if (c2s) { f.pc++; f.bc += origLen; if (frameGroup) f.mcast = true; } else { f.ps++; f.bs += origLen; }
      if (proto === 6) {
        if (tcpFlags & 0x02) f.start = true;
        if ((tcpFlags & 0x12) === 0x02) { f.syn = true; if (c2s) f.isn = (seq + 1) >>> 0; }
        if ((tcpFlags & 0x12) === 0x12 && !c2s) f.sisn = (seq + 1) >>> 0;
        if ((tcpFlags & 0x12) === 0x12) f.synack = true;
        if (tcpFlags & 0x01) f.fin = true;
        if (tcpFlags & 0x04) f.rst = true;
      }
      if (icmpType !== undefined && icmpType >= 0) {
        if (!f.icmp) f.icmp = {};
        f.icmp[icmpType] = (f.icmp[icmpType] || 0) + 1;
      }
      // application peeks on payload actually present in the capture
      if (pay >= 0 && payEnd > pay) {
        if (proto === 17 && (sport === 5355 || sport === 137)) {
          const name = nameAnswer(b, pay, payEnd, sport === 137);
          if (name) {
            if (!f.answered) f.answered = [];
            if (f.answered.length < 100 && !f.answered.some((a) => a.by === src && a.name === name)) f.answered.push({ t: ts, by: src, name, via: sport === 137 ? 'NetBIOS' : 'LLMNR' });
          }
        }
        if (proto === 6 && c2s) {
          if (seq === f.isn && !f.opens) f.opens = b[pay] === 0x16 && b[pay + 1] === 0x03 ? 'tls' : 'other';
          // when the client speaks up again after a second of quiet; a single byte is only a TCP keep-alive
          if (payEnd - pay > 1) {
            if (!f.beats) f.beats = [ts];
            else if (ts - f.up > 1 && f.beats.length < 1000) f.beats.push(ts);
            f.up = ts;
          }
        } else if (proto === 17 && f.sp === 443) {
          // QUIC the same way. Here even an acknowledgement carries a payload, so a packet that answers the server
          // within a quarter of a second is a reply, not the client speaking up. Pings count: they are a timer too.
          if (!c2s) f.down = ts;
          else {
            if (!f.beats) f.beats = [ts];
            else if (ts - f.up > 1 && ts - f.down > 0.25 && f.beats.length < 1000) f.beats.push(ts);
            f.up = ts;
          }
        }
        // STUN, which video calls use to find a path: its magic cookie sits at byte 4 of every message
        if (proto === 17 && !f.stun && f.bc < 20000 && payEnd - pay >= 20 && b[pay] < 2 &&
          b[pay + 4] === 0x21 && b[pay + 5] === 0x12 && b[pay + 6] === 0xa4 && b[pay + 7] === 0x42) f.stun = true;
        if (proto === 17 && !f.zoom && f.sp >= 8801 && f.sp <= 8810 && zoomMedia(b, pay, payEnd, c2s)) f.zoom = true;
        if (proto === 17 && (f.sp === 53 || f.cp === 53 || f.sp === 5353)) {
          const d = parseDNS(b, pay, payEnd);
          if (d) {
            meta.dnsSeen = true;
            if (!f.dns) f.dns = [];
            if (d.response) {
              for (const a of d.answers) if (a.indexOf('CNAME ') !== 0) learnName(a, d.qname, 'dns');
              const q = f.dns.find((x) => x.qname === d.qname && !x.done);
              if (q) { q.answers = d.answers; q.rcode = d.rcode; q.done = true; }
              else if (f.dns.length < 500) f.dns.push({ t: ts, qname: d.qname, qtype: d.qtype, answers: d.answers, rcode: d.rcode, done: true });
            } else if (f.dns.length < 500) {
              f.dns.push({ t: ts, qname: d.qname, qtype: d.qtype, answers: [], rcode: -1, done: false });
            }
          }
        } else if (f.sp === 88 && !c2s && (proto === 17 || proto === 6)) {
          peekKerberosReply(f, proto, seq, pay, payEnd);
        } else if (proto === 6 && !c2s && f.sp === 53 && !f.dnsBig && payEnd - pay >= 2) {
          // DNS over TCP: a reply near the 64 KB limit, which only the SIGRed exploit (CVE-2020-1350) needs
          const len = (b[pay] << 8) | b[pay + 1];
          f.dnsBig = len >= 60000 ? len : 0;
        } else if (proto === 6 && !c2s && f.tls && f.server !== false) {
          peekServer(f, seq, pay, payEnd);
        } else if (proto === 17 && c2s && f.sp === 443) {
          peekQuic(f, pay, payEnd);
        } else if (f.sp === 88 && c2s && (proto === 17 || proto === 6)) {
          peekKerberos(f, proto, seq, pay, payEnd, ts);
        } else if (proto === 6 && c2s && f.sp !== 445 && (f.rpcCtx || (f.peek < 40 && b[pay] === 5 && b[pay + 1] === 0))) {
          f.peek++;
          peekRPC(f, b, pay, payEnd);
        } else if (proto === 6 && c2s && (f.sp === 389 || f.sp === 3268) && f.peek < 400) {
          // LDAP, readable unless sealed: adding a domain controller's objects (an nTDSDSA, a GC/ name) is DCShadow
          f.peek++;
          if (!f.dsa && find(b, pay, payEnd, NTDSDSA) >= 0) f.dsa = 'nTDSDSA';
          else if (!f.dsa && find(b, pay, payEnd, SPN_ATTR) >= 0 && find(b, pay, payEnd, GC_SPN) >= 0) f.dsa = 'GC/';
        } else if (proto === 6 && c2s && f.sp === 445 && f.peek < 5000) {
          f.peek++;
          peekSMB(f, b, pay, payEnd);
        } else if (proto === 6 && c2s && f.peek < 40) {
          f.peek++;
          if (peekHello(f, seq, pay, payEnd)) { /* part of a ClientHello */ } else {
            const h = parseHTTP(b, pay, payEnd);
            if (h) {
              if (!f.http) f.http = [];
              if (f.http.length < 50) f.http.push({ t: ts, method: h.method, host: h.host, uri: h.uri, ua: h.ua, cut: h.cut });
              if (h.host) learnName(f.s, h.host.replace(/:\d+$/, '').toLowerCase(), 'http');
            } else if (!f.http && !f.login) peekLogin(f, b, pay, payEnd);
          }
        }
      }
      // packet columns
      if (bin) {
        const slot = c2s ? 'binUp' : 'binDown', i = f[slot];
        if (i >= 0 && ts - pkTs[i] < bin && ts >= pkTs[i]) { pkLen[i] += origLen; pkCnt[i]++; return true; }
        f[slot] = n;
      }
      if (n === cap) grow();
      if (pkCnt) pkCnt[n] = 1;
      pkFlow[n] = idx; pkTs[n] = ts; pkLen[n] = origLen; pkDir[n] = c2s ? 0 : 1;
      n++;
      return true;
    }

    function handleFrame(linktype, o, caplen, origLen, ts) {
      lastFlow = -1;
      meta.packets++;
      meta.bytes += origLen;
      if (ts < meta.start) meta.start = ts;
      if (ts > meta.end) meta.end = ts;
      if (ts < lastTs) meta.sorted = false;
      lastTs = ts;
      if (caplen < origLen) meta.truncated++;
      const end = o + caplen;
      let ok = false;
      frameGroup = false;
      frameEth = false;
      switch (linktype) {
        case 1: { // Ethernet
          if (caplen < 14) break;
          let type = (b[o + 12] << 8) | b[o + 13];
          let p = o + 14;
          frameGroup = (b[o] & 1) === 1;
          frameEth = true;
          while ((type === 0x8100 || type === 0x88a8 || type === 0x9100) && p + 4 <= end) {
            type = (b[p + 2] << 8) | b[p + 3];
            p += 4;
          }
          if (type !== 0x0800 && type !== 0x86dd) {
            meta.nonIp++;
            if (type < 0x0600) countL2('LLC / 802.3');
            else countL2(ETHERTYPES[type] || ('EtherType 0x' + type.toString(16).padStart(4, '0')));
            if (type === 0x0806) handleARP(p, end, ts, mac(b, o + 6));
            return;
          }
          {
            ok = handleIP(p, end, origLen, ts);
            if (ok && type === 0x0800 && p + 16 <= end) {
              const sip = ipv4(b, p + 12);
              if (!macs.has(sip)) macs.set(sip, mac(b, o + 6));
            }
          }
          break;
        }
        case 113: // Linux cooked v1
          if (caplen >= 16) {
            const type = (b[o + 14] << 8) | b[o + 15];
            if (type === 0x0800 || type === 0x86dd) ok = handleIP(o + 16, end, origLen, ts);
          }
          break;
        case 276: // Linux cooked v2
          if (caplen >= 20) {
            const type = (b[o] << 8) | b[o + 1];
            if (type === 0x0800 || type === 0x86dd) ok = handleIP(o + 20, end, origLen, ts);
          }
          break;
        case 0: case 108: { // BSD loopback / OpenBSD loop
          if (caplen < 4) break;
          const le = b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24);
          const be = (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
          const fam = linktype === 108 ? be : (le < 256 ? le : be);
          if (fam === 2 || fam === 24 || fam === 28 || fam === 30) ok = handleIP(o + 4, end, origLen, ts);
          break;
        }
        case 101: case 12: case 14: case 228: case 229: // raw IP
          ok = handleIP(o, end, origLen, ts);
          break;
        default:
          break;
      }
      if (ok) meta.parsed++; else meta.unsupported++;
      if (onProgress && base + o - lastProgress > 4e6) { lastProgress = base + o; onProgress(size ? lastProgress / size : 0, meta.packets); }
    }

    // ---- container formats ----
    let format = null, le = true, div = 1e6, linktype = 0, ifaces = [];

    // Both return how far they got: the start of the first record that isn't complete yet.
    function readPcap(p) {
      while (p + 16 <= total) {
        const sec = dv.getUint32(p, le), frac = dv.getUint32(p + 4, le);
        const incl = dv.getUint32(p + 8, le), orig = dv.getUint32(p + 12, le);
        if (incl > 262144 * 4) { dead = true; meta.unsupported++; return p; }
        if (p + 16 + incl > total) return p;
        p += 16;
        handleFrame(linktype, p, incl, orig || incl, sec + frac / div);
        if (onPacket) onPacket(lastFlow);
        p += incl;
      }
      return p;
    }
    function readPcapng(p) {
      while (p + 12 <= total) {
        // the Section Header Block decides the byte order for its section
        if (dv.getUint32(p, false) === 0x0a0d0d0a) {
          le = dv.getUint32(p + 8, true) === 0x1a2b3c4d;
          ifaces = [];
        }
        const type = dv.getUint32(p, le);
        const len = dv.getUint32(p + 4, le);
        if (len < 12) { dead = true; return p; }
        if (p + len > total) return p;
        const body = p + 8, bend = p + len - 4;
        if (type === 1) { // IDB
          const lt = dv.getUint16(body, le);
          let res = 1e-6, off = 0;
          let q = body + 8;
          while (q + 4 <= bend) {
            const code = dv.getUint16(q, le), olen = dv.getUint16(q + 2, le);
            if (code === 0) break;
            if (code === 9 && olen >= 1) {
              const v = b[q + 4];
              res = v & 0x80 ? Math.pow(2, -(v & 0x7f)) : Math.pow(10, -v);
            } else if (code === 14 && olen === 8) {
              off = Number(dv.getBigInt64(q + 4, le));
            }
            q += 4 + ((olen + 3) & ~3);
          }
          ifaces.push({ lt, res, off });
          linktypes.add(lt);
        } else if (type === 6 || type === 2) { // EPB / obsolete PB
          const ifid = type === 6 ? dv.getUint32(body, le) : dv.getUint16(body, le);
          const hi = dv.getUint32(body + 4, le), lo = dv.getUint32(body + 8, le);
          const caplen = dv.getUint32(body + 12, le), orig = dv.getUint32(body + 16, le);
          const ifc = ifaces[ifid] || { lt: 1, res: 1e-6, off: 0 };
          const ts = (hi * 4294967296 + lo) * ifc.res + ifc.off;
          const data = body + 20;
          handleFrame(ifc.lt, data, Math.min(caplen, bend - data), orig || caplen, ts);
          if (onPacket) onPacket(lastFlow);
        } else if (type === 3) { // SPB
          const orig = dv.getUint32(body, le);
          const ifc = ifaces[0] || { lt: 1 };
          const data = body + 4;
          handleFrame(ifc.lt, data, Math.min(orig, bend - data), orig, lastTs > -Infinity ? lastTs : 0);
          if (onPacket) onPacket(lastFlow);
        }
        p += len;
      }
      return p;
    }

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
          format = 'pcap';
          le = m0 === 0xd4c3b2a1 || m0 === 0x4d3cb2a1;
          const nano = m0 === 0xa1b23c4d || m0 === 0x4d3cb2a1;
          meta.format = 'pcap' + (nano ? ' (ns)' : '');
          div = nano ? 1e9 : 1e6;
          linktype = dv.getUint32(20, le) & 0x0fffffff;
          linktypes.add(linktype);
          p = 24;
        } else if (m0 === 0x0a0d0d0a) {
          format = meta.format = 'pcapng';
        } else {
          throw new Error('Not a pcap or pcapng file (unrecognised magic number)');
        }
      }
      p = format === 'pcap' ? readPcap(p) : readPcapng(p);
      base += p;
      b = b.slice(p);   // a copy, so the big piece can be freed
    }

    function finish() {
      if (!format) throw new Error('File too small to be a capture');
      if (!dead && format === 'pcap' && b.length >= 16) meta.unsupported++;   // cut off in the middle of a packet
      if (onProgress) onProgress(1, meta.packets);
      meta.linktypes = Array.from(linktypes);
      if (!isFinite(meta.start)) { meta.start = 0; meta.end = 0; }

      const nameObj = {};
      for (const [ip, m] of names) nameObj[ip] = Array.from(m.keys());
      const resolved = Array.from(names).filter(([, m]) => Array.from(m.values()).includes('dns')).map(([ip]) => ip);
      const macObj = {};
      for (const [ip, m] of macs) macObj[ip] = m;
      for (const f of flows) { delete f.peek; delete f.kbuf; delete f.rbuf; delete f.rpcCtx; delete f.hello; delete f.early; delete f.quic; delete f.binUp; delete f.binDown; delete f.isn; delete f.sisn; delete f.server; delete f.up; delete f.down; delete f.user; if (f.beats && f.beats.length < 8) f.beats = null; }
      meta.l2 = Object.fromEntries(Array.from(l2).sort((x, y) => y[1] - x[1]));
      const arpOut = { requests: arp.requests, replies: arp.replies, gratuitous: arp.gratuitous, probes: arp.probes, hosts: arp.bind.size, conflicts: [] };
      for (const [ip, m] of arp.bind) {
        if (m.size > 1) arpOut.conflicts.push({ ip, macs: Array.from(m.values()).sort((x, y) => x.first - y.first) });
      }

      return {
        meta, flows, names: nameObj, resolved, macs: macObj, arp: arpOut,
        pk: { flow: pkFlow.slice(0, n), ts: pkTs.slice(0, n), len: pkLen.slice(0, n), dir: pkDir.slice(0, n), cnt: pkCnt && pkCnt.slice(0, n) },
      };
    }

    return { push, finish };
  }

  function parse(buffer, onProgress) {
    const p = createParser({ size: buffer.byteLength, onProgress });
    p.push(new Uint8Array(buffer));
    return p.finish();
  }

  const api = { parse, createParser, isServicePort };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowParser = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
