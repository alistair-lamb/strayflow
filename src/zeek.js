/* strayflow Zeek — turns Zeek logs into the same shape as a parsed capture.
 * conn.log is enough. dns.log, ssl.log, http.log and x509.log add names, TLS details, requests and certificates.
 * Reads the classic tab-separated format and JSON lines.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const PROTO = { tcp: 6, udp: 17, icmp: 1 };
  const VERSION = { SSLv3: 0x0300, TLSv10: 0x0301, TLSv11: 0x0302, TLSv12: 0x0303, TLSv13: 0x0304 };
  const SLICES = 400;   // how finely a long session is spread over the timeline

  function kindOf(has) {
    if (has('conn_state') || (has('orig_bytes') && has('proto'))) return 'conn';
    if (has('certificate.subject')) return 'x509';
    if (has('query') && has('qtype_name')) return 'dns';
    if (has('server_name') || has('cipher')) return 'ssl';
    if (has('method') && has('uri')) return 'http';
    return null;
  }
  const plain = (s) => (s.includes('\\x') ? s.replace(/\\x([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))) : s);

  // Feed it the lines of one log. row(kind, get) is called for each record of a kind that is useful here;
  // get(field) gives a string, a number, an array, or undefined when unset.
  function logReader(row) {
    let sep = '\t', inner = ',', unset = '-', empty = '(empty)', at = null, kind = null;
    return (line) => {
      if (!line) return;
      if (line[0] === '#') {
        const sp = line.indexOf(' ');
        if (line.startsWith('#separator')) { sep = plain(line.slice(sp + 1)); return; }
        const p = line.split(sep);
        if (p[0] === '#set_separator') inner = p[1];
        else if (p[0] === '#unset_field') unset = p[1];
        else if (p[0] === '#empty_field') empty = p[1];
        else if (p[0] === '#fields') { at = new Map(p.slice(1).map((f, i) => [f, i])); kind = kindOf((f) => at.has(f)); }
        return;
      }
      if (line[0] === '{') {
        const o = JSON.parse(line);
        const k = kindOf((f) => f in o);
        if (k) row(k, (f) => (o[f] === null ? undefined : o[f]));
        return;
      }
      if (!at) throw new Error('This log has no #fields line');
      if (!kind) return;
      const v = line.split(sep);
      row(kind, (f) => {
        const s = v[at.get(f)];
        if (s === undefined || s === unset) return undefined;
        return s === empty ? '' : plain(s);
      }, inner);
    };
  }
  const list = (v, inner) => (v === undefined || v === '' ? [] : Array.isArray(v) ? v : String(v).split(inner || ','));
  const time = (v) => (typeof v === 'number' ? v : /^\d+(\.\d+)?$/.test(v) ? +v : Date.parse(v) / 1000);
  const num = (v) => (v === undefined || v === '' ? 0 : +v || 0);
  const ja4Of = (v) => (/^\w{1,12}_[0-9a-f]{12}_[0-9a-f]{12}$/i.test(v) ? v : null);
  const bool = (v) => v === true || v === 'T';

  function createReader() {
    const flows = [], byUid = new Map(), names = new Map(), macs = {}, resolved = new Set(), certs = new Map();
    const later = { ssl: [], http: [], dns: [] };   // may come before the conn.log line they belong to
    const meta = { format: 'Zeek logs', packets: 0, parsed: 0, unsupported: 0, truncated: 0, bytes: 0, start: Infinity, end: -Infinity, sorted: false, dnsSeen: false, linktypes: [], l2: {}, estimated: true };
    const kinds = new Set();

    function learn(ip, name, dns) {
      if (!ip || !name || name === ip || /^[\d.]+$/.test(name)) return;
      let s = names.get(ip);
      if (!s) { s = new Set(); names.set(ip, s); }
      s.add(String(name).toLowerCase());
      if (dns) resolved.add(ip);
    }
    function row(kind, get, inner) {
      kinds.add(kind);
      if (kind === 'conn') {
        const ts = time(get('ts')), c = get('id.orig_h'), s = get('id.resp_h');
        if (!(ts > 0) || !c || !s) { meta.unsupported++; return; }
        const name = get('proto');
        const proto = name === 'icmp' && s.includes(':') ? 58 : PROTO[name] || num(get('ip_proto'));
        const ports = proto === 6 || proto === 17;
        const state = get('conn_state') || '', hist = get('history') || '', service = String(get('service') || '');
        const f = {
          id: flows.length, proto, c, cp: ports ? num(get('id.orig_p')) : 0, s, sp: ports ? num(get('id.resp_p')) : 0,
          first: ts, last: ts + num(get('duration')),
          pc: num(get('orig_pkts')), ps: num(get('resp_pkts')),
          bc: num(get('orig_ip_bytes')) || num(get('orig_bytes')), bs: num(get('resp_ip_bytes')) || num(get('resp_bytes')),
          syn: /S/.test(hist), synack: /h/.test(hist), fin: /F/i.test(hist), rst: /R/i.test(hist) || state === 'REJ',
          sni: null, alpn: null, tls: null, ja4: ja4Of(get('ja4')), tlsv: null, cert: null, http: null, dns: null, icmp: null, l2: false, mcast: false, beats: null, opens: null,
          start: proto === 6 ? /S/.test(hist) : !(proto === 17 && ports && num(get('id.resp_p')) === 443 && !/quic/.test(service)),
        };
        // Zeek names the service when it recognises it. Only a session seen from its start, with data from the client, can be judged
        if (proto === 6 && f.start && /D/.test(hist)) f.opens = /ssl|tls/.test(service) ? 'tls' : service ? 'other' : null;
        if (get('orig_l2_addr')) macs[c] = get('orig_l2_addr');
        flows.push(f);
        byUid.set(get('uid'), f);
        meta.packets += f.pc + f.ps; meta.bytes += f.bc + f.bs; meta.parsed += f.pc + f.ps;
        if (f.first < meta.start) meta.start = f.first;
        if (f.last > meta.end) meta.end = f.last;
      } else if (kind === 'x509') {
        const id = get('fingerprint') || get('id');
        const subject = get('certificate.subject') || '', issuer = get('certificate.issuer') || '';
        if (id) certs.set(id, { subject, issuer, self: !!subject && subject === issuer, from: time(get('certificate.not_valid_before') || 0), to: time(get('certificate.not_valid_after') || 0), names: list(get('san.dns'), inner).slice(0, 50).map(String), sha256: /^[0-9a-f]{64}$/i.test(get('fingerprint')) ? get('fingerprint') : '', sha1: /^[0-9a-f]{40}$/i.test(get('fingerprint')) ? get('fingerprint').toLowerCase() : '' });
      } else if (kind === 'dns') {
        meta.dnsSeen = true;
        later.dns.push([get('uid'), { t: time(get('ts')), qname: get('query') || '', qtype: get('qtype_name') || '', answers: list(get('answers'), inner).map(String), rcode: { NOERROR: 0, NXDOMAIN: 3 }[get('rcode_name')] === undefined ? -1 : { NOERROR: 0, NXDOMAIN: 3 }[get('rcode_name')], done: get('rcode_name') !== undefined }]);
      } else if (kind === 'ssl') {
        const chain = list(get('cert_chain_fps') || get('cert_chain_fuids'), inner);
        later.ssl.push([get('uid'), { sni: get('server_name') || null, version: VERSION[get('version')] || null, alpn: get('next_protocol') || null, ja4: ja4Of(get('ja4')), cert: chain[0] || null, subject: get('subject'), issuer: get('issuer'), self: /self.signed certificate$/.test(get('validation_status') || ''), resumed: bool(get('resumed')) }]);
      } else if (kind === 'http') {
        later.http.push([get('uid'), { t: time(get('ts')), method: get('method') || '', host: get('host') || '', uri: get('uri') || '', ua: get('user_agent') || '' }]);
      }
    }

    function finish() {
      if (!flows.length) throw new Error(kinds.size ? 'Add the conn.log too; the other Zeek logs only fill in details' : 'No Zeek records found');
      for (const [uid, q] of later.dns) {
        for (const a of q.answers) if (/^[\d.]+$|:/.test(a)) learn(a, q.qname, true);
        const f = byUid.get(uid);
        if (f && (f.dns || (f.dns = [])).length < 500) f.dns.push(q);
      }
      for (const [uid, t] of later.ssl) {
        const f = byUid.get(uid);
        if (!f) continue;
        f.tls = 'full';
        f.opens = f.opens && 'tls';
        f.sni = t.sni && t.sni.toLowerCase(); f.alpn = t.alpn; f.tlsv = t.version; f.ja4 = t.ja4 || f.ja4;
        f.cert = certs.get(t.cert) || (t.subject && t.issuer ? { subject: t.subject, issuer: t.issuer, self: t.subject === t.issuer, from: null, to: null, names: [], sha256: '', sha1: '' } : null);
        if (f.sni) learn(f.s, f.sni);
      }
      for (const [uid, h] of later.http) {
        const f = byUid.get(uid);
        if (!f) continue;
        if ((f.http || (f.http = [])).length < 50) f.http.push(h);
        learn(f.s, h.host.replace(/:\d+$/, ''));
      }
      // the logs have totals per session, so spread those evenly over its life
      const step = Math.max((meta.end - meta.start) / SLICES, 0.001);
      const parts = (f) => Math.max(1, Math.ceil((f.last - f.first) / step));
      const n = flows.reduce((s, f) => s + parts(f) * 2, 0);
      const pk = { flow: new Int32Array(n), ts: new Float64Array(n), len: new Uint32Array(n), dir: new Uint8Array(n), cnt: new Uint32Array(n) };
      let i = 0;
      for (const f of flows) {
        const k = parts(f);
        for (let j = 0; j < k; j++) for (const [d, b, p] of [[0, f.bc, f.pc], [1, f.bs, f.ps]]) {
          pk.flow[i] = f.id; pk.dir[i] = d;
          pk.ts[i] = f.first + (k === 1 ? 0 : (f.last - f.first) * j / (k - 1));
          pk.len[i] = Math.floor(b * (j + 1) / k) - Math.floor(b * j / k);
          pk.cnt[i++] = Math.floor(p * (j + 1) / k) - Math.floor(p * j / k);
        }
      }
      return {
        meta, flows, names: Object.fromEntries(Array.from(names, ([ip, s]) => [ip, Array.from(s)])), resolved: Array.from(resolved), macs,
        arp: { requests: 0, replies: 0, gratuitous: 0, probes: 0, hosts: 0, conflicts: [] }, pk,
      };
    }
    return { reader: () => logReader(row), finish };
  }

  const api = { createReader };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowZeek = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
