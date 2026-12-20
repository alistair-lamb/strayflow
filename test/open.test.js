const fs = require('fs');
const zlib = require('zlib');
const assert = require('assert');
const P = require('../src/parser.js');
const S = require('../src/session.js');
const T = require('../src/triage.js');
const { open } = require('../src/open.js');

const demo = fs.readFileSync(__dirname + '/../demo/demo.pcap');
const whole = P.parse(demo.buffer.slice(demo.byteOffset, demo.byteOffset + demo.length));
const same = (a, b, why) => {
  assert.deepStrictEqual(JSON.parse(JSON.stringify([a.meta, a.flows, a.names, a.macs, a.arp, a.resolved])), JSON.parse(JSON.stringify([b.meta, b.flows, b.names, b.macs, b.arp, b.resolved])), why);
  for (const k of ['flow', 'ts', 'len', 'dir']) assert.deepStrictEqual(a.pk[k], b.pk[k], why + ': ' + k);
};
const feed = (bytes, step, opts) => { const p = P.createParser(opts); for (let i = 0; i < bytes.length; i += step) p.push(new Uint8Array(bytes.subarray(i, i + step))); return p.finish(); };
const sum = (a) => a.reduce((s, x) => s + x, 0);

// a capture read in pieces is the same capture
same(feed(demo, 1000), whole, 'pieces of 1000');
same(feed(fs.readFileSync(__dirname + '/demo.pcapng'), 777), P.parse(Uint8Array.from(fs.readFileSync(__dirname + '/demo.pcapng')).buffer), 'pcapng in pieces');
assert.strictEqual(feed(demo.subarray(0, demo.length - 5), 5000).meta.unsupported, 1, 'cut off in the last packet');
assert.throws(() => feed(Buffer.from('hello, this is not a capture at all'), 10), /Not a pcap/);
assert.throws(() => feed(Buffer.alloc(3), 3), /too small/);

// merging packets into steps keeps every total
const binned = feed(demo, 65536, { bin: 5 });
assert(binned.pk.ts.length < whole.pk.ts.length / 2);
assert.strictEqual(sum(binned.pk.len), sum(whole.pk.len));
assert.strictEqual(sum(binned.pk.cnt), whole.pk.ts.length);

(async () => {
  const file = (data, name) => new File([data], name);
  same(await open([file(demo, 'a.pcap')]), whole, 'opened');
  same(await open([file(zlib.gzipSync(demo), 'whatever.bin')]), whole, 'gzipped, and the name does not matter');

  // session files
  const text = Array.from(S.write(binned, 'demo.pcap')).join('\n') + '\n';
  const back = await open([file(zlib.gzipSync(text), 'x.strayflow.gz')]);
  same(back, binned, 'session file');
  assert.deepStrictEqual([back.name, back.pk.cnt], ['demo.pcap', binned.pk.cnt]);
  await assert.rejects(open([file(text.slice(0, -2000), 'x')]), /cut short|JSON/);
  assert(text.startsWith('{"strayflow":"session"'), 'new files say strayflow');
  // session files saved before the rename start with {"flowloom":"session", and still open
  const old = text.replace('{"strayflow":"session"', '{"flowloom":"session"');
  same(await open([file(zlib.gzipSync(old), 'x.flowloom.gz')]), binned, 'old session file, gzipped');
  same(await open([file(old, 'x.flowloom.gz')]), binned, 'old session file');
  assert.throws(() => S.read(new TextEncoder().encode(text.replace('{"strayflow":"session"', '{"something":"session"'))), /Not a strayflow session/);
  await assert.rejects(open([file(text.split('\n').slice(0, 40).join('\n'), 'x')]), /cut short/);

  // a session file from a stranger: whatever it holds, the types come out right
  const evil = '<img src=x onerror=alert(1)>';
  const poison = (v) => (Array.isArray(v) ? v.concat(evil) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, poison(x)])) : evil);
  const bad = text.split('\n').map((l, i) => { if (!l) return l; const o = JSON.parse(l); return i > 269 ? l : JSON.stringify(i ? poison(o) : { ...o, meta: poison(o.meta), arp: poison({ requests: 1, conflicts: [{ ip: 'x', macs: [{ mac: 'm', n: 1 }] }] }) }); }).join('\n');
  const got = await open([file(bad, 'x')]);
  const f0 = got.flows.find((f) => f.s);
  for (const k of ['proto', 'cp', 'sp', 'first', 'last', 'pc', 'ps', 'bc', 'bs']) assert(got.flows.every((f) => typeof f[k] === 'number' && !Number.isNaN(f[k])), k);
  assert.deepStrictEqual([f0.ja4, f0.tls, f0.opens, typeof got.meta.packets, typeof got.arp.requests], [null, null, null, 'number', 'number']);
  await assert.rejects(open([file(text.replace(/"packets":\d+,"meta"/, '"packets":9e15,"meta"'), 'x')]), /damaged/);

  // Zeek logs, tab-separated
  const tsv = (path, fields, rows) => ['#separator \\x09', '#set_separator\t,', '#empty_field\t(empty)', '#unset_field\t-', '#path\t' + path, '#fields\t' + fields.join('\t'), '#types\t' + fields.map(() => 'string').join('\t'),
    ...rows.map((r) => r.join('\t')), '#close\t2026-12-16-00-00-00'].join('\n') + '\n';
  const CONN = ['ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes', 'conn_state', 'history', 'orig_pkts', 'orig_ip_bytes', 'resp_pkts', 'resp_ip_bytes'];
  const conn = tsv('conn', CONN, [
    ...Array.from({ length: 12 }, (_, i) => [1000 + i * 60, 'B' + i, '10.0.0.5', 50000 + i, '203.0.113.9', 443, 'tcp', 'ssl', '0.5', 400, 900, 'SF', 'ShADadFf', 6, 712, 5, 1168]),
    [1005, 'H1', '10.0.0.5', 40000, '203.0.113.7', 80, 'tcp', 'http', '100.0', 1000, 5001, 'SF', 'ShADadFf', 10, 1520, 9, 5501],
    [1001, 'D1', '10.0.0.5', 40001, '10.0.0.1', 53, 'udp', 'dns', '0.01', 30, 60, 'SF', 'Dd', 1, 58, 1, 88],
    [1002, 'N1', '10.0.0.5', 40002, '203.0.113.8', 443, 'tcp', 'http', '0.2', 90, 60, 'SF', 'ShADadFf', 4, 300, 3, 200],
    [1003, 'I1', '10.0.0.5', 8, '203.0.113.1', 0, 'icmp', '-', '-', '-', '-', 'OTH', '-', 1, 84, 0, 0],
  ]);
  const ssl = tsv('ssl', ['ts', 'uid', 'version', 'cipher', 'server_name', 'resumed', 'next_protocol', 'cert_chain_fps'], Array.from({ length: 12 }, (_, i) => [1000 + i * 60, 'B' + i, 'TLSv12', 'X', '-', 'F', '-', 'abc,def']));
  const x509 = tsv('x509', ['ts', 'fingerprint', 'certificate.subject', 'certificate.issuer', 'certificate.not_valid_before', 'certificate.not_valid_after', 'san.dns'], [[1000, 'abc', 'CN=RAT\\x2c Inc', 'CN=RAT\\x2c Inc', 0, 900000000, '(empty)']]);
  const dns = tsv('dns', ['ts', 'uid', 'query', 'qtype_name', 'rcode_name', 'answers'], [[1001, 'D1', 'Shop.Example', 'A', 'NOERROR', 'cdn.example,203.0.113.7']]);
  const http = tsv('http', ['ts', 'uid', 'method', 'host', 'uri', 'user_agent'], [[1006, 'H1', 'GET', 'shop.example', '/', 'curl']]);
  const z = await open([file(http, 'http.log'), file(zlib.gzipSync(ssl), 'ssl.log.gz'), file(x509, 'x509.log'), file(conn, 'conn.log'), file(dns, 'dns.log')]);
  assert.deepStrictEqual([z.flows.length, z.name, z.names['203.0.113.7'], z.resolved], [16, 'conn.log and 4 more', ['shop.example'], ['203.0.113.7']]);
  const verdicts = T.analyze(T.label(z.flows), { names: z.names, dnsSeen: z.meta.dnsSeen, dynDns: new Set() });
  const tags = (k) => verdicts.get('10.0.0.5|' + k).tags.map((t) => t.id);
  assert.deepStrictEqual(tags('203.0.113.9|443/tcp'), ['periodic', 'no-dns', 'self-signed', 'no-sni', 'same-size']);
  assert.deepStrictEqual(tags('203.0.113.7|80/tcp'), ['http']);
  assert.deepStrictEqual(tags('203.0.113.8|443/tcp'), ['no-dns', 'plain-443']);
  assert.strictEqual(z.flows[0].cert.subject, 'CN=RAT, Inc');
  assert.strictEqual(sum(z.pk.len), sum(z.flows.map((f) => f.bc + f.bs)), 'spreading loses nothing');
  assert.strictEqual(sum(z.pk.cnt), z.meta.packets);

  // ... and as JSON lines, with ISO dates
  const json = JSON.stringify({ ts: '2026-12-16T10:00:00.5Z', uid: 'a', 'id.orig_h': '10.0.0.5', 'id.orig_p': 5, 'id.resp_h': '203.0.113.9', 'id.resp_p': 22, proto: 'tcp', conn_state: 'S0', history: 'S', orig_pkts: 1, resp_pkts: 0 }) + '\n';
  const j = await open([file(json, 'conn.json')]);
  assert.deepStrictEqual([j.flows[0].first, j.flows[0].synack, j.flows[0].start], [Date.UTC(2026, 11, 16, 10) / 1000 + 0.5, false, true]);
  // bigger than one 8 MB slice, plain and gzipped: packets that straddle a slice boundary still parse
  const big = Buffer.concat([demo, ...Array.from({ length: Math.ceil(18e6 / (demo.length - 24)) }, () => demo.subarray(24))]);
  const bigWhole = P.parse(big.buffer.slice(big.byteOffset, big.byteOffset + big.length));
  for (const bytes of [big, zlib.gzipSync(big)]) {
    const r = await open([file(bytes, 'big.pcap')]);
    assert.deepStrictEqual([r.meta.packets, r.flows.length], [bigWhole.meta.packets, bigWhole.flows.length], 'read across slices');
  }
  await assert.rejects(open([file(dns, 'dns.log')]), /conn\.log/);
  await assert.rejects(open([file('just some text', 'notes')]), /Not a capture/);
  console.log('all opening tests passed');
})().catch((e) => { console.error(e); process.exit(1); });
