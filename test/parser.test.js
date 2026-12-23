const fs = require('fs');
const P = require('../src/parser.js');
const assert = require('assert');
function load(p){ const b = fs.readFileSync(p); return P.parse(b.buffer.slice(b.byteOffset, b.byteOffset+b.length)); }
const a = load(__dirname + '/../demo/demo.pcap');
const b = load(__dirname + '/demo.pcapng');
for (const [label, r] of [['pcap', a], ['pcapng', b]]) {
  console.log(label, r.meta.format, 'packets', r.meta.packets, 'parsed', r.meta.parsed, 'unsupported', r.meta.unsupported, 'flows', r.flows.length, 'dur', (r.meta.end - r.meta.start).toFixed(1), 'sorted', r.meta.sorted);
}
assert.strictEqual(a.meta.packets, b.meta.packets);
assert.strictEqual(a.flows.length, b.flows.length);
assert.strictEqual(a.meta.unsupported, 0);
assert(Math.abs(a.meta.start - b.meta.start) < 1e-5, 'timestamps agree');
console.log('names sample', Object.entries(a.names).slice(0, 4));
assert.deepStrictEqual(a.names['198.51.100.21'][0], 'rr4---sn-a5mekn7s.googlevideo.com');
const beacon = a.flows.filter(f => f.s === '203.0.113.66');
console.log('beacon sessions', beacon.length, 'client', beacon[0].c, beacon[0].sp, 'sni', beacon[0].sni);
assert(beacon.length > 15 && beacon.every(f => f.c === '192.168.1.23' && f.sp === 8443 && !f.sni));
assert(!a.names['203.0.113.66'], 'no DNS for the C2');
const gh = a.flows.find(f => f.sni === 'github.com'); assert(gh && gh.alpn === 'h2,http/1.1');
const wu = a.flows.find(f => f.http && f.http[0].host === 'download.windowsupdate.com'); assert(wu && wu.bs > 14e6);
const dnsf = a.flows.filter(f => f.dns && f.sp === 53); assert(dnsf.length > 10 && dnsf.every(f => f.dns[0].done && f.dns[0].answers.length));
const ntp = a.flows.find(f => f.sp === 123); console.log('ntp', ntp.c, '->', ntp.s);
const ssdp = a.flows.find(f => f.s === '239.255.255.250'); assert(ssdp && ssdp.c === '192.168.1.49');
console.log('macs', Object.keys(a.macs).length, a.macs['192.168.1.23']);
console.log('total MB', (a.meta.bytes/1e6).toFixed(1));
// Zoom's media, by its own headers (layout: Michel et al., IMC 2022); the port alone proves nothing
const zoomFlow = (edit, sport = 50000, dport = 8801) => {
  const p = new Uint8Array(60);
  p[0] = 5; p[7] = dport === 8801 ? 0 : 4; p[8] = 15; p[8 + 19] = 0x80;   // to or from the server, audio, RTP version 2
  if (edit) edit(p);
  const f = new Uint8Array(24 + 16 + 42 + 60), v = new DataView(f.buffer);
  v.setUint32(0, 0xa1b2c3d4, true); v.setUint16(4, 2, true); v.setUint16(6, 4, true); v.setUint32(16, 65535, true); v.setUint32(20, 1, true);
  v.setUint32(24, 1, true); v.setUint32(32, 102, true); v.setUint32(36, 102, true);
  const e = 40; v.setUint16(e + 12, 0x0800); f[e + 14] = 0x45; v.setUint16(e + 16, 88); f[e + 22] = 64; f[e + 23] = 17;
  f.set(dport === 8801 ? [192, 168, 1, 40, 203, 0, 113, 81] : [203, 0, 113, 81, 192, 168, 1, 40], e + 26);
  v.setUint16(e + 34, sport); v.setUint16(e + 36, dport); v.setUint16(e + 38, 68); f.set(p, e + 42);
  return P.parse(f.buffer).flows[0];
};
assert.strictEqual(zoomFlow().zoom, true, 'Zoom audio');
assert.strictEqual(zoomFlow((p) => { p[8] = 16; p[8 + 20] = 2; p[8 + 24] = 0x90; }).zoom, true, 'Zoom video');
assert.strictEqual(zoomFlow(null, 8801, 50000).zoom, true, 'and from the server');
assert.strictEqual(zoomFlow((p) => p.fill(0)).zoom, false, 'zeros on Zoom\'s port');
assert.strictEqual(zoomFlow((p) => { p[27] = 0; }).zoom, false, 'no RTP inside');
assert.strictEqual(zoomFlow((p) => { p[7] = 4; }).zoom, false, 'the wrong direction');
assert.strictEqual(zoomFlow(null, 50000, 9999).zoom, false, 'another port');
// IP literals in Host headers must not become names
for (const [ip, ns] of Object.entries(a.names)) for (const n of ns) assert(!/^[\d.]+$/.test(n), 'ip literal learned as name: ' + n);
// layer 2 + ARP
console.log('l2', a.meta.l2, 'arp', a.arp.requests, a.arp.replies, 'conflicts', a.arp.conflicts.map(c => c.ip + ' ' + c.macs.map(m => m.mac).join(',')));
assert(a.meta.l2.ARP > 50 && a.meta.l2.LLDP > 10 && a.meta.l2['LLC / 802.3'] > 10);
assert(a.arp.conflicts.length === 1 && a.arp.conflicts[0].ip === '192.168.1.1' && a.arp.conflicts[0].macs.length === 2);
const nb = a.flows.find(f => f.s === '192.168.1.255'); assert(nb && nb.mcast && nb.l2);
assert(!a.flows.find(f => f.sni === 'github.com').mcast);
console.log('all parser tests passed');
