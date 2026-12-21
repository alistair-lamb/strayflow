const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { spawnSync } = require('child_process');
const C = require('../src/carve.js');
const T = require('../src/triage.js');
const { createParser } = require('../src/parser.js');

// options
assert.strictEqual(C.minScore('medium'), 40);
assert.strictEqual(C.minScore(undefined), 40);
assert.strictEqual(C.minScore('high'), 60);
assert.strictEqual(C.minScore('25'), 25);
for (const bad of ['0', '101', 'low', 'x']) assert.throws(() => C.minScore(bad), /min-score/);
assert.deepStrictEqual(['5m', '90s', '1h', '30', '2.5min'].map(C.duration), [300, 90, 3600, 30, 150]);
assert.throws(() => C.duration('soon'), /window/);
// the manifest is opened in spreadsheets, and names come from the capture
assert.strictEqual(C.csvRow(['=HYPERLINK("x")', 'a,b', '+1', 'plain']), '"\'=HYPERLINK(""x"")","a,b",\'+1,plain\n');

// parse a capture the way carve does: every packet's session, in file order
function read(bytes) {
  const of = [];
  const p = createParser({ bin: 3600, onPacket: (f) => of.push(f) });
  p.push(new Uint8Array(bytes));
  const r = p.finish();
  const flows = T.label(r.flows);
  return { r, flows, of, marks: T.analyze(flows, { names: r.names, dnsSeen: r.meta.dnsSeen }) };
}
function carve(bytes, keep, opts) {
  const parts = [];
  const w = C.createWriter(keep, (b) => parts.push(Buffer.from(b)), opts);
  for (let i = 0; i < bytes.length; i += 4096) w.push(new Uint8Array(bytes.subarray(i, i + 4096)));   // small pieces: records span them
  const stats = w.finish();
  return { out: Buffer.concat(parts), stats };
}
const demo = fs.readFileSync(path.join(__dirname, '../demo/demo.pcap'));
const ng = fs.readFileSync(path.join(__dirname, 'demo.pcapng'));

// keeping everything gives back the same file
assert(carve(demo, () => true).out.equals(demo), 'pcap in, same pcap out');
const none = carve(demo, () => false);
assert.strictEqual(none.out.length, 24, 'nothing kept is still a valid capture');
assert.deepStrictEqual([none.stats.packets, none.stats.kept], [7460, 0]);

// choosing: the demo's beacon is flagged; context and dragnet come with it
const d = read(demo);
assert.strictEqual(d.of.length, 7460);
const plain = C.choose(d.flows, d.marks, d.r.names, { min: 40, window: 300, dragnet: false });
const flagged = d.flows.filter((f, i) => plain.reason[i] === C.FLAGGED);
assert(flagged.length >= 10 && flagged.every((f) => f.s === '203.0.113.66'), 'the beacon, every session of it');
assert(!plain.reason.some((x) => x === C.HOST || x === C.DESTINATION), 'no dragnet asked for');
const net = C.choose(d.flows, d.marks, d.r.names, { min: 40, window: 300, dragnet: true });
const host = d.flows.map((f, i) => i).filter((i) => net.reason[i] === C.HOST);
assert(host.length > 0 && host.every((i) => d.flows[i].c === '192.168.1.23' || d.flows[i].s === '192.168.1.23'), 'the flagged host\'s own traffic');
for (const i of host) {
  assert(net.windows.get(i).length && net.by[i] >= 0 && net.reason[net.by[i]] === C.FLAGGED);
  const f = d.flows[i];
  assert(net.windows.get(i).some(([a, z]) => f.first <= z && f.last >= a), 'within the window of a flagged session');
}
const wide = C.choose(d.flows, d.marks, d.r.names, { min: 40, window: 3600 * 24, dragnet: true });
assert(wide.reason.filter((x) => x === C.HOST).length >= host.length, 'a wider window keeps at least as much');
const high = C.choose(d.flows, d.marks, d.r.names, { min: 100, window: 300, dragnet: true });
assert(high.reason.filter((x) => x === C.FLAGGED).length <= flagged.length);
const nothing = C.choose(d.flows, d.marks, d.r.names, { min: 101, window: 300, dragnet: true });
assert(!nothing.reason.some(Boolean));

// write what was chosen, read it back: same packets as the original, and the beacon scores the same
const keepOf = (pick, of) => (i, ts) => { const f = of[i]; if (f < 0 || !pick.reason[f]) return false; return pick.reason[f] !== C.HOST || pick.windows.get(f).some(([a, z]) => ts >= a && ts <= z); };
const cut = carve(demo, keepOf(net, d.of));
const back = read(cut.out);
assert.strictEqual(back.of.length, cut.stats.kept);
for (const k of net.flagged) assert.strictEqual(back.marks.get(k).score, d.marks.get(k).score, k);

// pcapng in: a pcap out with the same packets and times, to the nanosecond the input had
const n = read(ng);
const pickNg = C.choose(n.flows, n.marks, n.r.names, { min: 40, window: 300, dragnet: true });
const cutNg = carve(ng, keepOf(pickNg, n.of));
assert.strictEqual(cutNg.stats.format, 'pcap (from pcapng)');
const backNg = read(cutNg.out);
assert.strictEqual(backNg.r.meta.format.slice(0, 4), 'pcap');
const times = (r) => Array.from(r.flows, (f) => f.first.toFixed(6) + f.c + f.s).sort().join();
assert.strictEqual(times(backNg.r), times(back.r), 'the pcapng demo carves to the same sessions as the pcap one');

// pcapng whose interfaces have different link types stays pcapng: Ethernet on one, the same packets as raw IP on another
function mixedNg() {
  const blocks = [];
  const block = (type, body) => { const pad = (4 - body.length % 4) % 4, len = 12 + body.length + pad, b = Buffer.alloc(len); b.writeUInt32LE(type, 0); b.writeUInt32LE(len, 4); body.copy(b, 8); b.writeUInt32LE(len, len - 4); blocks.push(b); };
  const shb = Buffer.alloc(16); shb.writeUInt32LE(0x1a2b3c4d, 0); shb.writeUInt16LE(1, 4); shb.writeBigInt64LE(-1n, 8);
  block(0x0a0d0d0a, shb);
  for (const lt of [1, 101]) { const idb = Buffer.alloc(8); idb.writeUInt16LE(lt, 0); block(1, idb); }
  let p = 24, k = 0;
  while (p + 16 <= demo.length) {
    const sec = demo.readUInt32LE(p), us = demo.readUInt32LE(p + 4), incl = demo.readUInt32LE(p + 8), orig = demo.readUInt32LE(p + 12);
    let data = demo.subarray(p + 16, p + 16 + incl), ifc = 0;
    if (k++ % 2 && data.readUInt16BE(12) === 0x0800) { data = data.subarray(14); ifc = 1; }
    const t = BigInt(sec) * 1000000n + BigInt(us), epb = Buffer.alloc(20);
    epb.writeUInt32LE(ifc, 0); epb.writeUInt32LE(Number(t >> 32n), 4); epb.writeUInt32LE(Number(t & 0xffffffffn), 8); epb.writeUInt32LE(data.length, 12); epb.writeUInt32LE(orig - (incl - data.length), 16);
    block(6, Buffer.concat([epb, data]));
    p += 16 + incl;
  }
  block(5, Buffer.alloc(12));   // interface statistics, which a carved file mustn't repeat
  return Buffer.concat(blocks);
}
const mx = mixedNg(), m = read(mx);
assert.deepStrictEqual(m.r.meta.linktypes.sort((a, b) => a - b), [1, 101]);
const pickMx = C.choose(m.flows, m.marks, m.r.names, { min: 40, window: 300, dragnet: false });
const cutMx = carve(mx, keepOf(pickMx, m.of), { mixed: true });
assert.strictEqual(cutMx.stats.format, 'pcapng');
const backMx = read(cutMx.out);
assert.deepStrictEqual(backMx.r.meta.linktypes.sort((a, b) => a - b), [1, 101]);
assert.strictEqual(backMx.of.length, cutMx.stats.kept);
assert(!cutMx.out.includes(Buffer.from([5, 0, 0, 0, 24, 0, 0, 0])), 'no statistics block');
for (const k of pickMx.flagged) assert.strictEqual(backMx.marks.get(k).score, m.marks.get(k).score, k);

// the command line, end to end
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'strayflow-carve-'));
const run = (args) => spawnSync(process.execPath, [path.join(__dirname, '../tools/strayflow.mjs'), 'carve', ...args], { encoding: 'utf8' });
try {
  const out = path.join(dir, 'c.pcap'), csv = path.join(dir, 'c.csv');
  const a = run([path.join(__dirname, '../demo/demo.pcap'), '-o', out, '--manifest', csv]);
  assert.strictEqual(a.status, 0, a.stderr);
  assert.match(a.stdout, /sessions +\d+ of 269 kept: \d+ flagged \(in 1 conversation\), \d+ context, \d+ dragnet/);
  assert.match(a.stdout, /the flagged conversation scores the same read back/);
  const rows = fs.readFileSync(csv, 'utf8').trim().split('\n');
  assert.match(rows[0], /^session,reason,pulled_in_by,client,/);
  assert.match(rows[1], /,flagged,,192\.168\.1\.23,\d+,203\.0\.113\.66,8443,tcp,8443\/tcp,/);
  assert(rows.some((r) => /,dragnet-host,session \d+: 192\.168\.1\.23 -> 203\.0\.113\.66 8443\/tcp,/.test(r)));
  assert.strictEqual(read(fs.readFileSync(out)).of.length, Number(a.stdout.match(/packets +([\d,]+)/)[1].replace(/,/g, '')));
  const b = run([path.join(__dirname, 'demo.pcapng'), '-o', out, '--no-dragnet', '--min-score', 'high']);
  assert.strictEqual(b.status, 0, b.stderr);
  assert.match(b.stdout, /\(pcapng\) into .* \(pcap \(from pcapng\)\)/);
  assert(!/dragnet \(/.test(b.stdout));
  for (const [args, why] of [[['-', '-o', out], /standard input/], [[path.join(__dirname, '../demo/demo.pcap')], /needs -o/], [[path.join(__dirname, '../demo/demo.pcap'), '-o', out, '-s', 'low'], /min-score/],
    [[path.join(__dirname, '../demo/demo.pcap'), '-o', out, '-w', 'later'], /window/], [[path.join(__dirname, '../demo/demo.pcap'), '-o', path.join(__dirname, '../demo/demo.pcap')], /overwrite/]]) {
    const e = run(args);
    assert.strictEqual(e.status, 1, args.join(' ')); assert.match(e.stderr, why);
  }
  assert.match(run(['--help']).stdout, /Usage: strayflow carve/);
} finally { fs.rmSync(dir, { recursive: true, force: true }); }
console.log('all carve tests passed');
