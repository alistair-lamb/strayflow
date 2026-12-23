const assert = require('assert');
const G = require('../src/hostgraph.js');

const conv = (c, s, svc, bc, bs, first, score) => ({ c, s, svc, bc, bs, first, score, key: c + '|' + s + '|' + svc });
const scoreOf = (c) => c.score;
const convs = [
  conv('10.0.0.5', '203.0.113.66', '8443/tcp', 20000, 10000, 100, 65),
  conv('10.0.0.5', '198.51.100.1', '443/tcp', 5e8, 1e9, 50, 0),   // one big download
  conv('10.0.0.5', '198.51.100.1', '80/tcp', 100, 100, 40, 10),
  conv('10.0.0.9', '10.0.0.5', '445/tcp', 3000, 3000, 10, 45),    // someone reaching in
  conv('10.0.0.9', '198.51.100.1', '443/tcp', 100, 100, 5, 0),    // not about 10.0.0.5
];
const n = G.neighbours(convs, '10.0.0.5', scoreOf);
assert.deepStrictEqual(n.map((x) => x.key), ['203.0.113.66', '10.0.0.9', '198.51.100.1'], 'worst first');
const web = n[2];
assert.deepStrictEqual([web.convs.length, web.score, web.svcs], [2, 10, ['80/tcp', '443/tcp']], 'one entry per host, its worst service first');
assert(web.out && !web.in && n[1].in && !n[1].out, 'which way the connections went');
assert.strictEqual(web.first, 40);
assert.deepStrictEqual(G.neighbours(convs, '192.0.2.1', scoreOf), []);

assert.deepStrictEqual(['high', 'medium', 'low', 'none'], [65, 45, 10, 0].map(G.band));
const cut = G.cut(Array.from({ length: 30 }, (_, i) => i));
assert.deepStrictEqual([cut.shown.length, cut.more], [G.LIMIT, 30 - G.LIMIT]);
assert.deepStrictEqual(G.cut([1, 2], 24), { shown: [1, 2], more: 0 });

// a log scale, capped: the big download is thickest but doesn't dwarf the beacon
const max = 1.5e9;
assert(Math.abs(G.width(max, max) - 7) < 1e-9);
assert(G.width(30000, max) > 2, 'the beacon still shows');
assert.strictEqual(G.width(0, max), 1);
assert.strictEqual(G.label(['8443/tcp']), '8443/tcp');
assert.strictEqual(G.label(['80/tcp', '443/tcp', '53/udp']), '80/tcp +2');


// ---- the drawing: one host in the middle, a ring that fills the canvas, level labels that never overlap
const fs = require('fs');
const P = require('../src/parser.js');
const T = require('../src/triage.js');
// text widths close to the viewer's fonts (a little wide, to be safe)
const measure = (t, kind) => Math.ceil(t.length * (kind === 'edge' ? 6.5 : kind === 'center' ? 7.6 : 6.6)) + 1;
const box = (l) => ({ x0: l.x0, y0: l.y0, x1: l.x1, y1: l.y1 });
// every label shown, and every node: none may overlap another (a node's own label sits beside it)
function check(d, W, H, what) {
  const labels = [], shapes = [];
  for (const n of d.nodes) {
    if (n.label) labels.push({ ...box(n.label), id: n.id });
    if (n.edgeLabel) labels.push({ ...box(n.edgeLabel), id: 'e:' + n.id });
    shapes.push({ x0: n.x - n.r, y0: n.y - n.r, x1: n.x + n.r, y1: n.y + n.r, id: n.id });
  }
  shapes.push({ ...box(d.center.box), id: d.center.id }, { x0: d.center.x - 13, y0: d.center.y - 13, x1: d.center.x + 13, y1: d.center.y + 13, id: d.center.id });
  const hit = (a, b) => a.x0 < b.x1 && b.x0 < a.x1 && a.y0 < b.y1 && b.y0 < a.y1;
  let n = 0;
  for (let i = 0; i < labels.length; i++) {
    for (let j = i + 1; j < labels.length; j++) if (hit(labels[i], labels[j])) n++;
    for (const s of shapes) if (s.id !== labels[i].id && s.id !== labels[i].id.slice(2) && hit(labels[i], s)) n++;
  }
  assert.strictEqual(n, 0, what + ': overlapping labels');
  // everything on the canvas, and spread over most of it
  const all = labels.concat(shapes);
  const x0 = Math.min(...all.map((b) => b.x0)), x1 = Math.max(...all.map((b) => b.x1)), y0 = Math.min(...all.map((b) => b.y0)), y1 = Math.max(...all.map((b) => b.y1));
  assert(x0 >= 0 && y0 >= 0 && x1 <= W && y1 <= H, what + ': inside the canvas');
  const fill = [(x1 - x0) / W, (y1 - y0) / H];
  assert(fill[0] >= 0.8 && fill[1] >= (d.nodes.length >= 8 ? 0.8 : 0.55), what + ': fills the canvas ' + fill.map((f) => f.toFixed(2)));
  return { shown: labels.length, hidden: d.nodes.filter((x) => !x.label).length, fill };
}

const buf = fs.readFileSync(__dirname + '/../demo/demo.pcap');
const cap = P.parse(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));
const flows = T.label(cap.flows);
const verdicts = T.analyze(flows, { names: cap.names, dnsSeen: cap.meta.dnsSeen, dynDns: new Set() });
const byKey = new Map();
for (const f of flows) {
  const k = T.convKey(f);
  let c = byKey.get(k);
  if (!c) byKey.set(k, c = { key: k, c: f.c, s: f.s, svc: f.svc, bc: 0, bs: 0, first: Infinity, last: -Infinity });
  c.bc += f.bc; c.bs += f.bs; c.first = Math.min(c.first, f.first); c.last = Math.max(c.last, f.last);
}
const demo = Array.from(byKey.values());
const demoScore = (c) => verdicts.get(c.key).score;
const named = (ip) => (cap.names[ip] && cap.names[ip][0]) || ip;
for (const [W, H] of [[1060, 606], [760, 520], [1400, 800]]) {
  for (const host of ['192.168.1.42', '192.168.1.40', '192.168.1.37']) {
    const all = G.neighbours(demo, host, demoScore);
    const { shown, more } = G.cut(all);
    for (const x of shown) x.name = named(x.key);
    const d = G.draw(W, H, { id: host, name: named(host) }, shown, more, measure);
    const r = check(d, W, H, host + ' at ' + W + 'x' + H);
    if (W === 1060) assert.strictEqual(r.hidden, 0, host + ': room for every label on a normal screen');
    // worst at the top, alternating right and left
    assert(d.nodes[0].side === 'r' && (d.nodes.length < 2 || d.nodes[1].side === 'l'));
    assert(d.nodes.every((n, i) => i < 2 || n.y > d.nodes[i - 2].y), host + ': top to bottom down each side');
  }
}
// the labels that score, or use something other than 443/tcp, 80/tcp or 53/udp; the rest show on hover
const d42 = G.draw(1060, 606, { id: '192.168.1.42' }, G.neighbours(demo, '192.168.1.42', demoScore), 0, measure);
const lab = d42.nodes.filter((n) => n.edgeText).map((n) => n.edgeText).sort();
assert.deepStrictEqual(lab, ['3389/tcp', '5228/tcp', '80/tcp'], 'edge labels: ' + lab);
assert.strictEqual(G.edgeLabel(['443/tcp', '53/udp'], 0), '');
assert.strictEqual(G.edgeLabel(['443/tcp', '8443/tcp'], 0), '8443/tcp +1');
assert.strictEqual(G.edgeLabel(['443/tcp'], 10), '443/tcp');
// node size from traffic on a capped log scale, colour from the worst score
assert.strictEqual(G.radius(0, 1e9), 4);
assert(Math.abs(G.radius(1e9, 1e9) - 11) < 1e-9 && G.radius(5000, 1e9) > 4 && G.radius(5000, 1e9) < 6);
assert.deepStrictEqual(Array.from(new Set(d42.nodes.map((n) => n.band))).sort(), ['low', 'none']);

// the busiest host in a crowded capture: 91 neighbours, 24 at a time, then 48 and 72; and a small window
const busy = [];
const words = ['alpha', 'vertex', 'juniper', 'harbor', 'zephyr', 'kepler', 'summit', 'orbit', 'fable', 'lumen'];
for (let i = 0; i < 91; i++) busy.push({ c: '192.168.1.36', s: words[i % 10] + '-' + words[(i * 7) % 10] + (i * 37 % 600) + '.example', svc: i % 9 ? '443/tcp' : '53/udp', bc: 900 + i * 3, bs: 3800 + i * 11, first: i, last: i + 50, key: 'k' + i });
busy.push({ c: '192.168.1.36', s: '192.168.1.1', svc: '53/udp', bc: 7420, bs: 8860, first: 0, last: 3000, key: 'dns' });
for (const lim of [24, 48, 72]) for (const [W, H] of [[1060, 636], [800, 560]]) {
  const { shown, more } = G.cut(G.neighbours(busy, '192.168.1.36', () => 0), lim);
  const d = G.draw(W, H, { id: '192.168.1.36' }, shown, more, measure);
  const r = check(d, W, H, 'crowded, ' + lim + ' at ' + W + 'x' + H);
  assert(r.hidden < lim / 2, 'most labels still fit');
  assert(d.nodes.find((n) => n.more).label, 'the "N more" label always shows');
}
// the collision pass: the most important goes first, the least important is the one hidden
const pl = G.place([{ id: 'a', prio: 1, at: [{ x0: 0, y0: 0, x1: 10, y1: 10 }] }, { id: 'b', prio: 5, at: [{ x0: 5, y0: 5, x1: 15, y1: 15 }] },
  { id: 'c', prio: 3, at: [{ x0: 8, y0: 0, x1: 20, y1: 8 }, { x0: 30, y0: 0, x1: 40, y1: 8 }] }], []);
assert.deepStrictEqual([pl.get('a'), pl.get('b').x0, pl.get('c').x0], [null, 5, 30]);

// ---- play: the window slides at its own width, so connections arrive and leave
const t0 = 1000, t1 = 2200, w = 120;
const edges = [[1000, 1010], [1100, 1150], [1400, 1420], [1700, 2200], [2100, 2190]].map(([first, last], i) => ({ id: i, convs: [{ first, last }] }));
let a = t0, steps = 0;
const seen = [];
for (;;) {
  const win = [a, a + w];
  assert(Math.abs(win[1] - win[0] - w) < 1e-9, 'the window keeps its width');
  seen.push(new Set(edges.filter((e) => G.live(e.convs, win)).map((e) => e.id)));
  const s = G.playStep(a, w, t0, t1, 170, 16000);
  a = s.a; steps++;
  if (s.done) { assert(Math.abs(a + w - t1) < 1e-9, 'it ends at the end of the capture'); break; }
  assert(steps < 1000);
}
const firstAt = (id) => seen.findIndex((s) => s.has(id)), lastAt = (id) => seen.length - 1 - seen.slice().reverse().findIndex((s) => s.has(id));
assert(seen[0].has(0) && !seen[0].has(2), 'at the start only the early ones');
assert(firstAt(2) > 0 && lastAt(2) < seen.length - 1, 'a connection arrives, then leaves');
assert(lastAt(0) < firstAt(3), 'the first ones have left before the late ones arrive');
assert(seen.some((s, i) => i && [...seen[i - 1]].some((id) => !s.has(id))), 'connections leave as well as arrive');
assert.strictEqual(steps, Math.ceil(16000 / 170), 'one pass takes the same time as the Sankey\'s');
console.log('all host graph tests passed');
