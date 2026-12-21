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

// rings: evenly spaced, first at the top, each ring farther out
const r0 = G.ring(0, 0, 4, 0), r1 = G.ring(0, 0, 4, 1);
assert(Math.abs(r0[0][0]) < 1e-9 && r0[0][1] < 0, 'first place at the top');
const dist = (p) => Math.hypot(p[0], p[1]);
assert(r0.every((p) => Math.abs(dist(p) - dist(r0[0])) < 1e-9) && dist(r1[0]) > dist(r0[0]));
// fans face away from the middle
const f = G.fan(100, 0, 0, 0, 3, 50, false);
assert(f.every(([x]) => x > 100));
console.log('all host graph tests passed');
