const assert = require('assert');
const P = require('../src/pager.js');

// conversations: source, destination, service, traffic, score
const conv = (c, s, svc, v, score) => ({ c, s, svc, v, score, key: c + '|' + s + '|' + svc });
const scoreOf = (c) => c.score;
const srcs = (p) => new Set(p.convs.map((c) => c.c));
const svcs = (p) => new Set(p.convs.map((c) => c.svc));

// capacity: a label's height between nodes, a few pixels each
assert.strictEqual(P.capacity(700), Math.floor((700 - 6 + 14) / 18));
assert.strictEqual(P.capacity(10), 3, 'never fewer than three a column');

// a busy client talking to 100 places, a beacon from another, and a third host with its own few
const convs = [];
for (let i = 0; i < 100; i++) convs.push(conv('10.0.0.5', '198.51.100.' + i, i % 3 ? '443/tcp' : '80/tcp', 1000 + i, i === 50 ? 25 : 0));
convs.push(conv('10.0.0.9', '203.0.113.66', '8443/tcp', 10, 85));
convs.push(conv('10.0.0.5', '203.0.113.66', '8443/tcp', 5, 40));
for (let i = 0; i < 4; i++) convs.push(conv('10.0.0.7', '192.0.2.' + i, '53/udp', 50, 0));

const cap = 20;
const pages = P.paginate(convs, cap, { scoreOf });
// every conversation lands on exactly one page, and every page fits
assert.strictEqual(pages.reduce((n, p) => n + p.convs.length, 0), convs.length);
assert.strictEqual(new Set(pages.flatMap((p) => p.convs)).size, convs.length);
for (const p of pages) {
  assert(p.dests.length <= cap && srcs(p).size <= cap && svcs(p).size <= cap, 'page fits');
  // both ends of every band are on the page: its destinations are exactly the ones its conversations go to
  assert.deepStrictEqual(new Set(p.convs.map((c) => c.s)), new Set(p.dests));
}
// worst first: the beacon's destination opens page 1, then the 25-point one
assert.strictEqual(pages[0].dests[0], '203.0.113.66');
assert.strictEqual(pages[0].dests[1], '198.51.100.50');
// a busy source shows on every page it belongs to
assert(pages.filter((p) => srcs(p).has('10.0.0.5')).length >= 5);
assert.strictEqual(pages.length, Math.ceil(105 / cap));
// one destination with many new sources waits for the next page; the ones after it that fit fill this one
const crowd = [conv('10.0.0.1', '203.0.113.1', '443/tcp', 9, 80)];
for (let i = 0; i < 15; i++) crowd.push(conv('10.9.0.' + i, '203.0.113.2', '443/tcp', 1, 50));
for (let i = 0; i < 30; i++) crowd.push(conv('10.0.0.1', '198.51.100.' + i, '443/tcp', 1, 0));
const cp = P.paginate(crowd, 10, { scoreOf });
assert.deepStrictEqual(cp[0].dests.slice(0, 2), ['203.0.113.1', '198.51.100.0']);
assert.strictEqual(cp[0].dests.length, 10, 'page 1 is full');
assert(cp[1].fold && cp[1].dests[0] === '203.0.113.2', 'too many sources for a page of 10: its own page, next');

// everything on one page when it fits
assert.strictEqual(P.paginate(convs.slice(100), cap, { scoreOf }).length, 1);
assert.deepStrictEqual(P.paginate([], cap, { scoreOf }), []);

// one destination with more sources than fit: one page with an "other sources" node...
const fan = [];
for (let i = 0; i < 45; i++) fan.push(conv('10.1.0.' + i, '192.0.2.200', '445/tcp', 100 - i, i === 30 ? 60 : 0));
fan.push(conv('10.1.0.1', '192.0.2.201', '445/tcp', 1, 0));
const folded = P.paginate(fan, cap, { scoreOf });
assert.strictEqual(folded.length, 2);
assert(folded[0].fold && folded[0].dests[0] === '192.0.2.200' && folded[0].convs.length === 45);
const keep = P.keepTop(folded[0].convs, cap, (c) => c.c, scoreOf);
assert.strictEqual(keep.size, cap - 1, 'room for the "N other" node');
assert(keep.has('10.1.0.30'), 'the highest score keeps its own node');
assert.strictEqual(P.keepTop(folded[1].convs, cap, (c) => c.c, scoreOf), null);
// ...and spread over pages when clicked, every source on one of them, none over the limit
const spread = P.paginate(fan, cap, { scoreOf, expanded: new Set(['192.0.2.200']) });
const parts = spread.filter((p) => p.parts);
assert.strictEqual(parts.length, 3);
assert.deepStrictEqual(parts.map((p) => p.part), [1, 2, 3]);
for (const p of parts) assert(srcs(p).size <= cap && p.dests.length === 1);
assert.strictEqual(new Set(parts.flatMap((p) => [...srcs(p)])).size, 45);
assert(srcs(parts[0]).has('10.1.0.30'), 'worst source first');

// a port scan: one source, one destination, more services than fit
const scan = [];
for (let p = 1; p <= 50; p++) scan.push(conv('10.2.0.1', '10.2.0.2', p + '/tcp', 1, 35));
assert(P.paginate(scan, cap, { scoreOf })[0].fold);
const scanned = P.paginate(scan, cap, { scoreOf, expanded: new Set(['10.2.0.2']) });
assert.strictEqual(scanned.length, 3);
for (const p of scanned) assert(svcs(p).size <= cap);

// a destination too big for a page doesn't cut the page before it short: the page keeps filling, and it comes next
const mixed = [conv('10.3.0.1', '203.0.113.9', '443/tcp', 5, 70), ...scan, conv('10.3.0.1', '198.51.100.7', '443/tcp', 5, 0), conv('10.3.0.2', '198.51.100.8', '443/tcp', 5, 0)];
const m = P.paginate(mixed, cap, { scoreOf });
assert.deepStrictEqual(m.map((p) => p.dests), [['203.0.113.9', '198.51.100.7', '198.51.100.8'], ['10.2.0.2']]);
assert(m[1].fold);

// finding a conversation's page
assert.strictEqual(P.pageOf(pages, convs[100]), 0);
assert.strictEqual(P.pageOf(pages, conv('x', 'y', 'z', 1, 0)), -1);
console.log('all pager tests passed');
{
  // deferred, not folded: five new sources don't fit beside eight, so that destination opens page 2
  const cs = [conv('10.0.0.1', 'A', '443/tcp', 9, 90)];
  for (let i = 0; i < 8; i++) cs.push(conv('10.5.0.' + i, 'B', '443/tcp', 1, 70));
  for (let i = 0; i < 5; i++) cs.push(conv('10.6.0.' + i, 'C', '443/tcp', 1, 60));
  for (let i = 0; i < 6; i++) cs.push(conv('10.0.0.1', 'Z' + i, '443/tcp', 1, 0));
  const pp = P.paginate(cs, 10, { scoreOf });
  assert.deepStrictEqual(pp.map((p) => p.dests), [['A', 'B', 'Z0', 'Z1', 'Z2', 'Z3', 'Z4', 'Z5'], ['C']]);
  console.log('pager deferral test passed');
}
