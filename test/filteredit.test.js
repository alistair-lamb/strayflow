process.env.TZ = 'America/Los_Angeles';   // the time term is in local time; pin it so the test means the same everywhere
const assert = require('assert');
const F = require('../src/filteredit.js');

// set: a click sets its own field and leaves the rest of the filter alone
assert.strictEqual(F.set('', 'src', '192.168.1.195'), 'src:192.168.1.195');
assert.strictEqual(F.set('dport:443', 'src', '192.168.1.195'), 'dport:443 src:192.168.1.195');
assert.strictEqual(F.click('dport:443', 'src', '192.168.1.195'), 'dport:443 src:192.168.1.195');
// what was typed stays exactly as typed
assert.strictEqual(F.set('host:"my laptop" score>=40', 'dst', '8.8.8.8'), 'host:"my laptop" score>=40 dst:8.8.8.8');
assert.strictEqual(F.set('  dport:443   tag:periodic ', 'svc', '53/udp'), 'dport:443 tag:periodic svc:53/udp');

// replace: a second node of the same kind takes the field over, where it was
assert.strictEqual(F.click('src:192.168.1.195 dport:443', 'src', '192.168.1.42'), 'src:192.168.1.42 dport:443');
assert.strictEqual(F.click('source:10.0.0.1 dport:443', 'src', '10.0.0.2'), 'src:10.0.0.2 dport:443', 'an alias is the same field');
assert.strictEqual(F.click('src:10.0.0.1 src:10.0.0.3 x', 'src', '10.0.0.2'), 'src:10.0.0.2 x', 'repeated terms collapse into one');
assert.strictEqual(F.click('src:10.0.0.0/8', 'src', '10.0.0.2'), 'src:10.0.0.2', 'a range typed by hand is replaced too');
// other fields and hidden values of the same field are left alone
assert.strictEqual(F.click('!src:10.0.0.9 dst:1.1.1.1', 'src', '10.0.0.2'), '!src:10.0.0.9 dst:1.1.1.1 src:10.0.0.2');

// shift-click: either value, as one comma list
assert.strictEqual(F.click('src:a', 'src', 'b', true), 'src:a,b');
assert.strictEqual(F.click('dport:443 src:a,b', 'src', 'c', true), 'dport:443 src:a,b,c');
assert.strictEqual(F.click('', 'dst', '1.1.1.1', true), 'dst:1.1.1.1');
// shift-click on one that's already there takes just that one off
assert.strictEqual(F.click('src:a,b,c', 'src', 'b', true), 'src:a,c');
assert.strictEqual(F.click('svc:443/tcp', 'svc', '443/tcp', true), '');

// toggle off: clicking the same node again removes what the click added
assert.strictEqual(F.click('dport:443 src:192.168.1.195', 'src', '192.168.1.195'), 'dport:443');
assert.strictEqual(F.click('src:a,b', 'src', 'a'), 'src:a', 'with more than one value, a plain click narrows to it');
assert.strictEqual(F.click(F.click('dport:443', 'dst', '8.8.8.8'), 'dst', '8.8.8.8'), 'dport:443', 'a click and a second click leave it as it was');
assert.strictEqual(F.click('DST:Example.COM', 'dst', 'example.com'), '', 'case doesn\'t matter for names');

// Esc: removes the part the last click added, and only that
assert.strictEqual(F.remove('dport:443 src:192.168.1.195 !dst:1.1.1.1', 'src', '192.168.1.195'), 'dport:443 !dst:1.1.1.1');
assert.strictEqual(F.remove('src:a,b', 'src', 'b'), 'src:a');
assert.strictEqual(F.remove('dport:443', 'src', 'x'), 'dport:443', 'nothing to remove: no change');

// negation: "Hide this" writes !field:value, which can be seen and undone
assert.strictEqual(F.hide('dport:443', 'dst', '1.1.1.1'), 'dport:443 !dst:1.1.1.1');
assert.strictEqual(F.hide('!dst:1.1.1.1', 'dst', '8.8.8.8'), '!dst:1.1.1.1,8.8.8.8');
assert.strictEqual(F.hide('!dst:1.1.1.1', 'dst', '1.1.1.1'), '!dst:1.1.1.1', 'hiding twice changes nothing');
assert.strictEqual(F.hide('src:a dport:443', 'src', 'a'), 'dport:443 !src:a', 'hiding what is shown swaps it');
assert.strictEqual(F.set('!src:a,b', 'src', 'a'), '!src:b src:a', 'and showing what is hidden swaps it back');
// "Clear filter" on a node: only that node's part, shown or hidden
assert.strictEqual(F.clear('src:a dport:443 !dst:z', 'src', 'a'), 'dport:443 !dst:z');
assert.strictEqual(F.clear('src:a dport:443 !dst:y,z', 'dst', 'z'), 'src:a dport:443 !dst:y');
assert.deepStrictEqual(F.has('src:a !dst:z', 'dst', 'z'), { shown: false, hidden: true });
assert.deepStrictEqual(F.has('src:a !dst:z', 'src', 'a'), { shown: true, hidden: false });

// history: Back undoes each change in turn, whether it was clicked or typed
const H = F.history(3);
assert.strictEqual(H.back(), null);
let q = '';
for (const next of ['dport:443', F.click('dport:443', 'src', 'a'), 'dport:443 src:a host:x']) { H.push(q); q = next; }
assert.strictEqual(H.size, 3);
assert.strictEqual(q = H.back(), 'dport:443 src:a');
assert.strictEqual(q = H.back(), 'dport:443');
assert.strictEqual(q = H.back(), '');
assert.strictEqual(H.back(), null, 'nothing more to undo');
H.push('a'); H.push('a'); assert.strictEqual(H.size, 1, 'the same filter twice is one step');
for (const x of ['b', 'c', 'd', 'e']) H.push(x);
assert.strictEqual(H.size, 3, 'kept to its limit');
assert.strictEqual(H.back(), 'e');

// matching shared with the viewer: comma lists, ranges, globs, names
const names = { '10.0.0.5': ['files.corp.example'] };
assert(F.anyOf('10.0.0.1,10.0.0.0/30', (v) => F.ipMatcher(v, names))('10.0.0.3'));
assert(!F.anyOf('10.0.0.1,10.0.0.0/30', (v) => F.ipMatcher(v, names))('10.0.0.4'));
assert(F.ipMatcher('files*', names)('10.0.0.5') === false && F.ipMatcher('*files*', names)('10.0.0.5') === false, 'a glob is on the address');
assert(F.ipMatcher('files', names)('10.0.0.5'), 'a name where an address was expected');
assert(F.ipMatcher('fe80:', names)('fe80::1'));

// something with only an address, like an ARP warning, follows the address parts of the filter
const arp = (qq, ip) => F.addressOnly(qq, ip, names);
assert.deepStrictEqual(arp('', '192.168.1.1'), { keep: true, why: 'empty' });
assert.strictEqual(arp('src:192.168.1.195', '192.168.1.1').keep, false, 'focused on another host: not shown');
assert.strictEqual(arp('src:192.168.1.195,192.168.1.1', '192.168.1.1').keep, true);
assert.strictEqual(arp('ip:192.168.1.0/24', '192.168.1.1').keep, true);
assert.strictEqual(arp('!dst:192.168.1.1', '192.168.1.1').keep, false);
assert.strictEqual(arp('!dst:8.8.8.8', '192.168.1.1').keep, true);
assert.strictEqual(arp('192.168.1.1', '192.168.1.1').keep, true, 'a plain word');
assert.deepStrictEqual(arp('dport:443', '192.168.1.1'), { keep: false, why: 'other' }, 'ARP has no port to match');
assert.strictEqual(arp('src:192.168.1.1 score>=40', '192.168.1.1').why, 'other');
assert.strictEqual(arp('src:192.168.1.1 !proto:udp', '192.168.1.1').keep, true, 'a hidden protocol it can\'t have');
assert.strictEqual(arp('files', '10.0.0.5').keep, true, 'its name counts');


// ---- the time window in the filter: time:HH:MM:SS-HH:MM:SS on the local clock, dates when the capture spans midnight
const at = (y, mo, d, h, mi, sec) => new Date(y, mo - 1, d, h, mi, sec).getTime() / 1000;
const c0 = at(2026, 12, 13, 19, 0, 1) + 0.25, c1 = at(2026, 12, 13, 19, 20, 0);
// write: from a window as the timeline gives it, start rounded down and end up, so it never shrinks
assert.strictEqual(F.formatTime([c0 + 0.5, at(2026, 12, 13, 19, 5, 29) + 0.2], c0, c1), '19:00:01-19:05:30');
assert.strictEqual(F.formatTime([at(2026, 12, 13, 19, 0, 1), at(2026, 12, 13, 19, 5, 29)], c0, c1), '19:00:01-19:05:29', 'whole seconds stay as they are');
// parse: onto the capture's own day
assert.deepStrictEqual(F.parseTime('19:00:01-19:05:29', c0, c1), [at(2026, 12, 13, 19, 0, 1), at(2026, 12, 13, 19, 5, 29)]);
assert.deepStrictEqual(F.parseTime('19:00-19:05', c0, c1), [at(2026, 12, 13, 19, 0, 0), at(2026, 12, 13, 19, 5, 0)], 'seconds may be left off');
for (const bad of ['19:05-19:00', '25:00-26:00', '19:60-20:00', 'yesterday', '19:00:01', '19:00:01-', '']) assert.strictEqual(F.parseTime(bad, c0, c1), null, bad);
// round trip with the timeline: a dragged window -> the term -> the window the timeline snaps to, which holds the drag
for (const [a, b] of [[c0 + 10.4, c0 + 333.9], [c0, c1], [c0 + 600, c0 + 601]]) {
  const v = F.formatTime([a, b], c0, c1), w = F.parseTime(v, c0, c1);
  assert(w[0] <= a && w[1] >= b && w[0] > a - 1 && w[1] < b + 1, 'snapped to whole seconds, never smaller: ' + v);
  assert.strictEqual(F.formatTime(w, c0, c1), v, 'and stable: written again it reads the same');
}
// past midnight: dates in the term, and a time with no date lands on the right day
const m0 = at(2026, 12, 13, 23, 50, 0), m1 = at(2026, 12, 14, 0, 30, 0);
const mv = F.formatTime([m0 + 300, m0 + 900], m0, m1);
assert.strictEqual(mv, '2026-12-13T23:55:00-2026-12-14T00:05:00');
assert.deepStrictEqual(F.parseTime(mv, m0, m1), [m0 + 300, m0 + 900]);
assert.deepStrictEqual(F.parseTime('23:58-00:03', m0, m1), [m0 + 480, m0 + 780], 'the end rolls over midnight');
assert.deepStrictEqual(F.parseTime('00:05-00:10', m0, m1), [m0 + 900, m0 + 1200], 'a time before the start is the next day');
// a short capture gets milliseconds
const s0 = at(2026, 12, 13, 19, 0, 1), s1 = s0 + 40;
assert.strictEqual(F.formatTime([s0 + 1.2345, s0 + 2.5], s0, s1), '19:00:02.234-19:00:03.500');
assert.deepStrictEqual(F.parseTime('19:00:02.234-19:00:03.5', s0, s1).map((x) => +(x - s0).toFixed(3)), [1.234, 2.5]);
// in the filter: one time term, set, replaced and taken out without touching the rest
assert.strictEqual(F.setTime('dport:443', '19:00:01-19:05:29'), 'dport:443 time:19:00:01-19:05:29');
assert.strictEqual(F.setTime('time:19:00-19:01 dport:443', '19:02-19:03'), 'time:19:02-19:03 dport:443');
assert.strictEqual(F.setTime('dport:443 time:19:00-19:01', null), 'dport:443');
assert.strictEqual(F.timeOf('dport:443 time:2026-12-13T23:55:00-2026-12-14T00:05:00'), '2026-12-13T23:55:00-2026-12-14T00:05:00');
assert.strictEqual(F.timeOf('dport:443'), null);
assert.strictEqual(F.click('time:19:00-19:01', 'src', 'a'), 'time:19:00-19:01 src:a', 'clicks leave the time alone');
assert.strictEqual(arp('src:192.168.1.1 time:19:00-19:01', '192.168.1.1').keep, true, 'ARP warnings aren\'t filtered by time');


// ---- zones: UTC terms end in Z, and a time may name its own zone, so a term means the same wherever it's read
const u0 = Date.UTC(2026, 11, 13, 3, 0, 1) / 1000, u1 = Date.UTC(2026, 11, 13, 3, 19, 58) / 1000;
const W = [Date.UTC(2026, 11, 13, 3, 4, 1) / 1000, Date.UTC(2026, 11, 13, 3, 9, 1) / 1000];
assert.strictEqual(F.formatTime(W, u0, u1, true), '03:04:01Z-03:09:01Z', 'UTC display writes Z');
assert.strictEqual(F.formatTime(W, u0, u1, false), '19:04:01-19:09:01', 'local display (Las Vegas here) writes the bare clock');
for (const utc of [true, false]) {
  assert.deepStrictEqual(F.parseTime('03:04:01Z-03:09:01Z', u0, u1, utc), W, 'a Z term is the same moment whatever the page shows');
  assert.deepStrictEqual(F.parseTime('19:04:01-08:00-19:09:01-08:00', u0, u1, utc), W, 'an offset on each side');
  assert.deepStrictEqual(F.parseTime('19:04:01-19:09:01-08:00', u0, u1, utc), W, 'an offset on one side covers both');
  assert.deepStrictEqual(F.parseTime('08:34:01+05:30-08:39:01+05:30', u0, u1, utc), W, 'half-hour zones');
  assert.deepStrictEqual(F.parseTime('2026-12-13T03:04:01Z-2026-12-13T03:09:01Z', u0, u1, utc), W, 'with dates');
}
assert.deepStrictEqual(F.parseTime('03:04:01-03:09:01', u0, u1, true), W, 'a bare time on a UTC page is UTC');
assert.deepStrictEqual(F.parseTime('19:04:01-19:09:01', u0, u1, false), W, 'a bare time on a local page is local');
assert.strictEqual(F.parseTime('03:04Z-03:09+15:00', u0, u1, true), null, 'no zone beyond ±14:00');
assert.deepStrictEqual(F.parseTime('03:04-08:00', u0, u1, true), [W[0] - 1, Date.UTC(2026, 11, 13, 8, 0, 0) / 1000], '03:04-08:00 reads as a range, not as an offset');
// round trips in UTC, and switching the display rewrites the term without moving the window
for (const [a, b] of [[u0 + 10.4, u0 + 333.9], [u0, u1]]) {
  const v = F.formatTime([a, b], u0, u1, true), w = F.parseTime(v, u0, u1, true);
  assert(w[0] <= a && w[1] >= b && F.formatTime(w, u0, u1, true) === v, v);
  assert.deepStrictEqual(F.parseTime(F.formatTime(w, u0, u1, false), u0, u1, false), w, 'the same window written in local time');
}
// past midnight in UTC: the dates are UTC's, and they don't depend on where the reader is
const n0 = Date.UTC(2026, 11, 13, 23, 50) / 1000, n1 = Date.UTC(2026, 11, 14, 0, 30) / 1000;
assert.strictEqual(F.formatTime([n0 + 300, n0 + 900], n0, n1, true), '2026-12-13T23:55:00Z-2026-12-14T00:05:00Z');
assert.deepStrictEqual(F.parseTime('23:58Z-00:03Z', n0, n1, true), [n0 + 480, n0 + 780]);
assert.strictEqual(F.formatTime(W, u0, u1, true).includes('T'), false, 'this capture is one day in UTC, so no dates');
// a link's window written for a reader: seconds from the start, a microsecond off either way, still whole seconds
const t0f = u0 + 0.123456;
for (const e of [-4e-7, 4e-7]) assert.strictEqual(F.formatTime([t0f + +(W[0] - t0f).toFixed(6) + e, t0f + +(W[1] - t0f).toFixed(6) + e], t0f, u1, true), '03:04:01Z-03:09:01Z');

console.log('filteredit.test.js passed');
