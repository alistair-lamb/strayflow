const assert = require('assert');
const { encode, decode, fingerprint } = require('../src/viewlink.js');

const full = { query: 'src:192.168.1.0/24 host:*a b* bytes>1M !tag:http & # %', metric: 'sent', scale: 'log', colorBy: 'svc', win: [12.5, 300], hideGroup: true, hideList: true };
assert.deepStrictEqual(decode('#' + encode(full)), full);
assert.deepStrictEqual(decode(encode({ query: 'dport:443' })), { query: 'dport:443' });
assert.strictEqual(decode(''), null);
assert.strictEqual(decode('#section-2'), null);
assert.strictEqual(decode('#metric=evil&scale=__proto__&t=5-1'), null, 'only known values, and time runs forward');
assert.strictEqual(decode('#q=' + 'x'.repeat(9000)).query.length, 2000);

// the whole view: filter with its time, settings, the page, the host graph's trail, and the capture's fingerprint
const view = { query: 'dport:443 src:192.168.1.42,192.168.1.40 time:19:00:01-19:05:29', metric: 'packets', scale: 'sqrt', colorBy: 'src', hideList: true, page: 3, trail: ['192.168.1.42', '203.0.113.90', 'fe80::1'], fp: '0a1b2c3d' };
const link = encode(view);
assert.deepStrictEqual(decode('#' + link), view);
assert(link.includes('graph=192.168.1.42%2C203.0.113.90%2Cfe80%3A%3A1'), 'the trail is in the graph field');
assert.deepStrictEqual(decode('#graph=10.0.0.1,<script>,x".y,10.0.0.2&page=0&fp=XYZ'), { trail: ['10.0.0.1', '10.0.0.2'] }, 'only addresses in the trail, a real page, a real fingerprint');
assert.strictEqual(decode('#page=99999999'), null);
assert.strictEqual(decode('#graph=' + Array(40).fill('10.0.0.1').join(',')).trail.length, 20);

// the fingerprint: the same capture always gives the same one, a different capture a different one, and it's cheap
const cap = { packets: 7460, t0: 1765652401.123456, t1: 1765653598.5, flows: [{ c: '192.168.1.42', s: '1.1.1.1', svc: '53/udp' }, { c: '192.168.1.23', s: '203.0.113.66', svc: '8443/tcp' }] };
const fp = fingerprint(cap);
assert.match(fp, /^[0-9a-f]{8}$/);
assert.strictEqual(fingerprint(JSON.parse(JSON.stringify(cap))), fp, 'same capture, same fingerprint');
assert.notStrictEqual(fingerprint({ ...cap, packets: 7461 }), fp, 'one more packet');
assert.notStrictEqual(fingerprint({ ...cap, t1: cap.t1 + 0.000001 }), fp, 'a microsecond later');
assert.notStrictEqual(fingerprint({ ...cap, flows: cap.flows.slice().reverse() }), fp, 'other sessions');
assert.strictEqual(decode('#' + encode({ fp })).fp, fp, 'it travels in the link');
console.log('all view link tests passed');
