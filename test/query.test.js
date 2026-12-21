// The filter language, on its own: every field, the comparisons, negation, either/all, and the error messages.
process.env.TZ = 'America/Los_Angeles';   // bare times are read in the zone the page shows; pin "local" for the test
const assert = require('assert');
const Q = require('../src/query.js');

const f = (o) => Object.assign({ c: '192.168.1.10', s: '93.184.216.34', cp: 50000, sp: 443, proto: 6, pn: 'tcp', svc: '443/tcp', sname: 'https', name: 'example.com', sni: null, http: null, cert: null, ja4: null }, o);
const web = f({ sni: 'www.example.com', ja4: 't13d1516h2_8daaf6152771_02713d6af862', cert: { subject: 'CN=www.example.com', issuer: 'CN=R3', sha256: 'aa11', sha1: 'bb22', names: ['www.example.com', 'example.com'] } });
const dns = f({ c: '192.168.1.20', s: '192.168.1.1', cp: 53000, sp: 53, proto: 17, pn: 'udp', svc: '53/udp', sname: 'dns', name: null });
const http = f({ c: '10.0.0.5', s: '203.0.113.9', sp: 80, svc: '80/tcp', sname: 'http', name: null, http: [{ method: 'POST', host: 'evil.example.net', uri: '/gate.php', ua: 'curl/8.4.0' }] });
const names = { '93.184.216.34': ['example.com'], '203.0.113.9': ['evil.example.net'] };
const conv = (o) => Object.assign({ key: 'k1', bc: 1000, bs: 5e6, pc: 10, ps: 4000, n: 3 }, o);
const triage = new Map([['k1', { score: 55, tags: [{ id: 'jittered' }, { id: 'new-cert' }] }], ['k2', { score: 5, tags: [] }]]);
const ctx = { names, triage, t0: 1765854001, t1: 1765855199, utc: true };   // 03:00:01Z to 03:19:59Z on 2025-12-16

const flows = (q) => { const c = Q.compile(q, ctx); assert.deepStrictEqual(c.errors, [], q + ': ' + c.errors.join('; ')); return [web, dns, http].filter((x) => c.flow(x)); };
const errs = (q) => Q.compile(q, ctx).errors;

// empty
assert.ok(Q.compile('', ctx).empty);
assert.deepStrictEqual(flows(''), [web, dns, http]);

// addresses: exact, CIDR, glob, a name, comma lists, either side
assert.deepStrictEqual(flows('src:192.168.1.10'), [web]);
assert.deepStrictEqual(flows('src:192.168.1.0/24'), [web, dns]);
assert.deepStrictEqual(flows('src:192.168.*'), [web, dns]);
assert.deepStrictEqual(flows('src:192.168.1.20,10.0.0.5'), [dns, http]);
assert.deepStrictEqual(flows('dst:example.com'), [web], 'a destination by its name');
assert.deepStrictEqual(flows('ip:192.168.1.1'), [dns]);
assert.deepStrictEqual(flows('source:10.0.0.5'), [http], 'aliases work');

// ports: single, range, list, either side
assert.deepStrictEqual(flows('dport:53'), [dns]);
assert.deepStrictEqual(flows('dport:1-100'), [dns, http]);
assert.deepStrictEqual(flows('dport:53,443'), [web, dns]);
assert.deepStrictEqual(flows('sport:53000'), [dns]);
assert.deepStrictEqual(flows('port:53000'), [dns]);

// protocol and service
assert.deepStrictEqual(flows('proto:udp'), [dns]);
assert.deepStrictEqual(flows('proto:17'), [dns]);
assert.deepStrictEqual(flows('svc:443/tcp'), [web]);
assert.deepStrictEqual(flows('svc:443'), [web], 'a service without its protocol');
assert.deepStrictEqual(flows('svc:dns,http'), [dns, http], 'services by name, as a list');

// names, TLS and HTTP
assert.deepStrictEqual(flows('host:*example*'), [web, http]);
assert.deepStrictEqual(flows('host:evil.example.net'), [http], 'the HTTP Host');
assert.deepStrictEqual(flows('sni:www.example.com'), [web]);
assert.deepStrictEqual(flows('cert:R3'), [web]);
assert.deepStrictEqual(flows('cert:aa11'), [web], 'a certificate by its SHA-256');
assert.deepStrictEqual(flows('ja4:t13d1516h2'), [web], 'a JA4 prefix');
assert.deepStrictEqual(flows('ja4:*8daaf6152771*'), [web]);
assert.deepStrictEqual(flows('method:post'), [http]);
assert.deepStrictEqual(flows('uri:/gate*'), [http]);
assert.deepStrictEqual(flows('ua:curl*'), [http]);

// free words match addresses, names, services and HTTP
assert.deepStrictEqual(flows('gate'), [http]);
assert.deepStrictEqual(flows('dns'), [dns]);
assert.deepStrictEqual(flows('"example.com"'), [web], 'quotes are dropped');

// same field means either, different fields mean all, ! and - hide
assert.deepStrictEqual(flows('dport:53 dport:80'), [dns, http]);
assert.deepStrictEqual(flows('dport:53 proto:tcp'), []);
assert.deepStrictEqual(flows('!proto:udp'), [web, http]);
assert.deepStrictEqual(flows('-dport:443'), [dns, http]);
assert.deepStrictEqual(flows('!src:192.168.1.10 !src:10.0.0.5'), [dns], 'two hidden values hide both');

// conversation tests: numbers with units, every comparison, score and tags
const cv = (q, c) => { const x = Q.compile(q, ctx); assert.deepStrictEqual(x.errors, [], q); return x.conv(c); };
const big = conv(), small = conv({ key: 'k2', bc: 10, bs: 20, pc: 1, ps: 1, n: 1 });
assert.ok(cv('bytes>1M', big) && !cv('bytes>1M', small));
assert.ok(cv('bytes>=5001000', big) && !cv('bytes>5001000', big));
assert.ok(cv('sent<2k', big) && cv('recv>4.9m', big) && cv('received>4.9mb', big));
assert.ok(cv('packets=4010', big) && cv('pkts<=4010', big));
assert.ok(cv('sessions>2', big) && !cv('sessions>2', small));
assert.ok(cv('score>=40', big) && !cv('score>=40', small));
assert.ok(cv('!score>=40', small));
assert.ok(cv('tag:periodic', big), 'periodic covers jittered');
assert.ok(cv('tag:new-cert', big) && !cv('tag:new-cert', small));
assert.ok(cv('tag:new-cert tag:random-name', big), 'repeated tags mean either');
assert.ok(!cv('!tag:new-cert', big));
assert.ok(cv('-1', big) === true, 'a negative number is a word, not a negation');

// errors say what's wrong, and the rest of the filter still works
assert.deepStrictEqual(errs('colour:red'), ['Unknown field “colour”']);
assert.deepStrictEqual(errs('tag:nope'), ['Unknown tag “nope”']);
assert.deepStrictEqual(errs('dport:https'), ['Bad value in “dport:https”']);
assert.deepStrictEqual(errs('src:'), [], 'a field with nothing after it is a free word');
{ const c = Q.compile('dport:53 colour:red', ctx); assert.deepStrictEqual([web, dns, http].filter(c.flow), [dns]); }

// time: a good window, held to the capture
assert.deepStrictEqual(Q.compile('time:03:04:01Z-03:09:01Z', ctx).win, [ctx.t0 + 240, ctx.t0 + 540]);
assert.deepStrictEqual(Q.compile('time:02:50:00Z-03:05:00Z', ctx).win, [ctx.t0, ctx.t0 + 299], 'half outside: clamped');
assert.deepStrictEqual(Q.compile('time:19:04:01-08:00-19:09:01-08:00', ctx).win, [ctx.t0 + 240, ctx.t0 + 540], 'an offset');
assert.deepStrictEqual(Q.compile('time:03:04:01Z-03:09:01Z dport:443', ctx).errors, []);
assert.ok(Q.compile('time:03:04:01Z-03:09:01Z', ctx).empty, 'time alone filters nothing: it is the window');
// a bare time is read in the zone the page shows
assert.deepStrictEqual(Q.compile('time:03:04:01-03:09:01', ctx).win, [ctx.t0 + 240, ctx.t0 + 540]);
assert.deepStrictEqual(Q.compile('time:19:04:01-19:09:01', Object.assign({}, ctx, { utc: false })).win, [ctx.t0 + 240, ctx.t0 + 540]);

// time errors
assert.deepStrictEqual(errs('time:25:00-26:00'), ['Bad time “25:00-26:00”: write time:03:04:01Z-03:09:01Z']);
assert.deepStrictEqual(errs('!time:03:04:01Z-03:09:01Z'), ['A time window can\'t be negated']);
{
  const c = Q.compile('time:10:00Z-10:05Z', ctx);
  assert.deepStrictEqual(c.errors, ['Outside the capture, which is time:03:00:01Z-03:19:59Z']);
  assert.strictEqual(c.win, null, 'a window outside the capture is dropped, not an empty view');
}
assert.ok(errs('time:02:00Z-02:59Z')[0].startsWith('Outside the capture'), 'entirely before');
{
  const c = Q.compile('time:03:01Z-03:02Z time:03:05Z-03:06Z', ctx);
  assert.deepStrictEqual(c.errors, ['Only one time window: remove all but one time: term']);
  assert.deepStrictEqual(c.win, [ctx.t0 + 299, ctx.t0 + 359], 'the last one is used');
}
// with no capture open, the time term can't be checked yet
assert.deepStrictEqual(Q.compile('time:10:00Z-10:05Z', { names }).errors, []);
// a capture with a single moment: a window around it is fine
{ const one = { t0: ctx.t0, t1: ctx.t0, utc: true }; assert.deepStrictEqual(Q.timeWindow('time:03:00:00Z-03:00:02Z', one).errors, []); }

// the field list covers every field the compiler knows
for (const [fld] of Q.FIELDS) {
  const name = fld.replace(/>$/, '');
  const q = fld.endsWith('>') ? name + '>1' : name === 'tag' ? 'tag:periodic' : name === 'time' ? 'time:03:04Z-03:05Z' : name + ':1';
  assert.ok(!Q.compile(q, ctx).errors.some((e) => e.startsWith('Unknown field')), fld);
}

console.log('query: ok');
