const fs = require('fs');
const assert = require('assert');
const I = require('../src/intel.js');
const T = require('../src/triage.js');
const X = require('../src/exclude.js');
const S = require('../src/session.js');
const { sha1 } = require('../src/cert.js');

const sha = (t) => require('crypto').createHash('sha1').update(t).digest('hex');
for (const n of [0, 3, 55, 56, 63, 64, 65, 119, 120, 1000]) assert.strictEqual(sha1(new Uint8Array(n).fill(97)), sha('a'.repeat(n)), 'SHA-1 of ' + n + ' bytes');

// published indicators, as people write them
const keys = (v, ...more) => { const k = I.keysFor(v, ...more); return k && k.address.concat(k.name).join(); };
for (const [v, want] of [
  ['45.77.1[.]2:8080', '45.77.1.2:8080'], ['45.77.1.2', '45.77.1.2'], ['http://45.77.1.2/a.exe', '45.77.1.2:80'], ['hxxps[://]45.77.1.2/', '45.77.1.2:443'],
  ['Evil[.]com', 'evil.com'], ['*.evil.com', 'evil.com'], ['hxxps://evil[.]com/', 'evil.com'], ['evil.zip', null], ['hxxps://evil[.]zip', 'evil.zip'],
  ['hxxp://hacked[.]org/wp-content/gate.php?id=1', 'hacked.org/wp-content/gate.php'], ['hxxp://evil[.]com:8080/x/y', 'evil.com:8080/x/y'],
  ['10.0.0.1', null], ['192.168.1.5:4444', null], ['104.16.3.4', null], ['8.8.8.8', null], ['45.77.1.0/24', null], ['payload.exe', null], ['a@evil.com', null],
  ['d41d8cd98f00b204e9800998ecf8427e', null], ['localhost', null], ['', null], ['<script>alert(1)</script>', null],
]) assert.strictEqual(keys(v), want, v);
const broad = (n) => n === 'popular.com';
assert.strictEqual(keys('popular.com', broad), null);
assert.strictEqual(keys('http://popular.com/user/evil.exe', broad), null);

// a list like the built-in one
const day = (s) => Date.parse(s + 'T12:00:00Z') / 1000;
const CERT = sha('bad certificate');
const list = I.read(JSON.stringify({
  strayflow: 'intel', version: 1, updated: '2026-06-01', labels: [['AsyncRAT C&C', 'abuse.ch SSLBL'], ['Sednit', 'ESET']], networks: ['91.92.240.0/22', '45.9.0.0/16', 'junk', '1.2.3.4/99'],
  certs: [CERT.slice(0, 12) + ' 0 2024-02-18'],
  addresses: [I.keyOf('45.77.1.2:8080') + ' 0 2026-05-01 2026-05-20', I.keyOf('45.77.1.3') + ' 1 2026-05-01'],
  names: [I.keyOf('evil.com') + ' 1 2026-01-01 2026-02-01', I.keyOf('hacked.org/wp-content/gate.php') + ' 1 2026-05-01', 'nonsense 99 2026-05-01', 'nonsense 0 never'],
}));
assert.deepStrictEqual([list.certs.size, list.addresses.size, list.names.size, list.networks.length], [1, 2, 2, 2]);
assert.ok(!JSON.stringify([...list.names.keys()]).includes('evil'), 'names are only kept as hashes');
assert.throws(() => I.read('{"version":1}'));
assert.throws(() => I.read('{"strayflow":"intel","version":2}'), /newer/);
assert.throws(() => I.read('{"strayflo":"intel","version":1}'), /not a strayflow intel file/);
// lists made before the rename say "flowloom", and still read
const old = JSON.parse(JSON.stringify({ flowloom: 'intel', version: 1, updated: '2026-06-01', labels: [['AsyncRAT C&C', 'abuse.ch SSLBL']], networks: ['91.92.240.0/22'], certs: [CERT.slice(0, 12) + ' 0 2024-02-18'] }));
assert.deepStrictEqual([I.read(JSON.stringify(old)).certs.size, I.read(JSON.stringify(old)).networks.length], [1, 1], 'old marker');
// the built-in list carries both, so copies from before the rename can update from it
const shipped = JSON.parse(require('fs').readFileSync(__dirname + '/../lists/intel.json', 'utf8'));
assert.deepStrictEqual([shipped.strayflow, shipped.flowloom], ['intel', 'intel']);
assert.ok(I.read(JSON.stringify(shipped)).size > 1000);

const flow = (o) => Object.assign({ c: '10.0.0.5', s: '45.9.9.9', sp: 443, proto: 6, svc: '443/tcp', grp: false, first: day('2026-05-25'), last: day('2026-05-25'), bc: 500, bs: 500, start: true, sni: null, http: null }, o);
const judge = (flows, names = {}, intel = [list]) => Array.from(T.analyze(flows, { names, dnsSeen: false, intel }).values());
const tags = (...a) => judge(...a).map((v) => v.tags.filter((t) => t.hit).map((t) => t.id + '+' + t.points + ' ' + t.hit.value).join()).join('|');

assert.strictEqual(tags([flow({ s: '8.1.2.3' })]), '');
assert.strictEqual(tags([flow()]), 'bad-network+30 45.9.0.0/16');
assert.strictEqual(tags([flow({ s: '91.92.243.255' })]), 'bad-network+30 91.92.240.0/22');
assert.strictEqual(tags([flow({ s: '91.92.244.0' })]), '', 'the next address after the network');
assert.strictEqual(tags([flow({ first: day('2025-06-01'), last: day('2025-06-01') })]), '', 'networks change hands');

assert.strictEqual(tags([flow({ sni: 'evil.com' })]), 'known-bad+40 evil.com', 'a bad name on a bad network counts once');

// the lists only add: with them or without them, behavior scores the same
const busy = Array.from({ length: 9 }, (_, i) => flow({ s: '45.77.1.3', sp: 4782, svc: '4782/tcp', tls: 'full', first: day('2026-05-25') + i * 60, last: day('2026-05-25') + i * 60, cert: { self: true, from: 0, to: 1 } }));
const [without] = judge(busy, {}, []), [withIntel] = judge(busy);
assert.deepStrictEqual(withIntel.tags.filter((t) => !t.hit), without.tags);
assert.ok(without.level === 'high' && withIntel.score === Math.min(100, without.score + 40));

// certificates never expire from the list, whatever the server or the date
const cert = { self: false, from: 0, to: 1, sha1: CERT };
assert.strictEqual(tags([flow({ s: '8.1.2.3', cert, first: day('2022-01-01'), last: day('2022-01-01') })]), 'known-cert+60 ' + CERT);
assert.strictEqual(judge([flow({ s: '8.1.2.3', cert })])[0].level, 'high', 'a known certificate is enough by itself');

// addresses: with the right port, and only around the time they were bad
assert.strictEqual(tags([flow({ s: '45.77.1.2', sp: 8080, svc: '8080/tcp' })]), 'known-bad+40 45.77.1.2:8080');
assert.strictEqual(tags([flow({ s: '45.77.1.2' })]), '', 'another port may be another tenant');
assert.strictEqual(tags([flow({ s: '45.77.1.3' })]), 'known-bad+40 45.77.1.3');
for (const [d, want] of [['2026-04-02', 1], ['2026-03-20', 0], ['2026-07-18', 1], ['2026-07-25', 0]]) assert.strictEqual(!!tags([flow({ s: '45.77.1.2', sp: 8080, first: day(d), last: day(d) })]), !!want, d);

assert.strictEqual(judge([flow({ s: '45.77.1.3', sni: 'x.com' })])[0].level, 'medium', 'an address alone is worth a look');

// names
const at = { s: '8.1.2.3' };
assert.strictEqual(tags([flow({ ...at, sni: 'evil.com' })]), 'known-bad+40 evil.com');
assert.strictEqual(tags([flow({ ...at, sni: 'c2.evil.com' })]), 'known-bad+40 evil.com');
assert.strictEqual(tags([flow({ ...at, sni: 'notevil.com' })]), '');
assert.strictEqual(tags([flow(at)], { '8.1.2.3': ['evil.com'] }), 'known-bad+40 evil.com', 'known from DNS');
assert.strictEqual(tags([flow({ ...at, sni: 'nice.com' })], { '8.1.2.3': ['nice.com', 'evil.com'] }), '', 'two sites on one address');
const http = (host, uri) => flow({ ...at, sp: 80, svc: '80/tcp', http: [{ host, uri, method: 'GET', ua: 'Mozilla/5.0' }] });
assert.strictEqual(tags([http('hacked.org', '/wp-content/gate.php?id=7')]), 'known-bad+40 hacked.org/wp-content/gate.php');
assert.strictEqual(tags([http('hacked.org', '/index.html')]), '', 'the rest of a hacked site is fine');
const dns = flow({ s: '10.0.0.1', sp: 53, proto: 17, svc: '53/udp', dns: [{ qname: 'Evil.com', qtype: 'A', answers: [] }] });
assert.strictEqual(judge([dns])[0].tags[0].hit.what, 'lookup', 'asked for, never reached');
assert.strictEqual(tags([dns, flow(at)], { '8.1.2.3': ['evil.com'] }), '|known-bad+40 evil.com', 'reached, so that conversation gets the tag');

// a match is never hidden, even on a site everybody visits
const v = judge([flow({ s: '45.77.1.3' })])[0];
assert.strictEqual(X.shouldHide({ s: '45.77.1.3', c: '10.0.0.5' }, v, [X.parseList('popular.com')], { names: { '45.77.1.3': ['popular.com'] }, resolved: new Set(['45.77.1.3']) }), false);

// ThreatFox: the CSV and JSON exports, and other tables with an indicator column
const csv = '################\r\n# ThreatFox IOCs: recent #\r\n# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference"\r\n' + [
  ['2026-05-20 10:00:00', '1', '45.77.9.9:4782', 'ip:port', 'botnet_cc', 'win.quasar', 'None', 'Quasar "RAT"', '', '100', 'False', ''],
  ['2026-05-20 10:00:00', '2', 'evil.net', 'domain', 'botnet_cc', 'win.x', 'None', 'X, the stealer', '2026-05-22 10:00:00', '75', 'False', ''],
  ['2026-05-20 10:00:00', '3', 'meh.net', 'domain', 'botnet_cc', 'win.x', 'None', 'X', '', '50', 'False', ''],
  ['2026-05-20 10:00:00', '4', 'd41d8cd98f00b204e9800998ecf8427e', 'md5_hash', 'payload', 'win.x', 'None', 'X', '', '100', 'False', ''],
  ['2026-05-20 10:00:00', '5', 'victim.org', 'domain', 'payload_delivery', 'win.x', 'None', 'X', '', '100', 'True', ''],
  ['2026-05-20 10:00:00', '6', 'popular.com', 'domain', 'payload_delivery', 'win.x', 'None', 'X', '', '100', 'False', ''],
].map((r) => r.map((c) => '"' + c.replace(/"/g, '""') + '"').join(', ')).join('\r\n') + '\r\n# Number of entries: 6\r\n';
assert.ok(I.looksLikeFeed(csv));
const feed = I.readFeed(csv, 'threatfox.csv', broad);
assert.deepStrictEqual([[...feed.addresses.keys()], [...feed.names.keys()], feed.skipped], [['45.77.9.9:4782'], ['evil.net'], 4]);
assert.deepStrictEqual(feed.names.get('evil.net'), { label: 'X, the stealer', source: 'threatfox.csv', first: '2026-05-20', last: '2026-05-22' });
assert.strictEqual(feed.addresses.get('45.77.9.9:4782').label, 'Quasar "RAT"');
assert.strictEqual(tags([flow({ s: '45.77.9.9', sp: 4782, svc: '4782/tcp' }), flow({ ...at, sni: 'a.evil.net' })], {}, [feed, list]), 'known-bad+40 45.77.9.9:4782|known-bad+40 evil.net');
const json = JSON.stringify({ 1: [{ ioc_value: '45.77.9.9:4782', ioc_type: 'ip:port', malware_printable: 'Quasar', first_seen_utc: '2026-05-20 10:00:00', last_seen_utc: null, confidence_level: 100, is_compromised: false }], 2: [{ ioc_value: 'hxxp://a[.]b', ioc_type: 'url', first_seen_utc: null }] }, null, 4);
assert.ok(I.looksLikeFeed(json));
assert.deepStrictEqual([...I.readFeed(json, 'x').addresses.keys()], ['45.77.9.9:4782']);
const api = JSON.stringify({ query_status: 'ok', data: [{ ioc: 'evil.net', ioc_type: 'domain', first_seen: '2026-05-20 10:00:00 UTC', confidence_level: 90 }] });
assert.ok(I.looksLikeFeed(api) && I.readFeed(api, 'x').names.has('evil.net'));
assert.ok(I.readFeed('indicator,family,first,last,source\nevil[.]net,X,2026-05-20,,me\n\n# note\n45.77.9.9:1,Y,2026-05-20,2026-05-21,me', 'x').size === 2);
for (const t of ['example.com\n10.0.0.0/8\n', '# my sites\nexample.com, mine\n', '{"ts":1.5,"id.orig_h":"10.0.0.1","value":"x"}', '#separator \\x09\n', '']) assert.ok(!I.looksLikeFeed(t), JSON.stringify(t));

// session files keep the fingerprint, so a saved capture can still be matched
const f = { ...flow({ cert: { subject: 'CN=x', issuer: 'CN=x', self: true, from: 0, to: 1, names: [], sha256: '00', sha1: CERT } }) };
const pk = { flow: new Int32Array(1), ts: new Float64Array(1), len: new Uint32Array(1), dir: new Uint8Array(1), cnt: null };
const saved = [...S.write({ meta: {}, names: {}, macs: {}, arp: {}, resolved: [], flows: [f], pk }, 'x')].join('\n');
assert.strictEqual(S.read(new TextEncoder().encode(saved)).flows[0].cert.sha1, CERT);

// old lists say so
const on = (d) => I.daysOld(list, Date.parse(d));
assert.deepStrictEqual([on('2026-06-20'), on('2026-07-16'), on('2026-07-17T10:00:00Z'), on('2027-06-01'), on('2026-01-01')], [0, 0, 46, 365, 0]);

// the list that ships
const real = I.read(fs.readFileSync(require.resolve('../lists/intel.json'), 'utf8'));
assert.ok(real.networks.length >= 500 && real.addresses.size >= 100 && real.names.size >= 1000);
assert.ok(real.certs.has('d3ca534e40cc'));
assert.ok(real.networks.every((n) => !I.inRanges('8.8.8.8', [n]) && n[1] - n[0] <= 1 << 22), 'no absurdly large networks');

console.log('all threat intel tests passed');
