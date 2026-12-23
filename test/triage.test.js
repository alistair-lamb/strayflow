const fs = require('fs');
const assert = require('assert');
const P = require('../src/parser.js');
const T = require('../src/triage.js');

// a minimal session, as the viewer hands them to triage
const flow = (o) => Object.assign({ c: '10.0.0.5', s: '203.0.113.9', sp: 443, proto: 6, svc: '443/tcp', grp: false, first: 0, bc: 500, bs: 500, start: true, sni: null, http: null }, o);
const every = (gap, n, o) => Array.from({ length: n }, (_, i) => flow(Object.assign({ first: i * gap, bc: 300 * (i + 1) }, o)));   // growing sizes, so only timing counts
const ids = (flows, ctx) => {
  const r = T.analyze(flows, Object.assign({ names: {}, dnsSeen: true }, ctx));
  assert.strictEqual(r.size, 1, 'expected one conversation');
  return Array.from(r.values())[0].tags.map((t) => t.id);
};
const judge1 = (flows, ctx) => Array.from(T.analyze(flows, Object.assign({ names: {}, dnsSeen: true }, ctx)).values())[0];
const named = { names: { '203.0.113.9': ['example.com'] } };

// periodic
assert.deepStrictEqual(ids(every(60, 5), named), ['periodic']);
assert.deepStrictEqual(ids(every(60, 4), named), [], 'four sessions are too few');
assert.deepStrictEqual(ids(every(1, 20), named), [], 'gaps under two seconds are bursts, not beacons');
assert.deepStrictEqual(ids(every(60, 10, { grp: true }), named), [], 'broadcast is periodic by design');
const JITTER = [-.7, .3, .9, -.2, .5, -1, .1, -.5, .8, -.3, .6, -.8];   // fixed, so the test never flickers
const jittered = (j, n = 12) => { let t = 0; return JITTER.slice(0, n - 1).reduce((s, x) => s.concat(t += 60 * (1 + x * j)), [0]); };
const beacon = (j, n, o) => jittered(j, n).map((first) => flow(Object.assign({ first }, o)));
assert.strictEqual(T.periodicity(jittered(0.05)).steady, true);
for (const j of [0.15, 0.2, 0.3, 0.4]) assert.strictEqual(T.periodicity(jittered(j)).steady, false, j * 100 + '% jitter is still a beacon');
assert.strictEqual(T.periodicity(jittered(0.3, 7)), null, 'too few sessions to be sure');
const vary = (f, i) => Object.assign(f, { bc: 300 * (i + 1) });
assert.deepStrictEqual(ids(beacon(0.3).map(vary), named), ['jittered']);
assert.deepStrictEqual(ids(beacon(0.3, 12, { bs: 2e6 }).map(vary), named), [], 'video chunks');
assert.strictEqual(T.periodicity([0, 60, 300, 310, 900, 905]), null, 'irregular');
assert.strictEqual(T.periodicity([240, 0, 180, 60, 120]).med, 60, 'order of sessions does not matter');
const p = T.periodicity([0, 60, 120, 180, 240, 300, 360, 420, 480, 1000]);
assert.deepStrictEqual([p.med, p.within, p.of], [60, 8, 9], 'one missed check-in is tolerated');

// same size
assert.deepStrictEqual(ids([0, 7, 90, 95, 300].map((first) => flow({ first, bc: 700 + first / 10 })), named), ['same-size']);
assert.deepStrictEqual(ids([0, 7, 90, 95, 300].map((first) => flow({ first, bc: 700 + first * 10 })), named), []);
assert.deepStrictEqual(ids([0, 7, 90, 95, 300].map((first) => flow({ first, bc: 9000 })), named), [], 'not small');

// no DNS lookup
assert.deepStrictEqual(ids([flow()]), ['no-dns']);
assert.deepStrictEqual(ids([flow()], named), []);
assert.deepStrictEqual(ids([flow()], { dnsSeen: false }), [], 'no DNS in the capture proves nothing');
assert.deepStrictEqual(ids([flow({ start: false })]), [], 'already open when the capture began');
assert.deepStrictEqual(ids([flow({ start: false }), flow()]), ['no-dns'], 'a later session was seen from the start');
assert.deepStrictEqual(ids([flow({ sni: 'example.com' })]), []);
assert.deepStrictEqual(ids([flow({ s: '192.168.1.9' })]), [], 'private address');
assert.deepStrictEqual(ids([flow({ sp: 53, svc: '53/udp', proto: 17 })]), [], 'DNS itself');
assert.deepStrictEqual(ids([flow({ proto: 1, svc: 'icmp' })]), [], 'ICMP');

assert.deepStrictEqual(ids([flow({ http: [{ method: 'POST', host: '203.0.113.9', ua: 'Mozilla/5.0' }] })], { dnsSeen: false }), ['no-dns', 'http'], 'a bare IP in the Host header proves it');
assert.deepStrictEqual(ids([flow({ http: [{ method: 'GET', host: '203.0.113.9:8080', ua: 'Mozilla/5.0' }] })], { dnsSeen: false }), ['no-dns', 'http']);
assert.deepStrictEqual(ids([flow({ http: [{ method: 'GET', host: 'example.com', ua: 'Mozilla/5.0' }] })], { dnsSeen: false }), ['http']);

// check-ins inside one connection
const ticks = (n, step, extra = []) => Array.from({ length: n }, (_, i) => i * step + (i % 3) * 0.1).concat(extra).sort((a, b) => a - b);
assert.deepStrictEqual(ids([flow({ beats: ticks(12, 5) })], { dnsSeen: false }), ['heartbeat']);
assert.strictEqual(judge1([flow({ beats: ticks(12, 5) })], named).tags[0].warn, true, 'a name alone does not excuse a timer');
const popularCtx = { names: { '203.0.113.9': ['chat.example.com'] }, dnsSeen: true, popular: T.parseDomains('example.com') };
assert.deepStrictEqual(ids([flow({ beats: ticks(12, 5) })], popularCtx), [], 'a well-known popular service');
assert.deepStrictEqual(ids([flow({ beats: ticks(12, 5) })], { ...popularCtx, names: { '203.0.113.9': ['example.com.evil.test'] } }), ['heartbeat'], 'a lookalike name');
assert.deepStrictEqual(ids([flow({ beats: ticks(12, 5), bc: 9e5 })], { dnsSeen: false }), [], 'large transfers are not check-ins');
assert.strictEqual(T.rhythm(ticks(6, 13.5)), null, 'too few');
const busy = T.rhythm(ticks(9, 13.5, [3, 30.4, 47, 60, 88, 101.5]));
assert(busy && Math.abs(busy.med - 13.5) < 0.2, 'other traffic in between');
const twice = T.rhythm(ticks(16, 13.5, [3, 30.4, 47, 60, 88, 101.5]));
assert(twice && Math.abs(twice.med - 13.5) < 0.2, 'not every second beat');
let seed = 7; const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
let fooled = 0;
for (let i = 0; i < 2000; i++) { let t = 0; if (T.rhythm(Array.from({ length: 10 + (i % 40) }, () => (t += -8 * Math.log(rnd()))))) fooled++; }
assert(fooled <= 10, 'random beats passed ' + fooled + ' times in 2000');

// port 443 without TLS
assert.deepStrictEqual(ids([flow({ opens: 'other' })], named), ['plain-443']);
assert.deepStrictEqual(ids([flow({ opens: 'tls' })], named), []);
assert.deepStrictEqual(ids([flow({ opens: null })], named), [], 'joined midway');
assert.deepStrictEqual(ids([flow({ opens: 'other', sp: 8443, svc: '8443/tcp' })], named), []);

// TLS without a server name
assert.deepStrictEqual(ids([flow({ tls: 'full' })], named), ['no-sni']);
assert.deepStrictEqual(ids([flow({ tls: 'partial' })], named), [], 'an incomplete hello proves nothing');
assert.deepStrictEqual(ids([flow({ tls: 'partial' })]), [], 'not even that the name was missing');
assert.deepStrictEqual(ids([flow({ tls: 'full' }), flow({ tls: 'full', sni: 'example.com' })], named), []);
assert.deepStrictEqual(ids([flow({ tls: 'full', sp: 587, svc: '587/tcp' })], named), [], 'mail servers often skip it');
assert.deepStrictEqual(ids([flow({ tls: 'full', s: '10.0.0.9', sp: 4790 })]), [], 'private address');

// certificates
const day = 86400, cert = (days, self = false, age = 30) => ({ self, from: -age * day, to: (days - age) * day });
assert.deepStrictEqual(ids([flow({ cert: cert(365, true) })], named), ['self-signed']);
assert.deepStrictEqual(ids([flow({ cert: cert(3650) })], named), ['long-cert']);
assert.deepStrictEqual(ids([flow({ cert: cert(9999, true) })], named), ['self-signed'], 'not counted twice');
assert.deepStrictEqual(ids([flow({ cert: cert(398) })], named), []);
assert.deepStrictEqual(ids([flow({ cert: cert(90, false, 1) })], named), ['new-cert']);
assert.deepStrictEqual(ids([flow({ cert: cert(90, false, 0) })], named), ['new-cert'], 'issued the same day');
assert.deepStrictEqual(ids([flow({ cert: cert(90, false, 4) })], named), [], 'four days old');
assert.deepStrictEqual(ids([flow({ cert: cert(90, false, 1) })], { ...named, popular: new Set(['example.com']) }), [], 'a popular site renewing');
assert.deepStrictEqual(ids([flow({ cert: cert(90, true, 1) })], named), ['self-signed'], 'not counted on top of self-signed');
assert.deepStrictEqual(ids([flow({ cert: cert(90, false, 1), s: '192.168.1.1' })]), [], 'private address');
assert.strictEqual(judge1([flow({ cert: cert(90, false, 1) })], named).tags[0].age, day);
assert.deepStrictEqual(ids([flow({ cert: cert(365, true), s: '192.168.1.1' })]), [], 'a router at home');

// TLS on an unusual port
assert.deepStrictEqual(ids([flow({ tls: 'full', sni: 'example.com', sp: 4782, svc: '4782/tcp' })], named), ['tls-port', 'tool-port'], 'Quasar\'s own port, too');
assert.deepStrictEqual(ids([flow({ tls: 'full', sni: 'example.com', sp: 8443, svc: '8443/tcp' })], named), []);

// dynamic DNS
const dynDns = T.parseDomains('# comment\nduckdns.org\n\nDDNS.net\n');
assert.deepStrictEqual([...dynDns], ['duckdns.org', 'ddns.net']);
assert.deepStrictEqual(ids([flow()], { names: { '203.0.113.9': ['evil.duckdns.org'] }, dynDns }), ['dyn-dns']);
assert.deepStrictEqual(ids([flow()], { names: { '203.0.113.9': ['notduckdns.org'] }, dynDns }), [], 'whole labels only');

// upload heavy and cleartext HTTP
assert.deepStrictEqual(ids([flow({ bc: 2e6, bs: 1e5 })], named), ['upload']);
assert.deepStrictEqual(ids([flow({ bc: 2e6, bs: 1e6 })], named), []);
assert.deepStrictEqual(ids([flow({ bc: 6e5 }), flow({ bc: 6e5 })], named), ['upload'], 'sessions add up');
assert.deepStrictEqual(ids([flow({ http: [{ method: 'GET', ua: 'Mozilla/5.0' }] })], named), ['http']);

// user agents
const at = Date.parse('2026-12-01T00:00:00Z') / 1000;
const asked = (ua, o) => [flow(Object.assign({ sp: 80, svc: '80/tcp', http: [{ t: at, method: 'GET', host: 'example.com', uri: '/', ua }] }, o))];
const chrome = (v) => `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v}.0.0.0 Safari/537.36`;
assert.deepStrictEqual(ids(asked(null), named), ['no-ua', 'http']);
assert.deepStrictEqual(ids(asked(''), named), ['no-ua', 'http'], 'Zeek logs a missing one as empty');
assert.deepStrictEqual(ids([flow({ sp: 80, svc: '80/tcp', http: [{ t: at, method: 'GET', uri: '/', ua: null, cut: true }] })], named), ['http'], 'the headers went on in the next packet');
assert.deepStrictEqual(ids(asked(null, { s: '192.168.1.9' }), named), ['http'], 'devices at home');
const check = (host, uri) => [flow({ sp: 80, svc: '80/tcp', http: [{ t: at, method: 'GET', host, uri, ua: null }] })];
assert.deepStrictEqual(ids(check('www.msftconnecttest.com', '/connecttest.txt'), named), ['http'], "Windows' connectivity check");
assert.deepStrictEqual(ids(check('www.msftconnecttest.com', '/payload.bin'), named), ['no-ua', 'http'], 'the right site, another page');
assert.deepStrictEqual(ids(check('msftconnecttest.evil.example', '/connecttest.txt'), named), ['no-ua', 'http'], 'a lookalike site');
assert.deepStrictEqual(ids(asked('curl/8.4.0'), named), ['script-ua', 'http']);
assert.deepStrictEqual(ids(asked('Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.1'), named), ['script-ua', 'http']);
assert.deepStrictEqual(ids(asked('Homebrew/4.2.0 (Macintosh; arm64 Mac OS X 14.2) curl/8.4.0'), named), ['http'], 'a package manager names itself');
assert.deepStrictEqual(judge1(asked('python-requests/2.31.0'), named).tags[0].tool, 'Python');
assert.deepStrictEqual(ids(asked(chrome(142)), named), ['http'], 'current');
assert.deepStrictEqual(ids(asked(chrome(135)), named), ['http'], 'under two years old');
assert.deepStrictEqual(ids(asked(chrome(70)), named), ['old-browser', 'http']);
assert.deepStrictEqual(judge1(asked(chrome(70)), named).tags[0].browser, { name: 'Chrome', v: 70, year: 2018 });
assert.deepStrictEqual(judge1(asked(chrome(190)), named).tags[0].browser, { name: 'Chrome', v: 190, future: true });
assert.deepStrictEqual(ids(asked('Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:91.0) Gecko/20100101 Firefox/91.0'), named), ['old-browser', 'http']);
assert.deepStrictEqual(ids(asked('Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)'), named), ['old-browser', 'http']);
assert.deepStrictEqual(ids(asked('Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; Win64; x64; Trident/7.0; .NET4.0C; .NET4.0E)'), named), ['http'], 'Windows apps still send this');
assert.deepStrictEqual(ids(asked('Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko'), named), ['http'], 'and this');
assert.strictEqual(T.oldBrowser(chrome(70), 0), null, 'no real clock, no verdict');

// a proxy tunnel, encrypted DNS and video calls
const tunnelled = [flow({ sp: 80, svc: '80/tcp', tls: 'full', sni: 'proxy.example', http: [{ t: at, method: 'CONNECT', host: 'proxy.example:443', uri: 'proxy.example:443', ua: null }] })];
assert.deepStrictEqual(ids(tunnelled, named), [], 'HTTP CONNECT, then TLS inside');
assert.deepStrictEqual(ids([flow({ sp: 8999, svc: '8999/tcp', tls: 'full', sni: 'odd.example' })], named), ['tls-port'], 'without the tunnel it still counts');
assert.deepStrictEqual(ids([flow({ s: '1.1.1.1', tls: 'full', start: true })], { names: {}, dnsSeen: true }), [], 'encrypted DNS to a public resolver');
assert.deepStrictEqual(ids([flow({ s: '203.0.113.9', tls: 'full', start: true })], { names: {}, dnsSeen: true }), ['no-dns', 'no-sni'], 'any other bare address');
assert.deepStrictEqual(ids([flow({ proto: 17, sp: 3478, svc: '3478/udp', start: true, stun: true })], { names: {}, dnsSeen: true }), [], 'a video call');
assert.deepStrictEqual(ids([flow({ proto: 17, sp: 3478, svc: '3478/udp', start: true })], { names: {}, dnsSeen: true }), ['no-dns'], 'the port alone proves nothing');
assert.deepStrictEqual(ids([flow({ proto: 17, sp: 8801, svc: '8801/udp', start: true, zoom: true })], { names: {}, dnsSeen: true }), [], 'a Zoom call');

// a password sent in the clear
assert.deepStrictEqual(ids([flow({ sp: 587, svc: '587/tcp', login: 'SMTP' })], named), ['clear-login']);
assert.strictEqual(judge1([flow({ sp: 21, svc: '21/tcp', login: 'FTP' })], named).tags[0].proto, 'FTP');
assert.deepStrictEqual(ids([flow({ s: '192.168.1.9', login: 'FTP' })], named), [], 'the NAS at home');

// the same path asked of several sites
const site = (n, uri, o) => flow(Object.assign({ s: '203.0.113.' + n, sp: 80, svc: '80/tcp', http: [{ t: at, method: 'GET', host: 'site' + n + '.example', uri, ua: 'Mozilla/5.0' }] }, o));
const verdicts = (flows) => Array.from(T.analyze(flows, { names: {}, dnsSeen: true }).values());
const decoys = verdicts([1, 2, 3].map((n) => site(n, '/n8ba/?Bj=' + n + 'abc&x=1')));
assert(decoys.every((v) => v.tags.some((g) => g.id === 'same-path' && g.sites === 3 && g.path === '/n8ba/')), 'three sites, one path');
assert(verdicts([1, 2].map((n) => site(n, '/n8ba/'))).every((v) => !v.tags.some((g) => g.id === 'same-path')), 'two sites are not enough');
assert(verdicts([1, 2, 3].map((n) => site(n, '/favicon.ico'))).every((v) => !v.tags.some((g) => g.id === 'same-path')), 'everyday files');
assert(verdicts([1, 2, 3].map((n) => site(n, '/'))).every((v) => !v.tags.some((g) => g.id === 'same-path')), 'front pages');
assert(verdicts([1, 2, 3].map((n) => site(n, '/n8ba/', { c: '10.0.0.' + n }))).every((v) => !v.tags.some((g) => g.id === 'same-path')), 'three different clients');

// data smuggled out through DNS
const dnsTo = (qs, o) => flow(Object.assign({ s: '192.168.1.1', sp: 53, proto: 17, svc: '53/udp', dns: qs.map(([qname, qtype = 'A', rcode = 0]) => ({ qname, qtype, rcode, answers: [], done: true })) }, o));
const hexName = (i, base) => (i.toString(16).padStart(8, '0') + 'a3f9c2e17b4d5e6f80912ab4c').slice(0, 30) + '.' + base;
assert.strictEqual(T.baseDomain('a.b.example.co.uk'), 'example.co.uk');
assert.strictEqual(T.baseDomain('x.y.example.com.'), 'example.com');
const tun = judge1([dnsTo(Array.from({ length: 25 }, (_, i) => [hexName(i, 'evil-c2.net')]))], {});
assert.deepStrictEqual(tun.tags.map((t) => t.id), ['dns-tunnel']);
assert.deepStrictEqual([tun.tags[0].domain, tun.tags[0].names, tun.tags[0].txt], ['evil-c2.net', 25, false]);
assert.deepStrictEqual(ids([dnsTo(Array.from({ length: 19 }, (_, i) => [hexName(i, 'evil-c2.net')]))], {}), [], 'too few names');
assert.deepStrictEqual(ids([dnsTo(Array.from({ length: 30 }, (_, i) => ['host' + i + '.example.net']))], {}), [], 'many short names');
assert.strictEqual(judge1([dnsTo(Array.from({ length: 30 }, (_, i) => ['k' + i + '.example.net', 'TXT']))], {}).tags[0].txt, true, 'mostly TXT');
assert.deepStrictEqual(ids([dnsTo(Array.from({ length: 25 }, (_, i) => [hexName(i, 'mcafee.com')]))], { popular: new Set(['mcafee.com']) }), [], 'a popular domain');
assert.deepStrictEqual(ids([dnsTo(Array.from({ length: 25 }, (_, i) => [hexName(i, 'in-addr.arpa')]))], {}), [], 'reverse lookups');
assert.deepStrictEqual(ids([dnsTo(Array.from({ length: 25 }, (_, i) => [hexName(i, 'evil-c2.net')]), { sp: 5353, svc: '5353/udp' })], {}), [], 'only real DNS');

// a domain generation algorithm hunting for its server
const dga = (n, o) => dnsTo(Array.from({ length: n }, (_, i) => ['qx' + (i * 7919).toString(36) + 'vbk.com', 'A', 3]), o);
const nxv = judge1([dga(12)], {});
assert.deepStrictEqual(nxv.tags.map((t) => t.id), ['nx-burst']);
assert.deepStrictEqual([nxv.tags[0].domains, nxv.tags[0].examples.length], [12, 3]);
assert.deepStrictEqual(ids([dga(9)], {}), [], 'nine are too few');
assert.deepStrictEqual(ids([dnsTo(Array.from({ length: 12 }, (_, i) => ['a' + i + '.one-site.com', 'A', 3]))], {}), [], 'one domain, many names');
assert.deepStrictEqual(ids([dnsTo(Array.from({ length: 12 }, (_, i) => ['randomlabel' + i, 'A', 3]))], {}), [], 'Chrome\'s single-label probes');
assert.deepStrictEqual(ids([dnsTo(Array.from({ length: 12 }, (_, i) => ['printer' + i + '.localdomain', 'A', 3]))], {}), [], 'local search suffixes');
assert.deepStrictEqual(ids([dnsTo(Array.from({ length: 12 }, (_, i) => ['qx' + i + 'vbk.com', 'A', 0]))], {}), [], 'domains that do exist');

// moving around inside the network
const inside = (host, sp, o) => flow(Object.assign({ c: '10.0.0.5', s: '10.0.0.' + host, sp, svc: sp + '/tcp', proto: 6 }, o));
const sweep = verdicts(Array.from({ length: 8 }, (_, i) => inside(20 + i, 445)));
assert(sweep.every((v) => v.tags.some((g) => g.id === 'admin-sweep' && g.hosts === 8)), 'SMB to eight machines');
assert(verdicts(Array.from({ length: 7 }, (_, i) => inside(20 + i, 445))).every((v) => !v.tags.length), 'seven are fine');
assert(verdicts(Array.from({ length: 8 }, (_, i) => inside(20 + i, 80))).every((v) => !v.tags.length), 'not an admin port');
assert(verdicts(Array.from({ length: 8 }, (_, i) => inside(20 + i, 445, { c: '10.0.0.' + (100 + i) }))).every((v) => !v.tags.length), 'eight different clients');
assert(verdicts(Array.from({ length: 8 }, (_, i) => inside(20 + i, 5353, { proto: 17, svc: '5353/udp' }))).every((v) => !v.tags.length), 'UDP discovery');
const scan = verdicts(Array.from({ length: 50 }, (_, i) => inside(9, 1000 + i)));
assert(scan.every((v) => v.tags.some((g) => g.id === 'port-scan' && g.ports === 50)), 'fifty ports on one server');
assert(verdicts(Array.from({ length: 49 }, (_, i) => inside(9, 1000 + i))).every((v) => !v.tags.length), 'forty-nine are fine');
assert(verdicts(Array.from({ length: 50 }, (_, i) => inside(9 + i, 1000))).every((v) => !v.tags.length), 'one port on fifty servers');

// password guessing
const tries = (n, o) => Array.from({ length: n }, (_, i) => flow(Object.assign({ s: '10.0.0.9', sp: 22, svc: '22/tcp', first: i * 3, last: i * 3 + 1.5, bc: 900, bs: 1400 }, o)));
const guessed = (flows) => ids(flows).includes('brute-force');   // guessing tools also keep a rhythm, so other tags come along
assert(guessed(tries(20)));
assert.strictEqual(judge1(tries(25)).tags.find((t) => t.id === 'brute-force').tries, 25);
assert(!guessed(tries(19)), 'nineteen are fine');
assert(!guessed(tries(20, { sp: 8080, svc: '8080/tcp' })), 'not a login service');
assert(!guessed(tries(20, { bs: 5e6 })), 'big transfers');
assert(!guessed(tries(20).map((f, i) => Object.assign(f, { last: f.first + (i < 10 ? 1 : 600) }))), 'mostly real sessions');

// Kerberoasting
const kdc = (reqs) => flow({ s: '10.0.0.2', sp: 88, svc: '88/tcp', krb: reqs.map(([sname, etypes]) => ({ t: 0, msg: 'TGS', sname, etypes })) });
const spn = (n) => 'MSSQLSvc/sql' + n + '.corp.local:1433';
const roasted = judge1([kdc([1, 2, 3].map((n) => [spn(n), [23]]))]);
assert.deepStrictEqual(roasted.tags.map((t) => t.id), ['kerberoast']);
assert.deepStrictEqual([roasted.tags[0].services, roasted.level], [3, 'medium']);
assert.deepStrictEqual(ids([kdc([1, 2].map((n) => [spn(n), [23]]))]), [], 'two are not enough');
assert.deepStrictEqual(ids([kdc([1, 2, 3].map((n) => [spn(n), [18, 17, 23, 24, -135]]))]), [], 'Windows asking for AES first');
assert.deepStrictEqual(ids([kdc([1, 2, 3].map((n) => ['krbtgt/CORP' + n, [23]]))]), [], 'renewing the logon ticket');
assert.deepStrictEqual(ids([kdc([1, 1, 1].map((n) => [spn(n), [23]]))]), [], 'one service, asked three times');

// LLMNR and NetBIOS poisoning
const answer = (by, name, o) => flow(Object.assign({ c: by, s: '10.0.0.' + (30 + name.length), sp: 50000 + name.length, svc: '5355/udp', proto: 17, answered: [{ t: 0, by, name, via: 'LLMNR' }] }, o));
const poisoned = verdicts(['fileserv', 'printr', 'sharepoint2'].map((n) => answer('10.0.0.66', n)));
assert(poisoned.every((v) => v.tags.some((g) => g.id === 'name-poison' && g.names === 3 && g.by === '10.0.0.66')), 'three names');
assert(verdicts([answer('10.0.0.66', 'wpad')]).every((v) => v.tags.some((g) => g.id === 'name-poison')), 'wpad');
assert(verdicts([answer('10.0.0.7', 'laptop7'), answer('10.0.0.7', 'laptop7', { s: '10.0.0.40' })]).every((v) => !v.tags.length), 'a machine answering for itself');
assert(verdicts(['a1', 'b22', 'c333'].map((n, i) => answer('10.0.0.' + (70 + i), n))).every((v) => !v.tags.length), 'three machines, one name each');

// a connection hidden in pings
const pings = (n, size, o) => [flow(Object.assign({ proto: 1, sp: 0, svc: 'icmp', icmp: { 8: n, 0: n }, pc: n, ps: n, bc: n * size, bs: n * size }, o))];
assert.deepStrictEqual(judge1(pings(30, 500), named).tags.find((t) => t.id === 'icmp-tunnel'), { id: 'icmp-tunnel', warn: true, echoes: 30, avg: 500, points: 35 });
assert(!ids(pings(30, 98), named).includes('icmp-tunnel'), 'ordinary pings');
assert(!ids(pings(19, 1400), named).includes('icmp-tunnel'), 'a short MTU test');
assert(ids(pings(600, 98), named).includes('icmp-tunnel'), 'small, but adds up');
assert(!ids(pings(30, 500, { icmp: { 0: 30 } }), named).includes('icmp-tunnel'), 'only replies');

// pass the hash, and admin shares
const smbTo = (host, smb, o) => inside(host, 445, Object.assign({ smb: Object.assign({ ntlm: null, kerberos: false, shares: [] }, smb) }, o));
const pth = verdicts(Array.from({ length: 5 }, (_, i) => smbTo(40 + i, { ntlm: 'CORP\\svc_backup' })));
assert(pth.every((v) => v.tags.some((g) => g.id === 'ntlm-spread' && g.hosts === 5 && g.account === 'CORP\\svc_backup')), 'NTLM to five machines');
assert(verdicts(Array.from({ length: 4 }, (_, i) => smbTo(40 + i, { ntlm: 'CORP\\me' }))).every((v) => !v.tags.length), 'four are fine');
assert(verdicts(Array.from({ length: 5 }, (_, i) => smbTo(40 + i, { kerberos: true }))).every((v) => !v.tags.length), 'Kerberos everywhere');
assert.deepStrictEqual(judge1([smbTo(9, { shares: ['IPC$', 'ADMIN$'] })]).tags.map((t) => [t.id, t.share]), [['admin-share', 'ADMIN$']]);
assert.deepStrictEqual(ids([smbTo(9, { shares: ['C$'] })]), ['admin-share']);
assert.deepStrictEqual(ids([smbTo(9, { shares: ['IPC$', 'PUBLIC', 'MEDIA$X'] })]), [], 'ordinary shares');

// what a client asked for over SMB named pipes, and ping sweeps
const piped = (pipes) => judge1([smbTo(9, { pipes })]).tags.map((t) => [t.id, t.warn]);
assert.deepStrictEqual(piped(['svcctl']), [['remote-service', true]]);
assert.deepStrictEqual(piped(['atsvc']), [['remote-task', true]]);
assert.deepStrictEqual(piped(['srvsvc', 'samr', 'winreg']), [['share-enum', false], ['account-enum', false], ['remote-registry', false]]);
assert.deepStrictEqual(piped(['lsarpc', 'netlogon']), [], 'everyday Windows');
assert.strictEqual(judge1([smbTo(9, { pipes: ['srvsvc', 'samr'] })]).level, 'low', 'discovery alone stays low');
const echo = (host, o) => flow(Object.assign({ c: '10.0.0.5', s: '10.0.0.' + host, proto: 1, sp: 0, svc: 'icmp', icmp: { 8: 1, 0: 1 }, pc: 1, ps: 1, bc: 98, bs: 98 }, o));
assert(verdicts(Array.from({ length: 10 }, (_, i) => echo(100 + i))).every((v) => v.tags.some((g) => g.id === 'ping-sweep' && g.hosts === 10)), 'ten machines');
assert(verdicts(Array.from({ length: 9 }, (_, i) => echo(100 + i))).every((v) => !v.tags.length), 'nine are fine');
assert(verdicts(Array.from({ length: 10 }, (_, i) => echo(100 + i, { s: '198.51.100.' + i }))).every((v) => !v.tags.length), 'outside addresses');

// Windows RPC and Kerberos, judged per client and server pair
const rpcTo = (sp, rpc, o) => flow(Object.assign({ s: '10.0.0.2', sp, svc: sp + '/tcp', rpc }, o));
const tagsOf = (flows) => verdicts(flows).map((v) => v.tags.map((t) => t.id));
const kdcUp = flow({ s: '10.0.0.2', sp: 88, svc: '88/tcp', ps: 1 });
assert(tagsOf([rpcTo(49667, { drsuapi: { calls: 2, ops: { 3: 2 } } })])[0].includes('dcsync'), 'replication from a workstation');
assert(!tagsOf([rpcTo(49667, { drsuapi: { calls: 2, ops: { 3: 2 } } }, { c: '10.0.0.3' }), flow({ s: '10.0.0.3', sp: 88, svc: '88/tcp', ps: 1, c: '10.0.0.9' })])[0].includes('dcsync'), 'one DC replicating from another');
assert(!tagsOf([rpcTo(49667, { drsuapi: { calls: 1, ops: { 12: 1 } } })])[0].includes('dcsync'), 'name lookups only');
assert(tagsOf([rpcTo(49668, { netlogon: { calls: 40, ops: { 4: 20, 26: 20 } } })])[0].includes('zerologon'));
assert(!tagsOf([rpcTo(49668, { netlogon: { calls: 2, ops: { 4: 1, 26: 1 } } })])[0].includes('zerologon'), 'one secure channel');
assert(tagsOf([rpcTo(445, { spoolss: { calls: 1, ops: { 65: 1 } } }), kdcUp])[0].includes('printer-bug'), 'spooler on a DC');
assert(tagsOf([rpcTo(445, { spoolss: { calls: 1, ops: { 65: 1 } } }), flow({ c: '10.0.0.2', s: '10.0.0.5', sp: 445, svc: '445/tcp' })])[0].includes('spooler-callback'));
assert.deepStrictEqual(tagsOf([rpcTo(445, { spoolss: { calls: 1, ops: { 65: 1 } } })]), [[]], 'a print server, no callback seen');
assert(tagsOf([rpcTo(49683, { svcctl: { calls: 3, ops: { 12: 1 } } }), rpcTo(445, null, { smb: { ntlm: null, kerberos: true, shares: ['ADMIN$'], pipes: [] } })]).every((t) => t.includes('remote-service') && t.includes('admin-share')), 'a PsExec hop reads as one story');
assert(tagsOf([rpcTo(49670, { 'wmi-login': { calls: 1, ops: {} } })])[0].includes('remote-wmi'));
assert(tagsOf([rpcTo(135, { 'dcom-activate': { calls: 1, ops: {} } }), rpcTo(50000, { idispatch: { calls: 3, ops: {} } })])[1].includes('remote-dcom'));
assert(!tagsOf([rpcTo(135, { 'dcom-activate': { calls: 1, ops: {} } })])[0].includes('remote-dcom'), 'activation alone is everyday Windows');
assert(tagsOf([rpcTo(135, { epm: { calls: 60, ops: { 2: 60 } } })])[0].includes('rpc-scan'));
assert(tagsOf([rpcTo(445, { samr: { calls: 3, ops: { 58: 1 } } })])[0].includes('remote-pwd-reset'));
const asReq = (cname, etypes) => ({ t: 0, msg: 'AS', cname, sname: 'krbtgt/CORP', etypes });
assert(tagsOf([flow({ s: '10.0.0.2', sp: 88, svc: '88/udp', proto: 17, krb: 'abcdefgh'.split('').map((u) => asReq(u, [18, 17, 23])) })])[0].includes('kerb-spray'));
assert(!tagsOf([flow({ s: '10.0.0.2', sp: 88, svc: '88/udp', proto: 17, krb: 'abcdefg'.split('').map((u) => asReq(u, [18, 17, 23])) })])[0].includes('kerb-spray'), 'seven accounts');
assert(tagsOf([flow({ s: '10.0.0.2', sp: 88, svc: '88/tcp', krb: [asReq('bob', [23])] })])[0].includes('rc4-logon'), 'overpass the hash');
assert(tagsOf([flow({ s: '10.0.0.2', sp: 88, svc: '88/tcp', krb: [asReq('bob', [18, 17, 23])], krbRep: [{ msg: 'AS', etype: 23 }] })])[0].includes('rc4-downgrade'), 'Skeleton Key');
assert.deepStrictEqual(tagsOf([flow({ s: '10.0.0.2', sp: 88, svc: '88/tcp', krb: [asReq('bob', [18, 17, 23])], krbRep: [{ msg: 'AS', etype: 18 }] })]), [[]], 'an ordinary AES logon');
assert(tagsOf([rpcTo(445, null, { smb: { ntlm: null, kerberos: false, shares: [], pipes: [], ghost: true } })])[0].includes('smbghost'));
assert(tagsOf([flow({ s: '8.8.8.8', sp: 53, svc: '53/tcp', dnsBig: 65526 })], named)[0].includes('sigred'));
// DNS tunneling counts lookups across every resolver a client uses, and TXT needs fewer names
const split = Array.from({ length: 12 }, (_, i) => dnsTo([['l.' + i + '.ns.tunnel-c2.pl', 'TXT']], { s: i % 2 ? '192.168.1.1' : '8.8.8.8', first: i }));
assert(tagsOf(split).every((t) => t.includes('dns-tunnel')), 'twelve TXT names over two resolvers');

// more Active Directory: captures that start mid-connection, DCShadow, DPAPI, logs, DCOM, and C2 odds and ends
assert(tagsOf([rpcTo(49667, { unbound: { calls: 6, ops: { 0: 2, 12: 1, 3: 1 }, sealed: true } })])[0].includes('dcsync'), 'DCSync by its call pattern');
assert(!tagsOf([rpcTo(49667, { unbound: { calls: 6, ops: { 0: 2, 12: 1, 3: 1 }, sealed: false } })])[0].includes('dcsync'), 'not sealed');
assert(!tagsOf([rpcTo(1025, { unbound: { calls: 6, ops: { 0: 2, 12: 1, 3: 1 }, sealed: true } })])[0].includes('dcsync'), 'not a dynamic port');
assert(tagsOf([rpcTo(389, null, { dsa: 'GC/' })])[0].includes('dcshadow'), 'a GC/ service name over LDAP');
assert(tagsOf([rpcTo(49667, { drsuapi: { calls: 1, ops: { 5: 1 } } })])[0].includes('dcshadow'), 'DRSReplicaAdd');
assert(tagsOf([rpcTo(445, null, { dpapiKey: true })])[0].includes('dpapi-domain-key'));
assert(tagsOf([rpcTo(445, { eventlog: { calls: 1, ops: { 0: 1 } } })])[0].includes('log-clear'));
assert(tagsOf([rpcTo(445, { eventlog6: { calls: 1, ops: { 6: 1 } } })])[0].includes('log-clear'));
assert.deepStrictEqual(judge1([rpcTo(445, { eventlog6: { calls: 2, ops: { 17: 2 } } })]).tags.map((t) => [t.id, t.warn]), [['remote-eventlog', false]], 'reading logs is context');
assert.strictEqual(judge1([rpcTo(135, null, { dcom: 'MMC20.Application' })]).tags.find((t) => t.id === 'remote-dcom').object, 'MMC20.Application');
assert(tagsOf([rpcTo(135, { epm: { calls: 1, ops: { 2: 1 } } }, { bs: 40000 })])[0].includes('rpc-scan'), 'one lookup, everything listed');
assert(!tagsOf([rpcTo(135, { epm: { calls: 1, ops: { 3: 1 } } }, { bs: 400 })])[0].includes('rpc-scan'), 'asking for one service');
const site_ = (name) => ids([flow({ sp: 80, svc: '80/tcp' })], { names: { '203.0.113.9': [name] } });
assert(site_('db54a845.top').includes('random-name'), 'hex');
assert(site_('xkqzvbtrmplkwd.com').includes('random-name'), 'no vowels');
assert(!site_('deadbeef.com').includes('random-name'), 'letters only');
assert(!site_('wonderfulpictures.com').includes('random-name'), 'a real word');
assert(!ids([flow({ sp: 80, svc: '80/tcp' })], { names: { '203.0.113.9': ['db54a845.top'] }, popular: new Set(['db54a845.top']) }).includes('random-name'), 'popular');
const toolOf = (o, ctx = named) => (judge1([flow(o)], ctx).tags.find((t) => t.id === 'tool-port') || {}).tool;
assert.strictEqual(toolOf({ sp: 4444, svc: '4444/tcp' }), 'Metasploit');
assert.strictEqual(toolOf({ sp: 50123, cp: 4444, svc: '50123/tcp' }), 'Metasploit', 'either end, when the start was missed');
assert.strictEqual(toolOf({ sp: 443, cp: 50050, svc: '443/tcp', syn: true }), undefined, 'a random client port is not a tool');
assert.strictEqual(toolOf({ sp: 50050, cp: 51000, svc: '50050/tcp', syn: true }), 'Cobalt Strike team server', 'the server\'s port still is');
assert.strictEqual(toolOf({ sp: 50050, svc: '50050/tcp' }), 'Cobalt Strike team server');
assert.strictEqual(toolOf({ sp: 7707, svc: '7707/tcp' }), 'AsyncRAT');
assert.strictEqual(toolOf({ sp: 2404, svc: '2404/tcp' }), 'Remcos');
assert.strictEqual(toolOf({ s: '10.0.0.40', sp: 2404, svc: '2404/tcp' }, {}), undefined, 'IEC 104 inside a grid network');
assert.strictEqual(toolOf({ sp: 4444, svc: '4444/udp', proto: 17 }), undefined, 'TCP only');

// encrypted DNS keeps its own timer
const ticking = (s) => flow({ s, sp: 443, svc: '443/udp', proto: 17, bc: 20000, beats: Array.from({ length: 20 }, (_, i) => i * 20) });
assert(ids([ticking('203.0.113.9')], named).includes('heartbeat'), 'a timer to an ordinary server');
assert(!ids([ticking('8.8.8.8')], { names: { '8.8.8.8': ['dns.google'] } }).includes('heartbeat'), 'DNS over HTTPS to a public resolver');

// score
const judge = judge1;
assert.deepStrictEqual([judge([flow()], named).score, judge([flow()], named).level], [0, 'low']);
assert.deepStrictEqual([judge([flow()]).score, judge([flow()]).level], [35, 'low'], 'a bare address alone');
assert.deepStrictEqual([judge([flow({ tls: 'full' })]).score, judge([flow({ tls: 'full' })]).level], [55, 'medium']);
assert(Object.entries(T.POINTS).every(([k, p]) => p < T.HIGH || k === 'known-cert'), 'behavior alone is never high from one tag');

// conversations split on source, destination and service
assert.strictEqual(T.analyze([flow(), flow({ c: '10.0.0.6' }), flow({ s: '203.0.113.10' }), flow({ svc: '80/tcp', sp: 80 })], { names: {}, dnsSeen: true }).size, 4);

// the demo capture: the beacon trips every warning, and nothing else public does
const b = fs.readFileSync(__dirname + '/../demo/demo.pcap');
const r = P.parse(b.buffer.slice(b.byteOffset, b.byteOffset + b.length));
for (const f of r.flows) { f.svc = f.sp + '/' + f.proto; f.grp = f.mcast; }
const t = T.analyze(r.flows, { names: r.names, dnsSeen: r.meta.dnsSeen });
const tags = (key) => t.get(key).tags.map((x) => x.id);
assert.deepStrictEqual(tags('192.168.1.23|203.0.113.66|8443/6'), ['periodic', 'no-dns', 'no-sni', 'upload', 'same-size']);
const c2 = t.get('192.168.1.23|203.0.113.66|8443/6');
assert.strictEqual(c2.score, 100, 'capped');
assert(Array.from(t.values()).every((x) => x === c2 || x.score <= 40), 'nothing else comes close');
console.log('all triage tests passed');
