const fs = require('fs');
const assert = require('assert');
const X = require('../src/exclude.js');

const L = X.parseList('# mine\nExample.com\n*.cdn.net.\n203.0.113.7\n198.51.100.0/24 # lab\n2001:db8::1\n!docs.example.com\nnot a domain\n999.1.1.1/8\r\n\n');
assert.deepStrictEqual([[...L.domains], [...L.ips], L.ranges.length, [...L.keep], L.size, L.skipped],
  [['example.com', 'cdn.net'], ['203.0.113.7', '2001:db8::1'], 1, ['docs.example.com'], 6, 2]);

const ip = '192.0.2.1';
const ctx = (names, resolved = true) => ({ names: { [ip]: names }, resolved: new Set(resolved ? [ip] : []) });
const conv = (o) => Object.assign({ c: '10.0.0.5', s: ip }, o);
const why = (names, o, resolved) => X.match(conv(o), [L], ctx(names, resolved));
assert.strictEqual(why(['example.com']), 'dns');
assert.strictEqual(why(['a.b.example.com']), 'dns', 'subdomains');
assert.strictEqual(why(['notexample.com']), null, 'whole labels only');
assert.strictEqual(why(['example.com.evil.net']), null);
assert.strictEqual(why(['docs.example.com']), null, 'exception');
assert.strictEqual(why(['x.docs.example.com']), null, 'below an exception');
assert.strictEqual(why(['example.com', 'evil.net']), null, 'every name must be listed');
assert.strictEqual(why(['example.com'], {}, false), 'claimed');
assert.strictEqual(why([]), null, 'no name, no match');
assert.strictEqual(why([], { s: '203.0.113.7' }), 'ip');
assert.strictEqual(why([], { s: '198.51.100.255' }), 'ip');
assert.strictEqual(why([], { s: '198.51.101.0' }), null);
assert.strictEqual(why([], { c: '198.51.100.3' }), 'ip', 'source side too');
assert.strictEqual(why([], { s: '2001:db8::1' }), 'ip');

// networks only their owner uses: a fallback for connections without a name
const owners = X.parseList(fs.readFileSync(__dirname + '/../lists/owner-networks.txt', 'utf8'));
assert.strictEqual(owners.skipped, 0);
const own = (s, names = {}) => X.match({ c: '10.0.0.5', s }, [L], { names, resolved: new Set(), owners });
assert.strictEqual(own('142.251.45.14'), 'owner');
assert.strictEqual(own('17.57.144.119'), 'owner');
assert.strictEqual(own('142.251.210.142', { '142.251.210.142': ['script.google.com'] }), null, 'a name outranks the network');
for (const rented of ['34.64.0.1', '104.18.32.47', '151.101.2.137', '3.5.140.2', '20.50.2.1']) assert.strictEqual(own(rented), null, rented);
assert.strictEqual(X.shouldHide({ c: '10.0.0.5', s: '142.251.45.14' }, { level: 'low', tags: [{ warn: true }] }, [L], { names: {}, resolved: new Set(), owners }), true, 'low on an owner network');
assert.strictEqual(X.shouldHide({ c: '10.0.0.5', s: '142.251.45.14' }, { level: 'medium', tags: [{ warn: true }] }, [L], { names: {}, resolved: new Set(), owners }), false, 'medium on an owner network');

// suspicious traffic stays visible
const verdict = (level, warn) => ({ level, tags: warn ? [{ id: 'x', warn: true }] : [] });
const hide = (v, resolved) => X.shouldHide(conv(), v, [L], ctx(['example.com'], resolved));
assert.strictEqual(hide(verdict('low')), true);
assert.strictEqual(hide(verdict('medium', true)), true, 'a real DNS answer for a listed site');
assert.strictEqual(hide(verdict('high', true)), false);
assert.strictEqual(hide(verdict('low'), false), true);
assert.strictEqual(hide(verdict('low', true), false), true, 'a low tag on a listed SNI name (DNS over HTTPS, app polling)');
assert.strictEqual(hide(verdict('medium', true), false), false, 'a possibly faked SNI does not buy cover at medium');
assert.strictEqual(hide({ level: 'low', tags: [{ id: 'known-bad', warn: true }] }, false), false, 'a threat list hit always shows');

assert.strictEqual(hide({ level: 'low', tags: [{ id: 'self-signed', warn: true }] }), false, 'a listed site with a self-signed certificate');

// the built-in list
const S = X.parseList(fs.readFileSync(__dirname + '/../lists/top-sites.txt', 'utf8'));
const dyn = fs.readFileSync(__dirname + '/../lists/dynamic-dns.txt', 'utf8').split('\n').filter((l) => l && l[0] !== '#');
assert.strictEqual(S.domains.size, 10000);
assert.strictEqual(S.skipped, 0);
assert(S.keep.has('docs.google.com'));
for (const d of ['googleusercontent.com', 'sharepoint.com', 'github.com', 'dropbox.com', 'discord.com', 'amazonaws.com', 'cloudfront.net', 'workers.dev', ...dyn]) assert(!S.domains.has(d), d + ' must not be hidden');
// the list that ships: plenty of ordinary sites, and none where a stranger can host files, run servers or take over a machine
const shipped = X.parseList(require('fs').readFileSync(require.resolve('../lists/top-sites.txt'), 'utf8'));
assert.ok(shipped.domains.size >= 9500);
for (const d of 'google.com microsoft.com apple.com netflix.com wikipedia.org fbcdn.net windowsupdate.com icloud.com'.split(' ')) assert.ok(shipped.domains.has(d), d);
for (const d of ('gofile.io pcloud.com mega.nz dropbox.com justpaste.it pastebin.com telegra.ph github.com discord.com telegram.org amazonaws.com myqcloud.com oraclecloud.com workers.dev ' +
  'action1.com anydesk.com teamviewer.com splashtop.com realvnc.com remotepc.com visualstudio.com ngrok.io sharefile.com com.be').split(' ')) assert.ok(!shipped.domains.has(d), d);
for (const d of 'drive.google.com docs.google.com remotedesktop.google.com storage.googleapis.com'.split(' ')) assert.ok(shipped.keep.has(d), d);

console.log('all exclusion list tests passed');
