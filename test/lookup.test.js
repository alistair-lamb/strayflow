const assert = require('assert');
const L = require('../src/lookup.js');

const urls = (r) => Object.fromEntries(r.items.map((i) => [i.value, i.links.map((l) => l.url)]));

// a public IPv4 address: all four sites, in their own URL formats
const pub = L.forHost('8.8.8.8', []);
assert.deepStrictEqual(urls(pub), { '8.8.8.8': [
  'https://www.virustotal.com/gui/ip-address/8.8.8.8',
  'https://www.abuseipdb.com/check/8.8.8.8',
  'https://urlscan.io/search/#ip%3A%228.8.8.8%22',
  'https://www.shodan.io/host/8.8.8.8',
] });
assert.strictEqual(pub.skipped, null);

// IPv6: colons kept in paths, escaped in the urlscan search
assert.deepStrictEqual(urls(L.forHost('2606:4700:4700::1111', []))['2606:4700:4700::1111'], [
  'https://www.virustotal.com/gui/ip-address/2606:4700:4700::1111',
  'https://www.abuseipdb.com/check/2606:4700:4700::1111',
  'https://urlscan.io/search/#ip%3A%222606%3A4700%3A4700%3A%3A1111%22',
  'https://www.shodan.io/host/2606:4700:4700::1111',
]);

// a name gets the sites that take names, as well as the address
const named = L.forHost('203.0.113.66', ['evil-c2.net.', 'EVIL-C2.net', 'cdn.evil-c2.net']);
assert.deepStrictEqual(urls(named), {
  '203.0.113.66': urls(L.forHost('203.0.113.66', []))['203.0.113.66'],
  'evil-c2.net': ['https://www.virustotal.com/gui/domain/evil-c2.net', 'https://urlscan.io/search/#domain%3A%22evil-c2.net%22'],
  'cdn.evil-c2.net': ['https://www.virustotal.com/gui/domain/cdn.evil-c2.net', 'https://urlscan.io/search/#domain%3A%22cdn.evil-c2.net%22'],
});
assert.strictEqual(L.forHost('198.51.100.1', ['a.com', 'b.com', 'c.com', 'd.com']).items.length, 4, 'the address and three names');

// inside addresses: no address look-ups, but a known public name still gets its own
const inside = {
  '10.1.2.3': 'private', '172.16.0.1': 'private', '172.31.255.255': 'private', '192.168.1.23': 'private',
  '127.0.0.1': 'loopback', '169.254.10.1': 'link-local', '100.64.0.1': 'carrier-grade NAT', '100.127.255.254': 'carrier-grade NAT',
  '224.0.0.251': 'multicast', '239.255.255.250': 'multicast', '255.255.255.255': 'reserved', '0.0.0.0': 'reserved',
  '::1': 'loopback', '::': 'unspecified', 'fe80::1': 'link-local', 'fd12:3456::1': 'unique local', 'fc00::1': 'unique local',
  'ff02::fb': 'multicast', '::ffff:192.168.1.1': 'private', 'fe80::1%en0': 'link-local',
};
for (const [ip, why] of Object.entries(inside)) {
  assert.strictEqual(L.local(ip), why, ip);
  const r = L.forHost(ip, ['files.example-corp.com']);
  assert.deepStrictEqual(r.items.map((i) => i.value), ['files.example-corp.com'], ip);
  assert.strictEqual(r.skipped, why);
}
for (const ip of ['172.15.0.1', '172.32.0.1', '100.63.255.255', '100.128.0.1', '11.0.0.1', '223.255.255.255', '2001:4860:4860::8888', '::ffff:8.8.8.8', 'fec0::1', '2001:db8::1:2:3:4'])
  assert.strictEqual(L.local(ip), null, ip);
assert.deepStrictEqual(L.v6('::ffff:1.2.3.4'), [0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304]);
for (const bad of ['1.2.3', '256.1.1.1', '01.2.3.4', '1::2::3', '12345::1', '1:2:3:4:5:6:7:8:9', 'banana', '']) assert.strictEqual(L.local(bad) === null, false, bad);

// names: only real-looking public hostnames; anything from the capture that isn't one is left out
for (const bad of ['printer.local', 'nas.lan', 'dc01.corp', 'x.home.arpa', '1.168.192.in-addr.arpa', 'localhost', 'singlelabel', '1.2.3.4', '::1',
  'evil.com/path', 'a b.com', 'x".com', '-bad.com', 'example.123', 'javascript:alert(1)'])
  assert.strictEqual(L.hostname(bad), null, bad);
assert.strictEqual(L.hostname('Sub_Domain.Example.co.uk.'), 'sub_domain.example.co.uk');
assert.deepStrictEqual(L.forHost('10.0.0.5', ['wpad', 'printer.local']), { items: [], skipped: 'private' });
// every link is https to the site itself; nothing from the capture can change where it goes
for (const r of [pub, named]) for (const i of r.items) for (const l of i.links) assert.match(l.url, /^https:\/\/(www\.virustotal\.com|www\.abuseipdb\.com|urlscan\.io|www\.shodan\.io)\//);
console.log('all look-up link tests passed');
