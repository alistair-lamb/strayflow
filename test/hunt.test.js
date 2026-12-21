// Hunt queries: golden files for each pattern in each language, a syntax check of every one, and the command line.
// UPDATE=1 node test/hunt.test.js rewrites the golden files after a deliberate change; read the diff before committing.
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const { spawnSync } = require('child_process');
const H = require('../src/hunt.js');

const dir = path.join(__dirname, 'hunt');
const cases = JSON.parse(fs.readFileSync(path.join(dir, 'cases.json'), 'utf8'));
const EXT = { spl: 'spl', 'spl-zeek': 'zeek.spl', kql: 'kql', cql: 'cql' };

(async () => {
  const { check, kqlParser } = await import('../tools/check_hunt.mjs');
  const expectPattern = { beacon: 'beacon', 'dns-tunnel': 'dns-tunnel', 'nx-burst': 'nx-burst', 'admin-sweep': 'admin-sweep', 'port-scan': 'port-scan',
    'icmp-tunnel': 'icmp-tunnel', kerberoast: 'ioc', 'user-agent': 'ua', cert: 'tls', 'brute-force': 'brute-force' };
  let n = 0;
  for (const [name, k] of Object.entries(cases)) {
    for (const lang of Object.keys(H.LANGS)) {
      const { text, patterns } = H.render(k, lang, { lookback: '30d' });
      assert(patterns.includes(expectPattern[name]), name + ' hunts ' + expectPattern[name]);
      const file = path.join(dir, name + '.' + EXT[lang]);
      if (process.env.UPDATE) fs.writeFileSync(file, text);
      assert.strictEqual(text, fs.readFileSync(file, 'utf8'), 'golden file ' + path.basename(file) + ' (UPDATE=1 to rewrite)');
      const bad = check(text, lang);
      assert.deepStrictEqual(bad.map((b) => b.errs), [], name + ' in ' + lang + ': ' + (bad[0] && bad[0].q));
      n++;
    }
  }
  // every query says what strayflow saw, puts its values first, and the capture's dates come along
  const beacon = H.render(cases.beacon, 'kql').text;
  assert.match(beacon, /^\/\/ strayflow hunt: /);
  assert.match(beacon, /\/\/ Score 100 \(high\): periodic \+20, no-dns \+35/);
  assert.match(beacon, /\/\/ Capture: demo\.pcap, 2026-12-13 03:00:\d\d UTC to /);
  assert.match(beacon, /let dest_ip = "203\.0\.113\.66";\nlet interval = 58\.5;   \/\/ seconds\nlet tolerance = 0\.1;/);
  assert.match(H.render(cases.beacon, 'spl').text, /^``` strayflow hunt: /);
  // the threshold strayflow used is the one hunted for
  assert.match(H.render(cases['port-scan'], 'spl').text, /\| where ports>=50/);
  assert.match(H.render(cases['admin-sweep'], 'kql').text, /let min_hosts = 8;/);
  assert.match(H.render(cases['dns-tunnel'], 'cql').text, /test\(names >= 20\)/);
  assert.match(H.render(cases['user-agent'], 'kql').text, /in \(user_agents\)[\s\S]*version <= 96/);
  // an inside server: the behaviour, not "everyone who talked to the resolver"
  assert(!H.render(cases['dns-tunnel'], 'kql').patterns.includes('ioc'));
  assert.match(H.render(cases.kerberoast, 'kql').text, /read from SMB, RPC, Kerberos or LDAP contents/);
  // a source that doesn't carry a field says so instead of pretending
  assert.match(H.render(cases.cert, 'spl').text, /JA4 isn't in the CIM Certificates model/);
  assert.match(H.render(cases['user-agent'], 'cql').text, /don't carry HTTP user agents/);

  // your own field names
  const { fields, unknown } = H.parseFields('src_ip=LocalIP\n dest_ip = RemoteAddress ; nope=x', 'kql');
  assert.deepStrictEqual([fields, unknown], [{ src_ip: 'LocalIP', dest_ip: 'RemoteAddress' }, ['nope']]);
  const mine = H.render(cases['admin-sweep'], 'kql', { fields: { dest_ip: 'RemoteAddress', net: 'MyNetworkEvents' } }).text;
  assert(mine.includes('MyNetworkEvents') && mine.includes('dcount(RemoteAddress)') && !/RemoteIP\b/.test(mine));
  assert.match(H.render(cases.beacon, 'spl', { lookback: '2w' }).text, /earliest=-2w latest=now/);
  assert.match(H.render(cases.beacon, 'kql', { lookback: '2w' }).text, /let lookback = 14d;/);
  assert.throws(() => H.render(cases.beacon, 'kql', { lookback: 'soon' }), /lookback/);
  assert.throws(() => H.render(cases.beacon, 'sigma'), /unknown query language/);

  // a page's worth: the worst first, and a query shared by several conversations once
  const scan = [1, 2, 3].map((p) => ({ ...cases['port-scan'], svc: p + '/tcp', port: p, tags: cases['port-scan'].tags.filter((t) => t.id === 'port-scan'), score: 35 }));
  const all = H.renderAll([cases.cert, ...scan, cases.beacon], 'spl');
  assert.strictEqual((all.match(/strayflow hunt: port scans/g) || []).length, 1);
  assert.match(all, /The same query covers 2 more flagged conversations/);
  assert(all.indexOf('203.0.113.66') < all.indexOf('203.0.113.200'), 'highest score first');

  // text from the capture can't end a comment early
  const sneaky = { ...cases['user-agent'], domains: ['a```b.example'], uas: ['x\n| delete'] };
  assert.deepStrictEqual(check(H.render(sneaky, 'spl').text, 'spl').map((b) => b.errs), []);
  assert(!/\n\| delete/.test(H.render(sneaky, 'kql').text));

  // the command line
  const run = (args) => spawnSync(process.execPath, [path.join(__dirname, '../tools/strayflow.mjs'), 'hunt', ...args], { encoding: 'utf8' });
  const demo = path.join(__dirname, '../demo/demo.pcap');
  const a = run([demo, '--lang', 'kql']);
  assert.strictEqual(a.status, 0, a.stderr);
  assert.match(a.stdout, /let dest_ip = "203\.0\.113\.66";/);
  assert.deepStrictEqual(check(a.stdout, 'kql').map((b) => b.errs), []);
  assert.match(run([demo, '-l', 'spl', '-f', 'src_ip=All_Traffic.src']).stdout, /by All_Traffic\.src All_Traffic\.dest_ip/);
  assert.match(run(['--fields']).stdout, /^spl\n {2}src_ip +All_Traffic\.src_ip/);
  for (const [args, why] of [[[demo], /needs --lang/], [[demo, '-l', 'sql'], /needs --lang/], [[demo, '-l', 'kql', '-f', 'bogus=x'], /no such field role/], [[demo, '-l', 'kql', '-s', '0'], /min-score/], [[demo, '-l', 'kql', '--lookback', 'later'], /lookback/]]) {
    const e = run(args);
    assert.strictEqual(e.status, 1, args.join(' ')); assert.match(e.stderr, why);
  }
  assert.match(run([demo, '-l', 'kql', '-s', '101']).stderr || run([demo, '-l', 'kql', '-s', '100']).stderr, /min-score|nothing to hunt/i);
  console.log('all hunt tests passed (' + n + ' golden files' + (kqlParser ? ', KQL checked by Kusto.Language' : ', KQL structural check only') + ')');
})().catch((e) => { console.error(e); process.exit(1); });
