const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const assert = require('assert');
const { spawnSync } = require('child_process');
const S = require('../src/session.js');

const run = (args, input) => spawnSync(process.execPath, [path.join(__dirname, '../tools/strayflow.mjs'), ...args], { input, encoding: 'utf8', maxBuffer: 1e8 });
const demo = path.join(__dirname, '../demo/demo.pcap');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'strayflow-'));
try {
  const v = run(['--version']);
  assert.strictEqual(v.stdout, 'strayflow ' + require('../package.json').version + '\n');
  const out = path.join(dir, 'demo.strayflow.gz');
  const a = run([demo, '-o', out, '-n', '1']);
  assert.strictEqual(a.status, 0, a.stderr);
  assert.match(a.stdout, /7,460 packets/);
  assert.match(a.stdout, /100 {2}192\.168\.1\.23 -> 203\.0\.113\.66 8443\/tcp/);
  assert.match(a.stdout, /claimed by 2 MAC/);
  assert(!/192\.168\.1\.195 ->/.test(a.stdout), 'one line was asked for');
  const r = S.read(new Uint8Array(zlib.gunzipSync(fs.readFileSync(out))));
  assert.deepStrictEqual([r.name, r.flows.length, r.meta.packets], ['demo.pcap', 269, 7460]);
  assert(fs.statSync(out).size < 100e3);

  // the network-behavior rules, end to end from packets (made by tools/make_rules_test.py)
  const rules = run([path.join(__dirname, 'rules.pcap'), '-n', '200']).stdout;
  assert.match(rules, /192\.168\.50\.10 -> 192\.168\.50\.1 53\/udp.*\n.*dns-tunnel/);
  assert.match(rules, /192\.168\.50\.11 -> 192\.168\.50\.1 53\/udp.*\n.*nx-burst/);
  assert.strictEqual((rules.match(/192\.168\.50\.12 -> \S+ 445\/tcp.*\n.*admin-sweep/g) || []).length, 10);
  assert.strictEqual((rules.match(/192\.168\.50\.13 -> 192\.168\.50\.20 .*\n.*port-scan/g) || []).length, 60);
  assert(!/192\.168\.50\.14 ->/.test(rules), 'ordinary lookups, two typos');
  assert.match(rules, /192\.168\.50\.15 -> 192\.168\.50\.2 88\/tcp.*\n.*kerberoast/);
  assert(!/192\.168\.50\.16 ->/.test(rules), 'Windows asking for AES first');
  assert.strictEqual((rules.match(/192\.168\.50\.66 .*\n.*name-poison/g) || []).length, 4, 'three LLMNR answers and wpad over NetBIOS');
  assert(!/192\.168\.50\.17 .*\n.*name-poison/.test(rules), 'a machine answering for itself');
  assert.match(rules, /192\.168\.50\.18 -> 203\.0\.113\.50 icmp.*\n.*icmp-tunnel/);
  assert.strictEqual((rules.match(/192\.168\.50\.19 -> \S+ 445\/tcp.*\n.*ntlm-spread/g) || []).length, 6);
  assert.match(rules, /192\.168\.50\.19 -> 192\.168\.50\.120 445\/tcp.*\n.*admin-share, remote-service, ntlm-spread/);
  assert.match(rules, /192\.168\.50\.19 -> 192\.168\.50\.121 445\/tcp.*\n.*share-enum, account-enum, ntlm-spread/);

  assert.strictEqual(run(['-', '-n', '1'], zlib.gzipSync(fs.readFileSync(demo))).stdout, run([demo, '-n', '1']).stdout, 'from standard input, gzipped');
  // the demo's beacon (203.0.113.66) is in documentation space, which threat lists rightly ignore, so look for its name
  const feed = path.join(dir, 'mine.csv');
  const name = (a.stdout.match(/ -> [\d.]+ \(([\w.-]+)\)/) || run([demo, '-n', '50']).stdout.match(/ -> [\d.]+ \(([\w.-]+)\)/))[1];
  fs.writeFileSync(feed, 'indicator,family,first,last,source\n' + name.replace(/\./g, '[.]') + ',TestRAT,' + new Date(r.meta.start * 1000).toISOString().slice(0, 10) + ',,me\n');
  assert.match(run([demo, '-n', '50', '--intel', feed]).stdout, new RegExp('known-bad.*\\n +name ' + name.replace(/\./g, '\\.') + ': TestRAT'));

  // an intel file with either marker (flowloom was the old name), replacing the built-in one
  const built = JSON.parse(fs.readFileSync(path.join(__dirname, '../lists/intel.json'), 'utf8'));
  for (const [marker, file] of [['flowloom', 'old-intel.json'], ['strayflow', 'new-intel.json']]) {
    const o = { [marker]: 'intel', ...Object.fromEntries(Object.entries(built).filter(([k]) => k !== 'flowloom' && k !== 'strayflow')) };
    fs.writeFileSync(path.join(dir, file), JSON.stringify(o));
    const c = run([demo, '-n', '1', '--intel', path.join(dir, file)]);
    assert.strictEqual(c.status, 0, marker + ': ' + c.stderr);
  }
  for (const [args, why] of [[[demo, '-i', 'nope.csv'], /no such file: nope/], [[demo, '-i', __filename], /nothing usable/], [['nope.pcap'], /no such file/], [[demo, '-o', demo], /overwrite/], [[demo, '--bin', 'x'], /--bin/], [[__filename], /Not a pcap/], [[demo, '--what'], /what/]]) {
    const e = run(args);
    assert.strictEqual(e.status, 1); assert.match(e.stderr, why); assert(!/ at .*\.mjs/.test(e.stderr), 'no stack traces');
  }
  assert.match(run(['--help']).stdout, /Usage/);
} finally { fs.rmSync(dir, { recursive: true, force: true }); }
console.log('all command-line tests passed');
