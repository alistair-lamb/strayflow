#!/usr/bin/env node
// strayflow on the command line: triage a capture of any size, and save it as a small file the viewer opens.
// Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow
import { createReadStream, createWriteStream, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { once } from 'node:events';
import { parseArgs } from 'node:util';
import { createGunzip, createGzip } from 'node:zlib';

const require = createRequire(import.meta.url);
const { createParser } = require('../src/parser.js');
const Triage = require('../src/triage.js');
const Session = require('../src/session.js');
const Intel = require('../src/intel.js');
const Exclude = require('../src/exclude.js');
const Carve = require('../src/carve.js');
const Hunt = require('../src/hunt.js');

const HELP = `Usage: strayflow <capture> [options]

Reads a .pcap or .pcapng of any size (also gzipped, or - for standard input) and
prints the conversations most worth a look. Nothing leaves this machine.

  -o, --out <file>   also save it for the viewer, e.g. big.strayflow.gz
  -n, --top <n>      how many conversations to print (default 10)
  -b, --bin <sec>    time step in the saved file (default 1; larger makes it smaller)
  -i, --intel <file> also look for the indicators in this file (a ThreatFox export,
                     or a newer intel.json from strayflow's GitHub)
  -h, --help
  -v, --version

  strayflow big.pcap -o big.strayflow.gz
  ssh router tcpdump -i eth0 -w - | strayflow -

  strayflow carve <capture> -o <small.pcap> ...   a small capture of just what's worth a look
                                                  (strayflow carve --help)
  strayflow hunt <capture> --lang spl|spl-zeek|kql|cql   SIEM queries for what scored
                                                         (strayflow hunt --help)
`;
const HUNT_HELP = `Usage: strayflow hunt <capture> --lang <language> [options]

Prints a query for every conversation that scores at least --min-score, to look for the same pattern across a
whole SIEM: the destination from every host, plus the behaviour that made it score (a beacon's rhythm, a user
agent, a certificate, a scan, DNS tunnelling...). The same queries the viewer's "Export hunt" gives.

  -l, --lang <lang>       spl       Splunk, CIM data models (Network_Traffic, Web, Network_Resolution, Certificates)
                          spl-zeek  Splunk, Zeek logs
                          kql       Microsoft Sentinel / Defender (DeviceNetworkEvents, CommonSecurityLog, DnsEvents)
                          cql       CrowdStrike Falcon LogScale
  -s, --min-score <s>     medium (40, the default), high (60) or a number from 1 to 100
  -f, --field <role=name> use your own field name for a role, e.g. --field src_ip=LocalIP (repeat as needed;
                          --fields lists the roles and their defaults)
      --lookback <time>   how far back the queries search (default 30d)
  -o, --out <file>        write the queries to a file instead of the screen
  -i, --intel <file>      also look for the indicators in this file
  -h, --help

The queries follow each product's documented syntax and are checked for it, but haven't been run against a live
Splunk, Sentinel or LogScale. Field names vary between environments.
`;
const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
if (process.argv[2] === '--version' || process.argv[2] === '-v') { process.stdout.write('strayflow ' + VERSION + '\n'); process.exit(0); }
const HUNTING = process.argv[2] === 'hunt';
const CARVE_HELP = `Usage: strayflow carve <capture> -o <carved.pcap> [options]

Runs every rule over a capture of any size (also gzipped), then writes a new capture with the original packets
of the sessions that score at least --min-score, and what's needed to investigate them. Reads the file twice
and never holds it in memory. Nothing leaves this machine.

  -o, --out <file>        the carved capture (pcap; pcapng only when the input mixes link types)
  -s, --min-score <s>     medium (40, the default), high (60) or a number from 1 to 100
  -w, --window <time>     dragnet window around each flagged session (default 5m; 90s, 1h also work)
      --no-dragnet        just the flagged sessions and the few the score depends on
  -m, --manifest <file>   a CSV with one row per kept session and why it was kept
  -i, --intel <file>      also look for the indicators in this file
  -h, --help

The dragnet adds, for each flagged session: everything the flagged host itself sent or received from --window
before the session to --window after it, and every other host's traffic to the same destination (its address,
or a name it was seen under unless that name is a popular site). The lookups that named a flagged destination
and the other attempts a spread-out rule counted (a sweep, a scan, a spray) are kept too, so the carved file
scores the same when it's opened again.

  strayflow carve big.pcap -o carved.pcap --manifest carved.csv
  strayflow carve big.pcapng -o high.pcap --min-score high --no-dragnet
`;
const CARVING = process.argv[2] === 'carve';

let args;
try {
  args = HUNTING
    ? parseArgs({ args: process.argv.slice(3), allowPositionals: true, options: { lang: { type: 'string', short: 'l' }, 'min-score': { type: 'string', short: 's', default: 'medium' }, field: { type: 'string', short: 'f', multiple: true, default: [] }, fields: { type: 'boolean' }, lookback: { type: 'string', default: '30d' }, out: { type: 'string', short: 'o' }, intel: { type: 'string', short: 'i', multiple: true, default: [] }, help: { type: 'boolean', short: 'h' } } })
    : CARVING
    ? parseArgs({ args: process.argv.slice(3), allowPositionals: true, options: { out: { type: 'string', short: 'o' }, 'min-score': { type: 'string', short: 's', default: 'medium' }, window: { type: 'string', short: 'w', default: '5m' }, 'no-dragnet': { type: 'boolean' }, manifest: { type: 'string', short: 'm' }, intel: { type: 'string', short: 'i', multiple: true, default: [] }, help: { type: 'boolean', short: 'h' } } })
    : parseArgs({ allowPositionals: true, options: { out: { type: 'string', short: 'o' }, top: { type: 'string', short: 'n', default: '10' }, bin: { type: 'string', short: 'b', default: '1' }, intel: { type: 'string', short: 'i', multiple: true, default: [] }, help: { type: 'boolean', short: 'h' } } });
} catch (e) { fail(e.message); }
const [file, extra] = args.positionals;
if (args.values.help) { process.stdout.write(HUNTING ? HUNT_HELP : CARVING ? CARVE_HELP : HELP); process.exit(0); }
if (HUNTING && args.values.fields) {   // the roles, and what each is called by default
  for (const [lang, map] of Object.entries(Hunt.FIELDS)) { console.log(lang); for (const [role, name] of Object.entries(map)) console.log('  ' + role.padEnd(13) + name); }
  process.exit(0);
}
if (!file) { process.stderr.write(HUNTING ? HUNT_HELP : CARVING ? CARVE_HELP : HELP); process.exit(2); }
if (extra) fail('One capture at a time, please');
const bin = CARVING || HUNTING ? 3600 : Number(args.values.bin), top = CARVING || HUNTING ? 0 : Number(args.values.top);
if (!(bin > 0)) fail('--bin must be a number of seconds');
if (!(top >= 0)) fail('--top must be a number');
if (args.values.out && args.values.out === file) fail('The output would overwrite the capture');
let huntOpts = null;
if (HUNTING) {
  const lang = args.values.lang;
  if (!lang || !Hunt.LANGS[lang]) fail('hunt needs --lang: ' + Object.keys(Hunt.LANGS).join(', '));
  const { fields, unknown } = Hunt.parseFields(args.values.field.join('\n'), lang);
  if (unknown.length) fail('no such field role for ' + lang + ': ' + unknown.join(', ') + ' (strayflow hunt --fields lists them)');
  if (args.values.field.some((x) => !/=/.test(x))) fail('--field is role=name, e.g. --field src_ip=LocalIP');
  const min = { medium: 40, high: 60 }[args.values['min-score']] || Number(args.values['min-score']);
  if (!(min >= 1 && min <= 100)) fail('--min-score is medium, high or a number from 1 to 100');
  huntOpts = { lang, fields, min, lookback: args.values.lookback };
  try { Hunt.render({ client: '', server: '', svc: '', tags: [], domains: [], uas: [], ja4: [], certs: [], capture: {} }, lang, huntOpts); } catch (e) { fail(e.message); }
}
let carveOpts = null;
if (CARVING) {
  if (file === '-') fail('carve reads the capture twice, so it needs a file, not standard input');
  if (!args.values.out) fail('carve needs -o, the file to write');
  if (args.values.manifest && [file, args.values.out].includes(args.values.manifest)) fail('The manifest would overwrite a capture');
  try { carveOpts = { min: Carve.minScore(args.values['min-score']), window: Carve.duration(args.values.window), dragnet: !args.values['no-dragnet'] }; } catch (e) { fail(e.message); }
}

function fail(msg) { process.stderr.write('strayflow: ' + msg + '\n'); process.exit(1); }
// names come from the capture, so keep them from sending codes to the terminal
const clean = (s) => String(s).replace(/[^\x20-\x7e¡-￿]/g, '?');
const bytes = (v) => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (v >= 1000 && i < 4) { v /= 1000; i++; } return (i && v < 100 ? v.toFixed(1) : Math.round(v)) + ' ' + u[i]; };
const tty = process.stderr.isTTY;

async function* unzipped(src) {   // looks at the first bytes, so the file name doesn't matter
  let first = true, gz = null;
  for await (const chunk of src) {
    if (first && chunk[0] === 0x1f && chunk[1] === 0x8b) {
      gz = createGunzip();
      (async () => { try { gz.write(chunk) || await once(gz, 'drain'); for await (const c of src) gz.write(c) || await once(gz, 'drain'); gz.end(); } catch (e) { gz.destroy(e); } })();
      yield* gz;
      return;
    }
    first = false;
    yield chunk;
  }
}

const list = (name) => readFileSync(new URL('../lists/' + name, import.meta.url), 'utf8');
const dynDns = Triage.parseDomains(list('dynamic-dns.txt'));
const intel = [Intel.read(list('intel.json'))];
for (const f of args.values.intel) {
  try {
    const text = readFileSync(f, 'utf8');
    if (/^\s*\{\s*"(strayflow|flowloom)"/.test(text)) { intel[intel.length - 1] = Intel.read(text); continue; }   // replaces the built-in one
    const sites = Exclude.parseList(list('top-sites.txt')).domains;
    const feed = Intel.readFeed(text, f.split(/[\\/]/).pop(), (n) => dynDns.has(n) || (Triage.inDomains(n, sites) && !Triage.inDomains(n, dynDns)));
    if (!feed.size) fail('nothing usable in ' + f);
    intel.unshift(feed);
  } catch (e) { fail(e.code === 'ENOENT' ? 'no such file: ' + f : 'could not read ' + f + ': ' + e.message); }
}

if (CARVING) { try { await carve(); } catch (e) { fail(e.code === 'ENOENT' ? 'no such file: ' + file : e.message); } process.exit(0); }

try {
  const size = file === '-' ? 0 : statSync(file).size;
  let shown = 0;
  const parser = createParser({ bin, size, onProgress: (p, n) => {
    if (tty && Date.now() - shown > 200) { shown = Date.now(); process.stderr.write(`\r${n.toLocaleString('en-US')} packets${p > 0 && p <= 1 ? ', ' + Math.round(p * 100) + '%' : ''}   `); }
  } });
  const src = file === '-' ? process.stdin : createReadStream(file, { highWaterMark: 8 << 20 });
  for await (const chunk of unzipped(src)) parser.push(chunk);
  if (tty) process.stderr.write('\r\x1b[K');
  const r = parser.finish();
  if (!r.flows.length) fail('no IP traffic found');

  if (HUNTING) {
    const ctx = { names: r.names, dnsSeen: r.meta.dnsSeen, dynDns, popular: Exclude.parseList(list('top-sites.txt')).domains, intel };
    const marks = Triage.analyze(Triage.label(r.flows), ctx);
    const by = new Map();
    for (const f of r.flows) { const k = Triage.convKey(f); if (marks.get(k).score >= huntOpts.min) { if (!by.has(k)) by.set(k, []); by.get(k).push(f); } }
    const cases = Array.from(by, ([k, fl]) => Hunt.caseOf(fl, marks.get(k), r.names, r.meta, file === '-' ? 'standard input' : file.split(/[\\/]/).pop()));
    if (!cases.length) { process.stderr.write('Nothing scores ' + huntOpts.min + ' or more, so there is nothing to hunt for\n'); process.exit(0); }
    const text = Hunt.renderAll(cases, huntOpts.lang, huntOpts);
    if (args.values.out) { writeFileSync(args.values.out, text); process.stderr.write(cases.length + (cases.length === 1 ? ' conversation' : ' conversations') + ' -> ' + args.values.out + '\n'); }
    else process.stdout.write(text);
    process.exit(0);
  }
  const marks = Triage.analyze(Triage.label(r.flows), { names: r.names, dnsSeen: r.meta.dnsSeen, dynDns, popular: Exclude.parseList(list('top-sites.txt')).domains, intel });
  const convs = new Map();
  for (const f of r.flows) {
    const k = Triage.convKey(f), c = convs.get(k) || { f, n: 0, b: 0, t: marks.get(k) };
    c.n++; c.b += f.bc + f.bs;
    convs.set(k, c);
  }
  const found = [...convs.values()].filter((c) => c.t.tags.some((t) => t.warn)).sort((x, y) => y.t.score - x.t.score || y.b - x.b);
  const span = r.meta.end - r.meta.start;
  console.log(`${r.meta.packets.toLocaleString('en-US')} packets, ${bytes(r.meta.bytes)}, ${span < 120 ? span.toFixed(0) + ' s' : span < 7200 ? (span / 60).toFixed(0) + ' min' : (span / 3600).toFixed(1) + ' h'}, ${convs.size.toLocaleString('en-US')} conversations`);
  console.log(found.length ? `\nWorth a look (${Math.min(top, found.length)} of ${found.length})` : '\nNothing looks unusual');
  for (const c of found.slice(0, top)) {
    const name = (r.names[c.f.s] || [])[0];
    console.log(`${String(c.t.score).padStart(4)}  ${c.f.c} -> ${c.f.s}${name ? ' (' + clean(name) + ')' : ''} ${c.f.svc}  ${c.n} session${c.n === 1 ? '' : 's'}, ${bytes(c.b)}\n      ${c.t.tags.map((t) => t.id).join(', ')}`);
    for (const { hit: h } of c.t.tags) if (h) console.log(`      ${h.what} ${clean(h.value)}: ${clean(h.label)}, ${h.first}${h.last === h.first ? '' : ' to ' + h.last} (${clean(h.source)})`);
  }
  const old = Intel.daysOld(intel[intel.length - 1]);
  if (old) process.stderr.write(`\nThe threat intel is ${old} days old. Get the newest with: git pull, or --intel with intel.json from the intel branch on GitHub\n`);
  for (const c of r.arp.conflicts) console.log(`\nARP: ${c.ip} is claimed by ${c.macs.length} MAC addresses: ${c.macs.map((m) => m.mac).join(', ')}`);

  if (args.values.out) {
    const out = createWriteStream(args.values.out), gz = createGzip();
    gz.pipe(out);
    for (const line of Session.write(r, file === '-' ? 'standard input' : file.split(/[\\/]/).pop())) if (!gz.write(line + '\n')) await once(gz, 'drain');
    gz.end();
    await once(out, 'finish');
    console.log(`\nSaved ${args.values.out} (${bytes(statSync(args.values.out).size)}). Open it in strayflow like any capture.`);
  }
} catch (e) { fail(e.code === 'ENOENT' ? 'no such file: ' + file : e.message); }

// ---------------------------------------------------------------------------------------------------- carve
async function carve() {
  const t0 = performance.now(), size = statSync(file).size;
  const popular = Exclude.parseList(list('top-sites.txt')).domains;
  // pass 1: every packet's session, in file order, 4 bytes each
  const CH = 1 << 20, sessionOf = [];
  let count = 0, shown = 0;
  const onPacket = (f) => { if (count % CH === 0) sessionOf.push(new Int32Array(CH)); sessionOf[count / CH | 0][count % CH] = f; count++; };
  const progress = (what) => (p, n) => { if (tty && Date.now() - shown > 200) { shown = Date.now(); process.stderr.write(`\r${what}: ${n.toLocaleString('en-US')} packets${p > 0 && p <= 1 ? ', ' + Math.round(p * 100) + '%' : ''}   `); } };
  // the score only reads the sessions, so packets are merged into hour-long steps to save memory
  const parser = createParser({ bin: 3600, size, onPacket, onProgress: progress('Reading') });
  for await (const chunk of unzipped(createReadStream(file, { highWaterMark: 8 << 20 }))) parser.push(chunk);
  const r = parser.finish();
  r.pk = null;
  if (!r.flows.length) fail('no IP traffic found');
  const ctx = { names: r.names, dnsSeen: r.meta.dnsSeen, dynDns, popular, intel };
  const flows = Triage.label(r.flows);
  const marks = Triage.analyze(flows, ctx);
  const pick = Carve.choose(flows, marks, r.names, { ...carveOpts, popular });
  const { reason, windows } = pick;
  const t1 = performance.now();

  // pass 2: the same packets again, writing the ones kept
  const keptPk = new Uint32Array(flows.length), keptB = new Float64Array(flows.length);
  const keep = (i, ts, len) => {
    const f = i < count ? sessionOf[i / CH | 0][i % CH] : -1;
    if (f < 0 || !reason[f]) return false;
    if (reason[f] === Carve.HOST && !windows.get(f).some(([a, z]) => ts >= a && ts <= z)) return false;
    keptPk[f]++; keptB[f] += len;
    return true;
  };
  const out = createWriteStream(args.values.out, { highWaterMark: 4 << 20 });
  let pending = [];
  const writer = Carve.createWriter(keep, (bytes) => pending.push(bytes), { mixed: r.meta.format === 'pcapng' && r.meta.linktypes.length > 1 });
  let done = 0;
  for await (const chunk of unzipped(createReadStream(file, { highWaterMark: 8 << 20 }))) {
    writer.push(chunk);
    done += chunk.length;
    if (tty && Date.now() - shown > 200) { shown = Date.now(); process.stderr.write(`\rWriting: ${Math.min(100, Math.round(done / size * 100))}%   `); }
    let ok = true;
    for (const piece of pending) ok = out.write(piece);
    pending = [];
    if (!ok) await once(out, 'drain');
  }
  const st = writer.finish();
  for (const piece of pending) out.write(piece);
  out.end();
  await once(out, 'finish');
  if (tty) process.stderr.write('\r\x1b[K');
  sessionOf.length = 0;
  const t2 = performance.now();

  // the summary
  const n = { 1: 0, 2: 0, 3: 0, 4: 0 };
  let sessions = 0;
  for (let i = 0; i < flows.length; i++) if (keptPk[i]) { n[reason[i]]++; sessions++; }
  const outSize = statSync(args.values.out).size;
  const fmt = (v) => v.toLocaleString('en-US');
  const pct = (a, b) => (b ? (a / b * 100 < 0.1 && a ? '<0.1' : (a / b * 100).toFixed(a / b < 0.1 ? 1 : 0)) : 0) + '%';
  const w = carveOpts.window, wtxt = w % 3600 === 0 ? w / 3600 + ' h' : w % 60 === 0 ? w / 60 + ' min' : w + ' s';
  console.log(`Carved ${file.split(/[\\/]/).pop()} (${r.meta.format}) into ${args.values.out} (${st.format}), keeping sessions that score ${carveOpts.min} or more${carveOpts.dragnet ? ', with a ' + wtxt + ' dragnet' : ', no dragnet'}`);
  console.log(`  sessions  ${fmt(sessions)} of ${fmt(flows.length)} kept: ${fmt(n[1])} flagged (in ${fmt(pick.flagged.size)} conversation${pick.flagged.size === 1 ? '' : 's'}), ${fmt(n[2])} context` + (carveOpts.dragnet ? `, ${fmt(n[3] + n[4])} dragnet (${fmt(n[3])} to the same destination, ${fmt(n[4])} from the flagged host's own traffic)` : ''));
  console.log(`  packets   ${fmt(st.kept)} of ${fmt(st.packets)} (${pct(st.kept, st.packets)})`);
  console.log(`  size      ${bytes(size)} -> ${bytes(outSize)} (${pct(outSize, size)})`);

  // read the result back with the same rules: the flagged conversations should score as they did
  let check = '';
  if (pick.flagged.size) {
    const again = createParser({ bin: 3600, size: outSize, onProgress: progress('Checking') });
    for await (const chunk of createReadStream(args.values.out, { highWaterMark: 8 << 20 })) again.push(chunk);
    const r2 = again.finish();
    const marks2 = Triage.analyze(Triage.label(r2.flows), { ...ctx, names: r2.names, dnsSeen: r2.meta.dnsSeen });
    const diff = [];
    for (const k of pick.flagged) { const a = marks.get(k), b = marks2.get(k); if (!b || a.score !== b.score) diff.push([k, a, b]); }
    if (tty) process.stderr.write('\r\x1b[K');
    check = diff.length ? `${diff.length} of ${pick.flagged.size} flagged conversations score differently read back:` : (pick.flagged.size === 1 ? 'the flagged conversation scores the same read back' : `all ${fmt(pick.flagged.size)} flagged conversations score the same read back`);
    console.log(`  check     ${check}`);
    for (const [k, a, b] of diff.slice(0, 10)) console.log(`            ${clean(k.replace(/\|/g, ' '))}: ${a.score} -> ${b ? b.score : 'missing'} (${b ? diffTags(a, b) : ''})`);
  } else console.log('  nothing scored ' + carveOpts.min + ' or more, so the carved capture is empty');
  const t3 = performance.now();
  console.log(`  took      ${((t3 - t0) / 1000).toFixed(1)} s (read ${((t1 - t0) / 1000).toFixed(1)} s, write ${((t2 - t1) / 1000).toFixed(1)} s, check ${((t3 - t2) / 1000).toFixed(1)} s), peak memory ${bytes(process.resourceUsage().maxRSS * 1024)}`);

  if (args.values.manifest) {
    const m = createWriteStream(args.values.manifest);
    const id = (i) => i + 1;
    const at = (t) => new Date(t * 1000).toISOString();
    m.write(Carve.csvRow(['session', 'reason', 'pulled_in_by', 'client', 'client_port', 'server', 'server_port', 'protocol', 'service', 'server_names', 'first_seen', 'last_seen', 'packets_kept', 'bytes_kept', 'score', 'level', 'tags']));
    const rows = [];
    for (let i = 0; i < flows.length; i++) if (keptPk[i]) rows.push(i);
    rows.sort((a, b) => reason[a] - reason[b] || marks.get(Triage.convKey(flows[b])).score - marks.get(Triage.convKey(flows[a])).score || flows[a].first - flows[b].first);
    for (const i of rows) {
      const f = flows[i], t = marks.get(Triage.convKey(f)), b = pick.by[i];
      const from = b >= 0 ? `session ${id(b)}: ${flows[b].c} -> ${flows[b].s} ${flows[b].svc}` : '';
      if (!m.write(Carve.csvRow([id(i), Carve.REASONS[reason[i]], from, f.c, f.cp || '', f.s, f.sp || '', f.pn, f.svc, (r.names[f.s] || []).slice(0, 5).join(' '), at(f.first), at(f.last), keptPk[i], keptB[i], t.score, t.level, t.tags.map((g) => g.id).join(' ')]))) await once(m, 'drain');
    }
    m.end();
    await once(m, 'finish');
    console.log(`  manifest  ${args.values.manifest} (${fmt(rows.length)} rows)`);
  }
}
function diffTags(a, b) {
  const x = new Set(a.tags.map((t) => t.id)), y = new Set(b.tags.map((t) => t.id));
  return [...[...y].filter((t) => !x.has(t)).map((t) => '+' + t), ...[...x].filter((t) => !y.has(t)).map((t) => '-' + t)].join(' ');
}
