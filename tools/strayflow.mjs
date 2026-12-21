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

  strayflow big.pcap -o big.strayflow.gz
  ssh router tcpdump -i eth0 -w - | strayflow -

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
const HUNTING = process.argv[2] === 'hunt';

let args;
try {
  args = HUNTING
    ? parseArgs({ args: process.argv.slice(3), allowPositionals: true, options: { lang: { type: 'string', short: 'l' }, 'min-score': { type: 'string', short: 's', default: 'medium' }, field: { type: 'string', short: 'f', multiple: true, default: [] }, fields: { type: 'boolean' }, lookback: { type: 'string', default: '30d' }, out: { type: 'string', short: 'o' }, intel: { type: 'string', short: 'i', multiple: true, default: [] }, help: { type: 'boolean', short: 'h' } } })
    : parseArgs({ allowPositionals: true, options: { out: { type: 'string', short: 'o' }, top: { type: 'string', short: 'n', default: '10' }, bin: { type: 'string', short: 'b', default: '1' }, intel: { type: 'string', short: 'i', multiple: true, default: [] }, help: { type: 'boolean', short: 'h' } } });
} catch (e) { fail(e.message); }
const [file, extra] = args.positionals;
if (args.values.help) { process.stdout.write(HUNTING ? HUNT_HELP : HELP); process.exit(0); }
if (HUNTING && args.values.fields) {   // the roles, and what each is called by default
  for (const [lang, map] of Object.entries(Hunt.FIELDS)) { console.log(lang); for (const [role, name] of Object.entries(map)) console.log('  ' + role.padEnd(13) + name); }
  process.exit(0);
}
if (!file) { process.stderr.write(HUNTING ? HUNT_HELP : HELP); process.exit(2); }
if (extra) fail('One capture at a time, please');
const bin = HUNTING ? 3600 : Number(args.values.bin), top = HUNTING ? 0 : Number(args.values.top);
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
