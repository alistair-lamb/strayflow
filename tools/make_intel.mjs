#!/usr/bin/env node
// Gathers lists/intel.json, the threat intel built into strayflow. A GitHub job runs it every day.
// Only takes sources that are high confidence and allow passing the data on (see lists/intel-sources.md).
// All or nothing: if a source is down or looks wrong, it stops and the list from the day before stays in use.
//   node tools/make_intel.mjs [--out lists/intel.json] [--work <folder>] [--drop <file>] [--sslbl <file>] [--old <file>]
// Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const require = createRequire(import.meta.url);
const Intel = require('../src/intel.js');
const Triage = require('../src/triage.js');
const Exclude = require('../src/exclude.js');
const list = (name) => readFileSync(new URL('../lists/' + name, import.meta.url), 'utf8');

const DAY = 864e5, KEEP_YEARS = 3;   // how long an address or name stays in; certificates stay for good
const iso = (t) => new Date(t).toISOString().slice(0, 10);
const shift = (day, n) => iso(Date.parse(day) + n * DAY);
const DATE = /\b(20[12]\d-[01]\d-[0-3]\d)\b/;
const BULK = { address: 150, name: 500 };   // a report with more than this is a raw dump, not a list someone checked

// ---------- what not to take ----------
const sites = Exclude.parseList(list('top-sites.txt')).domains, hosting = Triage.parseDomains(list('dynamic-dns.txt')), owners = Exclude.parseList(list('owner-networks.txt'));
const broad = (name) => hosting.has(name) || (Triage.inDomains(name, sites) && !Triage.inDomains(name, hosting));
const ownedIP = (a) => Exclude.match({ s: a.split(':')[0], c: '' }, [], { names: {}, owners, resolved: new Set() }) === 'owner';
// "compromised legitimate site" and the like: real sites with innocent visitors
const INNOCENT = /compromised (legit|web|site|wordpress|domain)|legitimate/i;

// ---------- readers, one per source: each yields { value, isName, first, last, label, source } ----------
// first and last are when it was seen in use. Most reports only have a publication date, so first is set 90 days before it.
const DEFANGED = /(?:h(?:xx|tt)ps?(?:\[?:\]?\/\/|\[:\/\/\]))?[a-z0-9_.-]*[a-z0-9_-](?:\[\.\]|\(\.\))[^\s"'`|,;<>]+/gi;
const seen = (published, first) => ({ first: first || shift(published, -90), last: first && first > published ? first : published });
const title = (s) => (/\s/.test(s) ? s : s.replace(/[-_]+/g, ' ')).replace(/\biocs?\b/gi, '').replace(/\s+/g, ' ').trim();

function* eset(dir, added) {
  for (const { name: d } of readdirSync(dir, { withFileTypes: true }).filter((e) => e.isDirectory())) {   // not links to other folders
    const f = join(dir, d, 'README.adoc');
    if (!existsSync(f)) continue;
    const text = readFileSync(f, 'utf8'), published = added(d + '/README.adoc');
    const label = title(((text.match(/^= (.+)/m) || [])[1] || d).split(/\s+[-–—:]+\s+|,|\bindicators?\b/i)[0]).slice(0, 60) || d;
    let table = null, head = null, cells = [], innocent = false;
    for (const line of text.split(/\r?\n/)) {
      if (/^=+ /.test(line)) innocent = INNOCENT.test(line);
      if (/^\|===/.test(line)) {
        if (table && head) for (let i = 0; i + head.length <= cells.length; i += head.length) {
          const row = cells.slice(i, i + head.length), first = (row.join(' ').match(DATE) || [])[1];
          if (innocent || INNOCENT.test(row.join(' '))) continue;
          for (const [k, cell] of row.entries()) if (/\b(ip|ips|domain|domains|url|host|hostname|address|server|c&c|indicator)\b/i.test(head[k]) && !/provider|file/i.test(head[k])) {
            for (const value of cell.replace(/`|\++/g, '').replace(/pass:\w*|\[(?=[^.:\]]*\])/g, ' ').split(/[\s,]+/)) if (value.includes('.')) yield { value, isName: true, label, source: 'ESET', ...seen(published, first) };
          }
        }
        table = !table; head = null; cells = [];
      } else if (table) {
        const c = line.split(/(?:^|\s)[a-z0-9.+<>^]*\|/).slice(1).map((x) => x.trim());
        if (!line.includes('|')) { if (cells.length) cells[cells.length - 1] += ' ' + line.trim(); }
        else if (!head) head = c.length > 1 ? c : [];
        else cells.push(...c);
        if (head && !head.length) head = null;
      } else if (!innocent && !INNOCENT.test(line)) {
        for (const m of line.matchAll(DEFANGED)) yield { value: m[0], isName: true, label, source: 'ESET', ...seen(published, (line.match(DATE) || [])[1]) };
      }
    }
  }
}
function* volexity(dir) {
  for (const y of readdirSync(dir).filter((d) => /^20\d\d$/.test(d)).sort()) for (const d of readdirSync(join(dir, y)).sort()) {
    const published = (d.match(DATE) || [])[1];
    if (!published) continue;
    for (const f of readdirSync(join(dir, y, d)).filter((x) => x.endsWith('.csv'))) {
      for (const r of Intel.records(readFileSync(join(dir, y, d, f), 'utf8'))) {
        if (!/host|domain|ip|url|network/i.test(r.entity_type || '') || /email/i.test(r.entity_type) || INNOCENT.test(r.description || '')) continue;
        yield { value: r.value, isName: true, label: title(d.replace(DATE, '')).slice(0, 60), source: 'Volexity', ...seen(published) };
      }
    }
  }
}
function* files(dir, at = '') {
  for (const e of readdirSync(join(dir, at), { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    if (e.name[0] === '.') continue;
    if (e.isDirectory()) yield* files(dir, at + e.name + '/');
    else if (e.isFile()) yield at + e.name;
  }
}
function* threatlabz(dir, added) {
  for (const f of files(dir)) {
    if (!/\.(txt|csv|md)$/i.test(f) || !f.includes('/')) continue;
    for (const line of readFileSync(join(dir, f), 'utf8').split(/\r?\n/)) {
      if (INNOCENT.test(line)) continue;
      for (const m of line.matchAll(DEFANGED)) yield { value: m[0], isName: true, label: title(f.split('/')[0]).slice(0, 60), source: 'Zscaler ThreatLabz', ...seen(added(f), (line.match(DATE) || [])[1]) };
    }
  }
}
function* talos(dir, added) {
  for (const f of files(dir)) {
    if (!f.endsWith('.json')) continue;
    const { objects = [] } = JSON.parse(readFileSync(join(dir, f), 'utf8'));
    const report = objects.find((o) => o.type === 'report' && o.name);
    const label = title(report ? report.name : basename(f, '.json')).slice(0, 60);
    for (const o of objects) {
      if (o.type !== 'indicator' || o.revoked || /^\[(file|email)/.test(o.pattern || '[file')) continue;
      const port = (o.pattern.match(/dst_port\s*=\s*(\d+)/) || [])[1];
      const published = (String(o.valid_from).match(DATE) || [])[1] || added(f);
      for (const m of o.pattern.matchAll(/value\s*=\s*'([^']+)'/g)) yield { value: m[1] + (port && !/[:/]/.test(m[1]) ? ':' + port : ''), isName: true, label, source: 'Cisco Talos', ...seen(published) };
    }
  }
}
function* verified(text) {   // the maintainer's own, one at a time
  for (const r of Intel.records(text)) {
    if (!DATE.test(r.first) || !r.source) throw new Error('lists/verified.csv: ' + r.indicator + ' needs a first-seen date and a source');
    yield { value: r.indicator, isName: true, label: r.family, source: 'strayflow', first: r.first, last: DATE.test(r.last) ? r.last : r.first };
  }
}

// ---------- fetching ----------
const { values: opt } = parseArgs({ options: { out: { type: 'string', default: fileURLToPath(new URL('../lists/intel.json', import.meta.url)) }, work: { type: 'string' }, drop: { type: 'string' }, sslbl: { type: 'string' }, old: { type: 'string' } } });
const work = opt.work || mkdtempSync(join(tmpdir(), 'strayflow-intel-'));
async function get(url, file) {
  if (file) return readFileSync(file, 'utf8');
  const r = await fetch(url, { signal: AbortSignal.timeout(120e3), headers: { 'user-agent': 'strayflow-intel (+https://github.com/alistair-lamb/strayflow)' } });
  if (!r.ok) throw new Error(url + ' answered ' + r.status);
  return r.text();
}
function repo(name) {   // { dir, added(path) → the day the file first appeared }
  const dir = join(work, name.replace('/', '_'));
  const git = (...a) => execFileSync('git', a, { encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'inherit'] });
  if (!existsSync(dir)) git('clone', '--quiet', '--filter=blob:none', 'https://github.com/' + name + '.git', dir);
  const days = new Map();
  let day = '';
  for (const l of git('-C', dir, '-c', 'core.quotePath=false', 'log', '--format=%x00%cs', '--name-only', '--first-parent', '-m', '--no-renames', '--diff-filter=A', '--reverse').split('\n')) {
    if (l[0] === '\0') day = l.slice(1); else if (l && !days.has(l)) days.set(l, day);
  }
  return { dir, added: (f) => { if (!days.has(f)) throw new Error('no date for ' + name + '/' + f); return days.get(f); } };
}

// ---------- gathering ----------
const today = iso(Date.now()), oldest = shift(today, -365 * KEEP_YEARS);
const labels = [], labelAt = new Map(), certs = new Map(), addresses = new Map(), names = new Map(), counts = {}, plain = [];
const labelOf = (what, who) => { const k = what + '\n' + who; if (!labelAt.has(k)) { labelAt.set(k, labels.length); labels.push([what, who]); } return labelAt.get(k); };
function put(map, key, label, first, last) {
  const old = map.get(key);
  if (old) { if (first < old.first) old.first = first; if (last > old.last) old.last = last; } else map.set(key, { label, first, last });
}

const sslbl = await get('https://sslbl.abuse.ch/blacklist/sslblacklist.csv', opt.sslbl);
for (const line of sslbl.split('\n')) {
  const m = line.match(/^(20\d\d-\d\d-\d\d) [\d:]+,([0-9a-f]{40}),([^\r]+)/i);
  if (m) put(certs, m[2].toLowerCase().slice(0, Intel.KEY), labelOf(m[3].trim().slice(0, 60), 'abuse.ch SSLBL'), m[1], m[1]);
}
const networks = (await get('https://www.spamhaus.org/drop/drop_v4.json', opt.drop)).split('\n').map((l) => (l.match(/"cidr"\s*:\s*"([\d./]+)"/) || l.match(/^([\d.]+\/\d+)$/) || [])[1]).filter(Boolean);

for (const [name, read] of [['eset/malware-ioc', eset], ['volexity/threat-intel', volexity], ['threatlabz/iocs', threatlabz], ['Cisco-Talos/IOCs', talos], ['verified', null]]) {
  const r = read && repo(name), groups = new Map();
  for (const e of read ? read(r.dir, r.added) : verified(list('verified.csv'))) {
    const k = Intel.keysFor(e.value, broad, e.isName);
    if (!k || e.last < oldest || e.first > shift(today, 1) || k.address.some(ownedIP)) continue;
    const g = groups.get(e.label) || { address: [], name: [] };
    groups.set(e.label, g);
    for (const a of k.address) g.address.push([a, e]);
    for (const n of k.name) g.name.push([n, e]);
  }
  counts[name] = 0;
  for (const [label, g] of groups) {
    for (const [kind, map] of [['address', addresses], ['name', names]]) {
      const n = new Set(g[kind].map((x) => x[0])).size;
      if (n > BULK[kind]) { console.log('  skipping "' + label + '": ' + n + ' ' + kind + ' entries is a raw dump'); continue; }
      for (const [v, e] of g[kind]) {
        put(map, Intel.keyOf(v), labelOf(e.label, e.source), e.first, e.last);
        counts[name]++;
        plain.push([kind, v, e.first, e.last, e.label, e.source].join('\t'));
      }
    }
  }
}

// ---------- a sanity check before anything is replaced ----------
const size = { certs: certs.size, networks: networks.length, addresses: addresses.size, names: names.size };
console.log(today, size, counts);
const LEAST = { certs: 5000, networks: 500, addresses: 100, names: 1000 };
for (const [k, n] of Object.entries(LEAST)) if (size[k] < n) throw new Error('only ' + size[k] + ' ' + k + ', which looks wrong');
for (const [k, n] of Object.entries(counts)) if (!n && k !== 'verified') throw new Error('nothing usable from ' + k + ', its layout may have changed');
if (opt.old && existsSync(opt.old)) {
  const old = JSON.parse(readFileSync(opt.old, 'utf8'));
  for (const k of Object.keys(LEAST)) if (size[k] < old[k].length * 0.6) throw new Error(k + ' fell from ' + old[k].length + ' to ' + size[k] + ', which looks wrong');
}

const lines = (map, dated) => [...map].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, e]) => [k, e.label, e.first, ...(dated && e.last !== e.first ? [e.last] : [])].join(' '));
const out = {
  strayflow: 'intel', flowloom: 'intel', version: 1, updated: today,   // "flowloom" lets copies from before the rename keep updating
  credits: ['Spamhaus DROP, (c) The Spamhaus Project, ' + today, 'abuse.ch SSLBL (CC0)', 'ESET malware-ioc (BSD-2-Clause)', 'Volexity threat-intel (BSD-2-Clause)', 'Zscaler ThreatLabz iocs (MIT)', 'Cisco Talos IOCs (CC0)', 'Details and licences: https://github.com/alistair-lamb/strayflow/blob/main/lists/intel-sources.md'],
  labels, networks, certs: lines(certs), addresses: lines(addresses, true), names: lines(names, true),
};
const json = '{\n' + Object.entries(out).map(([k, v]) => ' ' + JSON.stringify(k) + ': ' + (Array.isArray(v) ? '[\n' + v.map((x) => JSON.stringify(x)).join(',\n') + '\n ]' : JSON.stringify(v))).join(',\n') + '\n}\n';
if (Intel.read(json).size < 5000) throw new Error('the result does not read back');
writeFileSync(opt.out, json);
if (opt.work) writeFileSync(join(work, 'plain.tsv'), plain.join('\n') + '\n');
console.log(opt.out, (json.length / 1024).toFixed(0) + ' KB');
