// Describes what changed between two folders of lists, for the monthly pull request and the release notes.
// Refuses when a list shrank or changed so much that a source is probably broken.
//   node tools/list_changes.mjs <old folder> <new folder>
// Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const Intel = require('../src/intel.js');

const [from, to] = process.argv.slice(2);
const read = (dir, name) => new Set(readFileSync(dir + '/' + name, 'utf8').split('\n').filter((l) => /^!?[a-z0-9._-]+$/.test(l)));
const stop = (why) => { console.error('Stopped: ' + why); process.exit(1); };
const n = (x) => x.toLocaleString('en-US');

const out = [];
for (const [name, title, least, most] of [['top-sites.txt', 'Popular sites', 9500, 300], ['dynamic-dns.txt', 'Dynamic DNS and tunnels', 500, 100]]) {
  const a = read(from, name), b = read(to, name);
  const added = [...b].filter((x) => !a.has(x)), removed = [...a].filter((x) => !b.has(x));
  if (b.size < least) stop(`${name} has only ${b.size} entries`);
  if (Math.max(added.length, removed.length) > most) stop(`${name} has ${added.length} new and ${removed.length} removed entries, more than a month should bring`);
  const show = (l) => (l.length ? l.map((x) => '`' + x + '`').join(' ') : 'none');
  out.push(`**${title}:** ${added.length} added, ${removed.length} removed`, '', 'Added: ' + show(added), '', 'Removed: ' + show(removed), '');
}
const intel = Intel.read(readFileSync(to + '/intel.json', 'utf8'));
if (intel.certs.size < 5000) stop('the threat intel has only ' + intel.certs.size + ' certificates');
const age = (Date.now() - Date.parse(intel.updated)) / 864e5;
if (age > 7) stop(`the threat intel is ${Math.round(age)} days old, so the daily job isn't working`);
out.push(`**Threat intel:** from ${intel.updated}, with ${n(intel.certs.size)} certificates, ${n(intel.networks.length)} networks, ${n(intel.addresses.size)} addresses and ${n(intel.names.size)} names`);
console.log(out.join('\n'));
