// Build dist/strayflow.html: one self-contained file with d3, d3-sankey, the parser,
// the triage and exclusion rules, the site lists, the threat intel, the viewer and the gzipped demo capture inlined. No network needed to run it.
//   node build.mjs            -> with the demo capture
//   node build.mjs --no-demo  -> without it (smaller)
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const r = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
const safe = (js) => js.replace(/<\/script/gi, '<\\/script');
const vendor = (p) => {
  for (const base of ['./vendor/', './node_modules/']) {
    const f = new URL(base + p, import.meta.url);
    if (existsSync(f)) return readFileSync(f, 'utf8');
  }
  throw new Error('missing ' + p + ' (run npm install)');
};

let html = r('./src/index.html');
// the viewer is one block of code, kept in src/app/ as numbered parts by what they do
const app = '/* strayflow viewer: d3 + d3-sankey, no server, no network.\n * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */\n{\n  \'use strict\';\n' +
  readdirSync(new URL('./src/app/', import.meta.url)).filter((f) => f.endsWith('.js')).sort().map((f) => r('./src/app/' + f)).join('\n') + '}\n';
const version = JSON.parse(r('./package.json')).version;
const withDemo = !process.argv.includes('--no-demo');
const demo = withDemo ? gzipSync(readFileSync(new URL('./demo/demo.pcap', import.meta.url)), { level: 9 }).toString('base64') : '';

html = html
  .replace('<!--D3-->', () => '<script>' + safe(vendor('d3/dist/d3.min.js')) + '</script>')
  .replace('<!--SANKEY-->', () => '<script>' + safe(vendor('d3-sankey/dist/d3-sankey.min.js')) + '</script>')
  .replace('<!--QUIC-->', () => safe(r('./src/quic.js')))
  .replace('<!--JA4-->', () => safe(r('./src/ja4.js')))
  .replace('<!--CERT-->', () => safe(r('./src/cert.js')))
  .replace('<!--KERBEROS-->', () => safe(r('./src/kerberos.js')))
  .replace('<!--DCERPC-->', () => safe(r('./src/dcerpc.js')))
  .replace('<!--PARSER-->', () => safe(r('./src/parser.js')))
  .replace('<!--SESSION-->', () => safe(r('./src/session.js')))
  .replace('<!--ZEEK-->', () => safe(r('./src/zeek.js')))
  .replace('<!--OPEN-->', () => safe(r('./src/open.js')))
  .replace('<!--INTEL-->', () => safe(r('./src/intel.js')))
  .replace('<!--TRIAGE-->', () => safe(r('./src/triage.js')))
  .replace('<!--EXCLUDE-->', () => safe(r('./src/exclude.js')))
  .replace('<!--VIEWLINK-->', () => safe(r('./src/viewlink.js')))
  .replace('<!--PAGER-->', () => safe(r('./src/pager.js')))
  .replace('<!--HOSTGRAPH-->', () => safe(r('./src/hostgraph.js')))
  .replace('<!--HUNT-->', () => safe(r('./src/hunt.js')))
  .replace('<!--LOOKUP-->', () => safe(r('./src/lookup.js')))
  .replace('<!--FILTEREDIT-->', () => safe(r('./src/filteredit.js')))
  .replace('<!--QUERY-->', () => safe(r('./src/query.js')))
  .replace('<!--SITES-->', () => gzipSync(r('./lists/top-sites.txt'), { level: 9 }).toString('base64'))
  .replace('<!--THREATS-->', () => gzipSync(r('./lists/intel.json'), { level: 9 }).toString('base64'))
  .replace('<!--NETWORKS-->', () => r('./lists/owner-networks.txt').trim())
  .replace('<!--DYNDNS-->', () => r('./lists/dynamic-dns.txt').trim())
  .replace('<!--APP-->', () => safe(app))
  .replace('<!--DEMO-->', () => demo)
  .replace('<!--VERSION-->', () => version);

mkdirSync(new URL('./dist/', import.meta.url), { recursive: true });
writeFileSync(new URL('./dist/strayflow.html', import.meta.url), html);
console.log('dist/strayflow.html', version, (html.length / 1024).toFixed(0) + ' KB', withDemo ? '(with demo)' : '(no demo)');
