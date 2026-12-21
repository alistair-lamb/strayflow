#!/usr/bin/env node
// Checks hunt queries' syntax. KQL goes through Microsoft's own parser and analyzer (Kusto.Language) when it's
// installed, against stand-in tables with the documented columns; SPL and CQL get a structural check: every command
// or function is one the product documents, and quotes, brackets and comments are closed.
//   npm install --no-save @kusto/language-service-next     (once, for the KQL check)
//   node tools/check_hunt.mjs queries.kql [more files...]   (the language comes from the extension: .spl .kql .cql)
// Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

// Documented columns of the tables the KQL queries use (Defender XDR advanced hunting, Sentinel).
const TABLES = {
  DeviceNetworkEvents: 'Timestamp:datetime, DeviceId:string, DeviceName:string, ActionType:string, LocalIP:string, LocalPort:int, RemoteIP:string, RemotePort:int, RemoteUrl:string, Protocol:string, InitiatingProcessFileName:string, AdditionalFields:dynamic',
  CommonSecurityLog: 'TimeGenerated:datetime, DeviceVendor:string, SourceIP:string, SourcePort:int, DestinationIP:string, DestinationPort:int, DestinationHostName:string, Protocol:string, RequestURL:string, RequestClientApplication:string, SentBytes:long, ReceivedBytes:long',
  DnsEvents: 'TimeGenerated:datetime, ClientIP:string, Name:string, IPAddresses:string, QueryType:string, ResultCode:int',
};
const SPL_COMMANDS = new Set(['tstats', 'search', 'stats', 'eval', 'where', 'rename', 'sort', 'streamstats', 'convert', 'rex', 'fillnull', 'bin', 'table', 'dedup', 'eventstats']);
const CQL_FUNCTIONS = new Set(['groupBy', 'count', 'min', 'max', 'avg', 'sort', 'test', 'in', 'cidr', 'bucket', 'regex', 'length']);

let kusto = null;
try {
  global.Bridge = require('@kusto/language-service-next/bridge.min.js');
  require('@kusto/language-service-next/Kusto.Language.Bridge.min.js');
  kusto = global.Kusto;
} catch (e) { /* not installed: KQL gets the structural check only */ }

function balanced(q) {
  const errs = [];
  const body = q.replace(/```[\s\S]*?```/g, '').replace(/^\s*\/\/.*$/gm, '').replace(/\s\/\/ .*$/gm, '');
  if (/```/.test(body)) errs.push('a comment is never closed');
  let depth = 0, sq = 0, inStr = null;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (inStr) { if (c === '\\' && inStr === '"') i++; else if (c === inStr) inStr = null; continue; }
    if (c === '"' || (c === "'" && !/[a-z]/i.test(body[i - 1] || ''))) { inStr = c; continue; }
    if (c === '(') depth++; else if (c === ')') depth--; else if (c === '[') sq++; else if (c === ']') sq--;
    if (depth < 0 || sq < 0) { errs.push('a bracket closes before it opens'); break; }
  }
  if (inStr) errs.push('a string is never closed');
  if (depth > 0 || sq > 0) errs.push('a bracket is never closed');
  return errs;
}
function checkSpl(q) {
  const errs = balanced(q);
  const body = q.replace(/```[\s\S]*?```/g, '').trim();
  const segs = body.split(/\n\|/).map((s, i) => (i ? s : s.replace(/^\|/, '')).trim());
  segs.forEach((s, i) => {
    const cmd = s.split(/\s/)[0];
    if (i === 0 && !body.startsWith('|')) return;   // a plain search to start with
    if (!SPL_COMMANDS.has(cmd)) errs.push('unknown command: ' + cmd);
    if (cmd === 'tstats' && !/\bfrom datamodel=\w+(\.\w+)?/.test(s)) errs.push('tstats without from datamodel=');
  });
  if (/\$\w+\$/.test(body)) errs.push('an unfilled $token$');
  return errs;
}
function checkCql(q) {
  const errs = balanced(q);
  const lines = q.split('\n').filter((l) => l.trim() && !l.trim().startsWith('//'));
  for (const l of lines.slice(1)) {
    const s = l.replace(/\s\/\/ .*$/, '').trim();
    if (!s.startsWith('|')) { errs.push('a line that is not a pipe step: ' + s); continue; }
    const m = /^\|\s*([A-Za-z_]+)\s*\(/.exec(s);
    if (m && !CQL_FUNCTIONS.has(m[1])) errs.push('unknown function: ' + m[1]);
    if (!m && !/^\|\s*[\w#@.]+\s*(:=|=|!=)\s*\S/.test(s)) errs.push('not a filter, an assignment or a function: ' + s);
  }
  return errs;
}
function checkKql(q) {
  const errs = balanced(q);
  if (!kusto) return errs;
  const stand = Object.entries(TABLES).map(([t, cols]) => 'let ' + t + ' = datatable(' + cols + ')[];\n').join('');
  const code = kusto.Language.KustoCode.ParseAndAnalyze(stand + q);
  const d = code.GetDiagnostics();
  for (let i = 0; i < d.Count; i++) { const x = d.getItem(i); if (String(x.Severity) === 'Error') errs.push('Kusto: ' + x.Message + ' at "' + (stand + q).slice(x.Start, x.Start + 30).replace(/\n/g, ' ') + '"'); }
  return errs;
}

// queries in a file are separated by a blank line; the comment lines before one belong to it
function queries(text) { return text.split(/\n\s*\n/).map((s) => s.trim()).filter((s) => s.replace(/```[\s\S]*?```/g, '').replace(/^\s*\/\/.*$/gm, '').trim()); }

export function check(text, lang) {
  const fn = lang.startsWith('spl') ? checkSpl : lang === 'kql' ? checkKql : checkCql;
  return queries(text).map((q) => ({ q, errs: fn(q) })).filter((x) => x.errs.length);
}
export const kqlParser = !!kusto;

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split('/').pop())) {
  let bad = 0, total = 0;
  for (const f of process.argv.slice(2)) {
    const lang = f.endsWith('.kql') ? 'kql' : f.endsWith('.cql') ? 'cql' : 'spl';
    const text = readFileSync(f, 'utf8');
    total += queries(text).length;
    for (const { q, errs } of check(text, lang)) { bad++; console.log(f + ':\n  ' + errs.join('\n  ') + '\n  in: ' + q.split('\n').filter((l) => !/^(\/\/|```)/.test(l.trim())).slice(0, 2).join(' / ')); }
  }
  console.log(total + ' queries checked, ' + bad + ' with problems' + (kusto ? '' : ' (KQL parser not installed: structural check only)'));
  process.exit(bad ? 1 : 0);
}
