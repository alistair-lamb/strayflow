/* strayflow filter editing — the filter bar is the one place the view's filter lives. Clicks in the diagram and the
 * panel buttons edit its text here: set a field, add a value to it, take one off, hide one. No DOM, runs under Node too.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';

  const ALIAS = { client: 'src', source: 'src', server: 'dst', dest: 'dst', destination: 'dst', cport: 'sport', service: 'svc', name: 'host', url: 'uri', protocol: 'proto' };
  // fields where a comma separates values that each match (either one will do)
  const LISTS = new Set(['src', 'dst', 'ip', 'sport', 'dport', 'port', 'svc', 'host']);
  const ADDRESS = new Set(['src', 'dst', 'ip']);
  const TOKEN = /(?:[^\s"]+|"[^"]*")+/g;

  // one term of the filter: !src:a,b -> { neg: true, field: 'src', vals: ['a', 'b'] }. field is null for anything else
  function parse(text) {
    let t = text, neg = false;
    if (t[0] === '!' || (t[0] === '-' && t.length > 1 && !/^-\d/.test(t))) { neg = true; t = t.slice(1); }
    const kv = /^([a-z]+):(.+)$/i.exec(t.replace(/"/g, ''));
    if (!kv) return { text, neg, field: null };
    const field = ALIAS[kv[1].toLowerCase()] || kv[1].toLowerCase();
    const vals = LISTS.has(field) ? kv[2].split(',').filter(Boolean) : [kv[2]];
    return { text, neg, field, vals };
  }
  const terms = (q) => (String(q || '').match(TOKEN) || []).map(parse);
  // a term nobody changed keeps exactly what was typed (an alias, quotes)
  const show = (t) => {
    if (!t.dirty || !t.field) return t.text;
    const v = t.vals.join(',');
    return (t.neg ? '!' : '') + t.field + ':' + (/\s/.test(v) ? '"' + v + '"' : v);
  };
  const join = (ts) => ts.filter((t) => !t.gone).map(show).join(' ');
  const same = (a, b) => String(a).toLowerCase() === String(b).toLowerCase();
  const term = (field, value, neg) => ({ neg: !!neg, field, vals: [String(value)], dirty: true });
  const mine = (t, field, neg) => t.field === field && t.neg === !!neg;

  // take one value out of the field's terms (shown ones, or hidden ones with neg); a term left empty goes
  function drop(ts, field, value, neg) {
    for (const t of ts) {
      if (!mine(t, field, neg)) continue;
      const left = t.vals.filter((v) => !same(v, value));
      if (left.length === t.vals.length) continue;
      if (left.length) { t.vals = left; t.dirty = true; } else t.gone = true;
    }
  }
  function has(q, field, value) {
    const ts = terms(q);
    const any = (neg) => ts.some((t) => mine(t, field, neg) && t.vals.some((v) => same(v, value)));
    return { shown: any(false), hidden: any(true) };
  }
  // just this field's shown values, in order
  function values(q, field) { return terms(q).filter((t) => mine(t, field, false)).flatMap((t) => t.vals); }

  // a plain click: the field becomes this one value, the rest of the filter stays as it is
  function set(q, field, value) {
    const ts = terms(q);
    drop(ts, field, value, true);   // it can't be hidden and shown at once
    const first = ts.find((t) => mine(t, field, false));
    for (const t of ts) if (mine(t, field, false)) t.gone = true;
    if (first) { first.gone = false; first.vals = [String(value)]; first.dirty = true; } else ts.push(term(field, value));
    return join(ts);
  }
  // a shift-click: one more value for the field, so either one matches
  function add(q, field, value) {
    const ts = terms(q);
    drop(ts, field, value, true);
    const mineNow = ts.filter((t) => mine(t, field, false) && !t.gone);
    if (mineNow.some((t) => t.vals.some((v) => same(v, value)))) return join(ts);
    const last = mineNow[mineNow.length - 1];
    if (last && LISTS.has(field)) { last.vals.push(String(value)); last.dirty = true; } else ts.push(term(field, value));
    return join(ts);
  }
  // take a value out of the field: what a second click on the same node, or Esc, does
  function remove(q, field, value) { const ts = terms(q); drop(ts, field, value, false); return join(ts); }
  // "Hide this": !field:value, where it can be seen and undone
  function hide(q, field, value) {
    const ts = terms(q);
    drop(ts, field, value, false);
    const mineNow = ts.filter((t) => mine(t, field, true) && !t.gone);
    if (mineNow.some((t) => t.vals.some((v) => same(v, value)))) return join(ts);
    const last = mineNow[mineNow.length - 1];
    if (last && LISTS.has(field)) { last.vals.push(String(value)); last.dirty = true; } else ts.push(term(field, value, true));
    return join(ts);
  }
  // "Clear filter" on one node: whatever the filter says about this value, shown or hidden, goes
  function clear(q, field, value) { const ts = terms(q); drop(ts, field, value, false); drop(ts, field, value, true); return join(ts); }
  // a click on a node: set it, or with shift add it; clicking what's already the whole of the field takes it off
  function click(q, field, value, shift) {
    const now = values(q, field);
    if (shift) return now.some((v) => same(v, value)) ? remove(q, field, value) : add(q, field, value);
    return now.length === 1 && same(now[0], value) ? remove(q, field, value) : set(q, field, value);
  }

  // Undo for the filter bar: each change, clicked or typed, can be stepped back
  function history(limit) {
    const was = [];
    const max = limit || 100;
    return {
      push(q) { if (was[was.length - 1] !== q) was.push(q); if (was.length > max) was.shift(); },
      back() { return was.length ? was.pop() : null; },
      get size() { return was.length; },
      clear() { was.length = 0; },
    };
  }

  // ---- matching, shared with the viewer's filter
  function globRe(v) { return new RegExp('^' + v.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i'); }
  function textMatcher(v) {
    v = v.toLowerCase();
    if (v.includes('*')) { const re = globRe(v); return (s) => !!s && re.test(s); }
    return (s) => !!s && s.toLowerCase().includes(v);
  }
  // an address, CIDR, glob, prefix ("10.1."), or a name where an address was expected (names: ip -> [names])
  function ipMatcher(v, names) {
    const cidr = v.match(/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/);
    if (cidr) {
      const toN = (ip) => ip.split('.').reduce((a, o) => (a * 256) + (+o), 0);
      const size = Math.pow(2, 32 - +cidr[2]);
      const lo = Math.floor(toN(cidr[1]) / size) * size;
      return (ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && (toN(ip) >= lo && toN(ip) < lo + size);
    }
    if (v.includes('*')) { const re = globRe(v); return (ip) => re.test(ip); }
    if (/[a-z]/i.test(v) && !v.includes(':')) {
      const t = textMatcher(v);
      return (ip) => !!names && !!names[ip] && names[ip].some(t);
    }
    if (v.endsWith('.') || v.endsWith(':')) return (ip) => ip.startsWith(v);
    return (ip) => ip === v.toLowerCase();
  }
  // either of a comma list: src:a,b
  function anyOf(v, make) {
    const ms = String(v).split(',').filter(Boolean).map(make);
    if (!ms.length || ms.some((m) => !m)) return null;
    return ms.length === 1 ? ms[0] : (x) => ms.some((m) => m(x));
  }

  // Something that has only an address, like an ARP warning: does the filter keep it? Address terms and plain words
  // are tested on the address. Anything else the filter asks for (a port, a service, a size, a tag) it can't have,
  // so it isn't kept; a hidden port or service it can't have either, so that doesn't stop it.
  // -> { keep, why }: why is 'empty', 'address' or 'other'
  function addressOnly(q, ip, names) {
    const ts = terms(q);
    if (!ts.length) return { keep: true, why: 'empty' };
    const nm = (names && names[ip]) || [];
    let other = false;
    const groups = new Map();
    for (const t of ts) {
      let hit;
      if (t.field && ADDRESS.has(t.field)) { const m = anyOf(t.vals.join(','), (v) => ipMatcher(v, names)); hit = !!m && m(ip); }
      else if (!t.field && !/[<>=]/.test(t.text)) {
        const w = t.text.replace(/^[!-]/, '').replace(/"/g, '');
        const m = textMatcher(w); hit = m(ip) || nm.some(m);
      } else { if (!t.neg) other = true; continue; }
      const k = (t.field || '*' + t.text) + '|' + t.neg;
      if (!groups.has(k)) groups.set(k, { neg: t.neg, hit: false });
      if (hit) groups.get(k).hit = true;
    }
    if (other) return { keep: false, why: 'other' };
    return { keep: Array.from(groups.values()).every((g) => (g.neg ? !g.hit : g.hit)), why: 'address' };
  }

  const api = { ALIAS, LISTS, terms, has, values, set, add, remove, hide, clear, click, history, globRe, textMatcher, ipMatcher, anyOf, addressOnly };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowFilterEdit = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
