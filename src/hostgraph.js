/* strayflow host graph — the data behind the one-host view: who a host talked to, worst first, and how to draw each
 * link. No DOM, runs under Node too. The viewer does the drawing with d3.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const HIGH = 60, MEDIUM = 40;   // the same bands as triage.js
  const LIMIT = 24;               // neighbours shown at once around a host; the rest fold into "N more"

  function band(score) { return score >= HIGH ? 'high' : score >= MEDIUM ? 'medium' : score > 0 ? 'low' : 'none'; }

  // Everyone a host talked to, as client or server, one entry per other host: its conversations, their worst score,
  // the bytes both ways, the services, which way the connections went, and when the first one started.
  // convs need c, s, svc, bc, bs, first; scoreOf(conv) -> number.
  function neighbours(convs, host, scoreOf) {
    const by = new Map();
    for (const c of convs) {
      if (c.c !== host && c.s !== host) continue;
      const other = c.c === host ? c.s : c.c;
      if (other === host) continue;
      let n = by.get(other);
      if (!n) by.set(other, n = { key: other, convs: [], score: 0, bytes: 0, svcs: [], out: false, in: false, first: Infinity });
      n.convs.push(c);
      n.score = Math.max(n.score, scoreOf(c));
      n.bytes += c.bc + c.bs;
      if (!n.svcs.includes(c.svc)) n.svcs.push(c.svc);
      if (c.c === host) n.out = true; else n.in = true;
      n.first = Math.min(n.first, c.first);
    }
    const list = Array.from(by.values());
    for (const n of list) n.svcs.sort((a, b) => worst(n.convs, b, scoreOf) - worst(n.convs, a, scoreOf));
    return list.sort((a, b) => b.score - a.score || b.bytes - a.bytes || (a.key < b.key ? -1 : 1));
  }
  const worst = (convs, svc, scoreOf) => Math.max(0, ...convs.filter((c) => c.svc === svc).map(scoreOf));

  // How many to show, and how many fold into "N more".
  function cut(list, limit) {
    const n = limit == null ? LIMIT : limit;
    return { shown: list.slice(0, n), more: Math.max(0, list.length - n) };
  }

  // Line width from traffic, on a log scale capped at 7 px, so one big download doesn't drown out the rest.
  function width(bytes, maxBytes) {
    if (!(bytes > 0)) return 1;
    const top = Math.log10(1 + Math.max(bytes, maxBytes || bytes) / 1000);
    return Math.min(7, 1 + 6 * Math.log10(1 + bytes / 1000) / (top || 1));
  }

  // The edge's label: its worst service, and how many more.
  function label(svcs) { return svcs.length ? svcs[0] + (svcs.length > 1 ? ' +' + (svcs.length - 1) : '') : ''; }

  // Starting positions for new neighbours: a fan around the parent, facing away from the centre, worst first.
  function fan(px, py, cx, cy, count, radius, first) {
    const out = [];
    const away = px === cx && py === cy ? -Math.PI / 2 : Math.atan2(py - cy, px - cx);
    const spread = first ? Math.PI * 2 : Math.min(Math.PI * 1.2, 0.35 * count);
    for (let i = 0; i < count; i++) {
      const a = first ? away + (i / count) * spread : away + (count > 1 ? (i / (count - 1) - 0.5) * spread : 0);
      out.push([px + Math.cos(a) * radius, py + Math.sin(a) * radius]);
    }
    return out;
  }

  // A ring of evenly spaced places around the middle, the first at the top: each batch of neighbours gets its own ring,
  // farther out, so adding more never moves what's there. The last place is kept for the "N more" node.
  function ring(cx, cy, count, k) {
    const r = 140 + 110 * k, off = k % 2 ? Math.PI / Math.max(count, 1) : 0;
    const out = [];
    for (let i = 0; i < count; i++) {
      const a = -Math.PI / 2 + off + (i / count) * Math.PI * 2;
      out.push([cx + Math.cos(a) * r, cy + Math.sin(a) * r]);
    }
    return out;
  }

  const api = { HIGH, MEDIUM, LIMIT, band, neighbours, cut, width, label, fan, ring };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowHostGraph = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
