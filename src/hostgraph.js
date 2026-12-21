/* strayflow host graph — the data behind the one-host view: who a host talked to, worst first, and how to draw each
 * link, where everything goes, and which labels fit. No DOM, runs under Node too. The viewer does the drawing with d3.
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

  // ---- one host in the middle, its neighbours on a ring that fills the canvas

  // The everyday services: an edge that uses nothing else and doesn't score has no label until hovered.
  const COMMON = new Set(['443/tcp', '80/tcp', '53/udp']);
  const unusual = (svcs) => svcs.filter((x) => !COMMON.has(x));
  // the edge's label, or '' for one that only shows on hover
  function edgeLabel(svcs, score) {
    if (score > 0) return label(svcs);
    const odd = unusual(svcs);
    return odd.length ? odd[0] + (svcs.length > 1 ? ' +' + (svcs.length - 1) : '') : '';
  }

  // Node radius from traffic: a log scale from 4 to 11 px, so a big download doesn't dwarf everything else.
  function radius(bytes, maxBytes) {
    if (!(bytes > 0)) return 4;
    const top = Math.log10(1 + Math.max(bytes, maxBytes || bytes) / 1000);
    return Math.min(11, 4 + 7 * Math.log10(1 + bytes / 1000) / (top || 1));
  }

  // A label cut to fit, with an ellipsis: measure(text) -> pixels.
  function fit(text, max, measure) {
    if (measure(text) <= max) return text;
    let lo = 0, hi = text.length;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (measure(text.slice(0, mid) + '…') <= max) lo = mid; else hi = mid - 1; }
    return text.slice(0, Math.max(1, lo)) + '…';
  }

  // Places for the neighbours, in the order given (worst first): alternately right and left of the middle, top to
  // bottom, evenly spaced in height on an ellipse that fills the canvas, so labels stacked down each side never share
  // a line. Labels sit level, outside their node: to the right on the right half, to the left on the left half.
  // items: [{ id, w }] (w: label width in px). -> { cx, cy, rx, ry, at: [{ x, y, side }] } in canvas pixels.
  function layout(W, H, items, opt) {
    const o = Object.assign({ pad: 18, gap: 18, top: 16, bottom: 18 }, opt);
    const cy = o.top + (H - o.top - o.bottom) / 2;
    const ry = Math.max(40, (H - o.top - o.bottom) / 2 - 4);
    const wR = Math.max(0, ...items.filter((_, i) => i % 2 === 0).map((x) => x.w));
    const wL = Math.max(0, ...items.filter((_, i) => i % 2 === 1).map((x) => x.w));
    // as wide as the labels on each side allow, the middle moved over if one side's labels are longer
    const rx = Math.max(70, (W - 2 * o.pad - wR - wL - 2 * o.gap) / 2);
    const cx = Math.max(o.pad + wL + o.gap + rx, Math.min(W / 2, W - o.pad - wR - o.gap - rx)) || W / 2;
    const nR = Math.ceil(items.length / 2), nL = Math.floor(items.length / 2);
    const at = items.map((_, i) => {
      const right = i % 2 === 0, n = right ? nR : nL, k = i >> 1;
      // a few neighbours spread out to fill the height too; many keep an even spacing that never reaches the poles
      const m = n < 2 ? 0 : Math.max(1 - 1 / n, Math.min(0.9, 0.45 + 0.1 * n));
      const y = cy + ry * (n < 2 ? 0 : -m + k * (2 * m / (n - 1)));
      const dx = rx * Math.sqrt(Math.max(0, 1 - Math.pow((y - cy) / ry, 2)));
      return { x: cx + (right ? dx : -dx), y, side: right ? 'r' : 'l' };
    });
    return { cx, cy, rx, ry, at };
  }

  // The collision pass. Each label has places it may go, best first; the most important label goes first and takes
  // the first place that overlaps nothing already there (fixed: boxes nothing may cover, like nodes). A label with
  // no free place is hidden, so the least important are the ones that go.
  // labels: [{ id, prio, at: [{ x0, y0, x1, y1, ... }] }] -> Map id -> the chosen place, or null when hidden
  const hits = (a, b, m) => a.x0 < b.x1 + m && b.x0 < a.x1 + m && a.y0 < b.y1 + m && b.y0 < a.y1 + m;
  function place(labels, fixed, margin) {
    const m = margin == null ? 1 : margin;
    const taken = (fixed || []).slice();
    const out = new Map();
    labels.slice().sort((a, b) => b.prio - a.prio).forEach((l) => {
      const ok = l.at.find((box) => !taken.some((t) => t.owner !== l.id && hits(box, t, m)));
      out.set(l.id, ok || null);
      if (ok) taken.push(ok);
    });
    return out;
  }
  function overlaps(boxes, margin) {
    let n = 0;
    for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) if (hits(boxes[i], boxes[j], margin == null ? 0 : margin)) n++;
    return n;
  }

  // The whole drawing for one host: where each neighbour goes, how big and what colour, and where each label goes.
  // ns: neighbours() output (already cut), more: how many didn't fit, measure(text, kind) -> px for 'node' or 'edge'.
  function draw(W, H, center, ns, more, measure) {
    const maxB = Math.max(1, ...ns.map((n) => n.bytes));
    const cap = Math.max(90, Math.min(220, W * 0.2));
    const items = ns.map((n) => ({ id: n.key, name: n.name || n.key, score: n.score, bytes: n.bytes, svcs: n.svcs }));
    if (more) items.push({ id: 'more:' + center.id, more, name: more + ' more', score: -1, bytes: 0, svcs: [] });
    for (const it of items) { it.text = fit(it.name, cap, (t) => measure(t, 'node')); it.w = measure(it.text, 'node'); }
    const L = layout(W, H, items.map((it) => ({ id: it.id, w: it.w + 14 })));
    const nodes = items.map((it, i) => Object.assign(it, L.at[i], { r: it.more ? 9 : radius(it.bytes, maxB), band: it.more ? 'more' : band(it.score) }));
    const c = { id: center.id, x: L.cx, y: L.cy, r: 13, text: fit(center.name || center.id, cap * 1.4, (t) => measure(t, 'center')) };
    c.w = measure(c.text, 'center');
    const LH = 14, EH = 13;
    // nothing may cover a node, or the middle's label (it has its own background, under the middle node)
    const fixed = nodes.map((n) => ({ x0: n.x - n.r, y0: n.y - n.r, x1: n.x + n.r, y1: n.y + n.r, owner: n.id }));
    fixed.push({ x0: c.x - c.r, y0: c.y - c.r, x1: c.x + c.r, y1: c.y + c.r, owner: c.id });
    c.box = { x0: c.x - c.w / 2 - 5, y0: c.y + c.r + 3, x1: c.x + c.w / 2 + 5, y1: c.y + c.r + 3 + LH + 4, owner: c.id };
    fixed.push(c.box);
    const labels = [];
    for (const n of nodes) {
      const at = [];
      for (const dy of [0, -4, 4, -8, 8, -12, 12]) {
        const y = n.y + dy, x0 = n.side === 'r' ? n.x + n.r + 5 : n.x - n.r - 5 - n.w;
        at.push({ x0, y0: y - LH / 2, x1: x0 + n.w, y1: y + LH / 2, tx: n.side === 'r' ? x0 : x0 + n.w, ty: y, anchor: n.side === 'r' ? 'start' : 'end' });
      }
      labels.push({ id: n.id, prio: (n.more ? 1000 : n.score) * 10 + 5 + Math.min(4, Math.log10(1 + n.bytes) / 3), at });
      const t = n.more ? '' : edgeLabel(n.svcs, n.score);
      n.edgeText = t;
      if (!t) continue;
      const w = measure(t, 'edge') + 6;
      labels.push({ id: 'e:' + n.id, prio: n.score * 10 + 2, at: [0.55, 0.45, 0.65, 0.38, 0.72, 0.3].map((f) => {
        const x = c.x + (n.x - c.x) * f, y = c.y + (n.y - c.y) * f;
        return { x0: x - w / 2, y0: y - EH / 2, x1: x + w / 2, y1: y + EH / 2, tx: x, ty: y, anchor: 'middle' };
      }) });
    }
    const placed = place(labels, fixed, 1.5);
    for (const n of nodes) { n.label = placed.get(n.id); n.edgeLabel = n.edgeText ? placed.get('e:' + n.id) : null; }
    return { center: c, nodes, cx: L.cx, cy: L.cy };
  }

  // ---- play: the window slides through time at its own width, as it does for the Sankey
  function playStep(a, w, t0, t1, elapsed, sweep) {
    const next = a + (t1 - t0 - w) * (elapsed / sweep);
    return next + w >= t1 ? { a: t1 - w, done: true } : { a: next, done: false };
  }
  // a connection shows while any of its conversations overlaps the window
  const live = (convs, win) => convs.some((c) => c.first <= win[1] && c.last >= win[0]);

  const api = { HIGH, MEDIUM, LIMIT, COMMON, band, neighbours, cut, width, label, edgeLabel, unusual, radius, fit, layout, place, overlaps, draw, playStep, live };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowHostGraph = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
