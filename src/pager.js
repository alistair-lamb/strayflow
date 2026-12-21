/* strayflow pager — splits a crowded Sankey into pages that each fit on one screen. No DOM, runs under Node too.
 * A page is a set of destinations plus every source and service that feeds them, so each band on a page has both ends
 * on that page. Pages run from the highest-scoring destination down, so the worrying traffic is on page 1.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';

  // Room between nodes, and the least height a node gets. A gap at least as tall as a label means labels never
  // collide, so nothing on a page has to be folded away to make room.
  const GAP = 14, MIN_NODE = 4;

  // How many nodes one column can hold in this many pixels (the layout starts 6 px down).
  function capacity(height) {
    return Math.max(3, Math.floor((height - 6 + GAP) / (GAP + MIN_NODE)));
  }

  const byRank = (a, b) => b.score - a.score || b.v - a.v || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);

  // Destinations, worst first: highest conversation score, then most traffic.
  function rankDests(convs, scoreOf) {
    const by = new Map();
    for (const c of convs) {
      let d = by.get(c.s);
      if (!d) by.set(c.s, d = { key: c.s, score: 0, v: 0, convs: [] });
      const sc = scoreOf(c);
      if (sc > d.score) d.score = sc;
      d.v += c.v;
      d.convs.push(c);
    }
    return Array.from(by.values()).sort(byRank);
  }

  // One destination with more sources or services than a page holds. Folded, it is one page with an "N other" node.
  // Spread out (after a click), it becomes as many pages as it takes, each with a share of the sources.
  function spread(d, cap, scoreOf) {
    const bySrc = new Map();
    for (const c of d.convs) {
      let g = bySrc.get(c.c);
      if (!g) bySrc.set(c.c, g = { key: c.c, score: 0, v: 0, convs: [] });
      g.score = Math.max(g.score, scoreOf(c));
      g.v += c.v;
      g.convs.push(c);
    }
    const out = [];
    let cur = null;
    const open = () => { cur = { dests: [d.key], convs: [], s: new Set(), v: new Set() }; out.push(cur); };
    const add = (c) => { cur.convs.push(c); cur.s.add(c.c); cur.v.add(c.svc); };
    for (const g of Array.from(bySrc.values()).sort(byRank)) {
      const svcs = new Set(g.convs.map((c) => c.svc));
      if (svcs.size > cap) {   // one source on more services than fit (a port scan): split it by service
        for (const c of g.convs.slice().sort((a, b) => scoreOf(b) - scoreOf(a) || b.v - a.v)) {
          if (!cur || (!cur.s.has(c.c) && cur.s.size >= cap) || (!cur.v.has(c.svc) && cur.v.size >= cap)) open();
          add(c);
        }
        continue;
      }
      let nv = cur ? cur.v.size : 0;
      if (cur) for (const x of svcs) if (!cur.v.has(x)) nv++;
      if (!cur || cur.s.size + 1 > cap || nv > cap) open();
      for (const c of g.convs) add(c);
    }
    return out.map((p, i) => ({ dests: p.dests, convs: p.convs, part: i + 1, parts: out.length }));
  }

  // opts: { scoreOf(conv) -> number, expanded: Set of destination keys the person spread out }
  // Returns [{ dests: [key], convs: [conv], fold?: true, part?, parts? }]. Conversations need c, s, svc and v.
  // Fills each page in score order. A destination whose sources won't fit on the page being filled waits for the next
  // one, and later destinations that do fit carry on filling this one, so one big neighbour doesn't leave a page half
  // empty. A destination too big for any page gets its own, right after the page it came up on.
  const LOOKAHEAD = 400;
  function paginate(convs, cap, opts) {
    const scoreOf = opts.scoreOf, expanded = opts.expanded || new Set();
    const ds = rankDests(convs, scoreOf).map((d) => {
      const s = new Set(), v = new Set();
      for (const c of d.convs) { s.add(c.c); v.add(c.svc); }
      return { d, s, v, used: false };
    });
    const pages = [];
    let first = 0;
    while (first < ds.length) {
      const cur = { dests: [], convs: [], s: new Set(), v: new Set() }, held = [];
      let misses = 0;
      for (let i = first; i < ds.length && cur.dests.length < cap && misses <= LOOKAHEAD; i++) {
        const x = ds[i];
        if (x.used) continue;
        if (x.s.size > cap || x.v.size > cap) {
          x.used = true;
          const own = expanded.has(x.d.key) ? spread(x.d, cap, scoreOf) : [{ dests: [x.d.key], convs: x.d.convs, fold: true }];
          (cur.dests.length ? held : pages).push(...own);
          continue;
        }
        let ns = cur.s.size, nv = cur.v.size;
        for (const k of x.s) if (!cur.s.has(k)) ns++;
        for (const k of x.v) if (!cur.v.has(k)) nv++;
        if (ns > cap || nv > cap) { misses++; continue; }
        x.used = true;
        cur.dests.push(x.d.key);
        for (const c of x.d.convs) cur.convs.push(c);
        for (const k of x.s) cur.s.add(k);
        for (const k of x.v) cur.v.add(k);
      }
      if (cur.dests.length) pages.push({ dests: cur.dests, convs: cur.convs });
      pages.push(...held);
      while (first < ds.length && ds[first].used) first++;
    }
    return pages;
  }

  // For a folded page: which keys of a column keep their own node. null when they all fit.
  function keepTop(convs, cap, keyOf, scoreOf) {
    const by = new Map();
    for (const c of convs) {
      const k = keyOf(c);
      let g = by.get(k);
      if (!g) by.set(k, g = { key: k, score: 0, v: 0 });
      g.score = Math.max(g.score, scoreOf(c));
      g.v += c.v;
    }
    if (by.size <= cap) return null;
    return new Set(Array.from(by.values()).sort(byRank).slice(0, cap - 1).map((g) => g.key));
  }

  // The page a conversation is drawn on, or -1.
  function pageOf(pages, conv) {
    return pages.findIndex((p) => p.convs.includes(conv));
  }

  const api = { GAP, MIN_NODE, capacity, rankDests, paginate, keepTop, pageOf };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowPager = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
