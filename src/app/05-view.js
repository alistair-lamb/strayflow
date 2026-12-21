  /* strayflow viewer: From the filter to a view: the conversations to draw, and the Sankey's graph.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  // ------------------------------------------------------------ query language (src/query.js)
  const FE = StrayflowFilterEdit;
  const ALIAS = FE.ALIAS;
  const FIELDS = StrayflowQuery.FIELDS;
  const queryCtx = () => (D ? { names: D.names, triage: D.triage, t0: D.t0, t1: D.t1, utc: isUTC() } : {});
  const compileQuery = (q) => StrayflowQuery.compile(q, queryCtx());

  // ------------------------------------------------------------ compute a view
  function lowerBound(t) {
    let lo = 0, hi = D.n;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (D.tsAt(mid) < t) lo = mid + 1; else hi = mid; }
    return lo;
  }

  function metricOf(c) {
    switch (S.metric) {
      case 'sent': return c.bc;
      case 'recv': return c.bs;
      case 'packets': return c.pc + c.ps;
      case 'sessions': return c.n;
      default: return c.bc + c.bs;
    }
  }
  function fmtMetric(v) {
    return S.metric === 'packets' ? fmtInt(v) + ' pkts' : S.metric === 'sessions' ? fmtInt(v) + (v === 1 ? ' session' : ' sessions') : fmtBytes(v);
  }

  function computeView(opt) {
    const win = opt && opt.allTime ? null : S.win;
    const Q = compileQuery(S.query);
    $('#qbox').classList.toggle('bad', Q.errors.length > 0);
    $('#qbox').title = Q.errors.join('\n');
    const flows = D.flows;
    // which sessions the filter keeps doesn't depend on the time, so a drag or play reuses it (never change it in place)
    const mkey = nonTime(S.query) + '|' + S.hideGroup + '|' + S.hideList;
    let mask = D.mask && D.mask.key === mkey ? D.mask.bits : null;
    if (!mask) {
      mask = new Uint8Array(flows.length);
      for (let i = 0; i < flows.length; i++) mask[i] = (S.hideGroup && flows[i].grp) || (S.hideList && flows[i].listed) ? 0 : (Q.empty || Q.flow(flows[i])) ? 1 : 0;
      D.mask = { key: mkey, bits: mask };
    }

    let W = null;
    if (win) {
      W = { bc: new Float64Array(flows.length), bs: new Float64Array(flows.length), pc: new Uint32Array(flows.length), ps: new Uint32Array(flows.length) };
      const a = lowerBound(win[0]), z = lowerBound(win[1]);
      const { flow, len, dir, cnt } = D.pk;
      for (let k = a; k < z; k++) {
        const i = D.order ? D.order[k] : k;
        const fi = flow[i];
        if (!mask[fi]) continue;
        const k1 = cnt ? cnt[i] : 1;
        if (dir[i]) { W.bs[fi] += len[i]; W.ps[fi] += k1; } else { W.bc[fi] += len[i]; W.pc[fi] += k1; }
      }
    }
    const convMap = new Map();
    for (let i = 0; i < flows.length; i++) {
      if (!mask[i]) continue;
      const f = flows[i];
      let bc = f.bc, bs = f.bs, pc = f.pc, ps = f.ps;
      if (W) { bc = W.bc[i]; bs = W.bs[i]; pc = W.pc[i]; ps = W.ps[i]; if (!pc && !ps) continue; }
      const key = f.ck;
      let c = convMap.get(key);
      if (!c) {
        c = { key, c: f.c, s: f.s, svc: f.svc, sp: f.sp, proto: f.proto, pn: f.pn, sname: f.sname, name: f.name, grp: f.grp, flows: [], bc: 0, bs: 0, pc: 0, ps: 0, n: 0, first: Infinity, last: -Infinity };
        convMap.set(key, c);
      }
      c.flows.push(i);
      c.bc += bc; c.bs += bs; c.pc += pc; c.ps += ps; c.n++;
      if (f.first < c.first) c.first = f.first;
      if (f.last > c.last) c.last = f.last;
    }
    const convs = [];
    for (const c of convMap.values()) {
      if (!Q.conv(c)) { convMap.delete(c.key); continue; }
      c.v = metricOf(c);
      if (c.v <= 0) { convMap.delete(c.key); continue; }
      convs.push(c);
    }
    convs.sort((a, b) => b.v - a.v);
    return { convs, convMap, mask, total: D.convTotal };
  }

  // ------------------------------------------------------------ graph
  function scaleFn() {
    if (S.scale === 'sqrt') return Math.sqrt;
    if (S.scale === 'log') return (v) => Math.log1p(v) + 0.2;
    return (v) => v;
  }

  const COLS = [
    { k: 's', key: (c) => c.c },
    { k: 'v', key: (c) => c.svc },
    { k: 'd', key: (c) => c.s },
  ];
  const scoreOf = (c) => D.triage.get(c.key).score;
  const OTHER_OF = { s: 'sources', v: 'services', d: 'destinations' };

  // Everything on one screen, the way small captures have always looked: each column's top N, the rest folded into Other.
  // If anything has to be folded, the chart goes to pages instead (see render).
  function buildGraph(view, H, trim) {
    const auto = Math.max(5, Math.floor(H / 21));
    const keep = {};
    const counts = {};
    for (const col of COLS) {
      const tot = new Map();
      for (const c of view.convs) tot.set(col.key(c), (tot.get(col.key(c)) || 0) + c.v);
      const ranked = Array.from(tot).sort((a, b) => b[1] - a[1]);
      let lim = auto;
      if (ranked.length <= lim + 1) lim = ranked.length;
      if (trim && trim[col.k]) lim = Math.max(1, lim - trim[col.k]);   // labels didn't fit: fold the smallest into Other
      keep[col.k] = new Set(ranked.slice(0, lim).map((r) => r[0]));
      counts[col.k] = { all: ranked.length, shown: Math.min(lim, ranked.length), other: ranked.length - lim };
    }
    return assemble(view.convs, keep, counts, 900);
  }

  // One page: all of its sources, services and destinations, unless a single destination has more of them than fit.
  function buildPage(page, cap) {
    const keep = {}, counts = {};
    for (const col of COLS) {
      const k = page.fold ? StrayflowPager.keepTop(page.convs, cap, col.key, scoreOf) : null;
      const all = new Set(page.convs.map(col.key)).size;
      keep[col.k] = k;
      counts[col.k] = { all, shown: k ? k.size : all, other: k ? all - k.size : 0 };
    }
    return assemble(page.convs, keep, counts, 6000);
  }

  // keep[col]: the keys that get their own node, or null for all of them. The rest share that column's Other node.
  function assemble(convs, keep, counts, maxPaths) {
    const sc = scaleFn();
    const paths = new Map();
    for (const c of convs) {
      const ids = COLS.map((col) => { const k = col.key(c); return col.k + ':' + (!keep[col.k] || keep[col.k].has(k) ? k : '*'); });
      const pk = ids.join('>');
      let p = paths.get(pk);
      if (!p) { p = { key: pk, ids, v: 0, convs: [], score: 0 }; paths.set(pk, p); }
      p.v += c.v;
      p.convs.push(c);
      p.score = Math.max(p.score, scoreOf(c));
    }
    // guard against pathological fan-out
    let plist = Array.from(paths.values()).sort((a, b) => b.v - a.v);
    if (plist.length > maxPaths) plist = plist.slice(0, maxPaths);
    const nodes = new Map();
    const node = (id) => {
      let nd = nodes.get(id);
      if (!nd) {
        const col = id[0], key = id.slice(2);
        const other = key === '*';
        nd = { id, col, key, other, raw: 0, paths: [], convN: 0, score: 0 };
        if (other) nd.count = counts[col].other;
        nodes.set(id, nd);
      }
      return nd;
    };
    const links = [];
    for (const p of plist) {
      const [a, b, z] = p.ids.map(node);
      const w = sc(p.v);
      a.raw += p.v; b.raw += p.v; z.raw += p.v;
      for (const nd of [a, b, z]) { nd.paths.push(p.key); nd.convN += p.convs.length; nd.score = Math.max(nd.score, p.score); }
      p.color = S.colorBy === 'src' ? (a.other ? 0 : D.colSrc.get(a.key) || 0) : (b.other ? 0 : D.colSvc.get(b.key) || 0);
      links.push({ key: p.key + '#1', path: p, source: a.id, target: b.id, value: w });
      links.push({ key: p.key + '#2', path: p, source: b.id, target: z.id, value: w });
    }
    return { nodes: Array.from(nodes.values()), links, counts, paths: new Map(plist.map((p) => [p.key, p])) };
  }
