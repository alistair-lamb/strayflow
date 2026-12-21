  /* strayflow viewer: Drawing the Sankey: layout, bands, nodes, pages, clicks, the tooltip and the summary line.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  // ------------------------------------------------------------ rendering: sankey
  const svg = d3.select('#sk').on('mouseleave', () => { if (S.hover) { S.hover = null; applyFocus(); hideTip(); } });
  const gHit = svg.append('g');   // wider, invisible targets under the thin bands
  const gLinks = svg.append('g');
  const gNodes = svg.append('g');
  const chartEl = $('#chart');
  const tip = $('#tip');

  function nodeLabel(nd) {
    const narrow = chartEl.clientWidth < 760;
    if (nd.other) return { main: fmtInt(nd.count) + ' other ' + OTHER_OF[nd.col], sub: '' };
    if (nd.col === 's') return { main: nd.key, sub: '', mono: true };
    if (nd.col === 'v') {
      const p = parseInt(nd.key, 10);
      const sname = nd.key === '443/udp' ? 'quic' : (SERVICES[p] && nd.key.includes('/') ? SERVICES[p] : '');
      return { main: nd.key, sub: narrow ? '' : sname, mono: true };
    }
    const nm = D.names[nd.key] && D.names[nd.key][0];
    if (!nm) return { main: nd.key, sub: '', mono: true };
    return { main: nm, sub: narrow ? '' : nd.key };
  }

  // text measuring for label gutters
  const measureCtx = document.createElement('canvas').getContext('2d');
  let fonts = null;
  function textW(str, kind) {
    if (!fonts) {
      const cs = getComputedStyle(document.documentElement);
      const mono = cs.getPropertyValue('--mono') || 'monospace', sans = cs.getPropertyValue('--sans') || 'sans-serif';
      fonts = { mono: '11px ' + mono, sans: '11.5px ' + sans, sub: '10.5px ' + mono };
    }
    measureCtx.font = fonts[kind];
    return measureCtx.measureText(str).width;
  }
  function labelW(L) {
    return textW(L.main, L.mono ? 'mono' : 'sans') + (L.sub ? 6 + textW(L.sub, 'sub') : 0);
  }
  function fitLabel(L, cap) {
    if (labelW(L) <= cap) return L;
    const out = { ...L, sub: '' };
    if (labelW(out) <= cap) return out;
    let s = out.main;
    while (s.length > 4 && textW('…' + s, L.mono ? 'mono' : 'sans') > cap) s = s.slice(1);
    out.main = '…' + s;
    return out;
  }

  // Moves a column's nodes apart, keeping their order, so label centres sit LABEL_GAP apart and bodies keep their padding.
  // Uses the layout's own height first, then the whole chart. When the column can't fit it moves nothing and
  // says how many pixels short it is.
  const LABEL_GAP = 13;
  function spreadColumn(ns, top, bottom, maxBottom, pad) {
    if (ns.length < 2) return { moved: false, short: 0 };
    ns.sort((a, b) => a.y0 - b.y0);
    const h = ns.map((n) => n.y1 - n.y0);
    const need = ns.map((n, i) => i ? Math.max(LABEL_GAP, (h[i - 1] + h[i]) / 2 + Math.min(pad, 3)) : 0);
    const c0 = ns.map((n) => (n.y0 + n.y1) / 2);
    if (need.every((v, i) => !i || c0[i] - c0[i - 1] >= v - 0.01)) return { moved: false, short: 0 };
    let short = 0;
    for (const end of [bottom, maxBottom]) {
      const c = c0.slice();
      for (let i = 1; i < c.length; i++) c[i] = Math.max(c[i], c[i - 1] + need[i]);
      const last = c.length - 1;
      c[last] = Math.min(c[last], end - h[last] / 2);
      for (let i = last - 1; i >= 0; i--) c[i] = Math.min(c[i], c[i + 1] - need[i + 1]);
      short = top - (c[0] - h[0] / 2);
      if (short > 0.01) continue;
      ns.forEach((n, i) => { const dy = c[i] - c0[i]; n.y0 += dy; n.y1 += dy; });
      return { moved: true, short: 0 };
    }
    return { moved: false, short };
  }

  // Lays the graph out in W x H. Paged layouts keep a label's height between nodes, so labels never collide and
  // nothing needs folding; the one-screen layout folds its smallest nodes into Other when labels don't fit.
  const PAD_X = 14, PAGER_H = 38, HIT_W = 9;
  function layoutGraph(build, W, H, paged) {
    // label gutters: source labels sit left of their nodes, destination labels right of theirs, clear of the bands
    const narrowW = W < 760;
    const capL = Math.max(60, W * (narrowW ? 0.24 : 0.17)), capR = Math.max(80, W * (narrowW ? 0.3 : 0.3));
    // lay out; if a column has more nodes than labels can fit, fold its smallest into Other and lay out again
    const trim = { s: 0, v: 0, d: 0 };
    let g, gutL, gutR, Hs;
    for (let pass = 0; ; pass++) {
      g = build(trim);
      let needL = 0, needR = 0;
      for (const nd of g.nodes) {
        if (nd.col === 's') { nd.L = fitLabel(nodeLabel(nd), capL); needL = Math.max(needL, labelW(nd.L)); }
        else if (nd.col === 'd') { nd.L = fitLabel(nodeLabel(nd), capR); needR = Math.max(needR, labelW(nd.L)); }
        else nd.L = nodeLabel(nd);
      }
      gutL = PAD_X + Math.ceil(needL) + 8; gutR = PAD_X + Math.ceil(needR) + 8;
      const maxNodes = Math.max(1, ...['s', 'v', 'd'].map((k) => g.nodes.filter((n) => n.col === k).length));
      const pad = paged ? StrayflowPager.GAP : Math.max(2, Math.min(14, (H * 0.35) / maxNodes));
      Hs = Math.min(H, 110 + maxNodes * 64);   // a handful of nodes shouldn't become giant slabs
      const sk = d3.sankey()
        .nodeId((d) => d.id)
        .nodeAlign(d3.sankeyJustify)
        .nodeWidth(9)
        .nodePadding(pad)
        // pages put the highest scores at the top of each column
        .nodeSort(paged ? (a, b) => (a.other - b.other) || (b.score - a.score) || (b.value - a.value) : (a, b) => (a.other - b.other) || (b.value - a.value))
        .extent([[gutL, 6], [W - gutR, Hs]]);
      if (!g.links.length) break;
      sk({ nodes: g.nodes, links: g.links });
      // small nodes bunch up where their links point, closer than a label is tall; move them apart so every label fits
      let moved = false, again = false;
      for (const col of ['s', 'v', 'd']) {
        const r = spreadColumn(g.nodes.filter((n) => n.col === col), 6, Hs, H, pad);
        moved = r.moved || moved;
        if (!paged && r.short > 0 && g.counts[col].shown > 1 && pass < 8) { trim[col] += Math.ceil(r.short / LABEL_GAP); again = true; }
      }
      if (again) continue;
      if (moved) sk.update({ nodes: g.nodes, links: g.links });
      break;
    }
    return { g, gutL, gutR, Hs };
  }

  function resetPages() { S.page = 0; S.expanded = new Set(); S.anchor = null; }   // the anchor is for resizes; anything else starts at page 1

  // a band and the wider target under a thin one behave the same
  const bandEvents = (sel) => sel
    .on('mouseenter', (e, d) => { S.hover = { type: 'path', key: d.path.key }; applyFocus(); showTip(e, d.path); })
    .on('mousemove', moveTip)
    .on('mouseleave', () => { S.hover = null; applyFocus(); hideTip(); })
    .on('click', (e, d) => { e.stopPropagation(); select({ type: 'path', key: d.path.key }); });
  function render(opt) {
    if (!D) return;
    opt = opt || {};
    const anim = opt.anim == null ? 450 : opt.anim;
    const view = computeView();
    const W = chartEl.clientWidth;
    const baseH = chartEl.clientHeight - 30;
    const H0 = Math.max(220, baseH - 16);
    const padX = PAD_X;
    // One screen if everything fits the way it always has. Otherwise pages, each a share of the destinations with
    // every source and service that feeds them, worst first. The pager bar takes some height, so measure twice.
    const oneScreen = (h) => layoutGraph((trim) => buildGraph(view, h, trim), W, h, false);
    const opts = { scoreOf, expanded: S.expanded };
    const quick = buildGraph(view, H0);   // already folding before any layout: no need to lay it out
    let H = H0, L = quick.nodes.some((n) => n.other) ? { g: quick } : oneScreen(H0), pages = null, cap = 0;
    if (L.g.nodes.some((n) => n.other)) { cap = StrayflowPager.capacity(H0); pages = StrayflowPager.paginate(view.convs, cap, opts); }
    const bar = !!pages && pages.length > 1;
    if (bar) {
      H = Math.max(200, H0 - PAGER_H);
      if (!pages) { L = oneScreen(H); if (L.g.nodes.some((n) => n.other)) pages = []; }
      if (pages) { cap = StrayflowPager.capacity(H); pages = StrayflowPager.paginate(view.convs, cap, opts); }
    }
    if (pages && pages.length) {
      // after a resize, stay with the destinations that were on screen
      const resized = S.anchor && S.cap && S.cap !== cap;
      if (resized) { const i = pages.findIndex((p) => p.dests.includes(S.anchor)); if (i >= 0) S.page = i; }
      S.page = Math.max(0, Math.min(S.page, pages.length - 1));
      const page = pages[S.page];
      S.cap = cap;
      if (!resized) S.anchor = page.dests[0];
      L = layoutGraph(() => buildPage(page, cap), W, H, true);
    } else { pages = null; S.page = 0; S.cap = 0; S.anchor = null; }
    const { g, gutL, gutR } = L;
    VIEW = { ...view, graph: g, pages, paged: !!pages };

    svg.attr('width', W).attr('height', H + 16);
    $('#empty').classList.toggle('on', g.links.length === 0);
    renderPager(bar, view);

    // column x positions for headers
    const colX = { s: padX, v: null, d: W - padX };
    let svcLabelW = 0;
    for (const nd of g.nodes) if (nd.col === 'v') { if (colX.v == null) colX.v = nd.x0; svcLabelW = Math.max(svcLabelW, labelW(nd.L)); }
    VIEW.zones = colX.v == null ? [] : [[0, gutL], [colX.v, colX.v + 9 + svcLabelW + 12], [W - gutR, W]];
    const c = g.counts;
    const hdr = [
      ['Source', c.s, 'left:' + colX.s + 'px'],
      ['Service', c.v, colX.v != null ? 'left:' + colX.v + 'px' : 'left:50%'],
      ['Destination', c.d, 'right:' + padX + 'px'],
    ];
    const inView = VIEW.paged ? Object.fromEntries(COLS.map((col) => [col.k, new Set(view.convs.map(col.key)).size])) : null;
    hdr.forEach((h, i) => { h[3] = inView && inView[COLS[i].k] > (h[1] ? h[1].all : 0) ? ' of ' + fmtInt(inView[COLS[i].k]) : ''; });
    $('#cols').innerHTML = g.links.length ? hdr.map(([t, n, pos, of]) => '<div style="' + pos + '">' + t + ' <span>' + fmtInt(n ? n.all : 0) + of + '</span></div>').join('') : '';

    const t = svg.transition().duration(anim).ease(d3.easeCubicOut);
    const linkPath = d3.sankeyLinkHorizontal();

    gLinks.selectAll('path.lnk')
      .data(g.links, (d) => d.key)
      .join(
        (enter) => enter.append('path').attr('class', 'lnk')
          .attr('d', linkPath).attr('stroke-width', 0)
          .call((e) => e.transition(t).attr('stroke-width', (d) => Math.max(1, d.width))),
        (update) => update.call((u) => u.transition(t).attr('d', linkPath).attr('stroke-width', (d) => Math.max(1, d.width))),
        (exit) => exit.call((x) => x.transition(t).attr('stroke-width', 0).remove()),
      )
      .style('stroke', (d) => 'var(--c' + d.path.color + ')')
      .call(bandEvents);
    // a band thinner than HIT_W gets a target that wide underneath it: easy to hit, and it never covers another band
    gHit.selectAll('path.hit')
      .data(g.links.filter((d) => d.width < HIT_W), (d) => d.key)
      .join('path').attr('class', 'hit')
      .attr('d', linkPath).attr('stroke-width', HIT_W)
      .call(bandEvents);

    // label collision pass per column
    const shown = new Set();
    for (const col of ['s', 'v', 'd']) {
      // "Other" first, then bigger nodes win; a label needs LABEL_GAP of clearance from every label already placed
      const placed = [];
      g.nodes.filter((n) => n.col === col)
        .sort((a, b) => (b.other - a.other) || ((b.y1 - b.y0) - (a.y1 - a.y0)))
        .forEach((n) => {
          const cy = (n.y0 + n.y1) / 2;
          if (placed.every((y) => Math.abs(y - cy) >= LABEL_GAP - 0.5)) { shown.add(n.id); placed.push(cy); }
        });
    }

    const nsel = gNodes.selectAll('g.nd')
      .data(g.nodes, (d) => d.id)
      .join(
        (enter) => {
          const ge = enter.append('g').attr('class', 'nd').attr('opacity', 0)
            .attr('transform', (d) => 'translate(' + d.x0 + ',' + d.y0 + ')');
          ge.append('rect');
          ge.append('text').attr('class', 'lbl');
          return ge;
        },
        (update) => update,
        (exit) => exit.call((x) => x.transition(t).attr('opacity', 0).remove()),
      )
      .classed('other', (d) => d.other);
    nsel.transition(t).attr('opacity', 1).attr('transform', (d) => 'translate(' + d.x0 + ',' + d.y0 + ')');
    nsel.select('rect')
      .style('fill', (d) => d.other ? null : d.col === 's' ? 'var(--c' + (D.colSrc.get(d.key) || 0) + ')' : d.col === 'v' ? 'var(--c' + (S.colorBy === 'svc' ? (D.colSvc.get(d.key) || 0) : 0) + ')' : 'var(--c0)')
      .transition(t)
      .attr('width', (d) => d.x1 - d.x0)
      .attr('height', (d) => Math.max(1, d.y1 - d.y0));
    nsel.select('text').each(function (d) {
      const L = d.L || nodeLabel(d);
      const right = d.col !== 's';
      const sel = d3.select(this);
      sel.attr('text-anchor', right ? 'start' : 'end')
        .classed('mono', !!L.mono && !L.sub)
        .classed('hide', !shown.has(d.id));
      sel.selectAll('tspan').remove();
      sel.append('tspan').attr('class', L.mono ? 'mono' : null).style('font-family', L.mono ? 'var(--mono)' : null).text(L.main);
      if (L.sub) sel.append('tspan').attr('class', 'ip').attr('dx', 6).text(L.sub);
      sel.transition(t)
        .attr('x', right ? (d.x1 - d.x0) + 6 : -6)
        .attr('y', (d.y1 - d.y0) / 2)
        .attr('dy', '0.35em');
    });
    nsel
      .on('mouseenter', (e, d) => { S.hover = { type: 'node', key: d.id }; applyFocus(); showNodeTip(e, d); })
      .on('mousemove', moveTip)
      .on('mouseleave', () => { S.hover = null; applyFocus(); hideTip(); })
      .on('contextmenu', (e, d) => { if (d.col !== 'v' && !d.other) openLookupMenu(e, d.key); })
      .on('click', (e, d) => {
        e.stopPropagation();
        if (d.other) { spreadPage(); return; }
        clickNode(d, e.shiftKey);
      });

    // keep the selection only while it still exists in this view
    if (S.sel && !selectionAlive()) S.sel = null;
    applyFocus();
    if (opt.timeline) drawTimeline(view);
    renderSub(view);
    if (!opt.keepDetail) refreshDetail();
  }

  // ------------------------------------------------------------ pages
  const pagerEl = $('#pager');
  function renderPager(bar, view) {
    pagerEl.hidden = !bar;
    if (!bar) { pagerEl.innerHTML = ''; return; }
    let h = '';
    const P = VIEW.pages;
    if (P && P.length > 1) {
      const page = P[S.page];
      const before = new Set();
      for (let i = 0; i < S.page; i++) for (const k of P[i].dests) before.add(k);
      const all = new Set(view.convs.map((c) => c.s)).size;
      const what = page.parts ? 'part ' + page.part + ' of ' + page.parts + ' of one destination\'s ' + fmtInt(new Set(P.filter((p) => p.dests[0] === page.dests[0]).flatMap((p) => p.convs.map((c) => c.c))).size) + ' sources'
        : page.dests.length === 1 ? 'destination ' + fmtInt(before.size + 1) + ' of ' + fmtInt(all)
          : 'destinations ' + fmtInt(before.size + 1) + '–' + fmtInt(before.size + page.dests.length) + ' of ' + fmtInt(all);
      h += '<button id="pprev" title="Previous page (←)" aria-label="Previous page"' + (S.page ? '' : ' disabled') + '>‹</button>' +
        '<b>Page ' + fmtInt(S.page + 1) + ' of ' + fmtInt(P.length) + '</b>' +
        '<button id="pnext" title="Next page (→)" aria-label="Next page"' + (S.page < P.length - 1 ? '' : ' disabled') + '>›</button>' +
        '<span>' + what + (S.page === 0 ? ', highest scores first' : '') + '</span>';
    }
    pagerEl.innerHTML = h;
  }
  pagerEl.addEventListener('click', (e) => {
    e.stopPropagation();
    if (e.target.closest('#pprev')) turnPage(-1);
    else if (e.target.closest('#pnext')) turnPage(1);
  });
  function turnPage(dir) {
    if (!VIEW || !VIEW.pages) return;
    const next = S.page + dir;
    if (next < 0 || next >= VIEW.pages.length) return;
    S.page = next;
    S.hover = null; hideTip();
    render({ anim: 300 });
    syncURL(true);
  }
  // a destination with too many sources for one page: spread it over as many pages as it takes
  function spreadPage() {
    const page = VIEW && VIEW.pages && VIEW.pages[S.page];
    if (!page || !page.fold) return;
    S.expanded.add(page.dests[0]);
    S.hover = null; hideTip();
    render();
    const n = VIEW.pages.filter((p) => p.dests[0] === page.dests[0] && p.parts).length;
    if (n > 1) toast('Spread over ' + n + ' pages');
  }
  // Clicking a node puts it in the filter bar, which is the only place the filter lives: src:, svc: or dst:, replacing
  // only that field. Shift adds it to the field instead (src:a,b). The same click again, or Esc, takes it back out.
  // While Shift is held the picks only go into the bar (and are outlined), so the nodes stay on screen to pick more;
  // letting go of Shift applies them all as one change.
  const FIELD_OF = { s: 'src', v: 'svc', d: 'dst' };
  let picking = null;   // the filter being built with shift-clicks
  function clickNode(nd, shift) {
    clearTimeout(qTimer);
    const field = FIELD_OF[nd.col];
    const q = FE.click(picking != null ? picking : qEl.value.trim(), field, nd.key, shift);
    S.lastClick = FE.has(q, field, nd.key).shown ? { field, value: nd.key } : null;
    if (shift) {
      picking = q; qEl.value = q;
      gNodes.selectAll('g.nd').classed('picked', (d) => !d.other && FE.has(q, FIELD_OF[d.col], d.key).shown);
      return;
    }
    picking = null;
    S.hover = null; hideTip();
    // put in: its panel. Taken out again: the overview, which shows the filter as it now is
    S.sel = S.lastClick ? { type: 'node', key: nd.id } : null;
    detail.classList.add('open');
    applyQuery(q, { keepSel: true });
    if (!S.sel && VIEW.pages) {   // added with shift, it may be on a later page: go there
      const col = COLS.find((x) => x.k === nd.col);
      const i = VIEW.pages.findIndex((p) => p.convs.some((c) => col.key(c) === nd.key));
      if (i > 0) { S.page = i; S.sel = { type: 'node', key: nd.id }; render({ anim: 300 }); }
    }
  }

  // the host graph's trail of hosts, for links: the first is the one it was opened on, the last is in the middle
  function graphTrail() { return HG.on ? HG.trail.slice() : null; }
  function openTrail(trail) {
    if (!trail || !trail.length) { if (HG.on) closeHostGraph(); return; }
    openHostGraph(trail[0], true);
    for (const ip of trail.slice(1)) recenter(ip, true);
  }

  function selectionAlive() {
    const s = S.sel;
    if (s.type === 'conv') return VIEW.convMap.has(s.key);
    if (s.type === 'path') return VIEW.graph.paths.has(s.key);
    if (s.type === 'node') return VIEW.graph.nodes.some((n) => n.id === s.key);
    return true;
  }

  function focusKeys() {
    const f = S.hover || (S.sel && S.sel.type !== 'help' && S.sel.type !== 'overview' ? S.sel : null);
    if (!f || !VIEW) return null;
    const g = VIEW.graph;
    if (f.type === 'path') return new Set([f.key]);
    if (f.type === 'node') { const nd = g.nodes.find((n) => n.id === f.key); return nd ? new Set(nd.paths) : null; }
    if (f.type === 'conv') {
      for (const p of g.paths.values()) if (p.convs.some((c) => c.key === f.key)) return new Set([p.key]);
    }
    return null;
  }

  function applyFocus() {
    const keys = focusKeys();
    svg.classed('focus', !!keys);
    if (!keys) return;
    const hotNodes = new Set();
    for (const k of keys) for (const id of k.split('>')) hotNodes.add(id);
    gLinks.selectAll('path.lnk').classed('hot', (d) => keys.has(d.path.key));
    gNodes.selectAll('g.nd').classed('hot', (d) => hotNodes.has(d.id));
    // bring the hot bands forward, but only if they aren't already: moving the band under the pointer between the press
    // and the release of a click would lose the click
    const hot = gLinks.selectAll('path.lnk.hot').nodes(), kids = gLinks.node().children;
    if (!hot.every((el, i) => kids[kids.length - hot.length + i] === el)) gLinks.selectAll('path.lnk.hot').raise();
  }

  // ------------------------------------------------------------ tooltip
  function placeTip(e) {
    const pad = 16;
    const r = tip.getBoundingClientRect();
    const w = r.width, h = r.height, cx = e.clientX, cy = e.clientY;
    const inChart = e.target && e.target.closest && e.target.closest('#sk');
    const box = $('#sk').getBoundingClientRect();
    const zones = inChart && VIEW && VIEW.zones ? VIEW.zones.map(([a, z]) => [box.left + a, box.left + z]) : [];
    const below = cy + pad, above = cy - h - pad;
    const cands = [[cx + pad, below], [cx - w - pad, below], [cx + pad, above], [cx - w - pad, above]];
    // also try centring the tip in the band-only gap the cursor is in
    const edges = [box.left, ...zones.flat(), box.right].sort((a, b) => a - b);
    for (let i = 0; i < edges.length - 1; i++) {
      const g0 = edges[i], g1 = edges[i + 1];
      if (cx >= g0 && cx <= g1 && g1 - g0 >= w + 8 && !zones.some(([a, z]) => g0 >= a && g1 <= z)) {
        const x = Math.min(Math.max(cx - w / 2, g0 + 4), g1 - w - 4);
        cands.push([x, below], [x, above]);
      }
    }
    let best = cands[0], bestScore = Infinity;
    cands.forEach(([x, y], i) => {
      let s = 0;
      if (x < 4 || x + w > window.innerWidth - 4) s += 1e6;
      if (y < 4 || y + h > window.innerHeight - 4) s += 1e6;
      for (const [a, z] of zones) s += Math.max(0, Math.min(x + w, z) - Math.max(x, a)) * 10;
      s += i * 0.5;
      if (s < bestScore) { bestScore = s; best = [x, y]; }
    });
    tip.style.left = Math.max(4, Math.min(best[0], window.innerWidth - w - 4)) + 'px';
    tip.style.top = Math.max(4, Math.min(best[1], window.innerHeight - h - 4)) + 'px';
  }
  function moveTip(e) { placeTip(e); }
  function hideTip() { tip.classList.remove('on'); }
  function pathTitle(p) {
    return p.ids.map((id) => {
      const k = id.slice(2);
      if (k === '*') return 'Other';
      if (id[0] === 'd' && D.names[k]) return D.names[k][0];
      return k;
    }).join('  →  ');
  }
  function showTip(e, p) {
    const bc = d3.sum(p.convs, (c) => c.bc), bs = d3.sum(p.convs, (c) => c.bs), n = d3.sum(p.convs, (c) => c.n);
    tip.innerHTML = '<div class="t">' + esc(pathTitle(p)) + '</div>' +
      '<div class="r"><span>Sent</span><b>' + fmtBytes(bc) + '</b></div>' +
      '<div class="r"><span>Received</span><b>' + fmtBytes(bs) + '</b></div>' +
      '<div class="r"><span>Sessions</span><b>' + fmtInt(n) + '</b></div>' +
      (p.convs.length > 1 ? '<div class="r"><span>Conversations</span><b>' + p.convs.length + '</b></div>' : '');
    tip.classList.add('on');
    placeTip(e);
  }
  function showNodeTip(e, nd) {
    const L = nodeLabel(nd);
    const title = nd.other ? fmtInt(nd.count) + ' other ' + OTHER_OF[nd.col] + ' of this destination. Click to spread it over more pages' : (nd.col === 'd' && D.names[nd.key] ? D.names[nd.key].join(', ') + '  ' + nd.key : nd.key + (L.sub ? ' ' + L.sub : ''));
    tip.innerHTML = '<div class="t">' + esc(title) + '</div>' +
      '<div class="r"><span>' + esc({ bytes: 'Bytes', sent: 'Sent', recv: 'Received', packets: 'Packets', sessions: 'Sessions' }[S.metric]) + '</span><b>' + fmtMetric(nd.raw) + '</b></div>' +
      '<div class="r"><span>Conversations</span><b>' + fmtInt(nd.convN) + '</b></div>' +
      (nd.other ? '' : '<div class="r"><span>' + (FE.has(S.query, FIELD_OF[nd.col], nd.key).shown ? 'Click to take it out of the filter' : 'Click to filter to it; hold Shift to pick several') + '</span></div>');
    tip.classList.add('on');
    placeTip(e);
  }

  // ------------------------------------------------------------ subheader
  function renderSub(view) {
    if (!D) return;
    const m = D.meta;
    const parts = [
      '<span><b>' + esc(D.name) + '</b> · ' + esc(m.format) + '</span>',
      '<span>' + fmtInt(m.packets) + ' packets</span>',
      '<span>' + fmtInt(D.flows.length) + ' sessions</span>',
      '<span>' + fmtBytes(m.bytes) + '</span>',
      '<span>' + fmtDur(D.t1 - D.t0) + ' from ' + fmtStamp(new Date(D.t0 * 1000)) + ' ' + (isUTC() ? 'UTC' : 'local time') + '</span>',
    ];
    if (view) parts.push('<span>Showing <b>' + fmtInt(view.convs.length) + '</b> of ' + fmtInt(view.total) + ' conversations</span>');
    if (m.nonIp) {
      const kinds = Object.keys(m.l2 || {});
      parts.push('<span class="l2" tabindex="0" data-tip="l2">' + fmtInt(m.nonIp) + ' non-IP (' + esc(kinds.slice(0, 2).join(', ') + (kinds.length > 2 ? '…' : '')) + ')</span>');
    }
    if (D.groupIPs.size) {
      const nGroup = D.flows.filter((f) => f.grp).length;
      parts.push('<button class="chip" id="bcast" aria-pressed="' + S.hideGroup + '" title="' + nGroup + ' broadcast and multicast sessions (subnet broadcast, SSDP, mDNS…)">' + (S.hideGroup ? 'Broadcast hidden' : 'Hide broadcast') + '</button>');
    }
    if (D.listed || LISTS.own) {
      parts.push('<button class="chip" id="known" aria-pressed="' + S.hideList + '" title="' + fmtInt(D.listed) + ' conversations match ' + (LISTS.own ? 'your list or ' : '') + 'the built-in lists: 10,000 popular sites, plus Google, Apple and Microsoft 365 networks. Anything that scores 60 or more stays visible.">' +
        (S.hideList ? 'Hidden by list (' + fmtInt(D.listed) + ')' : 'Hide popular sites') + '</button>');
    }
    parts.push(LISTS.own ? '<button class="chip" id="ownlist" title="Remove your list">' + esc(LISTS.ownName) + ' (' + fmtInt(LISTS.own.size) + ') ✕</button>'
      : '<button class="chip" id="ownlist" aria-haspopup="true">Add your own list</button>');
    if (INTEL.own) parts.push('<button class="chip" id="ownintel" title="Remove your threat intel">' + esc(INTEL.ownName) + ' (' + fmtInt(INTEL.own.size) + ') ✕</button>');
    const old = INTEL.builtin && StrayflowIntel.daysOld(INTEL.builtin);
    if (old) parts.push('<button class="chip" id="oldintel" title="It may miss servers that came into use since. This downloads the newest lists from strayflow\'s GitHub; your capture isn\'t sent anywhere.">Threat intel is ' + fmtInt(old) + ' days old. Update</button>');
    if (m.unsupported) parts.push('<span class="err">' + fmtInt(m.unsupported) + (m.unsupported === 1 ? ' frame' : ' frames') + ' could not be decoded</span>');
    if (m.estimated) parts.push('<span title="These logs hold totals per session, so their bytes are spread evenly over each session\'s life">timeline estimated</span>');
    $('#sub').innerHTML = parts.join('');
  }
