  /* strayflow viewer: Shared view links and the browser history: the view in the address after #, Back, Forward and ↶.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  // ------------------------------------------------------------ view links
  // The view lives in the address after #, which the browser never sends anywhere: the filter (time included), the
  // display settings, the page, the host graph, and an 8-digit fingerprint of the capture it was made on. It follows
  // the view as it changes, so the browser's back and forward buttons and bookmarks work too.
  // A link waits for its capture: it applies when a capture with the same fingerprint is loaded, and asks first if a
  // different one is. Older links, with no fingerprint, go on the demo and then on the first capture opened.
  const DEMO_NAME = 'demo.pcap (synthetic)';
  let pending = StrayflowViewLink.decode(location.hash);
  let pendingUses = pending && !pending.fp ? 2 : 1;
  const waiting = () => !!pending && !!pending.fp;   // a link waiting for its own capture: the address keeps it until then
  const linkBar = $('#linkbar');
  function showLinkBar(html) { linkBar.innerHTML = html; linkBar.hidden = false; }
  function hideLinkBar() { linkBar.hidden = true; linkBar.innerHTML = ''; }
  const WAIT_HTML = '<b>Load the capture this link was made from.</b> Its view will apply once it\'s open. <button class="btn" data-l="drop">Never mind</button>';
  // the view to apply to the capture just opened, if any; otherwise says what the link is waiting for
  function linkFor() {
    const v = pending;
    if (!v) return null;
    if (!v.fp) { if (--pendingUses <= 0) pending = null; hideLinkBar(); return v; }
    if (v.fp === D.fp) { pending = null; hideLinkBar(); return v; }
    if (D.demo) showLinkBar(WAIT_HTML);
    else showLinkBar('<b>This isn\'t the capture the link was made from.</b> Its view may not make sense here. <button class="btn" data-l="apply">Apply it anyway</button><button class="btn" data-l="drop">Ignore the link</button>');
    return null;
  }
  linkBar.addEventListener('click', (e) => {
    const b = e.target.closest('[data-l]');
    if (!b) return;
    const v = pending || away;
    if (away) nav.base = nav.n;   // what's behind this entry belongs to another capture
    pending = null; away = null; hideLinkBar();
    if (b.dataset.l === 'apply' && v && D) { applyLinked(v); toast('Applied the linked view'); }
    else syncURL(false);
    updateBack();
  });
  // settings first, then the filter; the page and the host graph need the diagram drawn, so they come after
  function useLink(v) {
    for (const k of ['metric', 'scale', 'colorBy']) if (v[k]) setChoice(k, v[k]);
    S.hideGroup = !!v.hideGroup;
    S.hideList = !!v.hideList;
    let q = v.query || '';
    // the window as the link holds it, seconds from the capture's start, so it's the same moment in any zone: the
    // term is written again in this reader's zone. (A link with only a term, typed by hand, is read as it stands.)
    if (v.win && D.t0 + v.win[0] < D.t1) q = FE.setTime(q, FE.formatTime([D.t0 + v.win[0], Math.min(D.t1, D.t0 + v.win[1])], D.t0, D.t1, isUTC()));
    qEl.value = S.query = q;
    S.win = winFromQuery(q);
    S.sel = null; S.lastClick = null;
    resetPages();
  }
  function afterLink(v) {
    if (v.trail && v.trail.length) { if (v.page > 1) S.page = v.page - 1; openTrail(v.trail); return; }   // the Sankey's page waits behind the graph
    if (v.page > 1 && VIEW.pages && VIEW.pages.length > 1) { S.page = Math.min(v.page, VIEW.pages.length) - 1; render({ anim: 0 }); }
    if (HG.on) closeHostGraph();
  }
  // a view applied to the capture that's open (a link, or the browser's Back and Forward)
  function relink(v) {
    const was = S.query, graph = !!(v.trail && v.trail.length);
    if (HG.on && !graph) closeHostGraph(true);
    useLink(v);
    if (!nav.own && S.query !== was) qHist.push(was);   // in a frame, ↶ keeps its own list
    renderSub();
    if (!graph) { render({ anim: 0, timeline: true }); refreshDetail(); }
    afterLink(v);
    updateBack();
  }
  function applyLinked(v) { relink(v); syncURL(false); }
  function viewState() {
    return { query: S.query, win: D && S.win ? S.win.map((x) => x - D.t0) : null, metric: S.metric, scale: S.scale, colorBy: S.colorBy, hideGroup: S.hideGroup, hideList: S.hideList,
      page: VIEW && VIEW.pages ? S.page + 1 : 0, trail: graphTrail(), fp: D && D.fp };
  }
  function viewLink() {
    const here = /^https?:$/.test(location.protocol) && !IN_FRAME;
    return (here ? location.origin + location.pathname : 'https://alistair-lamb.github.io/strayflow/dist/strayflow.html') + '#' + StrayflowViewLink.encode(viewState());
  }

  // The browser's history holds the views: each change you make is a new entry, so Back and Forward walk through them,
  // and ↶ is the same as Back. Each entry knows its place (n) and where the open capture's entries begin (base), so ↶
  // never steps into another capture's views; the browser's Back can, and then it asks. A drag or play is one entry,
  // written when it ends. In a frame the history may not be ours to use: there ↶ keeps its own list of filters.
  const nav = { own: false, n: 0, base: 0 };
  try {
    if (!IN_FRAME) {
      const st = history.state;
      nav.n = st && typeof st.sf === 'number' ? st.sf : 0;
      history.replaceState(Object.assign({}, st, { sf: nav.n, base: nav.n }), '');
      nav.base = nav.n; nav.own = true;
    }
  } catch (e) { /* no history here */ }
  let away = null;   // a view from another capture, reached with the browser's Back or Forward
  function setURL(push, h) {
    const url = h === '#' ? location.pathname + location.search : h;
    const st = { sf: push ? nav.n + 1 : nav.n, base: nav.base };
    try {
      if (push && nav.own) { history.pushState(st, '', url); nav.n++; } else history.replaceState(nav.own ? st : history.state, '', url);
    } catch (e) { /* not allowed in some frames */ }
  }
  function syncURL(push) {
    if (!D || waiting()) return;
    if (away) { away = null; hideLinkBar(); nav.base = nav.n; push = false; }   // working on: this capture stays, in this entry
    const h = '#' + StrayflowViewLink.encode(viewState());
    if (location.hash === h || (h === '#' && !location.hash)) return;
    setURL(push, h);
    updateBack();
  }
  // a capture was opened: the first one takes over the page's entry; any later one is a new entry, and starts afresh
  function newCapture(first) {
    away = null;
    if (!waiting()) {
      const h = '#' + StrayflowViewLink.encode(viewState());
      if (first || !nav.own) setURL(false, h);
      else { setURL(true, h); }
    }
    nav.base = nav.n;
    updateBack();
  }
  window.addEventListener('popstate', (e) => {
    const st = e.state || {};
    if (nav.own) { nav.n = typeof st.sf === 'number' ? st.sf : 0; nav.base = typeof st.base === 'number' ? Math.min(st.base, nav.n) : nav.n; }
    if (!D || waiting()) return;
    const v = StrayflowViewLink.decode(location.hash) || {};
    if (v.fp && v.fp !== D.fp) {
      away = v;
      showLinkBar('<b>That view was made on another capture.</b> Open that capture to see it, or stay on this one. <button class="btn" data-l="apply">Apply it here anyway</button><button class="btn" data-l="drop">Stay on this capture</button>');
      updateBack();
      return;
    }
    if (away) { away = null; hideLinkBar(); }
    relink(v);
  });
  // a capture you opened is lost if the page goes: ask first
  window.addEventListener('beforeunload', (e) => { if (D && !D.demo) { e.preventDefault(); e.returnValue = ''; } });
  function canUndo() { return nav.own ? nav.n > nav.base && !away : qHist.size > 0; }
  function updateBack() { qBack.disabled = !D || !canUndo(); }
  function copyLink() {
    if (!D) return;
    copyText(viewLink(), 'Link copied. It holds this view, not the capture');
  }
