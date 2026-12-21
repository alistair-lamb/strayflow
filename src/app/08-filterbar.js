  /* strayflow viewer: The filter bar: typing, suggestions, clicks that edit it, and undo.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  // ------------------------------------------------------------ query bar + autocomplete
  const qEl = $('#q');
  const ac = $('#ac');
  let acItems = [], acIdx = -1, qTimer = null;
  // Every change to the filter, typed or clicked, comes through here, so Back can undo it
  const qHist = FE.history(100);
  // the time term as a window, held to the capture: what the timeline and the diagram use
  const winFromQuery = (q) => (D ? StrayflowQuery.timeWindow(q, queryCtx()).win : null);
  const nonTime = (q) => FE.setTime(q, null);
  function applyPicks() {
    if (picking == null) return;
    const q = picking;
    picking = null;
    gNodes.selectAll('g.nd').classed('picked', false);
    S.sel = S.lastClick ? { type: 'node', key: { src: 's:', svc: 'v:', dst: 'd:' }[S.lastClick.field] + S.lastClick.value } : null;
    detail.classList.add('open');
    applyQuery(q, { keepSel: true });
  }
  window.addEventListener('keyup', (e) => { if (e.key === 'Shift') applyPicks(); });
  window.addEventListener('blur', applyPicks);
  const qBack = $('#qback');
  // opt.undoing: from Back, so not a new step. opt.keepSel: a click chose what the panel shows; otherwise a node's panel
  // closes when the filter's other parts change, since it was opened on the old filter (a time change keeps it)
  function applyQuery(q, opt) {
    opt = opt || {};
    clearTimeout(qTimer);
    qEl.value = q;
    if (q === S.query) { refreshDetail(); return; }
    if (!opt.undoing && !nav.own) qHist.push(S.query);
    if (!opt.keepSel && S.sel && S.sel.type === 'node' && nonTime(q) !== nonTime(S.query)) S.sel = null;
    S.query = q;
    S.win = winFromQuery(q);
    resetPages();
    filterChanged();
    syncURL(true);
    updateBack();
  }
  // the host graph, when it's open, follows the filter too
  function filterChanged() { if (HG.on) hgRefilter(); else render({ timeline: true }); }
  function filterBack() {
    if (nav.own) { if (canUndo()) history.back(); else toast('Nothing to undo'); return; }
    const q = qHist.back();
    updateBack();
    if (q == null) { toast('Nothing to undo'); return; }
    S.lastClick = null;
    applyQuery(q, { undoing: true });
  }
  qBack.addEventListener('click', filterBack);
  $('#qlink').addEventListener('click', copyLink);
  function setQuery(q) { applyQuery(q); }
  function addToken(tok) {
    const cur = qEl.value.trim();
    setQuery(cur ? cur + ' ' + tok : tok);
  }
  function tokenAtCaret() {
    const pos = qEl.selectionStart;
    const v = qEl.value;
    let a = pos;
    while (a > 0 && !/\s/.test(v[a - 1])) a--;
    let z = pos;
    while (z < v.length && !/\s/.test(v[z])) z++;
    return { a, z, tok: v.slice(a, pos) };
  }
  function updateAC() {
    if (!D) return;
    const { tok } = tokenAtCaret();
    const neg = tok[0] === '!' ? '!' : '';
    const t = tok.slice(neg.length);
    acItems = [];
    const kv = t.match(/^([a-z][a-z0-9]*):(.*)$/i);
    if (kv) {
      const field = ALIAS[kv[1].toLowerCase()] || kv[1].toLowerCase();
      const list = D.sugg[field] || [];
      const lv = kv[2].toLowerCase();
      acItems = list.filter((s) => s.v.toLowerCase().includes(lv) && s.v.toLowerCase() !== lv).slice(0, 8).map((s) => ({ ins: neg + field + ':' + s.v, l: s.v, d: s.d }));
    } else if (t.length >= 1 && /^[a-z]+$/i.test(t)) {
      acItems = FIELDS.filter(([f]) => f.startsWith(t.toLowerCase())).slice(0, 8).map(([f, d]) => ({ ins: neg + f + (f.endsWith('>') ? '' : ':'), l: f + (f.endsWith('>') ? '' : ':'), d, partial: true }));
    }
    acIdx = acItems.length ? 0 : -1;
    ac.innerHTML = acItems.map((it, i) => '<div role="option" data-i="' + i + '" class="' + (i === acIdx ? 'on' : '') + '">' + esc(it.l) + '<span>' + esc(it.d) + '</span></div>').join('');
    ac.classList.toggle('on', acItems.length > 0);
  }
  function acceptAC(i) {
    const it = acItems[i];
    if (!it) return;
    const { a, z } = tokenAtCaret();
    const v = qEl.value;
    const add = it.partial ? '' : ' ';
    qEl.value = v.slice(0, a) + it.ins + add + v.slice(z).replace(/^\s+/, '');
    const caret = a + it.ins.length + add.length;
    qEl.setSelectionRange(caret, caret);
    qEl.focus();
    if (it.partial) updateAC(); else { ac.classList.remove('on'); applyQuerySoon(0); }
  }
  function applyQuerySoon(ms) {
    clearTimeout(qTimer);
    qTimer = setTimeout(() => { if (qEl.value !== S.query) applyQuery(qEl.value); }, ms == null ? 350 : ms);
  }
  qEl.addEventListener('input', () => { updateAC(); applyQuerySoon(); });
  qEl.addEventListener('click', updateAC);
  qEl.addEventListener('keydown', (e) => {
    if (ac.classList.contains('on') && acItems.length) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        acIdx = (acIdx + (e.key === 'ArrowDown' ? 1 : -1) + acItems.length) % acItems.length;
        Array.from(ac.children).forEach((el, i) => el.classList.toggle('on', i === acIdx));
        return;
      }
      if (e.key === 'Tab' || (e.key === 'Enter' && acIdx >= 0 && acItems[acIdx].partial)) { e.preventDefault(); acceptAC(acIdx); return; }
      if (e.key === 'Escape') { ac.classList.remove('on'); return; }
    }
    if (e.key === 'Enter') { ac.classList.remove('on'); applyQuerySoon(0); }
  });
  qEl.addEventListener('blur', () => setTimeout(() => ac.classList.remove('on'), 150));
  ac.addEventListener('mousedown', (e) => { const d = e.target.closest('[data-i]'); if (d) { e.preventDefault(); acceptAC(+d.dataset.i); } });
  $('#qclear').addEventListener('click', () => setQuery(''));
  $('#qhelp').addEventListener('click', () => select({ type: 'help' }));

  // segmented controls
  function setChoice(key, v) {
    S[key] = v;
    $('#' + key.toLowerCase()).querySelectorAll('button').forEach((x) => x.setAttribute('aria-pressed', String(x.dataset.v === v)));
  }
  for (const [id, key] of [['#metric', 'metric'], ['#scale', 'scale'], ['#colorby', 'colorBy']]) {
    $(id).addEventListener('click', (e) => {
      const b = e.target.closest('button');
      if (!b) return;
      setChoice(key, b.dataset.v);
      render({ timeline: key === 'scale' });
      syncURL(true);
    });
  }
