  /* strayflow viewer: Opening files, the keyboard, the theme, and starting up.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  // ------------------------------------------------------------ files
  async function isList(f) {   // a .json may be threat intel, or a Zeek log
    return /\.(txt|csv|list|lst|conf)$/i.test(f.name) || (/\.json$/i.test(f.name) && StrayflowIntel.looksLikeFeed(await f.slice(0, 4000).text()));
  }
  async function openFiles(files) {   // a list and a capture can be dropped together
    const all = Array.from(files);   // the browser empties a drop as soon as this function waits for something
    const lists = [], rest = [];
    for (const f of all) ((await isList(f)) ? lists : rest).push(f);
    for (const f of lists.slice(0, 2)) await loadOwnList(f);   // one of sites to hide, one of threats
    await loadFiles(rest);
  }
  $('#open').addEventListener('click', () => $('#file').click());
  $('#file').addEventListener('change', (e) => { openFiles(e.target.files).finally(() => { e.target.value = ''; }); });
  document.addEventListener('click', () => $('#listPop').classList.remove('on'));
  $('#listPop').addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (b) { if (b.dataset.l === 'file') $('#listfile').click(); else updateLists(); }
  });
  $('#listfile').addEventListener('change', (e) => { if (e.target.files[0]) loadOwnList(e.target.files[0]); e.target.value = ''; });
  const dropOv = $('#dropOv');
  let dragDepth = 0;
  window.addEventListener('dragenter', (e) => { if (e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files')) { dragDepth++; dropOv.classList.add('on'); } });
  window.addEventListener('dragleave', () => { dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) dropOv.classList.remove('on'); });
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => { e.preventDefault(); dragDepth = 0; dropOv.classList.remove('on'); openFiles(e.dataTransfer.files); });

  document.addEventListener('keydown', (e) => {
    if (e.target === qEl || huntOv.classList.contains('on')) return;
    if (e.key === '/') { e.preventDefault(); qEl.focus(); }
    if (e.key === 'Escape' && lookupMenu.classList.contains('on')) { lookupMenu.classList.remove('on'); return; }
    if (e.key === 'Escape' && picking != null) { picking = null; qEl.value = S.query; gNodes.selectAll('g.nd').classed('picked', false); return; }
    if (e.key === 'Backspace' && HG.on && HG.trail.length > 1 && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) { e.preventDefault(); hgStepBack(); return; }
    if (e.key === 'Escape' && HG.on) { if (S.sel && S.sel.key !== HG.center) { S.sel = { type: 'hnode', key: HG.center }; refreshDetail(); drawHostGraph(); } else closeHostGraph(); return; }
    if (e.key === 'Escape') {
      const band = S.sel && (S.sel.type === 'path' || S.sel.type === 'conv');   // Esc clears a selected band first
      S.sel = null; applyFocus(); detail.classList.remove('open');
      const lc = band ? null : S.lastClick;
      if (!band) S.lastClick = null;
      if (lc && FE.has(qEl.value, lc.field, lc.value).shown) applyQuery(FE.remove(qEl.value.trim(), lc.field, lc.value)); else refreshDetail();
    }
    if (e.key === 'ArrowLeft' && e.altKey && !nav.own && !e.ctrlKey && !e.metaKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) { e.preventDefault(); filterBack(); return; }   // in a frame; elsewhere it's the browser's Back, which ↶ also uses
    if ((e.key === 'ArrowLeft' || e.key === 'ArrowRight') && !HG.on && !e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) {
      if (VIEW && VIEW.pages && VIEW.pages.length > 1) { e.preventDefault(); turnPage(e.key === 'ArrowRight' ? 1 : -1); }
    }
    if (e.key === ' ' && e.target === document.body) { e.preventDefault(); S.playing ? stopPlay() : startPlay(); }
  });
  // a button clicked with the mouse doesn't keep the focus, so Space still plays (Tab and Enter work as always; dialogs
  // and menus keep theirs, for Esc)
  document.addEventListener('click', (e) => { const b = e.target.closest && e.target.closest('button'); if (b && e.detail > 0 && b === document.activeElement && !b.closest('.ov, .pop')) b.blur(); });
  chartEl.addEventListener('click', () => { if (S.sel) { S.sel = null; applyFocus(); refreshDetail(); } });
  // working the diagram takes the keyboard back from the filter box, so Esc and the arrow keys reach it
  chartEl.addEventListener('pointerdown', () => { if (document.activeElement === qEl) qEl.blur(); });
  detail.addEventListener('click', (e) => { if (window.innerWidth <= 860 && e.target === detail) detail.classList.toggle('open'); });

  let roT = 0;
  const ro = new ResizeObserver(() => { clearTimeout(roT); roT = setTimeout(() => { if (!HG.on) render({ anim: 0, timeline: true, keepDetail: true }); }, 60); });
  ro.observe(chartEl);

  // ------------------------------------------------------------ theme (light by default, remembered)
  const SUN = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4.2"/><path d="M12 2.5v2.2M12 19.3v2.2M2.5 12h2.2M19.3 12h2.2M5.3 5.3l1.6 1.6M17.1 17.1l1.6 1.6M5.3 18.7l1.6-1.6M17.1 6.9l1.6-1.6"/></svg>';
  const MOON = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z"/></svg>';
  function setTheme(t, save) {
    document.documentElement.dataset.theme = t;
    $('#theme').innerHTML = t === 'dark' ? SUN : MOON;
    $('#theme').title = t === 'dark' ? 'Switch to light' : 'Switch to dark';
    if (save) { try { localStorage.setItem('strayflow-theme', t); } catch (e) { /* storage unavailable */ } }
  }
  let savedTheme = null;
  try { savedTheme = localStorage.getItem('strayflow-theme') || localStorage.getItem('flowloom-theme'); } catch (e) { /* storage unavailable */ }
  setTheme(savedTheme === 'dark' ? 'dark' : 'light', false);
  $('#theme').addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark', true));

  // ------------------------------------------------------------ embedded data
  async function unpack(id) {   // base64 gzip -> Response, or null if this build has none
    const b64 = document.getElementById(id).textContent.trim();
    if (!b64 || b64.startsWith('<!--')) return null;
    const bin = Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
    return new Response(new Blob([bin]).stream().pipeThrough(new DecompressionStream('gzip')));
  }
  async function loadSites() {
    try {
      const r = await unpack('list-sites');
      if (r) { LISTS.builtin = StrayflowExclude.parseList(await r.text()); rejudge(); if (D) renderSub(VIEW); }   // heartbeats depend on it
    } catch (e) { /* the viewer works without it */ }
  }
  async function loadDemo() {
    try {
      const r = await unpack('demo-data');
      if (!r) { showEmptyStart(); return; }
      loadFiles([new File([await r.arrayBuffer()], DEMO_NAME)]);
    } catch (e) { showEmptyStart(); }
  }
  function showEmptyStart() {
    $('#sub').innerHTML = '<span>Open or drop a capture or Zeek logs to begin. Everything stays in this browser.</span>';
    detail.innerHTML = helpHTML();
    if (pending) showLinkBar(WAIT_HTML);
  }
  async function loadIntel() {
    try {
      const r = await unpack('list-threats');
      if (r) { INTEL.builtin = StrayflowIntel.read(await r.text()); rejudge(); }
    } catch (e) { /* the viewer works without it */ }
    if (location.hostname !== 'alistair-lamb.github.io') return;   // the live demo keeps itself up to date
    try { const was = INTEL.builtin; useIntel(await getText(INTEL_AT)); if (INTEL.builtin !== was) rejudge(); } catch (e) { /* the built-in one still works */ }
  }
  loadSites();
  loadIntel();
  loadDemo();
