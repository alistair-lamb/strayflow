  /* strayflow viewer: What leaves the page, only when asked: look-up links, exports, and hunt queries.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  // ------------------------------------------------------------ look-up links
  // Reputation pages for a host's address and names, as plain links. Nothing is looked up until a link is clicked,
  // and the site isn't told which page sent you (rel="noreferrer"). Inside addresses get no address look-ups.
  const linkHTML = (l) => '<a href="' + esc(l.url) + '" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">' + esc(l.name) + '</a>';
  const copyHTML = (v) => '<button data-act="copy-ind" data-v="' + esc(v) + '" title="Copy ' + esc(v) + ', to look it up yourself">Copy</button>';
  function lookupHTML(ip, label) {
    const r = StrayflowLookup.forHost(ip, D.names[ip]);
    if (!r.items.length && !label) return r.skipped ? '<h3>Look up</h3><p class="note">Nothing to look up: ' + esc(ip) + ' is a ' + esc(r.skipped) + ' address, and no public name was seen for it.</p>' : '';
    if (!r.items.length) return '';
    return '<h3>Look up' + (label ? ' · ' + esc(label.toLowerCase()) : '') + '</h3>' +
      r.items.map((i) => '<div class="lk"><span class="mono">' + esc(i.value) + '</span><span>' + i.links.map(linkHTML).join('') + copyHTML(i.value) + '</span></div>').join('') +
      (r.skipped ? '<p class="note">No look-ups for the address itself: it is ' + esc(r.skipped) + '.</p>' : '') +
      '<p class="note">Each opens the site in a new tab. Nothing is sent until you click.</p>';
  }
  const lookupMenu = $('#lookupMenu');
  function openLookupMenu(e, ip) {
    e.preventDefault(); e.stopPropagation();
    hideTip();
    const r = StrayflowLookup.forHost(ip, D.names[ip]);
    lookupMenu.innerHTML = '<div class="lh">Look up</div>' + (r.items.length
      ? r.items.map((i) => '<div class="lv mono">' + esc(i.value) + '</div>' + i.links.map(linkHTML).join('') + copyHTML(i.value)).join('')
      : '<div class="lv">' + esc(ip) + ' is a ' + esc(r.skipped || 'local') + ' address, with no public name: nothing to look up.</div><div class="lv">' + copyHTML(ip) + '</div>');
    lookupMenu.classList.add('on');
    const w = lookupMenu.offsetWidth, h = lookupMenu.offsetHeight;
    lookupMenu.style.left = Math.max(4, Math.min(e.clientX, window.innerWidth - w - 4)) + 'px';
    lookupMenu.style.top = Math.max(4, Math.min(e.clientY, window.innerHeight - h - 4)) + 'px';
  }
  lookupMenu.addEventListener('click', (e) => {
    const b = e.target.closest('[data-act=copy-ind]');
    if (b) copyText(b.dataset.v, 'Copied ' + b.dataset.v);
    lookupMenu.classList.remove('on');   // a link still opens: its own click isn't stopped
  });
  for (const ev of ['pointerdown', 'click', 'wheel', 'resize', 'blur']) window.addEventListener(ev, (e) => { if (!(e.target instanceof Node && lookupMenu.contains(e.target))) lookupMenu.classList.remove('on'); }, true);
  lookupMenu.addEventListener('contextmenu', (e) => e.preventDefault());

  // ------------------------------------------------------------ export
  function convJSON(c) {
    const fl = c.flows.map((i) => D.flows[i]);
    const t = D.triage.get(c.key);
    return {
      source: c.c, destination: c.s, destination_names: D.names[c.s] || [], service: c.svc, protocol: c.pn, port: c.sp,
      sessions: c.n, bytes_sent: c.bc, bytes_received: c.bs, packets_sent: c.pc, packets_received: c.ps,
      first_seen: new Date(c.first * 1000).toISOString(), last_seen: new Date(c.last * 1000).toISOString(),
      tls_sni: Array.from(new Set(fl.map((f) => f.sni).filter(Boolean))),
      certificates: Array.from(new Map(fl.filter((f) => f.cert).map((f) => [f.cert.sha256, f.cert])).values())
        .map((x) => ({ subject: x.subject, issuer: x.issuer, self_signed: x.self, not_before: x.from && new Date(x.from * 1000).toISOString(), not_after: x.to && new Date(x.to * 1000).toISOString(), names: x.names, sha256: x.sha256, sha1: x.sha1 })),
      ja4: Array.from(new Set(fl.map((f) => f.ja4).filter(Boolean))),
      http: fl.flatMap((f) => (f.http || []).map((h) => ({ method: h.method, host: h.host, uri: h.uri }))),
      periodic_interval_s: t.periodic ? +t.periodic.med.toFixed(2) : null,
      flags: tagsFor(c).map((t) => t[1]),
      score: t.score, score_reasons: Object.fromEntries(t.tags.map((g) => [g.id, g.points])),
      threat_intel: t.tags.filter((g) => g.hit).map((g) => ({ matched: g.hit.what, value: g.hit.value, known_as: g.hit.label, source: g.hit.source, first_seen: g.hit.first, last_seen: g.hit.last })),
    };
  }
  function viewJSON() {
    const g = VIEW.graph;
    return {
      tool: 'strayflow', tool_version: VERSION, version: 1, capture: { name: D.name, format: D.meta.format, packets: D.meta.packets, start: new Date(D.t0 * 1000).toISOString(), end: new Date(D.t1 * 1000).toISOString() },
      view: { query: S.query, metric: S.metric, scale: S.scale, window: S.win ? S.win.map((x) => new Date(x * 1000).toISOString()) : null, page: VIEW.pages ? { number: S.page + 1, of: VIEW.pages.length } : null },
      sankey: {
        nodes: g.nodes.map((n) => ({ id: n.id, column: { s: 'source', v: 'service', d: 'destination' }[n.col], label: n.other ? 'Other' : n.key, value: n.raw })),
        links: g.links.map((l) => ({ source: l.source.id, target: l.target.id, value: l.path.v })),
      },
      conversations: VIEW.convs.map(convJSON),
    };
  }
  async function copyText(txt, okMsg) {
    try { await navigator.clipboard.writeText(txt); toast(okMsg); } catch (e) { toast('Copy was blocked by the browser'); }
  }
  function download(name, type, data) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([data], { type }));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  function svgString() {
    if (!HG.on) render({ anim: 0, keepDetail: true });   // settle first: halfway through an animation the picture is a jumble
    else drawHostGraph(false);
    const src = HG.on ? $('#hg') : $('#sk');
    const clone = src.cloneNode(true);
    const a = src.querySelectorAll('*'), b = clone.querySelectorAll('*');
    for (let i = 0; i < a.length; i++) {
      const cs = getComputedStyle(a[i]);
      const st = ['fill', 'stroke', 'stroke-width', 'stroke-opacity', 'fill-opacity', 'opacity', 'font-family', 'font-size', 'font-weight', 'text-anchor', 'paint-order', 'stroke-linejoin', 'stroke-dasharray', 'display'];
      b[i].setAttribute('style', st.map((p) => p + ':' + cs.getPropertyValue(p)).join(';'));
    }
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    const bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    bg.setAttribute('width', '100%'); bg.setAttribute('height', '100%'); bg.setAttribute('fill', getComputedStyle(document.body).backgroundColor);
    clone.insertBefore(bg, clone.firstChild);
    const what = HG.on ? '' : pageCaption();
    if (what) {   // a page on its own should say it is one
      const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      t.setAttribute('x', src.getAttribute('width') - PAD_X); t.setAttribute('y', src.getAttribute('height') - 3); t.setAttribute('text-anchor', 'end');
      t.setAttribute('style', 'font-size:11px;font-family:' + getComputedStyle(document.documentElement).getPropertyValue('--sans') + ';fill:' + getComputedStyle(document.documentElement).getPropertyValue('--muted'));
      t.textContent = what;
      clone.appendChild(t);
    }
    return new XMLSerializer().serializeToString(clone);
  }
  function pageCaption() {
    const bits = [];
    if (VIEW && VIEW.pages && VIEW.pages.length > 1) bits.push('Page ' + (S.page + 1) + ' of ' + VIEW.pages.length);
    return bits.join(' · ');
  }
  async function pngBlob() {   // twice the size on screen, so it stays sharp in a report
    const box = (HG.on ? $('#hg') : $('#sk')).getBoundingClientRect();
    const img = new Image();
    img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svgString());
    await img.decode();
    const k = Math.min(2, 16000 / Math.max(box.width, box.height));
    const cv = document.createElement('canvas');
    cv.width = Math.round(box.width * k); cv.height = Math.round(box.height * k);
    cv.getContext('2d').drawImage(img, 0, 0, cv.width, cv.height);
    return new Promise((res, rej) => cv.toBlob((b) => (b ? res(b) : rej(new Error('empty image'))), 'image/png'));
  }
  const pop = $('#exportPop');
  pop.innerHTML = '<button data-x="link" title="The filter, time window, page and settings, after the # in the address. Nothing from the capture.">Copy link to this view</button>' +
    (IN_FRAME ? '' : '<button data-x="png">Download diagram as PNG</button><button data-x="svg">Download diagram as SVG</button><button data-x="json">Download view as JSON</button>') +
    '<button data-x="hunt" title="SIEM queries for every flagged conversation in the diagram">Hunt queries for this view</button>' +
    '<button data-x="copypng">Copy diagram as PNG</button><button data-x="copysvg">Copy diagram as SVG</button><button data-x="copy">Copy view as JSON</button>';
  $('#exportBtn').addEventListener('click', (e) => { e.stopPropagation(); pop.classList.toggle('on'); });
  document.addEventListener('click', () => pop.classList.remove('on'));
  pop.addEventListener('click', async (e) => {
    const x = e.target.dataset.x;
    if (!x || !D) return;
    let base = D.name.replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_');
    if (x === 'hunt') {
      // the page on screen, when there are pages; in the host graph, the conversations it shows
      const shown = HG.on ? Array.from(HG.edges.values()).flatMap((e) => e.convs) : VIEW.pages ? VIEW.pages[S.page].convs : VIEW.convs;
      const flagged = shown.filter((c) => D.triage.get(c.key).tags.some((g) => g.warn));
      if (!flagged.length) toast('Nothing in this view is flagged, so there is nothing to hunt for');
      else openHunt(flagged, HG.on ? 'the host graph of ' + HG.center : VIEW.pages ? 'page ' + (S.page + 1) + ' of ' + VIEW.pages.length : 'this view');
      return;
    }
    if (HG.on && !['png', 'svg', 'copypng', 'copysvg'].includes(x)) { toast('In the host graph, export the picture: PNG or SVG'); return; }
    if (HG.on) base += '-' + HG.center.replace(/[^\w.-]+/g, '_');
    if (x === 'json') download(base + '.strayflow.json', 'application/json', JSON.stringify(viewJSON(), null, 2));
    if (x === 'svg') download(base + '.svg', 'image/svg+xml', svgString());
    if (x === 'link') copyLink();
    if (x === 'png' || x === 'copypng') {
      try {
        if (x === 'png') download(base + '.png', 'image/png', await pngBlob());
        else { await navigator.clipboard.write([new ClipboardItem({ 'image/png': pngBlob() })]); toast('Diagram copied as PNG'); }
      } catch (err) { toast('Could not make the image in this browser; try SVG'); }
    }
    if (x === 'copy') copyText(JSON.stringify(viewJSON(), null, 2), 'View copied as JSON');
    if (x === 'copysvg') copyText(svgString(), 'Diagram copied as SVG');
  });

  // ------------------------------------------------------------ hunt export
  // Queries that look for what made a conversation score across a whole SIEM. The language, look-back and field names
  // are remembered in this browser.
  const huntOv = $('#huntOv');
  let huntSet = { lang: 'spl', lookback: '30d', fields: {} };
  try { huntSet = { ...huntSet, ...JSON.parse(localStorage.getItem('strayflow-hunt') || '{}') }; } catch (e) { /* storage unavailable */ }
  let huntConvs = [], huntWhat = '';
  function openHunt(convs, what) {
    huntConvs = convs; huntWhat = what;
    $('#huntLang').innerHTML = Object.entries(StrayflowHunt.LANGS).map(([k, v]) => '<option value="' + k + '"' + (k === huntSet.lang ? ' selected' : '') + '>' + esc(v) + '</option>').join('');
    $('#huntBack').value = huntSet.lookback;
    $('#huntFields').value = Object.entries(huntSet.fields[huntSet.lang] || {}).map(([k, v]) => k + '=' + v).join('\n');
    $('#huntOv [data-h=save]').hidden = IN_FRAME;   // a framed page can't download; Copy still works
    huntOv.classList.add('on');
    makeHunt();
  }
  function makeHunt() {
    const lang = $('#huntLang').value;
    const { fields, unknown } = StrayflowHunt.parseFields($('#huntFields').value, lang);
    $('#huntRoles').textContent = 'Roles for this language: ' + Object.keys(StrayflowHunt.FIELDS[lang]).join(', ') + (unknown.length ? '. Not a role here: ' + unknown.join(', ') : '');
    $('#huntRoles').classList.toggle('err', unknown.length > 0);
    const cases = huntConvs.map((c) => StrayflowHunt.caseOf(c.flows.map((i) => D.flows[i]), D.triage.get(c.key), D.names, D.meta, D.name));
    let text;
    try { text = StrayflowHunt.renderAll(cases, lang, { fields, lookback: $('#huntBack').value.trim() || '30d' }); $('#huntBack').classList.remove('bad'); }
    catch (e) { text = e.message; $('#huntBack').classList.add('bad'); }
    $('#huntOut').textContent = text;
    $('#huntT').textContent = 'Hunt queries: ' + huntWhat + (cases.length > 1 ? ', ' + cases.length + ' flagged conversations' : '');
    huntSet.lang = lang; huntSet.lookback = $('#huntBack').value.trim() || '30d'; huntSet.fields[lang] = fields;
    try { localStorage.setItem('strayflow-hunt', JSON.stringify(huntSet)); } catch (e) { /* storage unavailable */ }
  }
  for (const id of ['#huntLang', '#huntBack', '#huntFields']) $(id).addEventListener('input', makeHunt);
  huntOv.addEventListener('click', (e) => {
    const b = e.target.closest('[data-h]');
    if (e.target === huntOv || (b && b.dataset.h === 'close')) { huntOv.classList.remove('on'); return; }
    if (!b) return;
    const text = $('#huntOut').textContent, lang = $('#huntLang').value;
    if (b.dataset.h === 'copy') copyText(text, 'Queries copied');
    if (b.dataset.h === 'save') download(D.name.replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_') + '-hunt.' + (lang.startsWith('spl') ? 'spl' : lang), 'text/plain', text);
  });
  huntOv.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.stopPropagation(); huntOv.classList.remove('on'); } });
