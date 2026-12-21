  /* strayflow viewer: The timeline: the window, the time zone, and play.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  // ------------------------------------------------------------ timeline
  const tl = { svg: d3.select('#tl'), m: { l: 52, r: 16, t: 10, b: 22 } };
  tl.gArea = tl.svg.append('g');
  tl.gAx = tl.svg.append('g').attr('class', 'ax');
  tl.gLg = tl.svg.append('g');
  tl.brush = d3.brushX().on('start brush end', onBrush);
  tl.brushG = tl.svg.append('g').attr('class', 'brush');

  function drawTimeline(view) {
    if (!D) return;
    const el = $('#tl');
    const W = el.clientWidth, H = el.clientHeight;
    const { l, r, t, b } = tl.m;
    const iw = Math.max(50, W - l - r), ih = H - t - b;
    const bins = Math.max(60, Math.min(400, Math.floor(iw / 3)));
    const span = Math.max(1e-6, D.t1 - D.t0);
    const up = new Float64Array(bins), dn = new Float64Array(bins);
    const { flow, ts, len, dir } = D.pk;
    const mask = view.mask;
    for (let i = 0; i < D.n; i++) {
      if (!mask[flow[i]]) continue;
      const k = Math.min(bins - 1, Math.floor((ts[i] - D.t0) / span * bins));
      if (dir[i]) dn[k] += len[i]; else up[k] += len[i];
    }
    const x = (isUTC() ? d3.scaleUtc() : d3.scaleTime()).domain([new Date(D.t0 * 1000), new Date(D.t1 * 1000)]).range([l, l + iw]);
    tl.x = x;
    const max = Math.max(1, d3.max(up), d3.max(dn));
    const y = (S.scale === 'log' ? d3.scaleSymlog().constant(1000) : S.scale === 'sqrt' ? d3.scaleSqrt() : d3.scaleLinear()).domain([0, max]).range([0, ih / 2 - 2]);
    const mid = t + ih / 2;
    const bx = (k) => l + (k / bins) * iw;
    const area = (arr, sign) => {
      let d = 'M' + l + ',' + mid;
      for (let k = 0; k < bins; k++) { const yy = mid + sign * y(arr[k]); d += 'L' + bx(k) + ',' + yy + 'L' + bx(k + 1) + ',' + yy; }
      return d + 'L' + (l + iw) + ',' + mid + 'Z';
    };
    tl.gArea.selectAll('*').remove();
    tl.gArea.append('path').attr('class', 'up').attr('d', area(up, -1));
    tl.gArea.append('path').attr('class', 'dn').attr('d', area(dn, 1));
    tl.gArea.append('line').attr('class', 'mid').attr('x1', l).attr('x2', l + iw).attr('y1', mid).attr('y2', mid);
    tl.gAx.attr('transform', 'translate(0,' + (H - b) + ')').call(d3.axisBottom(x).ticks(Math.max(2, Math.floor(iw / 110))).tickSizeOuter(0)
      .tickFormat((isUTC() ? d3.utcFormat : d3.timeFormat)(span < 240 ? '%H:%M:%S' : span < 86400 ? '%H:%M' : '%m-%d %H:%M')));
    tl.gLg.selectAll('*').remove();
    tl.gLg.append('text').attr('class', 'lg').attr('x', l - 8).attr('y', t + 10).attr('text-anchor', 'end').text('↑ sent');
    tl.gLg.append('text').attr('class', 'lg').attr('x', l - 8).attr('y', t + ih - 2).attr('text-anchor', 'end').text('↓ recv');
    tl.brush.extent([[l, t], [l + iw, t + ih]]);
    tl.brushG.call(tl.brush);
    tl.ignore = true;
    tl.brushG.call(tl.brush.move, S.win ? [x(new Date(S.win[0] * 1000)), x(new Date(S.win[1] * 1000))] : null);
    tl.ignore = false;
    updateWinLabel();
  }

  // The timeline writes its window into the filter as a time term while you drag (or play), and the whole drag is one
  // step for Back. When it ends, the window snaps to the term's whole seconds, so the term and the timeline agree.
  let brushRaf = 0, gesture = null;
  function onBrush(e) {
    if (tl.ignore || !D) return;
    if (e.sourceEvent && S.playing) stopPlay();
    if (gesture == null) gesture = S.query;
    if (e.type === 'start') return;
    const sel = e.selection;
    const win = sel ? [tl.x.invert(sel[0]).getTime() / 1000, tl.x.invert(sel[1]).getTime() / 1000] : null;
    if (win && win[1] - win[0] < 1e-3) return;
    S.win = win;
    S.query = FE.setTime(S.query, win ? FE.formatTime(win, D.t0, D.t1, isUTC()) : null);
    qEl.value = S.query;
    resetPages();
    updateWinLabel();
    const done = e.type === 'end' && !S.playing;
    if (done) commitGesture();
    cancelAnimationFrame(brushRaf);
    const anim = S.playing ? 160 : e.type === 'end' ? 380 : 140;
    brushRaf = requestAnimationFrame(() => (HG.on ? (drawHostGraph(), done && drawTimeline(hgTimelineView())) : render({ anim, timeline: done })));
  }
  function commitGesture() {
    if (gesture == null) return;
    if (gesture !== S.query) {
      if (!nav.own) qHist.push(gesture);
      if (S.sel && S.sel.type === 'node' && nonTime(gesture) !== nonTime(S.query)) S.sel = null;
    }
    gesture = null;
    S.win = winFromQuery(S.query);
    updateWinLabel();
    syncURL(true);
    updateBack();
  }
  function updateWinLabel() {
    const w = S.win;
    $('#winlbl').innerHTML = w ? '<b>' + fmtClock(new Date(w[0] * 1000)) + '</b> → <b>' + fmtClock(new Date(w[1] * 1000)) + '</b><br>' + fmtDur(w[1] - w[0]) + ' window' : 'Whole capture<br>drag the timeline to slice';
    const z = $('#tz');
    z.textContent = isUTC() ? 'UTC' : 'Local';
    z.title = 'Times are in ' + zoneName() + '. Click for ' + (isUTC() ? 'this computer\'s clock' : 'UTC') + '. Links work across time zones either way.';
    z.setAttribute('aria-pressed', String(!isUTC()));
  }
  // UTC or this computer's clock: only how times are shown. The window stays the same moment; its term is rewritten.
  function setZone(z) {
    S.tz = z === 'local' ? 'local' : 'utc';
    try { localStorage.setItem('strayflow-tz', S.tz); } catch (e) { /* storage unavailable */ }
    if (!D) { updateWinLabel(); return; }
    if (S.win) { S.query = FE.setTime(S.query, FE.formatTime(S.win, D.t0, D.t1, isUTC())); qEl.value = S.query; S.win = winFromQuery(S.query); }
    renderSub(VIEW);
    render({ anim: 0, timeline: true });
    syncURL(false);
  }
  $('#tz').addEventListener('click', () => setZone(isUTC() ? 'local' : 'utc'));
  $('#tl').addEventListener('dblclick', () => { stopPlay(); applyQuery(FE.setTime(qEl.value.trim(), null)); });

  // play: slide a window across the capture
  let playRaf = 0, playLast = 0;
  function stopPlay() {
    const was = S.playing;
    S.playing = false;
    if (was) { commitGesture(); if (HG.on) { drawHostGraph(); drawTimeline(hgTimelineView()); } else render({ anim: 0, timeline: true, keepDetail: true }); }
    svg.classed('playing', false);
    cancelAnimationFrame(playRaf);
    $('#play').textContent = '▶';
    $('#play').setAttribute('aria-label', 'Play');
  }
  function startPlay() {
    if (!D) return;
    const span = D.t1 - D.t0;
    let w = S.win ? S.win[1] - S.win[0] : span * 0.1;
    if (w > span * 0.6) w = span * 0.1;
    let a = S.win && S.win[1] < D.t1 - 1e-6 ? S.win[0] : D.t0;
    if (gesture == null) gesture = S.query;
    S.playing = true;
    svg.classed('playing', true);
    $('#play').textContent = '❚❚';
    $('#play').setAttribute('aria-label', 'Pause');
    playLast = 0;
    const sweep = 16000;  // ms for one pass
    const step = (now) => {
      if (!S.playing) return;
      if (!playLast) playLast = now;
      if (now - playLast >= 170) {
        const next = HGX.playStep(a, w, D.t0, D.t1, now - playLast, sweep);
        a = next.a;
        playLast = now;
        moveBrush(a, w);
        if (next.done) { stopPlay(); return; }
      }
      playRaf = requestAnimationFrame(step);
    };
    moveBrush(a, w);
    playRaf = requestAnimationFrame(step);
  }
  function moveBrush(a, w) {
    tl.brushG.call(tl.brush.move, [tl.x(new Date(a * 1000)), tl.x(new Date((a + w) * 1000))]);
  }
  $('#play').addEventListener('click', () => (S.playing ? stopPlay() : startPlay()));
