  /* strayflow viewer: Reading a capture (in a worker when the browser allows) and preparing it for the viewer.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  // ------------------------------------------------------------ loading
  const busy = { ov: $('#busyOv'), t: $('#busyT'), p: $('#busyP'), bar: $('#busyBar') };
  function showBusy(title, text, frac) {
    busy.ov.classList.add('on');
    busy.t.textContent = title;
    busy.p.textContent = text;
    busy.bar.style.width = Math.round((frac || 0) * 100) + '%';
  }
  function hideBusy() { busy.ov.classList.remove('on'); }
  function toast(msg, ms) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('on');
    clearTimeout(toast.h);
    toast.h = setTimeout(() => t.classList.remove('on'), ms || 3200);
  }

  function parseFiles(files, onProg) {
    const parserSrc = document.getElementById('strayflow-parser').textContent;
    const workerSrc = parserSrc + '\nself.onmessage=async function(e){if(e.data==="ping"){self.postMessage({type:"pong"});return;}' +
      'try{var r=await StrayflowOpen.open(e.data,function(p,n){self.postMessage({type:"progress",p:p,n:n})});' +
      'self.postMessage({type:"done",r:r},Object.values(r.pk).filter(Boolean).map(function(c){return c.buffer}));}' +
      'catch(err){self.postMessage({type:"error",message:String(err&&err.message||err)})}};';
    const mainThread = () => new Promise((res) => setTimeout(res, 30)).then(() => StrayflowOpen.open(files, onProg));
    let w;
    try { w = new Worker(URL.createObjectURL(new Blob([workerSrc], { type: 'text/javascript' }))); } catch (e) { return mainThread(); }
    return new Promise((res, rej) => {
      let ready = false;
      const fallback = setTimeout(() => { if (!ready) { w.terminate(); mainThread().then(res, rej); } }, 2000);
      w.onerror = (e) => { e.preventDefault(); if (!ready) { clearTimeout(fallback); w.terminate(); mainThread().then(res, rej); } else { w.terminate(); rej(new Error('Parser crashed')); } };
      w.onmessage = (e) => {
        const m = e.data;
        if (m.type === 'pong') { ready = true; clearTimeout(fallback); w.postMessage(files); }
        else if (m.type === 'progress') onProg(m.p, m.n);
        else if (m.type === 'done') { w.terminate(); res(m.r); }
        else if (m.type === 'error') { w.terminate(); if (/read/i.test(m.message)) mainThread().then(res, rej); else rej(new Error(m.message)); }   // some browsers won't let a worker read the file: try the page
      };
      w.postMessage('ping');
    });
  }

  async function loadFiles(files) {
    if (!files.length) return;
    stopPlay();
    const what = files.length > 1 ? files.length + ' files' : files[0].name;
    showBusy('Reading ' + what, fmtBytes(d3.sum(files, (f) => f.size)), 0);
    try {
      const r = await parseFiles(files, (p, n) => showBusy('Reading ' + what, fmtInt(n) + (p ? ' packets · ' + Math.round(p * 100) + '%' : ' records'), p));
      if (!r.flows.length) throw new Error(r.meta.packets ? 'No IP traffic found (link types: ' + r.meta.linktypes.join(', ') + ')' : 'The capture contains no packets');
      prepare(r, r.name);
      hideBusy();
    } catch (e) {
      hideBusy();
      toast('Could not read ' + what + ': ' + e.message, 6000);
    }
  }

  function prepare(r, name) {
    if (HG.on) closeHostGraph(true);
    const firstCapture = !D;
    const flows = StrayflowTriage.label(r.flows);
    const names = r.names;
    for (const f of flows) {
      f.sname = svcName(f);
      f.name = (names[f.s] && names[f.s][0]) || null;
      f.ck = convKey(f);
    }
    const groupIPs = new Set(flows.filter((f) => f.grp).map((f) => f.s));
    // packet order by time (pcaps are usually sorted already)
    const n = r.pk.ts.length;
    let order = null;
    if (!r.meta.sorted) {
      order = new Uint32Array(n);
      for (let i = 0; i < n; i++) order[i] = i;
      order.sort((a, b) => r.pk.ts[a] - r.pk.ts[b]);
    }
    const tsAt = order ? (i) => r.pk.ts[order[i]] : (i) => r.pk.ts[i];
    // stable colors: rank by total bytes over the whole capture
    const rank = (keyFn) => {
      const m = new Map();
      for (const f of flows) m.set(keyFn(f), (m.get(keyFn(f)) || 0) + f.bc + f.bs);
      const out = new Map();
      Array.from(m).sort((a, b) => b[1] - a[1]).forEach(([k], i) => out.set(k, i < 8 ? i + 1 : 0));
      return out;
    };
    // suggestions for autocomplete
    const top = (keyFn, label) => {
      const m = new Map();
      for (const f of flows) { const k = keyFn(f); if (k == null) continue; m.set(k, (m.get(k) || 0) + f.bc + f.bs); }
      return Array.from(m).sort((a, b) => b[1] - a[1]).slice(0, 60).map(([k, v]) => ({ v: String(k), d: label ? label(k, v) : fmtBytes(v) }));
    };
    const hostNames = new Map();
    for (const f of flows) {
      for (const h of [f.name, f.sni, ...(f.http || []).map((x) => x.host)]) if (h) hostNames.set(h, (hostNames.get(h) || 0) + f.bc + f.bs);
    }
    D = {
      name, meta: r.meta, flows, names, resolved: new Set(r.resolved), listed: 0, triage: judge(flows, names, r.meta), macs: r.macs, arp: r.arp, groupIPs, pk: r.pk, order, tsAt, n,
      t0: r.meta.start, t1: r.meta.end,
      colSrc: rank((f) => f.c), colSvc: rank((f) => f.svc),
      sugg: {
        src: top((f) => f.c, (k, v) => fmtBytes(v)),
        dst: top((f) => f.s, (k, v) => (names[k] ? names[k][0] + ' · ' : '') + fmtBytes(v)),
        dport: top((f) => (f.sp ? f.sp : null), (k) => SERVICES[k] || ''),
        svc: top((f) => f.svc, (k) => { const p = parseInt(k, 10); return (k.endsWith('/udp') && p === 443) ? 'quic' : SERVICES[p] || ''; }),
        proto: top((f) => f.pn),
        host: Array.from(hostNames).sort((a, b) => b[1] - a[1]).slice(0, 60).map(([k, v]) => ({ v: k, d: fmtBytes(v) })),
        method: top((f) => (f.http ? f.http[0].method : null)),
        ja4: top((f) => f.ja4),
        tag: Object.entries(StrayflowTriage.POINTS).map(([v, p]) => ({ v, d: '+' + p })),
      },
    };
    D.convTotal = new Set(flows.map((f) => f.ck)).size;
    D.sugg.ip = D.sugg.src.concat(D.sugg.dst).slice(0, 60);
    D.sugg.sni = D.sugg.host;
    D.sugg.port = D.sugg.dport;
    applyLists();
    D.demo = name === DEMO_NAME;
    D.fp = StrayflowViewLink.fingerprint({ packets: r.meta.packets, t0: D.t0, t1: D.t1, flows });
    // a new capture keeps the filter, but not the last capture's time window or its undo steps
    S.query = FE.setTime(S.query, null); qEl.value = S.query; qHist.clear();
    S.win = null; S.sel = null; S.lastClick = null; resetPages();
    // one source host means every band would share a colour: colour by service instead
    S.colorBy = new Set(flows.map((f) => f.c)).size <= 1 ? 'svc' : 'src';
    setChoice('colorBy', S.colorBy);
    const lv = linkFor();
    if (lv) useLink(lv);
    renderSub();
    render({ anim: 0, timeline: true });
    setDetail(null);
    if (lv) afterLink(lv);
    newCapture(firstCapture);
  }
