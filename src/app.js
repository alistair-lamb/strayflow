/* strayflow viewer — d3 + d3-sankey, no server, no network.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
{
  'use strict';
  const $ = (s) => document.querySelector(s);
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtInt = d3.format(',');
  const VERSION = ((document.querySelector('meta[name=version]') || {}).content || '').replace(/^<!--.*-->$/, '');
  const IN_FRAME = (() => { try { return window.self !== window.top; } catch (e) { return true; } })();

  function fmtBytes(v) {
    if (v < 1000) return Math.round(v) + ' B';
    const u = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { v /= 1000; i++; } while (v >= 1000 && i < u.length - 1);
    return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + u[i];
  }
  function fmtDur(s) {
    if (s < 1) return (s * 1000).toFixed(0) + ' ms';
    if (s < 59.5) return s.toFixed(s < 10 ? 1 : 0) + ' s';
    const r = Math.round(s);
    const m = Math.floor(r / 60), sec = r % 60;
    if (m < 60) return m + 'm ' + String(sec).padStart(2, '0') + 's';
    return Math.floor(m / 60) + 'h ' + String(m % 60).padStart(2, '0') + 'm';
  }
  // Times show in UTC unless you switch to this computer's clock (S.tz, remembered in this browser): captures, Zeek and
  // SIEMs keep UTC, so a time read off the page matches the logs and means the same to a colleague in another zone.
  const FMT = { utc: { clock: d3.utcFormat('%H:%M:%S'), stamp: d3.utcFormat('%Y-%m-%d %H:%M:%S') }, local: { clock: d3.timeFormat('%H:%M:%S'), stamp: d3.timeFormat('%Y-%m-%d %H:%M:%S') } };
  const fmtClock = (d) => FMT[S.tz].clock(d);
  const fmtStamp = (d) => FMT[S.tz].stamp(d);
  const isUTC = () => S.tz === 'utc';
  // the zone the page shows, for labels: UTC, or this computer's offset at the capture's start
  function zoneName() {
    if (isUTC()) return 'UTC';
    const m = -new Date((D ? D.t0 : Date.now() / 1000) * 1000).getTimezoneOffset();
    return 'local, UTC' + (m < 0 ? '−' : '+') + String(Math.floor(Math.abs(m) / 60)).padStart(2, '0') + ':' + String(Math.abs(m) % 60).padStart(2, '0');
  }

  const SERVICES = {
    20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 67: 'dhcp', 68: 'dhcp', 69: 'tftp', 80: 'http', 81: 'http-alt',
    88: 'kerberos', 110: 'pop3', 123: 'ntp', 135: 'msrpc', 137: 'netbios-ns', 138: 'netbios-dgm', 139: 'netbios', 143: 'imap', 161: 'snmp',
    389: 'ldap', 443: 'https', 445: 'smb', 465: 'smtps', 500: 'ike', 514: 'syslog', 554: 'rtsp', 587: 'submission', 636: 'ldaps', 853: 'dns-tls',
    993: 'imaps', 995: 'pop3s', 1194: 'openvpn', 1433: 'mssql', 1883: 'mqtt', 1900: 'ssdp', 3306: 'mysql', 3389: 'rdp', 3478: 'stun',
    4500: 'ipsec-nat', 5060: 'sip', 5222: 'xmpp', 5223: 'apns', 5228: 'gcm', 5353: 'mdns', 5432: 'postgres', 5900: 'vnc', 6379: 'redis',
    8080: 'http-alt', 8443: 'https-alt', 8801: 'zoom', 8883: 'mqtts', 9200: 'elastic', 27017: 'mongodb', 51820: 'wireguard',
  };
  function svcName(f) {
    if (f.proto === 17 && f.sp === 443) return 'quic';
    return SERVICES[f.sp] || '';
  }
  const { convKey, isPrivate, isGroupIP } = StrayflowTriage;
  let DYN_DNS = StrayflowTriage.parseDomains($('#list-dyndns').textContent);
  function isMulticast(ip) {   // broadcast or multicast as seen in this capture
    return isGroupIP(ip) || (!!D && D.groupIPs.has(ip));
  }

  // ------------------------------------------------------------ state
  let D = null;
  const S = { tz: (() => { try { return localStorage.getItem('strayflow-tz') === 'local' ? 'local' : 'utc'; } catch (e) { return 'utc'; } })(), metric: 'bytes', scale: 'sqrt', colorBy: 'src', query: '', win: null, page: 0, expanded: new Set(), lastClick: null, cap: 0, anchor: null, sel: null, hover: null, playing: false, hideGroup: false, hideList: false };
  const LISTS = { builtin: null, own: null, ownName: '', owners: StrayflowExclude.parseList($('#list-networks').textContent) };   // what "Hide popular sites" works from
  const INTEL = { builtin: null, own: null, ownName: '' };   // certificates, addresses and names known to be malicious
  let VIEW = null;  // last computed view: { convs, convMap, graph, mask }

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
    const flows = StrayflowTriage.label(r.flows);
    const names = r.names;
    for (const f of flows) {
      f.sname = svcName(f);
      f.name = (names[f.s] && names[f.s][0]) || null;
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
    D.sugg.ip = D.sugg.src.concat(D.sugg.dst).slice(0, 60);
    D.sugg.sni = D.sugg.host;
    D.sugg.port = D.sugg.dport;
    applyLists();
    D.demo = name === DEMO_NAME;
    D.fp = StrayflowViewLink.fingerprint({ packets: r.meta.packets, t0: D.t0, t1: D.t1, flows });
    // a new capture keeps the filter, but not the last capture's time window or its undo steps
    S.query = FE.setTime(S.query, null); qEl.value = S.query; qHist.clear(); qBack.disabled = true;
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
    syncURL(false);
  }

  // ------------------------------------------------------------ view links
  // The view lives in the address after #, which the browser never sends anywhere: the filter (time included), the
  // display settings, the page, the host graph, and an 8-digit fingerprint of the capture it was made on. It follows
  // the view as it changes, so the browser's back and forward buttons and bookmarks work too.
  // A link waits for its capture: it applies when a capture with the same fingerprint is loaded, and asks first if a
  // different one is. Older links, with no fingerprint, go on the demo and then on the first capture opened.
  const DEMO_NAME = 'demo.pcap (synthetic)';
  let pending = StrayflowViewLink.decode(location.hash);
  let pendingUses = pending && !pending.fp ? 2 : 1;
  const linkBar = $('#linkbar');
  function showLinkBar(html) { linkBar.innerHTML = html; linkBar.hidden = false; }
  function hideLinkBar() { linkBar.hidden = true; linkBar.innerHTML = ''; }
  // the view to apply to the capture just opened, if any; otherwise says what the link is waiting for
  function linkFor() {
    const v = pending;
    if (!v) return null;
    if (!v.fp) { if (--pendingUses <= 0) pending = null; hideLinkBar(); return v; }
    if (v.fp === D.fp) { pending = null; hideLinkBar(); return v; }
    if (D.demo) showLinkBar('<b>Load the capture this link was made from.</b> Its view will apply once it\'s open. <button class="btn" data-l="drop">Never mind</button>');
    else showLinkBar('<b>This isn\'t the capture the link was made from.</b> Its view may not make sense here. <button class="btn" data-l="apply">Apply it anyway</button><button class="btn" data-l="drop">Ignore the link</button>');
    return null;
  }
  linkBar.addEventListener('click', (e) => {
    const b = e.target.closest('[data-l]');
    if (!b) return;
    const v = pending;
    pending = null; hideLinkBar();
    if (b.dataset.l === 'apply' && v && D) { applyLinked(v); toast('Applied the linked view'); }
    else syncURL(false);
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
  // a view applied to the capture that's open (a link, or the browser's Back and Forward): one step that ↶ can undo
  function relink(v) {
    const was = S.query, graph = !!(v.trail && v.trail.length);
    if (HG.on && !graph) closeHostGraph(true);
    useLink(v);
    if (S.query !== was) { qHist.push(was); qBack.disabled = false; }
    renderSub();
    if (!graph) { render({ anim: 0, timeline: true }); refreshDetail(); }
    afterLink(v);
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
  // keep the address in step with the view: a new history entry for each change you make (so Back and Forward walk
  // through them), the same entry while a window is being dragged or played. Not while a link waits for its capture.
  function syncURL(push) {
    if (!D || pending) return;
    const h = '#' + StrayflowViewLink.encode(viewState());
    if (location.hash === h || (h === '#' && !location.hash)) return;
    try { history[push ? 'pushState' : 'replaceState'](null, '', h === '#' ? location.pathname + location.search : h); } catch (e) { /* not allowed in some frames */ }
  }
  window.addEventListener('popstate', () => {
    const v = StrayflowViewLink.decode(location.hash) || {};
    if (!D || pending || (v.fp && v.fp !== D.fp)) return;
    relink(v);
  });
  function copyLink() {
    if (!D) return;
    copyText(viewLink(), 'Link copied. It holds this view, not the capture');
  }

  // ------------------------------------------------------------ exclusion lists
  function applyLists() {
    if (!D) return;
    const lists = [LISTS.builtin, LISTS.own].filter(Boolean);
    const hidden = new Map();
    const ctx = { names: D.names, resolved: D.resolved, owners: LISTS.owners };
    for (const f of D.flows) {
      const key = convKey(f);
      if (!hidden.has(key)) hidden.set(key, !f.grp && StrayflowExclude.shouldHide(f, D.triage.get(key), lists, ctx));
      f.listed = hidden.get(key);
    }
    D.listed = Array.from(hidden.values()).filter(Boolean).length;
  }
  async function loadOwnList(file) {
    if (file.size > 200e6) { toast('That list is too big (200 MB at most)'); return; }
    if (StrayflowIntel.looksLikeFeed(await file.slice(0, 4000).text())) return loadOwnIntel(file);
    if (file.size > 20e6) { toast('That list is too big (20 MB at most)'); return; }
    const list = StrayflowExclude.parseList(await file.text());
    if (!list.size) { toast('No domains or IP addresses found in ' + file.name, 5000); return; }
    LISTS.own = list; LISTS.ownName = file.name;
    S.hideList = true;
    refreshLists();
    toast(fmtInt(list.size) + (list.size === 1 ? ' entry' : ' entries') + ' from ' + file.name + (list.skipped ? ', ' + fmtInt(list.skipped) + (list.skipped === 1 ? ' line' : ' lines') + ' skipped' : ''), 5000);
  }
  // A popular site, or a whole hosting service: too many innocent visitors for its name to mean anything.
  const broad = (name) => DYN_DNS.has(name) || (!!LISTS.builtin && StrayflowTriage.inDomains(name, LISTS.builtin.domains) && !StrayflowTriage.inDomains(name, DYN_DNS));
  async function loadOwnIntel(file) {
    toast('Reading ' + file.name + '…', 60000);
    await new Promise((res) => setTimeout(res, 30));
    let feed;
    try { feed = StrayflowIntel.readFeed(await file.text(), file.name, broad); } catch (e) { toast('Could not read ' + file.name + ': ' + e.message, 6000); return; }
    if (!feed.size) { toast('No usable addresses, names or certificates in ' + file.name, 5000); return; }
    INTEL.own = feed; INTEL.ownName = file.name;
    rejudge();
    toast(fmtInt(feed.size) + (feed.size === 1 ? ' indicator' : ' indicators') + ' from ' + file.name + intelFound(), 6000);
  }
  function intelFound() {
    const n = D ? Array.from(D.triage.values()).filter((t) => t.tags.some((g) => g.hit)).length : 0;
    return D ? ', ' + (n ? fmtInt(n) + (n === 1 ? ' conversation matches' : ' conversations match') : 'no matches in this capture') : '';
  }
  function rejudge() {
    if (D) D.triage = judge(D.flows, D.names, D.meta);
    refreshLists();
  }

  // The only thing here that ever goes online, and only when asked to (or on the live demo page, which is online anyway).
  // It downloads four text files; nothing is sent. The threat intel has its own branch, as a robot updates it every day.
  const GITHUB = 'https://raw.githubusercontent.com/alistair-lamb/strayflow/';
  const LISTS_AT = GITHUB + 'main/lists/', INTEL_AT = GITHUB + 'intel/intel.json';
  async function getText(url) {
    const r = await fetch(url, { cache: 'no-cache', credentials: 'omit', referrerPolicy: 'no-referrer' });
    if (!r.ok) throw new Error('GitHub answered ' + r.status);
    return (await r.text()).slice(0, 8e6);
  }
  function useIntel(text) {   // keeps what's there if the new one is older or looks wrong
    const list = StrayflowIntel.read(text);
    if (list.certs.size < 1000 || list.networks.length < 500) throw new Error('the threat intel looks incomplete');
    if (!INTEL.builtin || list.updated >= INTEL.builtin.updated) INTEL.builtin = list;
  }
  async function updateLists() {
    toast('Getting the latest lists from GitHub…', 15000);
    try {
      const [sites, networks, dyn, threats] = await Promise.all([...['top-sites.txt', 'owner-networks.txt', 'dynamic-dns.txt'].map((n) => getText(LISTS_AT + n)), getText(INTEL_AT).catch(() => '')]);
      const a = StrayflowExclude.parseList(sites), b = StrayflowExclude.parseList(networks), c = StrayflowTriage.parseDomains(dyn);
      if (a.domains.size < 5000 || b.ranges.length < 10 || c.size < 300) throw new Error('the lists look incomplete');   // keep the ones that work
      let fresh = true;
      try { useIntel(threats); } catch (e) { fresh = false; }
      LISTS.builtin = a; LISTS.owners = b; DYN_DNS = c;
      rejudge();
      toast('Lists updated from GitHub. ' + (fresh ? 'Threat intel from ' + INTEL.builtin.updated + intelFound() : 'The threat intel could not be updated, so the built-in copy stays'), 6000);
    } catch (e) { toast('Could not update the lists: ' + (e instanceof TypeError ? 'no connection to GitHub' : e.message) + '. The built-in ones still work.', 6000); }
  }
  const judge = (flows, names, meta) => StrayflowTriage.analyze(flows, { names, dnsSeen: meta.dnsSeen, dynDns: DYN_DNS, popular: LISTS.builtin && LISTS.builtin.domains, intel: [INTEL.own, INTEL.builtin].filter(Boolean) });
  function refreshLists() {
    applyLists();
    resetPages();
    if (D) render({ timeline: true });
  }

  // ------------------------------------------------------------ query language
  const FIELDS = [
    ['src', 'source (client) IP, CIDR or glob'], ['dst', 'destination (server) IP or name'], ['ip', 'either side'],
    ['sport', 'source port'], ['dport', 'destination port, range or list'], ['port', 'either port'],
    ['svc', 'service, e.g. 443/tcp'], ['proto', 'tcp, udp, icmp…'], ['host', 'DNS name, SNI or HTTP Host'],
    ['sni', 'TLS server name'], ['ja4', 'TLS client fingerprint'], ['cert', 'certificate subject, issuer, name or SHA-256'], ['method', 'HTTP method'], ['uri', 'HTTP path'], ['ua', 'HTTP user agent'],
    ['bytes>', 'conversation bytes, e.g. bytes>1M'], ['sent>', 'bytes sent by source'], ['recv>', 'bytes received'],
    ['packets>', 'conversation packets'], ['sessions>', 'sessions in conversation'],
    ['score>', 'triage score, 0 to 100'], ['tag', 'triage tag, e.g. tag:periodic'], ['time', 'time window, e.g. time:03:04:01Z-03:09:01Z'],
  ];
  const ALIAS = StrayflowFilterEdit.ALIAS;

  const FE = StrayflowFilterEdit;
  const { textMatcher } = FE;
  // an address, range, glob or name; a comma list means any of them (src:10.0.0.1,10.0.0.2)
  const ipMatcher = (v) => FE.anyOf(v, (x) => FE.ipMatcher(x, D.names));
  const anyText = (v) => FE.anyOf(v, textMatcher);
  function portMatcher(v) {
    const parts = v.split(',').map((p) => {
      const r = p.match(/^(\d+)-(\d+)$/);
      if (r) return [+r[1], +r[2]];
      if (/^\d+$/.test(p)) return [+p, +p];
      return null;
    });
    if (parts.some((p) => !p)) return null;
    return (port) => parts.some(([a, b]) => port >= a && port <= b);
  }
  function unit(n, u) { return n * ({ k: 1e3, m: 1e6, g: 1e9 }[(u || '').toLowerCase()] || 1); }

  function tagMatcher(v) {
    const id = v.toLowerCase();
    if (!StrayflowTriage.POINTS[id]) return null;
    const want = id === 'periodic' ? ['periodic', 'jittered'] : [id];   // "periodic" covers both kinds
    return (c) => D.triage.get(c.key).tags.some((g) => want.includes(g.id));
  }

  function compileQuery(q) {
    const tokens = (q.match(/(?:[^\s"]+|"[^"]*")+/g) || []);
    const flowGroups = new Map();   // field|neg -> [matchers]
    const convTests = [];
    const tagTests = [];            // repeated tag: terms mean either, like any other field
    const errors = [];
    for (let tok of tokens) {
      let neg = false;
      if (tok[0] === '!' || (tok[0] === '-' && tok.length > 1 && !/^-\d/.test(tok))) { neg = true; tok = tok.slice(1); }
      tok = tok.replace(/"/g, '');
      if (!tok) continue;
      const num = tok.match(/^(bytes|sent|recv|received|packets|pkts|sessions|score)(>=|<=|>|<|=)(\d+(?:\.\d+)?)([kmg]?)b?$/i);
      if (num) {
        const key = { received: 'recv', pkts: 'packets' }[num[1].toLowerCase()] || num[1].toLowerCase();
        const val = unit(+num[3], num[4]);
        const op = num[2];
        const get = (c) => key === 'bytes' ? c.bc + c.bs : key === 'sent' ? c.bc : key === 'recv' ? c.bs : key === 'packets' ? c.pc + c.ps : key === 'score' ? D.triage.get(c.key).score : c.n;
        const cmp = { '>': (a) => a > val, '<': (a) => a < val, '>=': (a) => a >= val, '<=': (a) => a <= val, '=': (a) => a === val }[op];
        convTests.push(neg ? (c) => !cmp(get(c)) : (c) => cmp(get(c)));
        continue;
      }
      const tag = tok.match(/^tag:(.+)$/i);
      if (tag) {
        const t = tagMatcher(tag[1]);
        if (!t) { errors.push('Unknown tag “' + tag[1] + '”'); continue; }
        if (neg) convTests.push((c) => !t(c)); else tagTests.push(t);
        continue;
      }
      const kv = tok.match(/^([a-z]+):(.+)$/i);
      let field, m;
      if (kv) {
        field = kv[1].toLowerCase();
        field = ALIAS[field] || field;
        const v = kv[2];
        switch (field) {
          case 'src': { const t = ipMatcher(v); m = t && ((f) => t(f.c)); break; }
          case 'dst': { const t = ipMatcher(v); m = t && ((f) => t(f.s)); break; }
          case 'ip': { const t = ipMatcher(v); m = t && ((f) => t(f.c) || t(f.s)); break; }
          case 'sport': { const t = portMatcher(v); m = t && ((f) => t(f.cp)); break; }
          case 'dport': { const t = portMatcher(v); m = t && ((f) => t(f.sp)); break; }
          case 'port': { const t = portMatcher(v); m = t && ((f) => t(f.cp) || t(f.sp)); break; }
          case 'proto': { const lv = v.toLowerCase(); m = (f) => f.pn === lv || String(f.proto) === lv; break; }
          case 'svc': {
            const lvs = v.toLowerCase().split(',').filter(Boolean);
            m = lvs.length ? (f) => lvs.some((lv) => f.svc === lv || f.svc.split('/')[0] === lv || f.sname === lv) : null;
            break;
          }
          case 'host': { const t = anyText(v); if (!t) break; m = (f) => t(f.name) || t(f.sni) || (!!f.http && f.http.some((h) => t(h.host))) || (!!D.names[f.s] && D.names[f.s].some(t)); break; }
          case 'sni': { const t = textMatcher(v); m = (f) => t(f.sni); break; }
          case 'cert': { const t = textMatcher(v); m = (f) => !!f.cert && [f.cert.subject, f.cert.issuer, f.cert.sha256, f.cert.sha1, ...f.cert.names].some(t); break; }
          case 'ja4': { const t = v.includes('*') ? textMatcher(v) : ((lv) => (s) => !!s && s.startsWith(lv))(v.toLowerCase()); m = (f) => t(f.ja4); break; }
          case 'method': { const lv = v.toUpperCase(); m = (f) => !!f.http && f.http.some((h) => h.method === lv); break; }
          case 'uri': { const t = textMatcher(v); m = (f) => !!f.http && f.http.some((h) => t(h.uri)); break; }
          case 'ua': { const t = textMatcher(v); m = (f) => !!f.http && f.http.some((h) => t(h.ua)); break; }
          case 'time':   // the time window: applied through S.win, so it only needs to make sense here
            if (neg) errors.push('A time window can\'t be negated');
            else if (D && !FE.parseTime(v, D.t0, D.t1, isUTC())) errors.push('Bad time “' + v + '”: write time:03:04:01Z-03:09:01Z');
            continue;
          default: errors.push('Unknown field “' + field + '”'); continue;
        }
        if (!m) { errors.push('Bad value in “' + tok + '”'); continue; }
      } else {
        field = '*' + tok;  // free text — each word is its own AND group
        const t = textMatcher(tok);
        m = (f) => t(f.c) || t(f.s) || t(f.name) || t(f.sni) || t(f.svc) || t(f.sname) || (!!f.http && f.http.some((h) => t(h.host) || t(h.uri)));
      }
      const key = field + '|' + (neg ? 1 : 0);
      if (!flowGroups.has(key)) flowGroups.set(key, { neg, ms: [] });
      flowGroups.get(key).ms.push(m);
    }
    if (tagTests.length) convTests.push((c) => tagTests.some((t) => t(c)));
    const groups = Array.from(flowGroups.values());
    return {
      errors,
      flow: (f) => groups.every((g) => {
        const hit = g.ms.some((m) => m(f));
        return g.neg ? !hit : hit;
      }),
      conv: (c) => convTests.every((t) => t(c)),
      empty: !groups.length && !convTests.length,
    };
  }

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
    const mask = new Uint8Array(flows.length);
    for (let i = 0; i < flows.length; i++) mask[i] = (S.hideGroup && flows[i].grp) || (S.hideList && flows[i].listed) ? 0 : (Q.empty || Q.flow(flows[i])) ? 1 : 0;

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
      const key = convKey(f);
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
    return { convs, convMap, mask, total: new Set(flows.map(convKey)).size };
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
      .on('mouseenter', (e, d) => { S.hover = { type: 'path', key: d.path.key }; applyFocus(); showTip(e, d.path); })
      .on('mousemove', moveTip)
      .on('mouseleave', () => { S.hover = null; applyFocus(); hideTip(); })
      .on('click', (e, d) => { e.stopPropagation(); select({ type: 'path', key: d.path.key }); });
    // a band thinner than HIT_W gets a target that wide underneath it: easy to hit, and it never covers another band
    gHit.selectAll('path.hit')
      .data(g.links.filter((d) => d.width < HIT_W), (d) => d.key)
      .join('path').attr('class', 'hit')
      .attr('d', linkPath).attr('stroke-width', HIT_W)
      .on('mouseenter', (e, d) => { S.hover = { type: 'path', key: d.path.key }; applyFocus(); showTip(e, d.path); })
      .on('mousemove', moveTip)
      .on('mouseleave', () => { S.hover = null; applyFocus(); hideTip(); })
      .on('click', (e, d) => { e.stopPropagation(); select({ type: 'path', key: d.path.key }); });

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

  // ------------------------------------------------------------ analysis helpers
  const TAG_TEXT = {
    'known-cert': (t, g) => 'known malicious certificate: ' + g.hit.label,
    'known-bad': (t, g) => ({ lookup: 'looked up a known bad name: ', name: 'known bad name: ', page: 'known bad page: ' }[g.hit.what] || 'known bad address: ') + g.hit.label,
    'bad-network': () => 'network on a blocklist',
    periodic: (t) => 'periodic ~' + fmtDur(t.periodic.med),
    jittered: (t) => 'periodic ~' + fmtDur(t.periodic.med) + ', jittered',
    'no-dns': () => 'no DNS lookup',
    heartbeat: (t) => 'checks in every ~' + fmtDur(t.beat.med),
    'plain-443': () => 'not TLS on port 443',
    'self-signed': () => 'self-signed certificate',
    'long-cert': () => 'certificate valid for years',
    'dns-tunnel': (t, g) => g.names + ' different names under ' + g.domain + (g.txt ? ', mostly TXT' : ''),
    'nx-burst': (t, g) => g.domains + ' domains that don\'t exist, like ' + g.examples[0],
    'admin-sweep': (t, g) => 'admin ports on ' + g.hosts + ' inside machines',
    'port-scan': (t, g) => g.ports + ' ports tried on this server',
    'name-poison': (t, g) => g.by + ' answered ' + g.via + ' for ' + g.names + (g.names === 1 ? ' name: ' : ' names, like ') + g.examples[0],
    'remote-service': () => 'remote service control (svcctl)',
    'remote-task': (t, g) => 'remote task scheduler (' + g.pipe + ')',
    'remote-wmi': () => 'remote WMI',
    'remote-dcom': (t, g) => 'remote DCOM' + (g.object ? ': ' + g.object : ' object driven over IDispatch'),
    dcshadow: (t, g) => 'registering as a domain controller (' + g.how + ')',
    'dpapi-domain-key': () => 'asked for the domain\'s DPAPI backup key',
    'log-clear': () => 'cleared an event log remotely',
    'remote-eventlog': () => 'remote event log',
    'random-name': (t, g) => 'generated-looking name: ' + g.name,
    'tool-port': (t, g) => 'port ' + g.port + ': ' + g.tool + ' default',
    dcsync: (t, g) => 'directory replication from a non-DC (DCSync' + (g.guessed ? ', by its call pattern' : '') + ')',
    zerologon: (t, g) => g.tries + ' Netlogon secure-channel attempts (Zerologon)',
    'printer-bug': () => 'print spooler asked to call back (printer bug)',
    'spooler-callback': () => 'print spooler asked to call back, and it did',
    smbghost: () => 'SMB compression header with an impossible size (SMBGhost)',
    sigred: (t, g) => 'DNS reply of ' + g.size + ' bytes over TCP (SIGRed)',
    'rc4-logon': (t, g) => 'Kerberos logon offering only RC4' + (g.account ? ' for ' + g.account : ''),
    'rc4-downgrade': (t, g) => 'logon offered AES, got RC4' + (g.account ? ' for ' + g.account : ''),
    'remote-pwd-reset': () => 'set another account\'s password over SAMR',
    'kerb-spray': (t, g) => 'Kerberos logons tried for ' + g.accounts + ' accounts',
    'rpc-scan': (t, g) => g.lookups + ' RPC endpoint lookups',
    'dpapi-backup': () => 'DPAPI backup key service',
    'share-enum': () => 'listed shares (srvsvc)',
    'account-enum': () => 'asked about users and groups (samr)',
    'remote-registry': () => 'remote registry (winreg)',
    'ping-sweep': (t, g) => 'pinged ' + g.hosts + ' inside machines',
    'ntlm-spread': (t, g) => g.account + ' signed in with NTLM on ' + g.hosts + ' machines',
    'admin-share': (t, g) => 'opened ' + g.share,
    'icmp-tunnel': (t, g) => g.echoes + ' pings, ' + g.avg + ' bytes each on average',
    kerberoast: (t, g) => 'RC4 tickets for ' + g.services + ' services, like ' + g.examples[0],
    'brute-force': (t, g) => g.tries + ' short login attempts',
    'new-cert': (t, g) => 'certificate issued ' + (g.age < 86400 ? 'under a day' : Math.floor(g.age / 86400) + (g.age < 172800 ? ' day' : ' days')) + ' earlier',
    'no-sni': () => 'TLS, no SNI',
    'tls-port': () => 'TLS on an unusual port',
    'dyn-dns': () => 'dynamic DNS or tunnel',
    upload: () => 'upload heavy',
    'same-size': () => 'same-size check-ins',
    http: () => 'cleartext HTTP',
    'no-ua': () => 'no user agent',
    'clear-login': (t, g) => g.proto + ' password sent in the clear',
    'script-ua': (t, g) => 'sent by ' + g.tool,
    'same-path': (t, g) => 'same path asked of ' + g.sites + ' sites: ' + g.path,
    'old-browser': (t, g) => 'claims ' + g.browser.name + ' ' + g.browser.v + (g.browser.future ? ', newer than the capture' : ', from ' + g.browser.year),
  };
  function tagsFor(c) {
    const t = D.triage.get(c.key);
    return t.tags.map((g) => [g.warn ? 'w' : '', TAG_TEXT[g.id](t, g)]);
  }
  function hitText(h) {   // who says so, about what, and when
    if (h.what === 'network') return h.value + ' belongs to criminals or was hijacked by them, according to ' + h.source + '.';
    const when = h.first === h.last ? 'on ' + h.first : h.first + ' to ' + h.last;
    return (h.what === 'certificate' ? 'Listed ' + when : h.value + ', seen ' + when) + '. Source: ' + h.source + '.';
  }
  const TAG_WHY = {
    periodic: 'Sessions start on a steady timer.',
    jittered: 'Sessions start on a timer with random jitter.',
    'no-dns': 'The address was contacted without looking up a name first.',
    heartbeat: 'A timer is ticking inside one open connection.',
    'plain-443': 'Port 443 is for encrypted web traffic, and this isn\'t.',
    'self-signed': 'The server vouches for itself. Normal on a home router, rare on the internet.',
    'long-cert': 'Longer than any public certificate authority may issue, so a private one made it.',
    'dns-tunnel': 'Many different long or data-carrying lookups under one domain. That\'s how data gets smuggled out through DNS.',
    'nx-burst': 'Lots of lookups for domains that don\'t exist. Malware with a domain generation algorithm tries made-up names until it finds its server.',
    'admin-sweep': 'This machine reached SMB, RDP, WinRM, SSH or similar on many other machines inside the network. That\'s how attackers spread, and how admins work, so check which it is.',
    'port-scan': 'One client tried many ports on one server, the way a port scan does.',
    'name-poison': 'One machine answered local name lookups (LLMNR or NetBIOS) for several names, or for wpad. That\'s how Responder and Inveigh trick machines into sending their logins.',
    'remote-wmi': 'Signed in to WMI on another machine, which can start processes there (wmiexec, Invoke-WmiMethod). Admin tools do too.',
    'remote-dcom': 'Created a DCOM object on another machine and called its methods, the way MMC20.Application and ShellWindows lateral movement work.',
    dcshadow: 'A machine that isn\'t a domain controller registered itself as one, or asked a DC to replicate from it. That\'s DCShadow, which pushes changes into Active Directory without logging them.',
    'dpapi-domain-key': 'Asked for the secret holding the domain\'s DPAPI backup key (G$BCKUPKEY), which decrypts every user\'s saved passwords. Mimikatz lsadump::backupkeys and SharpDPAPI do this.',
    'log-clear': 'Told the Event Log service on another machine to clear a log (ElfrClearELFW or EvtRpcClearLog). Attackers do this to hide; so do some admins.',
    'remote-eventlog': 'Read the event logs of another machine, as Event Viewer does (context, not an alarm).',
    'random-name': 'The domain looks machine-made, the way malware with a domain generation algorithm names its servers. On its own, only a nudge.',
    'tool-port': 'A port an attack tool uses by default (Metasploit, Cobalt Strike, Havoc, Sliver, AsyncRAT, Quasar, Remcos). Easy for an attacker to change, so it\'s only a nudge.',
    dcsync: 'Asked a domain controller to replicate directory data, password hashes included, from a machine that isn\'t a domain controller (DCSync).',
    zerologon: 'Tried to set up a Netlogon secure channel many times in a row. That\'s the Zerologon exploit (CVE-2020-1472) guessing until it gets in.',
    'printer-bug': 'Asked a domain controller\'s print spooler to send change notices to another machine, which makes the DC sign in there (SpoolSample).',
    'spooler-callback': 'Asked a print spooler to send change notices, and that machine then signed in back over SMB. Print servers do this for real clients; SpoolSample uses it to capture a machine\'s login.',
    smbghost: 'An SMB 3.1.1 compression header claiming a size no real message has. That\'s the SMBGhost exploit (CVE-2020-0796).',
    sigred: 'A DNS reply over TCP close to the 64 KB limit. The SIGRed exploit (CVE-2020-1350) needs one to overflow Windows DNS servers.',
    'rc4-logon': 'A Kerberos logon that offers only RC4. Windows offers AES first; overpass-the-hash (Rubeus asktgt /rc4, Mimikatz) and Skeleton Key need RC4. Very old systems do it too.',
    'rc4-downgrade': 'The client offered AES, and the domain controller answered the logon in RC4 anyway. Skeleton Key forces that on every logon; an account whose password predates AES keys gets it too.',
    'remote-pwd-reset': 'Set another account\'s password through SAMR without knowing the old one. Admin tools do this; so does Mimikatz (lsadump::setntlm, after Zerologon).',
    'kerb-spray': 'Asked the domain controller to log on many different accounts, the way kerbrute sprays passwords or checks which usernames exist.',
    'rpc-scan': 'Asked the RPC endpoint mapper for many listings, the way rpcdump and scanners map what a machine runs.',
    'dpapi-backup': 'Used the domain\'s DPAPI backup key service. Normal when a password changes, also used to decrypt stolen secrets (context, not an alarm).',
    'remote-service': 'Talked to the Service Control Manager on another machine, which can create and start a service there. PsExec, Impacket and Cobalt Strike do this to run code remotely.',
    'remote-task': 'Talked to the task scheduler on another machine, which can schedule a program to run there.',
    'share-enum': 'Asked another machine for its list of shares. Normal for Windows, and also how attackers look for data (context, not an alarm).',
    'account-enum': 'Asked about users and groups (SAMR), the way BloodHound and net user /domain do. Also normal for admins (context, not an alarm).',
    'remote-registry': 'Read or changed the registry on another machine (context, not an alarm).',
    'ping-sweep': 'Pinged many machines inside the network, to see which are up (context, not an alarm).',
    'ntlm-spread': 'One machine signed in over SMB to many others with NTLM. Domain machines normally use Kerberos, and a stolen password hash only works with NTLM (pass the hash).',
    'admin-share': 'Opened a hidden admin share (C$, ADMIN$) on another machine. PsExec and similar tools do this to copy a program over and start it. So do admins.',
    'icmp-tunnel': 'Many pings that are bigger, or add up to more, than any ordinary ping. Tools like icmpsh and ptunnel hide a connection inside them.',
    kerberoast: 'Asked the domain controller for tickets to several service accounts, taking only the old RC4 encryption. Those tickets can be cracked offline for the accounts\' passwords (Kerberoasting).',
    'brute-force': 'Many quick, small sessions to a login service, the way password guessing and spraying tools work.',
    'new-cert': 'The certificate was issued less than three days before this traffic, on a site that isn\'t on the popular list. Fresh command servers often look like this, though some real sites renew that often too.',
    'no-sni': 'The client never said which site it wanted. Browsers almost always do.',
    'tls-port': 'Encrypted traffic on a port that rarely carries it.',
    'dyn-dns': 'Anyone can point a free hostname here at their own machine.',
    upload: 'Over 1 MB sent, and more than three times what came back.',
    'same-size': 'Nearly every session sent the same small amount.',
    http: 'Requests are readable on the wire.',
    'clear-login': 'Signed in to a mail or file server without encryption. Information stealers send what they take this way.',
    'no-ua': 'A request didn\'t say what sent it. Browsers and most apps do; quick malware often doesn\'t.',
    'script-ua': 'Sent by a script or command-line tool, not a browser.',
    'same-path': 'One client asked several different sites for the same page. FormBook hides its real server among decoys this way.',
    'old-browser': 'Malware often copies a browser string once and never updates it. Old smart TVs do this too.',
  };
  function scorePill(c) {
    const t = D.triage.get(c.key);
    return t.tags.some((g) => g.warn) ? '<span class="tag s ' + t.level + '" title="Score out of 100">' + t.score + '</span>' : '';
  }
  function scoreHTML(c) {
    const t = D.triage.get(c.key);
    if (!t.tags.length) return '';
    const sum = d3.sum(t.tags, (g) => g.points);
    return '<h3>Score</h3><div class="score"><b class="' + t.level + '">' + t.score + '</b><dl>' +
      t.tags.slice().sort((a, b) => b.points - a.points).map((g) => '<dt>+' + g.points + '</dt><dd>' + esc(TAG_TEXT[g.id](t, g)) + '<span>' + (g.hit ? esc(hitText(g.hit)) : TAG_WHY[g.id]) + '</span></dd>').join('') + '</dl></div>' +
      (sum > 100 ? '<p class="note">Adds up to ' + sum + ', capped at 100.</p>' : '');
  }
  const tagHTML = (t) => t.map(([k, s]) => '<span class="tag ' + k + '">' + esc(s) + '</span>').join('');
  function convLabel(c) {
    return c.c + ' → ' + (c.name || c.s) + ' :' + c.svc;
  }
  function convRow(c, extraSub) {
    const color = S.colorBy === 'src' ? (D.colSrc.get(c.c) || 0) : (D.colSvc.get(c.svc) || 0);
    return '<div class="row" data-conv="' + esc(c.key) + '"><span class="sw" style="background:var(--c' + color + ')"></span>' +
      '<div class="m"><div>' + esc(convLabel(c)) + '</div><div>' + (extraSub || (fmtInt(c.n) + (c.n === 1 ? ' session · ↑ ' : ' sessions · ↑ ') + fmtBytes(c.bc) + ' ↓ ' + fmtBytes(c.bs))) + '</div>' +
      '<div class="tags">' + scorePill(c) + tagHTML(tagsFor(c)) + '</div></div><div class="v">' + fmtMetric(c.v) + '</div></div>';
  }

  // ------------------------------------------------------------ detail panel
  const detail = $('#detail');
  function select(sel) {
    S.sel = sel;
    if (sel.type === 'conv' && VIEW && VIEW.pages) {
      const i = StrayflowPager.pageOf(VIEW.pages, VIEW.convMap.get(sel.key));
      if (i >= 0 && i !== S.page) { S.page = i; detail.classList.add('open'); render({ anim: 300 }); return; }
    }
    applyFocus();
    refreshDetail();
    detail.classList.add('open');
  }
  function setDetail(sel) { S.sel = sel; refreshDetail(); }

  function refreshDetail() {
    if (!D || !VIEW) return;
    const s = S.sel;
    let html;
    if (!s) html = overviewHTML();
    else if (s.type === 'help') html = helpHTML();
    else if (s.type === 'conv') html = convHTML((HG.on ? HG.view : VIEW).convMap.get(s.key));
    else if (s.type === 'hnode') html = hostHTML(s.key);
    else if (s.type === 'hedge') html = edgeHTML(HG.edges.get(s.key));
    else if (s.type === 'path') html = pathHTML(VIEW.graph.paths.get(s.key));
    else if (s.type === 'node') html = nodeHTML(VIEW.graph.nodes.find((n) => n.id === s.key));
    detail.innerHTML = html || overviewHTML();
  }

  function overviewHTML() {
    const v = VIEW;
    const flagged = v.convs.map((c) => ({ c, t: D.triage.get(c.key) })).filter((x) => x.t.tags.some((g) => g.warn))
      .sort((a, b) => b.t.score - a.t.score || b.c.bc - a.c.bc);
    const notable = flagged.slice(0, 8);
    const bc = d3.sum(v.convs, (c) => c.bc), bs = d3.sum(v.convs, (c) => c.bs);
    const hosts = new Set(v.convs.map((c) => c.c)).size;
    let h = '<h2>' + (S.win ? 'Time window' : 'Capture overview') + '</h2>' +
      '<div class="kicker">' + (S.query ? 'Filtered: <code>' + esc(S.query) + '</code>' : 'All traffic') + (S.win ? ' · ' + fmtClock(new Date(S.win[0] * 1000)) + '–' + fmtClock(new Date(S.win[1] * 1000)) : '') + '</div>' +
      '<div class="grid">' +
      '<div class="stat"><div>Sent by sources</div><b>' + fmtBytes(bc) + '</b></div>' +
      '<div class="stat"><div>Received</div><b>' + fmtBytes(bs) + '</b></div>' +
      '<div class="stat"><div>Source hosts</div><b>' + fmtInt(hosts) + '</b></div>' +
      '<div class="stat"><div>Conversations</div><b>' + fmtInt(v.convs.length) + '</b></div></div>';
    h += '<h3>Worth a look</h3>';
    const arp = arpConflictHTML();
    h += notable.length || arp.rows ? arp.rows + notable.map((x) => convRow(x.c)).join('') : '<p class="note">Nothing in this view looks unusual.</p>';
    h += arp.note;
    if (flagged.length > notable.length) h += '<p class="note">' + fmtInt(flagged.length - notable.length) + ' more. <a href="#" data-act="more">Show only conversations that score 15 or higher</a></p>';
    h += '<h3>Top conversations by ' + esc({ bytes: 'bytes', sent: 'bytes sent', recv: 'bytes received', packets: 'packets', sessions: 'sessions' }[S.metric]) + '</h3>';
    h += v.convs.slice(0, 15).map((c) => convRow(c)).join('');
    h += '<p class="note" style="margin-top:16px">Hover a band to trace it, click for details. Drag across the timeline to replay a slice of time. <a href="#" data-act="help">Filter syntax</a></p>';
    h += '<p class="note credit">strayflow ' + esc(VERSION) + ' by <a href="https://github.com/alistair-lamb/strayflow" target="_blank" rel="noopener">alistair-lamb</a> · MIT License · runs entirely in this browser</p>';
    return h;
  }

  // ARP isn't IP traffic: it has addresses but no ports or services, so only the filter's address parts apply to it
  function arpConflictHTML() {
    const a = D.arp;
    if (!a || !a.conflicts.length) return { rows: '', note: '' };
    const kept = a.conflicts.filter((c) => FE.addressOnly(S.query, c.ip, D.names).keep);
    const out = a.conflicts.length - kept.length;
    const note = out ? '<p class="note">' + (out === 1 ? 'One ARP warning is' : fmtInt(out) + ' ARP warnings are') + ' outside this filter. ARP has addresses but no ports or services, so only <code>ip:</code>, <code>src:</code>, <code>dst:</code> and plain words apply to it.</p>' : '';
    return { note, rows: kept.slice(0, 5).map((c) => '<div class="row" style="cursor:default"><span class="sw" style="background:var(--warn)"></span><div class="m">' +
      '<div>ARP: ' + esc(c.ip) + ' claimed by ' + c.macs.length + ' MACs</div>' +
      c.macs.map((m) => '<div class="mono">' + esc(m.mac) + ' · ' + fmtInt(m.n) + (m.n === 1 ? ' frame' : ' frames') + ' · from ' + fmtClock(new Date(m.first * 1000)) + '</div>').join('') +
      '<div><span class="tag w">possible ARP spoofing</span></div></div></div>').join('') };
  }
  function l2TipHTML() {
    const m = D.meta, a = D.arp;
    const rows = Object.entries(m.l2 || {}).map(([k, v]) => '<div class="r"><span>' + esc(k) + '</span><b>' + fmtInt(v) + '</b></div>').join('');
    const arpLine = a && (a.requests || a.replies) ? '<div class="r" style="margin-top:6px"><span>ARP requests / replies</span><b>' + fmtInt(a.requests) + ' / ' + fmtInt(a.replies) + '</b></div>' +
      '<div class="r"><span>Gratuitous ARP</span><b>' + fmtInt(a.gratuitous) + '</b></div>' +
      '<div class="r"><span>IPs with more than one MAC</span><b>' + fmtInt(a.conflicts.length) + '</b></div>' : '';
    return '<div class="t">Frames that aren\'t IPv4 / IPv6</div>' + rows + arpLine;
  }

  function pathHTML(p) {
    if (!p) return null;
    if (p.convs.length === 1) return convHTML(p.convs[0], true);
    const bc = d3.sum(p.convs, (c) => c.bc), bs = d3.sum(p.convs, (c) => c.bs);
    return '<button class="back" data-act="overview">← Overview</button>' +
      '<h2 class="mono" style="font-size:14px">' + esc(pathTitle(p)) + '</h2>' +
      '<div class="kicker">' + p.convs.length + ' conversations grouped into this band</div>' +
      '<div class="grid"><div class="stat"><div>Sent</div><b>' + fmtBytes(bc) + '</b></div><div class="stat"><div>Received</div><b>' + fmtBytes(bs) + '</b></div></div>' +
      '<h3>Conversations</h3>' + p.convs.slice(0, 200).map((c) => convRow(c)).join('');
  }

  function nodeHTML(nd) {
    if (!nd) return null;
    const col = COLS.find((x) => x.k === nd.col);
    const convs = (nd.other ? nd.paths.flatMap((pk) => VIEW.graph.paths.get(pk).convs) : VIEW.convs.filter((c) => col.key(c) === nd.key)).sort((a, b) => b.v - a.v);
    const bc = d3.sum(convs, (c) => c.bc), bs = d3.sum(convs, (c) => c.bs);
    const field = { s: 'src', v: 'svc', d: 'dst' }[nd.col];
    const title = nd.col === 'd' && D.names[nd.key] ? D.names[nd.key][0] : nd.key;
    const kind = { s: 'Source host', v: 'Service', d: 'Destination' }[nd.col];
    let h = '<button class="back" data-act="overview">← Overview</button><h2 class="mono">' + esc(title) + '</h2><div class="kicker">' + kind + '</div>';
    h += '<dl class="kv">';
    if (nd.col !== 'v') {
      h += '<dt>Address</dt><dd class="mono">' + esc(nd.key) + '</dd>';
      if (D.names[nd.key]) h += '<dt>Names</dt><dd>' + D.names[nd.key].map(esc).join('<br>') + '</dd>';
      if (isPrivate(nd.key) && D.macs[nd.key]) h += '<dt>MAC</dt><dd class="mono">' + esc(D.macs[nd.key]) + '</dd>';
      h += '<dt>Scope</dt><dd>' + (isMulticast(nd.key) ? 'multicast / broadcast' : isPrivate(nd.key) ? 'private' : 'public') + '</dd>';
    } else {
      const p = parseInt(nd.key, 10);
      h += '<dt>Service</dt><dd>' + esc(nd.key === '443/udp' ? 'quic' : SERVICES[p] || 'unknown') + '</dd>';
    }
    h += '</dl>';
    if (nd.col !== 'v' && !nd.other) h += lookupHTML(nd.key);
    h += '<div class="grid" style="margin-top:12px"><div class="stat"><div>Sent</div><b>' + fmtBytes(bc) + '</b></div><div class="stat"><div>Received</div><b>' + fmtBytes(bs) + '</b></div></div>';
    if (!nd.other) h += '<div class="acts">' + (nd.col !== 'v' ? '<button data-act="graph" data-v="' + esc(nd.key) + '" title="Everything this host talked to, as a graph">Host graph</button>' : '') + partButtons(field, nd.key) + '</div>';
    h += '<h3>Conversations (' + convs.length + ')</h3>' + convs.slice(0, 200).map((c) => convRow(c)).join('');
    return h;
  }

  const TLS_NAME = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
  const fmtDay = (s) => new Date(s * 1000).toISOString().slice(0, 10);
  function certLife(x) {
    const days = Math.round((x.to - x.from) / 86400);
    return days < 800 ? fmtInt(days) + ' days' : fmtInt(Math.round(days / 365.25)) + ' years';
  }
  function ja4Note(id) {
    const to = new Set(D.flows.filter((f) => f.ja4 === id).map((f) => f.s)).size;
    return '<span class="note">' + (to === 1 ? 'only used for this destination' : 'used for ' + fmtInt(to) + ' destinations') + '</span>';
  }
  function convHTML(c, fromPath) {
    if (!c) return null;
    const fl = c.flows.map((i) => D.flows[i]).sort((a, b) => a.first - b.first);
    const per = D.triage.get(c.key).periodic;
    const snis = Array.from(new Set(fl.map((f) => f.sni).filter(Boolean)));
    const alpn = Array.from(new Set(fl.map((f) => f.alpn).filter(Boolean)));
    const ja4s = Array.from(new Set(fl.map((f) => f.ja4).filter(Boolean)));
    const http = fl.flatMap((f) => f.http || []);
    const dns = fl.flatMap((f) => f.dns || []);
    const names = D.names[c.s] || [];
    let h = '<button class="back" data-act="overview">← Overview</button>';
    h += '<h2 class="mono" style="font-size:14px">' + esc(c.c) + ' → ' + esc(c.s) + ' : ' + esc(c.svc) + '</h2>';
    h += '<div class="kicker">' + esc(names[0] || (isMulticast(c.s) ? 'multicast / broadcast' : 'no hostname seen')) + (c.sname ? ' · ' + esc(c.sname) : '') + '</div>';
    h += '<div>' + scorePill(c) + tagHTML(tagsFor(c)) + '</div>';
    h += '<div class="grid" style="margin-top:10px">' +
      '<div class="stat"><div>Sent ↑</div><b>' + fmtBytes(c.bc) + '</b></div>' +
      '<div class="stat"><div>Received ↓</div><b>' + fmtBytes(c.bs) + '</b></div>' +
      '<div class="stat"><div>Packets ↑ / ↓</div><b>' + fmtInt(c.pc) + ' / ' + fmtInt(c.ps) + '</b></div>' +
      '<div class="stat"><div>Sessions</div><b>' + fmtInt(c.n) + '</b></div></div>';
    h += scoreHTML(c);
    if (per) {
      const span = (D.t1 - D.t0) || 1;
      const maxB = d3.max(fl, (f) => f.bc + f.bs);
      h += '<h3>Beaconing</h3><p style="margin:0">A new session every <b>~' + fmtDur(per.med) + '</b>: ' + per.within + ' of ' + per.of + ' gaps within ±' + (per.steady ? 10 : 60) + '% of the median' +
        (per.steady ? ', jitter ' + (per.jitter * 100).toFixed(1) + '%' : '. A typical gap is ' + Math.round(per.spread * 100) + '% off it, which looks like a timer with random jitter') + '.</p>';
      h += '<div class="strip">' + fl.map((f) => '<i class="' + ((f.bc + f.bs) > maxB * 0.5 && maxB > 20 * d3.median(fl, (x) => x.bc + x.bs) ? 'big' : '') + '" style="left:' + ((f.first - D.t0) / span * 100).toFixed(2) + '%" title="' + esc(fmtClock(new Date(f.first * 1000)) + ' · ' + fmtBytes(f.bc + f.bs)) + '"></i>').join('') + '</div>';
    }
    h += '<h3>Endpoints</h3><dl class="kv">' +
      '<dt>Source</dt><dd class="mono">' + esc(c.c) + (D.names[c.c] ? ' (' + esc(D.names[c.c][0]) + ')' : '') + '</dd>' +
      (isPrivate(c.c) && D.macs[c.c] ? '<dt>Source MAC</dt><dd class="mono">' + esc(D.macs[c.c]) + '</dd>' : '') +
      '<dt>Destination</dt><dd class="mono">' + esc(c.s) + '</dd>' +
      (names.length ? '<dt>DNS / names</dt><dd>' + names.map(esc).join('<br>') + '</dd>' : '') +
      (snis.length ? '<dt>TLS SNI</dt><dd>' + snis.map(esc).join('<br>') + '</dd>' : '') +
      (ja4s.length ? '<dt>JA4</dt><dd class="mono">' + ja4s.slice(0, 6).map((x) => '<a href="#" data-act="ja4" data-v="' + esc(x) + '" title="Show everything this client software talked to">' + esc(x) + '</a>' + ja4Note(x)).join('') + (ja4s.length > 6 ? '<span class="note">and ' + (ja4s.length - 6) + ' more</span>' : '') + '</dd>' : '') +
      (alpn.length ? '<dt>ALPN</dt><dd>' + alpn.map(esc).join(', ') + '</dd>' : '') +
      '<dt>Protocol</dt><dd>' + esc(c.pn) + (c.sp ? ' port ' + c.sp : '') + '</dd>' +
      '<dt>First seen</dt><dd>' + fmtStamp(new Date(c.first * 1000)) + '</dd>' +
      '<dt>Last seen</dt><dd>' + fmtStamp(new Date(c.last * 1000)) + '</dd>' +
      '<dt>Span</dt><dd>' + fmtDur(c.last - c.first) + '</dd></dl>';
    h += lookupHTML(c.c, 'Source') + lookupHTML(c.s, 'Destination');
    const certs = Array.from(new Map(fl.filter((f) => f.cert).map((f) => [f.cert.sha256, f.cert])).values());
    const tlsv = Array.from(new Set(fl.map((f) => f.tlsv).filter(Boolean))).map((v) => TLS_NAME[v] || v.toString(16)).join(', ');
    if (certs.length || tlsv) {
      h += '<h3>Server certificate</h3>';
      h += certs.slice(0, 3).map((x) => '<dl class="kv"><dt>Subject</dt><dd>' + esc(x.subject || '(empty)') + '</dd><dt>Issuer</dt><dd>' + (x.self ? 'itself (self-signed)' : esc(x.issuer || '(empty)')) + '</dd>' +
        (x.from !== null && x.to !== null ? '<dt>Valid</dt><dd>' + fmtDay(x.from) + ' to ' + fmtDay(x.to) + ' (' + certLife(x) + ')</dd>' : '') +
        (x.names.length ? '<dt>Names</dt><dd>' + x.names.slice(0, 6).map(esc).join('<br>') + (x.names.length > 6 ? '<br>and ' + (x.names.length - 6) + ' more' : '') + '</dd>' : '') +
        (x.sha256 ? '<dt>SHA-256</dt><dd class="mono">' + esc(x.sha256) + '</dd>' : '') + (x.sha1 ? '<dt>SHA-1</dt><dd class="mono">' + esc(x.sha1) + '</dd>' : '') + '</dl>').join('');
      if (tlsv) h += '<p class="note">' + tlsv + (certs.length ? '' : fl.some((f) => f.tlsv >= 0x0304) ? '. TLS 1.3 encrypts the certificate, so it can\'t be read.' : '. No certificate seen, most likely a resumed session.') + '</p>';
    }
    if (http.length) {
      h += '<h3>HTTP requests</h3><div class="scroll"><table><tr><th>Time</th><th>Method</th><th>Host + path</th></tr>' +
        http.slice(0, 50).map((r) => '<tr><td>' + fmtClock(new Date(r.t * 1000)) + '</td><td>' + esc(r.method) + '</td><td class="wrap">' + esc((r.host || '') + r.uri) + '</td></tr>').join('') + '</table></div>';
      const uas = Array.from(new Set(http.map((r) => r.ua).filter(Boolean)));
      if (uas.length) h += '<p class="note">User agent: ' + uas.map(esc).join('<br>') + '</p>';
    }
    if (dns.length) {
      h += '<h3>DNS queries (' + dns.length + ')</h3><div class="scroll"><table><tr><th>Time</th><th>Query</th><th>Answer</th></tr>' +
        dns.slice(0, 80).map((q) => '<tr><td>' + fmtClock(new Date(q.t * 1000)) + '</td><td class="wrap">' + esc(q.qname) + ' <span class="note">' + esc(q.qtype) + '</span></td><td class="wrap">' +
          (q.rcode === 3 ? 'NXDOMAIN' : q.answers.length ? q.answers.map(esc).join('<br>') : q.done ? '—' : 'no reply') + '</td></tr>').join('') + '</table></div>';
    }
    h += '<h3>Sessions (' + fl.length + ')</h3><div class="scroll"><table><tr><th>Start</th><th>Src port</th><th>Duration</th><th>↑</th><th>↓</th><th>State</th></tr>' +
      fl.slice(0, 300).map((f) => '<tr><td>' + fmtClock(new Date(f.first * 1000)) + '</td><td>' + (f.cp || '—') + '</td><td>' + fmtDur(f.last - f.first) + '</td><td>' + fmtBytes(f.bc) + '</td><td>' + fmtBytes(f.bs) + '</td><td>' +
        (f.proto === 6 ? (f.rst ? 'reset' : f.fin ? 'closed' : f.synack ? 'open' : f.syn ? 'no reply' : 'mid-stream') : f.pn) + '</td></tr>').join('') +
      '</table></div>' + (fl.length > 300 ? '<p class="note">First 300 of ' + fl.length + ' sessions.</p>' : '');
    const inQ = [['src', c.c], ['dst', c.s], ['svc', c.svc]].some(([f, v]) => { const x = FE.has(S.query, f, v); return x.shown || x.hidden; });
    const flaggedConv = D.triage.get(c.key).tags.some((g) => g.warn);
    h += '<div class="acts">' + (flaggedConv ? '<button data-act="hunt" data-k="' + esc(c.key) + '" title="Queries to look for the same pattern across a SIEM">Export hunt</button>' : '') +
      '<button data-act="graph" data-v="' + esc(c.c) + '" title="Everything the source talked to, as a graph">Host graph: source</button><button data-act="graph" data-v="' + esc(c.s) + '" title="Everything the destination talked to, as a graph">Host graph: destination</button>' +
      '<button data-act="hide" data-f="dst" data-v="' + esc(c.s) + '" title="Add !dst:' + esc(c.s) + ' to the filter">Hide destination</button>' +
      '<button data-act="clear-conv" data-k="' + esc(c.key) + '"' + (inQ ? '' : ' disabled') + ' title="' + (inQ ? 'Take its source, service and destination out of the filter' : 'The filter doesn\'t name it') + '">Clear filter</button>' +
      '<button data-act="copy-conv" data-k="' + esc(c.key) + '">Copy as JSON</button></div>';
    return h;
  }

  // "Hide this" adds !field:value to the filter bar; "Clear filter" takes out only what the filter says about this one
  function partButtons(field, v) {
    const x = FE.has(S.query, field, v);
    return '<button data-act="hide" data-f="' + field + '" data-v="' + esc(v) + '" title="Add !' + field + ':' + esc(v) + ' to the filter">Hide this</button>' +
      '<button data-act="clear-part" data-f="' + field + '" data-v="' + esc(v) + '"' + (x.shown || x.hidden ? '' : ' disabled') + ' title="' + (x.shown || x.hidden ? 'Take ' + field + ':' + esc(v) + ' out of the filter, and nothing else' : 'The filter doesn\'t name it') + '">Clear filter</button>';
  }

  function helpHTML() {
    return '<button class="back" data-act="overview">← Overview</button><h2>Filter syntax</h2><div class="help">' +
      '<p>Type <code>field:value</code> pairs. Different fields must all match; repeating a field, or a comma between values, means either value. Put <code>!</code> in front to exclude.</p>' +
      '<p><code>src:192.168.1.42</code> <code>src:192.168.1.42,192.168.1.40</code> <code>src:192.168.1.0/24</code> <code>dst:*.github.com</code></p>' +
      '<p><code>dport:443</code> <code>dport:8000-9000</code> <code>port:53,853</code> <code>svc:443/udp</code> <code>svc:https</code></p>' +
      '<p><code>host:*google*</code> <code>sni:api.github.com</code> <code>method:POST</code> <code>uri:*firmware*</code> <code>ja4:t13d1516h2</code> <code>cert:*AsyncRAT*</code></p>' +
      '<p><code>proto:udp</code> <code>!proto:icmp</code> <code>!dst:239.255.255.250</code></p>' +
      '<p><code>time:03:04:01Z-03:09:01Z</code> (the timeline writes this one for you)</p>' +
      '<p>Size tests work on whole conversations: <code>bytes&gt;1M</code> <code>sent&gt;500k</code> <code>sessions&gt;=10</code></p>' +
      '<p>So do scores and tags: <code>score&gt;=60</code> <code>tag:periodic</code> <code>!tag:http</code>. Tags: ' + Object.keys(StrayflowTriage.POINTS).map((x) => '<code>' + x + '</code>').join(' ') + '</p>' +
      '<p>A bare word searches addresses, names, SNI, HTTP hosts and paths.</p>' +
      '<h3>Hiding what you know</h3><p><b>Hide popular sites</b> removes traffic to 10,000 well-known sites, and to networks only Google, Apple and Microsoft 365 use. <b>Add your own list</b> takes a text file with one entry per line:</p>' +
      '<p><code>example.com</code> <code>10.0.0.0/8</code> <code>203.0.113.7</code> <code>!docs.example.com</code></p>' +
      '<p>Subdomains match too, <code>!</code> means never hide, and <code>#</code> starts a comment. Anything that scores 60 or more stays visible.</p>' +
      '<h3>Threat intel</h3><p>Certificates, addresses and names are checked against a built-in list' + (INTEL.builtin ? ' from ' + INTEL.builtin.updated : '') + '. The same button takes a ThreatFox export or your own CSV. Sources: Spamhaus DROP © The Spamhaus Project, abuse.ch SSLBL, ESET, Volexity, Zscaler ThreatLabz, Cisco Talos. <a href="https://github.com/alistair-lamb/strayflow/blob/main/lists/intel-sources.md" target="_blank" rel="noopener">Details and licenses</a></p>' +
      '<h3>Try on the demo</h3>' +
      ['score>=40', 'dport:8443', 'sent>1M', 'proto:udp !dport:443', 'host:*google*', 'method:GET'].map((q) => '<p><a href="#" data-act="try" data-q="' + esc(q) + '"><code>' + esc(q) + '</code></a></p>').join('') +
      '<h3>Clicks</h3><p>The filter bar holds the whole filter, and clicks edit it. Click a source, service or destination to put it in the filter (<code>src:</code>, <code>svc:</code> or <code>dst:</code>), replacing only that part. Hold Shift and click several to have any of them (<code>src:a,b</code>); they apply when you let go of Shift. Click it again, or press Esc, to take it back out. ↶ by the filter, or Alt+←, undoes the last change, clicked or typed. Clicking a band only opens its details. Hover a band or node to trace it. Drag on the timeline to choose a time window, double-click it to clear, ▶ to replay.</p>' +
      '<h3>Time</h3><p>The time window is part of the filter: dragging on the timeline writes <code>time:03:04:01Z-03:09:01Z</code>, and typing one moves the timeline. Times are in UTC (the <code>Z</code>) unless you switch the button under ▶ to <b>Local</b>, this computer\'s clock; then the term has no Z. A time can name its own zone, so a term pasted from someone elsewhere means the same: <code>time:19:04-19:09-08:00</code>, <code>time:08:34Z-08:39Z</code>. When the capture runs past midnight the term has dates: <code>time:2026-12-13T23:58:00Z-2026-12-14T00:03:00Z</code>. Captures under two minutes get milliseconds. Delete the term, or double-click the timeline, for the whole capture.</p>' +
      '<h3>Links</h3><p><b>Copy link</b> (🔗 by the filter, or in Export) gives an address that opens this view: the filter and time, the page, the settings and the host graph. It all sits after the <code>#</code>, which browsers never send to a server, and none of the capture is in it, only a short fingerprint of it. The window is held as seconds from the capture\'s start, so it opens on the same moment in any time zone, shown in the reader\'s choice of UTC or local. Whoever opens it loads the same capture to see the view; a different capture asks first. The address bar follows the view too, so Back, Forward and bookmarks work.</p>' +
      '<h3>Pages</h3><p>When there is more than one screen holds, the diagram splits into pages instead of growing. Each page has a share of the destinations and every source and service that talks to them, so both ends of every band are in view. Page 1 has the highest scores. Turn pages with the arrows under the diagram, or ← and →.</p></div>';
  }

  detail.addEventListener('click', (e) => {
    const a = e.target.closest('[data-act],[data-conv]');
    if (!a) return;
    e.preventDefault();
    if (a.dataset.conv) { select({ type: 'conv', key: a.dataset.conv }); return; }
    const act = a.dataset.act;
    if (act === 'overview') { S.sel = null; applyFocus(); refreshDetail(); drawHostGraph(); }
    else if (act === 'help') select({ type: 'help' });
    else if (act === 'try') setQuery(a.dataset.q);
    else if (act === 'ja4') setQuery(FE.set(qEl.value.trim(), 'ja4', a.dataset.v));
    else if (act === 'more') addToken('score>=15');
    else if (act === 'graph') openHostGraph(a.dataset.v);
    else if (act === 'hg-center') recenter(a.dataset.v);
    else if (act === 'hg-sankey') { closeHostGraph(true); S.lastClick = null; setQuery(FE.set(qEl.value.trim(), 'ip', a.dataset.v)); }
    else if (act === 'hunt') { const c = (HG.on ? HG.view : VIEW).convMap.get(a.dataset.k); if (c) openHunt([c], 'this conversation'); }
    else if (act === 'copy-ind') copyText(a.dataset.v, 'Copied ' + a.dataset.v);
    else if (act === 'hide') { S.lastClick = null; setQuery(FE.hide(qEl.value.trim(), a.dataset.f, a.dataset.v)); }
    else if (act === 'clear-part') { S.lastClick = null; setQuery(FE.clear(qEl.value.trim(), a.dataset.f, a.dataset.v)); }
    else if (act === 'clear-conv') {
      const c = VIEW.convMap.get(a.dataset.k);
      if (!c) return;
      S.lastClick = null;
      setQuery([['src', c.c], ['dst', c.s], ['svc', c.svc]].reduce((q, [f, v]) => FE.clear(q, f, v), qEl.value.trim()));
    } else if (act === 'copy-conv') {
      const c = VIEW.convMap.get(a.dataset.k);
      copyText(JSON.stringify(convJSON(c), null, 2), 'Conversation copied as JSON');
    }
  });

  const subEl = $('#sub');
  subEl.addEventListener('mouseover', (e) => { if (e.target.closest('[data-tip=l2]') && D) { tip.innerHTML = l2TipHTML(); tip.classList.add('on'); placeTip(e); } });
  subEl.addEventListener('mousemove', (e) => { if (e.target.closest('[data-tip=l2]')) placeTip(e); });
  subEl.addEventListener('mouseout', (e) => { if (e.target.closest('[data-tip=l2]')) hideTip(); });
  subEl.addEventListener('focusin', (e) => { const el = e.target.closest('[data-tip=l2]'); if (el && D) { const r = el.getBoundingClientRect(); tip.innerHTML = l2TipHTML(); tip.classList.add('on'); placeTip({ clientX: r.left, clientY: r.bottom, target: el }); } });
  subEl.addEventListener('focusout', hideTip);
  subEl.addEventListener('click', (e) => {
    if (e.target.closest('#oldintel')) { updateLists(); return; }
    if (e.target.closest('#ownintel')) { INTEL.own = null; INTEL.ownName = ''; rejudge(); return; }
    if (e.target.closest('#known')) { S.hideList = !S.hideList; resetPages(); render({ timeline: true }); syncURL(true); }
    if (e.target.closest('#ownlist')) {
      if (!LISTS.own) {
        e.stopPropagation();
        const at = e.target.getBoundingClientRect(), box = $('#listPop');
        box.style.left = Math.max(8, Math.min(at.left, window.innerWidth - 296)) + 'px';
        box.style.top = at.bottom + 6 + 'px';
        $('#listAge').textContent = INTEL.builtin ? 'Threat intel here is from ' + INTEL.builtin.updated + '.' : '';
        box.classList.toggle('on');
        return;
      }
      LISTS.own = null; LISTS.ownName = '';
      refreshLists();
    }
    if (e.target.closest('#bcast')) { S.hideGroup = !S.hideGroup; resetPages(); render({ timeline: true }); syncURL(true); }
  });

  // ------------------------------------------------------------ query bar + autocomplete
  const qEl = $('#q');
  const ac = $('#ac');
  let acItems = [], acIdx = -1, qTimer = null;
  // Every change to the filter, typed or clicked, comes through here, so Back can undo it
  const qHist = FE.history(100);
  // the time term as a window, held to the capture: what the timeline and the diagram use
  function winFromQuery(q) {
    const v = FE.timeOf(q);
    const w = v && D ? FE.parseTime(v, D.t0, D.t1, isUTC()) : null;
    if (!w) return null;
    const a = Math.max(w[0], D.t0), b = Math.min(w[1], D.t1);
    return b > a ? [a, b] : w;
  }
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
    if (!opt.undoing) qHist.push(S.query);
    qBack.disabled = !qHist.size;
    if (!opt.keepSel && S.sel && S.sel.type === 'node' && nonTime(q) !== nonTime(S.query)) S.sel = null;
    S.query = q;
    S.win = winFromQuery(q);
    resetPages();
    filterChanged();
    syncURL(true);
  }
  // the host graph, when it's open, follows the filter too
  function filterChanged() { if (HG.on) hgRefilter(); else render({ timeline: true }); }
  function filterBack() {
    const q = qHist.back();
    qBack.disabled = !qHist.size;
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
    const kv = t.match(/^([a-z]+):(.*)$/i);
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
    else syncURL(false);
    cancelAnimationFrame(brushRaf);
    const anim = S.playing ? 160 : e.type === 'end' ? 380 : 140;
    brushRaf = requestAnimationFrame(() => (HG.on ? (drawHostGraph(), done && drawTimeline(hgTimelineView())) : render({ anim, timeline: done })));
  }
  function commitGesture() {
    if (gesture == null) return;
    if (gesture !== S.query) {
      qHist.push(gesture); qBack.disabled = false;
      if (S.sel && S.sel.type === 'node' && nonTime(gesture) !== nonTime(S.query)) S.sel = null;
    }
    gesture = null;
    S.win = winFromQuery(S.query);
    updateWinLabel();
    syncURL(true);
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

  // ------------------------------------------------------------ host graph
  // One host in the middle and everything it talked to around it, worst first, on a ring that fills the canvas.
  // Clicking a neighbour opens its panel; "Put it in the middle", or a double-click, moves the graph to it, and the
  // breadcrumb (or Backspace) steps back. Only one host is ever in the middle. Filters and hide lists apply, and the
  // timeline at the bottom drives it, as it does the Sankey; nothing moves while it plays.
  const HGX = StrayflowHostGraph;
  const HG = { on: false, center: null, trail: [], limit: HGX.LIMIT, g: null, nodes: new Map(), edges: new Map(), view: null, maxB: 1 };
  const hgSvg = d3.select('#hg');
  const hgRoot = hgSvg.append('g'), hgEdges = hgRoot.append('g'), hgLabels = hgRoot.append('g'), hgNodes = hgRoot.append('g'), hgMid = hgRoot.append('g');
  const hgZoom = d3.zoom().scaleExtent([0.3, 4]).on('zoom', (e) => hgRoot.attr('transform', e.transform));
  hgSvg.call(hgZoom).on('dblclick.zoom', null);
  const hgName = (ip) => (D.names[ip] && D.names[ip][0]) || ip;
  const hgCtx = document.createElement('canvas').getContext('2d');
  let hgFonts = null;
  function hgMeasure(t, kind) {
    const f = hgFonts || (hgFonts = (() => { const cs = getComputedStyle(document.documentElement); return { sans: cs.getPropertyValue('--sans'), mono: cs.getPropertyValue('--mono') }; })());
    hgCtx.font = kind === 'edge' ? '600 10.5px ' + f.mono : kind === 'center' ? '650 12.5px ' + f.sans : '11.5px ' + f.sans;
    return Math.ceil(hgCtx.measureText(t).width) + 1;
  }

  // from the Sankey: a new trail starting at this host
  function openHostGraph(ip, quiet) {
    if (!D) return;
    stopPlay();
    HG.view = computeView({ allTime: true });
    HG.on = true;
    $('#chart').hidden = true; $('#hgv').hidden = false;
    HG.trail = [ip];
    showHost(ip);
    if (!quiet) syncURL(true);
  }
  function closeHostGraph(quiet) {
    stopPlay();
    HG.on = false; HG.trail = []; HG.g = null;
    $('#hgv').hidden = true; $('#chart').hidden = false;
    if (S.sel && (S.sel.type === 'hnode' || S.sel.type === 'hedge')) S.sel = null;
    hideTip();
    if (!quiet) { render({ anim: 0, timeline: true }); syncURL(true); }
  }
  // put a neighbour in the middle; the breadcrumb remembers the way back
  function recenter(ip, quiet) {
    if (!HG.on || ip === HG.center) return;
    HG.trail.push(ip);
    showHost(ip);
    if (!quiet) syncURL(true);
  }
  function hgStepBack(to) {
    if (!HG.on || HG.trail.length < 2) return;
    HG.trail = to == null ? HG.trail.slice(0, -1) : HG.trail.slice(0, to + 1);
    showHost(HG.trail[HG.trail.length - 1]);
    syncURL(true);
  }
  function showHost(ip) {
    HG.center = ip; HG.limit = HGX.LIMIT;
    S.sel = { type: 'hnode', key: ip };
    hideTip();
    hgLayout(true);
    drawTimeline(hgTimelineView());
    refreshDetail();
    detail.classList.add('open');
  }
  // the filter changed while the graph is open: same host, new neighbours
  function hgRefilter() {
    HG.view = computeView({ allTime: true });
    hgLayout(false);
    drawTimeline(hgTimelineView());
    if (S.sel && S.sel.type !== 'hnode' && S.sel.type !== 'hedge') S.sel = null;
    if (S.sel && S.sel.key !== HG.center && !HG.nodes.has(S.sel.type === 'hedge' ? S.sel.key.slice(2) : S.sel.key)) S.sel = { type: 'hnode', key: HG.center };
    refreshDetail();
  }
  $('#hgback').addEventListener('click', () => closeHostGraph());
  $('#hgprev').addEventListener('click', () => hgStepBack());
  $('#hgtitle').addEventListener('click', (e) => { const b = e.target.closest('[data-i]'); if (b) hgStepBack(+b.dataset.i); });
  $('#hgreset').addEventListener('click', () => { if (HG.on) { HG.limit = HGX.LIMIT; hgLayout(true); } });

  // Lays the graph out to fill the canvas, every time it opens, re-centres, grows or the window changes size.
  // Play and the time window only hide and show what's here: they never move it.
  function hgLayout(anim) {
    const box = $('#hg').getBoundingClientRect();
    const W = Math.max(320, Math.round(box.width)), H = Math.max(260, Math.round(box.height));
    hgSvg.attr('width', W).attr('height', H);
    const all = HGX.neighbours(HG.view.convs, HG.center, hgScore);
    const { shown, more } = HGX.cut(all, HG.limit);
    for (const n of shown) n.name = hgName(n.key);
    HG.g = HGX.draw(W, H, { id: HG.center, name: hgName(HG.center) }, shown, more, hgMeasure);
    HG.nodes = new Map(HG.g.nodes.map((n) => [n.id, n]));
    HG.edges = new Map(shown.map((n) => ['e:' + n.key, { id: 'e:' + n.key, to: n.key, convs: n.convs, score: n.score, bytes: n.bytes, svcs: n.svcs, out: n.out, in: n.in }]));
    HG.maxB = d3.max(shown, (n) => n.bytes) || 1;
    hgSvg.call(hgZoom.transform, d3.zoomIdentity);
    hgCrumbs();
    hgEdges.selectAll('*').remove(); hgLabels.selectAll('*').remove(); hgNodes.selectAll('*').remove(); hgMid.selectAll('*').remove();
    drawHostGraph();
    if (anim) hgRoot.attr('opacity', 0).transition('in').duration(260).attr('opacity', 1);
  }
  function hgCrumbs() {
    const T = HG.trail;
    $('#hgtitle').innerHTML = T.map((ip, i) => i === T.length - 1 ? '<b title="' + esc(ip) + '">' + esc(hgName(ip)) + '</b>'
      : '<button class="crumb" data-i="' + i + '" title="Put ' + esc(ip) + ' back in the middle">' + esc(hgName(ip)) + '</button>').join('<span class="sep"> › </span>');
    $('#hgprev').hidden = T.length < 2;
    $('#hgnote').textContent = [S.query ? 'filtered: ' + S.query : '', S.hideList ? 'popular sites hidden' : '', S.hideGroup ? 'broadcast hidden' : ''].filter(Boolean).join(' · ');
  }

  // the timeline's histogram shows this host's own traffic while the graph is open
  function hgTimelineView() {
    const mask = new Uint8Array(D.flows.length), m = HG.view.mask;
    D.flows.forEach((f, i) => { if (m[i] && (f.c === HG.center || f.s === HG.center)) mask[i] = 1; });
    return { mask };
  }
  // a hidden label shows while its node or edge is hovered
  function hgPeek(id, on) {
    hgNodes.selectAll('g.hgn').filter((d) => d.id === id).select('text').classed('peek', on);
    hgLabels.selectAll('text').filter((d) => d.id === id).classed('peek', on);
  }
  // The timeline's window, or the whole capture: a connection shows while it overlaps the window. Play slides the
  // window at its own width, so connections arrive and leave; one that leaves fades out (see the .off style).
  function drawHostGraph() {
    if (!HG.on || !HG.g) return;
    const g = HG.g, c = g.center, sel = S.sel || {};
    const win = S.win || [D.t0, D.t1];
    const live = (d) => d.more || HGX.live(HG.edges.get('e:' + d.id).convs, win);
    const at = (d, f) => ({ tx: c.x + (d.x - c.x) * f, ty: c.y + (d.y - c.y) * f });
    hgEdges.selectAll('line').data(g.nodes, (d) => d.id).join('line')
      .attr('class', (d) => 'hge ' + d.band + (sel.type === 'hedge' && sel.key === 'e:' + d.id ? ' on' : ''))
      .classed('off', (d) => !live(d))
      .attr('x1', c.x).attr('y1', c.y).attr('x2', (d) => d.x).attr('y2', (d) => d.y)
      .attr('stroke-width', (d) => d.more ? 1 : HGX.width(d.bytes, HG.maxB) + (d.score >= HGX.HIGH ? 1.5 : 0))
      .on('mouseenter', (e, d) => { if (d.more) return; hgPeek(d.id, true); tip.innerHTML = hgEdgeTip(HG.edges.get('e:' + d.id)); tip.classList.add('on'); placeTip(e); })
      .on('mousemove', moveTip)
      .on('mouseleave', (e, d) => { hgPeek(d.id, false); hideTip(); })
      .on('click', (e, d) => { e.stopPropagation(); if (d.more) return; select({ type: 'hedge', key: 'e:' + d.id }); drawHostGraph(); })
      .sort((a, b) => a.score - b.score);   // the worst on top
    hgLabels.selectAll('text').data(g.nodes.filter((d) => d.edgeText), (d) => d.id).join('text')
      .attr('class', (d) => 'hgl ' + d.band + (d.edgeLabel ? '' : ' hide'))
      .classed('off', (d) => !live(d))
      .attr('x', (d) => (d.edgeLabel || at(d, 0.55)).tx).attr('y', (d) => (d.edgeLabel || at(d, 0.55)).ty).attr('dy', '0.35em')
      .text((d) => d.edgeText);
    const ns = hgNodes.selectAll('g.hgn').data(g.nodes, (d) => d.id).join((en) => { const x = en.append('g'); x.append('circle'); x.append('text'); return x; })
      .attr('class', (d) => 'hgn ' + d.band + (sel.type === 'hnode' && sel.key === d.id ? ' on' : ''))
      .classed('off', (d) => !live(d))
      .attr('transform', (d) => 'translate(' + d.x + ',' + d.y + ')')
      .on('mouseenter', (e, d) => { hgPeek(d.id, true); tip.innerHTML = hgNodeTip(d); tip.classList.add('on'); placeTip(e); })
      .on('mousemove', moveTip)
      .on('mouseleave', (e, d) => { hgPeek(d.id, false); hideTip(); })
      .on('click', (e, d) => {
        e.stopPropagation(); hideTip();
        if (d.more) { HG.limit += HGX.LIMIT; hgLayout(false); return; }
        select({ type: 'hnode', key: d.id });
        drawHostGraph();
      })
      .on('dblclick', (e, d) => { e.stopPropagation(); if (!d.more) recenter(d.id); })
      .on('contextmenu', (e, d) => { if (!d.more) openLookupMenu(e, d.id); });
    ns.select('circle').attr('r', (d) => d.r);
    ns.select('text').attr('class', (d) => d.label ? null : 'hide').each(function (d) {
      const L = d.label || { tx: d.side === 'r' ? d.r + 5 + d.x : d.x - d.r - 5, ty: d.y, anchor: d.side === 'r' ? 'start' : 'end' };
      d3.select(this).attr('x', L.tx - d.x).attr('y', L.ty - d.y).attr('dy', '0.35em').attr('text-anchor', L.anchor).text(d.text);
    });
    // the middle, on top of everything, its label on a solid background so nothing runs through it
    const m = hgMid.selectAll('g.hgn').data([c], (d) => d.id).join((en) => { const x = en.append('g'); x.append('circle'); x.append('rect').attr('class', 'bg'); x.append('text'); return x; })
      .attr('class', 'hgn center' + (sel.type === 'hnode' && sel.key === c.id ? ' on' : ''))
      .attr('transform', 'translate(' + c.x + ',' + c.y + ')')
      .on('mouseenter', (e) => { tip.innerHTML = '<div class="t">' + esc(hgName(c.id)) + (hgName(c.id) !== c.id ? '  ' + esc(c.id) : '') + '</div><div class="r"><span>In the middle</span></div>'; tip.classList.add('on'); placeTip(e); })
      .on('mousemove', moveTip).on('mouseleave', hideTip)
      .on('click', (e) => { e.stopPropagation(); select({ type: 'hnode', key: c.id }); drawHostGraph(); })
      .on('contextmenu', (e) => openLookupMenu(e, c.id));
    m.select('circle').attr('r', c.r);
    m.select('rect').attr('x', c.box.x0 - c.x).attr('y', c.box.y0 - c.y).attr('width', c.box.x1 - c.box.x0).attr('height', c.box.y1 - c.box.y0).attr('rx', 4);
    m.select('text').attr('x', 0).attr('y', (c.box.y0 + c.box.y1) / 2 - c.y).attr('dy', '0.35em').attr('text-anchor', 'middle').text(c.text);
    const n = g.nodes.filter((d) => !d.more && live(d)).length;
    $('#hgcount').textContent = fmtInt(n) + (n === 1 ? ' host' : ' hosts');
  }
  function hgEdgeTip(d) {
    const dir = d.out && d.in ? '⇄' : d.out ? '→' : '←';
    return '<div class="t">' + esc(hgName(HG.center)) + ' ' + dir + ' ' + esc(hgName(d.to)) + '</div>' +
      '<div class="r"><span>Services</span><b>' + esc(d.svcs.slice(0, 4).join(', ') + (d.svcs.length > 4 ? ' …' : '')) + '</b></div>' +
      '<div class="r"><span>Score</span><b>' + d.score + '</b></div>' +
      '<div class="r"><span>Traffic</span><b>' + fmtBytes(d.bytes) + '</b></div>' +
      '<div class="r"><span>Conversations</span><b>' + fmtInt(d.convs.length) + '</b></div>';
  }
  function hgNodeTip(d) {
    if (d.more) return '<div class="t">' + fmtInt(d.more) + ' more hosts</div><div class="r"><span>Click for the next ' + HGX.LIMIT + '</span></div>';
    return '<div class="t">' + esc(hgName(d.id)) + (hgName(d.id) !== d.id ? '  ' + esc(d.id) : '') + '</div>' +
      '<div class="r"><span>Worst score</span><b>' + d.score + '</b></div>' +
      '<div class="r"><span>Traffic</span><b>' + fmtBytes(d.bytes) + '</b></div>' +
      '<div class="r"><span>Click for details, double-click to put it in the middle</span></div>';
  }

  // the panel for a host: its worst score, its tags across everything it did, and its conversations, worst first
  function hostHTML(ip) {
    const convs = HG.view.convs.filter((c) => c.c === ip || c.s === ip).sort((a, b) => hgScore(b) - hgScore(a) || b.v - a.v);
    const tags = new Map();
    for (const c of convs) for (const g of D.triage.get(c.key).tags) if (g.warn) tags.set(g.id, (tags.get(g.id) || 0) + 1);
    const top = convs.length ? hgScore(convs[0]) : 0;
    let h = '<h2 class="mono">' + esc(hgName(ip)) + '</h2><div class="kicker">' + (hgName(ip) !== ip ? esc(ip) + ' · ' : '') + (isMulticast(ip) ? 'multicast / broadcast' : isPrivate(ip) ? 'private' : 'public') + ' · ' + fmtInt(convs.length) + (convs.length === 1 ? ' conversation' : ' conversations') + '</div>';
    if (top) h += '<div><span class="tag s ' + D.triage.get(convs[0].key).level + '" title="Its highest-scoring conversation">' + top + '</span>' + Array.from(tags).sort((a, b) => b[1] - a[1]).map(([id, n]) => '<span class="tag w">' + esc(id) + (n > 1 ? ' ×' + n : '') + '</span>').join('') + '</div>';
    else h += '<p class="note">Nothing this host did scores.</p>';
    if (isPrivate(ip) && D.macs[ip]) h += '<dl class="kv" style="margin-top:10px"><dt>MAC</dt><dd class="mono">' + esc(D.macs[ip]) + '</dd></dl>';
    h += lookupHTML(ip);
    h += '<div class="acts">' + (ip !== HG.center ? '<button data-act="hg-center" data-v="' + esc(ip) + '" title="Or double-click it in the graph">Put it in the middle</button>' : '') +
      '<button data-act="hg-sankey" data-v="' + esc(ip) + '">Show it in the Sankey</button></div>';
    h += '<h3>Conversations</h3>' + convs.slice(0, 200).map((c) => convRow(c)).join('');
    return h;
  }
  function edgeHTML(e) {
    if (!e) return null;
    if (e.convs.length === 1) return convHTML(e.convs[0]);
    const bc = d3.sum(e.convs, (c) => c.bc), bs = d3.sum(e.convs, (c) => c.bs);
    return '<h2 class="mono" style="font-size:14px">' + esc(hgName(HG.center)) + ' ⇄ ' + esc(hgName(e.to)) + '</h2>' +
      '<div class="kicker">' + e.convs.length + ' conversations between these two</div>' +
      '<div class="grid"><div class="stat"><div>Sent</div><b>' + fmtBytes(bc) + '</b></div><div class="stat"><div>Received</div><b>' + fmtBytes(bs) + '</b></div></div>' +
      '<h3>Conversations</h3>' + e.convs.slice().sort((a, b) => hgScore(b) - hgScore(a) || b.v - a.v).slice(0, 200).map((c) => convRow(c)).join('');
  }
  const hgScore = (c) => D.triage.get(c.key).score;

  hgSvg.on('click', () => { if (S.sel && S.sel.key !== HG.center) { S.sel = { type: 'hnode', key: HG.center }; refreshDetail(); drawHostGraph(); } });
  let hgRoT = 0;
  new ResizeObserver(() => { if (HG.on) { clearTimeout(hgRoT); hgRoT = setTimeout(() => { if (HG.on) { hgLayout(false); drawTimeline(hgTimelineView()); } }, 80); } }).observe($('#hgv'));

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
    if (e.key === 'ArrowLeft' && e.altKey && !e.ctrlKey && !e.metaKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) { e.preventDefault(); filterBack(); return; }   // and not the browser's Back, which would leave the page
    if ((e.key === 'ArrowLeft' || e.key === 'ArrowRight') && !HG.on && !e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) {
      if (VIEW && VIEW.pages && VIEW.pages.length > 1) { e.preventDefault(); turnPage(e.key === 'ArrowRight' ? 1 : -1); }
    }
    if (e.key === ' ' && e.target === document.body) { e.preventDefault(); S.playing ? stopPlay() : startPlay(); }
  });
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
    if (pending) showLinkBar('<b>Load the capture this link was made from.</b> Its view will apply once it\'s open. <button class="btn" data-l="drop">Never mind</button>');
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
}
