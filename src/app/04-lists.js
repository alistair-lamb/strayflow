  /* strayflow viewer: Hide lists and threat intel: the built-in ones, your own, and updating them from GitHub.
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
  // ------------------------------------------------------------ exclusion lists
  function applyLists() {
    if (!D) return;
    const lists = [LISTS.builtin, LISTS.own].filter(Boolean);
    const hidden = new Map();
    const ctx = { names: D.names, resolved: D.resolved, owners: LISTS.owners };
    for (const f of D.flows) {
      const key = f.ck;
      if (!hidden.has(key)) hidden.set(key, !f.grp && StrayflowExclude.shouldHide(f, D.triage.get(key), lists, ctx));
      f.listed = hidden.get(key);
    }
    D.listed = Array.from(hidden.values()).filter(Boolean).length;
    D.mask = null;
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
