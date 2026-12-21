/* strayflow view links — puts the view into the part of a link after #, which browsers never send to a server, and
 * reads it back: the filter (time included), the display settings, the page, and the host graph's trail of hosts.
 * Never anything from the capture itself, except a short fingerprint that says which capture the view was made on.
 * The time window also travels as seconds from the start of the capture, so it lands on the same moment in any time
 * zone; the filter's own time term is rewritten in the reader's zone when the link is opened.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const CHOICES = { metric: ['bytes', 'sent', 'recv', 'packets', 'sessions'], scale: ['linear', 'sqrt', 'log'], colorBy: ['src', 'svc'] };

  const ADDR = /^[0-9a-fA-F:.]{2,45}$/;
  function encode(v) {
    const p = new URLSearchParams();
    if (v.query) p.set('q', v.query);
    for (const k of Object.keys(CHOICES)) if (v[k]) p.set(k, v[k]);
    if (v.win) p.set('t', v.win.map((x) => +x.toFixed(6)).join('-'));
    if (v.hideGroup) p.set('nobroadcast', '1');
    if (v.hideList) p.set('nopopular', '1');
    if (v.page > 1) p.set('page', String(v.page));
    if (v.trail && v.trail.length) p.set('graph', v.trail.join(','));
    if (v.fp) p.set('fp', v.fp);
    return p.toString();
  }
  // Links come from other people, so nothing is taken on trust. Returns null if there is no view in it.
  function decode(hash) {
    const p = new URLSearchParams(String(hash || '').replace(/^#/, ''));
    const v = {};
    if (p.get('q')) v.query = p.get('q').slice(0, 2000);
    for (const [k, allowed] of Object.entries(CHOICES)) if (allowed.includes(p.get(k))) v[k] = p.get(k);
    const t = /^(\d{1,9}(?:\.\d{1,6})?)-(\d{1,9}(?:\.\d{1,6})?)$/.exec(p.get('t') || '');
    if (t && +t[2] > +t[1]) v.win = [+t[1], +t[2]];
    if (p.get('nobroadcast') === '1') v.hideGroup = true;
    if (p.get('nopopular') === '1') v.hideList = true;
    if (/^[1-9]\d{0,4}$/.test(p.get('page') || '')) v.page = +p.get('page');
    const g = (p.get('graph') || '').split(',').filter((x) => ADDR.test(x)).slice(0, 20);
    if (g.length) v.trail = g;
    if (/^[0-9a-f]{8}$/.test(p.get('fp') || '')) v.fp = p.get('fp');
    return Object.keys(v).length ? v : null;
  }

  // Which capture a view belongs to, cheaply: the packet count, the first and last packet's time, how many sessions,
  // and the first and last session's ends and service. 8 hex digits (FNV-1a); it says nothing about the traffic itself.
  function fingerprint(c) {
    const f = c.flows || [], a = f[0] || {}, z = f[f.length - 1] || {};
    const s = [c.packets, (+c.t0).toFixed(6), (+c.t1).toFixed(6), f.length, a.c, a.s, a.svc || a.sp, z.c, z.s, z.svc || z.sp].join('|');
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h.toString(16).padStart(8, '0');
  }

  const api = { encode, decode, fingerprint };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowViewLink = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
