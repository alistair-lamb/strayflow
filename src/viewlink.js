/* strayflow view links — puts the filter and display settings into a link, and reads them back.
 * Never anything from the capture itself. The time window travels as seconds from the start of the capture.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const CHOICES = { metric: ['bytes', 'sent', 'recv', 'packets', 'sessions'], scale: ['linear', 'sqrt', 'log'], colorBy: ['src', 'svc'] };

  function encode(v) {
    const p = new URLSearchParams();
    if (v.query) p.set('q', v.query);
    for (const k of Object.keys(CHOICES)) if (v[k]) p.set(k, v[k]);
    if (v.win) p.set('t', v.win.map((x) => +x.toFixed(3)).join('-'));
    if (v.hideGroup) p.set('nobroadcast', '1');
    if (v.hideList) p.set('nopopular', '1');
    return p.toString();
  }
  // Links come from other people, so nothing is taken on trust. Returns null if there is no view in it.
  function decode(hash) {
    const p = new URLSearchParams(String(hash || '').replace(/^#/, ''));
    const v = {};
    if (p.get('q')) v.query = p.get('q').slice(0, 2000);
    for (const [k, allowed] of Object.entries(CHOICES)) if (allowed.includes(p.get(k))) v[k] = p.get(k);
    const t = /^(\d{1,9}(?:\.\d{1,3})?)-(\d{1,9}(?:\.\d{1,3})?)$/.exec(p.get('t') || '');
    if (t && +t[2] > +t[1]) v.win = [+t[1], +t[2]];
    if (p.get('nobroadcast') === '1') v.hideGroup = true;
    if (p.get('nopopular') === '1') v.hideList = true;
    return Object.keys(v).length ? v : null;
  }

  const api = { encode, decode };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowViewLink = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
