/* strayflow exclusion list — hides traffic to sites you already know about, without hiding anything suspicious.
 * Runs in the browser and under Node.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const { inDomains, KNOWN } = root.StrayflowTriage || require('./triage.js');

  const toInt = (ip) => ip.split('.').reduce((a, o) => a * 256 + +o, 0);
  const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  const IPV6 = /^(?=.*:.*:)[\da-f:.]+$/i;
  const DOMAIN = /^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z0-9-]{2,}$/;

  // One entry per line: a domain (its subdomains match too), an IPv4 address or range (10.0.0.0/8), or an IPv6
  // address. "#" starts a comment. "!" in front means never hide, and wins over everything else.
  function parseList(text) {
    const list = { domains: new Set(), ips: new Set(), ranges: [], keep: new Set(), size: 0, skipped: 0 };
    for (const raw of text.split(/\r?\n/)) {
      let v = raw.replace(/#.*/, '').trim().toLowerCase();
      if (!v) continue;
      const keep = v[0] === '!';
      v = v.slice(keep ? 1 : 0).replace(/^\*?\./, '').replace(/\.$/, '');
      const cidr = v.match(/^([\d.]+)\/(\d{1,2})$/);
      if (cidr && IPV4.test(cidr[1]) && +cidr[2] <= 32 && !keep) {
        const span = Math.pow(2, 32 - cidr[2]);
        const lo = Math.floor(toInt(cidr[1]) / span) * span;
        list.ranges.push([lo, lo + span]);
      } else if (IPV4.test(v) || IPV6.test(v)) (keep ? list.keep : list.ips).add(v);
      else if (DOMAIN.test(v)) (keep ? list.keep : list.domains).add(v);
      else { list.skipped++; continue; }
      list.size++;
    }
    return list;
  }

  function ipListed(ip, list) {
    if (list.ips.has(ip)) return true;
    if (!list.ranges.length || !IPV4.test(ip)) return false;
    const n = toInt(ip);
    return list.ranges.some(([lo, hi]) => n >= lo && n < hi);
  }

  // Why a conversation may be hidden: 'ip', 'dns' (every name of the address is listed and one came from DNS),
  // 'claimed' (the names only came from the client's own SNI or Host header, which it can fake), 'owner' (no name,
  // but the network belongs to a company that doesn't rent it out), or null. ctx.owners is that list of networks.
  function match(c, lists, ctx) {
    const names = ctx.names[c.s] || [];
    if (lists.some((l) => l.keep.size && (l.keep.has(c.s) || names.some((n) => inDomains(n, l.keep))))) return null;
    if (lists.some((l) => ipListed(c.s, l) || ipListed(c.c, l))) return 'ip';
    if (!names.length) return ctx.owners && ipListed(c.s, ctx.owners) ? 'owner' : null;
    if (!names.every((n) => lists.some((l) => inDomains(n, l.domains)))) return null;
    return ctx.resolved.has(c.s) ? 'dns' : 'claimed';
  }

  // Suspicious traffic is never hidden: not when it scores high, and not on weak evidence once it reaches medium.
  // A listed site that only picks up a low-scoring tag (an app polling every 30 s, say) is the noise the list is for,
  // even when its name came from SNI alone, as it does behind DNS over HTTPS.
  // A well-known site with a self-signed certificate may be someone in the middle, so that always shows too,
  // and so does anything on a threat list.
  function shouldHide(c, verdict, lists, ctx) {
    if (verdict.level === 'high' || verdict.tags.some((t) => t.id === 'self-signed' || t.id in KNOWN)) return false;
    const why = match(c, lists, ctx);
    return !!why && !((why === 'claimed' || why === 'owner') && verdict.level !== 'low');
  }

  const api = { parseList, match, shouldHide };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowExclude = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
