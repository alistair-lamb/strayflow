/* strayflow filter language — turns the filter bar's text into tests on sessions and conversations, and says what's
 * wrong with any term it can't use. Terms on the same field mean either (src:a src:b), different fields mean all of
 * them; ! or - in front hides what a term matches; free words match an address, name, service or HTTP host or path.
 * Numbers (bytes>1M, score>=40) and tags test whole conversations. The time term is checked here, but the viewer
 * applies it as the timeline's window.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const FE = root.StrayflowFilterEdit || require('./filteredit.js');
  const Triage = root.StrayflowTriage || require('./triage.js');

  // for the filter bar's suggestions and help
  const FIELDS = [
    ['src', 'source (client) IP, CIDR or glob'], ['dst', 'destination (server) IP or name'], ['ip', 'either side'],
    ['sport', 'source port'], ['dport', 'destination port, range or list'], ['port', 'either port'],
    ['svc', 'service, e.g. 443/tcp'], ['proto', 'tcp, udp, icmp…'], ['host', 'DNS name, SNI or HTTP Host'],
    ['sni', 'TLS server name'], ['ja4', 'TLS client fingerprint'], ['cert', 'certificate subject, issuer, name or SHA-256'], ['method', 'HTTP method'], ['uri', 'HTTP path'], ['ua', 'HTTP user agent'],
    ['bytes>', 'conversation bytes, e.g. bytes>1M'], ['sent>', 'bytes sent by source'], ['recv>', 'bytes received'],
    ['packets>', 'conversation packets'], ['sessions>', 'sessions in conversation'],
    ['score>', 'triage score, 0 to 100'], ['tag', 'triage tag, e.g. tag:periodic'], ['time', 'time window, e.g. time:03:04:01Z-03:09:01Z'],
  ];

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
  const unit = (n, u) => n * ({ k: 1e3, m: 1e6, g: 1e9 }[(u || '').toLowerCase()] || 1);

  // The time term on its own: the window it gives, held to the capture, or what's wrong with it. A window that misses
  // the capture altogether is an error, not an empty view; two time terms are an error too, and the last one is used.
  // ctx: { t0, t1, utc }.
  function timeWindow(q, ctx) {
    const terms = FE.terms(q).filter((t) => t.field === 'time');
    const errors = [];
    if (terms.some((t) => t.neg)) errors.push('A time window can\'t be negated');
    const shown = terms.filter((t) => !t.neg);
    if (!shown.length || !ctx || ctx.t0 == null) return { win: null, errors };
    if (shown.length > 1) errors.push('Only one time window: remove all but one time: term');
    const v = shown[shown.length - 1].vals[0];
    const w = FE.parseTime(v, ctx.t0, ctx.t1, ctx.utc);
    if (!w) { errors.push('Bad time “' + v + '”: write time:03:04:01Z-03:09:01Z'); return { win: null, errors }; }
    const a = Math.max(w[0], ctx.t0), b = Math.min(w[1], ctx.t1);
    if (w[1] < ctx.t0 || w[0] > ctx.t1 || (ctx.t1 > ctx.t0 && !(b > a))) {
      errors.push('Outside the capture, which is time:' + FE.formatTime([ctx.t0, ctx.t1], ctx.t0, ctx.t1, ctx.utc));
      return { win: null, errors };
    }
    return { win: b > a ? [a, b] : w, errors };
  }

  // ctx: { names: {ip: [names]}, triage: Map(convKey -> {score, tags}), t0, t1, utc }
  function compile(q, ctx) {
    ctx = ctx || {};
    const names = ctx.names || {};
    const triageOf = (c) => (ctx.triage && ctx.triage.get(c.key)) || { score: 0, tags: [] };
    const ipMatcher = (v) => FE.anyOf(v, (x) => FE.ipMatcher(x, names));
    const anyText = (v) => FE.anyOf(v, FE.textMatcher);
    const { textMatcher } = FE;
    const tagMatcher = (v) => {
      const id = v.toLowerCase();
      if (!Triage.POINTS[id]) return null;
      const want = id === 'periodic' ? ['periodic', 'jittered'] : [id];   // "periodic" covers both kinds
      return (c) => triageOf(c).tags.some((g) => want.includes(g.id));
    };

    const tokens = String(q || '').match(/(?:[^\s"]+|"[^"]*")+/g) || [];
    const flowGroups = new Map();   // field|neg -> [matchers]
    const convTests = [];
    const tagTests = [];            // repeated tag: terms mean either, like any other field
    const time = timeWindow(q, ctx);
    const errors = time.errors.slice();
    for (let tok of tokens) {
      let neg = false;
      if (tok[0] === '!' || (tok[0] === '-' && tok.length > 1 && !/^-\d/.test(tok))) { neg = true; tok = tok.slice(1); }
      tok = tok.replace(/"/g, '');
      if (!tok) continue;
      const num = tok.match(/^(bytes|sent|recv|received|packets|pkts|sessions|score)(>=|<=|>|<|=)(\d+(?:\.\d+)?)([kmg]?)b?$/i);
      if (num) {
        const key = { received: 'recv', pkts: 'packets' }[num[1].toLowerCase()] || num[1].toLowerCase();
        const val = unit(+num[3], num[4]);
        const get = { bytes: (c) => c.bc + c.bs, sent: (c) => c.bc, recv: (c) => c.bs, packets: (c) => c.pc + c.ps, score: (c) => triageOf(c).score, sessions: (c) => c.n }[key];
        const cmp = { '>': (a) => a > val, '<': (a) => a < val, '>=': (a) => a >= val, '<=': (a) => a <= val, '=': (a) => a === val }[num[2]];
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
      const kv = tok.match(/^([a-z][a-z0-9]*):(.+)$/i);
      let field, m;
      if (kv) {
        field = kv[1].toLowerCase();
        field = FE.ALIAS[field] || field;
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
          case 'host': { const t = anyText(v); if (!t) break; m = (f) => t(f.name) || t(f.sni) || (!!f.http && f.http.some((h) => t(h.host))) || (!!names[f.s] && names[f.s].some(t)); break; }
          case 'sni': { const t = textMatcher(v); m = (f) => t(f.sni); break; }
          case 'cert': { const t = textMatcher(v); m = (f) => !!f.cert && [f.cert.subject, f.cert.issuer, f.cert.sha256, f.cert.sha1, ...f.cert.names].some(t); break; }
          case 'ja4': { const t = v.includes('*') ? textMatcher(v) : ((lv) => (s) => !!s && s.startsWith(lv))(v.toLowerCase()); m = (f) => t(f.ja4); break; }
          case 'method': { const lv = v.toUpperCase(); m = (f) => !!f.http && f.http.some((h) => h.method === lv); break; }
          case 'uri': { const t = textMatcher(v); m = (f) => !!f.http && f.http.some((h) => t(h.uri)); break; }
          case 'ua': { const t = textMatcher(v); m = (f) => !!f.http && f.http.some((h) => t(h.ua)); break; }
          case 'time': continue;   // checked above, and applied as the timeline's window
          default: errors.push('Unknown field “' + field + '”'); continue;
        }
        if (!m) { errors.push('Bad value in “' + tok + '”'); continue; }
      } else {
        field = '*' + tok;  // free text: each word is its own AND group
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
      win: time.win,
      flow: (f) => groups.every((g) => {
        const hit = g.ms.some((mm) => mm(f));
        return g.neg ? !hit : hit;
      }),
      conv: (c) => convTests.every((t) => t(c)),
      empty: !groups.length && !convTests.length,
    };
  }

  const api = { compile, timeWindow, FIELDS, portMatcher };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowQuery = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
