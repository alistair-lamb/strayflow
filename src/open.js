/* strayflow opener — works out what was dropped on it (by content, not by name) and reads it piece by piece:
 * captures, strayflow session files and Zeek logs, each gzipped or not. Runs in a Web Worker, or on the page if it must.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow */
(function (root) {
  'use strict';
  const need = (name, file) => root[name] || require(file);
  const { createParser } = need('StrayflowParser', './parser.js');
  const Session = need('StrayflowSession', './session.js');
  const Zeek = need('StrayflowZeek', './zeek.js');

  // The file read in 8 MB slices. Safari's File.stream() can fail on big files ("The I/O read operation failed"),
  // while slices read fine in every browser.
  const SLICE = 8 << 20;
  function slices(blob) {
    let at = 0;
    return new ReadableStream({
      async pull(c) {
        if (at >= blob.size) { c.close(); return; }
        const end = Math.min(at + SLICE, blob.size);
        c.enqueue(new Uint8Array(await blob.slice(at, end).arrayBuffer()));
        at = end;
      },
    });
  }

  // The file as a stream of pieces, unzipped if need be, with the first piece already read.
  async function start(blob) {
    const two = new Uint8Array(await blob.slice(0, 2).arrayBuffer());
    const zipped = two[0] === 0x1f && two[1] === 0x8b;
    const reader = (zipped ? slices(blob).pipeThrough(new DecompressionStream('gzip')) : slices(blob)).getReader();
    let first = new Uint8Array(0);
    while (first.length < 64) {
      const { value, done } = await reader.read();
      if (done) break;
      const j = new Uint8Array(first.length + value.length); j.set(first); j.set(value, first.length); first = j;
    }
    return { first, zipped, next: async () => { const { value, done } = await reader.read(); return done ? null : value; } };
  }
  function kindOf(u8) {
    const m = ((u8[0] << 24) | (u8[1] << 16) | (u8[2] << 8) | u8[3]) >>> 0;
    if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a].includes(m)) return 'capture';
    const t = new TextDecoder().decode(u8.subarray(0, 64));
    if (t.startsWith('{"strayflow":"session"') || t.startsWith('{"flowloom":"session"')) return 'session';   // flowloom was the old name
    if (t.startsWith('#separator') || t[0] === '{') return 'zeek';
    return null;
  }

  async function open(files, onProgress) {
    const all = [];
    for (const f of files) { const s = await start(f); all.push({ f, s, kind: kindOf(s.first) }); }
    const one = all.find((x) => x.kind === 'capture') || all.find((x) => x.kind === 'session');
    if (one && one.kind === 'capture') {
      const p = createParser({ size: one.s.zipped ? 0 : one.f.size, onProgress });
      for (let u8 = one.s.first; u8; u8 = await one.s.next()) p.push(u8);
      return Object.assign(p.finish(), { name: one.f.name });
    }
    if (one) {
      const parts = [];
      for (let u8 = one.s.first; u8; u8 = await one.s.next()) parts.push(u8);
      const whole = new Uint8Array(parts.reduce((n, x) => n + x.length, 0));
      parts.reduce((at, x) => { whole.set(x, at); return at + x.length; }, 0);
      const r = Session.read(whole);
      return Object.assign(r, { name: r.name || one.f.name });
    }
    const logs = all.filter((x) => x.kind === 'zeek');
    if (!logs.length) throw new Error('Not a capture, a strayflow session or a Zeek log');
    const z = Zeek.createReader();
    let n = 0;
    for (const { s } of logs) {
      const line = z.reader(), dec = new TextDecoder();
      let rest = '';
      for (let u8 = s.first; u8; u8 = await s.next()) {
        const t = (rest + dec.decode(u8, { stream: true })).split('\n');
        rest = t.pop();
        for (const l of t) line(l.endsWith('\r') ? l.slice(0, -1) : l);
        n += t.length;
        if (onProgress) onProgress(0, n);
      }
      line(rest);
    }
    const conn = logs.find((x) => /conn/.test(x.f.name)) || logs[0];
    return Object.assign(z.finish(), { name: conn.f.name + (logs.length > 1 ? ' and ' + (logs.length - 1) + ' more' : '') });
  }

  const api = { open };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayflowOpen = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
