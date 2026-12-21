// Time zones: a view link made in one zone opens on the same moment in every other, whether the page shows UTC or the
// local clock; a time term that names its zone means the same everywhere. Each reader runs as its own process with
// its own TZ, the way a colleague's browser would.
const assert = require('assert');
const { spawnSync } = require('child_process');
const F = require('../src/filteredit.js');
const L = require('../src/viewlink.js');

// the demo capture's first and last packet (2026-12-13 03:00:01 to 03:19:58 UTC), with a sub-second start like a real one
const t0 = Date.UTC(2026, 11, 13, 3, 0, 1) / 1000 + 0.123456, t1 = Date.UTC(2026, 11, 13, 3, 19, 58, 509) / 1000;
const W = [Date.UTC(2026, 11, 13, 3, 4, 1) / 1000, Date.UTC(2026, 11, 13, 3, 9, 1) / 1000];   // the window everyone should get

if (process.argv[2] === 'child') {
  const [, , , role, utcArg, arg] = process.argv;
  const utc = utcArg === 'utc';
  if (role === 'write') {   // what the page does: the term in this display's zone, and the link with the window in seconds
    const term = F.formatTime(W, t0, t1, utc);
    const link = L.encode({ query: 'dport:443 time:' + term, win: W.map((x) => x - t0), fp: '0a1b2c3d' });
    process.stdout.write(JSON.stringify({ term, link }));
  } else if (role === 'open') {   // what the page does with a link: rewrite the term in this reader's zone, then read it
    const v = L.decode('#' + arg);
    let q = v.query;
    if (v.win) q = F.setTime(q, F.formatTime([t0 + v.win[0], Math.min(t1, t0 + v.win[1])], t0, t1, utc));
    process.stdout.write(JSON.stringify({ q, win: F.parseTime(F.timeOf(q), t0, t1, utc) }));
  } else if (role === 'paste') {   // a term pasted into chat, read as it stands
    process.stdout.write(JSON.stringify({ win: F.parseTime(arg, t0, t1, utc) }));
  }
  process.exit(0);
}

const run = (tz, ...args) => {
  const r = spawnSync(process.execPath, [__filename, 'child', ...args], { env: { ...process.env, TZ: tz }, encoding: 'utf8' });
  assert.strictEqual(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
};
const ZONES = ['America/Los_Angeles', 'America/New_York', 'UTC', 'Europe/London', 'Asia/Kolkata', 'Asia/Kathmandu', 'Australia/Sydney', 'Pacific/Kiritimati'];
// this machine must really have the zones, or the test proves nothing
assert.notStrictEqual(run('Asia/Kolkata', 'write', 'local').term, run('UTC', 'write', 'local').term, 'zone data available');

let opened = 0;
for (const from of ['America/Los_Angeles', 'Asia/Kolkata']) {
  for (const fromDisplay of ['utc', 'local']) {
    const { term, link } = run(from, 'write', fromDisplay);
    if (fromDisplay === 'utc') assert.strictEqual(term, '03:04:01Z-03:09:01Z', 'UTC display: the same term everywhere');
    for (const to of ZONES) {
      for (const toDisplay of ['utc', 'local']) {
        const r = run(to, 'open', toDisplay, link);
        assert.deepStrictEqual(r.win, W, from + ' (' + fromDisplay + ') -> ' + to + ' (' + toDisplay + '): ' + r.q);
        if (toDisplay === 'utc') assert.strictEqual(r.q, 'dport:443 time:03:04:01Z-03:09:01Z', 'a UTC reader sees the UTC term');
        opened++;
      }
    }
  }
}
// a reader on a local display sees the window on their own clock, e.g. Kathmandu (+05:45) and Kiritimati (+14:00)
assert.strictEqual(run('Asia/Kathmandu', 'open', 'local', run('America/Los_Angeles', 'write', 'local').link).q, 'dport:443 time:08:49:01-08:54:01');
assert.strictEqual(run('Pacific/Kiritimati', 'open', 'local', run('America/Los_Angeles', 'write', 'utc').link).q, 'dport:443 time:17:04:01-17:09:01');

// pasted terms: one that names its zone means the same everywhere; a bare local one doesn't, which is why the page
// writes Z by default and links carry the window in seconds
for (const to of ZONES) {
  for (const disp of ['utc', 'local']) {
    for (const t of ['03:04:01Z-03:09:01Z', '19:04:01-08:00-19:09:01-08:00', '08:34:01+05:30-08:39:01+05:30', '2026-12-13T03:04:01Z-2026-12-13T03:09:01Z']) {
      assert.deepStrictEqual(run(to, 'paste', disp, t).win, W, t + ' read in ' + to + ' (' + disp + ')');
    }
  }
}
const bare = run('America/Los_Angeles', 'write', 'local').term;   // 19:04:01-19:09:01, Las Vegas time
assert.deepStrictEqual(run('America/Los_Angeles', 'paste', 'local', bare).win, W);
assert.notDeepStrictEqual(run('Europe/London', 'paste', 'local', bare).win, W, 'a bare local term is only right in its own zone');

console.log('all time zone tests passed (' + opened + ' links opened across ' + ZONES.length + ' zones)');
