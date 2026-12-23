"""Time zones in real browsers: each browser here is set to a different zone, as a colleague's would be. A link made in
Las Vegas opens on the same window everywhere; UTC is the default display; the UTC/Local button rewrites the time term
without moving the window, and is remembered. Not part of npm test: it needs Python, Playwright and Chrome.
  python3 -m http.server 8765 &      (in the folder holding the built page, with its demo capture)
  python3 test/browser/time_zones.py http://localhost:8765/strayflow.html
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import os, sys, re, time
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
from playwright.sync_api import sync_playwright
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import check, finish, settle, launch, q, typed  # noqa: E402

url = sys.argv[1].split('#')[0]
origin = re.match(r'https?://[^/]+', url).group(0)
term = lambda page: (re.search(r'time:(\S+)', q(page)) or [None, None])[1]
brush = lambda page: page.evaluate("() => { const s = document.querySelector('#tl .selection'); return s && getComputedStyle(s).display !== 'none' ? [Math.round(+s.getAttribute('x') * 10) / 10, Math.round(+s.getAttribute('width') * 10) / 10] : null; }")
showing = lambda page: re.search(r'Showing ([\d,]+)', page.inner_text('#sub')).group(1)
def clock(utc_hms, zone):   # a UTC clock time on the demo's day, as that zone's clock shows it
    d = datetime(2026, 12, 13, *map(int, utc_hms.split(':')), tzinfo=timezone.utc).astimezone(ZoneInfo(zone))
    return d.strftime('%H:%M:%S')

with sync_playwright() as p:
    b = launch(p)
    errs = []
    def browser_in(zone):
        ctx = b.new_context(viewport={"width": 1440, "height": 900}, timezone_id=zone)
        ctx.grant_permissions(['clipboard-read', 'clipboard-write'], origin=origin)
        page = ctx.new_page(); page.on("pageerror", lambda e: errs.append(zone + ': ' + str(e)))
        return ctx, page
    def ready(page, link=None):
        page.goto(link or url); page.wait_for_function("document.querySelectorAll('#sk g.nd').length > 3", timeout=30000); settle(page, 1.2)

    # ---- Las Vegas: UTC by default, the window in UTC, then switched to local
    ctx, lv = browser_in('America/Los_Angeles')
    ready(lv)
    check(lv.inner_text('#tz') == 'UTC' and 'from 2026-12-13 03:00:00 UTC' in lv.inner_text('#sub'), 'UTC is the default: the capture starts 2026-12-13 03:00:00 UTC')
    ticks = lv.evaluate("() => Array.from(document.querySelectorAll('#tl .ax .tick text')).map(t => t.textContent)")
    check(ticks and ticks[0].startswith('03:'), 'and the timeline\'s axis is in UTC: ' + ', '.join(ticks[:3]))
    tl = lv.locator('#tl').bounding_box(); y = tl['y'] + tl['height'] / 2
    lv.mouse.move(tl['x'] + 52 + (tl['width'] - 68) * 0.2, y); lv.mouse.down(); lv.mouse.move(tl['x'] + 52 + (tl['width'] - 68) * 0.45, y, steps=8); lv.mouse.up(); settle(lv, 0.9)
    utc_term, px, n = term(lv), brush(lv), showing(lv)
    check(bool(re.fullmatch(r'(\d\d:\d\d:\d\d)Z-(\d\d:\d\d:\d\d)Z', utc_term or '')), 'a drag writes a UTC term: time:' + str(utc_term))
    ua, uz = re.findall(r'\d\d:\d\d:\d\d', utc_term)
    lv.click('#tz'); settle(lv)
    want = clock(ua, 'America/Los_Angeles') + '-' + clock(uz, 'America/Los_Angeles')
    check(lv.inner_text('#tz') == 'Local' and term(lv) == want, 'Local rewrites the term on the Las Vegas clock: time:' + str(term(lv)))
    check(brush(lv) == px and showing(lv) == n, 'without moving the window: same brush, same %s conversations' % n)
    check('2026-12-12 19:00:00 local time' in lv.inner_text('#sub'), 'and the capture now starts 2026-12-12 19:00:00 local time')
    lv.click('#qlink'); settle(lv, 0.4)
    link = lv.evaluate("() => navigator.clipboard.readText()")
    check('t=' in link.split('#')[1], 'the link carries the window as seconds from the start')
    lv.reload(); lv.wait_for_function("document.querySelectorAll('#sk g.nd').length > 3"); settle(lv, 1.2)
    check(lv.inner_text('#tz') == 'Local', 'Local is remembered in this browser')
    lv.click('#tz'); settle(lv)
    # a window that misses the capture, or two windows: the bar says so, and the view doesn't go empty
    typed(lv, ''); full = showing(lv)
    bad = lambda page: page.evaluate("() => [document.querySelector('#qbox').classList.contains('bad'), document.querySelector('#qbox').title]")
    typed(lv, 'time:10:00Z-10:05Z')
    flag = bad(lv)
    check(flag[0] and flag[1].startswith('Outside the capture, which is time:03:00:00Z-'), 'a window outside the capture turns the bar red: ' + flag[1])
    check(brush(lv) is None and showing(lv) == full, 'and is left out: no window, all %s conversations' % full)
    typed(lv, 'time:03:01Z-03:02Z time:03:05Z-03:06Z')
    flag = bad(lv)
    check(flag[0] and 'Only one time window' in flag[1] and brush(lv) is not None, 'two windows turn it red too, and the last one is used: ' + flag[1])
    typed(lv, '')
    check(not bad(lv)[0], 'and it clears')
    ctx.close()

    # ---- the same link, opened by colleagues in other zones: the same window for all of them
    for zone in ['America/New_York', 'Europe/London', 'Asia/Kolkata', 'Asia/Kathmandu', 'Australia/Sydney']:
        ctx, pg = browser_in(zone)
        ready(pg, link)
        check(term(pg) == utc_term and brush(pg) == px and showing(pg) == n,
              '%s, UTC display: time:%s, the same brush and %s conversations' % (zone, term(pg), showing(pg)))
        pg.click('#tz'); settle(pg)
        want = clock(ua, zone) + '-' + clock(uz, zone)
        check(term(pg) == want and brush(pg) == px, '%s, Local: time:%s on their own clock, same window' % (zone, term(pg)))
        # a term pasted from a colleague, naming its zone, lands on the same window too
        pg.fill('#q', 'time:' + clock(ua, 'America/Los_Angeles') + '-' + clock(uz, 'America/Los_Angeles') + '-08:00'); pg.press('#q', 'Enter'); pg.evaluate("() => document.activeElement.blur()"); settle(pg)
        check(brush(pg) == px and showing(pg) == n, '%s: a pasted Las Vegas term with -08:00 gives the same window' % zone)
        ctx.close()

    check(not errs, 'no page errors ' + '; '.join(errs))
    b.close()
finish()
