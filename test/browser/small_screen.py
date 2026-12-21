"""Small screens and the keyboard in a real browser: the link bar covers nothing, the filter bar keeps its room, the
timeline's side fits, and Space plays after a button was clicked.
  python3 test/browser/small_screen.py http://localhost:8765/strayflow.html
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import os, sys
from playwright.sync_api import sync_playwright
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import check, finish, settle, launch, new_page, ready  # noqa: E402

url = sys.argv[1].split('#')[0]
box = lambda page, sel: page.evaluate("(s) => { const r = document.querySelector(s).getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; }", sel)
meets = lambda a, b: min(a[2], b[2]) - max(a[0], b[0]) > 0.5 and min(a[3], b[3]) - max(a[1], b[1]) > 0.5
WAITING = url + '#q=dport%3A443&fp=00c0ffee'   # made on a capture that isn't open

with sync_playwright() as p:
    b = launch(p)
    errs = []
    for w, h in [(390, 844), (768, 1024), (1024, 768), (1440, 900)]:
        page = new_page(b, errs, viewport={'width': w, 'height': h}, has_touch=w < 800)
        page.goto(WAITING); ready(page)
        bar = box(page, '#linkbar')
        check(page.is_visible('#linkbar'), '%dx%d: the link bar shows' % (w, h))
        covered = [s for s in ['#open', '#q', '#metric', '#scale', '#exportBtn', '#sub'] if meets(bar, box(page, s))]
        check(not covered, '%dx%d: it covers nothing (%s)' % (w, h, ', '.join(covered) or 'none'))
        check(bar[2] <= w + 0.5 and bar[0] >= -0.5, '%dx%d: and fits the width' % (w, h))
        qw = box(page, '#q'); check(qw[2] - qw[0] >= 150, '%dx%d: the filter input is %d px wide' % (w, h, qw[2] - qw[0]))
        for s in ['#tz', '#play', '#winlbl', '#tl']:
            r = box(page, s); check(r[3] <= h + 0.5 and r[2] <= w + 0.5, '%dx%d: %s is on screen (bottom %d)' % (w, h, s, r[3]))
        page.close()

    # Space plays after a mouse click on a button, and doesn't press that button again
    page = new_page(b, errs); page.goto(url); ready(page)
    page.click('#tz'); settle(page, 0.3)
    zone = page.inner_text('#tz')
    page.keyboard.press(' '); settle(page, 0.5)
    check(page.inner_text('#tz') == zone, 'Space after clicking UTC/Local doesn\'t switch it back: ' + zone)
    check(page.inner_text('#play') != '▶', 'it plays')
    page.keyboard.press(' '); settle(page, 0.5)
    check(page.inner_text('#play') == '▶', 'and Space again stops')
    page.click('#tz'); settle(page, 0.3)
    # the keyboard still works a focused button
    page.focus('#tz'); z = page.inner_text('#tz'); page.keyboard.press('Enter'); settle(page, 0.3)
    check(page.inner_text('#tz') != z, 'Enter on a button reached by Tab still presses it')
    page.click('#tz'); settle(page, 0.3)

    # a dialog keeps the focus after a click, so Esc still closes it
    page.click('#exportBtn'); settle(page, 0.3); page.click('#exportPop [data-x=hunt]'); settle(page, 0.5)
    check(page.is_visible('#huntOv'), 'the hunt dialog opens')
    page.click('#huntOv [data-h=copy]'); settle(page, 0.3)
    check(page.evaluate("() => document.querySelector('#huntOv').contains(document.activeElement)"), 'clicking Copy in it keeps the focus in the dialog')
    page.keyboard.press('Escape'); settle(page, 0.3)
    check(not page.is_visible('#huntOv'), 'and Esc closes it')

    check(not errs, 'no page errors ' + '; '.join(errs))
    b.close()
finish()
