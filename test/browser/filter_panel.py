"""The filter bar as the one place the filter lives, in a real browser: clicks on nodes edit it, Back undoes, Esc takes
the last click out, the panel buttons hide and clear, ribbons don't touch it, and the side panel follows it.
Not part of npm test: it needs Python, Playwright and Chrome.
  python3 -m http.server 8765 &      (in the folder holding the built page, with its demo capture)
  python3 test/browser/filter_panel.py http://localhost:8765/strayflow.html [crowded.pcap]
The pager check runs when a crowded capture is given (tools/make_crowded_test.py makes one).
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import sys, time
from playwright.sync_api import sync_playwright

url = sys.argv[1]
crowded = sys.argv[2] if len(sys.argv) > 2 else None
failures = []
def check(ok, what):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok: failures.append(what)

def node(page, key, shift=False, col=None):
    return page.evaluate("([k, shift, col]) => { const n = Array.from(document.querySelectorAll('#sk g.nd')).find(n => n.__data__.key === k && (!col || n.__data__.col === col)); if (!n) return false;"
                         " n.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, shiftKey: shift })); return true; }", [key, shift, col])
q = lambda page: page.input_value('#q')
panel = lambda page: page.evaluate("() => (document.querySelector('#detail h2') || {}).innerText || ''")
def settle(page): time.sleep(0.7)

with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    page = b.new_context(viewport={"width": 1440, "height": 900}).new_page()
    errs = []
    page.on("pageerror", lambda e: errs.append(str(e)))
    page.goto(url)
    page.wait_for_function("document.querySelectorAll('#sk g.nd').length > 3", timeout=30000)
    time.sleep(1)
    check(page.evaluate("() => document.querySelector('#qback').disabled"), 'Back starts disabled: nothing to undo')
    arp_all = page.evaluate("() => Array.from(document.querySelectorAll('#detail .row')).filter(r => r.innerText.startsWith('ARP:')).map(r => r.innerText.split('\\n')[0])")
    check(any('192.168.1.1 ' in a for a in arp_all), 'with no filter, the overview lists the ARP warning: ' + '; '.join(arp_all))

    # typed, then a click: only the clicked field changes
    page.fill('#q', 'dport:443'); page.press('#q', 'Enter'); settle(page); page.evaluate("() => document.activeElement.blur()")
    node(page, '192.168.1.195'); settle(page)
    check(q(page) == 'dport:443 src:192.168.1.195', 'a click on a source sets src: and keeps what was typed: ' + q(page))
    check(panel(page) == '192.168.1.195', 'and opens its panel')
    check(page.evaluate("() => Array.from(document.querySelectorAll('#sk g.nd')).filter(n => n.__data__.col === 's').map(n => n.__data__.key).join()") == '192.168.1.195', 'the Sankey follows the filter: one source')
    check(page.query_selector('#pfocus') is None and 'Only ' not in page.inner_text('#pager'), 'no "Only X" chip')
    btns = page.evaluate("() => Array.from(document.querySelectorAll('#detail .acts button')).map(b => b.textContent)")
    check('Show only this' not in btns and 'Hide this' in btns and 'Clear filter' in btns, 'panel buttons: ' + ', '.join(btns))

    # the side panel follows the filter: no ARP on another host
    page.click('#detail [data-act=overview]'); settle(page)
    rows = page.evaluate("() => Array.from(document.querySelectorAll('#detail .row')).map(r => r.innerText.split('\\n')[0])")
    check(not any(r.startswith('ARP:') for r in rows), 'overview with the filter: no ARP warning about another host')
    check(all('192.168.1.195' in r for r in rows), 'every conversation listed is from 192.168.1.195 (' + str(len(rows)) + ')')
    note = page.evaluate("() => Array.from(document.querySelectorAll('#detail p.note')).map(p => p.innerText).find(t => t.includes('ARP')) || ''")
    check('outside this filter' in note and 'ip:' in note, 'and it says why: ' + note)
    page.fill('#q', 'ip:192.168.1.1'); page.press('#q', 'Enter'); settle(page); page.evaluate("() => document.activeElement.blur()")
    rows = page.evaluate("() => Array.from(document.querySelectorAll('#detail .row')).map(r => r.innerText.split('\\n')[0])")
    check(any(r.startswith('ARP: 192.168.1.1 ') for r in rows), 'filtered to 192.168.1.1, its ARP warning shows')
    # replace a range typed by hand, pick several with Shift held, toggle off
    page.fill('#q', 'dport:443 src:192.168.1.0/24'); page.press('#q', 'Enter'); settle(page); page.evaluate("() => document.activeElement.blur()")
    srcs = page.evaluate("() => Array.from(document.querySelectorAll('#sk g.nd')).map(n => n.__data__).filter(d => d.col === 's' && !d.other).map(d => d.key)")
    check(len(srcs) >= 3, 'a typed range shows several sources: ' + ', '.join(srcs))
    a, bb = srcs[0], srcs[1]
    node(page, a); settle(page)
    check(q(page) == 'dport:443 src:' + a, 'a click replaces the range with that source: ' + q(page))
    page.fill('#q', 'dport:443'); page.press('#q', 'Enter'); settle(page); page.evaluate("() => document.activeElement.blur()")
    page.keyboard.down('Shift')
    node(page, a, shift=True); node(page, bb, shift=True); time.sleep(0.3)
    picked = page.evaluate("() => Array.from(document.querySelectorAll('#sk g.nd.picked')).map(n => n.__data__.key)")
    check(q(page) == 'dport:443 src:' + a + ',' + bb and sorted(picked) == sorted([a, bb]), 'with Shift held, both are picked and in the bar: ' + q(page))
    check(page.evaluate("() => Array.from(document.querySelectorAll('#sk g.nd')).filter(n => n.__data__.col === 's').length") > 2, 'and the other sources are still there to pick')
    page.keyboard.up('Shift'); settle(page)
    shown = set(page.evaluate("() => Array.from(document.querySelectorAll('#sk g.nd')).map(n => n.__data__).filter(d => d.col === 's').map(d => d.key)"))
    check(shown == {a, bb}, 'letting go of Shift applies them: only those two sources show')
    page.keyboard.down('Shift'); node(page, bb, shift=True); page.keyboard.up('Shift'); settle(page)
    check(q(page) == 'dport:443 src:' + a, 'shift-clicking one again takes just that one off: ' + q(page))
    node(page, a); settle(page)
    check(q(page) == 'dport:443', 'clicking the same node again removes it: ' + q(page))

    # service and destination nodes
    node(page, '443/tcp', col='v'); settle(page)
    check(q(page) == 'dport:443 svc:443/tcp', 'a service node sets svc: ' + q(page))
    dst = page.evaluate("() => Array.from(document.querySelectorAll('#sk g.nd')).map(n => n.__data__).find(d => d.col === 'd' && !d.other).key")
    node(page, dst, col='d'); settle(page)
    check(q(page) == 'dport:443 svc:443/tcp dst:' + dst, 'a destination node sets dst: ' + q(page))

    # Esc takes the last click back out; Back and Alt+← step back through every change
    page.keyboard.press('Escape'); settle(page)
    check(q(page) == 'dport:443 svc:443/tcp', 'Esc removes what the last click added: ' + q(page))
    page.click('#qback'); settle(page)
    check(q(page) == 'dport:443 svc:443/tcp dst:' + dst, 'Back undoes the Esc: ' + q(page))
    page.evaluate("() => document.activeElement.blur()")
    page.keyboard.press('Alt+ArrowLeft'); settle(page)
    check(q(page) == 'dport:443 svc:443/tcp', 'Alt+← steps back again: ' + q(page))
    check(page.url.split('#')[0] == url.split('#')[0], 'and the browser stayed on the page')
    page.keyboard.press('Alt+ArrowLeft'); settle(page)
    check(q(page) == 'dport:443', 'and again: ' + q(page))

    # Hide this and Clear filter
    node(page, dst, col='d'); settle(page)
    page.click('#detail .acts [data-act=hide]'); settle(page)
    check(q(page) == 'dport:443 !dst:' + dst, 'Hide this writes a negation in the bar: ' + q(page))
    check(not page.evaluate("(k) => Array.from(document.querySelectorAll('#sk g.nd')).some(n => n.__data__.key === k)", dst), 'and that destination is gone from the Sankey')
    page.click('#qback'); settle(page)
    node(page, a); settle(page)
    page.click('#detail .acts [data-act=clear-part]'); settle(page)
    check(q(page) == 'dport:443 dst:' + dst, 'Clear filter takes out only that node\'s part: ' + q(page))

    # a ribbon only opens the details
    before = q(page)
    page.evaluate("() => { const l = document.querySelector('#sk path.lnk'); l.dispatchEvent(new MouseEvent('click', { bubbles: true })); }"); settle(page)
    check(q(page) == before and page.query_selector('#detail .back') is not None, 'a ribbon click opens its details and leaves the filter alone')
    page.click('#qclear'); settle(page)
    check(q(page) == '', 'the ✕ in the bar still clears everything')

    if crowded:
        page.set_input_files('#file', crowded)
        page.wait_for_function("document.querySelector('#pager') && !document.querySelector('#pager').hidden", timeout=60000); time.sleep(1)
        page.click('#pnext'); page.click('#pnext'); settle(page)
        at = page.inner_text('#pager b')
        src = page.evaluate("() => Array.from(document.querySelectorAll('#sk g.nd')).map(n => n.__data__).find(d => d.col === 's' && !d.other).key")
        node(page, src); settle(page)
        pg = page.inner_text('#pager b') if page.is_visible('#pager') else 'one screen'
        check(at.startswith('Page 3') and (pg.startswith('Page 1 ') or pg == 'one screen'), 'a click on page 3 goes back to page 1: ' + at + ' -> ' + pg)
        check(q(page) == 'src:' + src, 'on the crowded capture too: ' + q(page))

    check(not errs, 'no page errors ' + '; '.join(errs))
    b.close()
print('\n' + (str(len(failures)) + ' FAILED' if failures else 'all passed'))
sys.exit(1 if failures else 0)
