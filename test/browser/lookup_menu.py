"""Look-up links in a real browser: the side panel, connection details and the right-click menu, and that a right-click
leaves left-clicks, panning and the pager alone. Not part of npm test: it needs Python, Playwright and Chrome.
  python3 -m http.server 8765 &      (in the folder holding the built page)
  python3 test/browser/lookup_menu.py http://localhost:8765/strayflow.html [crowded.pcap]
The host graph and pager checks run when the page has those features and a crowded capture is given
(tools/make_crowded_test.py makes one).
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import sys, time
from playwright.sync_api import sync_playwright

url = sys.argv[1]
crowded = sys.argv[2] if len(sys.argv) > 2 else None
failures = []
def check(ok, what):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok: failures.append(what)

def node(page, key, ev):
    return page.evaluate("([k, ev]) => { const n = Array.from(document.querySelectorAll('#sk g.nd')).find(n => n.__data__.key === k); if (!n) return false; const r = n.querySelector('rect').getBoundingClientRect();"
                         " n.dispatchEvent(new MouseEvent(ev, { bubbles: true, cancelable: true, button: ev === 'contextmenu' ? 2 : 0, clientX: r.x + 2, clientY: r.y + 2 })); return true; }", [key, ev])
menu_open = lambda page: page.evaluate("() => document.querySelector('#lookupMenu').classList.contains('on')")
panel = lambda page: page.evaluate("() => (document.querySelector('#detail h2') || {}).innerText || ''")

with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    ctx = b.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    errs = []
    page.on("pageerror", lambda e: errs.append(str(e)))
    page.goto(url)
    page.wait_for_function("document.querySelectorAll('#sk g.nd').length > 3", timeout=30000)
    time.sleep(1)

    # left-click a public destination: its panel has the look-ups
    node(page, '203.0.113.66', 'click'); time.sleep(0.4)
    links = page.evaluate("() => Array.from(document.querySelectorAll('#detail .lk a')).map(a => [a.textContent, a.href, a.target, a.rel, a.referrerPolicy])")
    check(panel(page) != '' and len(links) >= 4, 'left-click opens the panel with look-up links: ' + ', '.join(l[0] for l in links))
    check(all(l[2] == '_blank' and l[3] == 'noopener noreferrer' and l[4] == 'no-referrer' for l in links), 'every link opens a new tab with rel="noopener noreferrer"')
    check(any('virustotal.com/gui/ip-address/203.0.113.66' in l[1] for l in links), 'VirusTotal address link')
    before = panel(page)

    # right-click the same node: the menu, and nothing else changes
    node(page, '203.0.113.66', 'contextmenu'); time.sleep(0.3)
    items = page.evaluate("() => Array.from(document.querySelectorAll('#lookupMenu a')).map(a => a.textContent)")
    check(menu_open(page) and items[:4] == ['VirusTotal', 'AbuseIPDB', 'urlscan.io', 'Shodan'], 'right-click menu: ' + ', '.join(items))
    check(panel(page) == before, 'a right-click leaves the selection as it was')
    page.keyboard.press('Escape'); time.sleep(0.2)
    check(not menu_open(page), 'Esc closes the menu')
    check(panel(page) == before, 'and Esc only closed the menu')

    # a private source: no address look-ups
    node(page, '192.168.1.23', 'contextmenu'); time.sleep(0.3)
    txt = page.inner_text('#lookupMenu')
    check('private address' in txt and page.evaluate("() => document.querySelectorAll('#lookupMenu a').length") == 0, 'a private address gets no look-ups: ' + txt.replace('\n', ' / ')[:90])
    page.mouse.click(700, 500); time.sleep(0.2)
    check(not menu_open(page), 'a click elsewhere closes the menu')

    # a left-click right after a right-click works as always (from no filter: the first left-click put the host in it)
    page.click('#qclear'); time.sleep(0.5)
    node(page, '192.168.1.23', 'contextmenu'); time.sleep(0.2)
    node(page, '203.0.113.66', 'click'); time.sleep(0.4)
    check(panel(page) == before and not menu_open(page), 'left-click after a right-click selects as before')

    # a link opens a new tab, to the site, and doesn't say where the click came from
    reqs = []
    ctx.on('request', lambda r: reqs.append((r.url, r.headers.get('referer'))) if r.is_navigation_request() else None)
    with ctx.expect_page() as pop:
        page.click('#detail .lk a >> nth=0')
    pop.value.wait_for_load_state()
    nav = [r for r in reqs if 'virustotal' in r[0]]
    check(bool(nav) and nav[0][0] == 'https://www.virustotal.com/gui/ip-address/203.0.113.66', 'clicking a link opens a new tab at ' + (nav[0][0] if nav else '?'))
    check(bool(nav) and not nav[0][1], 'with no Referer header')
    pop.value.close()

    # connection details: both ends, the private one with no address look-ups
    page.evaluate("() => document.querySelector('[data-act=overview]') && document.querySelector('[data-act=overview]').click()"); time.sleep(0.3)
    page.evaluate("() => document.querySelector('#detail [data-conv]').click()"); time.sleep(0.4)
    heads = page.evaluate("() => Array.from(document.querySelectorAll('#detail h3')).map(h => h.textContent).filter(t => t.startsWith('Look up'))")
    check(heads == ['Look up · destination'], 'connection details: ' + ', '.join(heads) + ' (the source is private)')

    if crowded:
        page.set_input_files('#file', crowded)
        page.wait_for_function("document.querySelector('#sub').innerText.includes('crowded')", timeout=60000); time.sleep(1)
        pager = page.evaluate("() => !!document.querySelector('#pager') && !document.querySelector('#pager').hidden")
        if pager:
            p1 = page.inner_text('#pager b')
            node(page, page.evaluate("() => Array.from(document.querySelectorAll('#sk g.nd')).find(n => n.__data__.col === 'd').__data__.key"), 'contextmenu'); time.sleep(0.2)
            page.mouse.click(5, 300); time.sleep(0.2)
            page.click('#pnext'); time.sleep(0.6)
            check(page.inner_text('#pager b') != p1, 'the pager still turns after a right-click (' + p1 + ' -> ' + page.inner_text('#pager b') + ')')
            page.keyboard.press('ArrowLeft'); time.sleep(0.6)
            check(page.inner_text('#pager b') == p1, 'and the arrow keys too')
        if page.evaluate("() => !!document.querySelector('#hgv')"):
            page.fill('#q', 'ip:192.168.1.23'); page.keyboard.press('Enter'); page.evaluate("() => document.activeElement.blur()"); time.sleep(1)
            node(page, '192.168.1.23', 'click'); time.sleep(0.4)
            page.click('#detail [data-act=graph]'); time.sleep(0.8)
            hg = lambda: page.evaluate("() => Array.from(document.querySelectorAll('#hg g.hgn')).find(n => n.__data__.id === '203.0.113.66').querySelector('circle').getBoundingClientRect().toJSON()")
            r = hg()
            page.mouse.click(r['x'] + r['width'] / 2, r['y'] + r['height'] / 2, button='right'); time.sleep(0.3)
            check(menu_open(page) and 'VirusTotal' in page.inner_text('#lookupMenu'), 'right-click on a host-graph node opens the menu')
            check(panel(page) == '192.168.1.23', 'and leaves the graph selection alone')
            page.keyboard.press('Escape'); time.sleep(0.2)
            check(page.evaluate("() => !document.querySelector('#hgv').hidden"), 'Esc closed only the menu, not the graph')
            t0 = page.evaluate("() => document.querySelector('#hg > g').getAttribute('transform') || ''")
            page.mouse.move(150, 650); page.mouse.down(); page.mouse.move(260, 700, steps=6); page.mouse.up(); time.sleep(0.3)
            t1 = page.evaluate("() => document.querySelector('#hg > g').getAttribute('transform') || ''")
            check(t0 != t1, 'panning still works after a right-click (' + t1 + ')')
            r = hg()   # where the node is now, after the pan
            page.mouse.click(r['x'] + r['width'] / 2, r['y'] + r['height'] / 2); time.sleep(0.6)
            check(panel(page) == '203.0.113.66', 'left-click on a host-graph node still selects it')
            check(page.evaluate("() => Array.from(document.querySelectorAll('#detail h3')).some(h => h.textContent.startsWith('Look up'))"), 'the host graph\'s host panel has a Look up row')
    check(not errs, 'no page errors ' + str(errs))
    b.close()
print('\n' + ('all look-up checks passed' if not failures else str(len(failures)) + ' failed'))
sys.exit(1 if failures else 0)
