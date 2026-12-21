"""The view's state in a real browser: clicking a band, the time window in the filter bar, links to a view, and the
side panel keeping up with every change. Not part of npm test: it needs Python, Playwright and Chrome.
  python3 -m http.server 8765 &      (in the folder holding the built page, with its demo capture)
  python3 test/browser/view_state.py http://localhost:8765/strayflow.html crowded.pcap
The crowded capture comes from tools/make_crowded_test.py; the link checks need it as a second capture.
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import sys, re, time
from playwright.sync_api import sync_playwright

url = sys.argv[1].split('#')[0]
crowded = sys.argv[2] if len(sys.argv) > 2 else None
failures = []
def check(ok, what):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok: failures.append(what)
def settle(page, s=0.7): time.sleep(s)
q = lambda page: page.input_value('#q')
def typed(page, text):
    page.fill('#q', text); page.press('#q', 'Enter'); page.evaluate("() => document.activeElement.blur()"); settle(page)

# what the panel shows, against what the view is
PANEL = """() => {
  const h2 = (document.querySelector('#detail h2') || {}).innerText || '', kick = (document.querySelector('#detail .kicker') || {}).innerText || '';
  const stat = Array.from(document.querySelectorAll('#detail .stat')).find((s) => s.innerText.startsWith('Conversations'));
  const showing = (document.querySelector('#sub').innerText.match(/Showing ([\\d,]+)/) || [])[1];
  const rows = Array.from(document.querySelectorAll('#detail .row[data-conv]')).map((r) => r.dataset.conv);
  const keys = new Set(Array.from(document.querySelectorAll('#sk g.nd')).map((n) => n.__data__.key));
  return { q: document.querySelector('#q').value, h2, kick, stat: stat ? stat.querySelector('b').innerText : null, showing, rows, inChart: keys.has(h2), win: document.querySelector('#winlbl').innerText.replace(/\\s+/g, ' ') };
}"""
def panel_ok(page, what):
    p = page.evaluate(PANEL)
    if p['h2'] in ('Capture overview', 'Time window'):
        want = ('Filtered: ' + p['q']) if p['q'] else 'All traffic'
        ok = p['kick'].startswith(want) and p['stat'] == p['showing']
        ok = ok and (p['h2'] == 'Time window') == ('window' in p['win'])
        check(ok, what + ': overview matches (' + (p['q'] or 'no filter') + ', ' + str(p['stat']) + ' of ' + str(p['showing']) + ')')
    else:   # a host's panel: it must be in the view, and every conversation listed must involve it
        ok = p['inChart'] and all(p['h2'] in r for r in p['rows'])
        check(ok, what + ': ' + p['h2'] + "'s panel, in the view, " + str(len(p['rows'])) + ' conversations')
    return p

def node_xy(page, key, col='s'):
    return page.evaluate("([k, c]) => { const n = Array.from(document.querySelectorAll('#sk g.nd')).find(n => n.__data__.key === k && n.__data__.col === c); if (!n) return null; const b = n.querySelector('rect').getBoundingClientRect(); return [b.x + b.width / 2, b.y + Math.min(b.height / 2, 6)]; }", [key, col])
def click_node(page, key, col='s'):
    page.mouse.click(*node_xy(page, key, col)); settle(page)
def brush_px(page):
    return page.evaluate("() => { const s = document.querySelector('#tl .selection'); return s && getComputedStyle(s).display !== 'none' ? [+s.getAttribute('x'), +s.getAttribute('width')] : null; }")
def tl_drag(page, a, b):
    tl = page.locator('#tl').bounding_box(); y = tl['y'] + tl['height'] / 2
    page.mouse.move(tl['x'] + 52 + (tl['width'] - 68) * a, y); page.mouse.down()
    page.mouse.move(tl['x'] + 52 + (tl['width'] - 68) * b, y, steps=8); page.mouse.up(); settle(page, 0.9)

with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    ctx = b.new_context(viewport={"width": 1440, "height": 900})
    ctx.grant_permissions(['clipboard-read', 'clipboard-write'], origin=re.match(r'https?://[^/]+', url).group(0))
    page = ctx.new_page()
    errs = []
    page.on("pageerror", lambda e: errs.append(str(e)))
    page.goto(url)
    page.wait_for_function("document.querySelectorAll('#sk g.nd').length > 3", timeout=30000); settle(page, 1.2)

    # ---- 1. a click anywhere on a band selects it: the middle of a wide one, near a thin one; never the filter
    bands = page.evaluate("""() => Array.from(document.querySelectorAll('#sk path.lnk')).map((l) => { const L = l.getTotalLength(), m = l.getScreenCTM(), pt = l.getPointAtLength(L / 2);
      return { key: l.__data__.path.key, w: +l.getAttribute('stroke-width'), x: pt.x * m.a + m.e, y: pt.y * m.d + m.f }; }).sort((a, b) => b.w - a.w)""")
    wide = bands[0]
    page.mouse.click(wide['x'], wide['y']); settle(page)
    s = page.evaluate("() => ({ h2: (document.querySelector('#detail h2') || {}).innerText, hot: Array.from(document.querySelectorAll('#sk path.lnk.hot')).map((l) => l.__data__.path.key), focus: document.querySelector('#sk').classList.contains('focus') })")
    src, svc, dst = [x.split(':', 1)[1] for x in wide['key'].split('>')]
    check(src in s['h2'] and s['focus'] and set(s['hot']) == {wide['key']}, 'a click in the middle of the widest band (%.0f px) selects it: %s' % (wide['w'], s['h2']))
    check(q(page) == '', 'and leaves the filter alone')
    page.mouse.click(wide['x'], wide['y'] + wide['w'] / 2 - 2); settle(page)
    check(page.evaluate("() => (document.querySelector('#detail h2') || {}).innerText").startswith(src), 'its edge works too')
    # a thin band: a few pixels off it, where nothing else is drawn, still hits it
    thin = page.evaluate("""() => { const all = Array.from(document.querySelectorAll('#sk path.lnk')); for (const l of all.filter((l) => +l.getAttribute('stroke-width') < 3)) {
        const L = l.getTotalLength(), m = l.getScreenCTM();
        for (const f of [0.5, 0.4, 0.6, 0.3, 0.7]) { const pt = l.getPointAtLength(L * f), x = pt.x * m.a + m.e, y = pt.y * m.d + m.f;
          for (const dy of [3.5, -3.5]) { const e = document.elementFromPoint(x, y + dy); if (e && e.classList.contains('hit') && e.__data__.path.key === l.__data__.path.key) return { key: l.__data__.path.key, x, y: y + dy, w: +l.getAttribute('stroke-width') }; } } } return null; }""")
    if thin:
        page.mouse.click(thin['x'], thin['y']); settle(page)
        h2 = page.evaluate("() => (document.querySelector('#detail h2') || {}).innerText")
        check(thin['key'].split('>')[0][2:] in h2, 'a click 3.5 px off a %.1f px band still selects it: %s' % (thin['w'], h2))
    else: check(False, 'found a thin band with clear space beside it')
    box = page.locator('#sk').bounding_box()
    empty = page.evaluate("([x0, y0, w, h]) => { for (let y = y0 + 20; y < y0 + h - 20; y += 9) for (let x = x0 + w * 0.3; x < x0 + w * 0.7; x += 9) { const e = document.elementFromPoint(x, y); if (e && e.id === 'sk') return [x, y]; } return null; }", [box['x'], box['y'], box['width'], box['height']])
    page.mouse.click(*empty); settle(page)
    s = page.evaluate("() => ({ h2: document.querySelector('#detail h2').innerText, focus: document.querySelector('#sk').classList.contains('focus') })")
    check(s['h2'] == 'Capture overview' and not s['focus'], 'a click on empty chart clears the selection')
    page.mouse.click(wide['x'], wide['y']); settle(page); page.keyboard.press('Escape'); settle(page)
    page.mouse.move(*empty); settle(page, 0.3)   # off the band, so its hover highlight goes too
    s = page.evaluate("() => ({ h2: document.querySelector('#detail h2').innerText, focus: document.querySelector('#sk').classList.contains('focus') })")
    check(s['h2'] == 'Capture overview' and not s['focus'] and q(page) == '', 'Esc clears it too, and nothing else')

    # ---- 2. the time window is in the filter bar
    tl_drag(page, 0.2, 0.45)
    tok = re.search(r'time:(\S+)', q(page))
    lbl = page.inner_text('#winlbl').split('\n')[0].replace(' ', '')
    check(bool(tok) and re.fullmatch(r'\d\d:\d\d:\d\dZ-\d\d:\d\d:\d\dZ', tok.group(1)) and tok.group(1).replace('Z', '').replace('-', '→') == lbl, 'dragging writes the window into the bar, in UTC: ' + q(page) + ' (timeline says ' + lbl + ')')
    px1 = brush_px(page)
    typed(page, 'dport:443 ' + q(page))
    check(q(page).startswith('dport:443 time:'), 'it lives alongside the rest of the filter: ' + q(page))
    a, z = tok.group(1).split('-')
    later = lambda t, s: time.strftime('%H:%M:%S', time.gmtime((int(t[:2]) * 3600 + int(t[3:5]) * 60 + int(t[6:8]) + s) % 86400)) + t[8:]
    edited = 'dport:443 time:' + later(a, 60) + '-' + later(z, 120)
    typed(page, edited)
    px2 = brush_px(page)
    check(px2 and px1 and px2[0] > px1[0] and px2[1] > px1[1] - 1, 'editing the term moves the timeline: %s -> %s' % (px1, px2))
    check(page.inner_text('#winlbl').split('\n')[0].replace(' ', '') == (later(a, 60) + '→' + later(z, 120)).replace('Z', ''), 'and its label: ' + page.inner_text('#winlbl').split('\n')[0])
    page.click('#qback'); settle(page)
    check(q(page) == 'dport:443 time:' + tok.group(1) and brush_px(page) == px1, 'Back puts the old window back, timeline too')
    page.dblclick('#tl'); settle(page, 0.9)
    check(q(page) == 'dport:443' and brush_px(page) is None, 'double-clicking the timeline takes the term out: ' + q(page))
    page.click('#qback'); settle(page)
    check('time:' in q(page) and brush_px(page) is not None, 'and Back brings it back')
    typed(page, 'dport:443')
    check(brush_px(page) is None and 'Whole capture' in page.inner_text('#winlbl'), 'deleting the term clears the timeline')
    typed(page, 'time:25:00-26:00')
    check(page.evaluate("() => document.querySelector('#qbox').classList.contains('bad')"), 'a term that isn\'t a time is flagged')
    typed(page, '')

    # ---- 4. the panel keeps up with every change (the bug: clearing a click left the old panel up)
    page.click('#qclear'); settle(page)
    panel_ok(page, 'start')
    click_node(page, '192.168.1.195'); p1 = panel_ok(page, 'click a source')
    click_node(page, '192.168.1.195'); p2 = panel_ok(page, 'click it again')
    check(p2['h2'] == 'Capture overview' and p2['stat'] == p2['showing'] != p1['showing'], 'clearing it goes back to the overview of everything (%s conversations)' % p2['stat'])
    typed(page, 'dport:443'); panel_ok(page, 'type a filter')
    click_node(page, '192.168.1.42'); panel_ok(page, 'click a source with it')
    page.click('#qback'); settle(page); panel_ok(page, 'Back')
    click_node(page, '192.168.1.42'); page.keyboard.press('Escape'); settle(page); panel_ok(page, 'Esc')
    tl_drag(page, 0.1, 0.3); panel_ok(page, 'drag a window')
    page.dblclick('#tl'); settle(page, 0.9); panel_ok(page, 'clear the window')
    click_node(page, '192.168.1.42'); tl_drag(page, 0.5, 0.7); panel_ok(page, 'a window with a host\'s panel open')
    page.click('#qclear'); settle(page); panel_ok(page, 'the ✕')

    # ---- 3. links: copy, the address bar, back and forward, and opening one
    typed(page, 'dport:443 src:192.168.1.42')
    tl_drag(page, 0.2, 0.6)
    page.click('#metric [data-v=packets]'); page.click('#scale [data-v=log]'); settle(page)
    page.click('#qlink'); settle(page, 0.4)
    link = page.evaluate("() => navigator.clipboard.readText()")
    check(link.split('#')[0] == url and '#' in link, 'Copy link by the filter bar gives this page with the view after #')
    frag = link.split('#', 1)[1]
    check(page.evaluate("() => location.hash") == '#' + frag, 'the address bar holds the same view')
    from urllib.parse import parse_qs
    f = parse_qs(frag)
    check(f.get('q', [''])[0] == q(page) and f.get('metric') == ['packets'] and f.get('scale') == ['log'] and re.fullmatch(r'[0-9a-f]{8}', f.get('fp', [''])[0] or ''), 'it holds the filter with its time, the settings and a fingerprint: ' + ', '.join(sorted(f)))
    check(set(f) <= {'q', 't', 'metric', 'scale', 'colorBy', 'nobroadcast', 'nopopular', 'page', 'graph', 'fp'} and len(frag) < 400, 'and nothing else: the window as seconds from the start (t), no packets, no names, %d characters' % len(frag))
    page.click('#exportBtn'); page.click('#exportPop [data-x=link]'); settle(page, 0.4)
    check(page.evaluate("() => navigator.clipboard.readText()") == link, 'Export → Copy link gives the same')
    page.go_back(); settle(page)
    check(page.evaluate("() => document.querySelector('#metric [aria-pressed=true]').dataset.v") == 'packets' and page.evaluate("() => document.querySelector('#scale [aria-pressed=true]').dataset.v") == 'sqrt', 'the browser\'s Back steps back through the view (Log undone)')
    page.go_forward(); settle(page)
    check(page.evaluate("() => document.querySelector('#scale [aria-pressed=true]').dataset.v") == 'log', 'and Forward redoes it')
    # the same link in a fresh tab, on the capture it was made from (the demo)
    p2 = ctx.new_page(); p2.on("pageerror", lambda e: errs.append(str(e)))
    p2.goto(link); p2.wait_for_function("document.querySelectorAll('#sk g.nd').length > 0", timeout=30000); settle(p2, 1.2)
    check(q(p2) == q(page) and p2.inner_text('#winlbl') == page.inner_text('#winlbl') and p2.evaluate("() => document.querySelector('#metric [aria-pressed=true]').dataset.v") == 'packets' and p2.is_hidden('#linkbar'), 'opening it on the same capture applies it straight away: ' + q(p2))
    panel_ok(p2, 'opening a link')
    p2.close()
    if page.query_selector('#hg'):
        # the host graph: which host is in the middle, and the way there, travel in the link too
        typed(page, '')
        page.evaluate("() => { const n = Array.from(document.querySelectorAll('#sk g.nd')).find(n => n.__data__.key === '192.168.1.42' && n.__data__.col === 's'); n.dispatchEvent(new MouseEvent('click', {bubbles: true})); }"); settle(page)
        page.click('#detail [data-act=graph][data-v="192.168.1.42"]'); settle(page, 1)
        typed(page, '')
        nb = page.evaluate("() => Array.from(document.querySelectorAll('#hg g.hgn:not(.center)')).map(n => n.__data__).find(d => !d.more && d.id.startsWith('203.')).id")
        page.evaluate("(k) => { const n = Array.from(document.querySelectorAll('#hg g.hgn')).find(n => n.__data__.id === k); n.querySelector('circle').dispatchEvent(new MouseEvent('dblclick', {bubbles: true})); }", nb); settle(page, 1)
        check('graph=192.168.1.42%2C' + nb in page.evaluate("() => location.hash"), 'the address holds the host graph\'s trail: 192.168.1.42 › ' + nb)
        page.click('#qlink'); settle(page, 0.4)
        glink = page.evaluate("() => navigator.clipboard.readText()")
        pg = ctx.new_page(); pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.goto(glink); pg.wait_for_function("!document.querySelector('#hgv').hidden", timeout=30000); settle(pg, 1)
        check(pg.inner_text('#hgtitle').replace('\n', ' ') == page.inner_text('#hgtitle').replace('\n', ' '), 'opening it shows the host graph with the same host in the middle and the same breadcrumb: ' + pg.inner_text('#hgtitle').replace('\n', ' '))
        pg.close()
        page.go_back(); settle(page, 1)
        check(page.inner_text('#hgtitle').replace('\n', ' ').strip() == '192.168.1.42', 'the browser\'s Back steps back to the host before')
        page.click('#hgback'); settle(page, 0.8)
        check('graph=' not in page.evaluate("() => location.hash") and not page.is_visible('#hgv'), 'and leaving the graph takes it out of the address')
        page.go_back(); settle(page, 1)
        check(page.is_visible('#hgv'), 'from where the browser\'s Back opens the graph again')
        page.go_forward(); settle(page, 1)
        check(not page.is_visible('#hgv'), 'and Forward closes it')

    if crowded:
        # a link made on another capture: the demo waits, the right capture applies it, a wrong one asks first
        page.set_input_files('#file', crowded); page.wait_for_function("document.querySelector('#sub').innerText.includes('crowded')", timeout=60000); settle(page, 1)
        typed(page, 'src:192.168.1.36')
        page.click('#pnext') if page.is_visible('#pnext') and page.is_enabled('#pnext') else None
        settle(page)
        page.click('#qlink'); settle(page, 0.4)
        clink = page.evaluate("() => navigator.clipboard.readText()")
        cpage = page.inner_text('#pager b') if page.is_visible('#pager') else ''
        p3 = ctx.new_page(); p3.on("pageerror", lambda e: errs.append(str(e)))
        p3.goto(clink); p3.wait_for_function("document.querySelectorAll('#sk g.nd').length > 0", timeout=30000); settle(p3, 1.2)
        check(p3.is_visible('#linkbar') and 'Load the capture this link was made from' in p3.inner_text('#linkbar') and q(p3) == '', 'opened on the demo, it waits: "' + p3.inner_text('#linkbar').split('.')[0] + '"')
        check(p3.evaluate("() => location.hash") == '#' + clink.split('#', 1)[1], 'and leaves the link in the address bar while it waits')
        p3.set_input_files('#file', crowded); p3.wait_for_function("document.querySelector('#sub').innerText.includes('crowded')", timeout=60000); settle(p3, 1.2)
        check(q(p3) == 'src:192.168.1.36' and p3.is_hidden('#linkbar') and (not cpage or p3.inner_text('#pager b') == cpage), 'loading that capture applies it, page too: ' + q(p3) + ' ' + cpage)
        panel_ok(p3, 'a link applied on load')
        p3.close()
        # the demo's link, opened and then given the crowded capture: a warning, and nothing applied until asked
        p4 = ctx.new_page(); p4.on("pageerror", lambda e: errs.append(str(e)))
        p4.goto(link); p4.wait_for_function("document.querySelectorAll('#sk g.nd').length > 0", timeout=30000); settle(p4, 1.2)
        p4.set_input_files('#file', crowded); p4.wait_for_function("document.querySelector('#sub').innerText.includes('crowded')", timeout=60000); settle(p4, 1.2)
        # the demo's view was applied first, so set the crowded one back to nothing to see what the warning does
        warn = p4.is_visible('#linkbar') and "isn't the capture" in p4.inner_text('#linkbar')
        p5 = ctx.new_page(); p5.on("pageerror", lambda e: errs.append(str(e)))
        p5.goto(url + '#' + clink.split('#', 1)[1].replace('fp=', 'fp=0') [:-1]); settle(p5, 0.3)
        p5.wait_for_function("document.querySelectorAll('#sk g.nd').length > 0", timeout=30000); settle(p5, 1)
        p5.set_input_files('#file', crowded); p5.wait_for_function("document.querySelector('#sub').innerText.includes('crowded')", timeout=60000); settle(p5, 1.2)
        check(p5.is_visible('#linkbar') and "isn't the capture" in p5.inner_text('#linkbar') and q(p5) == '', 'a capture with another fingerprint gets a warning, and nothing is applied: ' + p5.inner_text('#linkbar').split('.')[0])
        p5.click('#linkbar [data-l=apply]'); settle(p5)
        check(q(p5) == 'src:192.168.1.36' and p5.is_hidden('#linkbar'), '"Apply it anyway" applies it')
        p4.close(); p5.close()

    check(not errs, 'no page errors ' + '; '.join(errs))
    b.close()
print('\n' + (str(len(failures)) + ' FAILED' if failures else 'all passed'))
sys.exit(1 if failures else 0)
