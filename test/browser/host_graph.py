"""The host graph in a real browser: it fills the canvas with no overlapping labels, one host is in the middle at a
time with a breadcrumb back, play slides the window so connections arrive and leave while nothing moves, and clicks
in the graph leave the filter alone. Not part of npm test: it needs Python, Playwright and Chrome.
  python3 -m http.server 8765 &      (in the folder holding the built page, with its demo capture)
  python3 test/browser/host_graph.py http://localhost:8765/strayflow.html [crowded.pcap] [screenshots/]
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import sys, os, time, json
from playwright.sync_api import sync_playwright

url = sys.argv[1]
crowded = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] != '-' else None
shots = sys.argv[3] if len(sys.argv) > 3 else None
if shots: os.makedirs(shots, exist_ok=True)
failures = []
def check(ok, what):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok: failures.append(what)

# visible labels in the graph, as the screen shows them, and any pair that overlaps; how much of the canvas it covers
MEASURE = """() => {
  const svg = document.querySelector('#hg'), sb = svg.getBoundingClientRect();
  const visible = (el) => { for (let e = el; e && e !== svg; e = e.parentNode) { const cs = getComputedStyle(e); if (cs.display === 'none' || cs.visibility === 'hidden' || +cs.opacity < 0.05) return false; } return true; };
  const texts = Array.from(svg.querySelectorAll('text')).filter((t) => t.textContent.trim() && visible(t));
  const R = texts.map((t) => t.getBoundingClientRect());
  const pairs = [];
  for (let i = 0; i < R.length; i++) for (let j = i + 1; j < R.length; j++) {
    const a = R[i], b = R[j];
    if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 0.5 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 0.5) pairs.push([texts[i].textContent, texts[j].textContent]);
  }
  const els = Array.from(svg.querySelectorAll('circle, text')).filter(visible).map((e) => e.getBoundingClientRect());
  const x0 = Math.min(...els.map((b) => b.left)), x1 = Math.max(...els.map((b) => b.right)), y0 = Math.min(...els.map((b) => b.top)), y1 = Math.max(...els.map((b) => b.bottom));
  return { labels: texts.length, overlaps: pairs, fillW: (x1 - x0) / sb.width, fillH: (y1 - y0) / sb.height,
    outside: els.filter((b) => b.left < sb.left - 1 || b.right > sb.right + 1 || b.top < sb.top - 1 || b.bottom > sb.bottom + 1).length,
    centers: svg.querySelectorAll('g.hgn.center').length };
}"""
STATE = """() => {
  const n = Array.from(document.querySelectorAll('#hg g.hgn:not(.center)'));
  const on = (x) => !x.classList.contains('off');
  return { shown: n.filter(on).map((x) => x.__data__.id), pos: Object.fromEntries(n.map((x) => [x.__data__.id, x.getAttribute('transform')])),
    leaving: Array.from(document.querySelectorAll('#hg .off')).filter((x) => +getComputedStyle(x).opacity > 0.02).length,
    win: document.querySelector('#winlbl').innerText.replace(/\\s+/g, ' '), crumbs: document.querySelector('#hgtitle').innerText.replace(/\\s+/g, ' '),
    title: (document.querySelector('#detail h2') || {}).innerText };
}"""
def open_graph(page, ip):
    page.fill('#q', 'ip:' + ip); page.press('#q', 'Enter'); page.evaluate("() => document.activeElement.blur()"); time.sleep(0.8)
    page.evaluate("(k) => { const n = Array.from(document.querySelectorAll('#sk g.nd')).find(n => n.__data__.key === k); n.dispatchEvent(new MouseEvent('click', {bubbles: true})); }", ip); time.sleep(0.8)
    page.click('#detail [data-act=graph][data-v="' + ip + '"]'); time.sleep(1.0)
    page.fill('#q', ''); page.press('#q', 'Enter'); page.evaluate("() => document.activeElement.blur()"); time.sleep(1.0)
def gnode(page, ip, ev):
    page.evaluate("([k, ev]) => { const n = Array.from(document.querySelectorAll('#hg g.hgn')).find(n => n.__data__.id === k); n.querySelector('circle').dispatchEvent(new MouseEvent(ev, {bubbles: true})); }", [ip, ev]); time.sleep(0.6)
def tl_drag(page, a, b):
    tl = page.locator("#tl").bounding_box(); y = tl["y"] + tl["height"] / 2
    page.mouse.move(tl["x"] + 52 + (tl["width"] - 68) * a, y); page.mouse.down()
    page.mouse.move(tl["x"] + 52 + (tl["width"] - 68) * b, y, steps=8); page.mouse.up(); time.sleep(0.6)
def measured(page, what):
    m = page.evaluate(MEASURE)
    check(not m['overlaps'], what + ': no overlapping labels (' + str(m['labels']) + ' shown) ' + json.dumps(m['overlaps'][:3]))
    check(m['fillW'] > 0.8 and m['fillH'] > (0.6 if m['labels'] < 10 else 0.8) and not m['outside'], what + ': fills the canvas (%.2f x %.2f), nothing outside it' % (m['fillW'], m['fillH']))
    check(m['centers'] == 1, what + ': one host in the middle')
    if shots: page.screenshot(path=os.path.join(shots, what.replace(' ', '-').replace(',', '') + '.png'))

with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    page = b.new_context(viewport={"width": 1440, "height": 900}).new_page()
    errs = []
    page.on("pageerror", lambda e: errs.append(str(e)))
    page.goto(url)
    page.wait_for_function("document.querySelectorAll('#sk g.nd').length > 3", timeout=30000); time.sleep(1)
    for ip in ['192.168.1.42', '192.168.1.40', '192.168.1.195']:
        open_graph(page, ip); measured(page, 'demo ' + ip)
        page.click('#hgback'); time.sleep(0.5)

    # one host in the middle: clicking a neighbour opens its panel; "Put it in the middle" and double-click move to it
    open_graph(page, '192.168.1.42')
    q0 = page.input_value('#q')
    first = page.evaluate("() => Array.from(document.querySelectorAll('#hg g.hgn:not(.center)')).map(n => n.__data__).find(d => !d.more && /^\\d/.test(d.id) && d.id.startsWith('203.')).id")
    gnode(page, first, 'click'); s = page.evaluate(STATE)
    check(s['crumbs'] == '192.168.1.42' and s['title'], 'a click on a neighbour opens its panel and leaves the middle alone')
    check(page.input_value('#q') == q0, 'clicks in the graph leave the filter alone')
    page.click('#detail [data-act=hg-center]'); time.sleep(0.9); s = page.evaluate(STATE)
    check(s['crumbs'] == '192.168.1.42 › ' + first, '"Put it in the middle" moves to it, with a breadcrumb: ' + s['crumbs'])
    check(page.evaluate(MEASURE)['centers'] == 1 and page.is_visible('#hgprev'), 'still one host in the middle, and a Back button')
    gnode(page, '192.168.1.42', 'dblclick'); s = page.evaluate(STATE)
    check(s['crumbs'] == '192.168.1.42 › ' + first + ' › 192.168.1.42', 'a double-click puts a neighbour in the middle: ' + s['crumbs'])
    page.keyboard.press('Backspace'); time.sleep(0.8); s = page.evaluate(STATE)
    check(s['crumbs'] == '192.168.1.42 › ' + first, 'Backspace steps back: ' + s['crumbs'])
    page.click('#hgprev'); time.sleep(0.8); s = page.evaluate(STATE)
    check(s['crumbs'] == '192.168.1.42' and not page.is_visible('#hgprev'), 'and so does Back, to where it started')
    check(page.input_value('#q') == q0, 'none of that touched the filter')

    # play: the window slides at its own width; connections arrive and leave; nothing moves
    page.click('#hgback'); time.sleep(0.5)
    open_graph(page, '192.168.1.40')
    base = page.evaluate(STATE)
    tl_drag(page, 0.0, 0.12)
    w0 = page.evaluate("() => document.querySelector('#winlbl').innerText.split('\\n')[1]")
    page.click('#play'); seen, widths, leaving = [], set(), 0
    for i in range(40):
        time.sleep(0.25); s = page.evaluate(STATE)
        seen.append(set(s['shown'])); leaving = max(leaving, s['leaving'])
        widths.add(page.evaluate("() => document.querySelector('#winlbl').innerText.split('\\n')[1]"))
    page.click('#play'); time.sleep(0.4)
    s = page.evaluate(STATE)
    moved = sum(1 for k, v in s['pos'].items() if base['pos'].get(k) != v)
    check(moved == 0, 'nodes never move while it plays (%d moved)' % moved)
    check(len(widths) == 1 and list(widths)[0] == w0, 'the window keeps its width: ' + ', '.join(widths))
    arrive = any(seen[i] - seen[i - 1] for i in range(1, len(seen)))
    leave = any(seen[i - 1] - seen[i] for i in range(1, len(seen)))
    check(arrive and leave, 'connections arrive and leave: counts ' + str([len(x) for x in seen[::4]]))
    check(leaving > 0, 'one that leaves fades out instead of vanishing (%d caught mid-fade)' % leaving)
    check(page.query_selector('#hgtime, #hgplay, #hgcum') is None, 'no slider, play button or cumulative toggle of its own')
    page.dblclick('#tl'); time.sleep(0.6); s = page.evaluate(STATE)
    check(set(s['shown']) == set(base['shown']), 'clearing the window shows everything')
    tl_drag(page, 0.3, 0.45); win = page.evaluate(STATE)['win']
    page.click('#hgback'); time.sleep(0.8)
    check(page.evaluate(STATE)['win'] == win, 'back on the Sankey, the window is kept: ' + win)

    # the filter typed while the graph is open applies to it
    page.dblclick('#tl'); time.sleep(0.3)
    open_graph(page, '192.168.1.42')
    n0 = len(page.evaluate(STATE)['shown'])
    page.fill('#q', 'dport:443'); page.press('#q', 'Enter'); time.sleep(1.0)
    n1 = len(page.evaluate(STATE)['shown'])
    check(0 < n1 < n0, 'typing a filter with the graph open narrows it: %d -> %d hosts' % (n0, n1))
    page.fill('#q', ''); page.press('#q', 'Enter'); time.sleep(0.6)
    page.click('#hgback'); time.sleep(0.5)

    if crowded:
        page.set_input_files('#file', crowded)
        page.wait_for_function("document.querySelector('#sub').innerText.includes('crowded')", timeout=60000); time.sleep(1)
        open_graph(page, '192.168.1.36'); measured(page, 'crowded 192.168.1.36')
        for k in (1, 2):
            page.evaluate("() => { const n = Array.from(document.querySelectorAll('#hg g.hgn')).find(n => n.__data__.more); n.querySelector('circle').dispatchEvent(new MouseEvent('click', {bubbles:true})); }"); time.sleep(1)
            measured(page, 'crowded 192.168.1.36 plus %d' % (24 * k))
        page.set_viewport_size({"width": 1100, "height": 720}); time.sleep(1.2)
        measured(page, 'crowded 192.168.1.36 resized')
        hidden = page.evaluate("() => document.querySelectorAll('#hg g.hgn text.hide').length")
        if hidden:
            gid = page.evaluate("() => document.querySelector('#hg g.hgn text.hide').parentNode.__data__.id")
            page.evaluate("(k) => { const n = Array.from(document.querySelectorAll('#hg g.hgn')).find(n => n.__data__.id === k); n.dispatchEvent(new MouseEvent('mouseenter')); }", gid); time.sleep(0.2)
            op = page.evaluate("(k) => getComputedStyle(Array.from(document.querySelectorAll('#hg g.hgn')).find(n => n.__data__.id === k).querySelector('text')).opacity", gid)
            check(op == '1', 'a label hidden for room shows on hover (%d hidden)' % hidden)

    check(not errs, 'no page errors ' + '; '.join(errs))
    b.close()
print('\n' + (str(len(failures)) + ' FAILED' if failures else 'all passed'))
sys.exit(1 if failures else 0)
