"""What the browser checks share: a pass/fail list, a browser, and the moves they make on the page (type a filter,
click a node, drag the timeline). Each check script imports this; test/browser/run.py runs them all.
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import os, sys, time

failures = []

def check(ok, what):
    print(('ok   ' if ok else 'FAIL ') + what)
    if not ok: failures.append(what)

def finish(what='all passed'):
    print('\n' + (str(len(failures)) + ' FAILED' if failures else what))
    sys.exit(1 if failures else 0)

def settle(page, s=0.7): time.sleep(s)

CHROME = os.environ.get('CHROME', '/usr/bin/google-chrome')

def launch(p):
    """Chrome if it's where CHROME says (default /usr/bin/google-chrome), otherwise Playwright's own Chromium."""
    if os.path.exists(CHROME): return p.chromium.launch(executable_path=CHROME, args=['--no-sandbox'])
    return p.chromium.launch(args=['--no-sandbox'])

def new_page(browser, errs, **ctx):
    """A page at 1440x900 (unless ctx says otherwise) that collects page errors in errs."""
    page = browser.new_context(**{'viewport': {'width': 1440, 'height': 900}, **ctx}).new_page()
    page.on('pageerror', lambda e: errs.append(str(e)))
    return page

def ready(page, settle_s=1.0):
    """Wait for the Sankey to draw (the demo, or a capture just loaded)."""
    page.wait_for_function("document.querySelectorAll('#sk g.nd').length > 3", timeout=30000)
    time.sleep(settle_s)

q = lambda page: page.input_value('#q')
panel = lambda page: page.evaluate("() => (document.querySelector('#detail h2') || {}).innerText || ''")

def blur(page): page.evaluate("() => document.activeElement && document.activeElement.blur()")

def typed(page, text, s=0.7):
    """Type a filter, press Enter, and give the keyboard back to the page."""
    page.fill('#q', text); page.press('#q', 'Enter'); blur(page); settle(page, s)

def node(page, key, ev='click', shift=False, col=None):
    """Send a mouse event to a Sankey node by its key (and column: s, v or d). False if it isn't drawn."""
    return page.evaluate("""([k, ev, shift, col]) => {
      const n = Array.from(document.querySelectorAll('#sk g.nd')).find((n) => n.__data__.key === k && (!col || n.__data__.col === col));
      if (!n) return false;
      const r = n.querySelector('rect').getBoundingClientRect();
      n.dispatchEvent(new MouseEvent(ev, { bubbles: true, cancelable: true, shiftKey: shift, button: ev === 'contextmenu' ? 2 : 0, clientX: r.x + 2, clientY: r.y + 2 }));
      return true; }""", [key, ev, shift, col])

def node_xy(page, key, col='s'):
    """Where a Sankey node is on screen, for a real mouse click."""
    return page.evaluate("""([k, col]) => { const n = Array.from(document.querySelectorAll('#sk g.nd')).find((n) => n.__data__.key === k && n.__data__.col === col);
      if (!n) return null; const r = n.querySelector('rect').getBoundingClientRect(); return [r.x + r.width / 2, r.y + Math.min(r.height / 2, 6)]; }""", [key, col])

def tl_drag(page, a, b, steps=8, s=0.6):
    """Drag on the timeline from a to b, as fractions of its width."""
    tl = page.locator('#tl').bounding_box(); y = tl['y'] + tl['height'] / 2
    page.mouse.move(tl['x'] + 52 + (tl['width'] - 68) * a, y); page.mouse.down()
    page.mouse.move(tl['x'] + 52 + (tl['width'] - 68) * b, y, steps=steps); page.mouse.up(); time.sleep(s)

def brush_px(page):
    """The timeline selection's x and width, or None when there's no window."""
    return page.evaluate("() => { const s = document.querySelector('#tl .selection'); return s && getComputedStyle(s).display !== 'none' ? [Math.round(+s.getAttribute('x')), Math.round(+s.getAttribute('width'))] : null; }")

def load(page, path, settle_s=1.5):
    """Open a capture through the file picker and wait until it is the one shown."""
    page.set_input_files('#file', path)
    page.wait_for_function("(n) => document.querySelector('#sub').innerText.startsWith(n)", arg=os.path.basename(path), timeout=180000)
    time.sleep(settle_s)
