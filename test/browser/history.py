"""The browser's history in a real browser: ↶ is Back, a drag or play writes the address once, opening another capture
is its own step, Back to the capture before asks, and the page asks before leaving a capture of yours.
  python3 test/browser/history.py http://localhost:8765/strayflow.html crowded.pcap
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import os, re, sys, time
from playwright.sync_api import sync_playwright
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import check, finish, settle, launch, new_page, ready, load, q, typed, tl_drag  # noqa: E402

url = sys.argv[1].split('#')[0]
crowded = sys.argv[2] if len(sys.argv) > 2 else None

# counts every history call the page makes
COUNT = "(() => { window.__h = { push: 0, replace: 0 }; for (const k of ['pushState', 'replaceState']) { const f = history[k].bind(history); history[k] = (...a) => { window.__h[k === 'pushState' ? 'push' : 'replace']++; return f(...a); }; } })()"
calls = lambda page: page.evaluate("() => window.__h.push + window.__h.replace")
fp = lambda page: (re.search(r'fp=([0-9a-f]{8})', page.evaluate('() => location.hash')) or [None, None])[1]
showing = lambda page: (re.search(r'Showing ([\d,]+)', page.inner_text('#sub')) or [None, None])[1]
back_on = lambda page: not page.evaluate("() => document.querySelector('#qback').disabled")
leave_asks = lambda page: page.evaluate("() => { const e = new Event('beforeunload', { cancelable: true }); window.dispatchEvent(e); return e.defaultPrevented; }")

with sync_playwright() as p:
    b = launch(p)
    errs = []
    page = new_page(b, errs)
    page.add_init_script(COUNT)
    page.goto(url); ready(page)
    demo_fp = fp(page)
    check(bool(demo_fp) and not back_on(page), 'the demo writes its fingerprint into the address, and ↶ starts off: ' + str(demo_fp))
    check(not leave_asks(page), 'leaving the demo doesn\'t ask')

    # ↶ is the browser's Back: a change, then ↶, then Forward
    typed(page, 'dport:443')
    check(back_on(page) and 'q=dport' in page.url, 'a typed filter is a step, and ↶ is on')
    page.click('#qback'); settle(page)
    check(q(page) == '' and not back_on(page), '↶ goes back to the start, and turns off there')
    page.go_forward(); settle(page)
    check(q(page) == 'dport:443' and back_on(page), 'the browser\'s Forward redoes it')

    # a drag is one step, and writes the address once, when it ends
    before = calls(page); n0 = page.evaluate("() => history.length")
    tl_drag(page, 0.2, 0.6, steps=60, s=1.0)
    writes = calls(page) - before
    check(writes <= 2, 'a 60-step drag writes the address %d time(s)' % writes)
    check(page.evaluate("() => history.length") == n0 + 1 and 'time:' in q(page), 'and is one step in the history')
    # play: nothing while it plays, one step when it stops
    before = calls(page)
    page.click('#play'); time.sleep(2.5); page.click('#play'); settle(page)
    writes = calls(page) - before
    check(writes <= 2 and 't=' in page.url, 'play writes the address once, when it stops (%d)' % writes)

    # a hand-written link, with no fingerprint: applies to the demo, and the address follows the view from there
    hand = new_page(b, errs); hand.goto(url + '#q=dport%3A53'); ready(hand)
    check(q(hand) == 'dport:53', 'a hand-written link applies to the demo: ' + q(hand))
    typed(hand, 'dport:443')
    here = hand.evaluate("() => location.hash")
    check('dport%3A443' in here, 'and the address follows what you do next: ' + here + ' ' + q(hand))
    hand.close()

    if crowded:
        typed(page, 'proto:udp')
        load(page, crowded)
        cfp = fp(page)
        check(cfp and cfp != demo_fp, 'opening another capture gives its own entry: ' + str(cfp))
        check(not back_on(page), 'and ↶ starts off on it: nothing of this capture to undo')
        check(leave_asks(page), 'leaving the page now asks first')
        n_crowded = showing(page)
        # Back to the demo's view: the address and the view don't disagree; it asks
        page.go_back(); settle(page)
        check(page.is_visible('#linkbar') and 'another capture' in page.inner_text('#linkbar'), 'Back to the demo\'s view says it was made on another capture')
        check(showing(page) == n_crowded, 'and nothing changed under it: still ' + str(n_crowded))
        check(not back_on(page), '↶ stays off there')
        page.click('#linkbar [data-l=drop]'); settle(page)
        check(fp(page) == cfp and page.is_hidden('#linkbar'), '"Stay on this capture" puts this capture\'s view in the address')
        # working on: ↶ undoes, and stops at the capture
        typed(page, 'dport:443')
        check(back_on(page), 'a change on this capture turns ↶ on')
        page.click('#qback'); settle(page)
        check(q(page) == 'proto:udp' and not back_on(page), '↶ undoes it and stops at the capture: ' + q(page))
        # Back again, then doing something: the address takes this capture's view
        page.go_back(); settle(page)
        check(page.is_visible('#linkbar'), 'Back again asks again')
        typed(page, 'dport:53')
        check(page.is_hidden('#linkbar') and fp(page) == cfp and 'dport' in page.url, 'carrying on works on this capture, in this entry')
        check(page.url.split('#')[0] == url, 'the page never left')

    check(not errs, 'no page errors ' + '; '.join(errs))
    b.close()
finish()
