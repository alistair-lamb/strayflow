"""Runs every browser check against the built page: npm run test:browser (after npm run build).
It serves dist/ on a spare local port, makes the synthetic crowded capture if it isn't there, and runs each check in
turn. Needs Python 3, Playwright (pip install playwright) and Chrome or Playwright's Chromium (CHROME= picks one).
  python3 test/browser/run.py [check ...]        e.g. python3 test/browser/run.py view_state time_zones
Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/strayflow"""
import functools, http.server, os, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CHECKS = ['filter_panel', 'lookup_menu', 'view_state', 'history', 'time_zones', 'small_screen', 'host_graph']

def main():
    want = sys.argv[1:] or CHECKS
    page = os.path.join(ROOT, 'dist', 'strayflow.html')
    if not os.path.exists(page): sys.exit('No dist/strayflow.html: run npm run build first')
    crowded = os.path.join(tempfile.gettempdir(), 'strayflow-crowded.pcap')
    if not os.path.exists(crowded):
        subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'make_crowded_test.py'), crowded], check=True, cwd=ROOT)
    quiet = type('Quiet', (http.server.SimpleHTTPRequestHandler,), {'log_message': lambda *a: None})
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(quiet, directory=os.path.join(ROOT, 'dist')))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = 'http://127.0.0.1:%d/strayflow.html' % server.server_address[1]
    results = []
    for name in want:
        t = time.time()
        print('\n==== ' + name, flush=True)
        r = subprocess.run([sys.executable, os.path.join(HERE, name + '.py'), url, crowded], cwd=ROOT)
        results.append((name, r.returncode, time.time() - t))
    server.shutdown()
    print('\n' + '\n'.join('%-13s %s  (%.0f s)' % (n, 'passed' if rc == 0 else 'FAILED', s) for n, rc, s in results))
    sys.exit(1 if any(rc for _, rc, _ in results) else 0)

if __name__ == '__main__':
    main()
