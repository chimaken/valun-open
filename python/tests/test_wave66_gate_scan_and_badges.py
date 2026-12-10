"""Wave 66 tests: clickable gate SVG badge/permalink parity, Python CLI valun gate scan, and dogfood workflow."""
import http.server
import io
import json
import subprocess
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from valun import cli as vcli, gate as vg

ROOT = Path(__file__).resolve().parents[2]


class TestWave66GateScanAndBadges(unittest.TestCase):
    def test_gate_badge_and_permalink_exact_js_python_parity(self):
        diff = 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1 +1,2 @@\n node_modules/\n+.aider*\n'
        py_res = vg.evaluate_pr_gate(
            repo='fitzss/valun-open',
            pr_number=52,
            pr_title='Fixes #9',
            pr_body='Autonomous fix by RIZQ AI agent',
            diff=diff,
        )
        self.assertIn('[![Valun PR Gate](https://valun.tech/badge/gate.svg?decision=reject_slop&score=100&repo=fitzss%2Fvalun-open&pr=52)](https://valun.tech/gate?pr=fitzss%2Fvalun-open%2352)', py_res['pr_comment'])
        self.assertIn('[Live Scorecard](https://valun.tech/gate?pr=fitzss%2Fvalun-open%2352)', py_res['pr_comment'])

        js_code = (
            "import {evaluateUnifiedPrGate} from './js/src/gate.js';\n"
            f"const r = evaluateUnifiedPrGate({{repo:'fitzss/valun-open', pr_number:52, pr_title:'Fixes #9', pr_body:'Autonomous fix by RIZQ AI agent', diff:{json.dumps(diff)}}});\n"
            "console.log(JSON.stringify({sha: r.gate_sha256, comment: r.pr_comment}));\n"
        )
        proc = subprocess.run(['node', '--input-type=module', '-e', js_code], cwd=str(ROOT), capture_output=True, text=True, encoding='utf-8', check=True)
        js_res = json.loads(proc.stdout)
        self.assertEqual(py_res['gate_sha256'], js_res['sha'])
        self.assertEqual(py_res['pr_comment'], js_res['comment'])

    def test_cli_gate_scan_and_input_validation(self):
        captured = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                captured['path'] = self.path
                captured['body'] = json.loads(self.rfile.read(length).decode('utf-8'))
                payload = {
                    'protocol': 'valun-gate-repo-scan/1',
                    'repo': 'biomejs/biome',
                    'summary': {'total_scanned': 1, 'slop_flagged': 1, 'clean_diffs': 0, 'external_prs': 1},
                    'prs': [{'pr_number': 11411, 'slop_detected': True, 'pass': False, 'slop_score': 55, 'author': 'bot', 'title': 'Fix comment', 'slop_reasons': ['trivial_comment_typo_farming']}],
                    'shareable_url': 'https://valun.tech/gate?scan=biomejs%2Fbiome',
                }
                raw = json.dumps(payload).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        srv = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = vcli.main(['gate', 'scan', '--repo', 'biomejs/biome', '--limit', '4', '--server', f'http://127.0.0.1:{port}'])
            self.assertEqual(rc, 0)
            self.assertEqual(captured['path'], '/pilot/v1/gate/scan-repo')
            self.assertEqual(captured['body'], {'repo': 'biomejs/biome', 'limit': 4, 'state': 'open'})
            self.assertIn('#11411 [SLOP 55/100] @bot', buf.getvalue())
            self.assertIn('Shareable report: https://valun.tech/gate?scan=biomejs%2Fbiome', buf.getvalue())
        finally:
            srv.shutdown()
            srv.server_close()

        # Bad repo rejected with exit 2
        self.assertEqual(vcli.main(['gate', 'scan', '--repo', '../evil']), 2)


if __name__ == '__main__':
    unittest.main()
