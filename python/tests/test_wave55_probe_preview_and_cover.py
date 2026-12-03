import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'python' / 'src'
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from valun import cli, probe_preview as pp  # noqa: E402

KIT_PATH = ROOT / 'examples' / 'gitbills-specialist-counter' / 'specialist_counter_kit.py'
import importlib.util  # noqa: E402

_kit_spec = importlib.util.spec_from_file_location('specialist_counter_kit', KIT_PATH)
kit = importlib.util.module_from_spec(_kit_spec)
assert _kit_spec and _kit_spec.loader
_kit_spec.loader.exec_module(kit)


class Wave55ProbePreviewAndCoverTests(unittest.TestCase):
    def test_preview_url_only_and_snippet_detectors(self):
        url_only = pp.preview_probe('openapi_url', 'https://api.example.com/v1/openapi.json', ref='thanhthiencoder')
        self.assertEqual(url_only['protocol'], 'gitbills-probe-preview/1')
        self.assertEqual(url_only['mode'], 'url_surface_only')
        self.assertEqual(url_only['network_calls_made'], 0)
        self.assertEqual(len(url_only['preview_findings']), 3)
        self.assertIn('ref=thanhthiencoder', url_only['probe_checkout_url'])

        mcp_snip = json.dumps({
            'tools': [{
                'name': 'charge_webhook',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'callback_url': {'type': 'string'},
                        'amount': {'type': 'number'},
                    },
                },
            }],
        })
        rich = pp.preview_probe('mcp_endpoint', 'https://mcp.example.com/sse', spec_snippet=mcp_snip)
        self.assertEqual(rich['mode'], 'snippet_and_url')
        self.assertEqual(len(rich['preview_findings']), 3)
        self.assertEqual(
            [f['id'] for f in rich['preview_findings']],
            ['unbounded_string_or_array_input', 'float_or_unbounded_numeric_coercion', 'open_object_additional_properties'],
        )

    def test_preview_ssrf_and_secret_scrubbing(self):
        for bad in (
            'http://api.example.com/v1',
            'https://127.0.0.1/v1',
            'https://2130706433/v1',
            'https://0x7f000001/v1',
            'https://[::1]/v1',
            'https://localhost/v1',
            'https://svc.internal/v1',
            'https://user:pass@api.example.com/v1',
            'https://api.example.com/v1#frag',
        ):
            with self.assertRaises(pp.ProbePreviewError):
                pp.validate_preview_target_url(bad)

        fake_stripe = 'sk_' + 'live_' + 'A' * 24
        scrubbed = pp.safe_preview_text(f'Key {fake_stripe} and nanoERG test coins')
        self.assertIn('[REDACTED]', scrubbed)
        self.assertNotIn('sk_' + 'live_', scrubbed)
        self.assertNotIn('nanoERG', scrubbed)
        self.assertNotIn('test coins', scrubbed.lower())

    def test_cli_probe_preview_python_and_node_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec_file = Path(tmp) / 'mcp.json'
            spec_file.write_text('{"inputSchema":{"type":"object","properties":{"url":{"type":"string"}}}}', encoding='utf-8')
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(['probe', '--preview', '--kind', 'mcp_endpoint', '--url', 'https://mcp.example.com/sse',
                               '--spec-file', str(spec_file), '--ref', 'veriton-dev', '--json'])
            self.assertEqual(rc, 0)
            py_json = json.loads(buf.getvalue())

            node_proc = subprocess.run(
                ['node', str(ROOT / 'js' / 'src' / 'cli.js'), 'probe', '--preview', '--kind', 'mcp_endpoint',
                 '--url', 'https://mcp.example.com/sse', '--spec-file', str(spec_file), '--ref', 'veriton-dev', '--json'],
                capture_output=True, text=True, cwd=ROOT, timeout=30,
            )
            self.assertEqual(node_proc.returncode, 0, node_proc.stderr)
            js_json = json.loads(node_proc.stdout)
            self.assertEqual(py_json, js_json)

    def test_portable_cover_quotes_exact_basis_points(self):
        q100 = kit.quote_portable_cover('10', merged_prs=3)
        self.assertTrue(q100['eligible'])
        self.assertEqual(q100['tier_id'], 'verified_specialist_100bps')
        self.assertEqual(q100['fee_bps'], 100)
        self.assertEqual(q100['cover_fee_credits_display'], '0.1 Credits')
        self.assertEqual(q100['specialist_net_credits_display'], '9.9 Credits')

        q200 = kit.quote_portable_cover(5, merged_prs=1)
        self.assertTrue(q200['eligible'])
        self.assertEqual(q200['tier_id'], 'emerging_pioneer_200bps')
        self.assertEqual(q200['fee_bps'], 200)
        self.assertEqual(q200['cover_fee_credits_display'], '0.1 Credits')
        self.assertEqual(q200['specialist_net_credits_display'], '4.9 Credits')

        bad_dishonor = kit.quote_portable_cover(5, merged_prs=5, dishonored_presentments=1)
        self.assertFalse(bad_dishonor['eligible'])
        self.assertEqual(bad_dishonor['reason'], 'dishonor_record_present')

        bad_prs = kit.quote_portable_cover(5, merged_prs=0)
        self.assertFalse(bad_prs['eligible'])
        self.assertEqual(bad_prs['reason'], 'minimum_one_merged_pr_required')


if __name__ == '__main__':
    unittest.main()
