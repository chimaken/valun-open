"""Wave 56 tests: Stack & Agent-Boundary X-Ray (`stack_xray`, `valun xray`, `gitbills_xray`)."""
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from valun import cli, gitbills_mcp as gmcp, stack_xray as sx

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_WORDS = (
    'nanoerg', 'terg', 'ergo', 'test coins', 'blockchain', 'on-chain',
    'bitcoin', 'lightning', 'crypto', 'wallet', 'gas fees', 'token', 'tokens',
    'mainnet', 'testnet', 'satoshi', 'satoshis',
)


class StackXrayParityAndCliTests(unittest.TestCase):
    def test_all_five_manifest_kinds_and_secret_scrubbing(self):
        dummy_secret = 'sk_' + 'live_' + 'A1B2C3D4E5F6G7H8I9J0'
        cases = [
            ('package_json', json.dumps({
                'dependencies': {
                    '@modelcontextprotocol/sdk': '^1.1.0',
                    'zod': '^3.23.0',
                    'axios': '^1.7.0',
                    'jsonwebtoken': '^9.0.2',
                    'lodash': '^4.17.21',
                    'pycryptodome': '^3.20.0',
                },
                'note': dummy_secret,
            })),
            ('pyproject_toml', '[project]\ndependencies = [\n  "fastmcp>=0.2.0",\n  "pydantic[email]>=2.5",\n  "httpx>=0.27",\n  "pyjwt>=2.8",\n]\n'),
            ('requirements_txt', '# comment\nlangchain>=0.3\npyyaml==6.0.2\nrequests>=2.32\nstripe>=10.0\n'),
            ('cargo_toml', '[package]\nname = "demo"\n[dependencies]\nserde_json = "1.0"\nreqwest = { version = "0.12" }\nring = "0.17"\n'),
            ('mcp_config', json.dumps({
                'mcpServers': {
                    'gitbills': {'command': 'npx', 'args': ['-y', '@fitzdoud/valun', '--gitbills-mcp']},
                }
            })),
        ]
        for kind, text in cases:
            rep = sx.analyze_stack_xray(kind, text, repo='acme/demo-stack', ref='thanhthiencoder', has_pr_gate=(kind == 'cargo_toml'))
            self.assertEqual(rep['protocol'], 'gitbills-xray/1')
            self.assertEqual(rep['network_calls_made'], 0)
            self.assertGreaterEqual(rep['total_dependencies'], 1)
            self.assertIn('ref=thanhthiencoder', rep['share_url'])
            self.assertEqual(rep['badge_svg_url'], 'https://valun.tech/badge/xray/acme/demo-stack.svg')
            serialized = json.dumps(rep).lower()
            self.assertNotIn(dummy_secret.lower(), serialized)
            for word in FORBIDDEN_WORDS:
                self.assertNotIn(word, serialized, f'forbidden word {word!r} leaked in {kind}')

    def test_python_and_js_stack_xray_byte_identical(self):
        manifest = json.dumps({
            'dependencies': {
                '@modelcontextprotocol/sdk': '^1.0.0',
                'ajv': '^8.17.0',
                'undici': '^6.19.0',
                'jose': '^5.9.0',
                'chalk': '^5.3.0',
            }
        })
        py_rep = sx.analyze_stack_xray('package_json', manifest, repo='Acme/Stack', ref='veriton-dev', has_workflows=True)
        js_code = (
            "import {analyzeStackXray} from './js/src/stack_xray.js';"
            f"const r = analyzeStackXray({{manifest_kind:'package_json', manifest_text:{json.dumps(manifest)}, repo:'Acme/Stack', ref:'veriton-dev', has_workflows:true}});"
            "process.stdout.write(JSON.stringify(r));"
        )
        proc = subprocess.run(['node', '--input-type=module', '-e', js_code], cwd=ROOT, capture_output=True, text=True, encoding='utf-8', check=True)
        self.assertEqual(json.loads(proc.stdout), py_rep)

    def test_js_stack_xray_is_browser_safe(self):
        src = (ROOT / 'js/src/stack_xray.js').read_text(encoding='utf-8')
        self.assertNotIn('node:', src)
        self.assertNotIn('Buffer', src)

    def test_cli_valun_xray_python_and_js_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg_path = Path(tmp) / 'package.json'
            pkg_path.write_text('{"dependencies":{"@modelcontextprotocol/sdk":"^1.0.0","zod":"^3.23.0"}}', encoding='utf-8')
            out = io.StringIO()
            with mock.patch('sys.stdout', out):
                rc = cli.main(['xray', '--manifest-file', str(pkg_path), '--repo', 'acme/cli-test', '--ref', 'thanhthiencoder', '--json'])
            self.assertEqual(rc, 0)
            py_doc = json.loads(out.getvalue())

            js_proc = subprocess.run(
                ['node', 'js/src/cli.js', 'xray', '--manifest-file', str(pkg_path), '--repo', 'acme/cli-test', '--ref', 'thanhthiencoder', '--json'],
                cwd=ROOT, capture_output=True, text=True, encoding='utf-8', check=True,
            )
            self.assertEqual(json.loads(js_proc.stdout), py_doc)

            out_md = io.StringIO()
            with mock.patch('sys.stdout', out_md):
                rc_md = cli.main(['gh', 'xray', '--dir', tmp, '--markdown'])
            self.assertEqual(rc_md, 0)
            self.assertIn('GitBills Stack X-Ray', out_md.getvalue())

    def test_mcp_gitbills_xray_tool_registered(self):
        names = [t['name'] for t in gmcp.gitbills_mcp_tools()]
        self.assertIn('gitbills_xray', names)


if __name__ == '__main__':
    unittest.main()
