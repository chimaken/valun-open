"""Wave 64 tests: Action mode unified-gate, MCP --toolset gate + valun_pr_gate_evaluate parity, & Zcash Phase Z3."""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / 'scripts'
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import gh_action_runner as runner  # noqa: E402
from valun import flagship_mcp, mcp_server, zcash  # noqa: E402
from valun.agent import ValunAgent  # noqa: E402
from valun.client import FileStore  # noqa: E402


class _FakeGh:
    def __init__(self, pr, diff, comments=None):
        self.pr = pr
        self.diff = diff
        self.comments = list(comments or [])
        self.posted = []
        self.patched = []
        self.has_token = True

    def get_pull_request(self, repo, number):
        return self.pr

    def get_pull_request_diff(self, repo, number):
        return self.diff

    def list_issue_comments(self, repo, number, page=1, per_page=100):
        return self.comments if page == 1 else []

    def post_issue_comment(self, repo, number, body):
        self.posted.append((repo, number, body))
        return {'html_url': f'https://github.com/{repo}/pull/{number}#issuecomment-1'}

    def request(self, method, path, body=None):
        self.patched.append((method, path, body))
        return {}


def _parse_outputs(path):
    out = {}
    lines = Path(path).read_text(encoding='utf-8').splitlines()
    i = 0
    while i < len(lines):
        if '<<' in lines[i]:
            k, delim = lines[i].split('<<', 1)
            i += 1
            buf = []
            while i < len(lines) and lines[i] != delim:
                buf.append(lines[i])
                i += 1
            out[k] = '\n'.join(buf)
        i += 1
    return out


class Wave64Test(unittest.TestCase):
    def test_unified_gate_action_mode_slop_advisory_enforce_and_anti_hijack(self):
        slop_pr = {
            'number': 52, 'title': 'Fixes #9', 'body': 'Autonomous fix by RIZQ AI agent',
            'user': {'login': 'slop-bot', 'type': 'User'}, 'author_association': 'NONE',
        }
        slop_diff = 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,2 +1,3 @@\n node_modules/\n+.aider*\n'
        clean_pr = {
            'number': 14, 'title': 'chore: ignore pytest cache', 'body': 'Adds .pytest_cache/ to .gitignore.',
            'user': {'login': 'newcomer', 'type': 'User'}, 'author_association': 'NONE',
        }
        clean_diff = 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,2 +1,3 @@\n node_modules/\n+.pytest_cache/\n'

        with tempfile.TemporaryDirectory() as td:
            ev_path = os.path.join(td, 'event.json')
            out_path = os.path.join(td, 'outputs.txt')
            sum_path = os.path.join(td, 'summary.md')
            Path(ev_path).write_text(json.dumps({'pull_request': slop_pr}), encoding='utf-8')

            # PR author spoofs <!-- valun-gate --> marker: must be IGNORED (new bot comment posted instead of patching attacker comment)
            spoofed_comments = [{'id': 999, 'user': {'login': 'slop-bot'}, 'body': '<!-- valun-gate -->\nFAKE PASS'}]
            gh_slop = _FakeGh(slop_pr, slop_diff, comments=spoofed_comments)
            buf = io.StringIO()
            rc = runner.main(
                env={
                    'INPUT_MODE': 'unified-gate', 'INPUT_PAYEE': 'valun-auditor', 'INPUT_SERVER': 'offline',
                    'INPUT_POLICY_MODE': 'advisory', 'INPUT_FAIL_ON_SLOP': 'true', 'INPUT_POST_COMMENT': 'true',
                    'GITHUB_REPOSITORY': 'fitzss/valun-open', 'GITHUB_EVENT_PATH': ev_path,
                    'GITHUB_OUTPUT': out_path, 'GITHUB_STEP_SUMMARY': sum_path,
                },
                out=buf, gh_client=gh_slop,
            )
            self.assertEqual(rc, 1)
            outs = _parse_outputs(out_path)
            self.assertEqual(outs['decision'], 'reject_slop')
            self.assertEqual(outs['slop-detected'], 'true')
            self.assertEqual(outs['ok'], 'false')
            self.assertEqual(len(gh_slop.patched), 0, 'Must never patch PR-author-spoofed sticky comment')
            self.assertEqual(len(gh_slop.posted), 1)
            self.assertTrue(gh_slop.posted[0][2].startswith('<!-- valun-gate -->\n'))

            # Clean newcomer passes in advisory (rc=0) and fails in enforce (rc=1)
            Path(ev_path).write_text(json.dumps({'pull_request': clean_pr}), encoding='utf-8')
            for mode, expect_rc in (('advisory', 0), ('enforce', 1)):
                Path(out_path).write_text('', encoding='utf-8')
                gh_clean = _FakeGh(clean_pr, clean_diff)
                rc2 = runner.main(
                    env={
                        'INPUT_MODE': 'unified-gate', 'INPUT_PAYEE': 'valun-auditor', 'INPUT_SERVER': 'offline',
                        'INPUT_POLICY_MODE': mode, 'INPUT_FAIL_ON_SLOP': 'true', 'INPUT_POST_COMMENT': 'false',
                        'GITHUB_REPOSITORY': 'fitzss/valun-open', 'GITHUB_EVENT_PATH': ev_path,
                        'GITHUB_OUTPUT': out_path, 'GITHUB_STEP_SUMMARY': sum_path,
                    },
                    out=io.StringIO(), gh_client=gh_clean,
                )
                self.assertEqual(rc2, expect_rc)
                outs2 = _parse_outputs(out_path)
                self.assertEqual(outs2['slop-detected'], 'false')
                self.assertEqual(outs2['slop-score'], '0')

    def test_mcp_gate_toolset_and_js_schema_parity(self):
        with tempfile.TemporaryDirectory() as td:
            srv = mcp_server.McpServer(ValunAgent(FileStore(str(Path(td) / 'p.json'))), approvals='none', toolset='gate')
            listed = srv.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}})['result']['tools']
            self.assertEqual([t['name'] for t in listed], list(flagship_mcp.GATE_TOOL_NAMES))

            call_res = srv.handle({
                'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                'params': {
                    'name': 'valun_pr_gate_evaluate',
                    'arguments': {
                        'repo': 'fitzss/valun-open', 'pr_number': 52, 'pr_title': 'Fixes #9',
                        'pr_body': 'Autonomous fix by RIZQ AI agent',
                        'diff': 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,2 +1,3 @@\n node_modules/\n+.aider*\n',
                    },
                },
            })['result']
            sc = call_res['structuredContent']
            self.assertEqual(sc['decision'], 'reject_slop')
            self.assertEqual(sc['slop_detected'], True)

        # Verify byte-identical schema + output parity with JS
        payload = json.dumps({'tools': flagship_mcp.gate_mcp_tools(), 'gate_sha': sc['gate_sha256']})
        js_code = (
            "import {gateMcpTools, dispatchFlagshipMcpTool} from './js/src/flagship_mcp.js';"
            "const d = JSON.parse(process.argv[1]);"
            "const r = await dispatchFlagshipMcpTool('valun_pr_gate_evaluate', {"
            "  repo: 'fitzss/valun-open', pr_number: 52, pr_title: 'Fixes #9',"
            "  pr_body: 'Autonomous fix by RIZQ AI agent',"
            "  diff: 'diff --git a/.gitignore b/.gitignore\\n--- a/.gitignore\\n+++ b/.gitignore\\n@@ -1,2 +1,3 @@\\n node_modules/\\n+.aider*\\n',"
            "});"
            "console.log(JSON.stringify({schemaEq: JSON.stringify(gateMcpTools()) === JSON.stringify(d.tools), shaEq: r.structuredContent.gate_sha256 === d.gate_sha}));"
        )
        res = json.loads(subprocess.check_output(['node', '--input-type=module', '-e', js_code, payload], cwd=str(ROOT), text=True, encoding='utf-8'))
        self.assertTrue(res['schemaEq'], 'Python & JS gate_mcp_tools schemas must match byte-for-byte')
        self.assertTrue(res['shaEq'], 'Python & JS valun_pr_gate_evaluate gate_sha256 must match byte-for-byte')

    def test_zcash_phase_z3_signed_witness_and_cross_runtime_parity(self):
        with self.assertRaises(zcash.ZcashError) as cm:
            zcash.validate_zcash_viewing_key('usktest1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq')
        self.assertEqual(cm.exception.code, 'spending_key_refused')

        test_ufvk = zcash.encode_bech32_address('uviewtest', [2] * 96, 'bech32m')
        with self.assertRaises(zcash.ZcashError) as cm2:
            zcash.validate_zcash_viewing_key(test_ufvk, allow_ufvk=False)
        self.assertEqual(cm2.exception.code, 'ufvk_refused_use_uivk')

        sec = bytes.fromhex('11' * 32)
        memo = zcash.encode_valun_zcash_memo(
            network='valun-testnet-1', kind='tab_settlement', ref_id='vtab_py_z3',
            amount_zatoshi=5_000_000, commitment_sha256='d' * 64,
        )
        env = zcash.sign_zcash_chain_witness_envelope({
            'rail': 'zcash-testnet', 'txid': 'a' * 64, 'address': zcash.ILLUSTRATIVE_TESTNET_UA,
            'pool': 'orchard', 'action_idx': 0, 'note_cmx': 'b' * 64, 'observed_zatoshi': 5_000_000,
            'decrypted_memo_base64url': memo['memo_base64url'], 'confirmations': 4, 'min_confirmations': 3,
            'block_height': 3120450, 'block_hash': 'c' * 64, 'observed_at': 1796342400, 'ttl_seconds': 86400,
        }, sec)
        req = {
            'address': zcash.ILLUSTRATIVE_TESTNET_UA, 'txid': 'a' * 64, 'expected_zatoshi': 5_000_000,
            'expected_ref_id': 'vtab_py_z3', 'expected_commitment_sha256': 'd' * 64,
            'expected_network': 'valun-testnet-1', 'min_confirmations': 3, 'now': 1796342500,
            'trusted_witness_pubkeys': [env['witness_pubkey']], 'chain_witness': env,
        }
        py_res = zcash.verify_zcash_shielded_settlement(req)
        self.assertEqual(py_res['protocol'], zcash.ZCASH_VERIFY_PROTOCOL_V3)
        self.assertTrue(py_res['settlement_verified'])
        self.assertTrue(py_res['witness_signed'])
        self.assertTrue(py_res['witness_pinned'])

        unpinned = zcash.verify_zcash_shielded_settlement({**req, 'trusted_witness_pubkeys': []})
        self.assertEqual(unpinned['status'], 'witness_signed_unpinned')
        self.assertFalse(unpinned['settlement_verified'])

        js_code = (
            "import {verifyZcashShieldedSettlement} from './js/src/zcash.js';"
            "const req = JSON.parse(process.argv[1]);"
            "console.log(JSON.stringify(verifyZcashShieldedSettlement(req)));"
        )
        js_res = json.loads(subprocess.check_output(['node', '--input-type=module', '-e', js_code, json.dumps(req)], cwd=str(ROOT), text=True, encoding='utf-8'))
        self.assertEqual(js_res['verification_sha256'], py_res['verification_sha256'])


if __name__ == '__main__':
    unittest.main()
