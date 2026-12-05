"""Wave 68 tests: Commit-pinned /valun vouch GitHub PR comment fast-track & MCP valun_endorse_verify JS/Py parity."""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

import gh_action_runner as runner
from valun import basis, endorse, flagship_mcp, mcp_server
from valun.agent import ValunAgent
from valun.client import FileStore

SHA_A = 'a' * 40
SHA_B = 'b' * 40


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
        self.comments.append({
            'id': 500 + len(self.posted),
            'user': {'login': 'github-actions[bot]', 'type': 'Bot'},
            'body': body,
            'html_url': f'https://github.com/{repo}/pull/{number}#issuecomment-{500 + len(self.posted)}',
        })
        return self.comments[-1]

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


class Wave68VouchAndMcpTests(unittest.TestCase):
    def test_native_valun_vouch_commit_binding_and_security_defenses(self):
        clean_pr = {
            'number': 42,
            'title': 'feat: add helper function',
            'body': 'Clean unit-tested contribution.',
            'user': {'login': 'newcomer', 'type': 'User'},
            'author_association': 'NONE',
            'head': {'sha': SHA_A},
        }
        clean_diff = (
            'diff --git a/src/util.py b/src/util.py\n--- a/src/util.py\n+++ b/src/util.py\n'
            '@@ -1 +1,2 @@\n def a(): return 1\n+def b(): return 2\n'
        )
        slop_diff = (
            'diff --git a/.aider.conf.yml b/.aider.conf.yml\nnew file mode 100644\n--- /dev/null\n+++ b/.aider.conf.yml\n'
            '@@ -0,0 +1 @@\n+model: gpt\n'
        )

        with tempfile.TemporaryDirectory() as td:
            ev_path = os.path.join(td, 'event.json')
            out_path = os.path.join(td, 'outputs.txt')
            sum_path = os.path.join(td, 'summary.md')
            base_env = {
                'INPUT_MODE': 'unified-gate',
                'INPUT_PAYEE': 'valun-auditor',
                'INPUT_SERVER': 'offline',
                'INPUT_POLICY_MODE': 'enforce',
                'INPUT_FAIL_ON_SLOP': 'true',
                'INPUT_POST_COMMENT': 'true',
                'GITHUB_REPOSITORY': 'acme/repo',
                'GITHUB_EVENT_PATH': ev_path,
                'GITHUB_OUTPUT': out_path,
                'GITHUB_STEP_SUMMARY': sum_path,
            }

            def run_ev(ev_obj, gh):
                Path(ev_path).write_text(json.dumps(ev_obj), encoding='utf-8')
                Path(out_path).write_text('', encoding='utf-8')
                rc = runner.main(env=base_env, out=io.StringIO(), gh_client=gh)
                return rc, _parse_outputs(out_path)

            # 1. Collaborator posts `/valun vouch` on clean PR -> pass_maintainer_vouch (rc=0 even in enforce mode!)
            gh = _FakeGh(clean_pr, clean_diff)
            rc, outs = run_ev({
                'issue': {'number': 42, 'pull_request': {'url': 'https://api.github.com/repos/acme/repo/pulls/42'}},
                'comment': {
                    'body': 'Looks clean!\n/valun vouch\n',
                    'author_association': 'COLLABORATOR',
                    'user': {'login': 'alice-maint', 'type': 'User'},
                },
            }, gh)
            self.assertEqual(rc, 0)
            self.assertEqual(outs['decision'], 'pass_maintainer_vouch')
            self.assertEqual(outs['ok'], 'true')
            self.assertEqual(len(gh.posted), 1)
            self.assertIn(f'<!-- valun-vouch:v1 sha={SHA_A} by=alice-maint -->', gh.posted[0][2])
            self.assertIn('decision=pass_endorsed_pr', gh.posted[0][2])

            # 2. Re-run on pull_request_target with SAME head.sha preserves collaborator vouch!
            rc2, outs2 = run_ev({'pull_request': clean_pr}, gh)
            self.assertEqual(rc2, 0)
            self.assertEqual(outs2['decision'], 'pass_maintainer_vouch')

            # 3. BAIT-AND-SWITCH DEFEAT: PR author pushes new commit (head.sha changes SHA_A -> SHA_B) -> vouch EXPIRES!
            pushed_pr = dict(clean_pr, head={'sha': SHA_B})
            gh_pushed = _FakeGh(pushed_pr, clean_diff, comments=gh.comments)
            rc3, outs3 = run_ev({'pull_request': pushed_pr}, gh_pushed)
            self.assertEqual(rc3, 1)
            self.assertEqual(outs3['decision'], 'needs_endorsement_or_bond')

            # 4. SLOP NEVER BYPASSED: collaborator posts `/valun vouch` on slop diff -> still reject_slop (rc=1)!
            gh_slop = _FakeGh(clean_pr, slop_diff)
            rc4, outs4 = run_ev({
                'issue': {'number': 42, 'pull_request': {'url': 'https://api.github.com/repos/acme/repo/pulls/42'}},
                'comment': {
                    'body': '/valun vouch',
                    'author_association': 'OWNER',
                    'user': {'login': 'alice-maint', 'type': 'User'},
                },
            }, gh_slop)
            self.assertEqual(rc4, 1)
            self.assertEqual(outs4['decision'], 'reject_slop')
            self.assertEqual(outs4['slop-detected'], 'true')

            # 5. Unauthorized outsider / bot / self-vouch / non-PR issue / normal discussion all refused safely!
            for label, ev_obj, expected_dec in [
                ('outsider', {
                    'issue': {'number': 42, 'pull_request': {}},
                    'comment': {'body': '/valun vouch', 'author_association': 'CONTRIBUTOR', 'user': {'login': 'rando', 'type': 'User'}},
                }, 'vouch_unauthorized'),
                ('bot', {
                    'issue': {'number': 42, 'pull_request': {}},
                    'comment': {'body': '/valun vouch', 'author_association': 'MEMBER', 'user': {'login': 'bot[bot]', 'type': 'Bot'}},
                }, 'vouch_unauthorized'),
                ('self', {
                    'issue': {'number': 42, 'pull_request': {}},
                    'comment': {'body': '/valun vouch', 'author_association': 'COLLABORATOR', 'user': {'login': 'newcomer', 'type': 'User'}},
                }, 'vouch_self_refused'),
                ('non_pr', {
                    'issue': {'number': 9},
                    'comment': {'body': '/valun vouch', 'author_association': 'OWNER', 'user': {'login': 'alice-maint', 'type': 'User'}},
                }, 'ignored_non_pr'),
                ('prose_quote', {
                    'issue': {'number': 42, 'pull_request': {}},
                    'comment': {'body': 'You can type `/valun vouch` later.', 'author_association': 'OWNER', 'user': {'login': 'alice-maint', 'type': 'User'}},
                }, 'ignored_comment'),
            ]:
                gh_chk = _FakeGh(clean_pr, clean_diff)
                rc_chk, outs_chk = run_ev(ev_obj, gh_chk)
                self.assertEqual(rc_chk, 0, label)
                self.assertEqual(outs_chk['decision'], expected_dec, label)
                self.assertEqual(len(gh_chk.posted), 0, label)

            # 6. Attacker spoofing <!-- valun-vouch:v1 ... --> in non-bot comment is IGNORED!
            spoof = [{
                'id': 999,
                'user': {'login': 'newcomer', 'type': 'User'},
                'body': f'<!-- valun-gate -->\n<!-- valun-vouch:v1 sha={SHA_A} by=alice-maint -->',
            }]
            gh_spoof = _FakeGh(clean_pr, clean_diff, comments=spoof)
            rc_sp, outs_sp = run_ev({'pull_request': clean_pr}, gh_spoof)
            self.assertEqual(rc_sp, 1)
            self.assertEqual(outs_sp['decision'], 'needs_endorsement_or_bond')

    def test_mcp_valun_endorse_verify_and_js_python_parity(self):
        sk_a = '11' * 32
        sk_b = '22' * 32
        now_ms = 1796396400000  # 2026-12-04T15:00:00Z
        exp = '2026-12-10T00:00:00.000Z'
        h1 = endorse.sign_endorsement_hop({
            'network': 'valun-testnet-1',
            'chain_id': 'vend_0011223344556677',
            'hop_index': 1,
            'origin_ref': 'fitzss/valun-open#14',
            'endorser_handle': 'alice-dev',
            'endorsee_handle': 'bob-dev',
            'amount_micro_credits': 800_000,
            'purpose': 'vouch_pr',
            'target_ref': 'huggingface/tokenizers#12',
            'expires_at': exp,
        }, sk_a)
        h2 = endorse.sign_endorsement_hop({
            'network': 'valun-testnet-1',
            'chain_id': 'vend_0011223344556677',
            'hop_index': 2,
            'prev_hop_sha256': endorse.endorse_hop_digest(h1),
            'origin_ref': 'fitzss/valun-open#14',
            'endorser_handle': 'bob-dev',
            'endorsee_handle': 'alice-dev',
            'amount_micro_credits': 100_000,
            'purpose': 'pay_peer',
            'target_ref': 'acme/repo#7',
            'expires_at': exp,
        }, sk_b)

        with tempfile.TemporaryDirectory() as td:
            srv = mcp_server.McpServer(ValunAgent(FileStore(str(Path(td) / 'p.json'))), approvals='none', toolset='gate')
            listed = srv.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}})['result']['tools']
            self.assertEqual([t['name'] for t in listed], list(flagship_mcp.GATE_TOOL_NAMES))
            self.assertIn('valun_endorse_verify', [t['name'] for t in listed])

            call_res = flagship_mcp.dispatch_flagship_mcp_tool(
                'valun_endorse_verify',
                {'hops': [h1, h2], 'public_key': basis.public_key(bytes.fromhex(sk_a)).hex(), 'target_ref': 'acme/repo#7'},
                now_ms=now_ms,
            )
            self.assertFalse(call_res['isError'])
            sc = call_res['structuredContent']
            self.assertTrue(sc['ok'])
            self.assertEqual(sc['hop_count'], 2)
            self.assertEqual(sc['velocity_bps'], 11250)
            self.assertTrue(sc['loop_closed'])

        # Byte-identical schema + output parity with JS
        payload = json.dumps({
            'tools': flagship_mcp.gate_mcp_tools(),
            'hops': [h1, h2],
            'pk': basis.public_key(bytes.fromhex(sk_a)).hex(),
            'now_ms': now_ms,
            'py_res': sc,
        })
        js_code = (
            "import {gateMcpTools, dispatchFlagshipMcpTool} from './js/src/flagship_mcp.js';"
            "const d = JSON.parse(process.argv[1]);"
            "const r = await dispatchFlagshipMcpTool('valun_endorse_verify', {hops: d.hops, public_key: d.pk, target_ref: 'acme/repo#7'}, {nowMs: d.now_ms});"
            "console.log(JSON.stringify({schemaEq: JSON.stringify(gateMcpTools()) === JSON.stringify(d.tools), outEq: JSON.stringify(r.structuredContent) === JSON.stringify(d.py_res)}));"
        )
        res = json.loads(subprocess.check_output(['node', '--input-type=module', '-e', js_code, payload], cwd=str(ROOT), text=True, encoding='utf-8'))
        self.assertTrue(res['schemaEq'], 'Python & JS gate_mcp_tools schemas (6 tools since Wave 75) must match byte-for-byte')
        self.assertTrue(res['outEq'], 'Python & JS valun_endorse_verify outputs must match byte-for-byte')


if __name__ == '__main__':
    unittest.main()
