import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'python' / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

from valun import gate as vgate
from valun import zcash as vz
import gh_action_runner as runner


class _FakeGh:
    def __init__(self, pr_obj, diff_text):
        self._pr = pr_obj
        self._diff = diff_text
        self.comments = []

    def get_pull_request(self, repo, number):
        return self._pr

    def get_pull_request_diff(self, repo, number):
        return self._diff

    def list_issue_comments(self, repo, number):
        return []

    def create_issue_comment(self, repo, number, body):
        self.comments.append(body)
        return {'html_url': f'https://github.com/{repo}/pull/{number}#issuecomment-1'}


class Wave67Rt65HardeningTests(unittest.TestCase):
    def test_rt65_03_zip316_and_transparent_vout_refused(self):
        v10_ua = 'utest1j647exwh0ttp684j5asfutrxhq0tmntr4hdpnuhmmc8tfns7mz7ngmdl4axwcuwy37htn4khppz37ljuyv88a4z2mczf7dfkxlav4umejezsv4psydf9fpz88tdmkrwwak7nzsfvqpt'
        with self.assertRaises(vz.ZcashError) as ctx:
            vz.validate_zcash_shielded_address(v10_ua, allow_testnet=True)
        self.assertEqual(ctx.exception.code, 'ua_contains_transparent_receiver')

        v01_ua = 'utest1s9tgkxz3facm5lakztmrm7g062wxvq7kdd93w23kmr368h90wxjrc0la8cxwzfummn2wd2q3ql6t3nt77s5r3n3uflj8kz2e2sz5yrtk'
        self.assertEqual(vz.validate_zcash_shielded_address(v01_ua, allow_testnet=True)['pool'], 'unified')
        self.assertEqual(vz.validate_zcash_shielded_address(vz.ILLUSTRATIVE_TESTNET_UA, allow_testnet=True)['pool'], 'unified')

        with self.assertRaises(vz.ZcashError) as ctx2:
            vz.evaluate_rpc_view_transaction_fixture(
                rail='zcash-testnet',
                fixture={
                    'rawtransaction': {'txid': 'a' * 64, 'vout': [{'valueZat': 5_000_000, 'n': 0}]},
                    'viewtransaction': {'txid': 'a' * 64, 'outputs': [{'pool': 'orchard', 'outgoing': False}]},
                },
                observe={'address': v01_ua, 'txid': 'a' * 64},
            )
        self.assertEqual(ctx2.exception.code, 'transparent_output_refused')

    def test_rt65_04_action_runner_256k_head_pad_and_workflow_hardening(self):
        # 70 KiB substantive code head padding ahead of .aider.conf.yml MUST be caught (rc=1, slop-detected=true).
        code_pad = (
            'diff --git a/src/pad.py b/src/pad.py\nnew file mode 100644\n--- /dev/null\n+++ b/src/pad.py\n'
            '@@ -0,0 +1,1100 @@\n'
            + '\n'.join(f'+def helper_{i}(x): return x + {i}  # padding_0123456789abcdef0123456789' for i in range(1100))
            + '\n'
        )
        aider_tail = (
            'diff --git a/.aider.conf.yml b/.aider.conf.yml\nnew file mode 100644\n--- /dev/null\n+++ b/.aider.conf.yml\n'
            '@@ -0,0 +1 @@\n+model: gpt-4\n'
        )
        full_diff = code_pad + aider_tail
        self.assertGreater(len(full_diff.encode('utf-8')), 70_000)

        with tempfile.TemporaryDirectory() as td:
            ev_path = Path(td) / 'event.json'
            out_path = Path(td) / 'gh_out.txt'
            ev_path.write_text(json.dumps({
                'pull_request': {
                    'number': 77,
                    'title': 'fix: helper utilities',
                    'body': 'Adds helper utilities.',
                    'author_association': 'NONE',
                    'user': {'login': 'botdev', 'type': 'User'},
                }
            }), encoding='utf-8')
            env = {
                'INPUT_MODE': 'unified-gate',
                'INPUT_SERVER': 'offline',
                'INPUT_PAYEE': 'valun-auditor',
                'INPUT_POLICY_MODE': 'advisory',
                'INPUT_FAIL_ON_SLOP': 'true',
                'INPUT_POST_COMMENT': 'false',
                'GITHUB_REPOSITORY': 'acme/repo',
                'GITHUB_EVENT_PATH': str(ev_path),
                'GITHUB_OUTPUT': str(out_path),
            }
            buf = io.StringIO()
            rc = runner.run_unified_gate(
                env,
                buf,
                gh_client=_FakeGh({
                    'number': 77,
                    'title': 'fix: helper utilities',
                    'body': 'Adds helper utilities.',
                    'author_association': 'NONE',
                    'user': {'login': 'botdev', 'type': 'User'},
                }, full_diff),
            )
            self.assertEqual(rc, 1)
            out_text = out_path.read_text(encoding='utf-8')
            self.assertIn('"slop_detected": true', out_text)
            self.assertIn('"decision": "reject_slop"', out_text)

        # render_unified_gate_workflow enforces 262144 cap, clean_gate_origin, and strict semver version.
        yaml = vgate.render_unified_gate_workflow(
            repo='acme/sdk',
            maintainer='alice-dev',
            origin='https://valun.tech/injected\nfoo',
            version='0.9.10',
        )
        self.assertIn('const ORIGIN = "https://valun.tech";', yaml)
        self.assertIn('Math.min(rawBuf.length, 262144)', yaml)
        self.assertNotIn('slice(0, 65536)', yaml)
        self.assertIn("'User-Agent': 'valun-gate/0.9.10'", yaml)
        with self.assertRaises(vgate.GateError) as vctx:
            vgate.render_unified_gate_workflow(repo='acme/sdk', maintainer='alice-dev', version="0.9.9'; evil()")
        self.assertEqual(vctx.exception.code, 'invalid_field')

    def test_rt65_07_binary_diff_normalization_and_sorted_slop_reasons(self):
        bin_diff = '\n'.join([
            'diff --git a/assets/logo.png b/assets/logo.png',
            'index 1111111..2222222 100644',
            'Binary files a/assets/logo.png and b/assets/logo.png differ',
        ])
        r_bin = vgate.evaluate_pr_gate(repo='pydantic/pydantic-ai', pr_number=16238, diff=bin_diff)
        self.assertIn('binary_diff', r_bin['scope_reasons'])
        self.assertFalse(any(' at line ' in s for s in r_bin['scope_reasons']))

        slop_diff = 'diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1,2 @@\n # App\n+<!-- opire-payout: 100 -->\n'
        r_slop = vgate.evaluate_pr_gate(
            repo='fitzss/valun-open',
            pr_number=16,
            pr_title='fix: solve vmt_microtask_slop_trap #9',
            pr_body='Closes #9. Wallet 0x1234567890abcdef1234567890abcdef12345678',
            diff=slop_diff,
        )
        self.assertTrue(r_slop['slop_detected'])
        self.assertEqual(r_slop['slop_reasons'], sorted(r_slop['slop_reasons']))


if __name__ == '__main__':
    unittest.main()
