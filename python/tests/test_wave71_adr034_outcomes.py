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

from valun import basis as vb
from valun import _engine_common as vec
from valun import endorse as vend
from valun import flagship_mcp as fmcp
import gh_action_runner as runner


class _MockGitHub:
    def __init__(self, pr, diff=''):
        self._pr = pr
        self._diff = diff

    def get_pull_request(self, repo, number):
        return dict(self._pr)

    def get_pull_request_diff(self, repo, number):
        return self._diff


class TestWave71Adr034Outcomes(unittest.TestCase):
    def test_post_merge_reverted_and_mcp_parity(self):
        self.assertIn('post_merge_reverted', vend.PR_OUTCOMES)
        secret = vb.generate_secret()
        revert_sha = 'd' * 40
        o = vend.sign_pr_outcome({
            'chain_id': 'vend_1111222233334444',
            'hop_index': 1,
            'target_ref': 'acme/repo#42',
            'outcome': 'post_merge_reverted',
            'attester_handle': 'oss-maint',
            'evidence_sha256': vec.sha256(revert_sha),
        }, secret)
        self.assertTrue(vend.verify_pr_outcome(o))
        resp = fmcp.dispatch_flagship_mcp_tool('valun_endorse_verify', {'outcome': o, 'target_ref': 'acme/repo#42'})
        self.assertFalse(resp['isError'])
        self.assertTrue(resp['structuredContent']['ok'])
        self.assertEqual(resp['structuredContent']['outcome_sha256'], vend.pr_outcome_digest(o))

    def test_action_record_outcome_zero_secret_and_secret_boundary(self):
        secret = vb.generate_secret()
        head_sha = 'a' * 40
        pr_data = {
            'number': 42,
            'state': 'closed',
            'merged': True,
            'merged_at': '2026-12-04T18:00:00Z',
            'head': {'sha': head_sha},
        }
        endorse_resp = {
            'independent': {
                'chains': [{
                    'chain_id': 'vend_1111222233334444',
                    'hops': [{'hop_index': 1, 'purpose': 'vouch_pr', 'target_ref': 'acme/repo#42', 'endorser_handle': 'prudent-house'}],
                }],
            },
            'operator_and_team': {'chains': []},
            'unknown': {'chains': []},
        }
        with tempfile.TemporaryDirectory() as tmp:
            ev_path = os.path.join(tmp, 'event.json')
            out_path = os.path.join(tmp, 'outputs.txt')
            sum_path = os.path.join(tmp, 'summary.md')
            with open(ev_path, 'w', encoding='utf-8') as f:
                json.dump({'action': 'closed', 'pull_request': pr_data}, f)

            # 1. Zero-secret dry-run works safely on pull_request_target
            buf = io.StringIO()
            rc = runner.main(
                env={
                    'INPUT_MODE': 'record-outcome',
                    'INPUT_SERVER': 'https://valun.tech',
                    'GITHUB_EVENT_NAME': 'pull_request_target',
                    'GITHUB_EVENT_PATH': ev_path,
                    'GITHUB_REPOSITORY': 'acme/repo',
                    'GITHUB_OUTPUT': out_path,
                    'GITHUB_STEP_SUMMARY': sum_path,
                },
                out=buf,
                gh_client=_MockGitHub(pr_data),
                http_get=lambda u: endorse_resp,
            )
            self.assertEqual(rc, 0)
            out_text = Path(out_path).read_text(encoding='utf-8')
            self.assertIn('merged', out_text)
            self.assertIn('--head-sha ' + head_sha, out_text)

            # 2. Secret mode on pull_request_target MUST fail closed with exit 2 (unsafe_event_for_secret_mode)
            prof_json = json.dumps({'participant_id': 'vp_0123456789ab', 'handle': 'oss-maint', 'secret': secret.hex()})
            buf2 = io.StringIO()
            rc2 = runner.main(
                env={
                    'INPUT_MODE': 'record-outcome',
                    'INPUT_SERVER': 'https://valun.tech',
                    'INPUT_VALUN_PROFILE_JSON': prof_json,
                    'GITHUB_EVENT_NAME': 'pull_request_target',
                    'GITHUB_EVENT_PATH': ev_path,
                    'GITHUB_REPOSITORY': 'acme/repo',
                },
                out=buf2,
                gh_client=_MockGitHub(pr_data),
                http_get=lambda u: endorse_resp,
            )
            self.assertEqual(rc2, 2)
            self.assertIn('unsafe_event_for_secret_mode', buf2.getvalue())

            # 3. Secret mode on workflow_dispatch signs valun-pr-outcome/1 with pinned head_sha and POSTs cleanly
            posted = []
            buf3 = io.StringIO()
            rc3 = runner.main(
                env={
                    'INPUT_MODE': 'record-outcome',
                    'INPUT_SERVER': 'https://valun.tech',
                    'INPUT_PR_NUMBER': '42',
                    'INPUT_VALUN_PROFILE_JSON': prof_json,
                    'GITHUB_EVENT_NAME': 'workflow_dispatch',
                    'GITHUB_EVENT_PATH': ev_path,
                    'GITHUB_REPOSITORY': 'acme/repo',
                    'GITHUB_OUTPUT': out_path,
                },
                out=buf3,
                gh_client=_MockGitHub(pr_data),
                http_get=lambda u: endorse_resp,
                http_post=lambda u, b: (posted.append((u, b)), {'ok': True, 'canonical': True})[1],
            )
            self.assertEqual(rc3, 0)
            self.assertEqual(len(posted), 1)
            self.assertEqual(posted[0][0], 'https://valun.tech/pilot/v1/endorse/outcome')
            self.assertEqual(posted[0][1]['outcome'], 'merged')
            self.assertEqual(posted[0][1]['head_sha'], head_sha)
            self.assertTrue(vend.verify_pr_outcome({k: v for k, v in posted[0][1].items() if k != 'head_sha'}))


if __name__ == '__main__':
    unittest.main()
