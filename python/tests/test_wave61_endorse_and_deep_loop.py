import io
import json
import unittest
from contextlib import redirect_stdout
from valun import basis, endorse, cli
from valun.microtask import CURATED_VALUN_MICROTASKS


class TestWave61EndorseAndLoop(unittest.TestCase):
    def test_three_hop_endorse_chain_velocity_and_tamper(self):
        s1, s2, s3 = basis.generate_secret(), basis.generate_secret(), basis.generate_secret()
        exp = '2027-01-01T00:00:00.000Z'
        cid = 'vend_a1b2c3d4e5f60718'
        h1 = endorse.sign_endorsement_hop({
            'chain_id': cid, 'hop_index': 1, 'prev_hop_sha256': '0' * 64,
            'origin_ref': 'fitzss/valun-open#43', 'endorser_handle': 'alice-dev', 'endorsee_handle': 'bob-agent',
            'amount_micro_credits': 100_000, 'purpose': 'relay_bounty', 'target_ref': 'alice/mcp-tool#12', 'expires_at': exp,
        }, s1)
        self.assertTrue(endorse.verify_endorsement_hop(h1))
        h2 = endorse.sign_endorsement_hop({
            'chain_id': cid, 'hop_index': 2, 'prev_hop_sha256': endorse.endorse_hop_digest(h1),
            'origin_ref': 'fitzss/valun-open#43', 'endorser_handle': 'bob-agent', 'endorsee_handle': 'carol-oss',
            'amount_micro_credits': 100_000, 'purpose': 'vouch_pr', 'target_ref': 'carol/lib#5', 'expires_at': exp,
        }, s2)
        h3 = endorse.sign_endorsement_hop({
            'chain_id': cid, 'hop_index': 3, 'prev_hop_sha256': endorse.endorse_hop_digest(h2),
            'origin_ref': 'fitzss/valun-open#43', 'endorser_handle': 'carol-oss', 'endorsee_handle': 'alice-dev',
            'amount_micro_credits': 100_000, 'purpose': 'pay_peer', 'target_ref': 'alice/mcp-tool#19', 'expires_at': exp,
        }, s3)
        res = endorse.verify_endorsement_chain([h1, h2, h3])
        self.assertTrue(res['ok'])
        self.assertEqual(res['hop_count'], 3)
        self.assertEqual(res['velocity_multiplier'], 3.0)
        self.assertTrue(res['loop_closed'])
        self.assertEqual(res['parties'], ['alice-dev', 'bob-agent', 'carol-oss', 'alice-dev'])

        tampered = dict(h2, amount_micro_credits=99_999)
        self.assertFalse(endorse.verify_endorsement_hop(tampered))
        self.assertFalse(endorse.verify_endorsement_chain([h1, tampered])['ok'])

    def test_cli_endorse_and_curated_github_issues(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(['endorse', '--from', 'alice-dev', '--to', 'bob-agent', '--purpose', 'relay_bounty', '--target', 'alice/repo#7', '--json'])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data['protocol'], 'valun-endorse/1')
        self.assertTrue(endorse.verify_endorsement_hop(data['hop']))
        open_tasks = [t for t in CURATED_VALUN_MICROTASKS if t.get('status') == 'open']
        self.assertEqual([t['issue_number'] for t in open_tasks], [43, 44, 45, 46, 47, 48, 49, 50, 51])


if __name__ == '__main__':
    unittest.main()
