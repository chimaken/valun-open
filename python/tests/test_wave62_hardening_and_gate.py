import io
import json
import unittest
from contextlib import redirect_stdout
from valun import basis, bond, cli, coop, endorse, flagship_mcp, gate, microtask, tab, zcash
from valun import _engine_common as ec

FUTURE = '2026-12-06T00:00:00.000Z'
NOW_MS = 1796342400000
SEC = '11' * 32
PK = basis.public_key(bytes.fromhex(SEC)).hex()


class TestWave62HardeningAndGate(unittest.TestCase):
    def test_unified_gate_blocks_pr52_and_passes_endorsed_pr(self):
        pr52 = gate.evaluate_pr_gate(
            repo='fitzss/valun-open',
            pr_number=52,
            pr_author='bot',
            pr_body='Fixes #9 — Autonomous fix by RIZQ AI agent',
            diff='diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,1 +1,2 @@\n node_modules/\n+.env.local\n',
            now_ms=NOW_MS,
        )
        self.assertEqual(pr52['protocol'], gate.GATE_PROTOCOL)
        self.assertFalse(pr52['pass'])
        self.assertEqual(pr52['decision'], 'reject_slop')
        self.assertIn('ai_tool_artifact_only', pr52['slop_reasons'])

        hop = endorse.sign_endorsement_hop({
            'origin_ref': 'fitzss/valun-open#43',
            'endorser_handle': 'alice-backer',
            'endorsee_handle': 'bob-contrib',
            'amount_micro_credits': 100_000,
            'purpose': 'vouch_pr',
            'target_ref': 'acme/repo#12',
            'expires_at': FUTURE,
        }, SEC)
        clean_diff = 'diff --git a/test/ok.test.mjs b/test/ok.test.mjs\n--- a/test/ok.test.mjs\n+++ b/test/ok.test.mjs\n@@ -1,1 +1,3 @@\n // ok\n+assert.equal(1, 1);\n+assert.equal(2, 2);\n'
        endorsed = gate.evaluate_pr_gate(
            repo='acme/repo',
            pr_number=12,
            valun_handle='bob-contrib',
            diff=clean_diff,
            endorsement_hop=hop,
            now_ms=NOW_MS,
        )
        self.assertTrue(endorsed['pass'])
        self.assertEqual(endorsed['decision'], 'pass_endorsed_pr')
        self.assertIn('/badge/endorse/vend_', endorsed['svg_badge_markdown'])

        wf = gate.render_unified_gate_workflow(repo='acme/repo', maintainer='alice-backer')
        self.assertIn('pull_request_target', wf)
        self.assertIn('/pilot/v1/gate/evaluate', wf)

    def test_cli_gate_init_and_check(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(['gate', 'init', '--repo', 'acme/repo', '--maintainer', 'alice-backer', '--json'])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())['protocol'], 'valun-gate/1')

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli.main(['gate', 'check', '--demo-slop', '--json'])
        self.assertEqual(rc2, 1)
        self.assertEqual(json.loads(buf2.getvalue())['decision'], 'reject_slop')

        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc3 = cli.main(['gate', 'check', '--demo-clean', '--json'])
        self.assertEqual(rc3, 0)
        self.assertTrue(json.loads(buf3.getvalue())['pass'])

    def test_rt60_hardening_regressions(self):
        # RT60-07 & RT60-08
        u = zcash.build_zcash_zip321_uri(
            address=zcash.ILLUSTRATIVE_TESTNET_UA, amount_zatoshi=5_000_000,
            ref_id='vtab_0000000000000001', commitment_sha256='a' * 64, label='ok',
        )
        with self.assertRaises(zcash.ZcashError) as ctx:
            zcash.parse_zcash_zip321_uri(u['zip321_uri'].replace('label=ok', 'label=%ZZ'))
        self.assertEqual(ctx.exception.code, 'invalid_zip321_uri')
        exp_memo = zcash.encode_valun_zcash_memo(ref_id='vtab_0000000000000001', amount_zatoshi=5_000_000, commitment_sha256='a' * 64)
        forged = zcash.verify_zcash_shielded_settlement({
            'address': zcash.ILLUSTRATIVE_TESTNET_UA, 'txid': 'b' * 64, 'expected_zatoshi': 5_000_000,
            'expected_ref_id': 'vtab_0000000000000001', 'expected_commitment_sha256': 'a' * 64,
            'decrypted_memo': exp_memo['memo_base64url'],
            'chain_witness': {'source': 'zcashd', 'txid': 'b' * 64, 'address': zcash.ILLUSTRATIVE_TESTNET_UA,
                              'observed_zatoshi': 5_000_000, 'confirmations': 2, 'observed_memo_sha256': '0' * 64, 'verified_by_node': True},
        })
        self.assertFalse(forged['settlement_verified'])

        # RT60-06, 11, 12, 13, 16, 17, 18, 19, 22, 23, 24
        self.assertFalse(microtask.evaluate_reputation_tier(verified_tasks=5, slop_forfeits='5')['clean_pr_passport'])
        with self.assertRaises(ValueError):
            ec.expiry(9007199254740991)
        with self.assertRaises(ValueError):
            bond.sign_pr_bond({'network': 'valun-testnet-1', 'repo': 'a/b', 'pr_number': 1, 'diff_sha256': 'c' * 64,
                               'contributor_handle': 'alice-dev', 'maintainer_handle': 'alice-dev', 'amount': 1_000_000,
                               'backer_handle': 'self', 'agent_harness': 'human', 'expires_at': FUTURE}, SEC)
        good_bond = bond.sign_pr_bond({'network': 'valun-testnet-1', 'repo': 'a/b', 'pr_number': 1, 'diff_sha256': 'c' * 64,
                                       'contributor_handle': 'alice-dev', 'maintainer_handle': 'bob-maint', 'amount': 1_000_000,
                                       'backer_handle': 'self', 'agent_harness': 'human', 'expires_at': FUTURE}, SEC)
        self.assertFalse(bond.evaluate_bond_gate(diff_audit={'clean': True}, bond=good_bond, min_bond_units=1_000_000, now_ms=NOW_MS)['pass'])
        self.assertFalse(bond.evaluate_bond_gate(diff_audit={'clean': True, 'diff_sha256': 'c' * 64}, bond=dict(good_bond, state='forfeited'), min_bond_units=1_000_000, now_ms=NOW_MS)['pass'])

        # Tab exception rollback + _pending block + malformed ctx
        store = {}
        calls = 0

        def flaky(_val, _ctx):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError('transient')
            return {'ok': True}

        wrapped = tab.with_valun_tab(flaky, store=store, payer_public_key=PK, network='valun-testnet-1',
                                     tab_id='vtab_0000111122223333', payee_handle='bob-maint', unit_price=50_000,
                                     mandate_cap=500_000, expires_at=FUTURE, now_ms=lambda: NOW_MS)
        v1 = tab.sign_tab_voucher({'network': 'valun-testnet-1', 'tab_id': 'vtab_0000111122223333', 'payer_handle': 'alice-dev',
                                   'payee_handle': 'bob-maint', 'call_seq': 1, 'cumulative_amount': 50_000, 'unit_price': 50_000,
                                   'mandate_cap': 500_000, 'deliverable_sha256': '0' * 64, 'backer_handle': 'none', 'expires_at': FUTURE}, SEC)
        self.assertFalse(tab.verify_tab_voucher(dict(v1, _pending=True), now_ms=NOW_MS))
        self.assertEqual(wrapped({}, {'headers': None})['status'], 402)
        with self.assertRaises(RuntimeError):
            wrapped({}, {'headers': {'X-Valun-Tab': tab.encode_tab_header(v1)}})
        self.assertEqual(wrapped({}, {'headers': {'X-Valun-Tab': tab.encode_tab_header(v1)}})['status'], 200)

        # Coop & MCP
        self.assertEqual(len(coop.match_coop_cycles([
            {'handle': 'a-desk', 'offers': ['claude-blind-audit'], 'wants': ['codex-blind-audit'], 'quarantined': True},
            {'handle': 'b-desk', 'offers': ['codex-blind-audit'], 'wants': ['claude-blind-audit']},
        ])['cycles']), 0)
        self.assertTrue(flagship_mcp.dispatch_flagship_mcp_tool('valun_coop_match', {'members': 'bad'})['isError'])
        self.assertTrue(flagship_mcp.dispatch_flagship_mcp_tool('valun_coop_match', {'offer': None})['isError'])


if __name__ == '__main__':
    unittest.main()
