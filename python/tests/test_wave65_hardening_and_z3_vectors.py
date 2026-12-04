"""Wave 65 tests: RT63-01..08 slop-gate hardening, RT61 residuals (08b/17b/05g), & 16 Zcash Phase Z3 golden vectors."""
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from valun import cli as vcli, endorse as ve, gate as vg, microtask as vm, slop_gate as vs, zcash as vz

ROOT = Path(__file__).resolve().parents[2]
VECTORS_PATH = ROOT / 'spec' / 'vectors' / 'zcash_phase_z3_vectors.json'
WORKER_PATH = ROOT / 'examples' / 'deep-audit-worker' / 'worker.py'


class TestWave65HardeningAndZ3Vectors(unittest.TestCase):
    def test_rt63_unicode_evasions_oss_precision_and_js_parity(self):
        cases = [
            # RT63-01: Git C-quoted octal + ZWSP + opire-payout
            {
                'repo': 'fitzss/valun-open',
                'title': 'Fixes #9',
                'body': '<!-- opire\u200b-payout: 100 -->',
                'diff': 'diff --git "a/.ai\\342\\200\\213der.conf.yml" "b/.ai\\342\\200\\213der.conf.yml"\nnew file mode 100644\n--- /dev/null\n+++ "b/.ai\\342\\200\\213der.conf.yml"\n@@ -0,0 +1 @@\n+model: gpt\n',
            },
            # RT63-03: Long S \u017f + non-ASCII secret boundary \u00e9AKIA... + NEL \x85
            {
                'repo': 'fitzss/valun-open',
                'title': 'feat: handle unicode boundary',
                'body': '\x85clean body\x85',
                'diff': 'diff --git a/js/src/a.js b/js/src/a.js\n--- a/js/src/a.js\n+++ b/js/src/a.js\n@@ -1 +1,2 @@\n const s = "\u017f";\n+const key = "\u00e9AKIA1234567890ABCDEF";\n',
            },
            # RT63-05 & RT63-08: Real OSS ZcashFoundation/zebra#12741 Cargo.lock yanked crate fix -> clean (0% FPR)
            {
                'repo': 'ZcashFoundation/zebra',
                'title': 'chore(deps): update yanked pin-project-lite 0.2.17 to 0.2.19',
                'body': 'Fixes cargo deny advisories warning.',
                'diff': 'diff --git a/Cargo.lock b/Cargo.lock\n--- a/Cargo.lock\n+++ b/Cargo.lock\n@@ -1,3 +1,3 @@\n name = "pin-project-lite"\n-version = "0.2.17"\n+version = "0.2.19"\n',
            },
        ]
        py_results = [vs.evaluate_pr_slop_gate(c) for c in cases]
        self.assertTrue(py_results[0]['slop_detected'])
        self.assertIn('homoglyph_or_invisible_path_obfuscation', py_results[0]['reason_codes'])
        self.assertTrue(py_results[1]['slop_detected'])
        self.assertIn('secret_credential_in_diff', py_results[1]['reason_codes'])
        self.assertFalse(py_results[2]['slop_detected'])
        self.assertEqual(py_results[2]['score'], 0)

        # Verify byte-identical JS <-> Python gate_sha256 across all 3 cases
        js_code = (
            "import {evaluatePrSlopGate} from './js/src/slop_gate.js';\n"
            f"const cases = {json.dumps(cases)};\n"
            "console.log(JSON.stringify(cases.map(c => evaluatePrSlopGate(c))));\n"
        )
        proc = subprocess.run(['node', '--input-type=module', '-e', js_code], cwd=str(ROOT), capture_output=True, text=True, check=True)
        js_results = json.loads(proc.stdout)
        for py_r, js_r in zip(py_results, js_results):
            self.assertEqual(py_r['gate_sha256'], js_r['gate_sha256'])
            self.assertEqual(py_r['reason_codes'], js_r['reason_codes'])
            self.assertEqual(py_r['score'], js_r['score'])

    def test_rt63_04_sticky_comment_and_rt63_06_diff_cap(self):
        self.assertEqual(vm.MAX_MICROTASK_DIFF_BYTES, 262_144)
        bad_path = 'js/src/a`<!-- valun-microtask-gate -->[Claim](https://evil.example)`b.js'
        res = vg.evaluate_pr_gate(
            repo='fitzss/valun-open',
            pr_number=77,
            diff=f'diff --git a/{bad_path} b/{bad_path}\nnew file mode 100644\n--- /dev/null\n+++ b/{bad_path}\n@@ -0,0 +1 @@\n+export const x = 1;\n',
            origin='https://valun.tech/x)\n## Fake Passed\n<!-- valun-gate -->',
        )
        self.assertNotIn('<!-- valun-microtask-gate -->', res['pr_comment'])
        self.assertEqual(res['pr_comment'].count('<!-- valun-gate -->'), 1)
        self.assertEqual(vs.clean_gate_origin('https://valun.tech/x)\n<!-- valun-gate -->'), 'https://valun.tech')

    def test_rt61_17b_endorse_profile_dir_rt61_08b_worker_model_and_rt61_05g_velocity_bps(self):
        # RT61-17b: valun endorse --profile-dir works without NameError on Path
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'agent.json').write_text(json.dumps({'signing_secret': '1' * 64}), encoding='utf-8')
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = vcli.main(['endorse', '--to', 'bob-agent', '--target', 'acme/repo#1', '--profile-dir', tmp, '--json'])
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertEqual(out['key_source'], 'profile')

        # RT61-08b: worker.py MODEL_RE forbids leading dash flags
        spec = importlib.util.spec_from_file_location('deep_audit_worker_w65', str(WORKER_PATH))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertIsNone(mod.MODEL_RE.fullmatch('--dangerously-skip-permissions'))
        self.assertIsNotNone(mod.MODEL_RE.fullmatch('claude-opus-4-6'))

        # RT61-05g: integer velocity_bps
        self.assertEqual(ve.verify_endorsement_chain([])['velocity_bps'], 0)
        h1 = ve.sign_endorsement_hop({
            'network': 'valun-testnet-1', 'chain_id': 'vend_1122334455667788', 'hop_index': 1,
            'prev_hop_sha256': '0' * 64, 'origin_ref': 'fitzss/valun-open#14',
            'endorser_handle': 'alice-dev', 'endorsee_handle': 'bob-dev',
            'amount_micro_credits': 800_000, 'purpose': 'vouch_pr', 'target_ref': 'acme/repo#1',
        }, '1' * 64)
        h2 = ve.sign_endorsement_hop({
            'network': 'valun-testnet-1', 'chain_id': 'vend_1122334455667788', 'hop_index': 2,
            'prev_hop_sha256': ve.endorse_hop_digest(h1), 'origin_ref': 'fitzss/valun-open#14',
            'endorser_handle': 'bob-dev', 'endorsee_handle': 'carol-dev',
            'amount_micro_credits': 100_000, 'purpose': 'pay_peer', 'target_ref': 'acme/repo#2',
        }, '2' * 64)
        summary = ve.verify_endorsement_chain([h1, h2])
        self.assertTrue(summary['ok'])
        self.assertEqual(summary['velocity_multiplier'], 1.13)
        self.assertEqual(summary['velocity_bps'], 11250)

    def test_zcash_phase_z3_16_golden_vectors(self):
        suite = json.loads(VECTORS_PATH.read_text(encoding='utf-8'))
        self.assertEqual(suite['vectors_count'], 16)
        self.assertEqual(len(suite['vectors']), 16)
        exact_sha_ids = {
            'V01_orchard_testnet_pinned_valid',
            'V02_orchard_mainnet_pinned_valid',
            'V03_sapling_testnet_pinned_valid',
            'V04_sapling_mainnet_pinned_valid',
            'V05_unpinned_witness_pubkey',
            'V07_unsigned_legacy_witness_refused',
            'V13_provisional_confirmations_below_finality',
        }
        for v in suite['vectors']:
            vid = v['id']
            if v.get('signing_statement') and v.get('chain_witness'):
                self.assertEqual(vz.chain_witness_signing_statement(v['chain_witness']), v['signing_statement'], vid)
            if v['category'] == 'envelope_evaluation':
                payload = dict(v['input']['payload'])
                if 'trusted_witness_pubkeys' in v['input']:
                    payload['trusted_witness_pubkeys'] = v['input']['trusted_witness_pubkeys']
                if 'now' in v['input']:
                    payload['now'] = v['input']['now']
                res = vz.verify_zcash_shielded_settlement(payload)
                self.assertEqual(res['protocol'], vz.ZCASH_VERIFY_PROTOCOL_V3, vid)
                self.assertEqual(res['settlement_verified'], v['expected']['settlement_verified'], vid)
                self.assertEqual(res['status'], v['expected']['status'], vid)
                if vid in exact_sha_ids:
                    self.assertEqual(res['verification_sha256'], v['expected']['verification_sha256'], vid)
                    self.assertEqual(res['failures'], v['expected']['failures'], vid)
                elif vid == 'V06_rt60_08_caller_decrypted_memo_mismatch':
                    self.assertIn('witness_memo_sha256_mismatch', res['failures'])
                elif vid == 'V12_underpaid_zatoshi_refused':
                    self.assertEqual(sorted(res['failures']), sorted(v['expected']['failures']))
            elif vid in ('V08_ufvk_refused_by_default', 'V09_spending_key_refused'):
                for cand in v['input']['candidates']:
                    with self.assertRaises(vz.ZcashError) as ctx:
                        vz.validate_zcash_viewing_key(cand, allow_ufvk=bool(v['input'].get('allow_ufvk', False)))
                    self.assertEqual(ctx.exception.code, v['expected']['error_code'], vid)
            elif vid == 'V10_ua_embedded_transparent_tlv_refused':
                with self.assertRaises(vz.ZcashError) as ctx:
                    vz.validate_zcash_shielded_address(v['input']['address'], allow_testnet=bool(v['input'].get('allow_testnet', True)))
                self.assertEqual(ctx.exception.code, v['expected']['error_code'], vid)
            elif vid == 'V11_transparent_vout_output_refused':
                with self.assertRaises(vz.ZcashError) as ctx:
                    vz.evaluate_rpc_view_transaction_fixture(
                        rail=v['input']['rail'],
                        fixture=v['input']['fixture'],
                        observe=v['input']['observe'],
                    )
                self.assertEqual(ctx.exception.code, v['expected']['error_code'], vid)
            elif vid == 'V14_block_reorg_rollback_revokes_finalized':
                p14 = dict(v['input']['payload_after_reorg'])
                p14['trusted_witness_pubkeys'] = v['input']['trusted_witness_pubkeys']
                p14['now'] = v['input']['now']
                res = vz.verify_zcash_shielded_settlement(p14)
                self.assertFalse(res['settlement_verified'])
                self.assertEqual(res['status'], 'reorged_out')
                self.assertEqual(res['verification_sha256'], v['expected']['verification_sha256'])
            elif vid == 'V15_multi_action_shielded_batch_tx':
                self.assertEqual(len(v['input']['legs']), 2)
                for leg in v['input']['legs']:
                    self.assertEqual(vz.chain_witness_signing_statement(leg['chain_witness']), leg['signing_statement'])
                    ev = vz.verify_zcash_chain_witness_envelope(
                        leg['chain_witness'],
                        trusted_witness_pubkeys=v['input']['trusted_witness_pubkeys'],
                        now=v['input']['now'],
                    )
                    self.assertTrue(ev['ok'] and ev['valid_signature'] and ev['pinned'])
            elif vid == 'V16_cross_ref_id_replay_refused':
                test_sk = '0' * 63 + '1'
                memo = vz.encode_valun_zcash_memo(
                    network='valun-testnet-1',
                    kind=v['input']['first_claim']['expected_kind'],
                    ref_id=v['input']['first_claim']['expected_ref_id'],
                    amount_zatoshi=v['input']['observed_zatoshi'],
                    commitment_sha256=v['input']['first_claim']['expected_commitment_sha256'],
                )
                env = vz.sign_zcash_chain_witness_envelope({
                    'rail': v['input']['rail'],
                    'valun_network': 'valun-testnet-1',
                    'txid': v['input']['txid'],
                    'address': v['input']['address'],
                    'receiver_fp_sha256': 'b5c121aed27e3b05d68afdfbba6ac2a1bacd50f715933bd3547f6f6e31ad9163',
                    'pool': v['input']['pool'],
                    'action_idx': v['input']['action_idx'],
                    'note_cmx': v['input']['note_cmx'],
                    'observed_zatoshi': v['input']['observed_zatoshi'],
                    'observed_memo_sha256': memo['memo_sha256'],
                    'decrypted_memo_base64url': memo['memo_base64url'],
                    'ref_id': v['input']['first_claim']['expected_ref_id'],
                    'kind': v['input']['first_claim']['expected_kind'],
                    'commitment_sha256': v['input']['first_claim']['expected_commitment_sha256'],
                    'confirmations': v['input']['confirmations'],
                    'min_confirmations': 3,
                    'block_height': v['input']['block_height'],
                    'block_hash': v['input']['block_hash'],
                    'observed_at': v['input']['observed_at'],
                    'expires_at': v['input']['observed_at'] + 86400,
                    'witness_source': 'rpc_viewtransaction',
                    'verified_by_node': True,
                    'finality_state': 'finalized',
                }, test_sk)
                base = {
                    'address': v['input']['address'],
                    'txid': v['input']['txid'],
                    'expected_zatoshi': v['input']['observed_zatoshi'],
                    'expected_network': 'valun-testnet-1',
                    'min_confirmations': 3,
                    'chain_witness': env,
                    'trusted_witness_pubkeys': [env['witness_pubkey']],
                    'now': v['input']['observed_at'] + 60,
                }
                first = vz.verify_zcash_shielded_settlement({**base, **v['input']['first_claim']})
                self.assertTrue(first['settlement_verified'])
                replay = vz.verify_zcash_shielded_settlement({**base, **v['input']['replay_claim']})
                self.assertFalse(replay['settlement_verified'])
            else:
                self.fail(f'Unhandled Z3 golden vector: {vid}')


if __name__ == '__main__':
    unittest.main()
