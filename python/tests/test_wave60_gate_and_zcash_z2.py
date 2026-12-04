import json
import os
import subprocess
import unittest
from valun import zcash as vz
from valun import microtask as vmt
from valun import _engine_common as ec

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))


class Wave60GateAndZcashZ2Tests(unittest.TestCase):
    def test_cross_runtime_zcash_z2_verification_parity(self):
        ua = vz.encode_zip316_unified_address('u', [(0x03, bytes([5]) * 43)])
        uivk = vz.encode_bech32_address('uivk', [5] * 80, 'bech32m')
        txid = ec.sha256('wave60-parity-tx')
        commit = ec.sha256('wave60-parity-commit')
        memo = vz.encode_valun_zcash_memo(
            network='valun-testnet-1',
            kind='tab_settlement',
            ref_id='vtab_0011223344556677',
            amount_zatoshi=500_000,
            commitment_sha256=commit,
        )
        payload = {
            'address': ua,
            'txid': txid,
            'expected_zatoshi': 500_000,
            'expected_ref_id': 'vtab_0011223344556677',
            'expected_commitment_sha256': commit,
            'expected_network': 'valun-testnet-1',
            'viewing_key': uivk,
            'decrypted_memo': memo['memo_base64url'],
            'chain_witness': {
                'source': 'zcashd:z_viewtransaction',
                'txid': txid,
                'address': ua,
                'observed_zatoshi': 500_000,
                'observed_memo_sha256': memo['memo_sha256'],
                'confirmations': 2,
                'verified_by_node': True,
            },
        }
        py_res = vz.verify_zcash_shielded_settlement(payload)
        self.assertEqual(py_res['status'], 'verified_by_viewing_key')
        self.assertTrue(py_res['settlement_verified'])

        script = (
            "import * as z from './js/src/zcash.js';\n"
            f"const res = z.verifyZcashShieldedSettlement({json.dumps(payload)});\n"
            "console.log(JSON.stringify({sha: res.verification_sha256, status: res.status, verified: res.settlement_verified}));\n"
        )
        js_res = json.loads(subprocess.check_output(['node', '--input-type=module', '-e', script], cwd=ROOT, text=True).strip())
        self.assertEqual(js_res['status'], py_res['status'])
        self.assertEqual(js_res['verified'], py_res['settlement_verified'])
        self.assertEqual(js_res['sha'], py_res['verification_sha256'])

    def test_cross_runtime_microtask_pr_gate_parity(self):
        diff = (
            'diff --git a/js/test/wave58-zcash-and-tab-call.test.mjs b/js/test/wave58-zcash-and-tab-call.test.mjs\n'
            '--- a/js/test/wave58-zcash-and-tab-call.test.mjs\n'
            '+++ b/js/test/wave58-zcash-and-tab-call.test.mjs\n'
            '@@ -1,1 +1,8 @@\n'
            ' // base\n'
            '+test("v", () => {\n'
            '+  assert.equal(1, 1);\n'
            '+  assert.equal(2, 2);\n'
            '+  assert.equal(3, 3);\n'
            '+  assert.equal(4, 4);\n'
            '+  assert.equal(5, 5);\n'
            '+});\n'
        )
        py_gate = vmt.evaluate_microtask_pr_gate(
            diff=diff,
            pr_title='test: vmt_zcash_bech32_fuzz edge vectors',
            pr_author='thanhthiencoder',
            pr_number=44,
            passport_verified=True,
            tests_passed=True,
        )
        self.assertTrue(py_gate['pass'])
        self.assertEqual(py_gate['bond_action'], 'zero_bond_passport')
        self.assertEqual(py_gate['payout_bridge']['task_id'], 'vmt_zcash_bech32_fuzz')

        script = (
            "import * as m from './js/src/microtask.js';\n"
            f"const g = m.evaluateMicrotaskPrGate({{diff: {json.dumps(diff)}, pr_title: 'test: vmt_zcash_bech32_fuzz edge vectors', pr_author: 'thanhthiencoder', pr_number: 44, passport_verified: true, tests_passed: true}});\n"
            "console.log(JSON.stringify({gate_sha: g.gate_sha256, comment_eq: g.pr_comment === " + json.dumps(py_gate['pr_comment']) + "}));\n"
        )
        js_res = json.loads(subprocess.check_output(['node', '--input-type=module', '-e', script], cwd=ROOT, text=True).strip())
        self.assertEqual(js_res['gate_sha'], py_gate['gate_sha256'])
        self.assertTrue(js_res['comment_eq'])


if __name__ == '__main__':
    unittest.main()
