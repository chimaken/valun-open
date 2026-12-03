import json
import os
import subprocess
import unittest
from valun import microtask as vmt

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))

SLOP_DIFF = '\n'.join([
    'diff --git a/README.md b/README.md',
    '--- a/README.md',
    '+++ b/README.md',
    '@@ -1,1 +1,3 @@',
    ' # Valun',
    '+## Solution',
    '+Updated README.',
])
SLOP_BODY = 'Updated `README.md` to address the reported issue\n<!-- algora-payout:0x1111111111111111111111111111111111111111 -->'
CLEAN_DIFF = '\n'.join([
    'diff --git a/js/test/wave58-zcash-and-tab-call.test.mjs b/js/test/wave58-zcash-and-tab-call.test.mjs',
    '--- a/js/test/wave58-zcash-and-tab-call.test.mjs',
    '+++ b/js/test/wave58-zcash-and-tab-call.test.mjs',
    '@@ -1,1 +1,8 @@',
    ' import assert from "node:assert/strict";',
    '+test("v", () => {',
    '+  assert.equal(1, 1);',
    '+  assert.equal(2, 2);',
    '+  assert.equal(3, 3);',
    '+  assert.equal(4, 4);',
    '+  assert.equal(5, 5);',
    '+});',
])


class Wave59MicrotasksParityTests(unittest.TestCase):
    def test_reputation_ladder_and_velocity_simulator(self):
        self.assertEqual(len(vmt.CURATED_VALUN_MICROTASKS), 10)
        sim = vmt.simulate_microtask_economy(reserve_usd=16, task_cents=2, velocity=5)
        self.assertEqual(sim['cash_only_commits'], 800)
        self.assertEqual(sim['loop_cleared_commits'], 4000)
        self.assertEqual(vmt.evaluate_reputation_tier(verified_tasks=3, slop_forfeits=0)['tier'], 'tier_1_passport')
        self.assertEqual(vmt.evaluate_reputation_tier(verified_tasks=3, slop_forfeits=1)['tier'], 'tier_0_unverified')
        self.assertEqual(vmt.evaluate_reputation_tier(verified_tasks=10, slop_forfeits=0)['tier'], 'tier_2_underwriter')
        self.assertEqual(vmt.evaluate_reputation_tier(verified_tasks=25, slop_forfeits=0)['tier'], 'tier_3_counter')

    def test_cross_runtime_python_and_js_byte_identical_grading(self):
        py_slop = vmt.grade_microtask_submission(task_id='vmt_zcash_bech32_fuzz', diff=SLOP_DIFF, pr_body=SLOP_BODY)
        py_clean = vmt.grade_microtask_submission(task_id='vmt_zcash_bech32_fuzz', diff=CLEAN_DIFF, tests_passed=True)
        self.assertTrue(py_slop['slop_detected'])
        self.assertEqual(py_slop['bond_action'], 'forfeit_recommended')
        self.assertTrue(py_clean['pass'])
        self.assertEqual(py_clean['grade'], 'verified_pass')

        script = (
            "import * as mt from './js/src/microtask.js';\n"
            f"const jsSlop = mt.gradeMicrotaskSubmission({{task_id: 'vmt_zcash_bech32_fuzz', diff: {json.dumps(SLOP_DIFF)}, pr_body: {json.dumps(SLOP_BODY)}}});\n"
            f"const jsClean = mt.gradeMicrotaskSubmission({{task_id: 'vmt_zcash_bech32_fuzz', diff: {json.dumps(CLEAN_DIFF)}, tests_passed: true}});\n"
            "console.log(JSON.stringify({slop_sha_same: jsSlop.grade_sha256 === " + json.dumps(py_slop['grade_sha256'])
            + ", clean_sha_same: jsClean.grade_sha256 === " + json.dumps(py_clean['grade_sha256']) + "}));\n"
        )
        out = subprocess.check_output(['node', '--input-type=module', '-e', script], cwd=ROOT, text=True).strip()
        res = json.loads(out)
        self.assertTrue(res['slop_sha_same'])
        self.assertTrue(res['clean_sha_same'])


if __name__ == '__main__':
    unittest.main()
