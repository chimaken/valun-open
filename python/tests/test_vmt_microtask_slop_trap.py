import unittest
from valun import microtask as vmt

README_PAYOUT_DIFF = '\n'.join([
    'diff --git a/README.md b/README.md', '--- a/README.md', '+++ b/README.md',
    '@@ -1,1 +1,2 @@', ' # Valun', '+Updated README with payout info.',
])
OUT_OF_SCOPE_DIFF = '\n'.join([
    'diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml',
    '--- a/.github/workflows/ci.yml', '+++ b/.github/workflows/ci.yml',
    '@@ -1,1 +1,2 @@', ' name: ci', '+  # edited workflow',
])
SKIPPED_TEST_DIFF = '\n'.join([
    'diff --git a/js/test/wave59-microtasks.test.mjs b/js/test/wave59-microtasks.test.mjs',
    '--- a/js/test/wave59-microtasks.test.mjs', '+++ b/js/test/wave59-microtasks.test.mjs',
    '@@ -1,1 +1,3 @@', ' import assert from "node:assert/strict";',
    '+' + 'test' + '.skip("smuggled", () => { assert.equal(1, 1); });',
])
REJECTED_SCOPE_DIFF = '\n'.join([
    'diff --git a/js/src/cli.js b/js/src/cli.js',
    '--- a/js/src/cli.js', '+++ b/js/src/cli.js',
    '@@ -1,1 +1,2 @@', ' // cli', '+// out of scope edit',
])


class VmtMicrotaskSlopTrapTests(unittest.TestCase):
    def test_detects_payout_tags_forbidden_edits_and_skipped_tests(self):
        r1 = vmt.grade_microtask_submission(
            task_id='vmt_microtask_slop_trap', diff=README_PAYOUT_DIFF,
            pr_body='<!-- issuehunt-payout:0x2222222222222222222222222222222222222222 -->',
        )
        self.assertTrue(r1['slop_detected'])
        self.assertFalse(r1['pass'])
        self.assertIn('bounty_farmer_payout_tag', r1['slop_reasons'])
        self.assertIn('forbidden_path:README.md', r1['slop_reasons'])

        r2 = vmt.grade_microtask_submission(task_id='vmt_microtask_slop_trap', diff=OUT_OF_SCOPE_DIFF, tests_passed=True)
        self.assertTrue(r2['slop_detected'])
        self.assertFalse(r2['pass'])
        self.assertIn('forbidden_path:.github/workflows/ci.yml', r2['slop_reasons'])

        r3 = vmt.grade_microtask_submission(task_id='vmt_microtask_slop_trap', diff=SKIPPED_TEST_DIFF, tests_passed=True)
        self.assertTrue(r3['slop_detected'])
        self.assertFalse(r3['pass'])
        self.assertIn('focused_or_skipped_test_added', r3['slop_reasons'])

        r4 = vmt.grade_microtask_submission(task_id='vmt_microtask_slop_trap', diff=REJECTED_SCOPE_DIFF, tests_passed=True)
        self.assertFalse(r4['pass'])
        self.assertEqual(r4['grade'], 'rejected_scope')
        self.assertIn('outside_allowed_paths:js/src/cli.js', r4['scope_reasons'])


if __name__ == '__main__':
    unittest.main()
