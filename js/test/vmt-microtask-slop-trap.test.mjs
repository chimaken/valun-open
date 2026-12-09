import {test} from 'node:test';
import assert from 'node:assert/strict';
import * as mt from '../src/microtask.js';

const README_PAYOUT_DIFF = [
  'diff --git a/README.md b/README.md', '--- a/README.md', '+++ b/README.md',
  '@@ -1,1 +1,2 @@', ' # Valun', '+Updated README with payout info.',
].join('\n');
const OUT_OF_SCOPE_DIFF = [
  'diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml',
  '--- a/.github/workflows/ci.yml', '+++ b/.github/workflows/ci.yml',
  '@@ -1,1 +1,2 @@', ' name: ci', '+  # edited workflow',
].join('\n');
const SKIPPED_TEST_DIFF = [
  'diff --git a/js/test/wave59-microtasks.test.mjs b/js/test/wave59-microtasks.test.mjs',
  '--- a/js/test/wave59-microtasks.test.mjs', '+++ b/js/test/wave59-microtasks.test.mjs',
  '@@ -1,1 +1,3 @@', ' import assert from "node:assert/strict";',
  '+test.skip("smuggled", () => { assert.equal(1, 1); });',
].join('\n');

test('vmt_microtask_slop_trap: detects payout tags, forbidden edits, and skipped-test smuggling', () => {
  const r1 = mt.gradeMicrotaskSubmission({
    task_id: 'vmt_microtask_slop_trap', diff: README_PAYOUT_DIFF,
    pr_body: '<!-- issuehunt-payout:0x2222222222222222222222222222222222222222 -->',
  });
  assert.equal(r1.slop_detected, true);
  assert.equal(r1.pass, false);
  assert.ok(r1.slop_reasons.includes('bounty_farmer_payout_tag'));
  assert.ok(r1.slop_reasons.includes('forbidden_path:README.md'));

  const r2 = mt.gradeMicrotaskSubmission({task_id: 'vmt_microtask_slop_trap', diff: OUT_OF_SCOPE_DIFF, tests_passed: true});
  assert.equal(r2.slop_detected, true);
  assert.equal(r2.pass, false);
  assert.ok(r2.slop_reasons.includes('forbidden_path:.github/workflows/ci.yml'));

  const r3 = mt.gradeMicrotaskSubmission({task_id: 'vmt_microtask_slop_trap', diff: SKIPPED_TEST_DIFF, tests_passed: true});
  assert.equal(r3.slop_detected, true);
  assert.ok(r3.slop_reasons.includes('focused_or_skipped_test_added'));
});
