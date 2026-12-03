import {test} from 'node:test';
import assert from 'node:assert/strict';
import * as mt from '../src/microtask.js';
import {runCli} from '../src/cli.js';

const SLOP_DIFF = [
  'diff --git a/README.md b/README.md',
  '--- a/README.md',
  '+++ b/README.md',
  '@@ -1,1 +1,3 @@',
  ' # Valun',
  '+## Solution',
  '+Updated README.',
].join('\n');

const SLOP_BODY = 'Updated `README.md` to address the reported issue\n<!-- algora-payout:0x1111111111111111111111111111111111111111 -->';

const CLEAN_DIFF = [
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
].join('\n');

test('JS microtask anti-slop grader, reputation ladder, and $16 velocity simulator', () => {
  assert.equal(mt.CURATED_VALUN_MICROTASKS.length, 10);
  const sim = mt.simulateMicrotaskEconomy({reserve_usd: 16, task_cents: 2, velocity: 5});
  assert.equal(sim.cash_only_commits, 800);
  assert.equal(sim.loop_cleared_commits, 4000);
  assert.equal(mt.evaluateReputationTier({verified_tasks: 3, slop_forfeits: 0}).tier, 'tier_1_passport');
  assert.equal(mt.evaluateReputationTier({verified_tasks: 10, slop_forfeits: 0}).tier, 'tier_2_underwriter');

  const slop = mt.gradeMicrotaskSubmission({task_id: 'vmt_zcash_bech32_fuzz', diff: SLOP_DIFF, pr_body: SLOP_BODY});
  assert.equal(slop.pass, false);
  assert.equal(slop.slop_detected, true);
  assert.equal(slop.bond_action, 'forfeit_recommended');
  assert.ok(slop.slop_reasons.includes('bounty_farmer_payout_tag'));

  const clean = mt.gradeMicrotaskSubmission({task_id: 'vmt_zcash_bech32_fuzz', diff: CLEAN_DIFF, tests_passed: true});
  assert.equal(clean.pass, true);
  assert.equal(clean.grade, 'verified_pass');
  assert.equal(clean.slop_detected, false);
});

test('JS CLI: valun task next, grade --demo-slop/--demo-clean, init, and tier', async () => {
  const nextOut = [];
  assert.equal(await runCli(['task', 'next', '--json'], {out: s => nextOut.push(s)}), 0);
  assert.equal(JSON.parse(nextOut.join('\n')).task_id, 'vmt_zcash_bech32_fuzz');

  const slopOut = [];
  assert.equal(await runCli(['task', 'grade', '--task-id', 'vmt_zcash_bech32_fuzz', '--demo-slop', '--json'], {out: s => slopOut.push(s)}), 1);
  assert.equal(JSON.parse(slopOut.join('\n')).slop_detected, true);

  const cleanOut = [];
  assert.equal(await runCli(['task', 'grade', '--task-id', 'vmt_zcash_bech32_fuzz', '--demo-clean', '--json'], {out: s => cleanOut.push(s)}), 0);
  assert.equal(JSON.parse(cleanOut.join('\n')).pass, true);

  const tierOut = [];
  assert.equal(await runCli(['task', 'tier', '--verified', '12', '--forfeits', '0'], {out: s => tierOut.push(s)}), 0);
  assert.equal(JSON.parse(tierOut.join('\n')).tier, 'tier_2_underwriter');
});
