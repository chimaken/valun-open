import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {Pilot, PilotStore, PILOT_DENOMINATION} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {
  CURATED_VALUN_MICROTASKS, evaluateReputationTier, gradeMicrotaskSubmission,
  simulateMicrotaskEconomy, listMicrotasks,
} from '../lib/pilot/microtasks.mjs';

const SLOP_README_DIFF = [
  'diff --git a/README.md b/README.md',
  '--- a/README.md',
  '+++ b/README.md',
  '@@ -1,2 +1,5 @@',
  ' # Valun',
  '+## Bounty Solution',
  '+Updated README to address the issue.',
  '+No breaking changes.',
].join('\n');

const SLOP_BODY = 'Closes #8\nUpdated `README.md` to address the reported issue\n<!-- algora-payout:0x1111111111111111111111111111111111111111 -->';

const CLEAN_TEST_DIFF = [
  'diff --git a/js/test/wave58-zcash-and-tab-call.test.mjs b/js/test/wave58-zcash-and-tab-call.test.mjs',
  '--- a/js/test/wave58-zcash-and-tab-call.test.mjs',
  '+++ b/js/test/wave58-zcash-and-tab-call.test.mjs',
  '@@ -1,1 +1,8 @@',
  ' import assert from "node:assert/strict";',
  '+test("edge cases", () => {',
  '+  assert.equal(1, 1);',
  '+  assert.equal(2, 2);',
  '+  assert.equal(3, 3);',
  '+  assert.equal(4, 4);',
  '+  assert.equal(5, 5);',
  '+});',
].join('\n');

test('Curated Valun micro-task catalog & $16 reserve velocity simulator', () => {
  assert.equal(CURATED_VALUN_MICROTASKS.length, 10);
  const sim = simulateMicrotaskEconomy({reserve_usd: 16, task_cents: 2, velocity: 5});
  assert.equal(sim.illustrative, true);
  assert.equal(sim.cash_only_commits, 800);
  assert.equal(sim.loop_cleared_commits, 4000);
  assert.equal(sim.gross_work_usd, 80);
});

test('Actuarial Reputation & Underwriting Ladder transitions cleanly', () => {
  assert.equal(evaluateReputationTier({verified_tasks: 0, slop_forfeits: 0}).tier, 'tier_0_unverified');
  const t1 = evaluateReputationTier({verified_tasks: 3, slop_forfeits: 0});
  assert.equal(t1.tier, 'tier_1_passport');
  assert.equal(t1.bond_required, false);
  assert.equal(t1.vouch_capacity, 2);
  // A single slop forfeit keeps a 3-task account out of tier_1_passport
  assert.equal(evaluateReputationTier({verified_tasks: 3, slop_forfeits: 1}).tier, 'tier_0_unverified');
  const t2 = evaluateReputationTier({verified_tasks: 10, slop_forfeits: 0});
  assert.equal(t2.tier, 'tier_2_underwriter');
  assert.equal(t2.vouch_capacity, 10);
  const t3 = evaluateReputationTier({verified_tasks: 25, slop_forfeits: 0});
  assert.equal(t3.tier, 'tier_3_counter');
  assert.equal(t3.vouch_capacity, 50);
});

test('Anti-slop grader rejects @Lacrib-style README payout-tag spam and accepts clean in-scope test diffs', () => {
  const bad = gradeMicrotaskSubmission({
    task_id: 'vmt_zcash_bech32_fuzz',
    diff: SLOP_README_DIFF,
    pr_body: SLOP_BODY,
  });
  assert.equal(bad.pass, false);
  assert.equal(bad.grade, 'rejected_slop');
  assert.equal(bad.slop_detected, true);
  assert.equal(bad.bond_action, 'forfeit_recommended');
  assert.ok(bad.slop_reasons.includes('bounty_farmer_payout_tag'));
  assert.ok(bad.slop_reasons.includes('forbidden_path:README.md'));

  const good = gradeMicrotaskSubmission({
    task_id: 'vmt_zcash_bech32_fuzz',
    diff: CLEAN_TEST_DIFF,
    tests_passed: true,
  });
  assert.equal(good.pass, true);
  assert.equal(good.grade, 'verified_pass');
  assert.equal(good.slop_detected, false);
  assert.equal(good.bond_action, 'release_on_ci_pass');
  assert.ok(good.added_test_assertions >= 5);
  assert.equal(good.tracker_mutated, false);
});

test('Live HTTP routes: GET /tasks, GET /pilot/v1/microtasks, and POST /pilot/v1/microtasks/grade', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w59-'));
  const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}});
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10000, publicCacheMs: PUBLIC_CACHE_MS}});
  const server = http.createServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: path.resolve('public'), pilotRoutes: routes}));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const htmlRes = await fetch(`${base}/tasks?reserve_usd=16&task_cents=2&velocity=5`);
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers.get('content-security-policy'), /script-src 'none'/);
    const html = await htmlRes.text();
    assert.match(html, /4,000/);
    assert.match(html, /vmt_zcash_bech32_fuzz/);

    const listRes = await fetch(`${base}/pilot/v1/microtasks?task_class=parity_vector`);
    assert.equal(listRes.status, 200);
    const listed = await listRes.json();
    assert.equal(listed.count, 2);

    const gradeRes = await fetch(`${base}/pilot/v1/microtasks/grade`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({task_id: 'vmt_zcash_bech32_fuzz', diff: SLOP_README_DIFF, pr_body: SLOP_BODY}),
    });
    assert.equal(gradeRes.status, 200);
    const graded = await gradeRes.json();
    assert.equal(graded.slop_detected, true);
    assert.equal(graded.bond_action, 'forfeit_recommended');
  } finally {
    server.close();
    fs.rmSync(dir, {recursive: true, force: true});
  }
});
