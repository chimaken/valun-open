import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateSecret} from '../src/basis.js';
import {bytesToHex} from '../src/bytes.js';
import {
  PR_OUTCOMES,
  prOutcomeStatement,
  signPrOutcome,
  verifyPrOutcome,
  prOutcomeDigest,
} from '../src/endorse.js';
import {runCli} from '../src/cli.js';
import {dispatchFlagshipMcpTool} from '../src/index.js';
import {sha256} from '../src/engine_common.js';

test('Wave 71 JS: post_merge_reverted outcome signing, verification, CLI --head-sha/--revert-commit-sha, and MCP parity', async () => {
  assert.ok(PR_OUTCOMES.includes('post_merge_reverted'));
  const secret = generateSecret();
  const revertSha = 'd'.repeat(40);
  const headSha = 'a'.repeat(40);
  const outcome = signPrOutcome({
    chain_id: 'vend_1111222233334444',
    hop_index: 1,
    target_ref: 'acme/repo#42',
    outcome: 'post_merge_reverted',
    attester_handle: 'oss-maint',
    evidence_sha256: sha256(revertSha),
  }, secret);
  assert.equal(verifyPrOutcome(outcome), true);
  assert.match(prOutcomeStatement(outcome), /post_merge_reverted/);
  assert.equal(prOutcomeDigest(outcome).length, 64);

  // Flagship MCP valun_endorse_verify accepts post_merge_reverted
  const mcpResp = await dispatchFlagshipMcpTool('valun_endorse_verify', {outcome, target_ref: 'acme/repo#42'});
  assert.equal(mcpResp.isError, false);
  assert.equal(mcpResp.structuredContent.ok, true);
  assert.equal(mcpResp.structuredContent.outcome_sha256, prOutcomeDigest(outcome));

  // CLI endorse outcome supports --head-sha and --revert-commit-sha and sends both in POST body
  let postedBody = null;
  let printed = '';
  const rc = await runCli([
    'endorse', 'outcome',
    '--chain', 'vend_1111222233334444',
    '--target', 'acme/repo#42',
    '--outcome', 'post_merge_reverted',
    '--from', 'oss-maint',
    '--head-sha', headSha,
    '--revert-commit-sha', revertSha,
    '--secret-key', bytesToHex(secret),
    '--post', 'https://valun.tech',
    '--json',
  ], {
    out: s => { printed += s; },
    fetchImpl: async (url, init) => {
      assert.equal(url, 'https://valun.tech/pilot/v1/endorse/outcome');
      postedBody = JSON.parse(init.body);
      return new Response(JSON.stringify({ok: true, canonical: true, scorecard_url: 'https://valun.tech/pilot/v1/endorse/scorecard'}), {status: 200});
    },
  });
  assert.equal(rc, 0);
  assert.equal(postedBody.outcome, 'post_merge_reverted');
  assert.equal(postedBody.head_sha, headSha);
  assert.equal(postedBody.revert_commit_sha, revertSha);
  assert.equal(postedBody.evidence_sha256, sha256(revertSha));
  assert.equal(JSON.parse(printed).outcome.outcome, 'post_merge_reverted');
});
