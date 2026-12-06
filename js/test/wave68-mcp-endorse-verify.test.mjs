import {test} from 'node:test';
import assert from 'node:assert/strict';
import {
  GATE_TOOL_NAMES, gateMcpTools, prGateMcpTool, endorseVerifyMcpTool, dispatchFlagshipMcpTool,
} from '../src/flagship_mcp.js';
import {signEndorsementHop, endorseHopDigest} from '../src/endorse.js';
import {publicKey} from '../src/basis.js';

const SK_ALICE = '11'.repeat(32);
const SK_BOB = '22'.repeat(32);
const NOW_MS = Date.parse('2026-12-04T15:00:00.000Z');
const EXP_ISO = '2026-12-10T00:00:00.000Z';

test('Wave 68 JS MCP: --toolset gate exposes valun_endorse_verify and 256 KiB valun_pr_gate_evaluate cap', async () => {
  assert.deepEqual([...GATE_TOOL_NAMES], [
    'valun_pr_gate_evaluate',
    'valun_endorse_verify',
    'valun_bond_check',
    'gitbills_audit_pr',
    'valun_houses_scorecard', // Wave 73: the Acceptance House scorecard read joins the gate toolset
    'valun_triage_repo', // Wave 75: the read-only PR queue triage joins it too
    'valun_pr_preflight', // Wave 77: the offline contributor pre-flight joins it as well
    'valun_repo_policy', // Wave 78: the offline AGENTS.md policy read joins it last
  ]);
  const tools = gateMcpTools();
  assert.deepEqual(tools.map(t => t.name), [...GATE_TOOL_NAMES]);
  assert.equal(prGateMcpTool().inputSchema.properties.diff.maxLength, 262144);
  assert.equal(endorseVerifyMcpTool().annotations.readOnlyHint, true);

  // Single valid hop
  const h1 = signEndorsementHop({
    network: 'valun-testnet-1',
    chain_id: 'vend_0011223344556677',
    hop_index: 1,
    origin_ref: 'fitzss/valun-open#14',
    endorser_handle: 'alice-dev',
    endorsee_handle: 'bob-dev',
    amount_micro_credits: 800_000,
    purpose: 'vouch_pr',
    target_ref: 'huggingface/tokenizers#12',
    expires_at: EXP_ISO,
  }, SK_ALICE);

  const r1 = await dispatchFlagshipMcpTool('valun_endorse_verify', {
    hop: h1,
    public_key: Buffer.from(publicKey(Buffer.from(SK_ALICE, 'hex'))).toString('hex'),
    target_ref: 'huggingface/tokenizers#12',
  }, {nowMs: NOW_MS});
  assert.equal(r1.isError, false);
  assert.equal(r1.structuredContent.ok, true);
  assert.equal(r1.structuredContent.hop_count, 1);
  assert.equal(r1.structuredContent.velocity_bps, 10000);

  // 2-hop chain closing a loop back to alice-dev
  const h2 = signEndorsementHop({
    network: 'valun-testnet-1',
    chain_id: 'vend_0011223344556677',
    hop_index: 2,
    prev_hop_sha256: endorseHopDigest(h1),
    origin_ref: 'fitzss/valun-open#14',
    endorser_handle: 'bob-dev',
    endorsee_handle: 'alice-dev',
    amount_micro_credits: 100_000,
    purpose: 'pay_peer',
    target_ref: 'acme/repo#7',
    expires_at: EXP_ISO,
  }, SK_BOB);

  const r2 = await dispatchFlagshipMcpTool('valun_endorse_verify', {hops: [h1, h2], target_ref: 'acme/repo#7'}, {nowMs: NOW_MS});
  assert.equal(r2.isError, false);
  assert.equal(r2.structuredContent.ok, true);
  assert.equal(r2.structuredContent.hop_count, 2);
  assert.equal(r2.structuredContent.velocity_bps, 11250);
  assert.equal(r2.structuredContent.loop_closed, true);

  // Target mismatch & pubkey mismatch & tampered signature
  const badTarget = await dispatchFlagshipMcpTool('valun_endorse_verify', {hop: h1, target_ref: 'other/repo#9'}, {nowMs: NOW_MS});
  assert.equal(badTarget.structuredContent.ok, false);
  assert.equal(badTarget.structuredContent.reason, 'target_ref_mismatch');

  const badPk = await dispatchFlagshipMcpTool('valun_endorse_verify', {hop: h1, public_key: '02' + '00'.repeat(32)}, {nowMs: NOW_MS});
  assert.equal(badPk.structuredContent.ok, false);
  assert.equal(badPk.structuredContent.reason, 'public_key_mismatch');

  const tampered = {...h1, amount_micro_credits: 999_999};
  const badSig = await dispatchFlagshipMcpTool('valun_endorse_verify', {hop: tampered}, {nowMs: NOW_MS});
  assert.equal(badSig.structuredContent.ok, false);
  assert.equal(badSig.structuredContent.reason, 'invalid_signature_or_expired');

  // Missing arguments -> isError true
  const missing = await dispatchFlagshipMcpTool('valun_endorse_verify', {}, {nowMs: NOW_MS});
  assert.equal(missing.isError, true);
});
