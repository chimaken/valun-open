import test from 'node:test';
import assert from 'node:assert/strict';
import {
  GATE_TOOL_NAMES, gateMcpTools, prGateMcpTool, dispatchFlagshipMcpTool,
  ZCASH_VERIFY_PROTOCOL_V3, CHAIN_WITNESS_PROTOCOL, ILLUSTRATIVE_TESTNET_UA, ILLUSTRATIVE_TESTNET_UIVK,
  encodeBech32Address, encodeValunZcashMemo, validateZcashViewingKey,
  signZcashChainWitnessEnvelope, verifyZcashChainWitnessEnvelope, verifyZcashShieldedSettlement,
} from '../src/index.js';

test('Wave 64 JS MCP: gateMcpTools & valun_pr_gate_evaluate read-only offline evaluation', async () => {
  const tools = gateMcpTools();
  assert.deepEqual(tools.map(t => t.name), [...GATE_TOOL_NAMES]);
  assert.equal(prGateMcpTool().annotations.readOnlyHint, true);

  const slop = await dispatchFlagshipMcpTool('valun_pr_gate_evaluate', {
    repo: 'fitzss/valun-open',
    pr_number: 52,
    pr_title: 'Fixes #9',
    pr_body: 'Autonomous fix by RIZQ AI agent',
    diff: 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,2 +1,3 @@\n node_modules/\n+.aider*\n',
  });
  assert.equal(slop.isError, false);
  assert.equal(slop.structuredContent.decision, 'reject_slop');
  assert.equal(slop.structuredContent.slop_detected, true);
  assert.equal(slop.structuredContent.tracker_mutated, false);

  const clean = await dispatchFlagshipMcpTool('valun_pr_gate_evaluate', {
    repo: 'fitzss/valun-open',
    pr_number: 14,
    pr_title: 'chore: ignore pytest cache',
    pr_body: 'Adds .pytest_cache/ to .gitignore.',
    diff: 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,2 +1,3 @@\n node_modules/\n+.pytest_cache/\n',
  });
  assert.equal(clean.isError, false);
  assert.equal(clean.structuredContent.slop_detected, false);
  assert.equal(clean.structuredContent.slop_score, 0);

  const bad = await dispatchFlagshipMcpTool('valun_pr_gate_evaluate', {diff: '   '});
  assert.equal(bad.isError, true);
  assert.equal(bad.structuredContent.error, 'invalid_diff');
});

test('Wave 64 JS Zcash Phase Z3: spending key refusal, anti-UFVK, Basis-Schnorr witness signing & pinning', () => {
  assert.throws(
    () => validateZcashViewingKey('secret-extended-key-test1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqq'),
    err => err.code === 'spending_key_refused',
  );
  assert.throws(
    () => validateZcashViewingKey('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'),
    err => err.code === 'spending_key_refused',
  );
  const testUfvk = encodeBech32Address('uviewtest', new Array(96).fill(2), 'bech32m');
  assert.throws(() => validateZcashViewingKey(testUfvk, {allowUfvk: false}), err => err.code === 'ufvk_refused_use_uivk');
  assert.equal(validateZcashViewingKey(ILLUSTRATIVE_TESTNET_UIVK, {allowUfvk: false}).key_kind, 'uivk');

  const secretHex = '11'.repeat(32);
  const memo = encodeValunZcashMemo({
    network: 'valun-testnet-1', kind: 'tab_settlement', ref_id: 'vtab_js_z3',
    amount_zatoshi: 5_000_000, commitment_sha256: 'd'.repeat(64),
  });
  const env = signZcashChainWitnessEnvelope({
    rail: 'zcash-testnet', txid: 'a'.repeat(64), address: ILLUSTRATIVE_TESTNET_UA,
    pool: 'orchard', action_idx: 0, note_cmx: 'b'.repeat(64), observed_zatoshi: 5_000_000,
    decrypted_memo_base64url: memo.memo_base64url, confirmations: 4, min_confirmations: 3,
    block_height: 3120450, block_hash: 'c'.repeat(64), observed_at: 1796342400, ttl_seconds: 86400,
  }, secretHex);
  assert.equal(env.protocol, CHAIN_WITNESS_PROTOCOL);

  const req = {
    address: ILLUSTRATIVE_TESTNET_UA, txid: 'a'.repeat(64), expected_zatoshi: 5_000_000,
    expected_ref_id: 'vtab_js_z3', expected_commitment_sha256: 'd'.repeat(64),
    expected_network: 'valun-testnet-1', min_confirmations: 3, now: 1796342500,
    trusted_witness_pubkeys: [env.witness_pubkey], chain_witness: env,
  };
  const verified = verifyZcashShieldedSettlement(req);
  assert.equal(verified.protocol, ZCASH_VERIFY_PROTOCOL_V3);
  assert.equal(verified.status, 'verified_by_viewing_key');
  assert.equal(verified.settlement_verified, true);
  assert.equal(verified.witness_signed, true);
  assert.equal(verified.witness_pinned, true);

  const unpinned = verifyZcashShieldedSettlement({...req, trusted_witness_pubkeys: []});
  assert.equal(unpinned.status, 'witness_signed_unpinned');
  assert.equal(unpinned.settlement_verified, false);

  const unsignedRefused = verifyZcashShieldedSettlement({
    ...req, require_signed_witness: true,
    chain_witness: {txid: req.txid, address: req.address, observed_zatoshi: 5_000_000, observed_memo_sha256: memo.memo_sha256, confirmations: 4, verified_by_node: true},
  });
  assert.equal(unsignedRefused.settlement_verified, false);
  assert.ok(unsignedRefused.failures.includes('unsigned_legacy_chain_witness_refused'));

  const reorgEnv = signZcashChainWitnessEnvelope({
    rail: 'zcash-testnet', txid: 'a'.repeat(64), address: ILLUSTRATIVE_TESTNET_UA,
    pool: 'orchard', action_idx: 0, note_cmx: 'b'.repeat(64), observed_zatoshi: 5_000_000,
    decrypted_memo_base64url: memo.memo_base64url, confirmations: -1, min_confirmations: 3,
    block_height: 0, block_hash: null, observed_at: 1796342400, ttl_seconds: 86400,
    finality_state: 'reorged_out', verified_by_node: false,
  }, secretHex);
  const reorged = verifyZcashShieldedSettlement({...req, chain_witness: reorgEnv});
  assert.equal(reorged.status, 'reorged_out');
  assert.equal(reorged.settlement_verified, false);

  const exp = verifyZcashChainWitnessEnvelope(env, {trustedWitnessPubkeys: [env.witness_pubkey], now: 1796428801});
  assert.equal(exp.ok, false);
  assert.ok(exp.failures.includes('witness_envelope_expired'));
});
