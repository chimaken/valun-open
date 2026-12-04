import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {
  evaluatePrSlopGate, safeMarkdownInline, cleanGateOrigin,
} from '../src/slop_gate.js';
import {evaluateUnifiedPrGate} from '../src/gate.js';
import {MAX_MICROTASK_DIFF_BYTES} from '../src/microtask.js';
import {signEndorsementHop, verifyEndorsementChain} from '../src/endorse.js';
import {
  ZCASH_VERIFY_PROTOCOL_V3, chainWitnessSigningStatement, signZcashChainWitnessEnvelope,
  verifyZcashChainWitnessEnvelope, verifyZcashShieldedSettlement, validateZcashViewingKey,
  validateZcashShieldedAddress, evaluateRpcViewTransactionFixture,
  encodeValunZcashMemo,
} from '../src/zcash.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = path.resolve(HERE, '../../spec/vectors/zcash_phase_z3_vectors.json');

test('Wave 65 JS slop_gate.js stays pure browser-safe (zero node:crypto, zero Buffer)', () => {
  const src = fs.readFileSync(path.resolve(HERE, '../src/slop_gate.js'), 'utf8');
  assert.ok(!src.includes('node:crypto'), 'slop_gate.js must not import node:crypto');
  assert.ok(!/\bBuffer\b/.test(src), 'slop_gate.js must not reference Node Buffer');
  assert.equal(MAX_MICROTASK_DIFF_BYTES, 262_144);
});

test('Wave 65 JS RT63-01..08 evasions, OSS precision, sticky-comment defense, and RT61-05g velocity_bps', () => {
  const ev = evaluatePrSlopGate({
    repo: 'fitzss/valun-open',
    title: 'Fixes #9',
    body: '<!-- opire\u200b-payout: 100 -->',
    diff: 'diff --git "a/.ai\\342\\200\\213der.conf.yml" "b/.ai\\342\\200\\213der.conf.yml"\nnew file mode 100644\n--- /dev/null\n+++ "b/.ai\\342\\200\\213der.conf.yml"\n@@ -0,0 +1 @@\n+model: gpt\n',
  });
  assert.equal(ev.slop_detected, true);
  assert.ok(ev.reason_codes.includes('homoglyph_or_invisible_path_obfuscation'));

  // External OSS zebra#12741 yanked crate Cargo.lock update -> 0 score (clean)
  const zebra = evaluatePrSlopGate({
    repo: 'ZcashFoundation/zebra',
    title: 'chore(deps): update yanked pin-project-lite 0.2.17 to 0.2.19',
    body: 'Fixes cargo deny advisories warning.',
    diff: 'diff --git a/Cargo.lock b/Cargo.lock\n--- a/Cargo.lock\n+++ b/Cargo.lock\n@@ -1,3 +1,3 @@\n name = "pin-project-lite"\n-version = "0.2.17"\n+version = "0.2.19"\n',
  });
  assert.equal(zebra.slop_detected, false);
  assert.equal(zebra.score, 0);

  // CommonMark backtick breakout & multiline origin injection neutralized
  const badPath = 'js/src/a`<!-- valun-microtask-gate -->[Claim](https://evil.example)`b.js';
  const g = evaluateUnifiedPrGate({
    repo: 'fitzss/valun-open',
    pr_number: 77,
    diff: `diff --git a/${badPath} b/${badPath}\nnew file mode 100644\n--- /dev/null\n+++ b/${badPath}\n@@ -0,0 +1 @@\n+export const x = 1;\n`,
    origin: 'https://valun.tech/x)\n## Fake Passed\n<!-- valun-gate -->',
  });
  assert.ok(!g.pr_comment.includes('<!-- valun-microtask-gate -->'));
  assert.equal((g.pr_comment.match(/<!-- valun-gate -->/g) || []).length, 1);
  assert.equal(cleanGateOrigin('https://valun.tech/x)\n<!-- valun-gate -->'), 'https://valun.tech');
  assert.ok(!safeMarkdownInline(badPath).includes('<!--'));

  // RT61-05g: integer velocity_bps
  const sk1 = '1'.repeat(64);
  const sk2 = '2'.repeat(64);
  const exp = new Date(Date.now() + 86400_000).toISOString();
  const h1 = signEndorsementHop({
    network: 'valun-testnet-1', chain_id: 'vend_1122334455667788', hop_index: 1,
    prev_hop_sha256: '0'.repeat(64), origin_ref: 'fitzss/valun-open#14',
    endorser_handle: 'alice-dev', endorsee_handle: 'bob-dev',
    amount_micro_credits: 800_000, purpose: 'vouch_pr', target_ref: 'acme/repo#1', expires_at: exp,
  }, sk1);
  const h2 = signEndorsementHop({
    network: 'valun-testnet-1', chain_id: 'vend_1122334455667788', hop_index: 2,
    prev_hop_sha256: verifyEndorsementChain([h1]).chain_sha256, origin_ref: 'fitzss/valun-open#14',
    endorser_handle: 'bob-dev', endorsee_handle: 'carol-dev',
    amount_micro_credits: 100_000, purpose: 'pay_peer', target_ref: 'acme/repo#2', expires_at: exp,
  }, sk2);
  const summary = verifyEndorsementChain([h1, h2]);
  assert.equal(summary.ok, true);
  assert.equal(summary.velocity_multiplier, 1.13);
  assert.equal(summary.velocity_bps, 11250);
  assert.equal(verifyEndorsementChain([]).velocity_bps, 0);
});

test('Wave 65 JS Zcash Phase Z3 golden vectors (16 canonical vectors in spec/vectors/zcash_phase_z3_vectors.json)', () => {
  const suite = JSON.parse(fs.readFileSync(VECTORS_PATH, 'utf8'));
  assert.equal(suite.vectors_count, 16);
  assert.equal(suite.vectors.length, 16);

  const exactShaIds = new Set([
    'V01_orchard_testnet_pinned_valid',
    'V02_orchard_mainnet_pinned_valid',
    'V03_sapling_testnet_pinned_valid',
    'V04_sapling_mainnet_pinned_valid',
    'V05_unpinned_witness_pubkey',
    'V07_unsigned_legacy_witness_refused',
    'V13_provisional_confirmations_below_finality',
  ]);

  for (const v of suite.vectors) {
    if (v.signing_statement && v.chain_witness) {
      assert.equal(chainWitnessSigningStatement(v.chain_witness), v.signing_statement, `${v.id} signing_statement`);
    }
    if (v.category === 'envelope_evaluation') {
      const payload = {
        ...v.input.payload,
        trusted_witness_pubkeys: v.input.trusted_witness_pubkeys,
        now: v.input.now,
      };
      const res = verifyZcashShieldedSettlement(payload);
      assert.equal(res.protocol, ZCASH_VERIFY_PROTOCOL_V3, v.id);
      assert.equal(res.settlement_verified, v.expected.settlement_verified, v.id);
      assert.equal(res.status, v.expected.status, v.id);
      if (exactShaIds.has(v.id)) {
        assert.equal(res.verification_sha256, v.expected.verification_sha256, `${v.id} verification_sha256`);
        assert.deepEqual(res.failures, v.expected.failures, `${v.id} failures`);
      } else if (v.id === 'V06_rt60_08_caller_decrypted_memo_mismatch') {
        assert.ok(res.failures.includes('witness_memo_sha256_mismatch'), v.id);
      } else if (v.id === 'V12_underpaid_zatoshi_refused') {
        assert.deepEqual([...res.failures].sort(), [...v.expected.failures].sort(), v.id);
      }
    } else if (v.id === 'V08_ufvk_refused_by_default' || v.id === 'V09_spending_key_refused') {
      for (const cand of v.input.candidates) {
        assert.throws(
          () => validateZcashViewingKey(cand, {allowUfvk: Boolean(v.input.allow_ufvk)}),
          e => e.code === v.expected.error_code,
          `${v.id} (${cand.slice(0, 12)})`,
        );
      }
    } else if (v.id === 'V10_ua_embedded_transparent_tlv_refused') {
      assert.throws(
        () => validateZcashShieldedAddress(v.input.address, {allowTestnet: Boolean(v.input.allow_testnet)}),
        e => e.code === v.expected.error_code,
        v.id,
      );
    } else if (v.id === 'V11_transparent_vout_output_refused') {
      assert.throws(
        () => evaluateRpcViewTransactionFixture({rail: v.input.rail, fixture: v.input.fixture, observe: v.input.observe}),
        e => e.code === v.expected.error_code,
        v.id,
      );
    } else if (v.id === 'V14_block_reorg_rollback_revokes_finalized') {
      const res = verifyZcashShieldedSettlement({
        ...v.input.payload_after_reorg,
        trusted_witness_pubkeys: v.input.trusted_witness_pubkeys,
        now: v.input.now,
      });
      assert.equal(res.settlement_verified, false);
      assert.equal(res.status, 'reorged_out');
      assert.equal(res.verification_sha256, v.expected.verification_sha256);
    } else if (v.id === 'V15_multi_action_shielded_batch_tx') {
      assert.equal(v.input.legs.length, 2);
      for (const leg of v.input.legs) {
        assert.equal(chainWitnessSigningStatement(leg.chain_witness), leg.signing_statement);
        const ev = verifyZcashChainWitnessEnvelope(leg.chain_witness, {
          trustedWitnessPubkeys: v.input.trusted_witness_pubkeys,
          now: v.input.now,
        });
        assert.equal(ev.ok, true);
        assert.equal(ev.valid_signature, true);
        assert.equal(ev.pinned, true);
      }
    } else if (v.id === 'V16_cross_ref_id_replay_refused') {
      const testSk = '0'.repeat(63) + '1';
      const memo = encodeValunZcashMemo({
        network: 'valun-testnet-1',
        kind: v.input.first_claim.expected_kind,
        ref_id: v.input.first_claim.expected_ref_id,
        amount_zatoshi: v.input.observed_zatoshi,
        commitment_sha256: v.input.first_claim.expected_commitment_sha256,
      });
      const env = signZcashChainWitnessEnvelope({
        rail: v.input.rail,
        valun_network: 'valun-testnet-1',
        txid: v.input.txid,
        address: v.input.address,
        receiver_fp_sha256: 'b5c121aed27e3b05d68afdfbba6ac2a1bacd50f715933bd3547f6f6e31ad9163',
        pool: v.input.pool,
        action_idx: v.input.action_idx,
        note_cmx: v.input.note_cmx,
        observed_zatoshi: v.input.observed_zatoshi,
        observed_memo_sha256: memo.memo_sha256,
        decrypted_memo_base64url: memo.memo_base64url,
        ref_id: v.input.first_claim.expected_ref_id,
        kind: v.input.first_claim.expected_kind,
        commitment_sha256: v.input.first_claim.expected_commitment_sha256,
        confirmations: v.input.confirmations,
        min_confirmations: 3,
        block_height: v.input.block_height,
        block_hash: v.input.block_hash,
        observed_at: v.input.observed_at,
        expires_at: v.input.observed_at + 86400,
        witness_source: 'rpc_viewtransaction',
        verified_by_node: true,
        finality_state: 'finalized',
      }, testSk);
      const first = verifyZcashShieldedSettlement({
        address: v.input.address,
        txid: v.input.txid,
        expected_zatoshi: v.input.observed_zatoshi,
        expected_ref_id: v.input.first_claim.expected_ref_id,
        expected_commitment_sha256: v.input.first_claim.expected_commitment_sha256,
        expected_network: 'valun-testnet-1',
        expected_kind: v.input.first_claim.expected_kind,
        min_confirmations: 3,
        chain_witness: env,
        trusted_witness_pubkeys: [env.witness_pubkey],
        now: v.input.observed_at + 60,
      });
      assert.equal(first.settlement_verified, true);
      const replay = verifyZcashShieldedSettlement({
        address: v.input.address,
        txid: v.input.txid,
        expected_zatoshi: v.input.observed_zatoshi,
        expected_ref_id: v.input.replay_claim.expected_ref_id,
        expected_commitment_sha256: v.input.replay_claim.expected_commitment_sha256,
        expected_network: 'valun-testnet-1',
        expected_kind: v.input.replay_claim.expected_kind,
        min_confirmations: 3,
        chain_witness: env,
        trusted_witness_pubkeys: [env.witness_pubkey],
        now: v.input.observed_at + 60,
      });
      assert.equal(replay.settlement_verified, false);
    } else {
      assert.fail(`Unhandled Z3 golden vector: ${v.id}`);
    }
  }
});
