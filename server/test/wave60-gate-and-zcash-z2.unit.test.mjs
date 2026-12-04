import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import {
  ZCASH_VERIFY_PROTOCOL,
  ILLUSTRATIVE_TESTNET_UA,
  ILLUSTRATIVE_TESTNET_UIVK,
  encodeBech32Address,
  encodeZip316UnifiedAddress,
  encodeValunZcashMemo,
  validateZcashViewingKey,
  verifyZcashShieldedSettlement,
} from '../lib/pilot/zcash.mjs';
import {
  MICROTASK_GATE_PROTOCOL,
  detectMicrotaskId,
  evaluateMicrotaskPrGate,
} from '../lib/pilot/microtasks.mjs';
import {Pilot, PilotStore, PILOT_DENOMINATION, sha256} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';

const MAINNET_UA = encodeZip316UnifiedAddress('u', [{typecode: 0x03, bytes: new Uint8Array(43).fill(5)}]);
const MAINNET_UIVK = encodeBech32Address('uivk', new Array(80).fill(5), 'bech32m');
const MAINNET_UFVK = encodeBech32Address('uview', new Array(96).fill(2), 'bech32m');
const SAPLING_IVK = encodeBech32Address('zivks', new Array(60).fill(9), 'bech32');

test('Phase Z2 Zcash viewing key validation: Bech32m Unified + Bech32 Sapling + transparent refusal', () => {
  const ivk = validateZcashViewingKey(MAINNET_UIVK);
  assert.equal(ivk.pool, 'unified');
  assert.equal(ivk.key_kind, 'uivk');
  assert.equal(ivk.network_kind, 'mainnet');

  const fvk = validateZcashViewingKey(MAINNET_UFVK);
  assert.equal(fvk.key_kind, 'ufvk');

  const sivk = validateZcashViewingKey(SAPLING_IVK);
  assert.equal(sivk.pool, 'sapling');
  assert.equal(sivk.key_kind, 'sapling_ivk');

  const testIvk = validateZcashViewingKey(ILLUSTRATIVE_TESTNET_UIVK);
  assert.equal(testIvk.network_kind, 'testnet');

  assert.throws(
    () => validateZcashViewingKey(ILLUSTRATIVE_TESTNET_UIVK, {allowTestnet: false}),
    err => err.code === 'testnet_key_refused'
  );
  assert.throws(
    () => validateZcashViewingKey('xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8'),
    err => err.code === 'transparent_key_refused'
  );
  const badCsum = MAINNET_UIVK.slice(0, -1) + (MAINNET_UIVK.endsWith('q') ? 'p' : 'q');
  assert.throws(
    () => validateZcashViewingKey(badCsum),
    err => err.code === 'invalid_viewing_key'
  );
});

test('Phase Z2 verifyZcashShieldedSettlement enforces strict evidence honesty (offline awaiting_chain_witness vs live verified_by_viewing_key)', () => {
  const txid = sha256('zcash-orchard-tx-wave60');
  const commitment = sha256('tab-wave60-commitment');
  const memo = encodeValunZcashMemo({
    network: 'valun-testnet-1',
    kind: 'tab_settlement',
    ref_id: 'vtab_0011223344556677',
    amount_zatoshi: 500_000,
    commitment_sha256: commitment,
  });

  // 1) Offline viewing key + matching decrypted memo -> structurally valid, NEVER fakes chain settlement!
  const offline = verifyZcashShieldedSettlement({
    address: MAINNET_UA,
    txid,
    expected_zatoshi: 500_000,
    expected_ref_id: 'vtab_0011223344556677',
    expected_commitment_sha256: commitment,
    expected_network: 'valun-testnet-1',
    viewing_key: MAINNET_UIVK,
    decrypted_memo: memo.memo_base64url,
  });
  assert.equal(offline.protocol, ZCASH_VERIFY_PROTOCOL);
  assert.equal(offline.status, 'awaiting_chain_witness');
  assert.equal(offline.disclosure_valid, true);
  assert.equal(offline.memo_matches, true);
  assert.equal(offline.settlement_verified, false);
  assert.equal(offline.tracker_mutated, false);
  assert.match(offline.verification_sha256, /^[0-9a-f]{64}$/);

  // 2) Cross-network viewing key mismatch (mainnet UA + testnet UIVK) fails loudly
  const mismatch = verifyZcashShieldedSettlement({
    address: MAINNET_UA,
    txid,
    expected_zatoshi: 500_000,
    expected_ref_id: 'vtab_0011223344556677',
    expected_commitment_sha256: commitment,
    viewing_key: ILLUSTRATIVE_TESTNET_UIVK,
    decrypted_memo: memo.memo_base64url,
  });
  assert.equal(mismatch.status, 'verification_failed');
  assert.equal(mismatch.settlement_verified, false);
  assert.ok(mismatch.failures.some(f => f.startsWith('viewing_key_network_mismatch')));

  // 3) Independent node viewing-key witness with >= 1 conf promotes to verified_by_viewing_key
  const live = verifyZcashShieldedSettlement({
    address: MAINNET_UA,
    txid,
    expected_zatoshi: 500_000,
    expected_ref_id: 'vtab_0011223344556677',
    expected_commitment_sha256: commitment,
    expected_network: 'valun-testnet-1',
    viewing_key: MAINNET_UIVK,
    decrypted_memo: memo.text,
    chain_witness: {
      source: 'zcashd:z_viewtransaction',
      txid,
      address: MAINNET_UA,
      observed_zatoshi: 500_000,
      observed_memo_sha256: memo.memo_sha256,
      confirmations: 3,
      verified_by_node: true,
    },
  });
  assert.equal(live.status, 'verified_by_viewing_key');
  assert.equal(live.settlement_verified, true);
  assert.equal(live.observed_confirmations, 3);

  // 4) Zero-confirmation witness fails min_confirmations=1
  const unconf = verifyZcashShieldedSettlement({
    address: ILLUSTRATIVE_TESTNET_UA,
    txid,
    expected_zatoshi: 500_000,
    expected_ref_id: 'vtab_0011223344556677',
    expected_commitment_sha256: commitment,
    expected_network: 'valun-testnet-1',
    viewing_key: ILLUSTRATIVE_TESTNET_UIVK,
    decrypted_memo: memo.memo_base64url,
    chain_witness: {
      source: 'zcashd:z_viewtransaction',
      txid,
      address: ILLUSTRATIVE_TESTNET_UA,
      observed_zatoshi: 500_000,
      observed_memo_sha256: memo.memo_sha256,
      confirmations: 0,
      verified_by_node: true,
    },
  });
  assert.equal(unconf.status, 'verification_failed');
  assert.equal(unconf.settlement_verified, false);
  assert.ok(unconf.failures.some(f => f.startsWith('witness_confirmations_below_min')));
});

test('Wave 60 Micro-Task PR Gate auto-detects task_id, blocks slop, and emits payout_bridge on clean diffs', () => {
  assert.equal(detectMicrotaskId('test(zcash): solve vmt_zcash_bech32_fuzz edge vectors'), 'vmt_zcash_bech32_fuzz');
  assert.equal(detectMicrotaskId('no task referenced'), null);

  const slopDiff = [
    'diff --git a/README.md b/README.md',
    '--- a/README.md',
    '+++ b/README.md',
    '@@ -1,1 +1,3 @@',
    ' # Valun',
    '+<!-- algora-payout:bot -->',
    '+Updated README.md to address the reported issue',
  ].join('\n');

  const slopGate = evaluateMicrotaskPrGate({
    diff: slopDiff,
    pr_title: 'fix vmt_zcash_bech32_fuzz',
    pr_body: '<!-- algora-payout:bot --> Updated `README.md` to address the reported issue',
    pr_author: 'Lacrib',
    pr_number: 42,
  });
  assert.equal(slopGate.protocol, MICROTASK_GATE_PROTOCOL);
  assert.equal(slopGate.pass, false);
  assert.equal(slopGate.slop_detected, true);
  assert.equal(slopGate.bond_action, 'forfeit_recommended');
  assert.equal(slopGate.payout_bridge, null);
  assert.ok(slopGate.pr_comment.includes('<!-- valun-microtask-gate -->'));
  assert.ok(slopGate.pr_comment.includes('forfeit_recommended'));

  const cleanDiff = [
    'diff --git a/js/test/wave58-zcash-and-tab-call.test.mjs b/js/test/wave58-zcash-and-tab-call.test.mjs',
    '--- a/js/test/wave58-zcash-and-tab-call.test.mjs',
    '+++ b/js/test/wave58-zcash-and-tab-call.test.mjs',
    '@@ -1,1 +1,8 @@',
    ' // existing',
    '+test("edge vectors", () => {',
    '+  assert.equal(1, 1);',
    '+  assert.equal(2, 2);',
    '+  assert.equal(3, 3);',
    '+  assert.equal(4, 4);',
    '+  assert.equal(5, 5);',
    '+});',
  ].join('\n');

  const cleanGate = evaluateMicrotaskPrGate({
    diff: cleanDiff,
    pr_title: 'test: vmt_zcash_bech32_fuzz parity vectors',
    pr_author: 'thanhthiencoder',
    pr_number: 43,
    passport_verified: true,
    tests_passed: true,
  });
  assert.equal(cleanGate.pass, true);
  assert.equal(cleanGate.slop_detected, false);
  assert.equal(cleanGate.bond_action, 'zero_bond_passport');
  assert.equal(cleanGate.payout_bridge.task_id, 'vmt_zcash_bech32_fuzz');
  assert.equal(cleanGate.payout_bridge.reward_micro_credits, 100_000);
  assert.equal(cleanGate.payout_bridge.payee_github, 'thanhthiencoder');
  assert.match(cleanGate.gate_sha256, /^[0-9a-f]{64}$/);
});

test('Live HTTP routes: POST /pilot/v1/zcash/verify, POST /pilot/v1/microtasks/gate, and GET /pilot/v1/mainnet-proofs', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w60-'));
  const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}});
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10000, publicCacheMs: PUBLIC_CACHE_MS}});
  const srv = http.createServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: path.resolve('public'), pilotRoutes: routes}));
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  const {port} = srv.address();
  try {
    const txid = sha256('http-zcash-tx');
    const commit = sha256('http-zcash-commit');
    const memo = encodeValunZcashMemo({
      network: 'valun-testnet-1',
      kind: 'tab_settlement',
      ref_id: 'vtab_abcdef0123456789',
      amount_zatoshi: 250_000,
      commitment_sha256: commit,
    });
    const zRes = await fetch(`http://127.0.0.1:${port}/pilot/v1/zcash/verify`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        address: MAINNET_UA,
        txid,
        expected_zatoshi: 250_000,
        expected_ref_id: 'vtab_abcdef0123456789',
        expected_commitment_sha256: commit,
        expected_network: 'valun-testnet-1',
        viewing_key: MAINNET_UIVK,
        decrypted_memo: memo.memo_base64url,
      }),
    });
    assert.equal(zRes.status, 200);
    const zJson = await zRes.json();
    assert.equal(zJson.protocol, ZCASH_VERIFY_PROTOCOL);
    assert.equal(zJson.status, 'awaiting_chain_witness');
    assert.equal(zJson.settlement_verified, false);
    assert.equal(zJson.memo_matches, true);

    const gRes = await fetch(`http://127.0.0.1:${port}/pilot/v1/microtasks/gate`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        pr_title: 'fix vmt_zcash_bech32_fuzz',
        pr_body: '<!-- algora-payout:bot -->',
        pr_author: 'spammer',
        pr_number: 99,
        diff: 'diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,1 +1,2 @@\n # hi\n+spam\n',
      }),
    });
    assert.equal(gRes.status, 200);
    const gJson = await gRes.json();
    assert.equal(gJson.protocol, MICROTASK_GATE_PROTOCOL);
    assert.equal(gJson.slop_detected, true);
    assert.equal(gJson.bond_action, 'forfeit_recommended');

    const pRes = await fetch(`http://127.0.0.1:${port}/pilot/v1/mainnet-proofs`);
    assert.equal(pRes.status, 200);
    const pJson = await pRes.json();
    assert.equal(pJson.protocol, 'valun-mainnet-proofs/1');
    assert.equal(pJson.evidence_honesty.operator_test_wallets_only, true);
    assert.equal(pJson.evidence_honesty.custodial_deposits_accepted, false);
    assert.equal(pJson.bitcoin_lightning_mainnet.length, 2);
    assert.equal(pJson.ergo_mainnet.proofs.length, 2);
    // Verify BTC mainnet Proof #2 preimage cryptographically against payment_hash!
    const btc2 = pJson.bitcoin_lightning_mainnet[1];
    assert.equal(btc2.settled_sat, 200);
    assert.equal(btc2.lnd_payee_state, 'SETTLED');
    assert.equal(btc2.preimage_sha256_matches, true);
  } finally {
    srv.close();
    fs.rmSync(dir, {recursive: true, force: true});
  }
});
