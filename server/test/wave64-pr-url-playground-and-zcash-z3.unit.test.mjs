// Wave 64 unit & HTTP integration tests:
// 1. Live public GitHub PR URL playground (POST /pilot/v1/gate/evaluate-url, /gate.js, SSRF pinning, truncation)
// 2. Zcash Phase Z3 signed Basis-Schnorr chain-witness verification (valun-zcash-verify/3 & valun-zcash-chain-witness/1)
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {Pilot, PilotStore, PILOT_DENOMINATION, sha256, canonical} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {parseGithubPrUrl} from '../lib/pilot/gate-eval.mjs';
import {GATE_CSP, renderGateClientScript, createGateResponse} from '../lib/pilot/gitbills-gate.mjs';
import {
  CHAIN_WITNESS_PROTOCOL, ZCASH_VERIFY_PROTOCOL_V3, ILLUSTRATIVE_TESTNET_UA, ILLUSTRATIVE_TESTNET_UIVK,
  encodeBech32Address, encodeValunZcashMemo, validateZcashViewingKey,
  chainWitnessSigningStatement, verifyZcashChainWitnessEnvelope, verifyZcashShieldedSettlement,
} from '../lib/pilot/zcash.mjs';

const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;

function buildSignedWitness(kp, overrides = {}) {
  const addr = overrides.address ?? ILLUSTRATIVE_TESTNET_UA;
  const txid = overrides.txid ?? 'a'.repeat(64);
  const commitment = overrides.commitment_sha256 ?? 'd'.repeat(64);
  const memo = encodeValunZcashMemo({
    network: overrides.valun_network ?? 'valun-testnet-1',
    kind: overrides.kind ?? 'tab_settlement',
    ref_id: overrides.ref_id ?? 'vtab_w64_z3',
    amount_zatoshi: overrides.observed_zatoshi ?? 5_000_000,
    commitment_sha256: commitment,
  });
  const unsigned = {
    protocol: CHAIN_WITNESS_PROTOCOL,
    rail: 'zcash-testnet',
    valun_network: overrides.valun_network ?? 'valun-testnet-1',
    txid,
    address: addr,
    receiver_fp_sha256: sha256(addr),
    pool: 'orchard',
    action_idx: overrides.action_idx ?? 0,
    note_cmx: overrides.note_cmx ?? 'b'.repeat(64),
    observed_zatoshi: overrides.observed_zatoshi ?? 5_000_000,
    observed_memo_sha256: overrides.observed_memo_sha256 ?? memo.memo_sha256,
    decrypted_memo_base64url: overrides.decrypted_memo_base64url ?? memo.memo_base64url,
    ref_id: overrides.ref_id ?? 'vtab_w64_z3',
    kind: overrides.kind ?? 'tab_settlement',
    commitment_sha256: commitment,
    confirmations: overrides.confirmations ?? 4,
    min_confirmations: overrides.min_confirmations ?? 3,
    block_height: overrides.block_height ?? 3120450,
    block_hash: overrides.block_hash !== undefined ? overrides.block_hash : 'c'.repeat(64),
    observed_at: overrides.observed_at ?? 1796342400,
    expires_at: overrides.expires_at ?? (1796342400 + 86400),
    witness_source: 'rpc_viewtransaction',
    source: 'rpc_viewtransaction',
    verified_by_node: overrides.verified_by_node ?? true,
    finality_state: overrides.finality_state ?? 'finalized',
    witness_pubkey: kp.pubkeyHex,
  };
  const sigHex = schnorrSign(kp.secretHex, chainWitnessSigningStatement(unsigned));
  const withoutHash = {...unsigned, witness_sig: sigHex};
  const canonicalAscii = v => canonical(v).replace(/[\x7f-\uffff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  return {memo, envelope: {...withoutHash, envelope_sha256: sha256(canonicalAscii(withoutHash))}};
}

test('Wave 64 parseGithubPrUrl validates public github.com URLs and blocks SSRF/traversal', () => {
  assert.deepEqual(parseGithubPrUrl('https://github.com/fitzss/valun-open/pull/52/files'), {
    owner: 'fitzss', repo_name: 'valun-open', repo: 'fitzss/valun-open', pr_number: 52,
    pr_url: 'https://github.com/fitzss/valun-open/pull/52',
  });
  assert.equal(parseGithubPrUrl('fitzss/valun-open#14').pr_number, 14);
  assert.equal(parseGithubPrUrl({repo: 'acme/sdk', pr_number: 7}).repo, 'acme/sdk');

  for (const bad of [
    'http://github.com/fitzss/valun-open/pull/52',
    'https://evil-github.com/fitzss/valun-open/pull/52',
    'https://github.com.evil.com/fitzss/valun-open/pull/52',
    'https://user:pass@github.com/fitzss/valun-open/pull/52',
    'https://github.com:8443/fitzss/valun-open/pull/52',
    'https://127.0.0.1/fitzss/valun-open/pull/52',
    '../evil/repo#1',
    'fitzss/valun-open#0',
  ]) {
    assert.throws(() => parseGithubPrUrl(bad), err => err.code === 'invalid_pr_url', `should reject ${bad}`);
  }
});

test('Wave 64 Live HTTP: POST /pilot/v1/gate/evaluate-url, /gate.js, and CORS on 4xx', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w64-'));
  const basisStub = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis: basisStub, log: () => {}});
  const slopDiff = 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,2 +1,3 @@\n node_modules/\n+.aider*\n';
  const cleanDiff = 'diff --git a/python/tests/test_edge.py b/python/tests/test_edge.py\n--- a/python/tests/test_edge.py\n+++ b/python/tests/test_edge.py\n@@ -1,2 +1,5 @@\n def test_ok():\n+    assert 1 + 1 == 2\n';

  const mockFetch = async (url, opts) => {
    assert.equal(opts.redirect, 'error', 'SSRF redirect must be refused');
    assert.ok(String(url).startsWith('https://api.github.com/repos/'), 'URL must be strictly pinned to api.github.com');
    const isDiff = opts.headers.Accept === 'application/vnd.github.diff';
    if (String(url).endsWith('/pulls/52')) {
      return new Response(
        isDiff ? slopDiff : JSON.stringify({state: 'closed', merged: false, title: 'Fixes #9', body: 'Autonomous fix by RIZQ AI agent', user: {login: 'slop-bot', type: 'User'}, author_association: 'NONE'}),
        {status: 200},
      );
    }
    if (String(url).endsWith('/pulls/14')) {
      return new Response(
        isDiff ? cleanDiff : JSON.stringify({state: 'closed', merged: true, title: 'test: parity edge vectors', body: 'Adds deterministic parity assertions.', user: {login: 'pioneer-dev', type: 'User'}, author_association: 'CONTRIBUTOR'}),
        {status: 200},
      );
    }
    if (String(url).endsWith('/pulls/3065')) {
      return new Response(
        isDiff ? (cleanDiff + '+const pad = "' + 'a'.repeat(70_000) + '";\n') : JSON.stringify({state: 'closed', merged: true, title: 'feat: large clean PR', body: 'Real 70 KiB OSS fix', user: {login: 'oss-dev', type: 'User'}, author_association: 'CONTRIBUTOR'}),
        {status: 200},
      );
    }
    if (String(url).endsWith('/pulls/999')) {
      return new Response(
        isDiff ? (cleanDiff + '# ' + 'x'.repeat(270_000) + '\n') : JSON.stringify({state: 'open', merged: false, title: 'feat: huge diff', body: 'Oversized PR', user: {login: 'dev', type: 'User'}, author_association: 'NONE'}),
        {status: 200},
      );
    }
    if (String(url).endsWith('/pulls/404')) return new Response('{}', {status: 404});
    return new Response('{}', {status: 429});
  };

  const pRoutes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10000, publicCacheMs: PUBLIC_CACHE_MS, fetchImpl: mockFetch}});
  const handler = createHandler({service: {}, mcp: {}, cfg: {}, publicDir: path.resolve('public'), pilotRoutes: pRoutes});
  const server = http.createServer(handler);
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    // /gate.js and /gitbills/gate.js served with zero chain jargon
    const jsRes = await fetch(`${base}/gate.js`);
    assert.equal(jsRes.status, 200);
    const jsText = await jsRes.text();
    assert.match(jsText, /\/pilot\/v1\/gate\/evaluate-url/);
    assert.doesNotMatch(jsText, FORBIDDEN_RE);
    assert.equal(createGateResponse('', {format: 'html'}).headers['Content-Security-Policy'], GATE_CSP);
    assert.doesNotMatch(renderGateClientScript(), FORBIDDEN_RE);

    // Wild slop PR #52 blocked cold
    const r52 = await fetch(`${base}/pilot/v1/gate/evaluate-url`, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pr_url: 'https://github.com/fitzss/valun-open/pull/52'}),
    });
    assert.equal(r52.status, 200);
    assert.equal(r52.headers.get('access-control-allow-origin'), '*');
    const j52 = await r52.json();
    assert.equal(j52.decision, 'reject_slop');
    assert.equal(j52.slop_detected, true);
    assert.equal(j52.source.pr_number, 52);
    assert.match(j52.workflow_yaml, /mode: 'unified-gate'/);

    // Clean pioneer PR #14 passes anti-slop (0% FP)
    const r14 = await fetch(`${base}/pilot/v1/gate/evaluate-url`, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pr_url: 'fitzss/valun-open#14'}),
    });
    assert.equal(r14.status, 200);
    const j14 = await r14.json();
    assert.equal(j14.slop_detected, false);
    assert.equal(j14.slop_score, 0);
    assert.equal(j14.source.merged, true);

    // 70 KiB real OSS PR passes without truncation (RT63-06 256 KiB cap)
    const r3065 = await fetch(`${base}/pilot/v1/gate/evaluate-url`, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pr_url: 'modelcontextprotocol/typescript-sdk#3065'}),
    });
    assert.equal(r3065.status, 200);
    const j3065 = await r3065.json();
    assert.equal(j3065.truncated_diff, false);
    assert.equal(j3065.slop_detected, false);

    // >256 KiB diff is cleanly truncated and disclosed
    const rBig = await fetch(`${base}/pilot/v1/gate/evaluate-url`, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pr_url: 'fitzss/valun-open#999'}),
    });
    assert.equal(rBig.status, 200);
    const jBig = await rBig.json();
    assert.equal(jBig.truncated_diff, true);
    assert.ok(jBig.scope_reasons.includes('truncated_diff_manual_review'));

    // 400 invalid URL + 404 not found keep CORS *
    const rBad = await fetch(`${base}/pilot/v1/gate/evaluate-url`, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pr_url: 'https://evil.example/a/b/pull/1'}),
    });
    assert.equal(rBad.status, 400);
    assert.equal(rBad.headers.get('access-control-allow-origin'), '*');
    assert.equal((await rBad.json()).error, 'invalid_pr_url');

    const r404 = await fetch(`${base}/pilot/v1/gate/evaluate-url`, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pr_url: 'fitzss/valun-open#404'}),
    });
    assert.equal(r404.status, 404);
    assert.equal((await r404.json()).error, 'pr_not_found');
  } finally {
    await new Promise(r => server.close(r));
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('Wave 64 Zcash Phase Z3: spending key refusal, anti-UFVK, signed witness pinning, reorg & RT60-08 defeat', () => {
  // Spending keys & seed phrases always refused (ADR-005)
  for (const sk of [
    'secret-extended-key-test1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
    'usktest1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
    'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi',
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
  ]) {
    assert.throws(() => validateZcashViewingKey(sk), err => err.code === 'spending_key_refused', sk);
  }

  // Anti-wallet-doxxing: allowUfvk: false refuses uview* while allowing uivk*
  const testUfvk = encodeBech32Address('uviewtest', new Array(96).fill(2), 'bech32m');
  assert.throws(() => validateZcashViewingKey(testUfvk, {allowUfvk: false}), err => err.code === 'ufvk_refused_use_uivk');
  assert.equal(validateZcashViewingKey(ILLUSTRATIVE_TESTNET_UIVK, {allowUfvk: false}).key_kind, 'uivk');

  const sec = generateKeypair(() => crypto.randomBytes(32));
  const {envelope} = buildSignedWitness(sec);
  const baseReq = {
    address: ILLUSTRATIVE_TESTNET_UA,
    txid: 'a'.repeat(64),
    expected_zatoshi: 5_000_000,
    expected_ref_id: 'vtab_w64_z3',
    expected_commitment_sha256: 'd'.repeat(64),
    expected_network: 'valun-testnet-1',
    min_confirmations: 3,
    now: 1796342500,
  };

  // 1. Pinned valid signed witness -> verified_by_viewing_key (valun-zcash-verify/3)
  const ok = verifyZcashShieldedSettlement({
    ...baseReq,
    trusted_witness_pubkeys: [envelope.witness_pubkey],
    chain_witness: envelope,
  });
  assert.equal(ok.protocol, ZCASH_VERIFY_PROTOCOL_V3);
  assert.equal(ok.status, 'verified_by_viewing_key');
  assert.equal(ok.settlement_verified, true);
  assert.equal(ok.witness_signed, true);
  assert.equal(ok.witness_pinned, true);

  // 2. Unpinned valid signature -> witness_signed_unpinned (settlement_verified: false)
  const unpinned = verifyZcashShieldedSettlement({
    ...baseReq,
    trusted_witness_pubkeys: [],
    chain_witness: envelope,
  });
  assert.equal(unpinned.status, 'witness_signed_unpinned');
  assert.equal(unpinned.settlement_verified, false);
  assert.equal(unpinned.witness_signed, true);
  assert.equal(unpinned.witness_pinned, false);

  // 3. Unsigned legacy witness refused when require_signed_witness: true
  const unsignedRefused = verifyZcashShieldedSettlement({
    ...baseReq,
    require_signed_witness: true,
    trusted_witness_pubkeys: [envelope.witness_pubkey],
    chain_witness: {
      txid: baseReq.txid, address: baseReq.address, observed_zatoshi: 5_000_000,
      observed_memo_sha256: envelope.observed_memo_sha256, confirmations: 4, verified_by_node: true,
    },
  });
  assert.equal(unsignedRefused.settlement_verified, false);
  assert.ok(unsignedRefused.failures.includes('unsigned_legacy_chain_witness_refused'));

  // 4. Reorged out envelope revokes settlement_verified
  const {envelope: reorgEnv} = buildSignedWitness(sec, {confirmations: -1, finality_state: 'reorged_out', verified_by_node: false, block_height: 0, block_hash: null});
  const reorged = verifyZcashShieldedSettlement({
    ...baseReq,
    trusted_witness_pubkeys: [reorgEnv.witness_pubkey],
    chain_witness: reorgEnv,
  });
  assert.equal(reorged.status, 'reorged_out');
  assert.equal(reorged.settlement_verified, false);
  assert.ok(reorged.failures.includes('witness_reorged_out'));

  // 5. Expired envelope rejected
  const expired = verifyZcashChainWitnessEnvelope(envelope, {trustedWitnessPubkeys: [envelope.witness_pubkey], now: 1796428801});
  assert.equal(expired.ok, false);
  assert.ok(expired.failures.includes('witness_envelope_expired'));

  // 6. Tampered amount fails signature & envelope_sha256
  const tampered = {...envelope, observed_zatoshi: 9_999_999};
  const bad = verifyZcashChainWitnessEnvelope(tampered, {trustedWitnessPubkeys: [envelope.witness_pubkey], now: 1796342500});
  assert.equal(bad.ok, false);
  assert.ok(bad.failures.includes('envelope_sha256_mismatch'));
});
