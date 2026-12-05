import test from 'node:test';
import assert from 'node:assert/strict';
import {
  signClaimSpend, verifyClaimSpend, encodeClaimHeader, withValunTab,
} from '../src/tab.js';
import {dispatchFlagshipMcpTool} from '../src/flagship_mcp.js';
import {runCli} from '../src/cli.js';
import {publicKey, sign as basisSign} from '../src/basis.js';
import {bytesToHex, hexToBytes, utf8} from '../src/bytes.js';
import {sha256, canonical} from '../src/engine_common.js';

const SK1 = '0'.repeat(63) + '1';
const SK2 = '0'.repeat(63) + '2';
const PK2 = bytesToHex(publicKey(hexToBytes(SK2)));
const FIXED_NOW = Date.parse('2026-12-04T18:00:00.000Z');
const CHALLENGE_EXP = '2026-12-04T19:00:00.000Z';

test('Wave 72 JS RT70-04: withValunTab preserves signed claim untouched in store, enforces challenge expiry & optional requestDigest', async () => {
  const store = new Map();
  const wrapped = withValunTab(
    async inp => ({computed: inp.prompt.length}),
    {
      network: 'valun-testnet-1',
      payee_handle: 'carol-ind',
      unit_price: 50_000,
      mandate_cap: 500_000,
      expires_at: CHALLENGE_EXP,
      store,
      nowMs: () => FIXED_NOW,
      resolveSpender: () => PK2,
      acceptTransferableClaims: true,
      verifyClaim: async () => ({ok: true, max_amount_micro_credits: 50_000}),
      computeRequestDigest: ctx => sha256(canonical({prompt: ctx.prompt})),
    },
  );

  // 1) Claim expiring AFTER challenge.expires_at MUST be refused (402 invalid_claim_spend)
  const overExpClaim = signClaimSpend({
    network: 'valun-testnet-1', claim_kind: 'endorsement_chain', claim_id: 'vend_7204000000000001',
    issuer_handle: 'alice-ind', spender_handle: 'bob-ind', payee_handle: 'carol-ind',
    amount_micro_credits: 50_000, consideration_micro_credits: 50_000,
    deliverable_sha256: sha256(canonical({prompt: 'cheap'})),
    nonce: 'vcls_7204000000000001', expires_at: '2026-12-30T00:00:00.000Z',
  }, SK2);
  const rExp = await wrapped({prompt: 'cheap'}, {prompt: 'cheap', headers: {'X-Valun-Claim': encodeClaimHeader(overExpClaim)}});
  assert.equal(rExp.status, 402);
  assert.equal(rExp.error, 'invalid_claim_spend');

  // 2) Swapped request prompt failing computeRequestDigest MUST be refused (402 invalid_claim_spend)
  const validClaim = signClaimSpend({
    network: 'valun-testnet-1', claim_kind: 'endorsement_chain', claim_id: 'vend_7204000000000002',
    issuer_handle: 'alice-ind', spender_handle: 'bob-ind', payee_handle: 'carol-ind',
    amount_micro_credits: 50_000, consideration_micro_credits: 50_000,
    deliverable_sha256: sha256(canonical({prompt: 'cheap'})),
    nonce: 'vcls_7204000000000002', expires_at: CHALLENGE_EXP,
  }, SK2);
  const rSwap = await wrapped({prompt: 'SWAPPED_EXPENSIVE'}, {prompt: 'SWAPPED_EXPENSIVE', headers: {'X-Valun-Claim': encodeClaimHeader(validClaim)}});
  assert.equal(rSwap.status, 402);
  assert.equal(rSwap.error, 'invalid_claim_spend');

  // 3) Matching prompt succeeds AND stored claim still passes verifyClaimSpend(stored) === true!
  const rOk = await wrapped({prompt: 'cheap'}, {prompt: 'cheap', headers: {'X-Valun-Claim': encodeClaimHeader(validClaim)}});
  assert.equal(rOk.status, 200);
  const stored = store.get('claim:vcls_7204000000000002');
  assert.equal(verifyClaimSpend(stored, {publicKey: PK2, nowMs: FIXED_NOW}), true);
  assert.equal(stored.deliverable_sha256, validClaim.deliverable_sha256);
  assert.equal(store.get('claim_receipt:vcls_7204000000000002').deliverable_sha256, rOk.receipt.deliverable_sha256);
});

test('Wave 72 JS RT70-06: verifyClaimSpend rejects numeric expires_at, falsy backer_handle, self-backer; MCP returns null implied_pct_of_face when !ok', async () => {
  const epochSec = 1_796_500_000;
  const rawEpoch = {
    protocol: 'valun-claim-spend/1', network: 'valun-testnet-1', claim_kind: 'endorsement_chain',
    claim_id: 'vend_7206000000000001', issuer_handle: 'alice-ind', spender_handle: 'bob-ind',
    spender_pubkey: PK2, payee_handle: 'carol-ind', backer_handle: '',
    amount_micro_credits: 50_000, consideration_micro_credits: 50_000,
    deliverable_sha256: '0'.repeat(64), nonce: 'vcls_7206000000000001', expires_at: epochSec,
  };
  const stmt = [
    rawEpoch.protocol, rawEpoch.network, rawEpoch.claim_kind, rawEpoch.claim_id,
    rawEpoch.issuer_handle, rawEpoch.spender_handle, rawEpoch.payee_handle, 'none',
    rawEpoch.amount_micro_credits, rawEpoch.consideration_micro_credits,
    rawEpoch.deliverable_sha256, rawEpoch.nonce, rawEpoch.expires_at,
  ].join('\n');
  rawEpoch.signature = bytesToHex(basisSign(utf8(stmt), hexToBytes(SK2)));
  assert.equal(verifyClaimSpend(rawEpoch, {publicKey: PK2, nowMs: FIXED_NOW}), false);
  assert.equal(verifyClaimSpend({...rawEpoch, expires_at: CHALLENGE_EXP, backer_handle: ''}, {publicKey: PK2, nowMs: FIXED_NOW}), false);
  assert.equal(verifyClaimSpend({...rawEpoch, expires_at: CHALLENGE_EXP, backer_handle: null}, {publicKey: PK2, nowMs: FIXED_NOW}), false);
  assert.throws(() => signClaimSpend({
    claim_kind: 'endorsement_chain', claim_id: 'vend_7206000000000002',
    issuer_handle: 'alice-ind', spender_handle: 'bob-ind', payee_handle: 'carol-ind',
    backer_handle: 'alice-ind', amount_micro_credits: 50_000, expires_at: CHALLENGE_EXP,
  }, SK2), /invalid backer_handle/);

  const mcpOver100 = await dispatchFlagshipMcpTool('valun_tab_verify', {
    mode: 'claim_spend',
    claim_spend: {...rawEpoch, amount_micro_credits: 50_000, consideration_micro_credits: 100_000},
  }, {nowMs: FIXED_NOW});
  assert.equal(mcpOver100.structuredContent.ok, false);
  assert.equal(mcpOver100.structuredContent.implied_pct_of_face, null);
});

test('Wave 72 JS RT70-07: CLI enforces cleanGateOrigin on endorse/outcome/gate/tab/loop and strips CSI/OSC escapes', async () => {
  let hit = false;
  const noHitFetch = async () => { hit = true; return new Response('{}', {status: 200}); };
  for (const argv of [
    ['endorse', 'outcome', '--chain', 'vend_7207000000000001', '--target', 'org/repo#1', '--outcome', 'merged', '--secret-key', SK1, '--post', 'http://192.0.2.1?smuggle='],
    ['endorse', '--to', 'bob-ind', '--target', 'org/repo#1', '--secret-key', SK1, '--post', 'http://192.0.2.1/evil'],
    ['gate', 'check', '--demo-clean', '--post', 'http://192.0.2.1'],
    ['tab', 'call', 'http://192.0.2.1/pilot/v1/tabs/tools/audit', '--demo-diff'],
    ['loop', '--server', 'http://192.0.2.1?x=1'],
  ]) {
    const rc = await runCli(argv, {out: () => {}, err: () => {}, fetchImpl: noHitFetch});
    assert.equal(rc, 2, `Expected exit 2 for ${argv.join(' ')}`);
  }
  assert.equal(hit, false, 'Hostile non-loopback HTTP URLs must never trigger fetch');

  // Terminal ANSI CSI/OSC stripping on endorse --post
  const lines = [];
  const rcAnsi = await runCli([
    'endorse', '--to', 'bob-ind', '--target', 'org/repo#1', '--secret-key', SK1, '--post', 'https://valun.tech',
  ], {
    out: s => lines.push(s), err: () => {},
    fetchImpl: async () => new Response(JSON.stringify({
      ok: true,
      chain: {
        badge_url: 'https://valun.tech/badge\x1b[31mRED\x1b[0m.svg',
        markdown_badge: '![b](https://valun.tech/\x1b]52;c;ZXZpbA==\x07)',
      },
    }), {status: 200}),
  });
  assert.equal(rcAnsi, 0);
  assert.doesNotMatch(lines.join('\n'), /\x1b|\x07|\[31m/);
});
