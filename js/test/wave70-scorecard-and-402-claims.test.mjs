import test from 'node:test';
import assert from 'node:assert/strict';
import {generateSecret, publicKey} from '../src/basis.js';
import {bytesToHex} from '../src/bytes.js';
import {
  PR_OUTCOME_PROTOCOL, prOutcomeStatement, signPrOutcome, verifyPrOutcome, prOutcomeDigest,
  CLAIM_SPEND_PROTOCOL, claimSpendStatement, signClaimSpend, verifyClaimSpend,
  encodeClaimHeader, decodeClaimHeader, withValunTab, createTabChallenge,
  dispatchFlagshipMcpTool,
} from '../src/index.js';
import {runCli} from '../src/cli.js';
import {canonical, sha256} from '../src/engine_common.js';

const NOW_MS = Date.parse('2026-12-04T20:00:00.000Z');
const FUTURE_ISO = '2026-12-04T21:00:00.000Z';
const NOW_ISO = '2026-12-04T20:00:00.000Z';

test('Wave 70 JS: valun-pr-outcome/1 signing, strict schema, skew checks, and MCP valun_endorse_verify', async () => {
  const sec = generateSecret();
  const pk = bytesToHex(publicKey(sec));
  const out = signPrOutcome({
    chain_id: 'vend_0123456789abcdef',
    hop_index: 1,
    target_ref: 'acme/repo#42',
    outcome: 'merged',
    attester_handle: 'maint-m',
    evidence_sha256: 'a'.repeat(64),
    attested_at: NOW_ISO,
  }, sec);
  assert.equal(out.protocol, PR_OUTCOME_PROTOCOL);
  assert.equal(verifyPrOutcome(out, {publicKey: pk, nowMs: NOW_MS}), true);
  const digest = prOutcomeDigest(out);
  assert.match(digest, /^[0-9a-f]{64}$/);
  assert.ok(prOutcomeStatement(out).startsWith('valun-pr-outcome/1\nvalun-testnet-1\n'));

  // Tampered outcome / extra key / future skew > 5 min MUST fail
  assert.equal(verifyPrOutcome({...out, outcome: 'slop_rejected'}, {nowMs: NOW_MS}), false);
  assert.equal(verifyPrOutcome({...out, extra: 1}, {nowMs: NOW_MS}), false);
  const farFuture = signPrOutcome({...out, attested_at: '2026-12-04T20:10:00.000Z'}, sec);
  assert.equal(verifyPrOutcome(farFuture, {nowMs: NOW_MS}), false);

  // MCP valun_endorse_verify supports outcome mode offline
  const mcpOk = await dispatchFlagshipMcpTool('valun_endorse_verify', {
    outcome: out, public_key: pk, target_ref: 'acme/repo#42',
  }, {nowMs: NOW_MS});
  assert.equal(mcpOk.isError, false);
  assert.equal(mcpOk.structuredContent.ok, true);
  assert.equal(mcpOk.structuredContent.outcome_sha256, digest);

  const mcpMismatch = await dispatchFlagshipMcpTool('valun_endorse_verify', {
    outcome: out, target_ref: 'other/repo#1',
  }, {nowMs: NOW_MS});
  assert.equal(mcpMismatch.structuredContent.ok, false);
  assert.equal(mcpMismatch.structuredContent.reason, 'target_ref_mismatch');
});

test('Wave 70 JS: valun-claim-spend/1 signing, withValunTab C-side X-Valun-Claim acceptance, anti-replay, rollback, and MCP', async () => {
  const secB = generateSecret();
  const pkB = bytesToHex(publicKey(secB));

  // Circular A == B rejected
  assert.throws(() => signClaimSpend({
    claim_id: 'vend_0123456789abcdef', issuer_handle: 'same-a', spender_handle: 'same-a',
    payee_handle: 'tool-c', amount_micro_credits: 50_000, expires_at: FUTURE_ISO,
  }, secB));
  // Consideration > amount rejected
  assert.throws(() => signClaimSpend({
    claim_id: 'vend_0123456789abcdef', issuer_handle: 'issuer-a', spender_handle: 'spender-b',
    payee_handle: 'tool-c', amount_micro_credits: 50_000, consideration_micro_credits: 60_000, expires_at: FUTURE_ISO,
  }, secB));

  const claim = signClaimSpend({
    claim_kind: 'endorsement_chain',
    claim_id: 'vend_0123456789abcdef',
    issuer_handle: 'issuer-a',
    spender_handle: 'spender-b',
    payee_handle: 'tool-c',
    backer_handle: 'backer-g',
    amount_micro_credits: 100_000,
    consideration_micro_credits: 80_000,
    deliverable_sha256: 'b'.repeat(64),
    expires_at: FUTURE_ISO,
  }, secB);
  assert.equal(claim.protocol, CLAIM_SPEND_PROTOCOL);
  assert.equal(verifyClaimSpend(claim, {publicKey: pkB, nowMs: NOW_MS}), true);
  const hdr = encodeClaimHeader(claim);
  assert.deepEqual(decodeClaimHeader(hdr), claim);
  assert.ok(claimSpendStatement(claim).startsWith('valun-claim-spend/1\nvalun-testnet-1\n'));

  // MCP valun_tab_verify claim_spend mode
  const mcpClaim = await dispatchFlagshipMcpTool('valun_tab_verify', {
    mode: 'claim_spend', claim_spend: claim, public_key: pkB,
  }, {nowMs: NOW_MS});
  assert.equal(mcpClaim.isError, false);
  assert.equal(mcpClaim.structuredContent.ok, true);
  assert.equal(mcpClaim.structuredContent.implied_pct_of_face, 80);

  // H3: default withValunTab refuses transferable claims unless opted in with mandatory verifyClaim
  const defaultWrapped = withValunTab(async input => ({ok: input}), {
    payee_handle: 'tool-c', unit_price: 50_000, mandate_cap: 5_000_000, expires_at: FUTURE_ISO,
    resolvePayer: h => (h === 'spender-b' ? pkB : null), nowMs: () => NOW_MS,
  });
  const rDefaultRefused = await defaultWrapped('diff1', {headers: {'X-Valun-Claim': hdr}});
  assert.equal(rDefaultRefused.status, 402);
  assert.throws(() => withValunTab(async x => x, {
    payee_handle: 'tool-c', payerPublicKey: pkB, acceptTransferableClaims: true,
  }), /verifyClaim is required/);

  // withValunTab opt-in accepts X-Valun-Claim (A -> B -> C), enforces per-claim cap, blocks replay, rolls back on error
  let shouldThrow = false;
  const wrapped = withValunTab(async (input) => {
    if (shouldThrow) throw new Error('tool boom');
    return {audited: input};
  }, {
    payee_handle: 'tool-c',
    unit_price: 50_000,
    mandate_cap: 5_000_000,
    expires_at: FUTURE_ISO,
    resolveSpender: h => (h === 'spender-b' ? pkB : null),
    acceptedIssuers: ['issuer-a'],
    acceptedBackers: ['backer-g'],
    acceptTransferableClaims: true,
    verifyClaim: c => (c.claim_id === 'vend_0123456789abcdef' ? {ok: true, max_amount_micro_credits: 100_000} : false),
    nowMs: () => NOW_MS,
  });

  // 1) Unpaid -> 402
  const r402 = await wrapped('x', {});
  assert.equal(r402.status, 402);

  // 2) Dual header ambiguity -> 402 ambiguous_payment_header
  const rDual = await wrapped('x', {headers: {'X-Valun-Tab': 'abc', 'X-Valun-Claim': hdr}});
  assert.equal(rDual.status, 402);
  assert.equal(rDual.error, 'ambiguous_payment_header');

  // 3) Handler error rolls back both nonce and per-claim spent cap so retry succeeds cleanly
  shouldThrow = true;
  await assert.rejects(() => wrapped('diff1', {headers: {'X-Valun-Claim': hdr}}), /tool boom/);
  shouldThrow = false;
  const r200 = await wrapped('diff1', {headers: {'X-Valun-Claim': hdr}});
  assert.equal(r200.status, 200);
  assert.equal(r200.payment_mode, 'transferable_claim');
  assert.deepEqual(r200.result, {audited: 'diff1'});
  assert.equal(r200.receipt.tab_id, claim.nonce);
  assert.equal(r200.receipt.cumulative_amount, 80_000);

  // 4) Replay same nonce -> 402 replay_nonce
  const rReplay = await wrapped('diff1', {headers: {'X-Valun-Claim': hdr}});
  assert.equal(rReplay.status, 402);
  assert.equal(rReplay.error, 'replay_nonce');

  // 5) H3: Fresh nonce on SAME claim_id exceeding per-claim cap -> 402 insufficient_claim_balance!
  const claim2 = signClaimSpend({
    claim_kind: 'endorsement_chain', claim_id: 'vend_0123456789abcdef',
    issuer_handle: 'issuer-a', spender_handle: 'spender-b', payee_handle: 'tool-c',
    backer_handle: 'backer-g', amount_micro_credits: 50_000, consideration_micro_credits: 50_000,
    deliverable_sha256: 'b'.repeat(64), expires_at: FUTURE_ISO,
  }, secB);
  const rOverCap = await wrapped('diff2', {headers: {'X-Valun-Claim': encodeClaimHeader(claim2)}});
  assert.equal(rOverCap.status, 402);
  assert.equal(rOverCap.error, 'insufficient_claim_balance');
});

test('Wave 70 JS CLI: endorse outcome, endorse scorecard (ANSI stripped), and tab call --claim-id', async () => {
  const sec = generateSecret();
  const secHex = bytesToHex(sec);
  const lines = [];
  const rc1 = await runCli([
    'endorse', 'outcome', '--chain', 'vend_0123456789abcdef', '--target', 'acme/repo#7',
    '--outcome', 'merged', '--from', 'maint-m', '--secret-key', secHex, '--json',
  ], {out: s => lines.push(s), err: () => {}});
  assert.equal(rc1, 0);
  const parsedOut = JSON.parse(lines.join('\n'));
  assert.equal(parsedOut.protocol, PR_OUTCOME_PROTOCOL);
  assert.equal(verifyPrOutcome(parsedOut.outcome), true);

  // endorse scorecard strips ANSI/OSC-52 control sequences
  const scLines = [];
  const rc2 = await runCli(['endorse', 'scorecard', '--server', 'https://valun.tech'], {
    out: s => scLines.push(s),
    err: () => {},
    fetchImpl: async () => new Response(JSON.stringify({
      summary: {underwriter_count: 1, total_vouches: 2, total_merged: 2, total_resolved: 2, total_verified_slop_defaults: 0},
      independent: {underwriters: [{underwriter_handle: 'guild\x1b]52;c;ZXZpbA==\x07', vouch_count: 2, merge_rate_pct: 100, verified_default_rate_pct: 0, par_pricing: {face_weighted_pct_display: '99%', par_status: 'at_par'}, advisory_underwriting_tier: 'high_standing'}]},
      operator_and_team: {underwriters: []},
      unknown: {underwriters: []},
    }), {status: 200}),
  });
  assert.equal(rc2, 0);
  assert.doesNotMatch(scLines.join('\n'), /\x1b|\x07/);

  // M5: tab call --claim-id without --max-price / --amount MUST refuse (exit 2)
  const rcNoMax = await runCli([
    'tab', 'call', 'https://valun.tech/pilot/v1/tabs/tools/audit',
    '--demo-diff', '--claim-id', 'vend_0123456789abcdef', '--issuer', 'issuer-a',
    '--handle', 'spender-b', '--secret-key', secHex, '--json',
  ], {
    out: () => {},
    err: () => {},
    fetchImpl: async () => new Response(JSON.stringify({
      challenge: createTabChallenge({payee_handle: 'valun-auditor', unit_price: 50_000, mandate_cap: 5_000_000}),
    }), {status: 402}),
  });
  assert.equal(rcNoMax, 2);

  // M5: Server challenge exceeding --max-price MUST refuse (exit 2)
  const rcOverMax = await runCli([
    'tab', 'call', 'https://valun.tech/pilot/v1/tabs/tools/audit',
    '--demo-diff', '--claim-id', 'vend_0123456789abcdef', '--issuer', 'issuer-a',
    '--handle', 'spender-b', '--secret-key', secHex, '--max-price', '40000', '--json',
  ], {
    out: () => {},
    err: () => {},
    fetchImpl: async () => new Response(JSON.stringify({
      challenge: createTabChallenge({payee_handle: 'valun-auditor', unit_price: 50_000, mandate_cap: 5_000_000}),
    }), {status: 402}),
  });
  assert.equal(rcOverMax, 2);

  // tab call --claim-id with --max-price sends X-Valun-Claim header and verifies deliverable receipt
  let sawClaimHeader = null;
  const tabLines = [];
  const rc3 = await runCli([
    'tab', 'call', 'https://valun.tech/pilot/v1/tabs/tools/audit',
    '--demo-diff', '--claim-id', 'vend_0123456789abcdef', '--issuer', 'issuer-a',
    '--handle', 'spender-b', '--secret-key', secHex, '--max-price', '100000', '--json',
  ], {
    out: s => tabLines.push(s),
    err: () => {},
    fetchImpl: async (_url, init) => {
      const h = init.headers || {};
      if (!h['X-Valun-Claim']) {
        return new Response(JSON.stringify({
          challenge: createTabChallenge({payee_handle: 'valun-auditor', unit_price: 50_000, mandate_cap: 5_000_000}),
        }), {status: 402});
      }
      sawClaimHeader = decodeClaimHeader(h['X-Valun-Claim']);
      const resObj = {audit: {verdict: 'clean', secret_findings: [], sensitive_paths: []}};
      return new Response(JSON.stringify({
        status: 200, ok: true, payment_mode: 'transferable_claim',
        result: resObj,
        receipt: {protocol: 'valun-deliverable/1', deliverable_sha256: sha256(canonical(resObj))},
      }), {status: 200});
    },
  });
  assert.equal(rc3, 0);
  assert.equal(sawClaimHeader.protocol, CLAIM_SPEND_PROTOCOL);
  assert.equal(sawClaimHeader.issuer_handle, 'issuer-a');
  assert.equal(sawClaimHeader.spender_handle, 'spender-b');
  assert.equal(verifyClaimSpend(sawClaimHeader), true);
});
