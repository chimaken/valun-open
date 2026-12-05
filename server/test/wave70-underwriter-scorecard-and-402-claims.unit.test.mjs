import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import {randomBytes} from 'node:crypto';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {canonicalAscii, sha256, NETWORK} from '../lib/pilot/core.mjs';
import {
  PR_OUTCOME_PROTOCOL, SCORECARD_PROTOCOL,
  endorseStatement, recordEndorsement, getEndorsementChain,
  prOutcomeStatement, recordPrOutcome, buildUnderwriterScorecard,
  createCirculateResponse,
} from '../lib/pilot/endorse.mjs';
import {
  CLAIM_SPEND_PROTOCOL, claimSpendStatement, executeMeteredTabAudit, buildClaimRedemptionStats,
  createTabResponse,
} from '../lib/pilot/tab-clearing.mjs';
import {createGateResponse} from '../lib/pilot/gitbills-gate.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';

function makeActor(handle, {operator = '', id} = {}) {
  const kp = generateKeypair();
  return {
    id: id || `vp_${randomBytes(6).toString('hex')}`,
    handle,
    pubkey: kp.pubkeyHex,
    secretHex: kp.secretHex,
    status: 'active',
    operator,
    created_at: '2026-11-01T00:00:00.000Z',
  };
}

function signHop(actor, fields) {
  const hop = {
    network: NETWORK,
    chain_id: fields.chain_id || `vend_${randomBytes(8).toString('hex')}`,
    hop_index: fields.hop_index ?? 1,
    prev_hop_sha256: fields.prev_hop_sha256 ?? '0'.repeat(64),
    origin_ref: fields.origin_ref ?? 'acme/repo#10',
    endorser_handle: actor.handle,
    endorser_pubkey: actor.pubkey,
    endorsee_handle: fields.endorsee_handle,
    amount_micro_credits: fields.amount_micro_credits ?? 150_000,
    purpose: fields.purpose ?? 'vouch_pr',
    target_ref: fields.target_ref ?? 'acme/repo#10',
    expires_at: fields.expires_at ?? new Date(Date.now() + 7 * 86400_000).toISOString(),
  };
  hop.signature = schnorrSign(actor.secretHex, endorseStatement(hop));
  return hop;
}

function signOutcome(attester, fields) {
  const o = {
    protocol: PR_OUTCOME_PROTOCOL,
    network: NETWORK,
    chain_id: fields.chain_id,
    hop_index: fields.hop_index ?? 1,
    target_ref: fields.target_ref ?? 'acme/repo#10',
    outcome: fields.outcome,
    attester_handle: attester.handle,
    attester_pubkey: attester.pubkey,
    evidence_sha256: fields.evidence_sha256 ?? 'a'.repeat(64),
    attested_at: fields.attested_at ?? new Date().toISOString(),
  };
  o.signature = schnorrSign(attester.secretHex, prOutcomeStatement(o));
  return o;
}

function signClaim(spender, fields) {
  const c = {
    protocol: CLAIM_SPEND_PROTOCOL,
    network: NETWORK,
    claim_kind: fields.claim_kind ?? 'endorsement_chain',
    claim_id: fields.claim_id,
    issuer_handle: fields.issuer_handle,
    spender_handle: spender.handle,
    spender_pubkey: spender.pubkey,
    payee_handle: fields.payee_handle ?? 'valun-auditor',
    backer_handle: fields.backer_handle ?? 'none',
    amount_micro_credits: fields.amount_micro_credits ?? 50_000,
    consideration_micro_credits: fields.consideration_micro_credits ?? (fields.amount_micro_credits ?? 50_000),
    deliverable_sha256: fields.deliverable_sha256,
    nonce: fields.nonce ?? `vcls_${randomBytes(8).toString('hex')}`,
    expires_at: fields.expires_at ?? new Date(Date.now() + 3600_000).toISOString(),
  };
  c.signature = schnorrSign(spender.secretHex, claimSpendStatement(c));
  return c;
}

function encodeB64UrlJson(obj) {
  return Buffer.from(canonicalAscii(obj), 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function makeMockPilot(actors) {
  const participants = {};
  for (const a of actors) participants[a.id] = a;
  const s = {
    participants,
    deals: {},
    transfers: {},
    guarantees: {},
    endorse_chains: {},
    endorse_outcomes: {},
    endorse_outcome_reports: {},
    agent_tabs: {},
    claim_redemptions: {},
    claim_spent_totals: {},
    deep_audit_jobs: {},
  };
  return {
    network: NETWORK,
    unit: 'Credits',
    s,
    now: () => Date.now(),
    serverRun: () => false,
    operatorTestIds: new Set(),
    sandboxIds: new Set(),
    houseIds: new Set(),
    serial: fn => fn(),
    save: async () => {},
  };
}

const CLEAN_DIFF = `diff --git a/src/math.js b/src/math.js
--- a/src/math.js
+++ b/src/math.js
@@ -1,2 +1,4 @@
 export function add(a, b) {
   return a + b;
 }
+export function sub(a, b) { return a - b; }
`;

const SLOP_DIFF = `diff --git a/SALADIN_SOLUTION_15.md b/SALADIN_SOLUTION_15.md
new file mode 100644
--- /dev/null
+++ b/SALADIN_SOLUTION_15.md
@@ -0,0 +1,4 @@
+# Autonomous Solution
+Fixes #15 by adding this placeholder summary.
+No source code changes were needed.
+Ready for merge!
`;

function mockGithubFetch(prMap) {
  return async (url, init = {}) => {
    const m = /\/repos\/([^/]+\/[^/]+)\/pulls\/(\d+)$/.exec(String(url));
    if (!m) return new Response('not found', {status: 404});
    const entry = prMap[`${m[1]}#${m[2]}`];
    if (!entry) return new Response('not found', {status: 404});
    const accept = String(init?.headers?.Accept || '');
    if (accept.includes('.diff')) {
      return new Response(entry.diff ?? '', {status: 200});
    }
    return new Response(JSON.stringify({
      state: entry.state ?? 'open',
      merged: entry.merged === true,
      merged_at: entry.merged_at ?? null,
      merge_commit_sha: entry.merge_commit_sha ?? null,
    }), {status: 200});
  };
}

test('Wave 70 Pillar 1 (Hardened H4/M1/M2/L2/L3): Closed-loop PR scorecard, GitHub verification, anti-squatting, #250 exact par, and /gate forbidden-handle filter', async () => {
  const underwriter = makeActor('underwriter-g', {operator: 'Guild Alpha'});
  const hostileNamed = makeActor('crypto-wallet-tokens', {operator: 'Hostile Name Org'});
  const author = makeActor('newcomer-a', {operator: 'Solo Dev A'});
  const maintainer = makeActor('maint-m', {operator: 'Repo Maintainers'});
  const sameOpAttester = makeActor('guild-peer', {operator: 'Ｇｕｉｌｄ　Ａｌｐｈａ'});
  const griefer = makeActor('griefer-x', {operator: 'Random X'});
  const taker = makeActor('taker-t', {operator: 'Independent Taker'});
  const third = makeActor('third-z', {operator: 'Third Party Z'});
  const pilot = makeMockPilot([underwriter, hostileNamed, author, maintainer, sameOpAttester, griefer, taker, third]);

  // L2: Seed a 99.99% (999_999 / 1_000_000) qualified transfer -> MUST still be 'discounted', never 'at_par'
  pilot.s.deals.d_prior = {
    id: 'd_prior', payer: taker.id, payee: third.id, status: 'note_issued',
    credit_note: {recorded_at: '2026-11-10T00:00:00.000Z'},
  };
  pilot.s.transfers.tr_mark1 = {
    id: 'tr_mark1', state: 'applied', subrogation: false, deal_id: 'd_sale',
    applied_at: '2026-11-15T00:00:00.000Z',
    issuer: {id: underwriter.id}, payer: {id: author.id}, payee: {id: taker.id},
    amount: 1_000_000, consideration: 999_999,
  };
  pilot.s.guarantees.g1 = {
    id: 'g1', state: 'active', backer: underwriter.id, issuer: author.id,
    terms: {cap: {amount: 500_000}},
  };

  const hop1 = signHop(underwriter, {endorsee_handle: author.handle, origin_ref: 'acme/repo#10', target_ref: 'acme/repo#10', amount_micro_credits: 120_000});
  const hop2 = signHop(underwriter, {endorsee_handle: author.handle, origin_ref: 'acme/repo#11', target_ref: 'acme/repo#11', amount_micro_credits: 80_000});
  const hopHostile = signHop(hostileNamed, {endorsee_handle: author.handle, origin_ref: 'acme/repo#12', target_ref: 'acme/repo#12', amount_micro_credits: 50_000});
  await recordEndorsement(pilot, hop1);
  await recordEndorsement(pilot, hop2);
  await recordEndorsement(pilot, hopHostile);

  const ghFetch = mockGithubFetch({
    'acme/repo#10': {state: 'closed', merged: true, merged_at: new Date(Date.now() + 60_000).toISOString(), merge_commit_sha: 'b'.repeat(40), diff: CLEAN_DIFF},
    'acme/repo#11': {state: 'closed', merged: false, diff: SLOP_DIFF},
    'acme/repo#12': {state: 'open', merged: false, diff: CLEAN_DIFF},
  });

  // 1) Self-attestation of merged by underwriter OR endorsee MUST fail 403
  await assert.rejects(
    () => recordPrOutcome(pilot, signOutcome(underwriter, {chain_id: hop1.chain_id, target_ref: 'acme/repo#10', outcome: 'merged'}), {fetchImpl: ghFetch}),
    err => err.code === 'self_attestation_refused' && err.status === 403,
  );
  await assert.rejects(
    () => recordPrOutcome(pilot, signOutcome(author, {chain_id: hop1.chain_id, target_ref: 'acme/repo#10', outcome: 'merged'}), {fetchImpl: ghFetch}),
    err => err.code === 'self_attestation_refused' && err.status === 403,
  );

  // 2) H4: Unparseable "x" proof_diff MUST fail 400 invalid_proof_diff (even with matching hash!)
  await assert.rejects(
    () => recordPrOutcome(pilot, {
      ...signOutcome(griefer, {chain_id: hop1.chain_id, target_ref: 'acme/repo#10', outcome: 'slop_rejected', evidence_sha256: sha256('x')}),
      proof_diff: 'x',
    }, {fetchImpl: ghFetch}),
    err => err.code === 'invalid_proof_diff' && err.status === 400,
  );

  // H4: Mismatched evidence_sha256 MUST fail 400 evidence_hash_mismatch
  await assert.rejects(
    () => recordPrOutcome(pilot, {
      ...signOutcome(griefer, {chain_id: hop1.chain_id, target_ref: 'acme/repo#10', outcome: 'slop_rejected', evidence_sha256: 'f'.repeat(64)}),
      proof_diff: SLOP_DIFF,
    }, {fetchImpl: ghFetch}),
    err => err.code === 'evidence_hash_mismatch' && err.status === 400,
  );

  // H4: Cross-PR slop diff spoofing on clean acme/repo#10 MUST fail 409 github_diff_mismatch
  await assert.rejects(
    () => recordPrOutcome(pilot, {
      ...signOutcome(griefer, {chain_id: hop1.chain_id, target_ref: 'acme/repo#10', outcome: 'slop_rejected', evidence_sha256: sha256(SLOP_DIFF)}),
      proof_diff: SLOP_DIFF,
    }, {fetchImpl: ghFetch}),
    err => err.code === 'github_diff_mismatch' && err.status === 409,
  );

  // M1: Slot-squatting closed_unmerged on open acme/repo#12 MUST fail 409 github_state_mismatch
  await assert.rejects(
    () => recordPrOutcome(pilot, signOutcome(griefer, {
      chain_id: hopHostile.chain_id, target_ref: 'acme/repo#12', outcome: 'closed_unmerged',
    }), {fetchImpl: ghFetch}),
    err => err.code === 'github_state_mismatch' && err.status === 409,
  );

  // M1: Without GitHub verifier, third-party report is isolated (canonical: false) and NEVER blocks canonical merge!
  const unverifiedReport = await recordPrOutcome(pilot, signOutcome(griefer, {
    chain_id: hop1.chain_id, target_ref: 'acme/repo#10', outcome: 'closed_unmerged',
  }));
  assert.equal(unverifiedReport.canonical, false);

  // M2: Same-operator merged attestation stays isolated (canonical: false) and NEVER counts toward merge_rate_pct!
  const sameOpMerge = await recordPrOutcome(pilot, signOutcome(sameOpAttester, {
    chain_id: hop1.chain_id, target_ref: 'acme/repo#10', outcome: 'merged',
  }), {fetchImpl: ghFetch});
  assert.equal(sameOpMerge.canonical, false);
  assert.equal(sameOpMerge.outcome.same_operator_attestation, true);

  // 3) Independent maintainer records GitHub-verified merged on hop1 -> canonical: true!
  const mergeRes = await recordPrOutcome(pilot, signOutcome(maintainer, {
    chain_id: hop1.chain_id, target_ref: 'acme/repo#10', outcome: 'merged',
  }), {fetchImpl: ghFetch});
  assert.equal(mergeRes.canonical, true);
  assert.equal(mergeRes.outcome.github_verified, true);
  assert.equal(mergeRes.outcome.evidence_group, 'independent');

  // 4) GitHub-verified slop_rejected on hop2 -> canonical: true, proof_verified: true!
  const slopRes = await recordPrOutcome(pilot, {
    ...signOutcome(maintainer, {
      chain_id: hop2.chain_id, target_ref: 'acme/repo#11', outcome: 'slop_rejected',
      evidence_sha256: sha256(SLOP_DIFF),
    }),
    proof_diff: SLOP_DIFF,
  }, {fetchImpl: ghFetch});
  assert.equal(slopRes.canonical, true);
  assert.equal(slopRes.outcome.proof_verified, true);
  assert.ok(slopRes.outcome.proof_slop_score >= 50);

  // 5) Check aggregated scorecard + L2 exact par rule
  const sc = buildUnderwriterScorecard(pilot);
  assert.equal(sc.protocol, SCORECARD_PROTOCOL);
  const row = sc.independent.underwriters.find(u => u.underwriter_handle === underwriter.handle);
  assert.ok(row);
  assert.equal(row.vouch_count, 2);
  assert.equal(row.active_vouch_micro_credits, 200_000);
  assert.equal(row.active_guarantee_cap_micro_credits, 500_000);
  assert.equal(row.outcomes.merged, 1);
  assert.equal(row.outcomes.verified_slop_defaults, 1);
  assert.equal(row.merge_rate_pct, 50);
  assert.equal(row.verified_default_rate_pct, 50);
  assert.equal(row.advisory_underwriting_tier, 'restricted');
  assert.equal(row.par_pricing.qualified_transfer_count, 1);
  assert.equal(row.par_pricing.par_status, 'discounted', 'L2: 999999/1000000 MUST be discounted, never at_par');

  // L3: /gate HTML hides hostile handle matching FORBIDDEN so zero chain jargon ever leaks onto /gate!
  const gateResp = createGateResponse('', {valunShell: true, underwriterScorecard: sc});
  assert.equal(gateResp.status, 200);
  assert.match(gateResp.body, /@underwriter-g/);
  assert.doesNotMatch(gateResp.body, /@crypto-wallet-tokens/);
  assert.doesNotMatch(gateResp.body, /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i);

  const circResp = createCirculateResponse(pilot, '', {origin: 'https://valun.tech'});
  assert.equal(circResp.status, 200);
  assert.match(circResp.body, /Agent Acceptance House Underwriter Scorecards/);
});

test('Wave 70 Pillar 2 (Hardened H1/H2/M6/L1): C-Side HTTP 402 claims, onward-hop balance conservation, tombstone anti-revival, fixed payee, and atomic deep-queue failure', async () => {
  const issuerA = makeActor('issuer-a', {operator: 'Org Alpha'});
  const spenderB = makeActor('spender-b', {operator: 'Org Beta'});
  const peerD = makeActor('peer-d', {operator: 'Org Delta'});
  const payeeC = makeActor('valun-auditor', {operator: 'Org Gamma'});
  const deepPayeeC = makeActor('house-opus-auditor', {operator: 'Org Gamma'});
  const otherPayee = makeActor('other-payee', {operator: 'Org Epsilon'});
  const pilot = makeMockPilot([issuerA, spenderB, peerD, payeeC, deepPayeeC, otherPayee]);

  const hop1 = signHop(issuerA, {
    endorsee_handle: spenderB.handle, purpose: 'relay_bounty',
    origin_ref: 'org/repo#1', target_ref: 'org/repo#1', amount_micro_credits: 150_000,
  });
  const rec1 = await recordEndorsement(pilot, hop1);

  const fastReqSha = sha256(canonicalAscii({tier: 'fast', diff_sha256: sha256(CLEAN_DIFF), focus: ''}));

  // Spend 100k of 150k -> remaining 50k
  const spend1 = signClaim(spenderB, {
    claim_kind: 'endorsement_chain', claim_id: hop1.chain_id,
    issuer_handle: issuerA.handle, payee_handle: 'valun-auditor',
    amount_micro_credits: 100_000, deliverable_sha256: fastReqSha,
  });
  const res1 = await executeMeteredTabAudit(pilot, {claimHeader: encodeB64UrlJson(spend1), body: {diff: CLEAN_DIFF}});
  assert.equal(res1.status, 200);
  assert.equal(res1.body.claim_redemption.remaining_claim_micro_credits, 50_000);

  // H1: summarizeChain reflects spent & remaining accurately
  const chainView = getEndorsementChain(pilot, hop1.chain_id);
  assert.equal(chainView.spent_micro_credits, 100_000);
  assert.equal(chainView.remaining_micro_credits, 50_000);

  // H1: B trying to endorse full 150k (or 60k > 50k remaining) onward to D MUST fail 409 insufficient_claim_balance!
  const hop2Over = signHop(spenderB, {
    chain_id: hop1.chain_id, hop_index: 2, prev_hop_sha256: rec1.hop.hop_sha256,
    origin_ref: 'org/repo#1', endorsee_handle: peerD.handle,
    purpose: 'pay_peer', target_ref: 'org/repo#2', amount_micro_credits: 60_000,
  });
  await assert.rejects(
    () => recordEndorsement(pilot, hop2Over),
    err => err.code === 'insufficient_claim_balance' && err.status === 409,
  );

  // H2: Even if chain expires & is pruned & claim_redemptions evicted, tombstone blocks recreating chain_id AND blocks appending to expired chain!
  const expTime = Date.parse(hop1.expires_at) + 1000;
  const hop2Expired = signHop(spenderB, {
    chain_id: hop1.chain_id, hop_index: 2, prev_hop_sha256: rec1.hop.hop_sha256,
    origin_ref: 'org/repo#1', endorsee_handle: peerD.handle,
    purpose: 'pay_peer', target_ref: 'org/repo#2', amount_micro_credits: 50_000,
    expires_at: new Date(expTime + 86400_000).toISOString(),
  });
  await assert.rejects(
    () => recordEndorsement(pilot, hop2Expired, {now: expTime}),
    err => err.code === 'chain_expired' && err.status === 409,
  );
  delete pilot.s.endorse_chains[hop1.chain_id];
  delete pilot.s.claim_redemptions[spend1.nonce];
  await assert.rejects(
    () => recordEndorsement(pilot, hop1),
    err => err.code === 'chain_id_already_spent' && err.status === 409,
  );

  // M6: backed_deal_transfer MUST match endpoint's fixed payee (valun-auditor), refusing unrelated payee override
  pilot.s.transfers.tr_other = {
    id: 'tr_other', state: 'applied', subrogation: false, deal_id: 'd_other',
    applied_at: new Date().toISOString(),
    issuer: {id: issuerA.id}, payer: {id: spenderB.id}, payee: {id: otherPayee.id},
    amount: 100_000, portable_backing_at_transfer: {moving_covered_amount: 100_000},
  };
  const replayOther = signClaim(spenderB, {
    claim_kind: 'backed_deal_transfer', claim_id: 'tr_other',
    issuer_handle: issuerA.handle, payee_handle: otherPayee.handle,
    amount_micro_credits: 50_000, deliverable_sha256: fastReqSha,
  });
  await assert.rejects(
    () => executeMeteredTabAudit(pilot, {
      claimHeader: encodeB64UrlJson(replayOther),
      body: {diff: CLEAN_DIFF, payee_handle: otherPayee.handle},
    }),
    err => err.code === 'wrong_payee' && err.status === 402,
  );

  // M6: Split spending 1 valid Basis transfer (valun-auditor) twice counts as 1 distinct basis_transfer_verified_count!
  pilot.s.transfers.tr_valid = {
    id: 'tr_valid', state: 'applied', subrogation: false, deal_id: 'd_audit_valid',
    applied_at: new Date().toISOString(),
    issuer: {id: issuerA.id}, payer: {id: spenderB.id}, payee: {id: payeeC.id},
    amount: 100_000, portable_backing_at_transfer: {moving_covered_amount: 100_000},
  };
  for (let i = 0; i < 2; i++) {
    const sp = signClaim(spenderB, {
      claim_kind: 'backed_deal_transfer', claim_id: 'tr_valid',
      issuer_handle: issuerA.handle, payee_handle: 'valun-auditor',
      amount_micro_credits: 50_000, deliverable_sha256: fastReqSha,
    });
    const r = await executeMeteredTabAudit(pilot, {claimHeader: encodeB64UrlJson(sp), body: {diff: CLEAN_DIFF}});
    assert.equal(r.status, 200);
  }
  const stats = buildClaimRedemptionStats(pilot);
  assert.equal(stats.independent.redemption_count, 2);
  assert.equal(stats.independent.basis_transfer_verified_count, 1);
  assert.equal(stats.independent.first_light_qualifying_count, 1);

  // L1: Deep-tier claim spend when queue is full of 100 unexpired jobs fails 503 WITHOUT debiting claim balance!
  const deepHop = signHop(issuerA, {
    endorsee_handle: spenderB.handle, purpose: 'redeem_compute',
    origin_ref: 'org/repo#99', target_ref: 'house-opus-auditor', amount_micro_credits: 300_000,
  });
  await recordEndorsement(pilot, deepHop);
  for (let i = 0; i < 100; i++) {
    const jid = `vda_${String(i).padStart(16, '0')}`;
    pilot.s.deep_audit_jobs[jid] = {
      job_id: jid, status: 'queued', payer_handle: 'other-payer', payee_handle: 'house-opus-auditor',
      queued_at: new Date().toISOString(),
    };
  }
  const deepReqSha = sha256(canonicalAscii({tier: 'deep', diff_sha256: sha256(CLEAN_DIFF), focus: ''}));
  const deepSpend = signClaim(spenderB, {
    claim_kind: 'endorsement_chain', claim_id: deepHop.chain_id,
    issuer_handle: issuerA.handle, payee_handle: 'house-opus-auditor',
    amount_micro_credits: 250_000, deliverable_sha256: deepReqSha,
  });
  await assert.rejects(
    () => executeMeteredTabAudit(pilot, {claimHeader: encodeB64UrlJson(deepSpend), body: {diff: CLEAN_DIFF, tier: 'deep'}}),
    err => err.code === 'deep_queue_busy' && err.status === 503,
  );
  assert.equal(getEndorsementChain(pilot, deepHop.chain_id).spent_micro_credits, 0, 'L1: failed deep-queue insert MUST NOT debit claim');
});

test('Wave 70 Live HTTP: /pilot/v1/endorse/scorecard, /pilot/v1/endorse/outcome (GitHub-verified), /pilot/v1/tabs/claims, and X-Valun-Claim 402->200', async () => {
  const issuerA = makeActor('http-issuer', {operator: 'Http Org A'});
  const spenderB = makeActor('http-spender', {operator: 'Http Org B'});
  const maintM = makeActor('http-maint', {operator: 'Http Org M'});
  const payeeC = makeActor('valun-auditor', {operator: 'Http Org C'});
  const pilot = makeMockPilot([issuerA, spenderB, maintM, payeeC]);
  const ghFetch = mockGithubFetch({'demo/repo#7': {state: 'closed', merged: true, merged_at: new Date(Date.now() + 60_000).toISOString(), merge_commit_sha: 'c'.repeat(40)}});
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 1000, publicCacheMs: PUBLIC_CACHE_MS, fetchImpl: ghFetch}});
  const srv = http.createServer(createHandler({
    service: {info: async () => ({})},
    cfg: {deployment: 'testnet', publicOrigin: 'https://valun.tech'},
    pilotRoutes: routes,
    publicDir: path.resolve('public'),
  }));
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const hop = signHop(issuerA, {endorsee_handle: spenderB.handle, purpose: 'vouch_pr', origin_ref: 'demo/repo#7', target_ref: 'demo/repo#7', amount_micro_credits: 100_000});
    const rEndorse = await fetch(`${base}/pilot/v1/endorse`, {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(hop)});
    assert.equal(rEndorse.status, 200);

    const out = signOutcome(maintM, {chain_id: hop.chain_id, target_ref: 'demo/repo#7', outcome: 'merged'});
    const rOut = await fetch(`${base}/pilot/v1/endorse/outcome`, {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(out)});
    assert.equal(rOut.status, 200);
    assert.equal(rOut.headers.get('access-control-allow-origin'), '*');
    const outJson = await rOut.json();
    assert.equal(outJson.canonical, true);
    assert.equal(outJson.outcome.github_verified, true);

    const rSc = await fetch(`${base}/pilot/v1/endorse/scorecard?handle=${issuerA.handle}`);
    assert.equal(rSc.status, 200);
    const scJson = await rSc.json();
    assert.equal(scJson.summary.total_merged, 1);
    assert.equal(scJson.independent.underwriters[0].merge_rate_pct, 100);

    const rBadSc = await fetch(`${base}/pilot/v1/endorse/scorecard?handle=BAD!!`);
    assert.equal(rBadSc.status, 400);

    const r402 = await fetch(`${base}/pilot/v1/tabs/tools/audit`, {
      method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({diff: CLEAN_DIFF}),
    });
    assert.equal(r402.status, 402);
    const body402 = await r402.json();
    assert.equal(body402.transferable_claim_header, 'X-Valun-Claim');

    const reqSha = sha256(canonicalAscii({tier: 'fast', diff_sha256: sha256(CLEAN_DIFF), focus: ''}));
    // RT70-05: PR vouch hops (vouch_pr) cannot be spent directly on HTTP 402 tools (409 vouch_hop_not_spendable).
    const badVouchClaim = signClaim(spenderB, {
      claim_kind: 'endorsement_chain', claim_id: hop.chain_id,
      issuer_handle: issuerA.handle, payee_handle: 'valun-auditor',
      amount_micro_credits: 50_000, deliverable_sha256: reqSha,
    });
    const rVouch409 = await fetch(`${base}/pilot/v1/tabs/tools/audit`, {
      method: 'POST',
      headers: {'content-type': 'application/json', 'X-Valun-Claim': encodeB64UrlJson(badVouchClaim)},
      body: JSON.stringify({diff: CLEAN_DIFF}),
    });
    assert.equal(rVouch409.status, 409);

    const payHop = signHop(issuerA, {endorsee_handle: spenderB.handle, purpose: 'redeem_compute', origin_ref: 'demo/repo#8', target_ref: 'demo/repo#8', amount_micro_credits: 100_000});
    const rPayEndorse = await fetch(`${base}/pilot/v1/endorse`, {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(payHop)});
    assert.equal(rPayEndorse.status, 200);

    const claim = signClaim(spenderB, {
      claim_kind: 'endorsement_chain', claim_id: payHop.chain_id,
      issuer_handle: issuerA.handle, payee_handle: 'valun-auditor',
      amount_micro_credits: 50_000, deliverable_sha256: reqSha,
    });
    const r200 = await fetch(`${base}/pilot/v1/tabs/tools/audit`, {
      method: 'POST',
      headers: {'content-type': 'application/json', 'X-Valun-Claim': encodeB64UrlJson(claim)},
      body: JSON.stringify({diff: CLEAN_DIFF}),
    });
    assert.equal(r200.status, 200);
    const body200 = await r200.json();
    assert.equal(body200.payment_mode, 'transferable_claim');
    assert.equal(body200.claim_redemption.remaining_claim_micro_credits, 50_000);

    const rClaims = await fetch(`${base}/pilot/v1/tabs/claims`);
    assert.equal(rClaims.status, 200);
    const claimsJson = await rClaims.json();
    assert.equal(claimsJson.independent.redemption_count, 1);
  } finally {
    await new Promise(resolve => srv.close(resolve));
  }
});
