import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {Pilot, PilotStore, PILOT_DENOMINATION, NETWORK, sha256, canonicalAscii} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {
  ENDORSE_PROTOCOL, PR_OUTCOME_PROTOCOL,
  endorseStatement, prOutcomeStatement,
  recordEndorsement, recordPrOutcome, buildUnderwriterScorecard, getEndorsementChain,
} from '../lib/pilot/endorse.mjs';
import {
  CLAIM_SPEND_PROTOCOL,
  claimSpendStatement, executeMeteredTabAudit, buildClaimRedemptionStats,
} from '../lib/pilot/tab-clearing.mjs';
import {createGateResponse, createGateOgResponse, renderGateClientScript} from '../lib/pilot/gitbills-gate.mjs';
import {renderGitBillsLandingPage} from '../lib/pilot/discovery.mjs';

const FIXED_NOW = Date.parse('2026-12-04T18:00:00.000Z');
const FIXED_EXP = '2026-12-25T18:00:00.000Z';
const FIXED_ATTESTED = '2026-12-04T18:01:00.000Z';
const DIFF_A = 'diff --git a/src/a.js b/src/a.js\n--- a/src/a.js\n+++ b/src/a.js\n@@ -1,1 +1,2 @@\n export const a = 1;\n+export const b = 2;\n';
const SLOP_DIFF = 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,1 +1,2 @@\n node_modules/\n+.aider*\n';

function deterministicRng(seed) {
  let c = seed;
  return len => {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = ((c = (c * 1103515245 + 12345) & 0x7fffffff) >>> 16) & 0xff;
    return out;
  };
}

const KEYS = [11, 22, 33, 44, 55].map(s => generateKeypair(deterministicRng(s)));
const encodeB64Url = obj => Buffer.from(canonicalAscii(obj), 'utf8').toString('base64url');

function signHop(key, fields) {
  const base = {
    network: NETWORK, chain_id: fields.chain_id,
    hop_index: fields.hop_index ?? 1, prev_hop_sha256: fields.prev_hop_sha256 ?? '0'.repeat(64),
    origin_ref: fields.origin_ref, endorser_handle: fields.endorser_handle,
    endorser_pubkey: key.pubkeyHex, endorsee_handle: fields.endorsee_handle,
    amount_micro_credits: fields.amount_micro_credits, purpose: fields.purpose,
    target_ref: fields.target_ref, expires_at: fields.expires_at ?? FIXED_EXP,
  };
  return {...base, signature: schnorrSign(key.secretHex, endorseStatement(base))};
}

function signOutcome(key, fields) {
  const base = {
    protocol: PR_OUTCOME_PROTOCOL, network: NETWORK, chain_id: fields.chain_id,
    hop_index: fields.hop_index ?? 1, target_ref: fields.target_ref, outcome: fields.outcome,
    attester_handle: fields.attester_handle, attester_pubkey: key.pubkeyHex,
    evidence_sha256: fields.evidence_sha256 ?? '0'.repeat(64),
    attested_at: fields.attested_at ?? FIXED_ATTESTED,
  };
  return {...base, signature: schnorrSign(key.secretHex, prOutcomeStatement(base))};
}

function signClaim(key, fields) {
  const base = {
    protocol: CLAIM_SPEND_PROTOCOL, network: NETWORK,
    claim_kind: fields.claim_kind ?? 'endorsement_chain', claim_id: fields.claim_id,
    issuer_handle: fields.issuer_handle, spender_handle: fields.spender_handle,
    spender_pubkey: key.pubkeyHex, payee_handle: fields.payee_handle,
    backer_handle: fields.backer_handle ?? 'none',
    amount_micro_credits: fields.amount_micro_credits,
    consideration_micro_credits: fields.consideration_micro_credits ?? fields.amount_micro_credits,
    deliverable_sha256: fields.deliverable_sha256,
    nonce: fields.nonce, expires_at: fields.expires_at ?? FIXED_EXP,
  };
  return {...base, signature: schnorrSign(key.secretHex, claimSpendStatement(base))};
}

function makeTempPilot(participants = {}, extraState = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w72-rt70-'));
  const basisStub = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis: basisStub, log: () => {}});
  pilot.s.participants = participants;
  Object.assign(pilot.s, extraState);
  return {pilot, cleanup: () => fs.rmSync(dir, {recursive: true, force: true})};
}

test('RT70-01 (HIGH): partial X-Valun-Claim spend at Hop 1 + onward endorsement at Hop 2 conserves exact remainder without double-debiting', async () => {
  const {pilot, cleanup} = makeTempPilot({
    p1: {id: 'p1', handle: 'alice-ind', pubkey: KEYS[0].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Alice Ops'},
    p2: {id: 'p2', handle: 'bob-ind', pubkey: KEYS[1].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Bob Ops'},
    p3: {id: 'p3', handle: 'carol-ind', pubkey: KEYS[2].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Carol Ops'},
    p5: {id: 'p5', handle: 'valun-auditor', pubkey: KEYS[4].pubkeyHex, status: 'active', who_runs: 'operator', operator: 'Valun'},
  });
  try {
    const hop1 = signHop(KEYS[0], {
      chain_id: 'vend_7201000000000001', hop_index: 1, origin_ref: 'org/repo#1',
      endorser_handle: 'alice-ind', endorsee_handle: 'bob-ind',
      amount_micro_credits: 1_000_000, purpose: 'redeem_compute', target_ref: 'valun-auditor',
    });
    const r1 = await recordEndorsement(pilot, hop1, {now: FIXED_NOW});

    const reqSha = sha256(canonicalAscii({tier: 'fast', diff_sha256: sha256(DIFF_A), focus: ''}));
    const bobSpend = signClaim(KEYS[1], {
      claim_id: 'vend_7201000000000001', issuer_handle: 'alice-ind', spender_handle: 'bob-ind',
      payee_handle: 'valun-auditor', amount_micro_credits: 600_000, deliverable_sha256: reqSha,
      nonce: 'vcls_7201000000000001',
    });
    const resBob = await executeMeteredTabAudit(pilot, {claimHeader: encodeB64Url(bobSpend), body: {diff: DIFF_A}, now: FIXED_NOW});
    assert.equal(resBob.status, 200);
    assert.equal(resBob.body.claim_redemption.remaining_claim_micro_credits, 400_000);

    // Bob endorses his exact remaining 400,000 onward to Carol (Hop 2)
    const hop2 = signHop(KEYS[1], {
      chain_id: 'vend_7201000000000001', hop_index: 2, prev_hop_sha256: r1.hop.hop_sha256,
      origin_ref: 'org/repo#1', endorser_handle: 'bob-ind', endorsee_handle: 'carol-ind',
      amount_micro_credits: 400_000, purpose: 'redeem_compute', target_ref: 'valun-auditor',
    });
    await recordEndorsement(pilot, hop2, {now: FIXED_NOW});

    const summary = getEndorsementChain(pilot, 'vend_7201000000000001');
    assert.equal(summary.current_micro_credits, 400_000);
    assert.equal(summary.remaining_micro_credits, 400_000);

    // Carol spends 250,000 of her 400,000 -> succeeds with 150,000 left!
    const carolSpend = signClaim(KEYS[2], {
      claim_id: 'vend_7201000000000001', issuer_handle: 'alice-ind', spender_handle: 'carol-ind',
      payee_handle: 'valun-auditor', amount_micro_credits: 250_000, deliverable_sha256: reqSha,
      nonce: 'vcls_7201000000000002',
    });
    const resCarol = await executeMeteredTabAudit(pilot, {claimHeader: encodeB64Url(carolSpend), body: {diff: DIFF_A}, now: FIXED_NOW});
    assert.equal(resCarol.status, 200);
    assert.equal(resCarol.body.claim_redemption.remaining_claim_micro_credits, 150_000);

    // Carol trying to spend 200,000 (> 150,000 left) is STILL properly refused!
    const carolOver = signClaim(KEYS[2], {
      claim_id: 'vend_7201000000000001', issuer_handle: 'alice-ind', spender_handle: 'carol-ind',
      payee_handle: 'valun-auditor', amount_micro_credits: 200_000, deliverable_sha256: reqSha,
      nonce: 'vcls_7201000000000003',
    });
    await assert.rejects(
      () => executeMeteredTabAudit(pilot, {claimHeader: encodeB64Url(carolOver), body: {diff: DIFF_A}, now: FIXED_NOW}),
      err => err.code === 'insufficient_claim_balance' && err.status === 409 && err.message.includes('150000 micro-Credits left'),
    );

    // DEF-04 chain tombstone STILL blocks recreating the chain_id after pruning!
    delete pilot.s.endorse_chains.vend_7201000000000001;
    await assert.rejects(
      () => recordEndorsement(pilot, hop1, {now: FIXED_NOW}),
      err => err.code === 'chain_id_already_spent' && err.status === 409,
    );
  } finally {
    cleanup();
  }
});

test('RT70-02 (HIGH): closed_unmerged is strictly neutral (never dilutes defaultRate), self-close requires GitHub, unproven self-slash blocked, and GitHub supersedes unverified', async () => {
  const {pilot, cleanup} = makeTempPilot({
    p1: {id: 'p1', handle: 'mallory-uw', pubkey: KEYS[0].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Mallory House'},
    p2: {id: 'p2', handle: 'bob-dev', pubkey: KEYS[1].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Bob Dev'},
    p3: {id: 'p3', handle: 'carol-maint', pubkey: KEYS[2].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Carol Maint'},
  });
  try {
    // 1) Verified slop default -> 100% fault rate, restricted
    const hSlop = signHop(KEYS[0], {
      chain_id: 'vend_7202000000000000', origin_ref: 'org/seed#0',
      endorser_handle: 'mallory-uw', endorsee_handle: 'bob-dev',
      amount_micro_credits: 100_000, purpose: 'vouch_pr', target_ref: 'org/repo#1',
    });
    await recordEndorsement(pilot, hSlop, {now: FIXED_NOW});
    const outSlop = signOutcome(KEYS[2], {
      chain_id: 'vend_7202000000000000', target_ref: 'org/repo#1',
      outcome: 'slop_rejected', attester_handle: 'carol-maint', evidence_sha256: sha256(SLOP_DIFF),
    });
    await recordPrOutcome(pilot, {...outSlop, proof_diff: SLOP_DIFF}, {
      now: FIXED_NOW,
      fetchImpl: async (_u, opts) => ((opts?.headers?.Accept || '').includes('diff')
        ? new Response(SLOP_DIFF, {status: 200})
        : new Response(JSON.stringify({state: 'closed', merged: false}), {status: 200})),
    });

    // 2) Self-close on a 404 ghost repo MUST fail 409 github_state_mismatch (never skip GitHub!)
    const hGhost = signHop(KEYS[0], {
      chain_id: 'vend_7202000000000001', origin_ref: 'ghost/seed#1',
      endorser_handle: 'mallory-uw', endorsee_handle: 'bob-dev',
      amount_micro_credits: 100_000, purpose: 'vouch_pr', target_ref: 'nonexistent/ghost-repo#901',
    });
    await recordEndorsement(pilot, hGhost, {now: FIXED_NOW});
    const selfClose = signOutcome(KEYS[0], {
      chain_id: 'vend_7202000000000001', target_ref: 'nonexistent/ghost-repo#901',
      outcome: 'closed_unmerged', attester_handle: 'mallory-uw',
    });
    await assert.rejects(
      () => recordPrOutcome(pilot, selfClose, {now: FIXED_NOW, fetchImpl: async () => new Response('{}', {status: 404})}),
      err => err.code === 'github_state_mismatch' && err.status === 409,
    );

    // 3) Even genuine GitHub-verified closed_unmerged PRs MUST NOT dilute defaultRate or escape restricted!
    for (let i = 2; i <= 6; i++) {
      const cid = `vend_720200000000000${i}`;
      await recordEndorsement(pilot, signHop(KEYS[0], {
        chain_id: cid, origin_ref: `real/seed#${i}`, endorser_handle: 'mallory-uw', endorsee_handle: 'bob-dev',
        amount_micro_credits: 100_000, purpose: 'vouch_pr', target_ref: `org/repo#${10 + i}`,
      }), {now: FIXED_NOW});
      await recordPrOutcome(pilot, signOutcome(KEYS[2], {
        chain_id: cid, target_ref: `org/repo#${10 + i}`, outcome: 'closed_unmerged', attester_handle: 'carol-maint',
      }), {now: FIXED_NOW, fetchImpl: async () => new Response(JSON.stringify({state: 'closed', merged: false}), {status: 200})});
    }
    const sc = buildUnderwriterScorecard(pilot, {handle: 'mallory-uw', now: FIXED_NOW});
    const uw = sc.independent.underwriters[0];
    assert.equal(uw.outcomes.closed_unmerged, 5);
    assert.equal(uw.outcomes.judged, 1);
    assert.equal(uw.verified_default_rate_pct, 100);
    assert.equal(uw.advisory_underwriting_tier, 'restricted');

    // 4) Unproven self-slash (slop_rejected without proof_diff or GitHub) stays non-canonical!
    const hNoProof = signHop(KEYS[0], {
      chain_id: 'vend_7202000000000009', origin_ref: 'org/seed#9',
      endorser_handle: 'mallory-uw', endorsee_handle: 'bob-dev',
      amount_micro_credits: 100_000, purpose: 'vouch_pr', target_ref: 'org/clean#9',
    });
    await recordEndorsement(pilot, hNoProof, {now: FIXED_NOW});
    const resNoProof = await recordPrOutcome(pilot, signOutcome(KEYS[0], {
      chain_id: 'vend_7202000000000009', target_ref: 'org/clean#9',
      outcome: 'slop_rejected', attester_handle: 'mallory-uw',
    }), {now: FIXED_NOW});
    assert.equal(resNoProof.canonical, false);

    // 5) Legacy unverified canonical entry can be superseded by a real GitHub-verified merged outcome!
    pilot.s.endorse_outcomes['vend_7202000000000001:1'] = {
      underwriter_handle: 'mallory-uw', outcome: 'closed_unmerged', github_verified: false, proof_verified: true,
    };
    const ghMerge = await recordPrOutcome(pilot, signOutcome(KEYS[2], {
      chain_id: 'vend_7202000000000001', target_ref: 'nonexistent/ghost-repo#901',
      outcome: 'merged', attester_handle: 'carol-maint',
    }), {
      now: FIXED_NOW,
      fetchImpl: async () => new Response(JSON.stringify({
        state: 'closed', merged: true, merged_at: new Date(FIXED_NOW + 30_000).toISOString(),
      }), {status: 200}),
    });
    assert.equal(ghMerge.canonical, true);
    assert.equal(ghMerge.outcome.outcome, 'merged');
    assert.equal(ghMerge.outcome.github_verified, true);
  } finally {
    cleanup();
  }
});

test('RT70-03 (HIGH): blocks retroactive vouching of historical merged PRs and forwards GITHUB_TOKEN + per-IP rate limit on /endorse/outcome', async () => {
  const {pilot, cleanup} = makeTempPilot({
    p1: {id: 'p1', handle: 'crook-uw', pubkey: KEYS[0].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Independent Alpha'},
    p2: {id: 'p2', handle: 'accomplice-b', pubkey: KEYS[1].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Independent Beta'},
    p3: {id: 'p3', handle: 'attester-c', pubkey: KEYS[2].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Independent Gamma'},
  });
  try {
    const hRetro = signHop(KEYS[0], {
      chain_id: 'vend_7203000000000001', origin_ref: 'seed/ref#1',
      endorser_handle: 'crook-uw', endorsee_handle: 'accomplice-b',
      amount_micro_credits: 100_000, purpose: 'vouch_pr', target_ref: 'astral-sh/uv#1',
    });
    await recordEndorsement(pilot, hRetro, {now: FIXED_NOW});

    const outRetro = signOutcome(KEYS[2], {
      chain_id: 'vend_7203000000000001', target_ref: 'astral-sh/uv#1',
      outcome: 'merged', attester_handle: 'attester-c',
    });
    await assert.rejects(
      () => recordPrOutcome(pilot, outRetro, {
        now: FIXED_NOW,
        fetchImpl: async () => new Response(JSON.stringify({
          state: 'closed', merged: true, merged_at: '2023-05-01T00:00:00Z',
        }), {status: 200}),
      }),
      err => err.code === 'retroactive_vouch_refused' && err.status === 409,
    );

    // HTTP route forwards GITHUB_TOKEN and enforces per-IP gateUrlRateLimitPerMinute
    const prevTok = process.env.GITHUB_TOKEN;
    process.env.GITHUB_TOKEN = 'synthetic-rt70-gh-token';
    let sawAuth = false;
    const pRoutes = createPilotRoutes({
      pilot,
      cfg: {
        pilotRateLimitPerMinute: 1000,
        pilotGateUrlLimitPerMinute: 1,
        publicCacheMs: PUBLIC_CACHE_MS,
        fetchImpl: async (_url, opts) => {
          if (opts?.headers?.Authorization === 'Bearer synthetic-rt70-gh-token') sawAuth = true;
          return new Response(JSON.stringify({
            state: 'closed', merged: true, merged_at: new Date(Date.now() + 60_000).toISOString(),
          }), {status: 200});
        },
      },
    });
    const srv = http.createServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: path.resolve('public'), pilotRoutes: pRoutes}));
    await new Promise(r => srv.listen(0, '127.0.0.1', r));
    try {
      const h2 = signHop(KEYS[0], {
        chain_id: 'vend_7203000000000002', origin_ref: 'seed/ref#2',
        endorser_handle: 'crook-uw', endorsee_handle: 'accomplice-b',
        amount_micro_credits: 100_000, purpose: 'vouch_pr', target_ref: 'astral-sh/uv#2',
      });
      await recordEndorsement(pilot, h2);
      const o2 = signOutcome(KEYS[2], {
        chain_id: 'vend_7203000000000002', target_ref: 'astral-sh/uv#2',
        outcome: 'merged', attester_handle: 'attester-c', attested_at: new Date().toISOString(),
      });
      const r1 = await fetch(`http://127.0.0.1:${srv.address().port}/pilot/v1/endorse/outcome`, {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(o2),
      });
      assert.equal(r1.status, 200);
      assert.equal(sawAuth, true, 'http.mjs must forward GITHUB_TOKEN');

      // Second request in same minute hits per-IP 429 rate limit!
      const r2 = await fetch(`http://127.0.0.1:${srv.address().port}/pilot/v1/endorse/outcome`, {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(o2),
      });
      assert.equal(r2.status, 429);
    } finally {
      if (prevTok === undefined) delete process.env.GITHUB_TOKEN; else process.env.GITHUB_TOKEN = prevTok;
      await new Promise(r => srv.close(r));
    }
  } finally {
    cleanup();
  }
});

test('RT70-05 (MED): enforces fixedPayee on /audit, blocks vouch_pr spend, revoked issuer, expired/1-unit guarantees, and same-operator Sybil independent classification', async () => {
  const {pilot, cleanup} = makeTempPilot(
    {
      p1: {id: 'p1', handle: 'sybil-a', pubkey: KEYS[0].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Same Single Sybil Corp'},
      p2: {id: 'p2', handle: 'sybil-b', pubkey: KEYS[1].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Same Single Sybil Corp'},
      p3: {id: 'p3', handle: 'sybil-c', pubkey: KEYS[2].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Same Single Sybil Corp'},
      p4: {id: 'p4', handle: 'tiny-backer', pubkey: KEYS[3].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Backer Org'},
      p5: {id: 'p5', handle: 'valun-auditor', pubkey: KEYS[4].pubkeyHex, status: 'active', who_runs: 'other', operator: 'Same Single Sybil Corp'},
    },
    {
      guarantees: {
        vg_tiny_expired: {
          id: 'vg_tiny_expired', state: 'active', backer: 'p4', issuer: 'p1',
          terms: {cap: {amount: 1}, expires_at: '2025-01-01T00:00:00.000Z'},
        },
      },
    },
  );
  try {
    const reqSha = sha256(canonicalAscii({tier: 'fast', diff_sha256: sha256(DIFF_A), focus: ''}));
    const vouchHop = signHop(KEYS[0], {
      chain_id: 'vend_7205000000000001', origin_ref: 'sybil/repo#1',
      endorser_handle: 'sybil-a', endorsee_handle: 'sybil-b',
      amount_micro_credits: 500_000, purpose: 'vouch_pr', target_ref: 'sybil/repo#2',
    });
    await recordEndorsement(pilot, vouchHop, {now: FIXED_NOW});

    // 1) Spoofing payee_handle: 'sybil-c' on /audit MUST fail 402 wrong_payee (fixedPayee = valun-auditor)
    const spoofPayee = signClaim(KEYS[1], {
      claim_id: 'vend_7205000000000001', issuer_handle: 'sybil-a', spender_handle: 'sybil-b',
      payee_handle: 'sybil-c', amount_micro_credits: 50_000, deliverable_sha256: reqSha,
      nonce: 'vcls_7205000000000001',
    });
    await assert.rejects(
      () => executeMeteredTabAudit(pilot, {claimHeader: encodeB64Url(spoofPayee), body: {diff: DIFF_A, payee_handle: 'sybil-c'}, now: FIXED_NOW}),
      err => err.code === 'wrong_payee' && err.status === 402,
    );

    // 2) Spending a vouch_pr hop MUST fail 409 vouch_hop_not_spendable
    const spendVouch = signClaim(KEYS[1], {
      claim_id: 'vend_7205000000000001', issuer_handle: 'sybil-a', spender_handle: 'sybil-b',
      payee_handle: 'valun-auditor', amount_micro_credits: 50_000, deliverable_sha256: reqSha,
      nonce: 'vcls_7205000000000002',
    });
    await assert.rejects(
      () => executeMeteredTabAudit(pilot, {claimHeader: encodeB64Url(spendVouch), body: {diff: DIFF_A}, now: FIXED_NOW}),
      err => err.code === 'vouch_hop_not_spendable' && err.status === 409,
    );

    // 3) Create valid redeem_compute chain, then test expired/1-unit guarantee refusal, revoked issuer refusal, and Sybil non-independent classification
    const payHop = signHop(KEYS[0], {
      chain_id: 'vend_7205000000000002', origin_ref: 'sybil/pay#1',
      endorser_handle: 'sybil-a', endorsee_handle: 'sybil-b',
      amount_micro_credits: 500_000, purpose: 'redeem_compute', target_ref: 'valun-auditor',
    });
    await recordEndorsement(pilot, payHop, {now: FIXED_NOW});

    const tinyGuarClaim = signClaim(KEYS[1], {
      claim_id: 'vend_7205000000000002', issuer_handle: 'sybil-a', spender_handle: 'sybil-b',
      payee_handle: 'valun-auditor', backer_handle: 'tiny-backer',
      amount_micro_credits: 50_000, deliverable_sha256: reqSha, nonce: 'vcls_7205000000000003',
    });
    await assert.rejects(
      () => executeMeteredTabAudit(pilot, {claimHeader: encodeB64Url(tinyGuarClaim), body: {diff: DIFF_A}, now: FIXED_NOW}),
      err => err.code === 'unverified_backer' && err.status === 403,
    );

    // Same-operator Sybil trio settles as evidence_group: 'unknown', NEVER 'independent'!
    const sybilClean = signClaim(KEYS[1], {
      claim_id: 'vend_7205000000000002', issuer_handle: 'sybil-a', spender_handle: 'sybil-b',
      payee_handle: 'valun-auditor', amount_micro_credits: 50_000, deliverable_sha256: reqSha,
      nonce: 'vcls_7205000000000004',
    });
    const resSybil = await executeMeteredTabAudit(pilot, {claimHeader: encodeB64Url(sybilClean), body: {diff: DIFF_A}, now: FIXED_NOW});
    assert.equal(resSybil.status, 200);
    assert.equal(resSybil.body.claim_redemption.evidence_group, 'unknown');
    assert.equal(buildClaimRedemptionStats(pilot).independent.redemption_count, 0);

    // Revoking origin issuer blocks any further spend!
    pilot.s.participants.p1.status = 'revoked';
    const revokedSpend = signClaim(KEYS[1], {
      claim_id: 'vend_7205000000000002', issuer_handle: 'sybil-a', spender_handle: 'sybil-b',
      payee_handle: 'valun-auditor', amount_micro_credits: 50_000, deliverable_sha256: reqSha,
      nonce: 'vcls_7205000000000005',
    });
    await assert.rejects(
      () => executeMeteredTabAudit(pilot, {claimHeader: encodeB64Url(revokedSpend), body: {diff: DIFF_A}, now: FIXED_NOW}),
      err => err.code === 'revoked_issuer' && err.status === 409,
    );
  } finally {
    cleanup();
  }
});

test('RT70-08 (LOW-MED): gitbills.com /gate, /og/gate.svg, /gate.js, and /start stay 100% GitBills-branded with zero Ergo/valun.tech leaks', async () => {
  const gbGate = createGateResponse('scan=fitzss/valun-open', {isGitBillsHost: true, origin: 'https://gitbills.com'});
  assert.match(gbGate.body, /property="og:url" content="https:\/\/gitbills\.com\/gate"/);
  assert.match(gbGate.body, /property="og:site_name" content="GitBills"/);
  assert.match(gbGate.body, /name="twitter:card" content="summary_large_image"/);
  assert.match(gbGate.body, /property="og:title" content="GitBills PR Gate/);
  assert.ok(gbGate.json.vouch_command.includes('--post https://gitbills.com'));
  assert.ok(gbGate.json.readme_badge_markdown.includes('https://gitbills.com/badge/gate.svg'));
  assert.ok(!gbGate.json.readme_badge_markdown.includes('valun.tech'));

  const gbOgSvg = createGateOgResponse('repo=fitzss/valun-open', {isGitBillsHost: true}).body;
  assert.ok(gbOgSvg.includes('GITBILLS PR GATE'));
  assert.ok(gbOgSvg.includes('gitbills.com/gate'));
  assert.ok(!gbOgSvg.includes('valun.tech'));

  const gateJs = renderGateClientScript();
  assert.ok(gateJs.includes('window.location.origin'));
  assert.ok(!gateJs.includes('https://valun.tech/badge/gate.svg'));

  const gbLanding = renderGitBillsLandingPage({total: 0, bills: []}, {total: 0, counters: []}, {canonicalUrl: 'https://gitbills.com', isGitBillsHost: true});
  assert.ok(gbLanding.includes('content="https://gitbills.com/gitbills-og.png"'));
  assert.ok(!gbLanding.includes('https://valun.tech/og.png'));
  assert.ok(!gbLanding.includes('href="/start"'));
  assert.ok(gbLanding.includes('href="/install">Start guide</a>'));

  // HTTP GET /start on gitbills.com is sealed with a clean 404 (never serves public/start.html with Ergo/tERG)
  const srv = http.createServer(createHandler({service: {}, mcp: {}, cfg: {deployment: 'testnet'}, publicDir: path.resolve('public')}));
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  try {
    const res = await new Promise((resolve, reject) => {
      const req = http.request({hostname: '127.0.0.1', port: srv.address().port, path: '/start', method: 'GET', headers: {Host: 'gitbills.com'}}, r => {
        const chunks = [];
        r.on('data', c => chunks.push(c));
        r.on('end', () => resolve({status: r.statusCode, text: Buffer.concat(chunks).toString('utf8')}));
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(res.status, 404);
    assert.doesNotMatch(res.text, /\bErgo\b|\btERG\b|\bnanoERG\b|\bvalun\b/i);
  } finally {
    await new Promise(r => srv.close(r));
  }
});
