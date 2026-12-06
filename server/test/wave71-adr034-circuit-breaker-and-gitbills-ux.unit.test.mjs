import {test, after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

process.env.PILOT_NETWORK = 'valun-testnet-1';
delete process.env.VALUN_ENVIRONMENT;
delete process.env.VALUN_PUBLIC_ORIGIN;

const {Pilot, PilotStore, sha256, NETWORK} = await import('../lib/pilot/core.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
const {createHandler} = await import('../lib/http.mjs');
const {generateKeypair, schnorrSign} = await import('../lib/pilot/gitbills-claim.mjs');
const {PUBLIC_ORIGIN} = await import('../lib/pilot/units.mjs');
const {
  PR_OUTCOME_PROTOCOL,
  endorseStatement,
  prOutcomeStatement,
  recordEndorsement,
  recordPrOutcome,
  buildUnderwriterScorecard,
  getUnderwriterCircuitStatus,
} = await import('../lib/pilot/endorse.mjs');
const {evaluateUnifiedPrGate} = await import('../lib/pilot/gate-eval.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const dirs = [];
after(() => {
  for (const d of dirs) fs.rmSync(d, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
});

function makeRes() {
  let status = 0, headers = {}, body = Buffer.alloc(0);
  return {
    writeHead(s, h = {}) { status = s; headers = {...h}; },
    end(payload = '') { body = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8'); },
    get status() { return status; },
    get headers() { return headers; },
    get buf() { return body; },
    get text() { return body.toString('utf8'); },
  };
}

function enroll(pilot, handle, operator) {
  const kp = generateKeypair();
  const pubkey = kp.pubkeyHex ?? kp.pubkey;
  const id = `vp_${sha256(handle).slice(0, 12)}`;
  pilot.s.participants[id] = {
    id,
    handle,
    pubkey,
    status: 'active',
    operator,
    created_at: '2026-12-01T00:00:00.000Z',
  };
  return {id, handle, pubkey, secretHex: kp.secretHex};
}

function signVouch({chainId, originRef, endorser, endorsee, targetRef, amount = 100_000, expiresAt = '2027-01-15T00:00:00.000Z'}) {
  const hop = {
    network: NETWORK,
    chain_id: chainId,
    hop_index: 1,
    prev_hop_sha256: '0'.repeat(64),
    origin_ref: originRef,
    endorser_handle: endorser.handle,
    endorser_pubkey: endorser.pubkey,
    endorsee_handle: endorsee.handle,
    amount_micro_credits: amount,
    purpose: 'vouch_pr',
    target_ref: targetRef,
    expires_at: expiresAt,
  };
  hop.signature = schnorrSign(endorser.secretHex, endorseStatement(hop));
  return hop;
}

function signOutcome({chainId, hopIndex = 1, targetRef, outcome, attester, evidenceSha256, attestedAt}) {
  const o = {
    protocol: PR_OUTCOME_PROTOCOL,
    network: NETWORK,
    chain_id: chainId,
    hop_index: hopIndex,
    target_ref: targetRef,
    outcome,
    attester_handle: attester.handle,
    attester_pubkey: attester.pubkey,
    evidence_sha256: evidenceSha256,
    attested_at: attestedAt,
  };
  o.signature = schnorrSign(attester.secretHex, prOutcomeStatement(o));
  return o;
}

const SLOP_DIFF = [
  'diff --git a/.gitignore b/.gitignore',
  '--- a/.gitignore',
  '+++ b/.gitignore',
  '@@ -1,2 +1,3 @@',
  ' node_modules/',
  '+.aider*',
  '',
].join('\n');

const CLEAN_DIFF = [
  'diff --git a/src/math.js b/src/math.js',
  '--- a/src/math.js',
  '+++ b/src/math.js',
  '@@ -1,2 +1,3 @@',
  ' export const add = (a, b) => a + b;',
  '+export const sub = (a, b) => a - b;',
  '',
].join('\n');

test('Wave 71 (ADR-034): head_sha pinning + 14-day post_merge_reverted recourse + GitHub verification', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w71-rev-'));
  dirs.push(tmp);
  let clock = Date.parse('2026-12-04T12:00:00.000Z');
  const pilot = new Pilot({store: new PilotStore(tmp), basis: {capabilities: async () => ({})}, now: () => clock});
  const house = enroll(pilot, 'prudent-house', 'External House A');
  const dev = enroll(pilot, 'newcomer-dev', 'External Dev B');
  const maint = enroll(pilot, 'oss-maint', 'External Maint C');

  const chainId = 'vend_1111222233334444';
  const targetRef = 'acme/widgets#42';
  const goodHeadSha = 'a'.repeat(40);
  const wrongHeadSha = 'b'.repeat(40);
  const mergeSha = 'c'.repeat(40);
  const revertSha = 'd'.repeat(40);
  const unrelatedSha = 'e'.repeat(40);

  await recordEndorsement(pilot, signVouch({
    chainId,
    originRef: 'origin-pr42',
    endorser: house,
    endorsee: dev,
    targetRef,
  }), {now: clock});

  const mockFetch = async (url) => {
    const u = String(url);
    if (u.endsWith('/repos/acme/widgets/pulls/42')) {
      return new Response(JSON.stringify({
        state: 'closed',
        merged: true,
        merged_at: new Date(clock + 10_000).toISOString(),
        head: {sha: goodHeadSha},
        base: {ref: 'main'},
        merge_commit_sha: mergeSha,
        user: {login: 'ext-dev'},
        merged_by: {login: 'oss-maint'},
      }), {status: 200});
    }
    if (u.endsWith(`/repos/acme/widgets/git/commits/${revertSha}`)) {
      return new Response(JSON.stringify({
        sha: revertSha,
        message: 'Revert "feat: add sub helper" (#42)',
      }), {status: 200});
    }
    if (u.endsWith(`/repos/acme/widgets/git/commits/${unrelatedSha}`)) {
      return new Response(JSON.stringify({
        sha: unrelatedSha,
        message: 'docs: fix typo in README',
      }), {status: 200});
    }
    if (u.endsWith(`/repos/acme/widgets/compare/${revertSha}...${mergeSha}`)) {
      return new Response(JSON.stringify({status: 'behind'}), {status: 200});
    }
    if (u.endsWith(`/repos/acme/widgets/compare/main...${revertSha}`)) {
      return new Response(JSON.stringify({status: 'behind'}), {status: 200});
    }
    if (u.endsWith('/repos/acme/widgets/git/commits/' + 'f'.repeat(40))) {
      return new Response(JSON.stringify({sha: 'f'.repeat(40), message: 'Revert #42'}), {status: 200});
    }
    if (u.includes('/compare/main...' + 'f'.repeat(40))) {
      return new Response(JSON.stringify({status: 'diverged'}), {status: 200});
    }
    if (u.includes('/compare/' + 'f'.repeat(40) + '...' + mergeSha)) {
      return new Response(JSON.stringify({status: 'behind'}), {status: 200});
    }
    return new Response('{}', {status: 404});
  };

  // 1. Mismatched head_sha is refused with 409 head_sha_mismatch (prevents force-push framing).
  await assert.rejects(
    () => recordPrOutcome(pilot, {
      ...signOutcome({
        chainId,
        targetRef,
        outcome: 'merged',
        attester: maint,
        evidenceSha256: sha256(goodHeadSha),
        attestedAt: new Date(clock).toISOString(),
      }),
      head_sha: wrongHeadSha,
    }, {now: clock, fetchImpl: mockFetch}),
    err => err.code === 'head_sha_mismatch' && err.status === 409,
  );

  // 2. post_merge_reverted before canonical merged is refused with 409 no_merged_outcome_to_revert.
  await assert.rejects(
    () => recordPrOutcome(pilot, {
      ...signOutcome({
        chainId,
        targetRef,
        outcome: 'post_merge_reverted',
        attester: maint,
        evidenceSha256: sha256(revertSha),
        attestedAt: new Date(clock).toISOString(),
      }),
      revert_commit_sha: revertSha,
    }, {now: clock, fetchImpl: mockFetch}),
    err => err.code === 'no_merged_outcome_to_revert' && err.status === 409,
  );

  // 3. Matching head_sha records canonical merged cleanly.
  const mergedRes = await recordPrOutcome(pilot, {
    ...signOutcome({
      chainId,
      targetRef,
      outcome: 'merged',
      attester: maint,
      evidenceSha256: sha256(goodHeadSha),
      attestedAt: new Date(clock).toISOString(),
    }),
    head_sha: goodHeadSha,
  }, {now: clock, fetchImpl: mockFetch});
  assert.equal(mergedRes.canonical, true);
  assert.equal(mergedRes.outcome.head_sha, goodHeadSha);
  assert.equal(mergedRes.outcome.merge_commit_sha, mergeSha);

  // 4. Unrelated commit cannot frame a revert (409 github_revert_mismatch).
  const day2 = clock + 2 * 86400_000;
  await assert.rejects(
    () => recordPrOutcome(pilot, {
      ...signOutcome({
        chainId,
        targetRef,
        outcome: 'post_merge_reverted',
        attester: maint,
        evidenceSha256: sha256(unrelatedSha),
        attestedAt: new Date(day2).toISOString(),
      }),
      revert_commit_sha: unrelatedSha,
    }, {now: day2, fetchImpl: mockFetch}),
    err => err.code === 'github_revert_mismatch' && err.status === 409,
  );

  // 5. Past 14-day recourse window is refused (409 revert_window_expired).
  const day16 = clock + 16 * 86400_000;
  await assert.rejects(
    () => recordPrOutcome(pilot, {
      ...signOutcome({
        chainId,
        targetRef,
        outcome: 'post_merge_reverted',
        attester: maint,
        evidenceSha256: sha256(revertSha),
        attestedAt: new Date(day16).toISOString(),
      }),
      revert_commit_sha: revertSha,
    }, {now: day16, fetchImpl: mockFetch}),
    err => err.code === 'revert_window_expired' && err.status === 409,
  );

  // 5b. Backdated attested_at when liveAt is 16 days later is STILL refused (cannot bypass 14-day window by backdating).
  await assert.rejects(
    () => recordPrOutcome(pilot, {
      ...signOutcome({
        chainId,
        targetRef,
        outcome: 'post_merge_reverted',
        attester: maint,
        evidenceSha256: sha256(revertSha),
        attestedAt: new Date(clock + 1000).toISOString(),
      }),
      revert_commit_sha: revertSha,
    }, {now: day16, fetchImpl: mockFetch}),
    err => err.code === 'revert_window_expired' && err.status === 409,
  );

  // 5c. Original merge commit itself cannot be passed as revert_commit_sha (github_revert_mismatch).
  await assert.rejects(
    () => recordPrOutcome(pilot, {
      ...signOutcome({
        chainId,
        targetRef,
        outcome: 'post_merge_reverted',
        attester: maint,
        evidenceSha256: sha256(mergeSha),
        attestedAt: new Date(day2).toISOString(),
      }),
      revert_commit_sha: mergeSha,
    }, {
      now: day2,
      fetchImpl: async () => new Response(JSON.stringify({sha: mergeSha, commit: {message: 'Revert #42'}}), {status: 200}),
    }),
    err => err.code === 'github_revert_mismatch' && err.status === 409,
  );

  // 5d. H4: Unmerged fork-branch revert commit (compare main...forkSha = diverged) MUST be refused!
  const forkSha = 'f'.repeat(40);
  await assert.rejects(
    () => recordPrOutcome(pilot, {
      ...signOutcome({
        chainId,
        targetRef,
        outcome: 'post_merge_reverted',
        attester: maint,
        evidenceSha256: sha256(forkSha),
        attestedAt: new Date(day2).toISOString(),
      }),
      revert_commit_sha: forkSha,
    }, {now: day2, fetchImpl: mockFetch}),
    err => err.code === 'github_revert_mismatch' && err.status === 409,
  );

  // 5e. M2: Unenrolled attester MUST fail 403 BEFORE making any outbound GitHub fetch call.
  const ghostKp = generateKeypair();
  let ghostFetched = false;
  await assert.rejects(
    () => recordPrOutcome(pilot, signOutcome({
      chainId,
      targetRef,
      outcome: 'post_merge_reverted',
      attester: {handle: 'ghost-attester', pubkey: ghostKp.pubkeyHex, secretHex: ghostKp.secretHex},
      evidenceSha256: sha256(revertSha),
      attestedAt: new Date(day2).toISOString(),
    }), {
      now: day2,
      fetchImpl: async () => { ghostFetched = true; return new Response('{}', {status: 200}); },
    }),
    err => err.code === 'unenrolled_participant' && err.status === 403,
  );
  assert.equal(ghostFetched, false, 'Unenrolled attester must not trigger outbound GitHub calls');

  // 6. Valid revert within 14 days upgrades canonical merged -> post_merge_reverted without inflating resolved.
  const revRes = await recordPrOutcome(pilot, {
    ...signOutcome({
      chainId,
      targetRef,
      outcome: 'post_merge_reverted',
      attester: maint,
      evidenceSha256: sha256(revertSha),
      attestedAt: new Date(day2).toISOString(),
    }),
    revert_commit_sha: revertSha,
  }, {now: day2, fetchImpl: mockFetch});
  assert.equal(revRes.canonical, true);
  assert.equal(revRes.outcome.outcome, 'post_merge_reverted');
  assert.equal(revRes.outcome.revert_commit_sha, revertSha);

  const sc = buildUnderwriterScorecard(pilot, {handle: house.handle, now: day2});
  const row = sc.independent.underwriters[0];
  assert.equal(row.outcomes.resolved, 1);
  assert.equal(row.outcomes.merged, 0);
  assert.equal(row.outcomes.post_merge_reverted, 1);
  assert.equal(row.outcomes.fault_count, 1);
  assert.equal(row.realized_default_bps, 10000);
});

test('Wave 71 (ADR-034): binomial-safe circuit breaker enforces suspension on new vouches without rug-pulling pre-suspension PRs + blocks toy-repo veteran farming', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w71-cb-'));
  dirs.push(tmp);
  let clock = Date.parse('2026-12-04T10:00:00.000Z');
  const pilot = new Pilot({store: new PilotStore(tmp), basis: {capabilities: async () => ({})}, now: () => clock});
  const badHouse = enroll(pilot, 'rubber-stamp', 'External Bad House');
  const toyHouse = enroll(pilot, 'toy-farmer', 'External Toy House');
  const vetHouse = enroll(pilot, 'guild-veteran', 'External Veteran House');
  const dev = enroll(pilot, 'clean-dev', 'External Dev');
  const maint = enroll(pilot, 'oss-reviewer', 'External Reviewer');

  // Seed 25 resolved outcomes directly for badHouse: 19 merged + 6 slop_rejected (2400 bps > 2200 bps).
  // Use 24 prior + 1 pre-suspension in-flight PR + 1 triggering outcome + 1 post-suspension PR!
  const addChainAndOutcome = async (house, idx, repo, outcome, recMs) => {
    const cid = `vend_${sha256(`${house.handle}:${idx}`).slice(0, 16)}`;
    const target = `${repo}#${idx}`;
    const hop = signVouch({chainId: cid, originRef: `o-${house.handle}-${idx}`, endorser: house, endorsee: dev, targetRef: target});
    pilot.s.endorse_chains = pilot.s.endorse_chains || {};
    pilot.s.endorse_chains[cid] = {
      chain_id: cid,
      created_at: new Date(recMs).toISOString(),
      hops: [{...hop, hop_sha256: sha256(cid), recorded_at: new Date(recMs).toISOString()}],
    };
    if (outcome) {
      const outObj = signOutcome({
        chainId: cid,
        targetRef: target,
        outcome,
        attester: outcome === 'slop_rejected' ? house : maint,
        evidenceSha256: sha256(SLOP_DIFF),
        attestedAt: new Date(recMs + 1000).toISOString(),
      });
      pilot.s.endorse_outcomes = pilot.s.endorse_outcomes || {};
      pilot.s.endorse_outcomes[`${cid}:1`] = {
        ...outObj,
        underwriter_handle: house.handle,
        endorsee_handle: dev.handle,
        proof_verified: true,
        same_operator_attestation: false,
        recorded_at: new Date(recMs + 1000).toISOString(),
      };
    }
    return {cid, target};
  };

  // Pre-suspension in-flight vouch for acme/inflight#99 recorded at clock + 5_000 (BEFORE suspension at clock + 300_000)
  await addChainAndOutcome(badHouse, 99, 'acme/inflight', null, clock + 5_000);

  // 25 outcomes: 19 merged + 6 slop_rejected (last triggering event at clock + 300_000)
  for (let i = 1; i <= 25; i++) {
    const out = i <= 19 ? 'merged' : 'slop_rejected';
    await addChainAndOutcome(badHouse, i, `acme/repo${i % 4}`, out, clock + i * 12_000);
  }
  const suspStatus = getUnderwriterCircuitStatus(pilot, badHouse.handle, {now: clock + 400_000});
  assert.equal(suspStatus.circuit_breaker_status, 'suspended_circuit_breaker');
  assert.equal(suspStatus.vouch_capacity_multiplier, 0);
  assert.equal(suspStatus.realized_default_bps, 2400);
  assert.ok(suspStatus.suspended_at, 'suspended_at must be populated');

  // Post-suspension vouch for acme/post#100 recorded AFTER suspended_at
  await addChainAndOutcome(badHouse, 100, 'acme/post', null, clock + 500_000);

  // Evaluate pre-suspension in-flight PR -> still passes (zero rug-pulling!)
  const preGate = evaluateUnifiedPrGate(pilot, {
    repo: 'acme/inflight',
    pr_number: 99,
    pr_author: 'clean-dev',
    valun_handle: dev.handle,
    diff: CLEAN_DIFF,
  }, {now: clock + 600_000});
  assert.equal(preGate.decision, 'pass_endorsed_pr', 'Pre-suspension in-flight vouch must not be rug-pulled');

  // Evaluate post-suspension PR -> REFUSED with underwriter_circuit_broken!
  const postGate = evaluateUnifiedPrGate(pilot, {
    repo: 'acme/post',
    pr_number: 100,
    pr_author: 'clean-dev',
    valun_handle: dev.handle,
    diff: CLEAN_DIFF,
  }, {now: clock + 600_000});
  assert.equal(postGate.decision, 'needs_endorsement_or_bond');
  assert.equal(postGate.pass, false);
  assert.ok(postGate.scope_reasons.includes('underwriter_circuit_broken'), 'Post-suspension vouch must report underwriter_circuit_broken');

  // Defense-in-depth write gate: suspended underwriter cannot record a new vouch_pr via recordEndorsement (403 underwriter_circuit_broken).
  await assert.rejects(
    () => recordEndorsement(pilot, signVouch({
      chainId: 'vend_9999888877776666',
      originRef: 'post-susp-attempt',
      endorser: badHouse,
      endorsee: dev,
      targetRef: 'acme/newpr#101',
    }), {now: clock + 600_000}),
    err => err.code === 'underwriter_circuit_broken' && err.status === 403,
  );

  // H1: relay_bounty hop targeting a PR MUST NOT pass the PR gate or bypass circuit breaker.
  const relayCid = 'vend_aaaabbbbccccdddd';
  const relayHop = {
    network: NETWORK,
    chain_id: relayCid,
    hop_index: 1,
    prev_hop_sha256: '0'.repeat(64),
    origin_ref: 'relay-bypass-try',
    endorser_handle: badHouse.handle,
    endorser_pubkey: badHouse.pubkey,
    endorsee_handle: dev.handle,
    amount_micro_credits: 100_000,
    purpose: 'relay_bounty',
    target_ref: 'acme/bypass#77',
    expires_at: '2027-01-15T00:00:00.000Z',
  };
  relayHop.signature = schnorrSign(badHouse.secretHex, endorseStatement(relayHop));
  await assert.rejects(
    () => recordEndorsement(pilot, relayHop, {now: clock + 600_000}),
    err => err.code === 'underwriter_circuit_broken' && err.status === 403,
  );
  pilot.s.endorse_chains[relayCid] = {chain_id: relayCid, hops: [{...relayHop, hop_sha256: sha256(relayCid), recorded_at: new Date(clock + 1000).toISOString()}]};
  const relayGate = evaluateUnifiedPrGate(pilot, {repo: 'acme/bypass', pr_number: 77, pr_author: 'clean-dev', valun_handle: dev.handle, diff: CLEAN_DIFF}, {now: clock + 600_000});
  assert.equal(relayGate.decision, 'needs_endorsement_or_bond', 'relay_bounty hop must never pass PR gate');

  // M3: Pre-suspension repo-wide vouch or future PR created AFTER vouch MUST NOT stay exempt after suspension!
  const repoWideCid = 'vend_bbbbccccddddeeee';
  const repoWideHop = signVouch({chainId: repoWideCid, originRef: 'repo-wide-pre', endorser: badHouse, endorsee: dev, targetRef: 'acme/repowide'});
  pilot.s.endorse_chains[repoWideCid] = {chain_id: repoWideCid, hops: [{...repoWideHop, hop_sha256: sha256(repoWideCid), recorded_at: new Date(clock + 2000).toISOString()}]};
  const repoWideGate = evaluateUnifiedPrGate(pilot, {repo: 'acme/repowide', pr_number: 5, pr_author: 'clean-dev', valun_handle: dev.handle, diff: CLEAN_DIFF}, {now: clock + 600_000});
  assert.equal(repoWideGate.decision, 'needs_endorsement_or_bond', 'Repo-wide vouch loses exemption on suspension');
  const futurePrGate = evaluateUnifiedPrGate(pilot, {
    repo: 'acme/inflight',
    pr_number: 99,
    pr_author: 'clean-dev',
    pr_created_at: new Date(clock + 10_000).toISOString(), // Created AFTER vouch at clock + 5_000!
    valun_handle: dev.handle,
    diff: CLEAN_DIFF,
  }, {now: clock + 600_000});
  assert.equal(futurePrGate.decision, 'needs_endorsement_or_bond', 'PR created after vouch must not get pre-suspension exemption');

  // H2 + expiry-evasion defense: deleting expired vouch chains keeps faults permanent AND blocks chain_id reuse!
  const faultedCid = `vend_${sha256(`${badHouse.handle}:25`).slice(0, 16)}`;
  for (const cid of Object.keys(pilot.s.endorse_chains)) {
    if (pilot.s.endorse_chains[cid]?.hops?.[0]?.endorser_handle === badHouse.handle) {
      delete pilot.s.endorse_chains[cid];
    }
  }
  await assert.rejects(
    () => recordEndorsement(pilot, signVouch({
      chainId: faultedCid,
      originRef: 'reuse-steal-faults',
      endorser: toyHouse,
      endorsee: dev,
      targetRef: 'acme/steal#1',
    }), {now: clock + 700_000}),
    err => err.code === 'chain_id_has_outcomes' && err.status === 409,
  );
  const afterPruneStatus = getUnderwriterCircuitStatus(pilot, badHouse.handle, {now: clock + 700_000});
  assert.equal(afterPruneStatus.circuit_breaker_status, 'suspended_circuit_breaker');
  assert.equal(afterPruneStatus.realized_default_bps, 2400);

  // H3: Self-reported closed_unmerged without GitHub verification MUST stay non-canonical (cannot dilute fault rate!).
  const selfCloseCid = 'vend_ccccddddeeeeffff';
  await recordEndorsement(pilot, signVouch({chainId: selfCloseCid, originRef: 'self-close-try', endorser: toyHouse, endorsee: dev, targetRef: 'fake/repo#999'}), {now: clock + 700_000});
  const selfCloseRes = await recordPrOutcome(pilot, signOutcome({
    chainId: selfCloseCid,
    targetRef: 'fake/repo#999',
    outcome: 'closed_unmerged',
    attester: toyHouse,
    evidenceSha256: '0'.repeat(64),
    attestedAt: new Date(clock + 701_000).toISOString(),
  }), {now: clock + 701_000});
  assert.equal(selfCloseRes.canonical, false, 'Unverified endorser self-close must not enter canonical outcomes');

  // Toy-repo wash-merger: 25 clean merges in 1 single repo -> NEVER gets veteran 1.5x or high_standing!
  for (let i = 1; i <= 25; i++) {
    await addChainAndOutcome(toyHouse, i, 'attacker/toy-repo', 'merged', clock + i * 1000);
  }
  const toyRow = buildUnderwriterScorecard(pilot, {handle: toyHouse.handle, now: clock + 100_000}).independent.underwriters[0];
  assert.equal(toyRow.distinct_repos, 1);
  assert.equal(toyRow.circuit_breaker_status, 'active');
  assert.equal(toyRow.vouch_capacity_multiplier, 1);
  assert.notEqual(toyRow.advisory_underwriting_tier, 'high_standing');

  // Veteran house: 25 judged merged across 4 repos + 5 neutral closed_unmerged + 0 faults -> veteran 1.5x, 0 bps!
  // (RT70-02: neutral closed_unmerged is excluded from judged counts so it never dilutes faults or pads veteran threshold.)
  for (let i = 1; i <= 30; i++) {
    const out = i <= 25 ? 'merged' : 'closed_unmerged';
    await addChainAndOutcome(vetHouse, i, `org${i % 4}/real-repo`, out, clock + i * 1000);
  }
  const vetRow = buildUnderwriterScorecard(pilot, {handle: vetHouse.handle, now: clock + 100_000}).independent.underwriters[0];
  assert.equal(vetRow.outcomes.judged, 25);
  assert.equal(vetRow.outcomes.resolved, 30);
  assert.equal(vetRow.outcomes.closed_unmerged, 5);
  assert.equal(vetRow.distinct_repos, 4);
  assert.equal(vetRow.realized_default_bps, 0, 'Neutral closed_unmerged must carry 0 default penalty');
  assert.equal(vetRow.circuit_breaker_status, 'veteran');
  assert.equal(vetRow.vouch_capacity_multiplier, 1.5);
});

test('Wave 71: gitbills.com PNG OpenGraph cards, PR Gate hero, and strict chain-jargon isolation', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w71-ux-'));
  dirs.push(tmp);
  const pilot = new Pilot({store: new PilotStore(tmp), basis: {capabilities: async () => ({})}, now: () => Date.parse('2026-12-04T18:00:00.000Z')});
  const cfg = {deployment: 'hosted', trustFlyClientIp: false};
  const pilotRoutes = createPilotRoutes({pilot, cfg});
  const handler = createHandler({
    service: {},
    mcp: {handle: async () => null},
    cfg,
    publicDir: PUBLIC_DIR,
    pilotRoutes,
  });

  // 1. Static 1200x630 PNG cards served cleanly
  for (const imgPath of ['/gitbills-og.png', '/gitbills-gate-og.png']) {
    const r = makeRes();
    await handler({method: 'GET', url: imgPath, headers: {host: 'gitbills.com'}, socket: {remoteAddress: '127.0.0.1'}}, r);
    assert.equal(r.status, 200, imgPath);
    assert.equal(r.headers['Content-Type'], 'image/png');
    assert.equal(r.buf.readUInt32BE(16), 1200);
    assert.equal(r.buf.readUInt32BE(20), 630);
  }

  // 2. gitbills.com/ (Wave 78: GitBills' own front door) uses its 1200x630 PNG card, never valun.tech/og.png; the bounty
  // index, now /bounties there, keeps gitbills-og.png, PR Gate first among its bounty tools, and the 1-click /gate scan form
  const home = makeRes();
  await handler({method: 'GET', url: '/', headers: {host: 'gitbills.com'}, socket: {remoteAddress: '127.0.0.1'}}, home);
  assert.equal(home.status, 200);
  assert.match(home.text, /og:image" content="https:\/\/gitbills\.com\/og\/gitbills\.png"/);
  assert.match(home.text, /twitter:image" content="https:\/\/gitbills\.com\/og\/gitbills\.png"/);
  assert.doesNotMatch(home.text, /valun\.tech\/og\.png/);
  assert.doesNotMatch(home.text, /\bErgo\b|\btERG\b|\bnanoERG\b|test coins/i);
  const bounties = makeRes();
  await handler({method: 'GET', url: '/bounties', headers: {host: 'gitbills.com'}, socket: {remoteAddress: '127.0.0.1'}}, bounties);
  assert.equal(bounties.status, 200);
  assert.match(bounties.text, /og:image" content="https:\/\/gitbills\.com\/gitbills-og\.png"/);
  assert.match(bounties.text, /twitter:image" content="https:\/\/gitbills\.com\/gitbills-og\.png"/);
  assert.doesNotMatch(bounties.text, /valun\.tech\/og\.png/);
  assert.match(bounties.text, /<nav class="gb-sub" aria-label="Bounties"><ul><li><a href="\/gate">PR Gate<\/a><\/li>/);
  assert.match(bounties.text, /action="\/gate" class="pr-form"/);
  assert.doesNotMatch(bounties.text, /\bErgo\b|\btERG\b|\bnanoERG\b|test coins/i);

  // 3. gitbills.com/gate uses PNG og:image + twitter:card + GitBills branding + zero chain links/jargon
  const gate = makeRes();
  await handler({method: 'GET', url: '/gate', headers: {host: 'gitbills.com'}, socket: {remoteAddress: '127.0.0.1'}}, gate);
  assert.equal(gate.status, 200);
  assert.match(gate.text, /og:image" content="https:\/\/gitbills\.com\/gitbills-gate-og\.png"/);
  assert.match(gate.text, /twitter:card" content="summary_large_image"/);
  assert.match(gate.text, /twitter:image" content="https:\/\/gitbills\.com\/gitbills-gate-og\.png"/);
  assert.match(gate.text, /og:title" content="GitBills PR Gate/);
  assert.match(gate.text, /astral-sh\/uv#23505/);
  assert.doesNotMatch(gate.text, /href="\/circulate"|href="\/bond"|href="\/tasks"/);
  assert.doesNotMatch(gate.text, /nanoerg|terg|ergo|blockchain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet/i);

  // 4. valun.tech/circulate & /tab emit full OG + Twitter card tags
  for (const p of ['/circulate', '/tab']) {
    const r = makeRes();
    await handler({method: 'GET', url: p, headers: {host: 'valun.tech'}, socket: {remoteAddress: '127.0.0.1'}}, r);
    assert.equal(r.status, 200, p);
    assert.match(r.text, /twitter:card" content="summary_large_image"/);
    assert.match(r.text, new RegExp(`og:image" content="${PUBLIC_ORIGIN.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/og\\.png"`));
    assert.match(r.text, /rel="canonical"/);
  }
});
