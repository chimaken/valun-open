import {test} from 'node:test';
import assert from 'node:assert/strict';
import {
  BOND_PROTOCOL, PASSPORT_PROTOCOL, BOND_CSP,
  bondCreateStatement, bondVouchStatement, bondReleaseStatement, bondForfeitStatement,
  verifyBondSignature, createPrBond, getPrBond, listPrBonds, releasePrBond, forfeitPrBond,
  buildContributorPassport, buildActuarialIndex, renderBondWorkflowYaml,
  renderBondPage, createBondResponse, renderBondRepoBadgeSvg, renderPassportBadgeSvg,
} from '../lib/pilot/bonds.mjs';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {sha256, NETWORK} from '../lib/pilot/core.mjs';

const NOW = Date.parse('2026-12-03T16:00:00.000Z');
const EXPIRES = '2026-12-10T16:00:00.000Z';
const DIFF = 'a'.repeat(64);
const AUDIT = 'b'.repeat(64);

function makePilot(participants = {}, {failSave = false, asyncFail = false} = {}) {
  const s = {participants};
  return {
    network: NETWORK,
    s,
    now: () => NOW,
    save() {
      if (asyncFail) return Promise.reject(new Error('disk full'));
      if (failSave) throw new Error('disk full');
    },
  };
}

function signedBondBody({contrib, maint, backer = null, repo = 'fitzss/valun-open', pr_number = 42,
  diff_sha256 = DIFF, contributor_handle = 'alice-dev', maintainer_handle = 'bob-maint',
  amount = 2_000_000, agent_harness = 'claude-code', expires_at = EXPIRES, cap_amount = 5_000_000} = {}) {
  const backer_handle = backer ? 'carol-backer' : 'self';
  const stmt = bondCreateStatement({
    network: NETWORK, repo, pr_number, diff_sha256,
    contributor_handle, maintainer_handle, amount,
    backer_handle, agent_harness, expires_at,
  });
  const body = {
    protocol: BOND_PROTOCOL,
    network: NETWORK,
    repo,
    pr_number,
    diff_sha256,
    contributor_handle,
    maintainer_handle,
    amount,
    backer_handle,
    agent_harness,
    expires_at,
    contributor_pubkey: contrib.pubkeyHex,
    maintainer_pubkey: maint.pubkeyHex,
    contributor_signature: schnorrSign(contrib.secretHex, stmt),
  };
  if (backer) {
    const digest = sha256(stmt);
    const vouchStmt = bondVouchStatement({
      network: NETWORK, bond_digest: digest, backer_handle, cap_amount, expires_at,
    });
    body.backer_pubkey = backer.pubkeyHex;
    body.cap_amount = cap_amount;
    body.backer_signature = schnorrSign(backer.secretHex, vouchStmt);
  }
  return body;
}

test('bonds: canonical create/vouch/release/forfeit statements match exact wire spec', () => {
  assert.equal(
    bondCreateStatement({
      network: 'valun-testnet-1', repo: 'Fitzss/Valun-Open', pr_number: 7, diff_sha256: DIFF,
      contributor_handle: 'alice-dev', maintainer_handle: 'bob-maint', amount: 1_000_000,
      backer_handle: 'self', agent_harness: 'human', expires_at: EXPIRES,
    }),
    `valun-bond/1\nvalun-testnet-1\nfitzss/valun-open\n7\n${DIFF}\nalice-dev\nbob-maint\n1000000\nself\nhuman\n${EXPIRES}`,
  );
  assert.equal(
    bondReleaseStatement({network: 'valun-testnet-1', bond_id: 'vbond_0123456789abcdef', outcome: 'merged'}),
    'valun-bond/release/1\nvalun-testnet-1\nvbond_0123456789abcdef\nmerged',
  );
  assert.equal(
    bondForfeitStatement({network: 'valun-testnet-1', bond_id: 'vbond_0123456789abcdef', reason_code: 'scratch_artifact_committed', audit_sha256: AUDIT}),
    `valun-bond/forfeit/1\nvalun-testnet-1\nvbond_0123456789abcdef\nscratch_artifact_committed\n${AUDIT}`,
  );
});

test('bonds: valid self-bonded PR creates, releases cleanly, and unlocks zero-bond Clean-PR Passport', () => {
  const contrib = generateKeypair(), maint = generateKeypair();
  const pilot = makePilot({
    vp_aaaaaaaaaaaa: {id: 'vp_aaaaaaaaaaaa', handle: 'alice-dev', pubkey: contrib.pubkeyHex, operator: 'Alice'},
    vp_bbbbbbbbbbbb: {id: 'vp_bbbbbbbbbbbb', handle: 'bob-maint', pubkey: maint.pubkeyHex, operator: 'Bob'},
  });
  const body = signedBondBody({contrib, maint});
  const created = createPrBond(pilot, body, NOW);
  assert.match(created.bond_id, /^vbond_[0-9a-f]{16}$/);
  assert.equal(created.state, 'active');
  assert.equal(created.who_runs, 'independent');
  assert.equal(created.identity_verified, true);
  assert.equal(getPrBond(pilot, created.bond_id).bond_id, created.bond_id);

  // Duplicate active bond for same (repo, pr, contributor, diff) is rejected with 409
  assert.throws(() => createPrBond(pilot, body, NOW), err => err.code === 'duplicate_bond' && err.status === 409);

  // Wrong key cannot release
  const releaseStmt = bondReleaseStatement({network: NETWORK, bond_id: created.bond_id, outcome: 'merged'});
  assert.throws(
    () => releasePrBond(pilot, created.bond_id, {outcome: 'merged', maintainer_signature: schnorrSign(contrib.secretHex, releaseStmt)}, NOW),
    err => err.code === 'bad_signature' && err.status === 401,
  );

  // Maintainer signs release
  const released = releasePrBond(pilot, created.bond_id, {outcome: 'merged', maintainer_signature: schnorrSign(maint.secretHex, releaseStmt)}, NOW + 1000);
  assert.equal(released.state, 'released');
  assert.equal(released.outcome, 'merged');

  // Cannot release twice
  assert.throws(
    () => releasePrBond(pilot, created.bond_id, {outcome: 'merged', maintainer_signature: schnorrSign(maint.secretHex, releaseStmt)}, NOW + 2000),
    err => err.code === 'bond_not_active' && err.status === 409,
  );

  const passport = buildContributorPassport(pilot, 'alice-dev');
  assert.equal(passport.protocol, PASSPORT_PROTOCOL);
  assert.equal(passport.clean_prs, 1);
  assert.equal(passport.released_bonds, 1);
  assert.equal(passport.forfeited_bonds, 0);
  assert.equal(passport.zero_bond_eligible, true);
  assert.equal(passport.forfeit_rate_bps, 0);
});

test('bonds: Portable Cover backer vouch verified + slop forfeiture updates Actuarial Reliability Index', () => {
  const contrib = generateKeypair(), maint = generateKeypair(), backer = generateKeypair();
  const pilot = makePilot({
    vp_aaaaaaaaaaaa: {id: 'vp_aaaaaaaaaaaa', handle: 'alice-dev', pubkey: contrib.pubkeyHex, operator: 'Alice'},
    vp_bbbbbbbbbbbb: {id: 'vp_bbbbbbbbbbbb', handle: 'bob-maint', pubkey: maint.pubkeyHex, operator: 'Bob'},
    vp_cccccccccccc: {id: 'vp_cccccccccccc', handle: 'carol-backer', pubkey: backer.pubkeyHex, operator: 'Carol'},
  });

  // Backer vouch with tampered cap fails
  const badVouch = signedBondBody({contrib, maint, backer, cap_amount: 5_000_000});
  badVouch.cap_amount = 6_000_000;
  assert.throws(() => verifyBondSignature(badVouch, {network: NETWORK, now: NOW}), err => err.code === 'bad_signature');

  // Create 2 backed bonds: 1 merged, 1 forfeited as slop -> exact 5000 bps (50%) forfeit rate
  const b1 = createPrBond(pilot, signedBondBody({contrib, maint, backer, pr_number: 10, diff_sha256: '1'.repeat(64), agent_harness: 'codex'}), NOW);
  const b2 = createPrBond(pilot, signedBondBody({contrib, maint, backer, pr_number: 11, diff_sha256: '2'.repeat(64), agent_harness: 'codex'}), NOW);

  const relStmt = bondReleaseStatement({network: NETWORK, bond_id: b1.bond_id, outcome: 'merged'});
  releasePrBond(pilot, b1.bond_id, {outcome: 'merged', maintainer_signature: schnorrSign(maint.secretHex, relStmt)}, NOW + 1000);

  const forfStmt = bondForfeitStatement({network: NETWORK, bond_id: b2.bond_id, reason_code: 'bot_solution_placeholder_committed', audit_sha256: AUDIT});
  const forfeited = forfeitPrBond(pilot, b2.bond_id, {
    reason_code: 'bot_solution_placeholder_committed',
    audit_sha256: AUDIT,
    maintainer_signature: schnorrSign(maint.secretHex, forfStmt),
  }, NOW + 2000);
  assert.equal(forfeited.state, 'forfeited');
  assert.equal(forfeited.reason_code, 'bot_solution_placeholder_committed');

  const passport = buildContributorPassport(pilot, 'alice-dev');
  assert.equal(passport.clean_prs, 1);
  assert.equal(passport.forfeited_bonds, 1);
  assert.equal(passport.zero_bond_eligible, false);
  assert.equal(passport.forfeit_rate_bps, 5000);

  const actuarial = buildActuarialIndex(pilot);
  assert.equal(actuarial.summary.released_bonds, 1);
  assert.equal(actuarial.summary.forfeited_bonds, 1);
  assert.equal(actuarial.summary.global_forfeit_rate_bps, 5000);
  assert.equal(actuarial.summary.independent_bonds, 2);
  assert.equal(actuarial.summary.operator_and_team_bonds, 0);
  const codexRow = actuarial.by_harness.find(r => r.agent_harness === 'codex');
  assert.equal(codexRow.forfeit_rate_bps, 5000);
  const backerRow = actuarial.by_backer.find(r => r.backer_handle === 'carol-backer');
  assert.equal(backerRow.forfeited_bonds, 1);
});

test('bonds: expired bond cannot be forfeited or released, and registered pubkey mismatch is blocked', () => {
  const contrib = generateKeypair(), maint = generateKeypair(), imposter = generateKeypair();
  const pilot = makePilot({
    vp_aaaaaaaaaaaa: {id: 'vp_aaaaaaaaaaaa', handle: 'alice-dev', pubkey: contrib.pubkeyHex, operator: 'Alice'},
  });
  // Imposter key for registered handle fails with 401
  assert.throws(
    () => createPrBond(pilot, signedBondBody({contrib: imposter, maint}), NOW),
    err => err.code === 'bad_signature' && err.status === 401,
  );
  const created = createPrBond(pilot, signedBondBody({contrib, maint}), NOW);
  const afterExpiry = Date.parse(EXPIRES) + 1;
  const forfStmt = bondForfeitStatement({network: NETWORK, bond_id: created.bond_id, reason_code: 'untested_spam_diff', audit_sha256: AUDIT});
  assert.throws(
    () => forfeitPrBond(pilot, created.bond_id, {reason_code: 'untested_spam_diff', audit_sha256: AUDIT, maintainer_signature: schnorrSign(maint.secretHex, forfStmt)}, afterExpiry),
    err => err.code === 'bond_expired' && err.status === 409,
  );
});

test('bonds: save rollback restores state, HTML/JSON/SVG responses enforce CSP & format=json query works', async () => {
  const contrib = generateKeypair(), maint = generateKeypair();
  const failing = makePilot({}, {failSave: true});
  assert.throws(() => createPrBond(failing, signedBondBody({contrib, maint}), NOW), /disk full/);
  assert.equal(Object.hasOwn(failing.s, 'pr_bonds'), false);

  const asyncFailing = makePilot({}, {asyncFail: true});
  await assert.rejects(() => createPrBond(asyncFailing, signedBondBody({contrib, maint}), NOW), /disk full/);
  assert.equal(Object.hasOwn(asyncFailing.s, 'pr_bonds'), false);

  const pilot = makePilot({
    vp_aaaaaaaaaaaa: {id: 'vp_aaaaaaaaaaaa', handle: 'alice-dev', pubkey: contrib.pubkeyHex, house_agent: true},
  });
  createPrBond(pilot, signedBondBody({contrib, maint}), NOW);

  const htmlRes = createBondResponse(pilot, 'repo=fitzss/valun-open&maintainer=bob-maint&bond_credits=2', {origin: 'https://valun.tech', client: 'valun==0.9.30'});
  assert.equal(htmlRes.status, 200);
  assert.equal(htmlRes.headers['Content-Security-Policy'], BOND_CSP);
  assert.match(htmlRes.body, /valun-bond-gate\.yml/);
  assert.match(htmlRes.body, /href="\/tab"/);
  assert.match(htmlRes.body, /href="\/coop"/);

  const jsonRes = createBondResponse(pilot, 'format=json&repo=fitzss/valun-open&handle=alice-dev', {origin: 'https://valun.tech', client: 'valun==0.9.30'});
  assert.equal(jsonRes.headers['Content-Type'], 'application/json; charset=utf-8');
  assert.equal(jsonRes.json.passport.handle, 'alice-dev');
  assert.equal(jsonRes.json.summary.operator_and_team_bonds, 1);

  const yaml = renderBondWorkflowYaml({repo: 'fitzss/valun-open', maintainer: 'bob-maint', bondCredits: '2', clientVersion: '0.9.30'});
  assert.match(yaml, /pull_request_target:/);
  assert.doesNotMatch(yaml, /actions\/checkout/);

  const repoSvg = renderBondRepoBadgeSvg('fitzss/valun-open', {active_bonds: 1, released_bonds: 2});
  assert.match(repoSvg, /^<svg /);
  const passSvg = renderPassportBadgeSvg({handle: 'alice-dev', clean_prs: 3, forfeited_bonds: 0});
  assert.match(passSvg, /@alice-dev/);
  assert.equal(listPrBonds(pilot, {repo: 'fitzss/valun-open'}).total, 1);
});
