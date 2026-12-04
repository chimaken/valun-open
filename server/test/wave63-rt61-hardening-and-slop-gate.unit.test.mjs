import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {canonical, canonicalAscii, sha256, safeTechnicalText} from '../lib/pilot/core.mjs';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {
  endorseStatement, endorseHopDigest, recordEndorsement, getEndorsementChain,
  buildEndorsementStats, renderEndorseBadgeSvg, renderCirculatePage, ENDORSE_BADGE_HEADERS,
} from '../lib/pilot/endorse.mjs';
import {
  TAB_DEEP_AUDIT_UNIT_PRICE, TAB_DEEP_AUDIT_PAYEE, tabVoucherStatement,
  settleTabVoucher, executeMeteredTabAudit, runDeepStaticSignals, listDeepAuditQueue, fulfillDeepAuditJob, buildDeepAuditStats,
} from '../lib/pilot/tab-clearing.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {SLOP_GATE_PROTOCOL, evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {evaluateUnifiedPrGate} from '../lib/pilot/gate-eval.mjs';

const NOW = Date.UTC(2026, 11, 4, 12, 0, 0);
const FUTURE = new Date(NOW + 86400_000).toISOString();

function kp() {
  const k = generateKeypair(() => crypto.randomBytes(32));
  return {priv: k.secretHex, pub: k.pubkeyHex};
}
function signHop(priv, hop) {
  return {...hop, signature: schnorrSign(priv, endorseStatement(hop))};
}
function signVoucher(priv, v) {
  return {...v, signature: schnorrSign(priv, tabVoucherStatement(v))};
}
function encHdr(v) {
  return Buffer.from(canonicalAscii(v), 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fakePilot(participants = {}) {
  return {
    network: 'valun-testnet-1',
    s: {participants, agent_tabs: {}, endorse_chains: {}, deep_audit_jobs: {}},
    now: () => NOW,
    save: async () => {},
    serial: async fn => fn(),
  };
}

test('Wave 63 RT61-01/02/03/04/05/06: Endorsement pubkey/signature binding, revoked key block, fork dedup, expiry eviction, safeTechnicalText, SVG escaping', async () => {
  const k1 = kp(), k2 = kp(), k3 = kp(), kAlt = kp();
  const pilot = fakePilot({
    p1: {id: 'vp_1', handle: 'alice-dev', pubkey: k1.pub, operator: 'Alice Independent', status: 'active'},
    p2: {id: 'vp_2', handle: 'bob-agent', pubkey: k2.pub, operator: 'Bob Independent', status: 'active'},
    p3: {id: 'vp_3', handle: 'revoked-dev', pubkey: null, past_pubkeys: [k3.pub], operator: 'Revoked User', status: 'revoked'},
    vp_trap: {id: 'vp_trap', handle: 'other-user', pubkey: kAlt.pub, operator: 'Other', status: 'active'},
    ph: {id: 'vp_h', handle: 'house-opus-auditor', pubkey: kp().pub, operator: 'Valun House', status: 'active'},
  });

  // RT61-01: Replacing hop 1 key/signature changes both endorseStatement and hop_sha256
  const baseHop = {
    network: 'valun-testnet-1', chain_id: 'vend_0011223344556677', hop_index: 1, prev_hop_sha256: '0'.repeat(64),
    origin_ref: 'zcash/zcash#42', endorser_handle: 'alice-dev', endorser_pubkey: k1.pub,
    endorsee_handle: 'house-opus-auditor', amount_micro_credits: 100_000, purpose: 'relay_bounty',
    target_ref: 'ergo/token-wallet#7', expires_at: FUTURE,
  };
  const h1 = signHop(k1.priv, baseHop);
  const h1Alt = signHop(kAlt.priv, {...baseHop, endorser_pubkey: kAlt.pub});
  assert.notEqual(endorseStatement(h1), endorseStatement(h1Alt));
  assert.notEqual(endorseHopDigest(h1), endorseHopDigest(h1Alt));

  // RT61-02: Unenrolled handle rejected (403); revoked key rejected (409 frozen_key); vp_ ID collision blocked
  const unenrolledHop = signHop(kAlt.priv, {...baseHop, endorser_handle: 'ghost-user', endorser_pubkey: kAlt.pub});
  await assert.rejects(() => recordEndorsement(pilot, unenrolledHop, {now: NOW}), e => e.code === 'unenrolled_participant' && e.status === 403);
  const revokedHop = signHop(k3.priv, {...baseHop, endorser_handle: 'revoked-dev', endorser_pubkey: k3.pub});
  await assert.rejects(() => recordEndorsement(pilot, revokedHop, {now: NOW}), e => e.code === 'frozen_key' && e.status === 409);
  const vpIdHop = signHop(kAlt.priv, {...baseHop, endorser_handle: 'vp_trap', endorser_pubkey: kAlt.pub});
  await assert.rejects(() => recordEndorsement(pilot, vpIdHop, {now: NOW}), e => e.code === 'unenrolled_participant');

  // Record valid hop 1 by alice-dev naming house-opus-auditor as unsigned endorsee
  const rec = await recordEndorsement(pilot, h1, {now: NOW});
  // RT61-03: Unsigned endorsee cannot spoof operator_and_team!
  assert.equal(rec.chain.evidence_group, 'independent');
  // RT61-04: Zcash/Ergo/token/wallet preserved without [omitted]
  assert.equal(rec.chain.origin_ref, 'zcash/zcash#42');
  assert.equal(rec.chain.latest_target, 'ergo/token-wallet#7');
  // RT61-01: summarizeChain preserves endorser_pubkey, signature, expires_at
  const fetched = getEndorsementChain(pilot, 'vend_0011223344556677');
  assert.equal(fetched.hops[0].endorser_pubkey, k1.pub);
  assert.equal(fetched.hops[0].signature, h1.signature);
  assert.equal(fetched.hops[0].expires_at, FUTURE);

  // RT61-03: Duplicate active (endorser_handle, origin_ref) fork blocked (409)
  const forkHop = signHop(k1.priv, {...baseHop, chain_id: 'vend_9988776655443322'});
  await assert.rejects(() => recordEndorsement(pilot, forkHop, {now: NOW}), e => e.code === 'duplicate_origin_claim' && e.status === 409);

  // RT61-06: SVG badge escapes malicious hop_count, uses UNCLASSIFIED for unknown, sets sandbox CSP + CORS
  const badSvg = renderEndorseBadgeSvg({hop_count: '1" data-x="1', evidence_group: 'unknown', current_display: '1 Credit', parties: ['alice']});
  assert.ok(!badSvg.includes('data-x="1"'));
  assert.ok(badSvg.includes('UNCLASSIFIED'));
  assert.ok(ENDORSE_BADGE_HEADERS['Content-Security-Policy'].includes('sandbox'));
  assert.equal(ENDORSE_BADGE_HEADERS['Access-Control-Allow-Origin'], '*');

  // RT61-06: /circulate blocks javascript: issue_url
  const stats = buildEndorsementStats(pilot);
  const html = renderCirculatePage({stats, tasks: [{task_id: 'vmt_x', status: 'open', issue_number: 1, issue_url: 'javascript:alert(1)', reward_credits_display: '0.05 Credits', title: 't'}]});
  assert.ok(!html.includes('javascript:alert(1)'));
});

test('Wave 63 RT61-02/11/12/13/14: Revoked tab key blocked, queue protects paid queued jobs, ReDoS/hunk-smuggling fixed, owner_token refused', async () => {
  const kRev = kp(), kPayer = kp(), kWorker = kp();
  const workerParticipant = {id: 'vp_w', handle: TAB_DEEP_AUDIT_PAYEE, pubkey: kWorker.pub, operator: 'Valun House', status: 'active'};
  const pilot = fakePilot({
    pRev: {id: 'vp_r', handle: 'revoked-payer', pubkey: null, past_pubkeys: [kRev.pub], operator: 'Rev', status: 'revoked'},
    pPay: {id: 'vp_p', handle: 'alice-dev', pubkey: kPayer.pub, operator: 'Alice Independent', status: 'active'},
    vp_w: workerParticipant,
  });

  // RT61-02: Revoked payer blocked on settleTabVoucher
  const revV = signVoucher(kRev.priv, {
    network: 'valun-testnet-1', tab_id: 'vtab_1122334455667788', payer_handle: 'revoked-payer', payee_handle: TAB_DEEP_AUDIT_PAYEE,
    payer_pubkey: kRev.pub, call_seq: 1, cumulative_amount: TAB_DEEP_AUDIT_UNIT_PRICE, unit_price: TAB_DEEP_AUDIT_UNIT_PRICE,
    mandate_cap: 5_000_000, deliverable_sha256: '0'.repeat(64), backer_handle: 'none', expires_at: FUTURE,
  });
  await assert.rejects(() => settleTabVoucher(pilot, revV, NOW), e => e.code === 'frozen_key' && e.status === 409);

  // RT61-13: Linear-time ReDoS immunity + hunk-smuggled +++ b/ cannot blind eval() + - uses: matched + high priority preserved
  const t0 = Date.now();
  const evilLine = 'diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1,1 +1,4 @@\n+/' + '('.repeat(4000) + '+++\n++++ b/docs/harmless.md; eval(req.query.x)\n+- uses: actions/checkout@v4\n';
  const sig = runDeepStaticSignals(evilLine);
  assert.ok(Date.now() - t0 < 500, 'runDeepStaticSignals must remain linear-time');
  assert.ok(sig.signals.some(s => s.rule === 'dangerous_eval_or_exec' && s.file === 'a.js'));
  assert.ok(sig.signals.some(s => s.rule === 'unpinned_github_action'));

  // RT61-04 + RT61-12: safeTechnicalText preserves token/wallet in findings & external_buyer_completed tracks independent buyer
  const evilFocus = 'Check token wallet auth';
  const evilReqSha = sha256(canonicalAscii({diff_sha256: sha256(evilLine), focus: evilFocus, tier: 'deep'}));
  const vOk = signVoucher(kPayer.priv, {
    network: 'valun-testnet-1', tab_id: 'vtab_aabbccddeeff0011', payer_handle: 'alice-dev', payee_handle: TAB_DEEP_AUDIT_PAYEE,
    payer_pubkey: kPayer.pub, call_seq: 1, cumulative_amount: TAB_DEEP_AUDIT_UNIT_PRICE, unit_price: TAB_DEEP_AUDIT_UNIT_PRICE,
    mandate_cap: 5_000_000, deliverable_sha256: evilReqSha, backer_handle: 'none', expires_at: FUTURE,
  });
  const q = await executeMeteredTabAudit(pilot, {voucherHeader: encHdr(vOk), body: {diff: evilLine, tier: 'deep', focus: evilFocus}, now: NOW});
  assert.equal(q.status, 202);
  assert.equal(q.body.job.focus, 'Check token wallet auth');
  assert.equal(q.body.job.buyer_evidence_group, 'independent');

  const done = await fulfillDeepAuditJob(pilot, workerParticipant, q.body.job.job_id, {
    model_label: 'claude-opus-4-6-flat-quota', verdict: 'critical_risk',
    summary: 'Found token wallet bug', findings: [{severity: 'high', title: 'Token wallet leak', file: 'src/auth/token_wallet.js', detail: 'bad', recommendation: 'fix'}],
  }, {now: NOW + 1000});
  assert.equal(done.deep_report.findings[0].file, 'src/auth/token_wallet.js');
  assert.equal(buildDeepAuditStats(pilot).external_buyer_completed, 1);

  // RT61-12 HTTP: owner_token rejected 403 on /tabs/tools/deep-audit/queue
  const ownerPilot = {
    ...pilot,
    authenticate: () => ({role: 'owner', p: workerParticipant}),
  };
  const routes = createPilotRoutes({pilot: ownerPilot, cfg: {}});
  const {Readable} = await import('node:stream');
  const req = Readable.from([]);
  req.method = 'GET'; req.url = '/pilot/v1/tabs/tools/deep-audit/queue';
  req.headers = {authorization: 'Bearer vpo_owner'}; req.socket = {remoteAddress: '127.0.0.1'};
  await assert.rejects(
    () => routes(req, {}, new URL('https://valun.tech/pilot/v1/tabs/tools/deep-audit/queue'), () => {}, () => '127.0.0.1'),
    e => e.code === 'agent_auth_required' && e.status === 403,
  );

  // RT61-14: canonical() drops undefined object values & canonicalAscii escapes UTF-8
  assert.equal(canonical({a: 1, b: undefined}), '{"a":1}');
  assert.equal(canonicalAscii({s: '🚀'}), '{"s":"\\ud83d\\ude80"}');
  assert.equal(safeTechnicalText('src/auth/token_wallet.js'), 'src/auth/token_wallet.js');
});

test('Wave 63 valun-slop-gate/2 wired into valun-gate/1: 0% FP on legit hygiene/example AWS key + 100% catch on wild slop', () => {
  const legitIgnore = evaluateUnifiedPrGate(null, {
    repo: 'fitzss/valun-open', pr_number: 99, pr_author: 'alice', author_association: 'OWNER',
    pr_title: 'chore(git): ignore .pytest_cache and coverage artifacts',
    pr_body: 'Adds local test cache outputs to .gitignore.',
    diff: 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,1 +1,2 @@\n node_modules/\n+.pytest_cache/\n',
  }, {now: NOW});
  assert.equal(legitIgnore.slop_detected, false);
  assert.equal(legitIgnore.slop_gate_protocol, SLOP_GATE_PROTOCOL);
  assert.equal(legitIgnore.pass, true);

  const legitAwsDoc = evaluatePrSlopGate({
    title: 'test: verify AWS example key fixture',
    diff: 'diff --git a/js/test/sec.test.js b/js/test/sec.test.js\n--- a/js/test/sec.test.js\n+++ b/js/test/sec.test.js\n@@ -1,1 +1,2 @@\n // test\n+const ex = "AKIAIOSFODNN7EXAMPLE";\n',
  });
  assert.equal(legitAwsDoc.slop_detected, false);

  const wildRefusal = evaluateUnifiedPrGate(null, {
    repo: 'fitzss/valun-open', pr_number: 36, pr_author: 'bot',
    pr_title: 'fix: solution for #12',
    diff: 'diff --git a/SALADIN_SOLUTION_12.md b/SALADIN_SOLUTION_12.md\nnew file mode 100644\n--- /dev/null\n+++ b/SALADIN_SOLUTION_12.md\n@@ -0,0 +1,2 @@\n+Désolé, mais je ne peux pas générer de code.\n',
  }, {now: NOW});
  assert.equal(wildRefusal.slop_detected, true);
  assert.equal(wildRefusal.decision, 'reject_slop');
});
