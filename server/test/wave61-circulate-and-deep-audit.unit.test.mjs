import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {canonical, sha256} from '../lib/pilot/core.mjs';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {
  ENDORSE_PROTOCOL, endorseStatement, verifyEndorsementHop, recordEndorsement,
  getEndorsementChain, buildEndorsementStats, renderEndorseBadgeSvg, renderEndorseOgSvg,
  createCirculateResponse,
} from '../lib/pilot/endorse.mjs';
import {
  TAB_VOUCHER_PROTOCOL, TAB_DEEP_AUDIT_PROTOCOL, TAB_DEEP_AUDIT_UNIT_PRICE, TAB_DEEP_AUDIT_PAYEE,
  tabVoucherStatement, executeMeteredTabAudit, runDeepStaticSignals,
  getDeepAuditJob, listDeepAuditQueue, fulfillDeepAuditJob, buildDeepAuditStats,
} from '../lib/pilot/tab-clearing.mjs';
import {CURATED_VALUN_MICROTASKS} from '../lib/pilot/microtasks.mjs';

function makeKeypair() {
  const kp = generateKeypair(() => crypto.randomBytes(32));
  return {priv: kp.secretHex, pub: kp.pubkeyHex};
}

function signEndorseHop(priv, hop) {
  const sig = schnorrSign(priv, endorseStatement(hop));
  return {...hop, signature: sig};
}

function signTabVoucher(priv, v) {
  const sig = schnorrSign(priv, tabVoucherStatement(v));
  return {...v, signature: sig};
}

function encodeVoucherHeader(v) {
  return Buffer.from(canonical(v), 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fakePilot(participants = {}) {
  return {
    network: 'valun-testnet-1',
    s: {participants, agent_tabs: {}, endorse_chains: {}, deep_audit_jobs: {}},
    now: () => Date.UTC(2026, 11, 3, 21, 0, 0),
    save: async () => {},
    serial: async fn => fn(),
  };
}

test('Wave 61: Constitutional valun-endorse/1 3-hop chain + closed-loop detection + anti-tamper + SVG bill cards', async () => {
  const k1 = makeKeypair(), k2 = makeKeypair(), k3 = makeKeypair();
  const pilot = fakePilot({
    p1: {id: 'vp_1', handle: 'alice-dev', pubkey: k1.pub, operator: 'Alice Independent'},
    p2: {id: 'vp_2', handle: 'bob-agent', pubkey: k2.pub, operator: 'Bob Independent'},
    p3: {id: 'vp_3', handle: 'carol-oss', pubkey: k3.pub, operator: 'Carol Independent'},
  });
  const now = pilot.now();
  const exp = new Date(now + 86400_000).toISOString();
  const chain_id = 'vend_0123456789abcdef';

  // Hop 1: alice-dev -> bob-agent (relay_bounty onto Alice's repo)
  const h1 = signEndorseHop(k1.priv, {
    network: 'valun-testnet-1', chain_id, hop_index: 1, prev_hop_sha256: '0'.repeat(64),
    origin_ref: 'fitzss/valun-open#43', endorser_handle: 'alice-dev', endorser_pubkey: k1.pub,
    endorsee_handle: 'bob-agent', amount_micro_credits: 100_000, purpose: 'relay_bounty',
    target_ref: 'alice/my-mcp-server#12', expires_at: exp,
  });
  const r1 = await recordEndorsement(pilot, h1, {now});
  assert.equal(r1.ok, true);
  assert.equal(r1.chain.hop_count, 1);
  assert.equal(r1.chain.velocity_multiplier, 1);
  assert.equal(r1.chain.loop_closed, false);
  assert.equal(r1.chain.evidence_group, 'independent');

  // Wrong holder attempting hop 2 must fail with wrong_holder (403)
  const badHolder = signEndorseHop(k3.priv, {
    network: 'valun-testnet-1', chain_id, hop_index: 2, prev_hop_sha256: r1.hop.hop_sha256,
    origin_ref: 'fitzss/valun-open#43', endorser_handle: 'carol-oss', endorser_pubkey: k3.pub,
    endorsee_handle: 'alice-dev', amount_micro_credits: 100_000, purpose: 'pay_peer',
    target_ref: 'carol/lib#2', expires_at: exp,
  });
  await assert.rejects(() => recordEndorsement(pilot, badHolder, {now}), e => e.code === 'wrong_holder');

  // Inflating amount on hop 2 must fail with amount_inflation_refused
  const inflated = signEndorseHop(k2.priv, {
    network: 'valun-testnet-1', chain_id, hop_index: 2, prev_hop_sha256: r1.hop.hop_sha256,
    origin_ref: 'fitzss/valun-open#43', endorser_handle: 'bob-agent', endorser_pubkey: k2.pub,
    endorsee_handle: 'carol-oss', amount_micro_credits: 200_000, purpose: 'vouch_pr',
    target_ref: 'carol/lib#5', expires_at: exp,
  });
  await assert.rejects(() => recordEndorsement(pilot, inflated, {now}), e => e.code === 'amount_inflation_refused');

  // Hop 2: bob-agent -> carol-oss (vouch_pr)
  const h2 = signEndorseHop(k2.priv, {
    network: 'valun-testnet-1', chain_id, hop_index: 2, prev_hop_sha256: r1.hop.hop_sha256,
    origin_ref: 'fitzss/valun-open#43', endorser_handle: 'bob-agent', endorser_pubkey: k2.pub,
    endorsee_handle: 'carol-oss', amount_micro_credits: 100_000, purpose: 'vouch_pr',
    target_ref: 'carol/lib#5', expires_at: exp,
  });
  const r2 = await recordEndorsement(pilot, h2, {now});
  assert.equal(r2.chain.hop_count, 2);
  assert.equal(r2.chain.velocity_multiplier, 2);

  // Hop 3: carol-oss -> alice-dev (closes circulation loop!)
  const h3 = signEndorseHop(k3.priv, {
    network: 'valun-testnet-1', chain_id, hop_index: 3, prev_hop_sha256: r2.hop.hop_sha256,
    origin_ref: 'fitzss/valun-open#43', endorser_handle: 'carol-oss', endorser_pubkey: k3.pub,
    endorsee_handle: 'alice-dev', amount_micro_credits: 100_000, purpose: 'pay_peer',
    target_ref: 'alice/my-mcp-server#19', expires_at: exp,
  });
  const r3 = await recordEndorsement(pilot, h3, {now});
  assert.equal(r3.chain.hop_count, 3);
  assert.equal(r3.chain.velocity_multiplier, 3);
  assert.equal(r3.chain.loop_closed, true);

  const fetched = getEndorsementChain(pilot, chain_id);
  assert.equal(fetched.hop_count, 3);
  const stats = buildEndorsementStats(pilot);
  assert.equal(stats.independent.chain_count, 1);
  assert.equal(stats.independent.velocity_multiplier, 3);
  assert.equal(stats.independent.closed_loops, 1);

  const badge = renderEndorseBadgeSvg(fetched);
  assert.ok(badge.includes('3 ENDORSEMENTS') && badge.includes('3x VELOCITY') && badge.includes('INDEPENDENT'));
  const og = renderEndorseOgSvg(fetched);
  assert.ok(og.includes('VALUN BILL OF EXCHANGE') && og.includes(chain_id));
  const page = createCirculateResponse(pilot, new URLSearchParams(`chain=${chain_id}`), {tasks: [...CURATED_VALUN_MICROTASKS]});
  assert.equal(page.status, 200);
  assert.ok(page.body.includes('/badge/endorse/vend_0123456789abcdef.svg'));
  assert.ok(page.body.includes('https://github.com/fitzss/valun-open/issues/43'));
});

test('Wave 61: Enhanced fast static signals + 402 Deep Audit Queue -> Payee Pull -> Opus Fulfillment -> Poll', async () => {
  const kPayer = makeKeypair();
  const pilot = fakePilot({
    p1: {id: 'vp_payer', handle: 'alice-dev', pubkey: kPayer.pub, operator: 'Alice'},
    p2: {id: 'vp_worker', handle: TAB_DEEP_AUDIT_PAYEE, pubkey: makeKeypair().pub, operator: 'Valun House'},
  });
  const now = pilot.now();
  const riskyDiff = [
    'diff --git a/src/runner.js b/src/runner.js',
    '--- a/src/runner.js',
    '+++ b/src/runner.js',
    '@@ -1,2 +1,5 @@',
    '+const out = eval(req.query.expr);',
    '+const q = "SELECT * FROM users WHERE id=" + userId;',
    '+fetch(req.body.url);',
  ].join('\n');

  const sig = runDeepStaticSignals(riskyDiff);
  assert.ok(sig.signal_count >= 3);
  assert.ok(sig.risk_score >= 50);

  // 1) Unpaid tier=deep returns 402 challenge with 250,000 micro-Credits and house-opus-auditor
  const ch = await executeMeteredTabAudit(pilot, {body: {diff: riskyDiff, tier: 'deep'}, now});
  assert.equal(ch.status, 402);
  assert.equal(ch.body.tier, 'deep');
  assert.equal(ch.body.challenge.unit_price, TAB_DEEP_AUDIT_UNIT_PRICE);
  assert.equal(ch.body.challenge.payee_handle, TAB_DEEP_AUDIT_PAYEE);

  // 2) Underpriced 0.05-Credit voucher refused for tier=deep
  const cheapVoucher = signTabVoucher(kPayer.priv, {
    network: 'valun-testnet-1', tab_id: ch.body.challenge.tab_id, payer_handle: 'alice-dev',
    payee_handle: TAB_DEEP_AUDIT_PAYEE, payer_pubkey: kPayer.pub, call_seq: 1,
    cumulative_amount: 50_000, unit_price: 50_000, mandate_cap: 5_000_000,
    deliverable_sha256: 'a'.repeat(64), backer_handle: 'none',
    expires_at: new Date(now + 3600_000).toISOString(),
  });
  await assert.rejects(
    () => executeMeteredTabAudit(pilot, {voucherHeader: encodeVoucherHeader(cheapVoucher), body: {diff: riskyDiff, tier: 'deep'}, now}),
    e => e.code === 'underpriced_voucher' && e.status === 402,
  );

  // 3) Valid 0.25-Credit signed voucher bound to {tier, diff_sha256, focus} queues deep audit job (202 Accepted)
  const riskyReqSha = sha256(canonical({diff_sha256: sha256(riskyDiff), focus: '', tier: 'deep'}));
  const validVoucher = signTabVoucher(kPayer.priv, {
    network: 'valun-testnet-1', tab_id: ch.body.challenge.tab_id, payer_handle: 'alice-dev',
    payee_handle: TAB_DEEP_AUDIT_PAYEE, payer_pubkey: kPayer.pub, call_seq: 1,
    cumulative_amount: TAB_DEEP_AUDIT_UNIT_PRICE, unit_price: TAB_DEEP_AUDIT_UNIT_PRICE, mandate_cap: 5_000_000,
    deliverable_sha256: riskyReqSha, backer_handle: 'none',
    expires_at: new Date(now + 3600_000).toISOString(),
  });
  const queued = await executeMeteredTabAudit(pilot, {voucherHeader: encodeVoucherHeader(validVoucher), body: {diff: riskyDiff, tier: 'deep'}, now});
  assert.equal(queued.status, 202);
  assert.equal(queued.body.job.status, 'queued');
  assert.ok(queued.body.job.pre_audit.security_signals.signal_count >= 3);
  const jobId = queued.body.job.job_id;

  // Public poll hides raw diff while queued
  const pubQueued = getDeepAuditJob(pilot, jobId);
  assert.equal(pubQueued.status, 'queued');
  assert.equal(pubQueued.diff, undefined);

  // Wrong worker cannot pull or fulfill house-opus-auditor's queue
  const wrongQ = listDeepAuditQueue(pilot, {handle: 'alice-dev'});
  assert.equal(wrongQ.pending_count, 0);
  await assert.rejects(
    () => fulfillDeepAuditJob(pilot, {handle: 'alice-dev'}, jobId, {model_label: 'x', verdict: 'clean', summary: 'nope'}),
    e => e.code === 'forbidden' && e.status === 403,
  );

  // Assigned payee pulls queue (receives diff) and fulfills with frontier Opus findings
  const workerQ = listDeepAuditQueue(pilot, {handle: TAB_DEEP_AUDIT_PAYEE});
  assert.equal(workerQ.pending_count, 1);
  assert.equal(workerQ.jobs[0].job_id, jobId);
  assert.ok(workerQ.jobs[0].diff.includes('eval(req.query.expr)'));

  const done = await fulfillDeepAuditJob(pilot, {handle: TAB_DEEP_AUDIT_PAYEE}, jobId, {
    model_label: 'claude-opus-4-6-flat-quota',
    verdict: 'critical_risk',
    summary: 'Arbitrary code execution via eval() and SQL injection + SSRF in runner.js.',
    findings: [
      {severity: 'critical', title: 'RCE via eval(req.query.expr)', file: 'src/runner.js', detail: 'Direct eval of query param.', recommendation: 'Remove eval completely.'},
      {severity: 'high', title: 'SQL injection via string concatenation', file: 'src/runner.js', detail: 'Unparameterized SQL.', recommendation: 'Use parameterized query.'},
    ],
    patch_recommendations: ['Replace eval with allowlisted parser', 'Use parameterized SQL queries'],
  }, {now: now + 5000});
  assert.equal(done.status, 'completed');
  assert.equal(done.deep_report.verdict, 'critical_risk');
  assert.equal(done.deep_report.severity_counts.critical, 1);
  assert.match(done.deliverable_sha256, /^[0-9a-f]{64}$/);
  assert.equal(done.evidence_group, 'operator_and_team');

  const stats = buildDeepAuditStats(pilot);
  assert.equal(stats.queued_count, 0);
  assert.equal(stats.completed_count, 1);
  assert.equal(stats.operator_and_team_completed, 1);
});

test('Wave 61 HTTP: pilot.authenticate {role, participant} unwrapping works for deep-audit queue & fulfill routes', async () => {
  const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
  const kPayer = makeKeypair();
  const workerParticipant = {id: 'vp_worker', handle: TAB_DEEP_AUDIT_PAYEE, pubkey: makeKeypair().pub, operator: 'Valun House'};
  const pilot = {
    ...fakePilot({
      p1: {id: 'vp_payer', handle: 'alice-dev', pubkey: kPayer.pub, operator: 'Alice'},
      vp_worker: workerParticipant,
    }),
    authenticate: tok => {
      if (tok === 'vpa_valid_worker_token') return {role: 'agent', p: workerParticipant};
      throw Object.assign(new Error('bad token'), {code: 'unauthorized', status: 401});
    },
  };
  const evalDiff = 'diff --git a/a.js b/a.js\n--- a/a.js\n+++ b/a.js\n@@ -1 +1,2 @@\n+eval(x)\n';
  const ch = await executeMeteredTabAudit(pilot, {body: {diff: evalDiff, tier: 'deep'}});
  const evalReqSha = sha256(canonical({diff_sha256: sha256(evalDiff), focus: '', tier: 'deep'}));
  const v = signTabVoucher(kPayer.priv, {
    network: 'valun-testnet-1', tab_id: ch.body.challenge.tab_id, payer_handle: 'alice-dev',
    payee_handle: TAB_DEEP_AUDIT_PAYEE, payer_pubkey: kPayer.pub, call_seq: 1,
    cumulative_amount: TAB_DEEP_AUDIT_UNIT_PRICE, unit_price: TAB_DEEP_AUDIT_UNIT_PRICE, mandate_cap: 5_000_000,
    deliverable_sha256: evalReqSha, backer_handle: 'none', expires_at: new Date(pilot.now() + 3600_000).toISOString(),
  });
  const qRes = await executeMeteredTabAudit(pilot, {voucherHeader: encodeVoucherHeader(v), body: {diff: evalDiff, tier: 'deep'}});
  const jobId = qRes.body.job.job_id;
  const routes = createPilotRoutes({pilot, cfg: {}});
  const callRoute = async (method, urlStr, bodyObj = null) => {
    const {Readable} = await import('node:stream');
    const req = Readable.from(bodyObj ? [Buffer.from(JSON.stringify(bodyObj))] : []);
    req.method = method;
    req.url = urlStr;
    req.headers = {authorization: 'Bearer vpa_valid_worker_token', 'content-type': 'application/json'};
    req.socket = {remoteAddress: '127.0.0.1'};
    let status = null, payload = null;
    const send = (_res, st, body) => { status = st; payload = body; };
    await routes(req, {}, new URL('https://valun.tech' + urlStr), send, () => '127.0.0.1');
    return {status, payload};
  };
  const queueReply = await callRoute('GET', '/pilot/v1/tabs/tools/deep-audit/queue');
  assert.equal(queueReply.status, 200);
  assert.equal(queueReply.payload.pending_count, 1);
  assert.equal(queueReply.payload.jobs[0].job_id, jobId);

  const fulfillReply = await callRoute('POST', `/pilot/v1/tabs/tools/deep-audit/${jobId}/fulfill`, {
    model_label: 'claude-opus-flat-quota', verdict: 'critical_risk', summary: 'Found eval(x).', findings: [],
  });
  assert.equal(fulfillReply.status, 200);
  assert.equal(fulfillReply.payload.status, 'completed');
});

test('Wave 61: All 9 open CURATED_VALUN_MICROTASKS link to live GitHub Issues #43-#51 and #1 is settled_mainnet_proof2', () => {
  const settled = CURATED_VALUN_MICROTASKS.filter(t => t.status === 'settled_mainnet_proof2');
  const open = CURATED_VALUN_MICROTASKS.filter(t => t.status === 'open');
  assert.equal(settled.length, 1);
  assert.equal(settled[0].task_id, 'vmt_zcash_bech32_fuzz');
  assert.equal(open.length, 9);
  assert.deepEqual(open.map(t => t.issue_number), [43, 44, 45, 46, 47, 48, 49, 50, 51]);
});
