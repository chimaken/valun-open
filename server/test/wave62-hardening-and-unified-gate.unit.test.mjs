import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {NETWORK, Pilot, PilotStore, PILOT_DENOMINATION} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {recordEndorsement, endorseStatement} from '../lib/pilot/endorse.mjs';
import {createPrBond, bondCreateStatement, releasePrBond, bondReleaseStatement} from '../lib/pilot/bonds.mjs';
import {evaluateUnifiedPrGate, GATE_EVAL_PROTOCOL} from '../lib/pilot/gate-eval.mjs';
import {verifyZcashShieldedSettlement, encodeValunZcashMemo, buildZcashZip321Uri, parseZcashZip321Uri, decodeValunZcashMemo, ILLUSTRATIVE_TESTNET_UA, ILLUSTRATIVE_TESTNET_UIVK} from '../lib/pilot/zcash.mjs';
import {gradeMicrotaskSubmission, evaluateMicrotaskPrGate, evaluateReputationTier} from '../lib/pilot/microtasks.mjs';
import {executeMeteredTabAudit, buildTabAuditChallenge} from '../lib/pilot/tab-clearing.mjs';
import {matchCoopLoops, buildCoopDirectory} from '../lib/pilot/coop.mjs';

const NOW = Date.parse('2026-12-04T12:00:00.000Z');
const FUTURE = '2026-12-06T12:00:00.000Z';

function makePilot(participants = {}) {
  return {
    network: NETWORK,
    s: {participants, pr_bonds: {}, agent_tabs: {}, coop_members: {}, coop_canaries: {}, endorse_chains: {}, deep_audit_jobs: {}},
    now: () => NOW,
    save: () => {},
  };
}

function cleanTestDiff(file = 'js/test/sample.test.mjs', assertions = 5) {
  const adds = Array.from({length: assertions}, (_, i) => `+  assert.equal(${i}, ${i});`).join('\n');
  return `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -1,1 +1,${assertions + 1} @@\n import assert from 'node:assert/strict';\n${adds}\n`;
}

test('Wave 62 Unified PR Gate: blocks PR #52 (.gitignore +1 RIZQ AI) and README claim spam cold', () => {
  const pilot = makePilot();
  const pr52Diff = 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,1 +1,2 @@\n node_modules/\n+.env.local\n';
  const r52 = evaluateUnifiedPrGate(pilot, {
    repo: 'fitzss/valun-open',
    pr_number: 52,
    pr_author: 'ahteshamhassan7933-gif',
    pr_title: 'fix: Bounty #3: make Python and JS verifiers disagree',
    pr_body: 'Fixes #9 — Autonomous fix by RIZQ AI agent',
    diff: pr52Diff,
  }, {now: NOW});
  assert.equal(r52.protocol, GATE_EVAL_PROTOCOL);
  assert.equal(r52.pass, false);
  assert.equal(r52.decision, 'reject_slop');
  assert.equal(r52.slop_detected, true);
  assert.ok(r52.slop_reasons.includes('ai_tool_artifact_only'));
  assert.ok(r52.slop_reasons.includes('unverified_autonomous_agent_spam'));

  const readmeSpam = 'diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1,1 +1,2 @@\n # Title\n+Fixed issue.\n';
  const rReadme = evaluateUnifiedPrGate(pilot, {
    repo: 'fitzss/valun-open',
    pr_number: 53,
    pr_author: 'botfarmer',
    pr_title: 'fix: resolves bounty #43',
    pr_body: 'Closes #43',
    diff: readmeSpam,
  }, {now: NOW});
  assert.equal(rReadme.pass, false);
  assert.equal(rReadme.decision, 'reject_slop');
  assert.ok(rReadme.slop_reasons.includes('readme_only_claim_spam'));
});

test('Wave 62 Unified PR Gate: peer valun-endorse/1 vouch_pr passes newcomer at $0 bond with live SVG Bill Card', async () => {
  const backer = generateKeypair();
  const contrib = generateKeypair();
  const pilot = makePilot({
    vp_000000000001: {id: 'vp_000000000001', handle: 'alice-backer', pubkey: backer.pubkeyHex, operator: 'Alice'},
    vp_000000000002: {id: 'vp_000000000002', handle: 'bob-contrib', pubkey: contrib.pubkeyHex, operator: 'Bob'},
  });

  // Unvouched newcomer gets actionable 0-cash endorsement command
  const before = evaluateUnifiedPrGate(pilot, {
    repo: 'acme/cool-lib',
    pr_number: 17,
    pr_author: 'bob-contrib',
    valun_handle: 'bob-contrib',
    pr_title: 'Add strict UTF-8 decoder tests',
    diff: cleanTestDiff('test/utf8.test.mjs', 3),
  }, {now: NOW});
  assert.equal(before.pass, false);
  assert.equal(before.decision, 'needs_endorsement_or_bond');
  assert.match(before.vouch_command, /endorse --to bob-contrib --purpose vouch_pr --target acme\/cool-lib#17/);

  // Backer records cryptographic vouch_pr endorsement targeting acme/cool-lib#17
  const hop = {
    network: NETWORK,
    chain_id: 'vend_1122334455667788',
    hop_index: 1,
    prev_hop_sha256: '0'.repeat(64),
    origin_ref: 'fitzss/valun-open#43',
    endorser_handle: 'alice-backer',
    endorser_pubkey: backer.pubkeyHex,
    endorsee_handle: 'bob-contrib',
    amount_micro_credits: 100_000,
    purpose: 'vouch_pr',
    target_ref: 'acme/cool-lib#17',
    expires_at: FUTURE,
  };
  hop.signature = schnorrSign(backer.secretHex, endorseStatement(hop));
  await recordEndorsement(pilot, hop, {now: NOW});

  const after = evaluateUnifiedPrGate(pilot, {
    repo: 'acme/cool-lib',
    pr_number: 17,
    pr_author: 'bob-contrib',
    valun_handle: 'bob-contrib',
    pr_title: 'Add strict UTF-8 decoder tests',
    diff: cleanTestDiff('test/utf8.test.mjs', 3),
  }, {now: NOW});
  assert.equal(after.pass, true);
  assert.equal(after.decision, 'pass_endorsed_pr');
  assert.equal(after.bond_action, 'endorsed_vouch_pr');
  assert.equal(after.endorsement.chain_id, 'vend_1122334455667788');
  assert.match(after.svg_badge_markdown, /\/badge\/endorse\/vend_1122334455667788\.svg/);
  assert.match(after.pr_comment, /\/badge\/endorse\/vend_1122334455667788\.svg/);
});

test('Wave 62 Hardening Regression (RT60-01..RT60-28): Zcash, Microtasks, Bonds, Tabs, Coop', async () => {
  // RT60-07: Emoji at char 79 no longer splits surrogate or throws URIError; bad %ZZ throws PilotError
  const emojiUri = buildZcashZip321Uri({
    address: ILLUSTRATIVE_TESTNET_UA, amount_zatoshi: 5_000_000,
    ref_id: 'vtab_0000000000000001', commitment_sha256: 'a'.repeat(64), label: 'a'.repeat(79) + '🛡️',
  });
  assert.ok(emojiUri.zip321_uri.startsWith('zcash:'));
  assert.throws(() => parseZcashZip321Uri(emojiUri.zip321_uri.replace(/label=[^&]+/, 'label=%ZZ')), e => e.code === 'invalid_zip321_uri');

  // RT60-08 & RT60-10: Caller decrypted_memo never overrides mismatching witness observed_memo_sha256; overpaid memo cannot set disclosure_valid
  const expMemo = encodeValunZcashMemo({network: NETWORK, kind: 'tab_settlement', ref_id: 'vtab_0000000000000001', amount_zatoshi: 5_000_000, commitment_sha256: 'a'.repeat(64)});
  const forged = verifyZcashShieldedSettlement({
    address: ILLUSTRATIVE_TESTNET_UA, txid: 'b'.repeat(64), expected_zatoshi: 5_000_000,
    expected_ref_id: 'vtab_0000000000000001', expected_commitment_sha256: 'a'.repeat(64),
    decrypted_memo: expMemo.memo_base64url,
    chain_witness: {source: 'zcashd', txid: 'b'.repeat(64), address: ILLUSTRATIVE_TESTNET_UA, observed_zatoshi: 5_000_000, confirmations: 3, observed_memo_sha256: '0'.repeat(64), verified_by_node: true},
  });
  assert.equal(forged.settlement_verified, false);
  assert.ok(forged.failures.includes('witness_memo_sha256_mismatch'));

  const overMemo = encodeValunZcashMemo({network: NETWORK, kind: 'tab_settlement', ref_id: 'vtab_0000000000000001', amount_zatoshi: 9_000_000, commitment_sha256: 'a'.repeat(64)});
  const overRes = verifyZcashShieldedSettlement({
    address: ILLUSTRATIVE_TESTNET_UA, txid: 'b'.repeat(64), expected_zatoshi: 5_000_000,
    expected_ref_id: 'vtab_0000000000000001', expected_commitment_sha256: 'a'.repeat(64),
    viewing_key: ILLUSTRATIVE_TESTNET_UIVK, decrypted_memo: overMemo.memo_base64url,
  });
  assert.equal(overRes.disclosure_valid, false);

  // RT60-09: Invalid UTF-8 memo throws invalid_memo
  const badUtf8 = Buffer.concat([Buffer.from('valun-zcash-memo/1\nvalun-testnet-1\ntab_settlement\nvtab_', 'utf8'), Buffer.from([0xff, 0xfe]), Buffer.from('123\n100\n' + 'a'.repeat(64), 'utf8')]).toString('base64url');
  assert.throws(() => decodeValunZcashMemo(badUtf8), e => e.code === 'invalid_memo');

  // RT60-01, 02, 05, 06: Path traversal, nested ** glob, commented assertions, Markdown injection, invalid slop_forfeits
  assert.equal(gradeMicrotaskSubmission({diff: cleanTestDiff('js/test/../../.github/workflows/pwn.yml', 5)}).slop_detected, true);
  assert.equal(gradeMicrotaskSubmission({diff: cleanTestDiff('js/test/unit/nested.test.mjs', 5), task_id: 'vmt_zcash_bech32_fuzz'}).pass, true);
  assert.equal(gradeMicrotaskSubmission({diff: cleanTestDiff('.github/workflows/nested/pwn.yml', 5), task_id: 'vmt_zcash_bech32_fuzz'}).slop_detected, true);
  const commentedDiff = 'diff --git a/js/test/c.test.mjs b/js/test/c.test.mjs\n--- a/js/test/c.test.mjs\n+++ b/js/test/c.test.mjs\n@@ -1,1 +1,6 @@\n // h\n+// assert(1)\n+/* assert(2) */\n+const s = "expect(3)";\n+# assert True\n+ * t.Fatal("x")\n';
  assert.equal(gradeMicrotaskSubmission({diff: commentedDiff, task_id: 'vmt_zcash_bech32_fuzz'}).pass, false);
  assert.equal(evaluateReputationTier({verified_tasks: 5, slop_forfeits: '5'}).clean_pr_passport, false);

  // RT60-11 & RT60-14: Bond self-vouching and 1ms TTL refused
  const a = generateKeypair(), b = generateKeypair();
  const pilot = makePilot({
    vp_a: {id: 'vp_a', handle: 'alice-dev', pubkey: a.pubkeyHex, operator: 'A'},
    vp_b: {id: 'vp_b', handle: 'bob-maint', pubkey: b.pubkeyHex, operator: 'B'},
  });
  const shortBody = {
    protocol: 'valun-bond/1', network: NETWORK, repo: 'fitzss/valun-open', pr_number: 88, diff_sha256: 'c'.repeat(64),
    contributor_handle: 'alice-dev', maintainer_handle: 'bob-maint', amount: 500_000, backer_handle: 'self',
    agent_harness: 'claude-code', expires_at: new Date(NOW + 1000).toISOString(), contributor_pubkey: a.pubkeyHex, maintainer_pubkey: b.pubkeyHex,
  };
  shortBody.contributor_signature = schnorrSign(a.secretHex, bondCreateStatement(shortBody));
  assert.throws(() => createPrBond(pilot, shortBody, NOW), e => e.code === 'invalid_field');

  // RT60-21: executeMeteredTabAudit returns 402 + WWW-Authenticate on invalid header
  await assert.rejects(
    () => executeMeteredTabAudit(pilot, {voucherHeader: 'not_valid_b64_json', body: {diff: cleanTestDiff('js/test/x.test.mjs', 1)}, now: NOW}),
    e => e.status === 402 && typeof e.extra?.www_authenticate === 'string',
  );

  // RT60-26 & RT60-27: Coop supply-flow cycle direction & loops_truncated
  pilot.s.coop_members = {
    'alice-desk': {handle: 'alice-desk', offers: ['claude-blind-audit'], wants: ['codex-blind-audit'], credit_limit: 5_000_000, off_peak_utc: 'any', sla_hours: 12, status: 'active'},
    'bob-desk': {handle: 'bob-desk', offers: ['codex-blind-audit'], wants: ['diff-fuzz-50k'], credit_limit: 5_000_000, off_peak_utc: 'any', sla_hours: 12, status: 'active'},
    'carol-desk': {handle: 'carol-desk', offers: ['diff-fuzz-50k'], wants: ['claude-blind-audit'], credit_limit: 5_000_000, off_peak_utc: 'any', sla_hours: 12, status: 'active'},
  };
  const loops = matchCoopLoops(pilot);
  assert.equal(loops[0].type, 'three_way');
  assert.deepEqual(loops[0].handles, ['alice-desk', 'carol-desk', 'bob-desk']);
  const dir = buildCoopDirectory(pilot, {});
  assert.equal(typeof dir.loops_truncated, 'boolean');
});

test('Wave 62 Live HTTP: POST /pilot/v1/gate/evaluate, GET /gate, and RT60-28 CORS on 4xx stateless POST', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w62-'));
  const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}});
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10000, publicCacheMs: PUBLIC_CACHE_MS}});
  const server = http.createServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: path.resolve('public'), pilotRoutes: routes}));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const {port} = server.address();
  try {
    // GET /gate on valun.tech host
    const gatePage = await fetch(`http://127.0.0.1:${port}/gate`);
    assert.equal(gatePage.status, 200);
    const gateHtml = await gatePage.text();
    assert.match(gateHtml, /PR #52/);
    assert.match(gateHtml, /gate init/);

    // POST /pilot/v1/gate/evaluate catching PR #52
    const evalRes = await fetch(`http://127.0.0.1:${port}/pilot/v1/gate/evaluate`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        repo: 'fitzss/valun-open', pr_number: 52, pr_author: 'bot',
        pr_body: 'Fixes #9 — Autonomous fix by RIZQ AI agent',
        diff: 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,1 +1,2 @@\n node_modules/\n+.env.local\n',
      }),
    });
    assert.equal(evalRes.status, 200);
    assert.equal(evalRes.headers.get('access-control-allow-origin'), '*');
    const evalJson = await evalRes.json();
    assert.equal(evalJson.decision, 'reject_slop');

    // RT60-28: 400 error on POST /pilot/v1/zcash/verify includes Access-Control-Allow-Origin: *
    const z400 = await fetch(`http://127.0.0.1:${port}/pilot/v1/zcash/verify`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({txid: 'bad'}),
    });
    assert.equal(z400.status, 400);
    assert.equal(z400.headers.get('access-control-allow-origin'), '*');
  } finally {
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(dir, {recursive: true, force: true});
  }
});
