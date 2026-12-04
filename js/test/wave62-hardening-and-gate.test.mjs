import test from 'node:test';
import assert from 'node:assert/strict';
import {generateSecret, publicKey} from '../src/basis.js';
import {bytesToHex} from '../src/bytes.js';
import {signEndorsementHop} from '../src/endorse.js';
import {GATE_PROTOCOL, evaluateUnifiedPrGate, renderUnifiedGateWorkflow} from '../src/gate.js';
import {runCli} from '../src/cli.js';
import {verifyZcashShieldedSettlement, encodeValunZcashMemo, buildZcashZip321Uri, parseZcashZip321Uri, ILLUSTRATIVE_TESTNET_UA} from '../src/zcash.js';
import {gradeMicrotaskSubmission, evaluateReputationTier} from '../src/microtask.js';
import {evaluateBondGate, signPrBond} from '../src/bond.js';
import {withValunTab, signTabVoucher, encodeTabHeader, verifyTabVoucher} from '../src/tab.js';
import {matchCoopCycles, verifyCanaryResult, canaryPassed, coopCanaryStatement} from '../src/coop.js';
import {signed} from '../src/engine_common.js';
import {dispatchFlagshipMcpTool} from '../src/flagship_mcp.js';

const FUTURE = '2026-12-06T00:00:00.000Z';
const NOW = Date.parse('2026-12-04T00:00:00.000Z');

test('Wave 62 JS gate: PR #52 slop blocked & cryptographic vouch_pr passes with Bill SVG card', () => {
  const pr52 = evaluateUnifiedPrGate({
    repo: 'fitzss/valun-open',
    pr_number: 52,
    pr_author: 'bot',
    pr_body: 'Fixes #9 — Autonomous fix by RIZQ AI agent',
    diff: 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,1 +1,2 @@\n node_modules/\n+.env.local\n',
    now_ms: NOW,
  });
  assert.equal(pr52.protocol, GATE_PROTOCOL);
  assert.equal(pr52.pass, false);
  assert.equal(pr52.decision, 'reject_slop');
  assert.ok(pr52.slop_reasons.includes('ai_tool_artifact_only'));

  const secret = generateSecret();
  const hop = signEndorsementHop({
    origin_ref: 'fitzss/valun-open#43',
    endorser_handle: 'alice-backer',
    endorsee_handle: 'bob-contrib',
    amount_micro_credits: 100_000,
    purpose: 'vouch_pr',
    target_ref: 'acme/repo#12',
    expires_at: FUTURE,
  }, secret);
  const cleanDiff = 'diff --git a/test/ok.test.mjs b/test/ok.test.mjs\n--- a/test/ok.test.mjs\n+++ b/test/ok.test.mjs\n@@ -1,1 +1,3 @@\n // ok\n+assert.equal(1, 1);\n+assert.equal(2, 2);\n';
  const endorsed = evaluateUnifiedPrGate({
    repo: 'acme/repo',
    pr_number: 12,
    valun_handle: 'bob-contrib',
    diff: cleanDiff,
    endorsement_hop: hop,
    now_ms: NOW,
  });
  assert.equal(endorsed.pass, true);
  assert.equal(endorsed.decision, 'pass_endorsed_pr');
  assert.match(endorsed.svg_badge_markdown, /\/badge\/endorse\/vend_/);

  const yaml = renderUnifiedGateWorkflow({repo: 'acme/repo', maintainer: 'alice-backer'});
  assert.match(yaml, /pull_request_target/);
  assert.match(yaml, /\/pilot\/v1\/gate\/evaluate/);
});

test('Wave 62 JS CLI: gate init and gate check (--demo-slop / --demo-clean)', async () => {
  const out1 = [];
  assert.equal(await runCli(['gate', 'init', '--repo', 'acme/repo', '--maintainer', 'alice-backer', '--json'], {out: s => out1.push(s)}), 0);
  const parsed = JSON.parse(out1.join(''));
  assert.equal(parsed.protocol, 'valun-gate/1');
  assert.match(parsed.workflow_yaml, /acme\/repo/);

  const out2 = [];
  assert.equal(await runCli(['gate', 'check', '--demo-slop', '--json'], {out: s => out2.push(s)}), 1);
  assert.equal(JSON.parse(out2.join('')).decision, 'reject_slop');

  const out3 = [];
  assert.equal(await runCli(['gate', 'check', '--demo-clean', '--json'], {out: s => out3.push(s)}), 0);
  assert.equal(JSON.parse(out3.join('')).pass, true);
});

test('Wave 62 JS Hardening (RT60-01..25): Zcash, Microtasks, Bonds, Tabs, Coop, MCP', async () => {
  // Zcash RT60-07 & RT60-08
  const u = buildZcashZip321Uri({address: ILLUSTRATIVE_TESTNET_UA, amount_zatoshi: 5_000_000, ref_id: 'vtab_0000000000000001', commitment_sha256: 'a'.repeat(64), label: 'a'.repeat(79) + '🛡️'});
  assert.throws(() => parseZcashZip321Uri(u.zip321_uri.replace(/label=[^&]+/, 'label=%ZZ')), e => e.code === 'invalid_zip321_uri');
  const expMemo = encodeValunZcashMemo({ref_id: 'vtab_0000000000000001', amount_zatoshi: 5_000_000, commitment_sha256: 'a'.repeat(64)});
  const forged = verifyZcashShieldedSettlement({
    address: ILLUSTRATIVE_TESTNET_UA, txid: 'b'.repeat(64), expected_zatoshi: 5_000_000,
    expected_ref_id: 'vtab_0000000000000001', expected_commitment_sha256: 'a'.repeat(64),
    decrypted_memo: expMemo.memo_base64url,
    chain_witness: {source: 'zcashd', txid: 'b'.repeat(64), address: ILLUSTRATIVE_TESTNET_UA, observed_zatoshi: 5_000_000, confirmations: 2, observed_memo_sha256: '0'.repeat(64), verified_by_node: true},
  });
  assert.equal(forged.settlement_verified, false);

  // Microtasks RT60-01, 02, 04, 06
  assert.equal(gradeMicrotaskSubmission({diff: 'diff --git a/README.md b/js/test/s.test.mjs\nrename from README.md\nrename to js/test/s.test.mjs\n--- a/README.md\n+++ b/js/test/s.test.mjs\n@@ -1,1 +1,6 @@\n # h\n+assert.equal(1,1);\n+assert.equal(2,2);\n+assert.equal(3,3);\n+assert.equal(4,4);\n+assert.equal(5,5);\n', task_id: 'vmt_zcash_bech32_fuzz'}).slop_detected, true);
  assert.equal(evaluateReputationTier({verified_tasks: 5, slop_forfeits: '5'}).clean_pr_passport, false);

  // Bonds RT60-11, 12, 13, 15
  const sec = generateSecret();
  assert.throws(() => signPrBond({network: 'valun-testnet-1', repo: 'a/b', pr_number: 1, diff_sha256: 'c'.repeat(64), contributor_handle: 'alice-dev', maintainer_handle: 'alice-dev', amount: 1_000_000, backer_handle: 'self', agent_harness: 'human', expires_at: FUTURE}, sec));
  const goodBond = signPrBond({network: 'valun-testnet-1', repo: 'a/b', pr_number: 1, diff_sha256: 'c'.repeat(64), contributor_handle: 'alice-dev', maintainer_handle: 'bob-maint', amount: 1_000_000, backer_handle: 'self', agent_harness: 'human', expires_at: FUTURE}, sec);
  assert.equal(evaluateBondGate({diffAudit: {clean: true}, bond: goodBond, minBondUnits: 1_000_000, nowMs: NOW}).pass, false);
  assert.equal(evaluateBondGate({diffAudit: {clean: true, diff_sha256: 'c'.repeat(64)}, bond: {...goodBond, state: 'forfeited'}, minBondUnits: 1_000_000, nowMs: NOW}).pass, false);

  // Tabs RT60-17, 18
  const pk = bytesToHex(publicKey(sec));
  let calls = 0;
  const store = new Map();
  const fn = withValunTab(async () => { if (++calls === 1) throw new Error('boom'); return {ok: true}; }, {store, payerPublicKey: pk, network: 'valun-testnet-1', tab_id: 'vtab_0000111122223333', payee_handle: 'bob-maint', unit_price: 50_000, mandate_cap: 500_000, expires_at: FUTURE, nowMs: () => NOW});
  const v1 = signTabVoucher({network: 'valun-testnet-1', tab_id: 'vtab_0000111122223333', payer_handle: 'alice-dev', payee_handle: 'bob-maint', call_seq: 1, cumulative_amount: 50_000, unit_price: 50_000, mandate_cap: 500_000, deliverable_sha256: '0'.repeat(64), backer_handle: 'none', expires_at: FUTURE}, sec);
  assert.equal(verifyTabVoucher({...v1, _pending: true}, {nowMs: NOW}), false);
  await assert.rejects(() => fn({}, {headers: {'X-Valun-Tab': encodeTabHeader(v1)}}), /boom/);
  assert.equal((await fn({}, {headers: {'X-Valun-Tab': encodeTabHeader(v1)}})).status, 200);

  // Coop RT60-22, 23 & MCP RT60-24
  assert.equal(matchCoopCycles([{handle: 'a-desk', offers: ['claude-blind-audit'], wants: ['codex-blind-audit'], quarantined: true}, {handle: 'b-desk', offers: ['codex-blind-audit'], wants: ['claude-blind-audit']}]).cycles.length, 0);
  const failedCanary = signed({network: 'valun-testnet-1', worker_handle: 'a-desk', challenge_id: 'c1', expected_sha256: 'a'.repeat(64), actual_sha256: 'b'.repeat(64), checked_at: FUTURE}, sec, coopCanaryStatement, {keyField: 'verifier_pubkey', sigField: 'signature'});
  assert.equal(verifyCanaryResult(failedCanary), true);
  assert.equal(canaryPassed(failedCanary), false);
  assert.equal((await dispatchFlagshipMcpTool('valun_coop_match', {members: 'bad'})).isError, true);
  assert.equal((await dispatchFlagshipMcpTool('valun_tab_verify', {mode: 'verify', voucher: []})).isError, true);
});
