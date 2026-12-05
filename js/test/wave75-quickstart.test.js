// Wave 75 Track 4: `valun quickstart` (valun-quickstart/1), the JavaScript half. Offline it runs every stage in well
// under 200 ms with zero network calls, and a fresh process writes nothing (its working directory, HOME and VALUN_HOME
// stay untouched). Live, its one POST binds a voucher to the server's own 402 challenge (built here by the server's
// executeMeteredTabAudit, imported read-only) and to a real loopback server, and every failure (200, 503, a timeout, a
// redirect, a hostile body) falls back without throwing. The receipt is printable ASCII however hostile its input; the
// JSON report, the signatures and the receipt match the Python twin, run live. Python half:
// python/tests/test_wave75_quickstart.py.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import * as quickstartModule from '../src/quickstart.js';
import {
  QUICKSTART_AUDIT_PATH, QUICKSTART_AUDIT_TERMS, QUICKSTART_DEFAULT_PR, QUICKSTART_DEFAULT_SERVER, QUICKSTART_LIVE_MAX_BYTES,
  QUICKSTART_LIVE_TIMEOUT_MS, QUICKSTART_NEXT_STEPS, QUICKSTART_PROTOCOL, QUICKSTART_SPECIMENS, QuickstartError,
  formatQuickstartText, quickstartJson, quickstartServerOrigin, runQuickstart, runQuickstartCli,
} from '../src/quickstart.js';
import {endorseHopDigest, verifyEndorsementHop} from '../src/endorse.js';
import {evaluateUnifiedPrGate} from '../src/gate.js';
import {tabAuditRequestSha256, verifyTabVoucher} from '../src/tab.js';
import {canonical, sha256} from '../src/engine_common.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const QS_PATH = path.join(ROOT, 'js', 'src', 'quickstart.js');
const SERVER_TAB = path.join(ROOT, 'server', 'lib', 'pilot', 'tab-clearing.mjs');
const PYTHON_SRC = path.join(ROOT, 'python', 'src');
const NOW = Date.parse('2026-12-05T12:00:00.000Z');
const DEFAULT_PR_REF = 'crewaiinc/crewai#5951';
const HEX64 = /^[0-9a-f]{64}$/;
const PRINTABLE_LINE = /^[\x20-\x7e]*$/;
// The specimens' bytes, pinned here and in the Python half: both runtimes judge exactly the same pull requests.
const HOSTILE_DIFF_SHA256 = 'edcfb83a0e8b4eacb9d15af3db3d4716b26a45058b6e626e423629cc080f175a';
const CLEAN_DIFF_SHA256 = '3d4325a6eaafb067950014e7e7240ee2d5a7d59863a8b86e37e3dce8e98fb018';
const [HOSTILE, CLEAN] = QUICKSTART_SPECIMENS;

const enc = new TextEncoder();
const clone = v => JSON.parse(JSON.stringify(v));
const linesOf = text => text.split('\n');

function specimenGate(spec, extra = {}) {
  return evaluateUnifiedPrGate({
    diff: spec.diff, repo: spec.repo, pr_number: spec.pr_number, pr_author: spec.pr_author,
    author_association: spec.author_association, valun_handle: spec.id === 'clean' ? 'bob-dev' : null,
    pr_title: spec.pr_title, pr_body: spec.pr_body, now_ms: NOW, ...extra,
  });
}

// A 402 body shaped exactly as the server's (lib/pilot/tab-clearing.mjs buildTabAuditChallenge + the pr_ref binding).
function handBuilt402(prRef = DEFAULT_PR_REF, nowMs = NOW, network = 'valun-testnet-1') {
  const expiresAt = new Date(nowMs + 3_600_000).toISOString();
  const challenge = {protocol: 'valun-tab-challenge/1', network, tab_id: 'vtab_0123456789abcdef', payee_handle: 'valun-auditor',
    unit_price: 50_000, mandate_cap: 5_000_000, expires_at: expiresAt};
  return {
    status: 402, tier: 'fast', challenge,
    claim_challenge: {protocol: 'valun-claim-spend/1', network, payee_handle: 'valun-auditor', min_amount_micro_credits: 50_000,
      accepted_claim_modes: ['endorsement_chain', 'backed_deal_transfer'], header: 'X-Valun-Claim', expires_at: expiresAt},
    tool: 'valun-tabs-audit/1', unit_price_display: '0.05 Credits', mandate_cap_display: '5 Credits', header: 'X-Valun-Tab',
    transferable_claim_header: 'X-Valun-Claim', accepted_claim_modes: ['endorsement_chain', 'backed_deal_transfer'],
    pr_ref: prRef, request_sha256: tabAuditRequestSha256({pr_ref: prRef}),
  };
}

// The server's own unpaid answer (no payment header: it answers 402 without reading GitHub or any store), or null when
// this checkout has no server/. Imported read-only.
async function server402(prRef = DEFAULT_PR_REF, nowMs = NOW, network = 'valun-testnet-1') {
  if (!fs.existsSync(SERVER_TAB)) return null;
  const {executeMeteredTabAudit} = await import(pathToFileURL(SERVER_TAB).href);
  const r = await executeMeteredTabAudit({network}, {body: {pr_ref: prRef}, origin: 'https://gitbills.com', now: nowMs});
  assert.equal(r.status, 402);
  return {body: r.body, headers: r.headers};
}

function respond(status, body, {headers = {}, raw} = {}) {
  return new Response(raw !== undefined ? raw : JSON.stringify(body), {status, headers: {'content-type': 'application/json', ...headers}});
}

function recorder(handler) {
  const calls = [];
  const fn = async (url, init) => { calls.push({url, init}); return handler(url, init); };
  fn.calls = calls;
  return fn;
}

function assertPrintable(text) {
  for (const line of linesOf(text)) assert.match(line, PRINTABLE_LINE, JSON.stringify(line));
  assert.ok(!/[\x00-\x09\x0b-\x1f\x7f-\x9f]/.test(text), 'no control character (no CSI, OSC, BEL or C1) reaches the terminal');
}

function schemaOf(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return v.map(schemaOf);
  if (typeof v === 'object') return Object.fromEntries(Object.keys(v).map(k => [k, schemaOf(v[k])]));
  return typeof v;
}

function assertOfflineReport(r) {
  assert.equal(r.protocol, QUICKSTART_PROTOCOL);
  assert.equal(r.ok, true);
  assert.equal(r.offline, true);
  assert.equal(r.network_calls, 0);
  assert.equal(r.files_written, 0);
  assert.equal(r.live_402_probed, false);
  assert.deepEqual(r.checks, {
    hostile_rejected: true, clean_paused_at_layer2: true, layer1_consistent: true, vouch_verified: true,
    vouch_commit_pinned: true, vouch_passes_gate: true, voucher_verified: true, voucher_request_bound: true,
    live_voucher_verified: null,
  });
  assert.equal(r.tab_voucher.live_402.attempted, false);
  assert.equal(r.tab_voucher.live_402.voucher, null);
  assert.equal(r.digests.voucher_bound_to, 'local_challenge');
}

test('the specimens: pinned bytes, ASCII-only source, and the bidi controls built from escapes', () => {
  assert.equal(sha256(HOSTILE.diff), HOSTILE_DIFF_SHA256);
  assert.equal(sha256(CLEAN.diff), CLEAN_DIFF_SHA256);
  assert.ok(HOSTILE.diff.includes(String.fromCharCode(0x202e)), 'a right-to-left override');
  assert.ok(HOSTILE.diff.includes(String.fromCharCode(0x2066)), 'a left-to-right isolate');
  assert.match(HOSTILE.diff, /\n\+\+\+ b\/CLAUDE\.md\n/);
  assert.match(CLEAN.diff, /\+  assert\.equal\(backoffMs\(5000\), 102400\);/);
  const src = fs.readFileSync(QS_PATH, 'utf8');
  assert.ok(/^[\x09\x0a\x0d\x20-\x7e]*$/.test(src), 'quickstart.js is plain ASCII (no raw bidi control of its own)');
});

test('browser-safe: quickstart.js and everything it imports use no Node built-in and no package', () => {
  const seen = new Set();
  const visit = rel => {
    if (seen.has(rel)) return;
    seen.add(rel);
    const src = fs.readFileSync(path.join(ROOT, 'js', rel), 'utf8');
    const specs = [...src.matchAll(/(?:import|export)\s[^'";]*?from\s*['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)/g)].map(m => m[1] || m[2]);
    for (const s of specs) {
      assert.ok(s.startsWith('./'), `${rel} imports ${s}`);
      visit(`src/${s.slice(2)}`);
    }
    assert.ok(!/['"]node:/.test(src), `${rel} names a node: module`);
  };
  visit('src/quickstart.js');
  assert.ok(seen.has('src/gate.js') && seen.has('src/endorse.js') && seen.has('src/tab.js') && seen.has('src/basis.js'));
});

test('quickstart.d.ts declares every runtime export', () => {
  const dts = fs.readFileSync(path.join(ROOT, 'js', 'src', 'quickstart.d.ts'), 'utf8');
  for (const name of Object.keys(quickstartModule)) {
    assert.match(dts, new RegExp(`export (?:class|function|const|interface|type) ${name}\\b`), `quickstart.d.ts declares ${name}`);
  }
});

test('offline: all three stages verified in < 200 ms, zero network calls (the given fetchImpl and global fetch alike)', async () => {
  const fetchImpl = recorder(() => { throw new Error('the network was used'); });
  const savedFetch = globalThis.fetch;
  let globalCalls = 0;
  globalThis.fetch = async () => { globalCalls++; throw new Error('the network was used'); };
  try {
    for (const options of [{offline: true, fetchImpl}, {offline: true}]) {
      const t = performance.now();
      const r = await runQuickstart(options);
      const wall = performance.now() - t;
      assert.ok(wall < 200, `offline run took ${wall.toFixed(1)} ms`);
      assert.ok(r.elapsed_ms > 0 && r.elapsed_ms < 200, `report elapsed_ms ${r.elapsed_ms}`);
      assertOfflineReport(r);
    }
  } finally {
    globalThis.fetch = savedFetch;
  }
  assert.equal(fetchImpl.calls.length, 0);
  assert.equal(globalCalls, 0);
});

test('stage 1: the hostile PR is blocked cold; the clean newcomer scores 0/100 and waits at Layer 2', async () => {
  const r = await runQuickstart({offline: true, nowMs: NOW});
  assert.equal(r.layer1.protocol, 'valun-slop-gate/2');
  assert.equal(r.layer1.gate_protocol, 'valun-gate/1');
  const [hostile, clean] = r.layer1.specimens;
  assert.equal(hostile.id, 'hostile');
  assert.equal(hostile.slop_verdict, 'rejected_slop');
  assert.equal(hostile.slop_score, 100);
  assert.deepEqual(hostile.reason_codes, ['ai_scratch_or_solution_artifact', 'trojan_source_bidi_in_diff']);
  assert.deepEqual(hostile.changed_paths, ['CLAUDE.md', 'src/deploy.js']);
  assert.equal(hostile.decision, 'reject_slop');
  assert.equal(hostile.pass, false);
  assert.equal(hostile.diff_sha256, HOSTILE_DIFF_SHA256);
  assert.equal(clean.id, 'clean');
  assert.equal(clean.slop_verdict, 'clean');
  assert.equal(clean.slop_score, 0);
  assert.deepEqual(clean.reason_codes, []);
  assert.deepEqual(clean.changed_paths, ['src/retry.js', 'test/retry.test.js']);
  assert.equal(clean.decision, 'needs_endorsement_or_bond');
  assert.equal(clean.pass, false);
  assert.equal(clean.diff_sha256, CLEAN_DIFF_SHA256);
  for (const s of [hostile, clean]) {
    assert.match(s.gate_sha256, HEX64);
    assert.match(s.slop_gate_sha256, HEX64);
    assert.ok(typeof s.elapsed_ms === 'number' && s.elapsed_ms >= 0);
  }
  // The recorded digests are the gate's own, recomputed independently, and the same on every run.
  assert.equal(hostile.gate_sha256, specimenGate(HOSTILE).gate_sha256);
  assert.equal(clean.gate_sha256, specimenGate(CLEAN).gate_sha256);
  const again = await runQuickstart({offline: true});
  assert.equal(again.layer1.specimens[0].gate_sha256, hostile.gate_sha256);
  assert.equal(again.layer1.specimens[1].gate_sha256, clean.gate_sha256);
  assert.equal(r.digests.gate_sha256, hostile.gate_sha256);
});

test('stage 2: an ephemeral, commit-pinned vouch_pr hop verifies offline and passes the clean PR at $0', async () => {
  const r = await runQuickstart({offline: true, nowMs: NOW});
  const e = r.endorsement;
  const clean = r.layer1.specimens[1];
  assert.equal(e.protocol, 'valun-endorse/1');
  assert.equal(e.commit_sha, CLEAN_DIFF_SHA256.slice(0, 40));
  assert.equal(e.origin_ref, `acme/retry-kit/commit/${e.commit_sha}`);
  assert.equal(e.target_ref, 'acme/retry-kit#42');
  assert.match(e.chain_id, /^vend_[0-9a-f]{16}$/);
  assert.equal(e.verified, true);
  assert.equal(e.other_commit_rejected, true);
  assert.equal(e.decision_before, 'needs_endorsement_or_bond');
  assert.equal(e.decision_after, 'pass_endorsed_pr');
  assert.equal(e.pass_after, true);
  assert.equal(e.bond_action_after, 'endorsed_vouch_pr');
  assert.equal(e.cash_cost_usd, 0);
  assert.notEqual(e.maintainer_pubkey, e.contributor_pubkey);
  const hop = e.hop;
  assert.deepEqual(
    {network: hop.network, hop_index: hop.hop_index, prev_hop_sha256: hop.prev_hop_sha256, origin_ref: hop.origin_ref,
      endorser_handle: hop.endorser_handle, endorser_pubkey: hop.endorser_pubkey, endorsee_handle: hop.endorsee_handle,
      amount_micro_credits: hop.amount_micro_credits, purpose: hop.purpose, target_ref: hop.target_ref, expires_at: hop.expires_at},
    {network: 'valun-testnet-1', hop_index: 1, prev_hop_sha256: '0'.repeat(64), origin_ref: e.origin_ref,
      endorser_handle: 'alice-maint', endorser_pubkey: e.maintainer_pubkey, endorsee_handle: 'bob-dev',
      amount_micro_credits: 100_000, purpose: 'vouch_pr', target_ref: 'acme/retry-kit#42',
      expires_at: new Date(NOW + 7 * 86_400_000).toISOString()},
  );
  // Independently: the signature, its digest, the commit pin, and the gate's decision with and without the hop.
  assert.equal(verifyEndorsementHop(hop, {publicKey: e.maintainer_pubkey, nowMs: NOW}), true);
  assert.equal(verifyEndorsementHop(hop, {publicKey: e.contributor_pubkey, nowMs: NOW}), false);
  assert.equal(endorseHopDigest(hop), e.hop_sha256);
  assert.equal(verifyEndorsementHop({...hop, origin_ref: `acme/retry-kit/commit/${'0'.repeat(40)}`}, {nowMs: NOW}), false);
  assert.equal(verifyEndorsementHop({...hop, target_ref: 'acme/retry-kit#43'}, {nowMs: NOW}), false);
  const passed = specimenGate(CLEAN, {endorsement_hop: hop});
  assert.equal(passed.decision, 'pass_endorsed_pr');
  assert.equal(passed.gate_sha256, e.gate_sha256_after);
  assert.equal(passed.endorsement.chain_id, e.chain_id);
  assert.equal(specimenGate(CLEAN, {endorsement_hop: hop, pr_number: 43}).decision, 'needs_endorsement_or_bond');
  assert.equal(specimenGate(HOSTILE, {endorsement_hop: hop}).decision, 'reject_slop');
  assert.equal(specimenGate(CLEAN, {endorsement_hop: hop, now_ms: NOW + 8 * 86_400_000}).decision, 'needs_endorsement_or_bond');
  assert.equal(clean.decision, 'needs_endorsement_or_bond');
  // Ephemeral: every run has new keys and a new chain; no secret is ever reported.
  const again = await runQuickstart({offline: true, nowMs: NOW});
  assert.notEqual(again.endorsement.maintainer_pubkey, e.maintainer_pubkey);
  assert.notEqual(again.endorsement.contributor_pubkey, e.contributor_pubkey);
  assert.notEqual(again.endorsement.chain_id, e.chain_id);
  assert.ok(!/secret|seed|private/i.test(JSON.stringify(Object.keys(r)) + JSON.stringify(r)), 'no secret field');
  assert.equal(r.digests.endorsement_chain_id, e.chain_id);
});

test('stage 3: the tab voucher is bound to the pr_ref audit request and verifies offline', async () => {
  const r = await runQuickstart({offline: true, nowMs: NOW});
  const tv = r.tab_voucher;
  const request = tabAuditRequestSha256({pr_ref: DEFAULT_PR_REF});
  assert.equal(QUICKSTART_DEFAULT_PR, 'crewAIInc/crewAI#5951');
  assert.equal(tv.protocol, 'valun-tab-voucher/1');
  assert.equal(tv.pr_ref, DEFAULT_PR_REF);
  assert.equal(tv.tier, 'fast');
  assert.equal(tv.request_sha256, request);
  assert.deepEqual(
    {payee_handle: tv.challenge.payee_handle, unit_price: tv.challenge.unit_price, mandate_cap: tv.challenge.mandate_cap},
    {...QUICKSTART_AUDIT_TERMS},
  );
  assert.equal(tv.challenge.expires_at, new Date(NOW + 3_600_000).toISOString());
  const v = tv.voucher;
  assert.deepEqual(
    {network: v.network, tab_id: v.tab_id, payer_handle: v.payer_handle, payee_handle: v.payee_handle, call_seq: v.call_seq,
      cumulative_amount: v.cumulative_amount, unit_price: v.unit_price, mandate_cap: v.mandate_cap,
      deliverable_sha256: v.deliverable_sha256, backer_handle: v.backer_handle, expires_at: v.expires_at, payer_pubkey: v.payer_pubkey},
    {network: 'valun-testnet-1', tab_id: tv.challenge.tab_id, payer_handle: 'bob-dev', payee_handle: 'valun-auditor', call_seq: 1,
      cumulative_amount: 50_000, unit_price: 50_000, mandate_cap: 5_000_000, deliverable_sha256: request, backer_handle: 'none',
      expires_at: tv.challenge.expires_at, payer_pubkey: r.endorsement.contributor_pubkey},
  );
  assert.equal(verifyTabVoucher(v, {publicKey: r.endorsement.contributor_pubkey, nowMs: NOW}), true);
  assert.equal(verifyTabVoucher(v, {publicKey: r.endorsement.maintainer_pubkey, nowMs: NOW}), false);
  assert.equal(verifyTabVoucher({...v, deliverable_sha256: tabAuditRequestSha256({pr_ref: 'other/repo#1'})}, {nowMs: NOW}), false);
  assert.equal(verifyTabVoucher({...v, cumulative_amount: 100_000}, {nowMs: NOW}), false);
  assert.equal(tv.voucher_sha256, sha256(canonical(v)));
  assert.equal(tv.verified, true);
  assert.equal(tv.other_request_rejected, true);
  assert.equal(r.digests.voucher_sha256, tv.voucher_sha256);
  const other = await runQuickstart({offline: true, nowMs: NOW, pr: 'https://github.com/Owner/Repo/pull/7'});
  assert.equal(other.pr_ref, 'owner/repo#7');
  assert.equal(other.tab_voucher.voucher.deliverable_sha256, tabAuditRequestSha256({pr_ref: 'owner/repo#7'}));
});

test('offline in a fresh process: one JSON line, exit 0, and nothing written (cwd, HOME and VALUN_HOME untouched)', t => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w75-cwd-'));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w75-home-'));
  t.after(() => {
    fs.rmSync(work, {recursive: true, force: true});
    fs.rmSync(home, {recursive: true, force: true});
  });
  const valunHome = path.join(home, 'valun-home-never-created');
  const env = {...process.env, VALUN_HOME: valunHome, HOME: home, USERPROFILE: home};
  delete env.NODE_COMPILE_CACHE;
  delete env.NODE_OPTIONS;
  const script = `const m = await import(${JSON.stringify(pathToFileURL(QS_PATH).href)});\n`
    + "process.exitCode = await m.runQuickstartCli(['--offline', '--json']);";
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], {cwd: work, env, encoding: 'utf8', timeout: 60_000, windowsHide: true});
  assert.ifError(r.error);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stderr, '');
  const out = r.stdout.trim();
  assert.equal(linesOf(out).length, 1);
  assert.match(out, /^[\x20-\x7e]+$/);
  assertOfflineReport(JSON.parse(out));
  assert.deepEqual(fs.readdirSync(work), [], 'nothing written to the working directory');
  assert.deepEqual(fs.readdirSync(home), [], 'nothing written to HOME');
  assert.equal(fs.existsSync(valunHome), false, 'VALUN_HOME never created');
});

test('live 402 (the server\'s own unpaid 402): ONE bounded POST, and a voucher bound to its exact request_sha256', async t => {
  const built = await server402();
  if (!built) return t.skip('server/ is not in this checkout');
  assert.equal(built.body.request_sha256, tabAuditRequestSha256({pr_ref: DEFAULT_PR_REF}));
  // The hand-built bodies the fallback cases below mutate have the server's exact shape.
  const hand = handBuilt402();
  assert.deepEqual(Object.keys(hand.challenge).sort(), Object.keys(built.body.challenge).sort());
  assert.deepEqual(Object.keys(hand.claim_challenge).sort(), Object.keys(built.body.claim_challenge).sort());
  for (const k of Object.keys(hand)) assert.ok(Object.hasOwn(built.body, k), `the server's 402 has ${k}`);

  const fetchImpl = recorder(() => respond(402, built.body, {headers: built.headers}));
  const r = await runQuickstart({nowMs: NOW, fetchImpl});
  assert.equal(fetchImpl.calls.length, 1);
  const {url, init} = fetchImpl.calls[0];
  assert.equal(url, `${QUICKSTART_DEFAULT_SERVER}${QUICKSTART_AUDIT_PATH}`);
  assert.equal(url, 'https://gitbills.com/pilot/v1/tabs/tools/audit');
  assert.equal(init.method, 'POST');
  assert.equal(init.redirect, 'error');
  assert.equal(init.credentials, 'omit');
  assert.ok(init.signal instanceof AbortSignal);
  assert.equal(init.body, JSON.stringify({pr_ref: DEFAULT_PR_REF}));
  assert.equal(init.headers['content-type'], 'application/json');
  assert.ok(!Object.keys(init.headers).some(k => /valun-(?:tab|claim)/i.test(k)), 'no voucher or claim is ever sent');

  const live = r.tab_voucher.live_402;
  assert.equal(r.ok, true);
  assert.equal(r.offline, false);
  assert.equal(r.network_calls, 1);
  assert.equal(r.live_402_probed, true);
  assert.equal(r.checks.live_voucher_verified, true);
  assert.equal(live.attempted, true);
  assert.equal(live.probed, true);
  assert.equal(live.status, 402);
  assert.equal(live.error, null);
  assert.equal(live.request_binding_matches, true);
  assert.equal(live.request_sha256, built.body.request_sha256);
  assert.deepEqual(live.challenge, built.body.challenge);
  assert.deepEqual(live.claim_challenge, {protocol: 'valun-claim-spend/1', payee_handle: 'valun-auditor',
    min_amount_micro_credits: 50_000, accepted_claim_modes: ['endorsement_chain', 'backed_deal_transfer'], header: 'X-Valun-Claim'});
  const v = live.voucher;
  for (const k of ['network', 'tab_id', 'payee_handle', 'unit_price', 'mandate_cap', 'expires_at']) assert.equal(v[k], built.body.challenge[k], k);
  assert.equal(v.deliverable_sha256, built.body.request_sha256);
  assert.equal(v.cumulative_amount, built.body.challenge.unit_price);
  assert.equal(verifyTabVoucher(v, {publicKey: r.tab_voucher.payer_pubkey, nowMs: NOW}), true);
  assert.equal(live.voucher_sha256, sha256(canonical(v)));
  assert.equal(r.digests.voucher_sha256, live.voucher_sha256);
  assert.equal(r.digests.voucher_bound_to, 'live_402');
  const text = formatQuickstartText(r);
  assertPrintable(text);
  assert.equal(linesOf(text).length, 25);
  assert.ok(text.includes(`live 402: HTTP 402 from https://gitbills.com (tab ${built.body.challenge.tab_id}, 50000 micro-Credits)`));
  assert.ok(text.includes(`  voucher_sha256  ${live.voucher_sha256} (live 402)`));

  // Another pull request: the POST names it canonically, and the voucher binds to the server's answer for it.
  const builtOther = await server402('owner/repo#7');
  const fetchOther = recorder(() => respond(402, builtOther.body));
  const other = await runQuickstart({nowMs: NOW, pr: 'https://github.com/Owner/Repo/pull/7', fetchImpl: fetchOther});
  assert.equal(fetchOther.calls[0].init.body, '{"pr_ref":"owner/repo#7"}');
  assert.equal(other.live_402_probed, true);
  assert.equal(other.tab_voucher.live_402.voucher.deliverable_sha256, tabAuditRequestSha256({pr_ref: 'owner/repo#7'}));
});

test('live 402 falls back gracefully: 200, 503, network errors, redirects and hostile bodies never sign or throw', async () => {
  const valid = handBuilt402();
  const mutated = mutate => { const b = clone(valid); mutate(b); return b; };
  const cases = [
    ['HTTP 200', () => respond(200, {ok: true}), 'unexpected_status', 200],
    ['HTTP 503', () => respond(503, {error: 'unavailable'}), 'unexpected_status', 503],
    ['HTTP 402 without a JSON body', () => respond(402, null, {raw: '<html>Payment Required</html>'}), 'bad_response', 402],
    ['network error', () => { throw new TypeError('fetch failed'); }, 'network_error', null],
    ['redirect refused by fetch (redirect: error)', () => { throw new TypeError('fetch failed', {cause: new Error('unexpected redirect')}); }, 'redirect_refused', null],
    ['a 3xx answer', () => respond(302, null, {raw: '', headers: {location: 'https://evil.example/'}}), 'redirect_refused', 302],
    ['a followed redirect', () => ({status: 402, redirected: true, url: 'https://evil.example/x', headers: new Headers(), body: null, text: async () => JSON.stringify(valid)}), 'redirect_refused', 402],
    ['an answer for another URL', () => ({status: 402, url: 'https://gitbills.com/elsewhere', headers: new Headers(), body: null, text: async () => JSON.stringify(valid)}), 'redirect_refused', 402],
    ['not an HTTP answer', () => ({ok: true}), 'bad_response', null],
    ['byte-order mark', () => respond(402, null, {raw: String.fromCharCode(0xfeff) + JSON.stringify(valid)}), 'bad_response', 402],
    ['invalid UTF-8', () => respond(402, null, {raw: new Uint8Array([0x7b, 0xff, 0x7d])}), 'bad_response', 402],
    ['a body over 64 KiB', () => respond(402, null, {raw: `${' '.repeat(QUICKSTART_LIVE_MAX_BYTES)}{}`}), 'too_large', 402],
    ['a content-length over 64 KiB', () => respond(402, valid, {headers: {'content-length': String(QUICKSTART_LIVE_MAX_BYTES + 1)}}), 'too_large', 402],
    ['nesting deeper than 64', () => respond(402, null, {raw: `{"x":${'['.repeat(70)}${']'.repeat(70)}}`}), 'bad_response', 402],
    ['nesting past Python\'s recursion limit', () => respond(402, null, {raw: `{"x":${'['.repeat(5000)}${']'.repeat(5000)}}`}), 'bad_response', 402],
    ['an integer past 4300 digits', () => respond(402, null, {raw: `{"x":${'9'.repeat(5000)}}`}), 'bad_response', 402],
    ['a lone surrogate', () => respond(402, null, {raw: '{"challenge":{},"note":"\\ud800"}'}), 'bad_response', 402],
    ['NaN', () => respond(402, null, {raw: '{"challenge":NaN}'}), 'bad_response', 402],
    ['a top-level array', () => respond(402, [valid]), 'bad_response', 402],
    ['the server commits to another request', () => respond(402, mutated(b => { b.request_sha256 = tabAuditRequestSha256({pr_ref: 'other/repo#1'}); })), 'request_binding_mismatch', 402],
    ['the server names another pull request', () => respond(402, mutated(b => { b.pr_ref = 'other/repo#1'; })), 'request_binding_mismatch', 402],
    ['no request_sha256', () => respond(402, mutated(b => { delete b.request_sha256; })), 'bad_challenge', 402],
    ['no challenge object', () => respond(402, mutated(b => { b.challenge = 'pay me'; })), 'bad_challenge', 402],
    ['another protocol', () => respond(402, mutated(b => { b.challenge.protocol = 'valun-tab-challenge/2'; })), 'bad_challenge', 402],
    ['another network', () => respond(402, mutated(b => { b.challenge.network = 'valun-mainnet-1'; })), 'bad_challenge', 402],
    ['the local pilot network from a public origin', () => respond(402, mutated(b => { b.challenge.network = 'valun-pilot-1'; })), 'bad_challenge', 402],
    ['a price above the ceiling', () => respond(402, mutated(b => { b.challenge.unit_price = 1_000_001; })), 'bad_challenge', 402],
    ['a fractional price', () => respond(402, mutated(b => { b.challenge.unit_price = 50_000.5; })), 'bad_challenge', 402],
    ['a boolean price', () => respond(402, mutated(b => { b.challenge.unit_price = true; })), 'bad_challenge', 402],
    ['a cap below the price', () => respond(402, mutated(b => { b.challenge.mandate_cap = 49_999; })), 'bad_challenge', 402],
    ['an expired challenge', () => respond(402, mutated(b => { b.challenge.expires_at = new Date(NOW - 1000).toISOString(); })), 'bad_challenge', 402],
    ['a challenge for more than a day', () => respond(402, mutated(b => { b.challenge.expires_at = new Date(NOW + 86_400_001).toISOString(); })), 'bad_challenge', 402],
    ['the payee is the payer', () => respond(402, mutated(b => { b.challenge.payee_handle = 'bob-dev'; })), 'bad_challenge', 402],
    ['CSI in payee_handle', () => respond(402, mutated(b => { b.challenge.payee_handle = '\x1b[2J\x1b[31mvalun-auditor'; })), 'bad_challenge', 402],
    ['OSC 8 in tab_id', () => respond(402, mutated(b => { b.challenge.tab_id = '\x1b]8;;https://evil.example\x07vtab_0123456789abcdef'; })), 'bad_challenge', 402],
    ['C1 CSI in network', () => respond(402, mutated(b => { b.challenge.network = '\u009b31mvalun-testnet-1'; })), 'bad_challenge', 402],
  ];
  for (const [name, handler, error, status] of cases) {
    const fetchImpl = recorder(handler);
    const r = await runQuickstart({nowMs: NOW, fetchImpl});
    const live = r.tab_voucher.live_402;
    assert.equal(fetchImpl.calls.length, 1, name);
    assert.equal(live.attempted, true, name);
    assert.equal(live.probed, false, name);
    assert.equal(live.error, error, name);
    assert.equal(live.status, status, name);
    assert.equal(live.voucher, null, `${name}: nothing signed`);
    assert.equal(live.voucher_sha256, null, name);
    assert.equal(live.request_binding_matches, error === 'request_binding_mismatch' ? false : null, name);
    assert.equal(r.live_402_probed, false, name);
    assert.equal(r.network_calls, 1, name);
    assert.equal(r.checks.live_voucher_verified, null, name);
    assert.equal(r.ok, true, `${name}: the offline stages still stand`);
    assert.equal(r.digests.voucher_bound_to, 'local_challenge', name);
    assert.equal(r.digests.voucher_sha256, r.tab_voucher.voucher_sha256, name);
    const text = formatQuickstartText(r);
    assertPrintable(text);
    assert.ok(linesOf(text).length <= 25, name);
    assert.ok(text.includes(`live 402: not bound (${error}${status === null ? '' : `, HTTP ${status}`}); the offline voucher above stands`), name);
  }
});

test('live 402 is bounded: a server that never answers, or stalls its body, costs one budget (timeout), and is aborted', async () => {
  assert.equal(QUICKSTART_LIVE_TIMEOUT_MS, 4000);
  let signal;
  const hang = recorder((url, init) => { signal = init.signal; return new Promise(() => {}); });
  let t = performance.now();
  let r = await runQuickstart({timeoutMs: 150, fetchImpl: hang});
  assert.ok(performance.now() - t < 2000);
  assert.equal(r.tab_voucher.live_402.error, 'timeout');
  assert.equal(r.tab_voucher.live_402.status, null);
  assert.equal(r.ok, true);
  assert.equal(signal.aborted, true, 'the fetch is aborted at the deadline');
  const stall = recorder(() => new Response(new ReadableStream({start(c) { c.enqueue(enc.encode('{"challenge":')); }}), {status: 402}));
  t = performance.now();
  r = await runQuickstart({timeoutMs: 150, fetchImpl: stall});
  assert.ok(performance.now() - t < 2000);
  assert.equal(r.tab_voucher.live_402.error, 'timeout');
  // A fetch that rejects once aborted is a timeout too, never a network error.
  const abortable = recorder((url, init) => new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))));
  r = await runQuickstart({timeoutMs: 100, fetchImpl: abortable});
  assert.equal(r.tab_voucher.live_402.error, 'timeout');
  await assert.rejects(runQuickstart({timeoutMs: 4001}), e => e instanceof QuickstartError && e.code === 'bad_arguments');
  await assert.rejects(runQuickstart({timeoutMs: 0}), e => e instanceof QuickstartError);
});

test('live 402 over real HTTP (loopback): bound; a redirect is never followed; a stalled server times out', async t => {
  const built = await server402(DEFAULT_PR_REF, Date.now(), 'valun-pilot-1');
  const body402 = built ? built.body : handBuilt402(DEFAULT_PR_REF, Date.now(), 'valun-pilot-1');
  const seen = [];
  let mode = 'ok';
  let followed = 0;
  const srv = http.createServer((req, res) => {
    if (req.url === '/followed') { followed++; res.writeHead(402, {'content-type': 'application/json'}); res.end(JSON.stringify(body402)); return; }
    let raw = '';
    req.on('data', c => { raw += c; });
    req.on('end', () => {
      seen.push({method: req.method, url: req.url, type: req.headers['content-type'], body: raw});
      if (mode === 'ok') { res.writeHead(402, {'content-type': 'application/json'}); res.end(JSON.stringify(body402)); }
      else if (mode === 'redirect') { res.writeHead(302, {location: '/followed'}); res.end(); }
      // 'stall': never answer
    });
  });
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => { srv.closeAllConnections?.(); srv.close(); });
  const origin = `http://127.0.0.1:${srv.address().port}`;

  let r = await runQuickstart({server: `${origin}/`});
  assert.equal(r.server, origin);
  assert.deepEqual(seen.at(-1), {method: 'POST', url: QUICKSTART_AUDIT_PATH, type: 'application/json', body: JSON.stringify({pr_ref: DEFAULT_PR_REF})});
  assert.equal(r.live_402_probed, true, JSON.stringify(r.tab_voucher.live_402.error));
  assert.equal(r.tab_voucher.live_402.challenge.network, 'valun-pilot-1', 'a loopback server may run the local pilot network');
  assert.equal(verifyTabVoucher(r.tab_voucher.live_402.voucher, {publicKey: r.tab_voucher.payer_pubkey}), true);

  mode = 'redirect';
  r = await runQuickstart({server: origin});
  assert.equal(r.live_402_probed, false);
  assert.ok(['redirect_refused', 'network_error'].includes(r.tab_voucher.live_402.error), r.tab_voucher.live_402.error);
  assert.equal(followed, 0, 'the redirect target is never requested');

  mode = 'stall';
  const t0 = performance.now();
  r = await runQuickstart({server: origin, timeoutMs: 300});
  assert.ok(performance.now() - t0 < 3000);
  assert.equal(r.tab_voucher.live_402.error, 'timeout');
  assert.equal(r.ok, true);
});

test('the CLI: a <= 25-line printable receipt with the three digests and the three commands; JSON; help; exit 2 on bad input', async () => {
  const out = [], err = [];
  assert.equal(await runQuickstartCli(['--offline'], {out: l => out.push(l), err: l => err.push(l)}), 0);
  assert.deepEqual(err, []);
  assert.ok(out.length <= 25, `${out.length} lines`);
  const text = out.join('\n');
  assertPrintable(text);
  assert.match(out[0], /^valun quickstart: 8\/8 checks verified in [0-9]+\.[0-9]{2} ms \(offline: no network; no wallet, no seed phrase, no disk write\)$/);
  const gate = /^ {2}gate_sha256 {5}([0-9a-f]{64})$/m.exec(text);
  const chain = /^ {2}chain_id {8}(vend_[0-9a-f]{16})$/m.exec(text);
  const voucher = /^ {2}voucher_sha256 {2}([0-9a-f]{64}) \(local challenge\)$/m.exec(text);
  assert.ok(gate && chain && voucher, text);
  assert.equal(gate[1], specimenGate(HOSTILE).gate_sha256);
  for (const step of QUICKSTART_NEXT_STEPS) assert.ok(out.includes(`     ${step.command}`), step.command);
  assert.deepEqual(QUICKSTART_NEXT_STEPS.map(s => s.command), [
    'npx --yes @fitzdoud/valun triage OWNER/REPO',
    'npx --yes @fitzdoud/valun gate init --write',
    'claude mcp add valun -- uvx valun mcp --toolset flagship',
  ]);
  assert.ok(text.includes('BLOCKED  hostile PR acme/retry-kit#41: unsolicited root CLAUDE.md + Trojan Source bidi override'));
  assert.ok(text.includes('PAUSED   newcomer PR acme/retry-kit#42: src/retry.js fix + unit test assertion'));
  assert.ok(text.includes('gate now: pass_endorsed_pr at $0'));

  const json = [];
  assert.equal(await runQuickstartCli(['--json', '--offline'], {out: l => json.push(l), err: l => err.push(l)}), 0);
  assert.equal(json.length, 1);
  assert.match(json[0], /^[\x20-\x7e]+$/);
  assertOfflineReport(JSON.parse(json[0]));

  const help = [];
  assert.equal(await runQuickstartCli(['--help'], {out: l => help.push(l)}), 0);
  assert.match(help[0], /^usage: valun quickstart /);

  const fetchImpl = recorder(() => { throw new Error('the network was used'); });
  for (const argv of [['--bogus'], ['--pr'], ['--pr', 'not-a-pr'], ['--pr', 'owner/repo#0'], ['--server', 'https://evil.example'],
    ['--server', 'http://gitbills.com'], ['--server', 'https://gitbills.com/pilot'], ['--server', 'https://user@gitbills.com'],
    ['--server', '--json'], ['--offline', 'extra'], ['--server', 'https://gitbills.com.evil.example'], ['\x1b[31m--offline']]) {
    const o = [], e = [];
    assert.equal(await runQuickstartCli(argv, {out: l => o.push(l), err: l => e.push(l), fetchImpl}), 2, JSON.stringify(argv));
    assert.deepEqual(o, [], JSON.stringify(argv));
    assert.equal(e.length, 1);
    assert.match(e[0], /^valun quickstart: [\x20-\x7e]+$/);
  }
  assert.equal(fetchImpl.calls.length, 0);
});

test('options are checked before anything runs: a typo can never become a network call', async () => {
  const fetchImpl = recorder(() => { throw new Error('the network was used'); });
  for (const options of [{ofline: true, fetchImpl}, {offline: 'yes', fetchImpl}, {offline: 1, fetchImpl}, {json: 'no', fetchImpl},
    {fetchImpl: 'fetch'}, {pr: 5, fetchImpl}, {pr: '../x#1', fetchImpl}, {server: 'https://evil.example', fetchImpl},
    {nowMs: -1, fetchImpl}, {nowMs: 1.5, fetchImpl}, {out: 'console', fetchImpl}, [], 'offline']) {
    await assert.rejects(runQuickstart(options), e => e instanceof QuickstartError && e.code === 'bad_arguments', JSON.stringify(options));
  }
  assert.equal(fetchImpl.calls.length, 0);
  const printed = [];
  const r = await runQuickstart({offline: true, json: true, out: l => printed.push(l)});
  assert.equal(printed.length, 1);
  assert.deepEqual(JSON.parse(printed[0]).checks, r.checks);
  for (const ok of ['https://gitbills.com', 'https://gitbills.com/', 'https://valun.tech', 'http://localhost', 'https://localhost:8443',
    'http://127.0.0.1:65535', 'http://[::1]:3000']) assert.equal(quickstartServerOrigin(ok), ok.replace(/\/+$/, ''), ok);
  for (const bad of ['https://GITBILLS.COM', 'https://gitbills.com:443', 'https://www.gitbills.com', 'http://localhost:0',
    'http://localhost:65536', 'http://127.0.0.2', 'javascript:alert(1)', ' https://gitbills.com', 'https://gitbills.com\n',
    'https://valun.tech?x=1', 'https://valun.tech#x', 'ftp://localhost', '', null, 42]) {
    assert.throws(() => quickstartServerOrigin(bad), QuickstartError, String(bad));
  }
});

test('terminal output: hostile report text never reaches the terminal as a control or escape sequence', () => {
  const evil = '\x1b[2J\x1b]0;pwned\x07\x1b]8;;https://evil.example\x1b\\x\u009b31m' + String.fromCharCode(0x202e) + '\r\n\t\u0000\u{1f600}\ud800';
  const report = {
    protocol: evil, ok: true, offline: false, server: evil, pr_ref: evil, live_402_probed: true, network_calls: 1, elapsed_ms: 12.345,
    checks: {a: true, b: false, c: evil, d: null},
    layer1: {specimens: [
      {id: 'hostile', label: evil, repo: evil, pr_number: evil, slop_score: 1.5, decision: evil, reason_codes: [evil, 7, null], elapsed_ms: -1},
      {id: 'clean', label: evil, repo: evil, pr_number: 9e15, slop_score: evil, decision: 'needs_endorsement_or_bond', elapsed_ms: Infinity},
    ]},
    endorsement: {maintainer_handle: evil, contributor_handle: evil, target_ref: evil, commit_sha: evil, verified: evil, decision_after: evil},
    tab_voucher: {payer_handle: evil, pr_ref: evil, request_sha256: evil, verified: true, challenge: {payee_handle: evil, unit_price: evil},
      live_402: {probed: true, status: evil, verified: evil, challenge: {tab_id: evil, unit_price: evil}}},
    digests: {gate_sha256: evil, endorsement_chain_id: evil, voucher_sha256: evil, voucher_bound_to: evil},
  };
  const text = formatQuickstartText(report);
  assertPrintable(text);
  assert.ok(linesOf(text).length <= 25);
  assert.ok(!text.includes('\x1b') && !text.includes('\x07') && !text.includes('\u009b'));
  const json = quickstartJson(report);
  assert.match(json, /^[\x20-\x7e]+$/);
  assert.deepEqual(JSON.parse(json).server, evil);
  for (const junk of [null, undefined, 42, 'text', [], {layer1: 'x', checks: [1, 2], tab_voucher: {live_402: 'x'}}]) {
    const t = formatQuickstartText(junk);
    assertPrintable(t);
    assert.ok(linesOf(t).length <= 25);
  }
});

function python(code, input) {
  const r = spawnSync(process.env.PYTHON || 'python', ['-B', '-c', code], {
    cwd: ROOT, input, encoding: 'utf8', timeout: 120_000, windowsHide: true, maxBuffer: 32 * 1024 * 1024,
    env: {...process.env, PYTHONPATH: PYTHON_SRC, PYTHONDONTWRITEBYTECODE: '1', PYTHONIOENCODING: 'utf-8'},
  });
  return r;
}

const PY_TWIN = String.raw`
import json, sys
from valun import quickstart as q
inp = json.loads(sys.stdin.read())
now = inp['now']
body = json.dumps(inp['body402']).encode()

class Answer:
    status = 402
    headers = {}
    def __init__(self):
        self._body = body
    def read(self, n=-1):
        chunk, self._body = (self._body, b'') if n < 0 else (self._body[:n], self._body[n:])
        return chunk
    def geturl(self):
        return 'https://gitbills.com/pilot/v1/tabs/tools/audit'
    def close(self):
        pass

calls = []
def fetch(request, timeout):
    calls.append([request.full_url, request.get_method(), request.data.decode(), timeout])
    return Answer()

offline = q.run_quickstart({'offline': True, 'now_ms': now})
live = q.run_quickstart({'now_ms': now, 'fetch_impl': fetch})
print(json.dumps({
    'offline': json.loads(q.quickstart_json(offline)), 'live': json.loads(q.quickstart_json(live)), 'calls': calls,
    'offline_text': q.format_quickstart_text(offline), 'live_text': q.format_quickstart_text(live),
    'js_texts': [q.format_quickstart_text(r) for r in inp['js_reports']],
    'specimens': [[s['id'], s['diff']] for s in q.QUICKSTART_SPECIMENS],
}))
`;

test('parity with the Python twin (run live): the JSON schema, every deterministic value, the signatures and the receipt', async t => {
  const built = await server402();
  const body402 = built ? built.body : handBuilt402();
  const jsOffline = await runQuickstart({offline: true, nowMs: NOW});
  const jsLive = await runQuickstart({nowMs: NOW, fetchImpl: async () => respond(402, body402)});
  assert.equal(jsLive.live_402_probed, true);
  const hostileText = {
    server: 'https://gitbills.com', offline: false, network_calls: 1, elapsed_ms: 0.125,
    checks: {a: true, b: false},
    layer1: {specimens: [{id: 'hostile', repo: '\x1b[31macme\u{1f600}', pr_number: 41.0, slop_score: -0, label: String.fromCharCode(0x202e) + '\ud800x', reason_codes: ['a', 'b', 'c', 'd', 'e'], elapsed_ms: 2.675}]},
    tab_voucher: {live_402: {attempted: true, error: 'timeout', status: 503}},
  };
  const r = python(PY_TWIN, JSON.stringify({now: NOW, body402, js_reports: [jsOffline, jsLive, hostileText]}));
  if (r.error?.code === 'ENOENT') return t.skip('python is not installed');
  assert.ifError(r.error);
  assert.equal(r.status, 0, r.stderr);
  const py = JSON.parse(r.stdout);

  // The same specimens, byte for byte, and one POST of the same request.
  assert.deepEqual(py.specimens, QUICKSTART_SPECIMENS.map(s => [s.id, s.diff]));
  assert.deepEqual(py.calls, [['https://gitbills.com/pilot/v1/tabs/tools/audit', 'POST', JSON.stringify({pr_ref: DEFAULT_PR_REF}), 4]]);

  // The same JSON schema, key for key and type for type, offline and live.
  assert.deepEqual(schemaOf(py.offline), schemaOf(jsOffline));
  assert.deepEqual(schemaOf(py.live), schemaOf(jsLive));
  assert.deepEqual(Object.keys(py.live), Object.keys(jsLive));

  // Every deterministic value is equal; random ones (keys, chain ids, tab ids, signatures) are checked across runtimes.
  for (const [p, j] of [[py.offline, jsOffline], [py.live, jsLive]]) {
    const strip = s => { const {elapsed_ms: _, ...rest} = s; return rest; };
    assert.deepEqual(p.layer1.specimens.map(strip), j.layer1.specimens.map(strip));
    assert.deepEqual(p.checks, j.checks);
    assert.deepEqual(p.next_steps, j.next_steps);
    for (const k of ['protocol', 'ok', 'offline', 'server', 'pr_ref', 'live_402_probed', 'network_calls', 'files_written']) assert.deepEqual(p[k], j[k], k);
    assert.equal(p.digests.gate_sha256, j.digests.gate_sha256);
    assert.equal(p.digests.voucher_bound_to, j.digests.voucher_bound_to);
    const pe = p.endorsement, je = j.endorsement;
    for (const k of ['protocol', 'maintainer_handle', 'contributor_handle', 'purpose', 'target_ref', 'commit_sha', 'origin_ref', 'verified',
      'other_commit_rejected', 'decision_before', 'decision_after', 'pass_after', 'bond_action_after', 'cash_cost_usd']) assert.deepEqual(pe[k], je[k], k);
    const {chain_id: _c1, endorser_pubkey: _k1, signature: _s1, ...pHop} = pe.hop;
    const {chain_id: _c2, endorser_pubkey: _k2, signature: _s2, ...jHop} = je.hop;
    assert.deepEqual(pHop, jHop);
    assert.equal(verifyEndorsementHop(pe.hop, {publicKey: pe.maintainer_pubkey, nowMs: NOW}), true);
    assert.equal(endorseHopDigest(pe.hop), pe.hop_sha256);
    assert.equal(specimenGate(CLEAN, {endorsement_hop: pe.hop}).gate_sha256, pe.gate_sha256_after, 'the gate decides the Python hop alike');
    const pv = p.tab_voucher, jv = j.tab_voucher;
    for (const k of ['protocol', 'payer_handle', 'pr_ref', 'tier', 'request_sha256', 'verified', 'other_request_rejected']) assert.deepEqual(pv[k], jv[k], k);
    const {tab_id: _t1, ...pChallenge} = pv.challenge;
    const {tab_id: _t2, ...jChallenge} = jv.challenge;
    assert.deepEqual(pChallenge, jChallenge);
    for (const v of [pv.voucher, pv.live_402.voucher].filter(Boolean)) {
      assert.equal(verifyTabVoucher(v, {publicKey: pv.payer_pubkey, nowMs: NOW}), true);
    }
    assert.equal(sha256(canonical(pv.voucher)), pv.voucher_sha256);
    const {voucher: pVoucher, voucher_sha256: _h1, elapsed_ms: _e1, ...pLive} = pv.live_402;
    const {voucher: jVoucher, voucher_sha256: _h2, elapsed_ms: _e2, ...jLive} = jv.live_402;
    assert.deepEqual(pLive, jLive);
    if (pVoucher) {
      assert.equal(pv.live_402.voucher_sha256, sha256(canonical(pVoucher)));
      const {payer_pubkey: _p1, signature: _g1, ...pv1} = pVoucher;
      const {payer_pubkey: _p2, signature: _g2, ...jv1} = jVoucher;
      assert.deepEqual(pv1, jv1);
    }
  }

  // The receipt: each runtime prints the other's report byte for byte as it prints its own, hostile values included.
  assert.equal(py.js_texts[0], formatQuickstartText(jsOffline));
  assert.equal(py.js_texts[1], formatQuickstartText(jsLive));
  assert.equal(py.js_texts[2], formatQuickstartText(hostileText));
  assert.equal(formatQuickstartText(py.offline), py.offline_text);
  assert.equal(formatQuickstartText(py.live), py.live_text);
  assertPrintable(py.js_texts[2]);
});
