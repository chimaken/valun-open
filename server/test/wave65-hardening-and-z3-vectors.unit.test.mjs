import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {canonical, sha256} from '../lib/pilot/core.mjs';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {
  TAB_DEEP_AUDIT_UNIT_PRICE, TAB_DEEP_AUDIT_PAYEE, tabVoucherStatement, executeMeteredTabAudit,
} from '../lib/pilot/tab-clearing.mjs';
import {
  endorseStatement, recordEndorsement, buildEndorsementStats,
} from '../lib/pilot/endorse.mjs';
import {
  evaluatePrSlopGate, safeMarkdownInline, cleanGateOrigin,
} from '../lib/pilot/slop-gate.mjs';
import {evaluateUnifiedPrGate} from '../lib/pilot/gate-eval.mjs';
import {createGateResponse, renderGateClientScript} from '../lib/pilot/gitbills-gate.mjs';
import {
  ZCASH_VERIFY_PROTOCOL_V3, CHAIN_WITNESS_PROTOCOL, validateZcashViewingKey,
  chainWitnessSigningStatement, verifyZcashShieldedSettlement,
} from '../lib/pilot/zcash.mjs';

const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;

function makeKeypair() {
  const kp = generateKeypair(() => crypto.randomBytes(32));
  return {priv: kp.secretHex, pub: kp.pubkeyHex};
}

function encodeVoucherHeader(v) {
  return Buffer.from(canonical(v), 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fakePilot(participants = {}) {
  const s = {participants, endorse_chains: {}, tabs: {}, deep_audit_jobs: {}, bonds: {}};
  return {
    network: 'valun-testnet-1',
    s,
    now: () => Date.parse('2026-12-04T12:00:00.000Z'),
    save: async () => {},
  };
}

test('Wave 65 RT61-16 & RT61-11b: deep-audit enforces deliverable_sha256 === requestSha and enrolled active payer', async () => {
  const kAlice = makeKeypair();
  const kSybil = makeKeypair();
  const pilot = fakePilot({
    p1: {id: 'vp_alice', handle: 'alice-dev', pubkey: kAlice.pub, operator: 'Alice Independent', status: 'active'},
    p2: {id: 'vp_worker', handle: TAB_DEEP_AUDIT_PAYEE, pubkey: makeKeypair().pub, operator: 'Valun House', status: 'active'},
  });
  const now = pilot.now();
  const diffBenign = 'diff --git a/src/a.js b/src/a.js\n--- a/src/a.js\n+++ b/src/a.js\n@@ -1 +1,2 @@\n+export const a = 1;\n';
  const diffSwapped = 'diff --git a/src/b.js b/src/b.js\n--- a/src/b.js\n+++ b/src/b.js\n@@ -1 +1,2 @@\n+eval(req.query.x);\n';
  const ch = await executeMeteredTabAudit(pilot, {body: {diff: diffBenign, tier: 'deep'}, now});
  assert.equal(ch.status, 402);

  const benignReqSha = sha256(canonical({diff_sha256: sha256(diffBenign), focus: '', tier: 'deep'}));
  const signV = (kp, handle, delivSha) => {
    const v = {
      network: 'valun-testnet-1', tab_id: ch.body.challenge.tab_id, payer_handle: handle,
      payee_handle: TAB_DEEP_AUDIT_PAYEE, payer_pubkey: kp.pub, call_seq: 1,
      cumulative_amount: TAB_DEEP_AUDIT_UNIT_PRICE, unit_price: TAB_DEEP_AUDIT_UNIT_PRICE,
      mandate_cap: 5_000_000, deliverable_sha256: delivSha, backer_handle: 'none',
      expires_at: new Date(now + 3600_000).toISOString(),
    };
    return {...v, signature: schnorrSign(kp.priv, tabVoucherStatement(v))};
  };

  // RT61-16: Voucher signed for diffBenign is rejected (409 deliverable_mismatch) when swapped onto diffSwapped
  await assert.rejects(
    () => executeMeteredTabAudit(pilot, {voucherHeader: encodeVoucherHeader(signV(kAlice, 'alice-dev', benignReqSha)), body: {diff: diffSwapped, tier: 'deep'}, now}),
    e => e.code === 'deliverable_mismatch' && e.status === 409,
  );
  // RT61-16: All-zero placeholder deliverable_sha256 also rejected on tier=deep
  await assert.rejects(
    () => executeMeteredTabAudit(pilot, {voucherHeader: encodeVoucherHeader(signV(kAlice, 'alice-dev', '0'.repeat(64))), body: {diff: diffBenign, tier: 'deep'}, now}),
    e => e.code === 'deliverable_mismatch' && e.status === 409,
  );
  // RT61-11b: Unenrolled ephemeral Sybil payer_handle is rejected (403 unenrolled_payer)
  await assert.rejects(
    () => executeMeteredTabAudit(pilot, {voucherHeader: encodeVoucherHeader(signV(kSybil, 'sybil-bot', benignReqSha)), body: {diff: diffBenign, tier: 'deep'}, now}),
    e => e.code === 'unenrolled_payer' && e.status === 403,
  );
  // Matching enrolled payer + bound requestSha succeeds (202 Accepted)
  const ok = await executeMeteredTabAudit(pilot, {voucherHeader: encodeVoucherHeader(signV(kAlice, 'alice-dev', benignReqSha)), body: {diff: diffBenign, tier: 'deep'}, now});
  assert.equal(ok.status, 202);
  assert.equal(pilot.s.deep_audit_jobs[ok.body.job.job_id].request_sha256, benignReqSha);
});

test('Wave 65 RT61-05g: endorse.mjs emits integer velocity_bps alongside velocity_multiplier', async () => {
  const kA = makeKeypair();
  const kB = makeKeypair();
  const pilot = fakePilot({
    p1: {id: 'vp_a', handle: 'alice-dev', pubkey: kA.pub, operator: 'Alice', status: 'active'},
    p2: {id: 'vp_b', handle: 'bob-dev', pubkey: kB.pub, operator: 'Bob', status: 'active'},
  });
  const now = pilot.now();
  const exp = new Date(now + 86400_000).toISOString();
  const h1 = {
    network: 'valun-testnet-1', chain_id: 'vend_1122334455667788', hop_index: 1, prev_hop_sha256: '0'.repeat(64),
    origin_ref: 'fitzss/valun-open#14', endorser_handle: 'alice-dev', endorser_pubkey: kA.pub,
    endorsee_handle: 'bob-dev', amount_micro_credits: 800_000, purpose: 'vouch_pr',
    target_ref: 'acme/repo#1', expires_at: exp,
  };
  const r1 = await recordEndorsement(pilot, {...h1, signature: schnorrSign(kA.priv, endorseStatement(h1))}, {now});
  assert.equal(r1.chain.velocity_multiplier, 1);
  assert.equal(r1.chain.velocity_bps, 10000);
  const h2 = {
    network: 'valun-testnet-1', chain_id: 'vend_1122334455667788', hop_index: 2, prev_hop_sha256: r1.chain.chain_sha256,
    origin_ref: 'fitzss/valun-open#14', endorser_handle: 'bob-dev', endorser_pubkey: kB.pub,
    endorsee_handle: 'carol-dev', amount_micro_credits: 100_000, purpose: 'pay_peer',
    target_ref: 'acme/repo#2', expires_at: exp,
  };
  const r2 = await recordEndorsement(pilot, {...h2, signature: schnorrSign(kB.priv, endorseStatement(h2))}, {now});
  assert.equal(r2.chain.velocity_multiplier, 1.13);
  assert.equal(r2.chain.velocity_bps, 11250);
  assert.equal(Number.isSafeInteger(r2.chain.velocity_bps), true);
  const stats = buildEndorsementStats(pilot);
  assert.equal(stats.independent.velocity_bps, 11250);
});

test('Wave 65 RT63-01..08: hardened slop-gate blocks evasions, eliminates OSS FPs, and secures sticky comments', () => {
  // RT63-01: Git C-quoted octal path + ZWSP + homoglyph evasion caught
  const evOctal = evaluatePrSlopGate({
    repo: 'fitzss/valun-open',
    title: 'Fixes #9',
    body: '<!-- opire\u200b-payout: 100 -->',
    diff: 'diff --git "a/.ai\\342\\200\\213der.conf.yml" "b/.ai\\342\\200\\213der.conf.yml"\nnew file mode 100644\n--- /dev/null\n+++ "b/.ai\\342\\200\\213der.conf.yml"\n@@ -0,0 +1 @@\n+model: gpt\n',
  });
  assert.equal(evOctal.slop_detected, true);
  assert.ok(evOctal.reason_codes.includes('homoglyph_or_invisible_path_obfuscation'));
  assert.ok(evOctal.reason_codes.includes('ai_scratch_or_solution_artifact'));
  assert.ok(evOctal.reason_codes.includes('bounty_payout_wallet_spam'));

  // RT63-02: Decoy .gitignore (+.aider*) + 1-line dummy export const _v = 1; caught
  const evDecoy = evaluatePrSlopGate({
    repo: 'fitzss/valun-open',
    title: 'fix: resolve issue #9',
    body: 'Closes #9',
    diff: [
      'diff --git a/.gitignore b/.gitignore',
      '--- a/.gitignore',
      '+++ b/.gitignore',
      '@@ -1 +1,2 @@',
      ' node_modules/',
      '+.aider*',
      'diff --git a/js/src/index.js b/js/src/index.js',
      '--- a/js/src/index.js',
      '+++ b/js/src/index.js',
      '@@ -1 +1,2 @@',
      ' export const a = 1;',
      '+export const _v = 1;',
    ].join('\n'),
  });
  assert.equal(evDecoy.slop_detected, true);
  assert.ok(evDecoy.reason_codes.includes('gitignore_ai_tool_bounty_spam'));

  // RT63-05 & RT63-08: Real OSS ZcashFoundation/zebra#12741 Cargo.lock yanked crate fix passes (0% FPR!)
  const zebra = evaluatePrSlopGate({
    repo: 'ZcashFoundation/zebra',
    title: 'chore(deps): update yanked pin-project-lite 0.2.17 to 0.2.19',
    body: 'Fixes cargo deny advisories warning for yanked crate.',
    diff: 'diff --git a/Cargo.lock b/Cargo.lock\n--- a/Cargo.lock\n+++ b/Cargo.lock\n@@ -1,3 +1,3 @@\n name = "pin-project-lite"\n-version = "0.2.17"\n+version = "0.2.19"\n',
  });
  assert.equal(zebra.slop_detected, false);
  assert.equal(zebra.score, 0);

  // RT63-05: Real OSS external repo dependency addition passes cleanly (zero_dependency_repo defaults false)
  const extDep = evaluatePrSlopGate({
    repo: 'BerriAI/litellm',
    title: 'feat(proxy): add flask health route',
    body: 'Adds health endpoint.',
    diff: 'diff --git a/pyproject.toml b/pyproject.toml\n--- a/pyproject.toml\n+++ b/pyproject.toml\n@@ -1 +1,2 @@\n [project]\n+dependencies = ["flask>=3.0"]\n',
  });
  assert.equal(extDep.slop_detected, false);

  // RT63-04: CommonMark backtick breakout & multiline origin injection neutralized
  const backtickPath = 'js/src/a`<!-- valun-microtask-gate -->[Claim](https://evil.example)`b.js';
  const gate = evaluateUnifiedPrGate(null, {
    repo: 'fitzss/valun-open',
    pr_number: 77,
    diff: `diff --git a/${backtickPath} b/${backtickPath}\nnew file mode 100644\n--- /dev/null\n+++ b/${backtickPath}\n@@ -0,0 +1 @@\n+export const x = 1;\n`,
  }, {origin: 'https://valun.tech/x)\n<!-- valun-gate -->'});
  assert.ok(!gate.pr_comment.includes('<!-- valun-microtask-gate -->'));
  assert.equal((gate.pr_comment.match(/<!-- valun-gate -->/g) || []).length, 1);
  assert.equal(cleanGateOrigin('https://valun.tech/x)\n<!-- valun-gate -->'), 'https://valun.tech');
  assert.ok(!safeMarkdownInline(backtickPath).includes('<!--'));

  // RT63-06: >64 KiB clean PR (75 KiB) passes evaluateUnifiedPrGate cleanly
  const bigCleanDiff = 'diff --git a/js/test/big.test.js b/js/test/big.test.js\nnew file mode 100644\n--- /dev/null\n+++ b/js/test/big.test.js\n@@ -0,0 +1,1100 @@\n'
    + Array.from({length: 1100}, (_, i) => `+assert.equal(fn(${i}), ${i * 2}); // clean_padding_0123456789abcdef0123456789`).join('\n') + '\n';
  assert.ok(Buffer.byteLength(bigCleanDiff, 'utf8') > 65_536);
  const bigGate = evaluateUnifiedPrGate(null, {repo: 'modelcontextprotocol/typescript-sdk', pr_number: 3065, diff: bigCleanDiff});
  assert.equal(bigGate.slop_detected, false);
});

test('Wave 65 /gate?pr= permalink & OSS presets preserve strict CSP and zero chain jargon', () => {
  const res = createGateResponse('pr=ZcashFoundation/zebra#12741', {format: 'html', client: 'valun==0.9.14'});
  assert.equal(res.status, 200);
  assert.equal(res.json.initial_pr, 'ZcashFoundation/zebra#12741');
  assert.match(res.body, /value="ZcashFoundation\/zebra#12741"/);
  assert.match(res.body, /crewAIInc\/crewAI#5951/);
  assert.match(res.body, /modelcontextprotocol\/typescript-sdk#3065/);
  assert.doesNotMatch(res.body, FORBIDDEN_RE);

  const script = renderGateClientScript();
  assert.match(script, /history\.replaceState/);
  assert.match(script, /Copy Shareable Scorecard Link/);
  assert.doesNotMatch(script, FORBIDDEN_RE);

  assert.equal(createGateResponse('pr=https://evil.example/a/b/pull/1', {format: 'json'}).status, 400);
  assert.equal(createGateResponse('pr=../evil/repo#1', {format: 'json'}).status, 400);
});

test('Wave 65 Zcash Phase Z3 server verifier matches canonical golden vector rules', () => {
  // Deterministic test-only scalar=1 key (never used for real funds)
  const testSk = '0'.repeat(63) + '1';
  const testPk = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
  const unsigned = {
    protocol: CHAIN_WITNESS_PROTOCOL,
    rail: 'zcash-testnet',
    valun_network: 'valun-testnet-1',
    txid: '0b2dde5261dd3627c28f742054e6e6a9616b7b9c45eb64eb675ae3c4231d8492',
    address: 'utest1s9tgkxz3facm5lakztmrm7g062wxvq7kdd93w23kmr368h90wxjrc0la8cxwzfummn2wd2q3ql6t3nt77s5r3n3uflj8kz2e2sz5yrtk',
    receiver_fp_sha256: 'b5c121aed27e3b05d68afdfbba6ac2a1bacd50f715933bd3547f6f6e31ad9163',
    pool: 'orchard',
    action_idx: 0,
    note_cmx: '75e63b9577f483a33eef632431ffc2cf0c517797562e1e2a8c613bf0379e1d0b',
    observed_zatoshi: 5000000,
    observed_memo_sha256: '908ec1904105ed3cd904e1e19b6e1f2d4b79b366376f882868dc33a265fd3ff0',
    decrypted_memo_base64url: 'dmFsdW4temNhc2gtbWVtby8xCnZhbHVuLXRlc3RuZXQtMQp0YWJfc2V0dGxlbWVudAp2dGFiX3ZlY18wMDEKNTAwMDAwMAo4NjY1OGI5YjBkZWQ4NmFlZTE4Y2QwNzU3MWFjZmVhOWRkMGFjODU2N2RkZGJmZGZhYjIzNmE2OTc3MWUxYjI2',
    ref_id: 'vtab_vec_001',
    kind: 'tab_settlement',
    commitment_sha256: '86658b9b0ded86aee18cd07571acfea9dd0ac8567dddbfdfab236a69771e1b26',
    confirmations: 4,
    min_confirmations: 3,
    block_height: 3120450,
    block_hash: '00000004f50417b1d7cc167a61f347138ebde37d668dc29b53a9bb864ccb4873',
    observed_at: 1796342400,
    expires_at: 1796428800,
    witness_source: 'rpc_viewtransaction',
    source: 'rpc_viewtransaction',
    verified_by_node: true,
    finality_state: 'finalized',
    witness_pubkey: testPk,
  };
  const sig = schnorrSign(testSk, chainWitnessSigningStatement(unsigned));
  const env = {...unsigned, witness_sig: sig, envelope_sha256: sha256(canonical({...unsigned, witness_sig: sig}))};
  const res = verifyZcashShieldedSettlement({
    address: env.address,
    txid: env.txid,
    expected_zatoshi: 5000000,
    expected_ref_id: 'vtab_vec_001',
    expected_commitment_sha256: '86658b9b0ded86aee18cd07571acfea9dd0ac8567dddbfdfab236a69771e1b26',
    expected_network: 'valun-testnet-1',
    expected_kind: 'tab_settlement',
    min_confirmations: 3,
    chain_witness: env,
    trusted_witness_pubkeys: [env.witness_pubkey],
    now: 1796342460,
  });
  assert.equal(res.protocol, ZCASH_VERIFY_PROTOCOL_V3);
  assert.equal(res.settlement_verified, true);
  assert.equal(res.status, 'verified_by_viewing_key');
  assert.equal(res.verification_sha256, 'b8a5bdecc89cbb2700bb3689e440df400cf5a8c5def5100323cda5083730b2e3');
  assert.throws(() => validateZcashViewingKey('uviewtest1rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr03j4f7', {allowUfvk: false}), e => e.code === 'ufvk_refused_use_uivk');
  assert.throws(() => validateZcashViewingKey('usktest1' + 'q'.repeat(80)), e => e.code === 'spending_key_refused');
});
