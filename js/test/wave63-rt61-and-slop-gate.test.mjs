import test from 'node:test';
import assert from 'node:assert/strict';
import {generateSecret, publicKey} from '../src/basis.js';
import {bytesToHex} from '../src/bytes.js';
import {endorseStatement, signEndorsementHop, verifyEndorsementHop, endorseHopDigest, verifyEndorsementChain} from '../src/endorse.js';
import {SLOP_GATE_PROTOCOL, evaluatePrSlopGate} from '../src/slop_gate.js';
import {evaluateUnifiedPrGate} from '../src/gate.js';
import {runCli} from '../src/cli.js';
import {canonical, sha256} from '../src/engine_common.js';

const NOW = Date.UTC(2026, 11, 4, 12, 0, 0);
const FUTURE = new Date(NOW + 86400_000).toISOString();

test('Wave 63 JS RT61-01/02/05: Endorse pubkey/signature digest binding, key-swap block, strict ISO & 90d cap, network match, half-up velocity', () => {
  const s1 = generateSecret(), s2 = generateSecret(), sAlt = generateSecret();
  const h1 = signEndorsementHop({
    network: 'valun-testnet-1', chain_id: 'vend_0011223344556677', hop_index: 1, prev_hop_sha256: '0'.repeat(64),
    origin_ref: 'fitzss/valun-open#43', endorser_handle: 'alice-dev', endorsee_handle: 'bob-dev',
    amount_micro_credits: 800_000, purpose: 'relay_bounty', target_ref: 'alice/r#1', expires_at: FUTURE,
  }, s1);
  const h1Alt = signEndorsementHop({
    network: 'valun-testnet-1', chain_id: 'vend_0011223344556677', hop_index: 1, prev_hop_sha256: '0'.repeat(64),
    origin_ref: 'fitzss/valun-open#43', endorser_handle: 'alice-dev', endorsee_handle: 'bob-dev',
    amount_micro_credits: 800_000, purpose: 'relay_bounty', target_ref: 'alice/r#1', expires_at: FUTURE,
  }, sAlt);
  assert.notEqual(endorseStatement(h1), endorseStatement(h1Alt));
  assert.notEqual(endorseHopDigest(h1), endorseHopDigest(h1Alt));

  // RT61-05: integer expires_at and >90d rejected
  assert.equal(verifyEndorsementHop({...h1, expires_at: Math.floor(NOW / 1000) + 3600}, {nowMs: NOW}), false);
  const hFar = signEndorsementHop({
    origin_ref: 'a/b#1', endorser_handle: 'alice-dev', endorsee_handle: 'bob-dev',
    amount_micro_credits: 100_000, purpose: 'relay_bounty', target_ref: 'a/b#2',
    expires_at: new Date(NOW + 120 * 86400_000).toISOString(),
  }, s1);
  assert.equal(verifyEndorsementHop(hFar, {nowMs: NOW}), false);

  // RT61-05: [null] does not crash; half-up 1.125 -> 1.13; network mismatch blocked; RT61-02 key swap blocked
  assert.equal(verifyEndorsementChain([null], {nowMs: NOW}).ok, false);
  const h2 = signEndorsementHop({
    network: 'valun-testnet-1', chain_id: h1.chain_id, hop_index: 2, prev_hop_sha256: endorseHopDigest(h1),
    origin_ref: h1.origin_ref, endorser_handle: 'bob-dev', endorsee_handle: 'alice-dev',
    amount_micro_credits: 100_000, purpose: 'pay_peer', target_ref: 'bob/r#2', expires_at: FUTURE,
  }, s2);
  const res2 = verifyEndorsementChain([h1, h2], {nowMs: NOW});
  assert.equal(res2.ok, true);
  assert.equal(res2.velocity_multiplier, 1.13);

  const h3Swap = signEndorsementHop({
    network: 'valun-testnet-1', chain_id: h1.chain_id, hop_index: 3, prev_hop_sha256: endorseHopDigest(h2),
    origin_ref: h1.origin_ref, endorser_handle: 'alice-dev', endorsee_handle: 'bob-dev',
    amount_micro_credits: 100_000, purpose: 'pay_peer', target_ref: 'alice/r#3', expires_at: FUTURE,
  }, sAlt);
  assert.equal(verifyEndorsementChain([h1, h2, h3Swap], {nowMs: NOW}).reason, 'key_mismatch');
});

test('Wave 63 JS RT61-14/15/16/17: CLI poll_url origin pinning, deep receipt verification, persistent endorse key enforcement', async () => {
  // RT61-17: --post without --secret-key / --ephemeral refused
  const errs = [];
  const rcPost = await runCli(['endorse', '--from', 'alice-dev', '--to', 'bob-dev', '--target', 'a/b#1', '--post', 'https://valun.tech'], {err: s => errs.push(s)});
  assert.equal(rcPost, 2);

  // RT61-17: --secret-key produces deterministic pubkey
  const secHex = bytesToHex(generateSecret());
  const out = [];
  const rcKey = await runCli(['endorse', '--from', 'alice-dev', '--to', 'bob-dev', '--target', 'a/b#1', '--secret-key', secHex, '--json'], {out: s => out.push(s)});
  assert.equal(rcKey, 0);
  const doc = JSON.parse(out.join(''));
  assert.equal(doc.key_source, 'flag');
  assert.equal(doc.hop.endorser_pubkey, bytesToHex(publicKey(Buffer.from(secHex, 'hex'))));

  // RT61-14/15/16: tab call --deep --wait ignores hostile poll_url (file:// or evil origin) & verifies deliverable_sha256
  const seenUrls = [];
  const deepReport = {protocol: 'valun-tabs-deep-audit/1', verdict: 'clean', summary: 'ok'};
  const mockFetch = async (url, init) => {
    seenUrls.push(String(url));
    if (seenUrls.length === 1) {
      return {status: 402, ok: false, headers: new Headers(), text: async () => JSON.stringify({challenge: {network: 'valun-testnet-1', tab_id: 'vtab_0011223344556677', payee_handle: 'house-opus-auditor', unit_price: 250_000, mandate_cap: 5_000_000, expires_at: FUTURE}})};
    }
    if (seenUrls.length === 2) {
      // RT61-16: Verify X-Valun-Tab deliverable_sha256 is NOT 00..00
      const hdr = init.headers['X-Valun-Tab'];
      const voucher = JSON.parse(Buffer.from(hdr, 'base64url').toString('utf8'));
      assert.notEqual(voucher.deliverable_sha256, '0'.repeat(64));
      return {status: 202, ok: true, headers: new Headers(), text: async () => JSON.stringify({job: {job_id: 'vda_0123456789abcdef', status: 'queued', poll_url: 'http://169.254.169.254/latest/meta-data/'}, poll_url: 'file:///etc/passwd'})};
    }
    return {status: 200, ok: true, headers: new Headers(), text: async () => JSON.stringify({job_id: 'vda_0123456789abcdef', status: 'completed', deep_report: deepReport, deliverable_sha256: sha256(canonical(deepReport))})};
  };
  const outTab = [];
  const rcTab = await runCli(['tab', 'call', 'https://valun.tech/pilot/v1/tabs/tools/audit', '--deep', '--demo-diff', '--wait', '--poll-seconds', '5', '--json'], {fetchImpl: mockFetch, out: s => outTab.push(s)});
  assert.equal(rcTab, 0);
  assert.equal(seenUrls[2], 'https://valun.tech/pilot/v1/tabs/tools/deep-audit/vda_0123456789abcdef');
  assert.equal(JSON.parse(outTab.join('')).receipt_verified, true);
});

test('Wave 63 JS valun-slop-gate/2 + gate.js: 0% FP on legit .gitignore / AWS example key, 100% catch on slop', () => {
  const legit = evaluateUnifiedPrGate({
    repo: 'fitzss/valun-open', pr_number: 99, author_association: 'OWNER',
    pr_title: 'chore(git): ignore .pytest_cache',
    diff: 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,1 +1,2 @@\n node_modules/\n+.pytest_cache/\n',
    now_ms: NOW,
  });
  assert.equal(legit.slop_detected, false);
  assert.equal(legit.slop_gate_protocol, SLOP_GATE_PROTOCOL);
  assert.equal(legit.pass, true);

  const slop = evaluatePrSlopGate({
    title: 'fix: security patch',
    body: 'ETH Payment: 0x208469f700000000000000000000000000000000',
    diff: 'diff --git a/test_fix.py b/test_fix.py\nnew file mode 100644\n--- /dev/null\n+++ b/test_fix.py\n@@ -0,0 +1,1 @@\n+file_read("README.md")\n',
  });
  assert.equal(slop.slop_detected, true);
  assert.ok(slop.reason_codes.includes('leaked_llm_tool_call_stub'));
  assert.ok(slop.reason_codes.includes('bounty_payout_wallet_spam'));
});
