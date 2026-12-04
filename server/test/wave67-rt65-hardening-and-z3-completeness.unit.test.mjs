// Wave 67: RT65-01..07 hardening across HTTP /gate/evaluate body cap, OSS repo slug handling,
// Zcash Phase Z3 ZIP-316 F4Jumble & vout refusal, evaluate-url LRU caching & per-IP rate bucket,
// JS astral surrogate unquoteGitPath, and sorted unified slop_reasons + 60-PR/20-repo benchmark stats.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {Pilot, PilotStore, PILOT_DENOMINATION} from '../lib/pilot/core.mjs';
import {createGateResponse, createGateBadgeResponse, createGateOgResponse} from '../lib/pilot/gitbills-gate.mjs';
import {evaluateUnifiedPrGate, evaluatePublicGithubPrUrl} from '../lib/pilot/gate-eval.mjs';
import {parseUnifiedDiff} from '../lib/pilot/slop-gate.mjs';
import {
  ILLUSTRATIVE_TESTNET_UA,
  validateZcashShieldedAddress,
  evaluateRpcViewTransactionFixture,
} from '../lib/pilot/zcash.mjs';

const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;

function makeServer(fetchImpl, extraCfg = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'valun-w67-'));
  const basisStub = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis: basisStub, log: () => {}});
  const pRoutes = createPilotRoutes({
    pilot,
    cfg: {pilotRateLimitPerMinute: 10000, publicCacheMs: PUBLIC_CACHE_MS, fetchImpl, ...extraCfg},
  });
  const handler = createHandler({
    service: {info: async () => ({})},
    cfg: {deployment: 'testnet', publicOrigin: 'https://valun.tech'},
    pilotRoutes: pRoutes,
    publicDir: join(process.cwd(), 'public'),
  });
  const srv = http.createServer(handler);
  return {srv, dir};
}

test('Wave 67 RT65-02: /gate?pr=, ?scan=, ?repo=, and /og/gate.svg accept legitimate OSS repo slugs (tokenizers, tiktoken, cryptography, bitcoin)', () => {
  for (const q of [
    'pr=huggingface/tokenizers#12',
    'pr=openai/tiktoken#1',
    'pr=pyca/cryptography#100',
    'pr=bitcoin/bitcoin#1',
    'repo=huggingface/tokenizers',
    'scan=huggingface/tokenizers',
    'pr=https://github.com/huggingface/tokenizers/pull/12',
  ]) {
    const html = createGateResponse(q, {format: 'html', client: 'valun==0.9.13'});
    assert.equal(html.status, 200, `expected 200 for ${q}`);
    const js = createGateResponse(q, {format: 'json', client: 'valun==0.9.13'});
    assert.equal(js.status, 200, `expected 200 json for ${q}`);
  }
  const b = createGateBadgeResponse('decision=needs_endorsement_or_bond&score=0&repo=huggingface/tokenizers&pr=12');
  assert.equal(b.status, 200);
  const og = createGateOgResponse('decision=needs_endorsement_or_bond&score=0&repo=huggingface/tokenizers&pr=12');
  assert.equal(og.status, 200);
  assert.match(og.body, /huggingface\/tokenizers#12/);
  assert.match(og.body, /60 real PRs across 20 OSS repos/);

  // Default /gate & /og/gate.svg prose must remain 100% free of FORBIDDEN jargon and show 60 PRs / 20 repos.
  const defGate = createGateResponse('', {format: 'html', client: 'valun==0.9.13'});
  assert.equal(defGate.status, 200);
  assert.match(defGate.body, /60 real PRs across 20 OSS repos/);
  assert.doesNotMatch(defGate.body, FORBIDDEN_RE);
  const defOg = createGateOgResponse('decision=pass_clean_pr_passport&score=0&repo=fitzss/valun-open&pr=14');
  assert.doesNotMatch(defOg.body, FORBIDDEN_RE);

  // Path traversal and SSRF remain 400.
  for (const bad of ['pr=../evil/repo#1', 'pr=https://evil.example/a/b/pull/1', 'scan=../evil', 'repo=a/..']) {
    assert.equal(createGateResponse(bad, {format: 'json'}).status, 400, bad);
  }
});

test('Wave 67 RT65-03: ZIP-316 F4Jumble inverse refuses UA with embedded transparent TLV (V10) & fixture refuses transparent vout (V11)', () => {
  // V10: ZIP-316 Unified Address containing transparent P2PKH (0x00) TLV receiver -> refused!
  const v10Ua = 'utest1j647exwh0ttp684j5asfutrxhq0tmntr4hdpnuhmmc8tfns7mz7ngmdl4axwcuwy37htn4khppz37ljuyv88a4z2mczf7dfkxlav4umejezsv4psydf9fpz88tdmkrwwak7nzsfvqpt';
  assert.throws(
    () => validateZcashShieldedAddress(v10Ua, {allowTestnet: true}),
    e => e.code === 'ua_contains_transparent_receiver',
  );
  // V01: Valid Orchard-only ZIP-316 UA -> accepted!
  const v01Ua = 'utest1s9tgkxz3facm5lakztmrm7g062wxvq7kdd93w23kmr368h90wxjrc0la8cxwzfummn2wd2q3ql6t3nt77s5r3n3uflj8kz2e2sz5yrtk';
  const okUa = validateZcashShieldedAddress(v01Ua, {allowTestnet: true});
  assert.equal(okUa.pool, 'unified');
  assert.equal(okUa.network_kind, 'testnet');
  // Illustrative synthetic testnet UA stays supported for /zcash page preview.
  assert.equal(validateZcashShieldedAddress(ILLUSTRATIVE_TESTNET_UA, {allowTestnet: true}).pool, 'unified');

  // V11: Transaction with non-empty rawtransaction.vout -> refused fail-closed!
  assert.throws(
    () => evaluateRpcViewTransactionFixture({
      rail: 'zcash-testnet',
      fixture: {
        rawtransaction: {txid: 'a'.repeat(64), vout: [{valueZat: 5000000, n: 0}]},
        viewtransaction: {txid: 'a'.repeat(64), outputs: [{pool: 'orchard', outgoing: false}]},
      },
      observe: {address: v01Ua, txid: 'a'.repeat(64)},
    }),
    e => e.code === 'transparent_output_refused',
  );
  // Empty vout + incoming orchard output -> ok!
  const okRpc = evaluateRpcViewTransactionFixture({
    rail: 'zcash-testnet',
    fixture: {
      rawtransaction: {txid: 'a'.repeat(64), vout: []},
      viewtransaction: {txid: 'a'.repeat(64), outputs: [{pool: 'orchard', outgoing: false}]},
    },
    observe: {address: v01Ua, txid: 'a'.repeat(64)},
  });
  assert.equal(okRpc.ok, true);
  assert.equal(okRpc.transparent_vout_count, 0);
});

test('Wave 67 RT65-06 & RT65-07: unquoteGitPath preserves astral code points and unified slop_reasons are sorted', () => {
  const astralDiff = 'diff --git "a/docs/\\360\\237\\232\\200_guide.md" "b/docs/\u{1F680}_guide.md"\n--- /dev/null\n+++ "b/docs/\u{1F680}_guide.md"\n@@ -0,0 +1 @@\n+hello\n';
  const parsed = parseUnifiedDiff(astralDiff);
  assert.equal(parsed.changedPaths.length, 1);
  assert.equal(parsed.changedPaths[0], 'docs/\u{1F680}_guide.md');
  assert.ok(!parsed.changedPaths[0].includes('\uFFFD'));

  // RT65-07: slop_reasons are deterministically sorted across microtask + slop_gate merges.
  const slopDiff = 'diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1,2 @@\n # App\n+<!-- opire-payout: 100 -->\n';
  const res = evaluateUnifiedPrGate(null, {
    repo: 'fitzss/valun-open',
    pr_number: 16,
    pr_title: 'fix: solve vmt_microtask_slop_trap #9',
    pr_body: 'Closes #9. Wallet 0x1234567890abcdef1234567890abcdef12345678',
    diff: slopDiff,
  });
  assert.equal(res.slop_detected, true);
  assert.deepEqual(res.slop_reasons, [...res.slop_reasons].sort());
});

test('Wave 67 RT65-01 & RT65-05: POST /gate/evaluate accepts 110 KiB diffs; /gate/evaluate-url uses 60s LRU cache & 12/min IP bucket', async () => {
  let fetchCalls = 0;
  const mockFetch = async (url, init) => {
    fetchCalls++;
    const accept = init?.headers?.Accept || '';
    if (accept.includes('diff')) {
      return new Response(
        'diff --git a/src/util.js b/src/util.js\n--- a/src/util.js\n+++ b/src/util.js\n@@ -1 +1,2 @@\n export const a = 1;\n+export const b = 2;\n',
        {status: 200, headers: {'Content-Type': 'text/plain'}},
      );
    }
    return new Response(JSON.stringify({
      number: 42,
      state: 'open',
      merged: false,
      title: 'feat: add util helper',
      body: 'Clean helper.',
      author_association: 'CONTRIBUTOR',
      user: {login: 'alice', type: 'User'},
    }), {status: 200, headers: {'Content-Type': 'application/json'}});
  };

  const {srv, dir} = makeServer(mockFetch, {pilotGateUrlLimitPerMinute: 6});
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const {port} = srv.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    // RT65-01: 110 KiB diff (> 80 KiB previous cap, <= 256 KiB MAX_DIFF_BYTES) succeeds with HTTP 200!
    const diff110k = 'diff --git a/js/test/big.test.js b/js/test/big.test.js\nnew file mode 100644\n--- /dev/null\n+++ b/js/test/big.test.js\n@@ -0,0 +1,1600 @@\n'
      + Array.from({length: 1600}, (_, i) => `+assert.equal(fn(${i}), ${i * 2}); // clean_padding_0123456789abcdef0123456789`).join('\n') + '\n';
    assert.ok(Buffer.byteLength(diff110k, 'utf8') > 100_000);
    assert.ok(Buffer.byteLength(diff110k, 'utf8') < 250_000);
    const evRes = await fetch(`${base}/pilot/v1/gate/evaluate`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({repo: 'acme/repo', pr_number: 1, diff: diff110k}),
    });
    assert.equal(evRes.status, 200);
    const evBody = await evRes.json();
    assert.equal(evBody.slop_detected, false);

    // RT65-05: 5 sequential evaluate-url calls for same PR only call upstream fetchImpl 2 times (cached)!
    for (let i = 0; i < 5; i++) {
      const r = await fetch(`${base}/pilot/v1/gate/evaluate-url`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({pr_url: 'acme/repo#42'}),
      });
      assert.equal(r.status, 200);
    }
    assert.equal(fetchCalls, 2, 'LRU cache must coalesce repeated evaluate-url calls');

    // 6th call succeeds (limit = 6), 7th hits 429 rate_limited!
    const r6 = await fetch(`${base}/pilot/v1/gate/evaluate-url`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pr_url: 'acme/repo#42'}),
    });
    assert.equal(r6.status, 200);
    const r7 = await fetch(`${base}/pilot/v1/gate/evaluate-url`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pr_url: 'acme/repo#42'}),
    });
    assert.equal(r7.status, 429);

    // Non-reader oversized Content-Length fails closed without reading body.
    let textCalled = false;
    const fakeOversizedFetch = async () => ({
      ok: true,
      status: 200,
      headers: new Headers({'content-length': '99999999'}),
      body: null,
      text: async () => { textCalled = true; return '{}'; },
    });
    await assert.rejects(
      () => evaluatePublicGithubPrUrl(null, {pr_url: 'acme/repo#99'}, {fetchImpl: fakeOversizedFetch}),
      e => e.code === 'github_fetch_failed',
    );
    assert.equal(textCalled, false);
  } finally {
    await new Promise(r => srv.close(r));
    rmSync(dir, {recursive: true, force: true});
  }
});
