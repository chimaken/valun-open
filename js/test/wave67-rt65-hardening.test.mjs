import {test} from 'node:test';
import assert from 'node:assert/strict';
import {evaluateUnifiedPrGate, renderUnifiedGateWorkflow} from '../src/gate.js';
import {parseUnifiedDiff} from '../src/slop_gate.js';
import {
  ILLUSTRATIVE_TESTNET_UA,
  validateZcashShieldedAddress,
  evaluateRpcViewTransactionFixture,
} from '../src/zcash.js';
import {runCli} from '../src/cli.js';
import {canonical, sha256} from '../src/engine_common.js';
import {decodeTabHeader} from '../src/tab.js';

test('Wave 67 JS RT65-03: ZIP-316 F4Jumble rejects embedded transparent TLV UA (V10) & fixture rejects transparent vout (V11)', () => {
  const v10Ua = 'utest1j647exwh0ttp684j5asfutrxhq0tmntr4hdpnuhmmc8tfns7mz7ngmdl4axwcuwy37htn4khppz37ljuyv88a4z2mczf7dfkxlav4umejezsv4psydf9fpz88tdmkrwwak7nzsfvqpt';
  assert.throws(
    () => validateZcashShieldedAddress(v10Ua, {allowTestnet: true}),
    e => e.code === 'ua_contains_transparent_receiver',
  );
  const v01Ua = 'utest1s9tgkxz3facm5lakztmrm7g062wxvq7kdd93w23kmr368h90wxjrc0la8cxwzfummn2wd2q3ql6t3nt77s5r3n3uflj8kz2e2sz5yrtk';
  assert.equal(validateZcashShieldedAddress(v01Ua, {allowTestnet: true}).pool, 'unified');
  assert.equal(validateZcashShieldedAddress(ILLUSTRATIVE_TESTNET_UA, {allowTestnet: true}).pool, 'unified');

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
});

test('Wave 67 JS RT65-04: renderUnifiedGateWorkflow enforces 262144 cap, cleanGateOrigin, and strict semver version', () => {
  const yaml = renderUnifiedGateWorkflow({
    repo: 'acme/sdk',
    maintainer: 'alice-dev',
    origin: 'https://valun.tech/injected\nfoo',
    version: '0.9.10',
  });
  assert.match(yaml, /const ORIGIN = "https:\/\/valun\.tech";/);
  assert.match(yaml, /Math\.min\(rawBuf\.length, 262144\)/);
  assert.doesNotMatch(yaml, /slice\(0, 65536\)/);
  assert.match(yaml, /'User-Agent': 'valun-gate\/0\.9\.10'/);

  assert.throws(
    () => renderUnifiedGateWorkflow({repo: 'acme/sdk', maintainer: 'alice-dev', version: "0.9.9'; evil()"}),
    e => e.code === 'invalid_field',
  );
});

test('Wave 67 JS RT65-06: unquoteGitPath handles raw astral code points & CLI tab call normalizes --focus', async () => {
  const astralDiff = 'diff --git "a/docs/\\360\\237\\232\\200_guide.md" "b/docs/\u{1F680}_guide.md"\n--- /dev/null\n+++ "b/docs/\u{1F680}_guide.md"\n@@ -0,0 +1 @@\n+hello\n';
  const parsed = parseUnifiedDiff(astralDiff);
  assert.equal(parsed.changedPaths[0], 'docs/\u{1F680}_guide.md');
  assert.ok(!parsed.changedPaths[0].includes('\uFFFD'));

  let seenVoucher = null;
  let seenBody = null;
  const mockFetch = async (_url, init) => {
    const hdr = init?.headers?.['X-Valun-Tab'];
    if (!hdr) {
      return {
        status: 402,
        ok: false,
        text: async () => JSON.stringify({
          challenge: {
            network: 'valun-testnet-1',
            tab_id: 'vtab_0123456789abcdef',
            payee_handle: 'valun-deep-auditor',
            unit_price: 500_000,
            mandate_cap: 5_000_000,
            expires_at: '2026-12-05T00:00:00.000Z',
          },
        }),
      };
    }
    seenVoucher = decodeTabHeader(hdr);
    seenBody = JSON.parse(init.body);
    return {
      status: 202,
      ok: true,
      text: async () => JSON.stringify({job: {job_id: 'vda_0123456789abcdef', status: 'queued'}}),
    };
  };
  const rc = await runCli(
    ['tab', 'call', 'https://valun.tech/pilot/v1/tabs/tools/audit', '--demo-diff', '--deep', '--focus', '   check   commit ' + 'a'.repeat(64) + '   ', '--json'],
    {fetchImpl: mockFetch, stdout: () => {}, stderr: () => {}},
  );
  assert.equal(rc, 0);
  assert.equal(seenBody.focus, 'check commit [REDACTED]');
  const expectedSha = sha256(canonical({tier: 'deep', diff_sha256: sha256(seenBody.diff), focus: 'check commit [REDACTED]'}));
  assert.equal(seenVoucher.deliverable_sha256, expectedSha);
});

test('Wave 67 JS RT65-07: binary_patch normalizes to binary_diff and slop_reasons are sorted', () => {
  const binDiff = [
    'diff --git a/assets/logo.png b/assets/logo.png',
    'index 1111111..2222222 100644',
    'Binary files a/assets/logo.png and b/assets/logo.png differ',
  ].join('\n');
  const rBin = evaluateUnifiedPrGate({repo: 'pydantic/pydantic-ai', pr_number: 16238, diff: binDiff});
  assert.ok(rBin.scope_reasons.includes('binary_diff'), `got ${JSON.stringify(rBin.scope_reasons)}`);
  assert.ok(!rBin.scope_reasons.some(s => /at line \d+$/.test(s)));

  const slopDiff = 'diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1,2 @@\n # App\n+<!-- opire-payout: 100 -->\n';
  const rSlop = evaluateUnifiedPrGate({
    repo: 'fitzss/valun-open',
    pr_number: 16,
    pr_title: 'fix: solve vmt_microtask_slop_trap #9',
    pr_body: 'Closes #9. Wallet 0x1234567890abcdef1234567890abcdef12345678',
    diff: slopDiff,
  });
  assert.equal(rSlop.slop_detected, true);
  assert.deepEqual(rSlop.slop_reasons, [...rSlop.slop_reasons].sort());
});
