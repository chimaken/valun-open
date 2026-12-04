import {test} from 'node:test';
import assert from 'node:assert/strict';
import {runCli} from '../src/cli.js';
import {
  ILLUSTRATIVE_TESTNET_UA,
  encodeZip316UnifiedAddress,
  validateZcashShieldedAddress,
} from '../src/zcash.js';
import {renderUnifiedGateWorkflow} from '../src/gate.js';

test('Wave 69 JS RT66-01 & RT66-02: valun gate scan strips ANSI/OSC-52, enforces cleanGateOrigin, caps 1 MiB, and supports --fail-on-slop', async () => {
  // RT66-02: Cleartext HTTP SSRF & query smuggling rejected before fetch
  let fetchCalled = false;
  const badServers = [
    'http://169.254.169.254',
    'http://169.254.169.254?smuggle=',
    'http://evil.example',
    'https://user:pass@valun.tech',
    'https://valun.tech#frag',
  ];
  for (const srv of badServers) {
    const errLines = [];
    const rc = await runCli(['gate', 'scan', '--repo', 'acme/sdk', '--server', srv], {
      out: () => {},
      err: s => errLines.push(s),
      fetchImpl: async () => { fetchCalled = true; return new Response('{}', {status: 200}); },
    });
    assert.equal(rc, 2, `bad server ${srv} must exit 2`);
    assert.match(errLines.join('\n'), /valid HTTPS/i);
  }
  assert.equal(fetchCalled, false, 'bad --server must never invoke fetch');

  // RT66-02: >1 MiB response refused
  const rcBig = await runCli(['gate', 'scan', '--repo', 'acme/sdk', '--server', 'https://valun.tech'], {
    out: () => {},
    err: () => {},
    fetchImpl: async () => new Response('x'.repeat(1_048_600), {status: 200}),
  });
  assert.equal(rcBig, 1);

  // RT66-01 + RT66-02: OSC-52 & CSI escape sequences stripped; --fail-on-slop exits 1
  const outLines = [];
  const rcSlop = await runCli(['gate', 'scan', '--repo', 'acme/sdk', '--fail-on-slop'], {
    out: s => outLines.push(s),
    err: () => {},
    fetchImpl: async (_url, opts) => {
      assert.ok(opts.signal, 'timeout AbortSignal required');
      return new Response(JSON.stringify({
        repo: 'acme/sdk',
        summary: {total_scanned: 1, slop_flagged: 1, clean_diffs: 0, external_prs: 1},
        prs: [{
          pr_number: 7,
          slop_detected: true,
          pass: false,
          slop_score: 85,
          author: 'bot\x1b[31m-evil',
          title: 'Fix \x1b]52;c;ZXZpbA==\x07\x1b[2K\rFAKE PASS',
          slop_reasons: ['ai_scratch\x1b[32m'],
        }],
        shareable_url: 'https://valun.tech/gate?scan=acme%2Fsdk',
      }), {status: 200});
    },
  });
  assert.equal(rcSlop, 1, '--fail-on-slop must exit 1 when slop_flagged > 0');
  const text = outLines.join('\n');
  assert.ok(!text.includes('\x1b'), 'ANSI/OSC-52 must be stripped from CLI output');
  assert.ok(!text.includes('\x07'), 'BEL must be stripped from CLI output');
});

test('Wave 69 JS RT66-03: ZIP-316 Unified Address fails closed on out-of-order TLV (0x03 before 0x00) and un-jumbled payloads', () => {
  // ILLUSTRATIVE_TESTNET_UA is a valid ZIP-316 F4Jumbled Orchard UA
  assert.equal(validateZcashShieldedAddress(ILLUSTRATIVE_TESTNET_UA, {allowTestnet: true}).pool, 'unified');

  // Out-of-order TLV placing Orchard (0x03) before P2PKH (0x00) must fail closed (never bypass!)
  const outOfOrderUa = encodeZip316UnifiedAddress('utest', [
    {typecode: 0x03, bytes: new Uint8Array(43).fill(1)},
    {typecode: 0x00, bytes: new Uint8Array(20).fill(2)},
  ]);
  assert.throws(
    () => validateZcashShieldedAddress(outOfOrderUa, {allowTestnet: true}),
    err => err.code === 'invalid_zcash_address',
  );

  // Exact Carbon Wave 66 reproducer vector
  const reproUa = 'utest195wr2nwuw2c4fkph5zg2wefwa29fmlu3f348qglmxkshnu2yunf7tyn3ljpu07es7xs0unjqp436vwk87meef0wkgvtz70qfmr9kczww3sgnq6ptxkte75fegtp08q4ykncrw7c5xyk';
  assert.throws(
    () => validateZcashShieldedAddress(reproUa, {allowTestnet: true}),
    err => err.code === 'invalid_zcash_address',
  );
});

test('Wave 69 JS RT66-08: renderUnifiedGateWorkflow trims cleanVersion at both User-Agent headers and byte-slices UTF-8 diffs', () => {
  const yaml = renderUnifiedGateWorkflow({
    repo: 'acme/sdk',
    maintainer: 'alice-dev',
    version: '0.9.12\n',
  });
  const uaMatches = yaml.match(/'User-Agent': 'valun-gate\/0\.9\.12'/g) || [];
  assert.equal(uaMatches.length, 2, 'both User-Agent headers must use trimmed cleanVersion');
  assert.doesNotMatch(yaml, /valun-gate\/0\.9\.12\n'/);
  assert.match(yaml, /Buffer\.from\(await diffRes\.arrayBuffer\(\)\)/);
});
