import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import * as zcash from '../src/zcash.js';
import {runCli} from '../src/cli.js';
import {canonical, sha256} from '../src/engine_common.js';
import {verifyTabVoucher, decodeTabHeader} from '../src/tab.js';

const VALID_MAINNET_UA = zcash.encodeBech32Address('u', new Array(80).fill(7), 'bech32m');
const VALID_SAPLING_MAINNET = zcash.encodeBech32Address('zs', new Array(69).fill(3), 'bech32');

test('JS Zcash shielded address validation, Bech32m checksums, and transparent refusal', () => {
  assert.equal(zcash.validateZcashShieldedAddress(VALID_MAINNET_UA).pool, 'unified');
  assert.equal(zcash.validateZcashShieldedAddress(VALID_MAINNET_UA).network_kind, 'mainnet');
  assert.equal(zcash.validateZcashShieldedAddress(VALID_SAPLING_MAINNET).pool, 'sapling');
  assert.equal(zcash.validateZcashShieldedAddress(zcash.ILLUSTRATIVE_TESTNET_UA).network_kind, 'testnet');
  assert.throws(
    () => zcash.validateZcashShieldedAddress('t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU'),
    err => err.code === 'transparent_address_refused'
  );
  const flipped = VALID_MAINNET_UA.slice(0, -1) + (VALID_MAINNET_UA.endsWith('q') ? 'p' : 'q');
  assert.throws(() => zcash.validateZcashShieldedAddress(flipped), err => err.code === 'invalid_zcash_address');
});

test('JS ZIP-321 build/parse round-trip, 512B memo commitment, and evidence-honest receipt checks', () => {
  const commit = sha256('wave58-js-commit');
  const built = zcash.buildZcashZip321Uri({
    address: VALID_MAINNET_UA,
    amount_zatoshi: 5_000_000,
    kind: 'tab_settlement',
    ref_id: 'vtab_aabbccdd11223344',
    commitment_sha256: commit,
    label: 'Valun shielded residual',
  });
  assert.equal(built.rail, 'zcash-shielded');
  assert.equal(built.settlement_verified, false);
  assert.equal(built.amount_zec, '0.05');
  assert.ok(built.memo.byte_length <= 512);
  const parsed = zcash.parseZcashZip321Uri(built.zip321_uri);
  assert.equal(parsed.amount_zatoshi, 5_000_000);
  assert.equal(parsed.memo.commitment_sha256, commit);
  assert.equal(parsed.label, 'Valun shielded residual');

  const txid = sha256('tx-1');
  assert.equal(zcash.evaluateZcashSettlementReceipt({
    address: VALID_MAINNET_UA, required_zatoshi: 5_000_000, expected_memo_sha256: built.memo.memo_sha256, txid,
  }).settlement_verified, false);
  assert.equal(zcash.evaluateZcashSettlementReceipt({
    address: VALID_MAINNET_UA, required_zatoshi: 5_000_000, expected_memo_sha256: built.memo.memo_sha256, txid,
    viewing_key_attestation: {
      verifier_mode: 'viewing_key_or_zip311', txid, address: VALID_MAINNET_UA,
      observed_zatoshi: 5_000_000, observed_memo_sha256: built.memo.memo_sha256, confirmations: 2,
    },
  }).settlement_verified, true);
});

test('JS CLI: valun zcash uri/decode and live 402 -> 200 valun tab call round-trip', async () => {
  const commit = sha256('cli-commit');
  const lines1 = [];
  const rc1 = await runCli([
    'zcash', 'uri', '--address', VALID_MAINNET_UA, '--zatoshi', '5000000',
    '--ref-id', 'vtab_0011223344556677', '--commitment', commit, '--json',
  ], {out: s => lines1.push(s)});
  assert.equal(rc1, 0);
  const built = JSON.parse(lines1.join('\n'));
  const lines2 = [];
  const rc2 = await runCli(['zcash', 'decode', built.zip321_uri], {out: s => lines2.push(s)});
  assert.equal(rc2, 0);
  assert.equal(JSON.parse(lines2.join('\n')).memo.commitment_sha256, commit);

  // Spin up a local 402 -> 200 metered audit endpoint
  const challenge = {
    protocol: 'valun-tab-challenge/1',
    network: 'valun-testnet-1',
    tab_id: 'vtab_fedcba9876543210',
    payee_handle: 'valun-auditor',
    unit_price: 50_000,
    mandate_cap: 5_000_000,
    expires_at: new Date(Date.now() + 3600_000).toISOString(),
  };
  const srv = http.createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw);
    const hdr = req.headers['x-valun-tab'];
    if (!hdr) {
      res.writeHead(402, {'content-type': 'application/json', 'www-authenticate': 'ValunTab realm="valun-tab-challenge/1"'});
      res.end(JSON.stringify({status: 402, challenge}));
      return;
    }
    const v = decodeTabHeader(String(hdr));
    assert.equal(verifyTabVoucher(v), true);
    const result = {
      protocol: 'valun-tabs-audit/1',
      audit: {verdict: 'flagged', secret_findings: ['aws_access_key'], sensitive_paths: ['.github/workflows/ci.yml']},
      ...(body.zcash_address ? {zcash_zip321: zcash.buildZcashZip321Uri({address: body.zcash_address, amount_zatoshi: v.cumulative_amount, ref_id: v.tab_id, commitment_sha256: sha256('tab')})} : {}),
    };
    const receipt = {
      protocol: 'valun-deliverable/1', network: v.network, tab_id: v.tab_id,
      call_seq: v.call_seq, cumulative_amount: v.cumulative_amount, deliverable_sha256: sha256(canonical(result)),
    };
    res.writeHead(200, {'content-type': 'application/json'});
    res.end(JSON.stringify({status: 200, ok: true, result, receipt}));
  });
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  const {port} = srv.address();
  try {
    const outLines = [];
    const rc = await runCli([
      'tab', 'call', `http://127.0.0.1:${port}/pilot/v1/tabs/tools/audit`,
      '--demo-diff', '--zcash-address', VALID_MAINNET_UA, '--json',
    ], {out: s => outLines.push(s)});
    assert.equal(rc, 0);
    const res = JSON.parse(outLines.join('\n'));
    assert.equal(res.challenge_status, 402);
    assert.equal(res.call_status, 200);
    assert.equal(res.receipt_verified, true);
    assert.equal(res.verdict, 'flagged');
    assert.equal(res.zcash_zip321.rail, 'zcash-shielded');
  } finally {
    await new Promise(resolve => srv.close(resolve));
  }
});
