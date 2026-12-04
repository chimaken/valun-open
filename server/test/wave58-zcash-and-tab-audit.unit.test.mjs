import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {canonical, sha256, NETWORK, Pilot, PilotStore, PILOT_DENOMINATION} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {
  ZCASH_PROTOCOL, ZCASH_MEMO_PROTOCOL, ZCASH_MEMO_MAX_BYTES, ILLUSTRATIVE_TESTNET_UA,
  encodeBech32Address, encodeZip316UnifiedAddress, validateZcashShieldedAddress, formatZatoshiToZec, parseZecToZatoshi,
  encodeValunZcashMemo, decodeValunZcashMemo, buildZcashZip321Uri, parseZcashZip321Uri,
  evaluateZcashSettlementReceipt, createZcashResponse,
} from '../lib/pilot/zcash.mjs';
import {
  tabVoucherStatement, TAB_AUDIT_PAYEE, TAB_AUDIT_UNIT_PRICE,
  buildTabAuditChallenge, executeMeteredTabAudit,
} from '../lib/pilot/tab-clearing.mjs';
import {TAB_RAILS} from '../lib/pilot/tabs.mjs';

const toB64Url = obj => Buffer.from(canonical(obj), 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const makeKey = seed => {
  const digest = crypto.createHash('sha256').update(seed).digest();
  const kp = generateKeypair(() => digest);
  return {sk: kp.secretHex, pk: kp.pubkeyHex};
};
const signVoucher = (fields, sk, pk) => {
  const v = {
    network: NETWORK,
    tab_id: 'vtab_1122334455667788',
    payer_handle: 'alice-dev',
    payee_handle: TAB_AUDIT_PAYEE,
    payer_pubkey: pk,
    call_seq: 1,
    cumulative_amount: TAB_AUDIT_UNIT_PRICE,
    unit_price: TAB_AUDIT_UNIT_PRICE,
    mandate_cap: 5_000_000,
    deliverable_sha256: '0'.repeat(64),
    backer_handle: 'none',
    expires_at: new Date(Date.now() + 3600_000).toISOString(),
    ...fields,
  };
  v.signature = schnorrSign(sk, tabVoucherStatement(v));
  return v;
};

const VALID_MAINNET_UA = encodeZip316UnifiedAddress('u', [{typecode: 0x03, bytes: new Uint8Array(43).fill(7)}]);
const VALID_SAPLING_MAINNET = encodeBech32Address('zs', new Array(69).fill(3), 'bech32');
const VALID_SAPLING_TESTNET = encodeBech32Address('ztestsapling', new Array(69).fill(5), 'bech32');

const SAMPLE_RISKY_DIFF = [
  'diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml',
  '--- a/.github/workflows/ci.yml',
  '+++ b/.github/workflows/ci.yml',
  '@@ -1,2 +1,4 @@',
  ' name: ci',
  '+env:',
  '+  AWS_KEY: AKIA1234567890ABCDEF',
  '+  NOTE: test.skip("bypass")',
].join('\n');

test('TAB_RAILS includes zcash-shielded and zcash-testnet', () => {
  assert.ok(TAB_RAILS.includes('zcash-shielded'));
  assert.ok(TAB_RAILS.includes('zcash-testnet'));
});

test('Zcash shielded address validation: Unified Bech32m, Sapling Bech32, typo rejection, and transparent refusal', () => {
  const ua = validateZcashShieldedAddress(VALID_MAINNET_UA);
  assert.equal(ua.pool, 'unified');
  assert.equal(ua.network_kind, 'mainnet');

  const tu = validateZcashShieldedAddress(ILLUSTRATIVE_TESTNET_UA);
  assert.equal(tu.pool, 'unified');
  assert.equal(tu.network_kind, 'testnet');

  const sap = validateZcashShieldedAddress(VALID_SAPLING_MAINNET);
  assert.equal(sap.pool, 'sapling');
  assert.equal(sap.network_kind, 'mainnet');

  const tsap = validateZcashShieldedAddress(VALID_SAPLING_TESTNET);
  assert.equal(tsap.pool, 'sapling');
  assert.equal(tsap.network_kind, 'testnet');

  // Single-character checksum corruption rejected
  const corrupted = VALID_MAINNET_UA.slice(0, -1) + (VALID_MAINNET_UA.endsWith('q') ? 'p' : 'q');
  assert.throws(() => validateZcashShieldedAddress(corrupted), err => err.code === 'invalid_zcash_address');

  // Transparent addresses refused by construction
  assert.throws(
    () => validateZcashShieldedAddress('t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU'),
    err => err.code === 'transparent_address_refused'
  );
  // Testnet refused when allowTestnet: false
  assert.throws(
    () => validateZcashShieldedAddress(ILLUSTRATIVE_TESTNET_UA, {allowTestnet: false}),
    err => err.code === 'testnet_address_refused'
  );
});

test('Zatoshi <-> ZIP-321 ZEC formatting, 512B Orchard memo round-trip, and URI parsing', () => {
  assert.equal(formatZatoshiToZec(100_000_000), '1');
  assert.equal(formatZatoshiToZec(5_000_000), '0.05');
  assert.equal(formatZatoshiToZec(1), '0.00000001');
  assert.equal(parseZecToZatoshi('0.05'), 5_000_000);
  assert.equal(parseZecToZatoshi('1'), 100_000_000);
  assert.equal(parseZecToZatoshi('0.00000001'), 1);

  const commit = sha256('wave58-tab-commitment');
  const built = buildZcashZip321Uri({
    address: VALID_MAINNET_UA,
    amount_zatoshi: 5_000_000,
    kind: 'tab_settlement',
    ref_id: 'vtab_aabbccdd11223344',
    commitment_sha256: commit,
    label: 'Valun net residual',
  });
  assert.equal(built.protocol, ZCASH_PROTOCOL);
  assert.equal(built.rail, 'zcash-shielded');
  assert.equal(built.status, 'zip321_request_ready');
  assert.equal(built.settlement_verified, false);
  assert.equal(built.tracker_mutated, false);
  assert.ok(built.memo.byte_length <= ZCASH_MEMO_MAX_BYTES);
  assert.ok(built.zip321_uri.startsWith(`zcash:${VALID_MAINNET_UA}?amount=0.05&memo=`));

  const parsed = parseZcashZip321Uri(built.zip321_uri);
  assert.equal(parsed.address, VALID_MAINNET_UA);
  assert.equal(parsed.amount_zatoshi, 5_000_000);
  assert.equal(parsed.memo.protocol, ZCASH_MEMO_PROTOCOL);
  assert.equal(parsed.memo.ref_id, 'vtab_aabbccdd11223344');
  assert.equal(parsed.memo.commitment_sha256, commit);
  assert.equal(parsed.label, 'Valun net residual');

  // Tampering amount outside memo triggers amount_mismatch
  const tampered = built.zip321_uri.replace('amount=0.05', 'amount=0.01');
  assert.throws(() => parseZcashZip321Uri(tampered), err => err.code === 'amount_mismatch');
});

test('Zcash settlement evidence honesty: ZIP-321 request and bare txid are never verified_by_viewing_key', () => {
  const memo = encodeValunZcashMemo({
    kind: 'tab_settlement',
    ref_id: 'vtab_aabbccdd11223344',
    amount_zatoshi: 5_000_000,
    commitment_sha256: sha256('commit-1'),
  });
  const reqOnly = evaluateZcashSettlementReceipt({
    address: VALID_MAINNET_UA,
    required_zatoshi: 5_000_000,
    expected_memo_sha256: memo.memo_sha256,
  });
  assert.equal(reqOnly.status, 'zip321_request_ready');
  assert.equal(reqOnly.settlement_verified, false);

  const txid = sha256('shielded-tx-1');
  const bareTx = evaluateZcashSettlementReceipt({
    address: VALID_MAINNET_UA,
    required_zatoshi: 5_000_000,
    expected_memo_sha256: memo.memo_sha256,
    txid,
  });
  assert.equal(bareTx.status, 'txid_declared_unverified');
  assert.equal(bareTx.settlement_verified, false);

  const verified = evaluateZcashSettlementReceipt({
    address: VALID_MAINNET_UA,
    required_zatoshi: 5_000_000,
    expected_memo_sha256: memo.memo_sha256,
    txid,
    viewing_key_attestation: {
      verifier_mode: 'viewing_key_or_zip311',
      txid,
      address: VALID_MAINNET_UA,
      observed_zatoshi: 5_000_000,
      observed_memo_sha256: memo.memo_sha256,
      confirmations: 3,
    },
  });
  assert.equal(verified.status, 'verified_by_viewing_key');
  assert.equal(verified.settlement_verified, true);

  // Underpayment fails verification
  const shortPay = evaluateZcashSettlementReceipt({
    address: VALID_MAINNET_UA,
    required_zatoshi: 5_000_000,
    expected_memo_sha256: memo.memo_sha256,
    txid,
    viewing_key_attestation: {
      verifier_mode: 'viewing_key_or_zip311',
      txid,
      address: VALID_MAINNET_UA,
      observed_zatoshi: 4_999_999,
      observed_memo_sha256: memo.memo_sha256,
      confirmations: 3,
    },
  });
  assert.equal(shortPay.settlement_verified, false);
  assert.equal(shortPay.status, 'txid_declared_unverified');
});

test('Live HTTP routes: GET /zcash, GET /pilot/v1/zcash/quote, and POST /pilot/v1/tabs/tools/audit 402 -> 200 -> replay 409', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w58-'));
  const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}});
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10000, publicCacheMs: PUBLIC_CACHE_MS}});
  const handler = createHandler({
    service: {},
    mcp: {},
    cfg: {},
    publicDir: path.resolve('public'),
    pilotRoutes: routes,
  });
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const {port} = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. /zcash HTML & /pilot/v1/zcash/quote JSON
    const zPage = await fetch(`${base}/zcash`);
    assert.equal(zPage.status, 200);
    assert.match(zPage.headers.get('content-security-policy'), /script-src 'none'/);
    const zHtml = await zPage.text();
    assert.match(zHtml, /ZIP-321 Shielded Settlement Builder/);
    assert.match(zHtml, /zcash:utest1/);

    const zJson = await fetch(`${base}/pilot/v1/zcash/quote?address=${VALID_MAINNET_UA}&amount_zatoshi=5000000&ref_id=vtab_0011223344556677`);
    assert.equal(zJson.status, 200);
    const quote = await zJson.json();
    assert.equal(quote.rail, 'zcash-shielded');
    assert.equal(quote.settlement_verified, false);
    assert.equal(quote.amount_zec, '0.05');

    // 2. Unauthenticated POST /pilot/v1/tabs/tools/audit -> HTTP 402 challenge
    const r402 = await fetch(`${base}/pilot/v1/tabs/tools/audit`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({diff: SAMPLE_RISKY_DIFF}),
    });
    assert.equal(r402.status, 402);
    assert.match(r402.headers.get('www-authenticate') || '', /ValunTab/);
    const ch = await r402.json();
    assert.equal(ch.challenge.protocol, 'valun-tab-challenge/1');
    assert.equal(ch.challenge.payee_handle, TAB_AUDIT_PAYEE);
    assert.equal(ch.challenge.unit_price, TAB_AUDIT_UNIT_PRICE);

    // 3. Authenticated call #1 with valid offline Schnorr X-Valun-Tab + optional Zcash shielded address -> 200 OK
    const {sk, pk} = makeKey('wave58-payer-alice');
    const v1 = signVoucher({tab_id: ch.challenge.tab_id, call_seq: 1, cumulative_amount: TAB_AUDIT_UNIT_PRICE}, sk, pk);
    const r200 = await fetch(`${base}/pilot/v1/tabs/tools/audit`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Valun-Tab': toB64Url(v1)},
      body: JSON.stringify({diff: SAMPLE_RISKY_DIFF, zcash_address: VALID_MAINNET_UA}),
    });
    assert.equal(r200.status, 200);
    assert.ok(r200.headers.get('x-valun-deliverable'));
    const ok1 = await r200.json();
    assert.equal(ok1.ok, true);
    assert.equal(ok1.receipt.protocol, 'valun-deliverable/1');
    assert.equal(ok1.receipt.deliverable_sha256, sha256(canonical(ok1.result)));
    assert.equal(ok1.result.audit.verdict, 'flagged');
    assert.ok(ok1.result.audit.secret_findings.includes('aws_access_key'));
    assert.ok(ok1.result.audit.sensitive_paths.includes('.github/workflows/ci.yml'));
    assert.equal(ok1.result.zcash_zip321.rail, 'zcash-shielded');
    assert.equal(ok1.result.zcash_zip321.settlement_verified, false);

    // 4. Replaying voucher #1 is rejected 409 stale_voucher
    const replay = await fetch(`${base}/pilot/v1/tabs/tools/audit`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Valun-Tab': toB64Url(v1)},
      body: JSON.stringify({diff: SAMPLE_RISKY_DIFF}),
    });
    assert.equal(replay.status, 409);

    // 5. Monotonic call #2 succeeds with cumulative 100000
    const v2 = signVoucher({
      tab_id: ch.challenge.tab_id,
      call_seq: 2,
      cumulative_amount: TAB_AUDIT_UNIT_PRICE * 2,
      deliverable_sha256: ok1.receipt.deliverable_sha256,
    }, sk, pk);
    const r200b = await fetch(`${base}/pilot/v1/tabs/tools/audit`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-Valun-Tab': toB64Url(v2)},
      body: JSON.stringify({diff: SAMPLE_RISKY_DIFF}),
    });
    assert.equal(r200b.status, 200);
    const ok2 = await r200b.json();
    assert.equal(ok2.delta_amount, TAB_AUDIT_UNIT_PRICE);
    assert.equal(ok2.tab.call_seq, 2);
  } finally {
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(dir, {recursive: true, force: true});
  }
});
