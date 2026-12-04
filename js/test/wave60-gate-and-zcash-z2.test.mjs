import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import * as zcash from '../src/zcash.js';
import * as mt from '../src/microtask.js';
import {runCli} from '../src/cli.js';
import {sha256} from '../src/engine_common.js';

const MAINNET_UA = zcash.encodeZip316UnifiedAddress('u', [{typecode: 0x03, bytes: new Uint8Array(43).fill(5)}]);
const MAINNET_UIVK = zcash.encodeBech32Address('uivk', new Array(80).fill(5), 'bech32m');

test('JS Phase Z2 Zcash viewing key & shielded settlement verifier enforces evidence honesty + live zcashd RPC witness', async () => {
  assert.equal(zcash.validateZcashViewingKey(MAINNET_UIVK).key_kind, 'uivk');
  assert.equal(zcash.validateZcashViewingKey(zcash.ILLUSTRATIVE_TESTNET_UIVK).network_kind, 'testnet');
  assert.throws(
    () => zcash.validateZcashViewingKey('xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8'),
    err => err.code === 'transparent_key_refused'
  );

  const txid = sha256('wave60-js-zcash-tx');
  const commit = sha256('wave60-js-zcash-commit');
  const memo = zcash.encodeValunZcashMemo({
    network: 'valun-testnet-1',
    kind: 'tab_settlement',
    ref_id: 'vtab_0011223344556677',
    amount_zatoshi: 500_000,
    commitment_sha256: commit,
  });

  // Offline CLI verify-settlement -> awaiting_chain_witness (never fakes settlement!)
  const out1 = [];
  const rc1 = await runCli([
    'verify-settlement', '--rail', 'zcash-shielded',
    '--address', MAINNET_UA, '--txid', txid, '--ref-id', 'vtab_0011223344556677',
    '--commitment', commit, '--zatoshi', '500000', '--viewing-key', MAINNET_UIVK,
    '--memo', memo.memo_base64url, '--json',
  ], {out: s => out1.push(s)});
  assert.equal(rc1, 0);
  const vOffline = JSON.parse(out1.join('\n'));
  assert.equal(vOffline.protocol, zcash.ZCASH_VERIFY_PROTOCOL);
  assert.equal(vOffline.status, 'awaiting_chain_witness');
  assert.equal(vOffline.settlement_verified, false);
  assert.equal(vOffline.memo_matches, true);

  // Live mock zcashd z_viewtransaction RPC -> promotes to verified_by_viewing_key!
  const srv = http.createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const rpc = JSON.parse(raw);
    assert.equal(rpc.method, 'z_viewtransaction');
    assert.equal(rpc.params[0], txid);
    res.writeHead(200, {'Content-Type': 'application/json'});
    res.end(JSON.stringify({
      result: {
        txid,
        confirmations: 2,
        outputs: [{address: MAINNET_UA, valueZat: 500_000, memoStr: memo.text}],
      },
      error: null,
      id: rpc.id,
    }));
  });
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  const {port} = srv.address();
  try {
    const out2 = [];
    const rc2 = await runCli([
      'verify-settlement', '--rail', 'zcash-shielded',
      '--address', MAINNET_UA, '--txid', txid, '--ref-id', 'vtab_0011223344556677',
      '--commitment', commit, '--zatoshi', '500000', '--viewing-key', MAINNET_UIVK,
      '--rpc-url', `http://127.0.0.1:${port}/`, '--json',
    ], {out: s => out2.push(s)});
    assert.equal(rc2, 0);
    const vLive = JSON.parse(out2.join('\n'));
    assert.equal(vLive.status, 'verified_by_viewing_key');
    assert.equal(vLive.settlement_verified, true);
    assert.equal(vLive.observed_confirmations, 2);
  } finally {
    await new Promise(resolve => srv.close(resolve));
  }
});

test('JS Wave 60 Micro-Task PR Gate CLI (--demo-slop, --demo-clean) and fork-safe workflow generator', async () => {
  assert.equal(mt.detectMicrotaskId('feat: vmt_zcash_bech32_fuzz vectors'), 'vmt_zcash_bech32_fuzz');

  const outSlop = [];
  const rcSlop = await runCli(['task', 'gate', '--demo-slop', '--json'], {out: s => outSlop.push(s)});
  assert.equal(rcSlop, 1);
  const gSlop = JSON.parse(outSlop.join('\n'));
  assert.equal(gSlop.protocol, mt.MICROTASK_GATE_PROTOCOL);
  assert.equal(gSlop.slop_detected, true);
  assert.equal(gSlop.bond_action, 'forfeit_recommended');
  assert.equal(gSlop.payout_bridge, null);

  const outClean = [];
  const rcClean = await runCli(['task', 'gate', '--demo-clean', '--pr-author', 'thanhthiencoder', '--pr-number', '44', '--passport', '--json'], {out: s => outClean.push(s)});
  assert.equal(rcClean, 0);
  const gClean = JSON.parse(outClean.join('\n'));
  assert.equal(gClean.pass, true);
  assert.equal(gClean.bond_action, 'zero_bond_passport');
  assert.equal(gClean.payout_bridge.task_id, 'vmt_zcash_bech32_fuzz');
  assert.equal(gClean.payout_bridge.payee_github, 'thanhthiencoder');
  assert.ok(gClean.pr_comment.includes('<!-- valun-microtask-gate -->'));

  const wf = mt.renderMicrotaskGateWorkflow({repo: 'acme/demo', issuer: 'valun-auditor'});
  assert.ok(wf.includes('pull_request_target'));
  assert.ok(wf.includes('/pilot/v1/microtasks/gate'));
});
