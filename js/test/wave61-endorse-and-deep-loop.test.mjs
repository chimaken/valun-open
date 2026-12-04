import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  basis, endorse, CURATED_VALUN_MICROTASKS,
  signEndorsementHop, verifyEndorsementHop, endorseHopDigest, verifyEndorsementChain,
} from '../src/index.js';
import {sha256, canonical} from '../src/engine_common.js';
import {runCli as cliRunner} from '../src/cli.js';

test('JS Wave 61: valun-endorse/1 3-hop chain, velocity multiplier, closed loop, & tamper rejection', () => {
  const s1 = basis.generateSecret(), s2 = basis.generateSecret(), s3 = basis.generateSecret();
  const exp = new Date(Date.now() + 86400_000).toISOString();
  const cid = 'vend_a1b2c3d4e5f60718';
  const h1 = signEndorsementHop({
    chain_id: cid, hop_index: 1, prev_hop_sha256: '0'.repeat(64),
    origin_ref: 'fitzss/valun-open#43', endorser_handle: 'alice-dev', endorsee_handle: 'bob-agent',
    amount_micro_credits: 100_000, purpose: 'relay_bounty', target_ref: 'alice/mcp-tool#12', expires_at: exp,
  }, s1);
  assert.equal(verifyEndorsementHop(h1), true);
  const h2 = signEndorsementHop({
    chain_id: cid, hop_index: 2, prev_hop_sha256: endorseHopDigest(h1),
    origin_ref: 'fitzss/valun-open#43', endorser_handle: 'bob-agent', endorsee_handle: 'carol-oss',
    amount_micro_credits: 100_000, purpose: 'vouch_pr', target_ref: 'carol/lib#5', expires_at: exp,
  }, s2);
  const h3 = signEndorsementHop({
    chain_id: cid, hop_index: 3, prev_hop_sha256: endorseHopDigest(h2),
    origin_ref: 'fitzss/valun-open#43', endorser_handle: 'carol-oss', endorsee_handle: 'alice-dev',
    amount_micro_credits: 100_000, purpose: 'pay_peer', target_ref: 'alice/mcp-tool#19', expires_at: exp,
  }, s3);

  const v = verifyEndorsementChain([h1, h2, h3]);
  assert.equal(v.ok, true);
  assert.equal(v.hop_count, 3);
  assert.equal(v.velocity_multiplier, 3);
  assert.equal(v.loop_closed, true);
  assert.deepEqual(v.parties, ['alice-dev', 'bob-agent', 'carol-oss', 'alice-dev']);

  // Tampered amount breaks signature
  const tampered = {...h2, amount_micro_credits: 99_999};
  assert.equal(verifyEndorsementHop(tampered), false);
  const badChain = verifyEndorsementChain([h1, tampered]);
  assert.equal(badChain.ok, false);
});

test('JS Wave 61 CLI: valun endorse, valun loop, and valun tab call --deep --wait round-trip', async () => {
  const lines = [];
  const rc1 = await cliRunner(['endorse', '--from', 'alice-dev', '--to', 'bob-agent', '--purpose', 'relay_bounty', '--target', 'alice/repo#7', '--json'], {out: s => lines.push(s)});
  assert.equal(rc1, 0);
  const parsed = JSON.parse(lines.join('\n'));
  assert.equal(parsed.protocol, 'valun-endorse/1');
  assert.equal(verifyEndorsementHop(parsed.hop), true);

  // Spin up local stub server for --deep --wait and loop
  let polls = 0;
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      if (req.url === '/pilot/v1/loop') {
        res.writeHead(200, {'Content-Type': 'application/json'});
        return res.end(JSON.stringify({protocol: 'valun-loop/1', open_microtask_count: 9, settled_microtask_count: 1, open_microtasks: [{task_id: 'vmt_zcash_memo_utf8', issue_url: 'https://github.com/fitzss/valun-open/issues/43', reward_credits_display: '0.05 Credits'}], endorsements: {independent: {chain_count: 1}, operator_and_team: {chain_count: 0}}, deep_audits: {unit_price_display: '0.25 Credits', queued_count: 0, completed_count: 1}}));
      }
      if (req.url === '/pilot/v1/tabs/tools/audit' && !req.headers['x-valun-tab']) {
        res.writeHead(402, {'Content-Type': 'application/json'});
        return res.end(JSON.stringify({
          status: 402, tier: 'deep',
          challenge: {protocol: 'valun-tab-challenge/1', network: 'valun-testnet-1', tab_id: 'vtab_1122334455667788', payee_handle: 'house-opus-auditor', unit_price: 250_000, mandate_cap: 5_000_000, expires_at: new Date(Date.now() + 3600_000).toISOString()},
        }));
      }
      if (req.url === '/pilot/v1/tabs/tools/audit' && req.headers['x-valun-tab']) {
        const base = `http://127.0.0.1:${server.address().port}`;
        res.writeHead(202, {'Content-Type': 'application/json'});
        return res.end(JSON.stringify({
          status: 202, ok: true, tier: 'deep',
          poll_url: `${base}/pilot/v1/tabs/tools/deep-audit/vda_1122334455667788`,
          job: {job_id: 'vda_1122334455667788', status: 'queued', pre_audit: {security_signals: {risk_score: 25}}, poll_url: `${base}/pilot/v1/tabs/tools/deep-audit/vda_1122334455667788`},
          receipt: {protocol: 'valun-deliverable/1', deliverable_sha256: 'a'.repeat(64)},
        }));
      }
      if (req.url === '/pilot/v1/tabs/tools/deep-audit/vda_1122334455667788') {
        polls++;
        const deepReport = {model_label: 'claude-opus-flat-quota', verdict: 'findings_detected', summary: 'Found hardcoded AWS demo key.'};
        res.writeHead(200, {'Content-Type': 'application/json'});
        return res.end(JSON.stringify({
          job_id: 'vda_1122334455667788', status: 'completed',
          pre_audit: {security_signals: {risk_score: 25}},
          deep_report: deepReport,
          deliverable_sha256: sha256(canonical(deepReport)),
        }));
      }
      res.writeHead(404); res.end();
    });
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const loopOut = [];
    const rcLoop = await cliRunner(['loop', '--server', base, '--json'], {out: s => loopOut.push(s)});
    assert.equal(rcLoop, 0);
    assert.equal(JSON.parse(loopOut.join('\n')).open_microtask_count, 9);

    const deepOut = [];
    const rcDeep = await cliRunner(['tab', 'call', `${base}/pilot/v1/tabs/tools/audit`, '--deep', '--demo-diff', '--wait', '--poll-seconds', '10', '--json'], {out: s => deepOut.push(s)});
    assert.equal(rcDeep, 0);
    const deepJson = JSON.parse(deepOut.join('\n'));
    assert.equal(deepJson.status, 'completed');
    assert.equal(deepJson.deep_report.verdict, 'findings_detected');
    assert.ok(polls >= 1);
  } finally {
    await new Promise(r => server.close(r));
  }

  // Verify live GitHub issues #43-#51 metadata synced in CURATED_VALUN_MICROTASKS
  const open = CURATED_VALUN_MICROTASKS.filter(t => t.status === 'open');
  assert.deepEqual(open.map(t => t.issue_number), [43, 44, 45, 46, 47, 48, 49, 50, 51]);
  assert.ok(endorse.ENDORSE_PROTOCOL === 'valun-endorse/1');
});
