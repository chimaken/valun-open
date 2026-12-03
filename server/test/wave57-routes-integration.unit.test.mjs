import {test, before, after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {fileURLToPath} from 'node:url';
import {Pilot, PilotStore, PILOT_DENOMINATION, NETWORK} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import {bondCreateStatement, bondReleaseStatement, BOND_PROTOCOL} from '../lib/pilot/bonds.mjs';
import {tabVoucherStatement} from '../lib/pilot/tab-clearing.mjs';
import {coopRegisterStatement, coopCanaryStatement} from '../lib/pilot/coop.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
let dir, pilot, server, base;
const FUTURE = new Date(Date.now() + 7 * 86400_000).toISOString();

before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w57-routes-'));
  const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}});
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10000, publicCacheMs: PUBLIC_CACHE_MS}});
  server = http.createServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: path.join(root, 'public'), pilotRoutes: routes}));
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server?.close(); if (dir) fs.rmSync(dir, {recursive: true, force: true}); });

const req = async (method, p, body) => {
  const r = await fetch(base + p, {
    method,
    headers: body ? {'content-type': 'application/json'} : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* HTML/SVG */ }
  return {status: r.status, headers: r.headers, text, json};
};

test('Wave 57 HTML pages (/bond, /tab, /coop) and badges render with strict CSP and unified nav', async () => {
  for (const route of ['/bond', '/gitbills/bond', '/tab', '/gitbills/tab', '/coop', '/gitbills/coop']) {
    const r = await req('GET', route);
    assert.equal(r.status, 200, route);
    assert.match(r.headers.get('content-type'), /^text\/html/);
    assert.match(r.headers.get('content-security-policy'), /script-src 'none'/);
    assert.match(r.text, /href="\/bond"/, route);
    assert.match(r.text, /href="\/tab"/, route);
    assert.match(r.text, /href="\/coop"/, route);
  }
  const bondJson = await req('GET', '/bond?format=json&repo=fitzss/valun-open&maintainer=valun-auditor');
  assert.equal(bondJson.status, 200);
  assert.equal(bondJson.json.protocol, BOND_PROTOCOL);
  assert.equal(bondJson.headers.get('access-control-allow-origin'), '*');

  const repoBadge = await req('GET', '/badge/bond/fitzss/valun-open.svg');
  assert.equal(repoBadge.status, 200);
  assert.match(repoBadge.headers.get('content-type'), /^image\/svg\+xml/);
  assert.match(repoBadge.text, /^<svg /);

  const passBadge = await req('GET', '/badge/passport/alice-dev.svg');
  assert.equal(passBadge.status, 200);
  assert.match(passBadge.text, /@alice-dev/);

  // Malformed query returns 400 (never 500)
  const bad = await req('GET', '/bond?repo=../evil');
  assert.equal(bad.status, 400);
});

test('Wave 57 live APIs: Bond create -> release -> passport -> actuarial over HTTP', async () => {
  const contrib = generateKeypair(), maint = generateKeypair();
  const diff = 'c'.repeat(64);
  const stmt = bondCreateStatement({
    network: NETWORK, repo: 'fitzss/valun-open', pr_number: 99, diff_sha256: diff,
    contributor_handle: 'alice-w57', maintainer_handle: 'bob-w57',
    amount: 1_000_000, backer_handle: 'self', agent_harness: 'claude-code', expires_at: FUTURE,
  });
  const created = await req('POST', '/pilot/v1/bonds', {
    protocol: BOND_PROTOCOL, network: NETWORK, repo: 'fitzss/valun-open', pr_number: 99,
    diff_sha256: diff, contributor_handle: 'alice-w57', maintainer_handle: 'bob-w57',
    amount: 1_000_000, backer_handle: 'self', agent_harness: 'claude-code', expires_at: FUTURE,
    contributor_pubkey: contrib.pubkeyHex, maintainer_pubkey: maint.pubkeyHex,
    contributor_signature: schnorrSign(contrib.secretHex, stmt),
  });
  assert.equal(created.status, 201);
  assert.equal(created.headers.get('access-control-allow-origin'), '*');
  const id = created.json.bond_id;
  assert.match(id, /^vbond_[0-9a-f]{16}$/);

  const relStmt = bondReleaseStatement({network: NETWORK, bond_id: id, outcome: 'merged'});
  const released = await req('POST', `/pilot/v1/bonds/${id}/release`, {
    outcome: 'merged',
    maintainer_signature: schnorrSign(maint.secretHex, relStmt),
  });
  assert.equal(released.status, 200);
  assert.equal(released.json.state, 'released');

  const pass = await req('GET', '/pilot/v1/bonds/passport/alice-w57');
  assert.equal(pass.status, 200);
  assert.equal(pass.json.clean_prs, 1);
  assert.equal(pass.json.zero_bond_eligible, true);

  const act = await req('GET', '/pilot/v1/bonds/actuarial');
  assert.equal(act.status, 200);
  assert.equal(act.json.summary.released_bonds, 1);
});

test('Wave 57 live APIs: Agent Tab settle + 3-hop auto-netting cycle + Compute Co-op register/match/canary over HTTP', async () => {
  const a = generateKeypair(), b = generateKeypair(), c = generateKeypair();
  const tabId = (hex) => `vtab_${hex.repeat(16)}`;
  for (const [hex, kp, payer, payee] of [['1', a, 'alice-tab', 'bob-tab'], ['2', b, 'bob-tab', 'carol-tab'], ['3', c, 'carol-tab', 'alice-tab']]) {
    const v = {
      network: NETWORK, tab_id: tabId(hex), payer_handle: payer, payee_handle: payee,
      call_seq: 1, cumulative_amount: 1_000_000, unit_price: 500_000, mandate_cap: 5_000_000,
      deliverable_sha256: hex.repeat(64), backer_handle: 'none', expires_at: FUTURE,
    };
    const r = await req('POST', '/pilot/v1/tabs/settle', {
      ...v, payer_pubkey: kp.pubkeyHex, signature: schnorrSign(kp.secretHex, tabVoucherStatement(v)),
    });
    assert.equal(r.status, 200, payer);
  }
  const stats = await req('GET', '/pilot/v1/tabs/stats');
  assert.equal(stats.status, 200);
  const totalTabs = stats.json.operator_and_team.tab_count + stats.json.independent.tab_count + stats.json.unknown.tab_count;
  assert.equal(totalTabs, 3);
  assert.equal(stats.json.cycles.length, 1);
  assert.equal(stats.json.cycles[0].gross_cancelled_amount, '3000000');

  // Compute Co-op 3-way ring registration + matcher + canary check
  for (const [kp, handle, offers, wants] of [
    [a, 'alice-coop', ['claude-blind-audit'], ['codex-blind-audit']],
    [b, 'bob-coop', ['codex-blind-audit'], ['diff-fuzz-50k']],
    [c, 'carol-coop', ['diff-fuzz-50k'], ['claude-blind-audit']],
  ]) {
    const reg = {network: NETWORK, handle, offers, wants, credit_limit: 20_000_000, off_peak_utc: '00-08', sla_hours: 12};
    const r = await req('POST', '/pilot/v1/coop/register', {
      ...reg, pubkey: kp.pubkeyHex, signature: schnorrSign(kp.secretHex, coopRegisterStatement(reg)),
    });
    assert.equal(r.status, 200, handle);
  }
  const matched = await req('GET', '/pilot/v1/coop/match?offer=claude-blind-audit&want=codex-blind-audit');
  assert.equal(matched.status, 200);
  assert.ok(matched.json.three_way_rings.length >= 1);

  const badMatch = await req('GET', '/pilot/v1/coop/match?unknown=1');
  assert.equal(badMatch.status, 400);

  const checkedAt = new Date().toISOString();
  const canaryBody = {
    network: NETWORK, worker_handle: 'alice-coop', challenge_id: 'ch_w57_01',
    expected_sha256: 'd'.repeat(64), actual_sha256: 'd'.repeat(64), checked_at: checkedAt,
  };
  const canaryRes = await req('POST', '/pilot/v1/coop/canary', {
    ...canaryBody, verifier_pubkey: b.pubkeyHex, signature: schnorrSign(b.secretHex, coopCanaryStatement(canaryBody)),
  });
  assert.equal(canaryRes.status, 200);
  assert.equal(canaryRes.json.passed ?? canaryRes.json.receipt?.passed, true);
});
