import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {Pilot, PilotStore, PILOT_DENOMINATION} from '../lib/pilot/core.mjs';
import {GATE_REPO_SCAN_PROTOCOL} from '../lib/pilot/gate-eval.mjs';
import {
  GATE_CSP, GATE_SVG_HEADERS, createGateResponse, renderGateClientScript,
  createGateBadgeResponse, createGateOgResponse,
} from '../lib/pilot/gitbills-gate.mjs';

const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;

test('Wave 66 /badge/gate.svg and /og/gate.svg enforce sandbox CSP, XSS escaping, and zero chain jargon', () => {
  const bSlop = createGateBadgeResponse('decision=reject_slop&score=100&repo=fitzss/valun-open&pr=52');
  assert.equal(bSlop.status, 200);
  assert.equal(bSlop.headers['Content-Security-Policy'], GATE_SVG_HEADERS['Content-Security-Policy']);
  assert.equal(bSlop.headers['Access-Control-Allow-Origin'], '*');
  assert.match(bSlop.body, /SLOP BLOCKED · 100\/100/);
  assert.doesNotMatch(bSlop.body, FORBIDDEN_RE);

  // Unknown decision / XSS / contradictory (decision, score) pairs fail closed with 400 (RT66-06)
  const bXss = createGateBadgeResponse('decision=<script>&score=999&repo=<svg/onload=alert(1)>&pr=abc');
  assert.equal(bXss.status, 400);
  assert.ok(!bXss.body.includes('<script>'));
  assert.ok(!bXss.body.includes('onload='));
  assert.equal(createGateBadgeResponse('decision=pass_clean_pr_passport&score=100').status, 400);
  assert.equal(createGateBadgeResponse('decision=reject_slop&score=0').status, 400);
  assert.equal(createGateBadgeResponse('decision=pass_endorsed_pr&score=0&extra=1').status, 400);
  assert.match(bSlop.body, /valun gate preview/i);

  const og = createGateOgResponse('decision=pass_endorsed_pr&score=0&repo=ZcashFoundation/zebra&pr=12741');
  assert.equal(og.status, 200);
  assert.match(og.body, /ZcashFoundation\/zebra#12741/);
  assert.match(og.body, /ENDORSED PR · 0\/100/);
  assert.doesNotMatch(og.body, FORBIDDEN_RE);
});

test('Wave 66 /gate?scan= permalink UI and /gate.js preserve strict CSP and zero chain jargon', () => {
  const res = createGateResponse('scan=continuedev/continue', {format: 'html', client: 'valun==0.9.30'});
  assert.equal(res.status, 200);
  assert.equal(res.headers['Content-Security-Policy'], GATE_CSP);
  assert.equal(res.json.initial_scan, 'continuedev/continue');
  assert.match(res.body, /id="repo-scan-form"/);
  assert.match(res.body, /value="continuedev\/continue"/);
  assert.match(res.body, /og:image" content="https:\/\/valun\.tech\/og\/gate\.svg\?repo=continuedev%2Fcontinue"/);
  assert.doesNotMatch(res.body, FORBIDDEN_RE);

  const js = renderGateClientScript();
  assert.match(js, /\/pilot\/v1\/gate\/scan-repo/);
  assert.match(js, /Copy Shareable Queue Report Link/);
  assert.doesNotMatch(js, FORBIDDEN_RE);

  assert.equal(createGateResponse('scan=../evil', {format: 'json'}).status, 400);
  assert.equal(createGateResponse('scan=onlyone', {format: 'json'}).status, 400);
});

test('Wave 66 Live HTTP: POST /pilot/v1/gate/scan-repo, /badge/gate.svg, /og/gate.svg, and CORS on 4xx', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w66-'));
  const basisStub = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis: basisStub, log: () => {}});
  const slopDiff = 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,2 +1,3 @@\n node_modules/\n+.aider*\n';
  const cleanDiff = 'diff --git a/src/math.js b/src/math.js\n--- a/src/math.js\n+++ b/src/math.js\n@@ -1,2 +1,3 @@\n export const add = (a, b) => a + b;\n+export const mul = (a, b) => a * b;\n';

  const mockFetch = async (url, opts) => {
    assert.equal(opts.redirect, 'error', 'SSRF redirect must be refused');
    assert.ok(String(url).startsWith('https://api.github.com/repos/'), 'Pinned to api.github.com');
    if (String(url).includes('/repos/missing/repo/')) return new Response('{}', {status: 404});
    if (String(url).includes('/pulls?state=open')) {
      return new Response(JSON.stringify([
        {number: 52, state: 'open', merged_at: null, title: 'Fixes #9', body: 'Autonomous fix by RIZQ AI agent', user: {login: 'slop-bot', type: 'User'}, author_association: 'NONE'},
        {number: 14, state: 'open', merged_at: null, title: 'feat: add mul helper', body: 'Clean helper.', user: {login: 'pioneer', type: 'User'}, author_association: 'CONTRIBUTOR'},
      ]), {status: 200});
    }
    if (String(url).endsWith('/pulls/52')) return new Response(slopDiff, {status: 200});
    if (String(url).endsWith('/pulls/14')) return new Response(cleanDiff, {status: 200});
    return new Response('{}', {status: 404});
  };

  const pRoutes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10000, publicCacheMs: PUBLIC_CACHE_MS, fetchImpl: mockFetch}});
  const handler = createHandler({
    service: {info: async () => ({})},
    cfg: {deployment: 'testnet', publicOrigin: 'https://valun.tech'},
    pilotRoutes: pRoutes,
    publicDir: path.resolve('public'),
  });
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const {port} = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const rScan = await fetch(`${base}/pilot/v1/gate/scan-repo`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({repo: 'acme/oss-sdk', limit: 5, state: 'open'}),
    });
    assert.equal(rScan.status, 200);
    assert.equal(rScan.headers.get('access-control-allow-origin'), '*');
    const jScan = await rScan.json();
    assert.equal(jScan.protocol, GATE_REPO_SCAN_PROTOCOL);
    assert.equal(jScan.repo, 'acme/oss-sdk');
    assert.equal(jScan.summary.total_scanned, 2);
    assert.equal(jScan.summary.slop_flagged, 1);
    assert.equal(jScan.summary.clean_diffs, 1);
    assert.equal(jScan.summary.external_prs, 2);
    assert.equal(jScan.prs[0].pr_number, 52);
    assert.equal(jScan.prs[0].slop_detected, true);
    assert.match(jScan.prs[0].badge_svg_url, /\/badge\/gate\.svg\?decision=reject_slop/);
    assert.equal(jScan.prs[1].pr_number, 14);
    assert.equal(jScan.prs[1].slop_detected, false);
    assert.equal(jScan.tracker_mutated, false);

    // 400 invalid repo and 404 repo_not_found preserve CORS *
    const rBad = await fetch(`${base}/pilot/v1/gate/scan-repo`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({repo: '../evil'}),
    });
    assert.equal(rBad.status, 400);
    assert.equal(rBad.headers.get('access-control-allow-origin'), '*');
    assert.equal((await rBad.json()).error, 'invalid_repo');

    const r404 = await fetch(`${base}/pilot/v1/gate/scan-repo`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({repo: 'missing/repo'}),
    });
    assert.equal(r404.status, 404);
    assert.equal(r404.headers.get('access-control-allow-origin'), '*');
    assert.equal((await r404.json()).error, 'repo_not_found');

    // Live SVG badge and OG routes
    const rBadge = await fetch(`${base}/badge/gate.svg?decision=reject_slop&score=100&repo=acme/oss-sdk&pr=52`);
    assert.equal(rBadge.status, 200);
    assert.equal(rBadge.headers.get('content-type'), 'image/svg+xml; charset=utf-8');
    assert.equal(rBadge.headers.get('access-control-allow-origin'), '*');
    assert.match(await rBadge.text(), /SLOP BLOCKED · 100\/100/);

    const rOg = await fetch(`${base}/og/gate.svg?decision=pass_endorsed_pr&score=0&repo=acme/oss-sdk&pr=14`);
    assert.equal(rOg.status, 200);
    assert.match(await rOg.text(), /acme\/oss-sdk#14/);
  } finally {
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(dir, {recursive: true, force: true});
  }
});
