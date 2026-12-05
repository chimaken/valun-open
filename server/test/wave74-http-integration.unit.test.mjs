import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {CHECK_PRESETS, CHECK_CSP} from '../lib/pilot/gitbills-check.mjs';

const PUBLIC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

function startServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const {port} = server.address();
      resolve({server, port});
    });
  });
}

function stopServer(server) {
  return new Promise(resolve => server.close(resolve));
}

function req(port, method, reqPath, {host, headers = {}, body = null} = {}) {
  return new Promise((resolve, reject) => {
    const payload = body == null ? null : (typeof body === 'string' ? Buffer.from(body, 'utf8') : Buffer.from(JSON.stringify(body), 'utf8'));
    const h = {...headers};
    if (host) h.Host = host;
    if (payload) {
      if (!h['Content-Type']) h['Content-Type'] = 'application/json';
      h['Content-Length'] = String(payload.length);
    }
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: h}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({status: res.statusCode, headers: res.headers, text, json});
      });
    });
    r.on('error', reject);
    if (payload) r.write(payload);
    r.end();
  });
}

function stubPilot() {
  return {
    s: {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
    generation: 1,
    mode: 'off',
    now: () => Date.now(),
    byHandle: () => null,
    byPubkey: () => null,
  };
}

test('Wave 74 HTTP integration: /og/scan.svg, /check, /check.js, POST /pilot/v1/check/diff, new gate badges, and /gate.js hook', async () => {
  const routes = createPilotRoutes({pilot: stubPilot(), cfg: {pilotRateLimitPerMinute: 10_000, pilotCheckDiffLimitPerMinute: 3}});
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  try {
    // 1. GET /og/scan.svg on gitbills.com and valun.tech + refusal on brand=valun on gitbills.com
    const scanGb = await req(port, 'GET', '/og/scan.svg?repo=astral-sh/uv&total=8&slop=1&clean=7&paused=4&fast=3', {host: 'gitbills.com'});
    assert.equal(scanGb.status, 200);
    assert.match(scanGb.headers['content-type'], /^image\/svg\+xml/);
    assert.match(scanGb.headers['content-security-policy'], /sandbox/);
    assert.equal(scanGb.headers['access-control-allow-origin'], '*');
    assert.match(scanGb.text, /GITBILLS PR GATE/);
    assert.match(scanGb.text, /astral-sh\/uv/);

    const scanValun = await req(port, 'GET', '/og/scan.svg?repo=astral-sh/uv&total=8&slop=1&clean=7', {host: 'valun.tech'});
    assert.equal(scanValun.status, 200);
    assert.match(scanValun.text, /VALUN PR GATE/);

    const scanRefuse = await req(port, 'GET', '/og/scan.svg?repo=astral-sh/uv&total=8&slop=1&brand=valun', {host: 'gitbills.com'});
    assert.equal(scanRefuse.status, 400);

    // 2. GET /check, /gitbills/check, /check?format=json, /check.js
    const checkHtml = await req(port, 'GET', '/check', {host: 'gitbills.com'});
    assert.equal(checkHtml.status, 200);
    assert.equal(checkHtml.headers['content-security-policy'], CHECK_CSP);
    assert.match(checkHtml.text, /\/check\.js/);
    assert.match(checkHtml.text, /Diff X-Ray/);
    assert.match(checkHtml.text, /GitBills/);

    const checkJson = await req(port, 'GET', '/check?format=json', {host: 'valun.tech'});
    assert.equal(checkJson.status, 200);
    assert.equal(checkJson.headers['access-control-allow-origin'], '*');
    assert.equal(checkJson.json.protocol, 'gitbills-diff-check/1');
    assert.equal(checkJson.json.rules_checked, 14);
    assert.equal(checkJson.json.persisted, false);

    const checkBad = await req(port, 'GET', '/check?bogus=1', {host: 'gitbills.com'});
    assert.equal(checkBad.status, 400);

    const checkJs = await req(port, 'GET', '/check.js', {host: 'gitbills.com'});
    assert.equal(checkJs.status, 200);
    assert.match(checkJs.headers['content-type'], /text\/javascript/);
    assert.match(checkJs.text, /\/pilot\/v1\/check\/diff/);

    // 3. POST /pilot/v1/check/diff live presets + CORS + per-IP rate limit
    const supplyPreset = CHECK_PRESETS.find(p => p.id === 'supply_chain_postinstall');
    const cleanPreset = CHECK_PRESETS.find(p => p.id === 'clean_tested_bugfix');

    const r1 = await req(port, 'POST', '/pilot/v1/check/diff', {
      host: 'gitbills.com',
      body: {diff: supplyPreset.diff, title: supplyPreset.title, body: supplyPreset.body},
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.headers['access-control-allow-origin'], '*');
    assert.equal(r1.headers['cache-control'], 'no-store');
    assert.equal(r1.json.overall_verdict, 'blocked_security');
    assert.equal(r1.json.security.risk_grade, 'F');
    assert.equal(r1.json.persisted, false);

    const r2 = await req(port, 'POST', '/pilot/v1/check/diff', {
      host: 'valun.tech',
      body: {diff: cleanPreset.diff, title: cleanPreset.title, body: cleanPreset.body},
    });
    assert.equal(r2.status, 200);
    assert.equal(r2.json.overall_verdict, 'clean');
    assert.equal(r2.json.security.risk_grade, 'A');

    // 3rd request hits 413 diff_too_large (and consumes 3rd slot)
    const r3 = await req(port, 'POST', '/pilot/v1/check/diff', {
      body: {diff: `+${'a'.repeat(70_000)}\n`},
    });
    assert.equal(r3.status, 413);

    // 4th request exceeds pilotCheckDiffLimitPerMinute (3) -> 429 rate_limited
    const r4 = await req(port, 'POST', '/pilot/v1/check/diff', {
      body: {diff: cleanPreset.diff},
    });
    assert.equal(r4.status, 429);
    assert.equal(r4.headers['access-control-allow-origin'], '*');

    // 4. /badge/gate.svg recognizes pass_vouched_td; since W74-RT-06 it draws no reject_denounced_author badge (anyone
    // could mint one for any repo from the query alone), and neither does /og/gate.svg.
    const bVouch = await req(port, 'GET', '/badge/gate.svg?decision=pass_vouched_td&score=0&repo=astral-sh/uv', {host: 'gitbills.com'});
    assert.equal(bVouch.status, 200);
    assert.match(bVouch.text, /VOUCHED PR/);

    const bDenounced = await req(port, 'GET', '/badge/gate.svg?decision=reject_denounced_author&score=0&repo=astral-sh/uv', {host: 'gitbills.com'});
    assert.equal(bDenounced.status, 400);
    assert.equal(bDenounced.json.error, 'invalid_query');
    assert.doesNotMatch(bDenounced.text, /DENOUNCED/);
    const ogDenounced = await req(port, 'GET', '/og/gate.svg?decision=reject_denounced_author&score=0&repo=astral-sh/uv&pr=1', {host: 'gitbills.com'});
    assert.equal(ogDenounced.status, 400);

    // 5. /gate.js includes gitbillsScanShare helper & Shareable Queue Scorecard hook
    const gateJs = await req(port, 'GET', '/gate.js', {host: 'gitbills.com'});
    assert.equal(gateJs.status, 200);
    assert.match(gateJs.text, /gitbillsScanShare/);
    assert.match(gateJs.text, /Shareable Queue Scorecard/);
  } finally {
    await stopServer(server);
  }
});

test('Wave 74 stateless fallback (pilotRoutes: null): /check, /og/scan.svg, and POST /pilot/v1/check/diff work without pilot', async () => {
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: null}));
  try {
    const cleanPreset = CHECK_PRESETS.find(p => p.id === 'clean_tested_bugfix');
    const r = await req(port, 'POST', '/pilot/v1/check/diff', {
      body: {diff: cleanPreset.diff, title: cleanPreset.title},
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.overall_verdict, 'clean');

    const bad = await req(port, 'POST', '/pilot/v1/check/diff', {
      body: '{not json',
    });
    assert.equal(bad.status, 400);

    const page = await req(port, 'GET', '/gitbills/check', {host: 'valun.tech'});
    assert.equal(page.status, 200);
  } finally {
    await stopServer(server);
  }
});
