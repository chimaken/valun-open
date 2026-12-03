import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {fakePilot} from './fixtures/a2a-pilot.mjs';

const publicDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;

async function withServer(fn) {
  const pilot = Object.assign(fakePilot(), {mode: 'sandbox', unit: 'nanoERG', now: () => Date.now()});
  const handler = createHandler({
    service: {},
    mcp: {},
    cfg: {},
    publicDir,
    pilotRoutes: createPilotRoutes({pilot, cfg: {}}),
  });
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const req = (method, route, {host = 'gitbills.com', body = null, contentType = 'application/json', headers = {}} = {}) =>
    new Promise((resolve, reject) => {
      const payload = body === null ? null : (typeof body === 'string' ? Buffer.from(body) : Buffer.from(JSON.stringify(body)));
      const r = http.request({
        host: '127.0.0.1',
        port,
        path: route,
        method,
        headers: {
          host,
          ...(payload ? {'content-type': contentType, 'content-length': payload.length} : {}),
          ...headers,
        },
      }, res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => resolve({
          status: res.statusCode,
          headers: res.headers,
          text: Buffer.concat(chunks).toString('utf8'),
        }));
      });
      r.on('error', reject);
      if (payload) r.write(payload);
      r.end();
    });
  try {
    await fn(req);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

test('Wave55 live HTTP routes serve /claim, /claim.js, /gate, /cover, and /probe/preview on both hosts', async () => {
  await withServer(async req => {
    for (const [host, prefix] of [['gitbills.com', ''], ['valun.tech', '/gitbills']]) {
      const claimRes = await req('GET', `${prefix}/claim?handle=thanhthiencoder`, {host});
      assert.equal(claimRes.status, 200, `${host} ${prefix}/claim`);
      assert.doesNotMatch(claimRes.text, FORBIDDEN_RE);
      assert.match(claimRes.text, /36 Earned Pioneer Credits Ready to Claim/);
      const claimHead = await req('HEAD', `${prefix}/claim?handle=thanhthiencoder`, {host});
      assert.equal(claimHead.status, 200);
      assert.equal(claimHead.text, '');

      const scriptRes = await req('GET', `${prefix}/claim.js`, {host});
      assert.equal(scriptRes.status, 200);
      assert.match(scriptRes.headers['content-type'], /javascript/);
      assert.match(scriptRes.text, /schnorrVerify/);

      const gateRes = await req('GET', `${prefix}/gate?repo=acme%2Fsdk&payee=thanhthiencoder`, {host});
      assert.equal(gateRes.status, 200);
      assert.doesNotMatch(gateRes.text, FORBIDDEN_RE);
      assert.match(gateRes.text, /pull_request_target/);

      const coverRes = await req('GET', `${prefix}/cover?credits=10&merged_prs=3`, {host});
      assert.equal(coverRes.status, 200);
      assert.doesNotMatch(coverRes.text, FORBIDDEN_RE);
      assert.match(coverRes.text, /9\.9 Credits/);

      const prevGet = await req('GET', `${prefix}/probe/preview?target_kind=mcp_endpoint&target_url=https%3A%2F%2Fapi.example.com%2Fmcp`, {host});
      assert.equal(prevGet.status, 200);
      assert.doesNotMatch(prevGet.text, FORBIDDEN_RE);
      assert.match(prevGet.text, /Three Diagnostic Checks/);

      const prevPost = await req('POST', `${prefix}/probe/preview`, {
        host,
        contentType: 'application/x-www-form-urlencoded',
        headers: {origin: `https://${host}`},
        body: 'target_kind=mcp_endpoint&target_url=https%3A%2F%2Fmcp.example.com%2Fsse&spec_snippet=%7B%22inputSchema%22%3A%7B%22type%22%3A%22object%22%2C%22properties%22%3A%7B%22amount%22%3A%7B%22type%22%3A%22number%22%7D%7D%7D%7D',
      });
      assert.equal(prevPost.status, 200);
      assert.doesNotMatch(prevPost.text, FORBIDDEN_RE);
      assert.match(prevPost.text, /numeric/i);

      const crossOriginPost = await req('POST', `${prefix}/probe/preview`, {
        host,
        contentType: 'application/x-www-form-urlencoded',
        headers: {origin: 'https://evil.example'},
        body: 'target_kind=mcp_endpoint&target_url=https%3A%2F%2Fmcp.example.com%2Fsse',
      });
      assert.equal(crossOriginPost.status, 403);

      const probePrefill = await req('GET', `${prefix}/probe?target_kind=mcp_endpoint&target_url=https%3A%2F%2Fmcp.example.com%2Fsse&ref=veriton-dev`, {host});
      assert.equal(probePrefill.status, 200);
      assert.doesNotMatch(probePrefill.text, FORBIDDEN_RE);
      assert.match(probePrefill.text, /https:\/\/mcp\.example\.com\/sse/);
      assert.match(probePrefill.text, /gitbills_probe_preview/);

      const specsPage = await req('GET', `${prefix}/specialists?ref=veriton-dev`, {host});
      assert.equal(specsPage.status, 200);
      assert.doesNotMatch(specsPage.text, FORBIDDEN_RE);
      assert.match(specsPage.text, /gitbills_probe_preview/);
    }
  });
});

test('Wave55 JSON /pilot/v1/gitbills/* endpoints return CORS * and zero chain jargon', async () => {
  await withServer(async req => {
    const claimJson = await req('GET', '/pilot/v1/gitbills/claim-lookup?handle=thanhthiencoder');
    assert.equal(claimJson.status, 200);
    assert.equal(claimJson.headers['access-control-allow-origin'], '*');
    assert.doesNotMatch(claimJson.text, FORBIDDEN_RE);
    assert.equal(JSON.parse(claimJson.text).protocol, 'gitbills-claim/1');

    const gateJson = await req('GET', '/pilot/v1/gitbills/gate?repo=acme%2Fsdk&payee=valun-auditor');
    assert.equal(gateJson.status, 200);
    assert.equal(gateJson.headers['access-control-allow-origin'], '*');
    assert.doesNotMatch(gateJson.text, FORBIDDEN_RE);
    assert.equal(JSON.parse(gateJson.text).protocol, 'gitbills-gate/1');

    const coverJson = await req('GET', '/pilot/v1/gitbills/cover?credits=10&merged_prs=3');
    assert.equal(coverJson.status, 200);
    assert.equal(coverJson.headers['access-control-allow-origin'], '*');
    assert.doesNotMatch(coverJson.text, FORBIDDEN_RE);
    assert.equal(JSON.parse(coverJson.text).protocol, 'gitbills-portable-cover/1');

    const prevJson = await req('POST', '/pilot/v1/gitbills/probe-preview', {
      body: {
        target_kind: 'openapi_url',
        target_url: 'https://api.example.com/v1/openapi.json',
        spec_snippet: '{"type":"object","properties":{"price":{"type":"number"},"url":{"type":"string"}}}',
      },
    });
    assert.equal(prevJson.status, 200);
    assert.equal(prevJson.headers['access-control-allow-origin'], '*');
    assert.doesNotMatch(prevJson.text, FORBIDDEN_RE);
    const parsed = JSON.parse(prevJson.text);
    assert.equal(parsed.protocol, 'gitbills-probe-preview/1');
    assert.equal(parsed.preview_findings.length, 3);

    const badPrevJson = await req('POST', '/pilot/v1/gitbills/probe-preview', {
      body: '{not-json',
      contentType: 'application/json',
    });
    assert.equal(badPrevJson.status, 400);
    assert.equal(badPrevJson.headers['access-control-allow-origin'], '*');

    const llms = await req('GET', '/llms.txt', {host: 'gitbills.com'});
    assert.equal(llms.status, 200);
    assert.match(llms.text, /\/pilot\/v1\/gitbills\/claim-lookup/);
    assert.match(llms.text, /\/pilot\/v1\/gitbills\/probe-preview/);
    assert.match(llms.text, /\/pilot\/v1\/gitbills\/cover/);
    assert.match(llms.text, /\/pilot\/v1\/gitbills\/gate/);
  });
});
