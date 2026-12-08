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

async function withServer(fn, {fetchImpl = null} = {}) {
  const pilot = Object.assign(fakePilot(), {mode: 'sandbox', unit: 'nanoERG', now: () => Date.now()});
  const cfg = fetchImpl ? {fetchImpl} : {};
  const handler = createHandler({
    service: {},
    mcp: {},
    cfg,
    publicDir,
    pilotRoutes: createPilotRoutes({pilot, cfg}),
  });
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const req = (method, route, {host = 'valun.tech', body = null, contentType = 'application/json', headers = {}} = {}) =>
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

test('Wave56 live HTTP routes serve /xray, /network, /pioneer/<handle>, and dynamic SVG cards on both hosts', async () => {
  const mockFetch = async url => {
    if (String(url).endsWith('/contents/package.json')) {
      const body = new TextEncoder().encode(JSON.stringify({
        dependencies: {'@modelcontextprotocol/sdk': '^1.0.0', zod: '^3.23.0', undici: '^6.0.0'},
      }));
      return new Response(body, {status: 200, headers: {'content-type': 'application/json'}});
    }
    return new Response('not found', {status: 404});
  };

  await withServer(async req => {
    for (const [host, prefix] of [['valun.tech', '/gitbills']]) {
      const xrayHtml = await req('GET', `${prefix}/xray?preset=mcp_agent_stack&ref=thanhthiencoder`, {host});
      assert.equal(xrayHtml.status, 200, `${host} ${prefix}/xray`);
      assert.doesNotMatch(xrayHtml.text, FORBIDDEN_RE);
      assert.match(xrayHtml.text, /Stack X-Ray/);
      assert.match(xrayHtml.text, /ref=thanhthiencoder/);

      const xrayPostForm = await req('POST', `${prefix}/xray`, {
        host,
        contentType: 'application/x-www-form-urlencoded',
        headers: {origin: `https://${host}`, 'sec-fetch-site': 'same-origin'},
        body: 'manifest_kind=requirements_txt&manifest_text=fastmcp%3E%3D0.2%0Apydantic%3E%3D2.0&repo=acme%2Fagent&ref=veriton-dev',
      });
      assert.equal(xrayPostForm.status, 200);
      assert.doesNotMatch(xrayPostForm.text, FORBIDDEN_RE);
      assert.match(xrayPostForm.text, /fastmcp/);

      const crossOriginForm = await req('POST', `${prefix}/xray`, {
        host,
        contentType: 'application/x-www-form-urlencoded',
        headers: {origin: 'https://evil.example', 'sec-fetch-site': 'cross-site'},
        body: 'manifest_kind=requirements_txt&manifest_text=fastmcp',
      });
      assert.equal(crossOriginForm.status, 403);

      const networkHtml = await req('GET', `${prefix}/network?credits=10&merged_prs=3&specialty=mcp&ref=thanhthiencoder`, {host});
      if (host === 'gitbills.com') {
        assert.equal(networkHtml.status, 404);
        assert.doesNotMatch(networkHtml.text, FORBIDDEN_RE);
      } else {
        assert.equal(networkHtml.status, 200);
        assert.doesNotMatch(networkHtml.text, FORBIDDEN_RE);
        assert.match(networkHtml.text, /Live Network &amp; Clearing Atlas/);
        assert.match(networkHtml.text, /9\.9/);
      }

      const pioneerHtml = await req('GET', `${prefix}/pioneer/thanhthiencoder?ref=veriton-dev`, {host});
      assert.equal(pioneerHtml.status, 200);
      assert.doesNotMatch(pioneerHtml.text, FORBIDDEN_RE);
      assert.match(pioneerHtml.text, /@thanhthiencoder/);
      assert.match(pioneerHtml.text, /100 bps/);
    }
    for (const sealed of ['/xray?preset=mcp_agent_stack', '/network?credits=10&merged_prs=3', '/pioneer/thanhthiencoder']) {
      const r = await req('GET', sealed, {host: 'gitbills.com'});
      assert.equal(r.status, 404, `gitbills.com${sealed}`);
      assert.doesNotMatch(r.text, FORBIDDEN_RE);
    }

    const xrayApiPost = await req('POST', '/pilot/v1/gitbills/xray', {
      body: {
        manifest_kind: 'package_json',
        manifest_text: JSON.stringify({dependencies: {'@modelcontextprotocol/sdk': '^1.0.0', jose: '^5.0.0'}}),
        repo: 'acme/demo',
        ref: 'thanhthiencoder',
      },
    });
    assert.equal(xrayApiPost.status, 200);
    assert.equal(xrayApiPost.headers['access-control-allow-origin'], '*');
    assert.doesNotMatch(xrayApiPost.text, FORBIDDEN_RE);
    const xrayDoc = JSON.parse(xrayApiPost.text);
    assert.equal(xrayDoc.protocol, 'gitbills-xray/1');
    assert.equal(xrayDoc.total_dependencies, 2);

    const xrayApiErr = await req('POST', '/pilot/v1/gitbills/xray', {body: {manifest_kind: 'invalid'}});
    assert.equal(xrayApiErr.status, 400);
    assert.equal(xrayApiErr.headers['access-control-allow-origin'], '*');

    const netApi = await req('GET', '/pilot/v1/gitbills/network?credits=20&merged_prs=2');
    assert.equal(netApi.status, 200);
    assert.equal(netApi.headers['access-control-allow-origin'], '*');
    assert.doesNotMatch(netApi.text, FORBIDDEN_RE);
    const netDoc = JSON.parse(netApi.text);
    assert.equal(netDoc.protocol, 'gitbills-network/1');
    assert.equal(netDoc.clearing_simulator.portable_cover_par_acceptance.fee_bps, 200);

    const pioneerApi = await req('GET', '/pilot/v1/gitbills/pioneer/thanhthiencoder');
    assert.equal(pioneerApi.status, 200);
    assert.equal(pioneerApi.headers['access-control-allow-origin'], '*');
    assert.doesNotMatch(pioneerApi.text, FORBIDDEN_RE);
    const pioneerDoc = JSON.parse(pioneerApi.text);
    assert.equal(pioneerDoc.protocol, 'gitbills-pioneer/1');
    assert.equal(pioneerDoc.portable_cover_tier.fee_bps, 100);

    for (const svgPath of [
      '/badge/pioneer/thanhthiencoder.svg',
      '/og/pioneer/thanhthiencoder.svg',
      '/badge/xray/acme/demo.svg',
      '/og/xray/acme/demo.svg',
    ]) {
      const svgRes = await req('GET', svgPath);
      assert.equal(svgRes.status, 200, svgPath);
      assert.match(svgRes.headers['content-type'], /image\/svg\+xml/);
      assert.doesNotMatch(svgRes.text, FORBIDDEN_RE);
      assert.match(svgRes.text, /<svg\b/);
    }

    const llmsRes = await req('GET', '/gitbills/llms.txt', {host: 'valun.tech'});
    assert.equal(llmsRes.status, 200);
    for (const token of ['/xray', '/network', '/pioneer/HANDLE', 'gitbills/xray']) {
      assert.ok(llmsRes.text.includes(token), `missing ${token} in /gitbills/llms.txt`);
    }
    const pureLlms = await req('GET', '/llms.txt', {host: 'gitbills.com'});
    assert.equal(pureLlms.status, 200);
    assert.doesNotMatch(pureLlms.text, /pioneer|valun/i);
  }, {fetchImpl: mockFetch});
});
