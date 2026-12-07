import {test, after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

process.env.PILOT_NETWORK = 'valun-testnet-1';
delete process.env.VALUN_ENVIRONMENT;
delete process.env.VALUN_PUBLIC_ORIGIN;

const {Pilot, PilotStore} = await import('../lib/pilot/core.mjs');
const {createPilotRoutes} = await import('../lib/pilot/http.mjs');
const {createHandler, GITBILLS_HOSTS} = await import('../lib/http.mjs');
const {PUBLIC_ORIGIN} = await import('../lib/pilot/units.mjs');
const {HOME_CSP} = await import('../lib/pilot/gitbills-home.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, {recursive: true, force: true, maxRetries: 5, retryDelay: 100}); });

function makeRes() {
  let status = 0, headers = {}, body = Buffer.alloc(0);
  return {
    writeHead(s, h = {}) { status = s; headers = {...h}; },
    end(payload = '') { body = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8'); },
    get status() { return status; },
    get headers() { return headers; },
    get text() { return body.toString('utf8'); },
  };
}

test('Wave 40 (Wave 78): gitbills.com\'s / is GitBills\' own front door; /bounties there and /gitbills on both hosts serve the CSP-clean bounty index', async () => {
  assert.equal(GITBILLS_HOSTS.has('gitbills.com'), true);
  assert.equal(GITBILLS_HOSTS.has('www.gitbills.com'), true);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w40-'));
  dirs.push(tmp);
  const store = new PilotStore(tmp);
  const pilot = new Pilot({store, basis: {capabilities: async () => ({})}, now: () => Date.parse('2026-12-02T21:30:00.000Z')});
  const cfg = {deployment: 'hosted', trustFlyClientIp: false};
  const pilotRoutes = createPilotRoutes({pilot, cfg});
  const handler = createHandler({
    service: {},
    mcp: {handle: async () => null},
    cfg,
    publicDir: PUBLIC_DIR,
    pilotRoutes,
  });

  // Wave 78: / on gitbills.com is GitBills' own front door (lib/pilot/gitbills-home.mjs): its own CSP, one script from
  // this origin and no inline script or style, its canonical address the bare origin, and no word of Valun or the chain.
  for (const host of ['gitbills.com', 'www.gitbills.com', 'gitbills.com:443']) {
    const res = makeRes();
    await handler({method: 'GET', url: '/', headers: {host}, socket: {remoteAddress: '127.0.0.1'}}, res);
    assert.equal(res.status, 200, host);
    assert.match(res.headers['Content-Type'] ?? '', /^text\/html/);
    assert.equal(res.headers['Content-Security-Policy'], HOME_CSP);
    assert.match(res.text, /<h1 id="gb-title">Code is free now\. Maintainer review isn&rsquo;t\.<\/h1>/);
    assert.ok(res.text.includes('<link rel="canonical" href="https://gitbills.com">'), host);
    assert.deepEqual([...res.text.matchAll(/<script\b[^>]*>/g)].map(m => m[0]), ['<script src="/gitbills-home.js" defer>']);
    assert.equal(/<style\b/i.test(res.text), false, 'CSP forbids inline <style>');
    assert.doesNotMatch(res.text, /\bErgo\b|\btERG\b|\bnanoERG\b|test coins/i, `${host} / must remain chain-invisible`);
    assert.doesNotMatch(res.text, /Valun/, 'gitbills.com\'s front door never names Valun');
    assert.doesNotMatch(res.text, /GitBills — Verified Pull Requests Paid in Compute-Backed Bearer Bills/);
  }
  const headRoot = makeRes();
  await handler({method: 'HEAD', url: '/', headers: {host: 'gitbills.com'}, socket: {remoteAddress: '127.0.0.1'}}, headRoot);
  assert.equal(headRoot.status, 200);
  assert.ok(Number(headRoot.headers['Content-Length']) > 1000);
  // /bounties is gitbills.com's own path for the bounty index, never valun.tech's.
  const valunBounties = makeRes();
  await handler({method: 'GET', url: '/bounties', headers: {host: 'valun.tech'}, socket: {remoteAddress: '127.0.0.1'}}, valunBounties);
  assert.equal(valunBounties.status, 404);

  for (const [reqUrl, host, expectedCanonical] of [
    ['/bounties', 'gitbills.com', 'https://gitbills.com/bounties'],
    ['/bounties', 'www.gitbills.com', 'https://gitbills.com/bounties'],
    ['/bounties', 'gitbills.com:443', 'https://gitbills.com/bounties'],
    ['/gitbills', 'gitbills.com', 'https://gitbills.com/bounties'],
    ['/gitbills', 'valun.tech', `${PUBLIC_ORIGIN}/gitbills`],
  ]) {
    const res = makeRes();
    await handler({method: 'GET', url: reqUrl, headers: {host}, socket: {remoteAddress: '127.0.0.1'}}, res);
    assert.equal(res.status, 200, `${host} ${reqUrl}`);
    assert.match(res.headers['Content-Type'] ?? '', /^text\/html/);
    assert.match(res.text, /GitBills — Verified Pull Requests Paid in Compute-Backed Bearer Bills/);
    assert.match(res.text, new RegExp(`rel="canonical" href="${expectedCanonical.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"`));
    assert.match(res.text, /valun==0\.9\.27/);
    assert.match(res.text, /accept-payout DEAL_ID --wait/);
    assert.match(res.text, /No crypto wallet, no gas fees, no tokens to buy\./);
    assert.match(res.text, /Signed locally with secp256k1/);
    assert.doesNotMatch(res.text, /\bErgo\b|\btERG\b|\bnanoERG\b|test coins/i, `${host} ${reqUrl} must remain chain-invisible`);
    assert.equal(/<style\b/i.test(res.text), false, 'CSP forbids inline <style>');
    assert.equal(/<script\b/i.test(res.text), false, 'CSP forbids inline <script>');
  }

  for (const subPath of ['/bills', '/counters', '/bill/vb_0000000000000000', '/counter/nobody']) {
    const subRes = makeRes();
    await handler({method: 'GET', url: subPath, headers: {host: 'gitbills.com'}, socket: {remoteAddress: '127.0.0.1'}}, subRes);
    assert.doesNotMatch(subRes.text, /\bErgo\b|\btERG\b|\bnanoERG\b|test coins/i, `gitbills.com${subPath} must remain chain-invisible`);
    assert.match(subRes.text, /GitBills/);
  }

  // Ensure valun.tech GET / still serves Close the Loop home.html unchanged!
  const homeRes = makeRes();
  await handler({method: 'GET', url: '/', headers: {host: 'valun.tech'}, socket: {remoteAddress: '127.0.0.1'}}, homeRes);
  assert.equal(homeRes.status, 200);
  assert.doesNotMatch(homeRes.text, /GitBills — Verified Pull Requests Paid in Compute-Backed Bearer Bills/);

  const headRes = makeRes();
  await handler({method: 'HEAD', url: '/gitbills', headers: {host: 'gitbills.com'}, socket: {remoteAddress: '127.0.0.1'}}, headRes);
  assert.equal(headRes.status, 200);
  assert.ok(Number(headRes.headers['Content-Length']) > 1000);
});
