// Wave 82 (W82A): one cached, credentialed fetch for GitHub's public reads (lib/pilot/github-public-fetch.mjs,
// github-public-fetch/1) and a login's live public GitHub record on its passport (lib/pilot/gitbills-standing.mjs,
// gitbills-github-record/1; /contributors/<login>, /api/v1/standing/<login>, /og/standing/<login>.png):
//   - the fetch: the host, method and redirect lock; a caller's credential dropped; the conditional LRU (fresh hits with
//     no request, If-None-Match and 304, stale-if-error for GitHub's limit, 5xx and no answer); nothing private or
//     no-store kept; bodies past 512 KiB streamed whole; one request for reads in flight; the bounds;
//   - the server's public credential: GITBILLS_PUBLIC_GITHUB_TOKEN once GET /rate_limit shows no repo scope, else the
//     GitHub App's installation grant asked for {metadata: 'read'} only, never wider; no credential call behind a test's
//     fetch; the process's own instance passing straight through to a test's globalThis.fetch;
//   - the record: three public searches, the merge rate, the burst rule and the tier; samples by the login in other
//     owners' repositories only; the reader's cache, its search budgets and GitHub's limit;
//   - the passport, its JSON and the API route: the record beside the receipts, never in them; the card; over HTTP, with
//     and without the network, never a 503 for GitHub.
// Every credential and key here is made at run time. This file is plain ASCII.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {
  createPublicGitHubFetch, defaultPublicGitHubFetch, GITHUB_PUBLIC_FETCH_PROTOCOL, GITHUB_APP_PUBLIC_PERMISSIONS, PUBLIC_CACHE_HEADER,
  PUBLIC_FETCH_DEFAULTS,
} from '../lib/pilot/github-public-fetch.mjs';
import {
  createStandingStore, createStandingResponse, createStandingApiResponse, createStandingCardResponse, recordVerifiedMergeReceipt,
  buildGitHubPublicRecord, githubStandingTier, createGitHubStandingReader, githubStandingReaderFor, fetchPublicGitHubStanding,
  standingPassportLogin, standingBadgeMarkdown, STANDING_CSP, GITHUB_RECORD_PROTOCOL, GITHUB_RECORD_FRESH_MS, GITHUB_RECORD_WAIT_MS,
  GITHUB_SEARCH_PER_CLIENT_PER_MINUTE, GITHUB_SEARCH_PER_MINUTE, GITHUB_SEARCHES_PER_READ, STANDING_TIERS,
} from '../lib/pilot/gitbills-standing.mjs';
import {renderStandingPng, renderStandingOgPng} from '../lib/pilot/gitbills-png-og.mjs';
import {gitBillsNav, productNav} from '../lib/pilot/product-nav.mjs';
import {fetchDefaultBranchVouchedTd} from '../lib/pilot/gate-eval.mjs';
import {fetchDefaultBranchCodeowners} from '../lib/pilot/gitbills-triage.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
const T0 = Date.parse('2026-12-06T12:00:00Z');
const URL_A = 'https://api.github.com/repos/acme/demo/pulls/42';
const URL_B = 'https://api.github.com/repos/acme/demo/contents/VOUCHED.td?ref=main';
const URL_C = 'https://api.github.com/repos/acme/demo';
const FRESH = PUBLIC_FETCH_DEFAULTS.freshTtlMs;
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const HOSTS = Object.freeze([
  {name: 'gitbills.com', origin: 'https://gitbills.com', isGitBillsHost: true, prefix: ''},
  {name: 'valun.tech', origin: 'https://valun.tech', isGitBillsHost: false, prefix: '/gitbills'},
]);
const cp = c => String.fromCodePoint(c);

const json = (status, value, headers = {}) => new Response(JSON.stringify(value), {status, headers: {'content-type': 'application/json; charset=utf-8', ...headers}});
// A fake transport: every call recorded ({url, method, headers, redirect, body, signal}), each answered by `answer`.
function scripted(answer) {
  const calls = [];
  const fake = async (url, init = {}) => {
    calls.push({url: String(url), method: init.method ?? 'GET', headers: {...(init.headers ?? {})}, redirect: init.redirect, body: init.body ?? null,
      signal: init.signal ?? null});
    return answer(new URL(String(url)), init, calls.length);
  };
  fake.calls = calls;
  return fake;
}
const githubValue = (prefix, unit) => `${prefix}_${unit.repeat(Math.ceil(36 / unit.length)).slice(0, 36)}`;
const appKey = () => {
  const {privateKey, publicKey} = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});
  return {pem: privateKey.export({type: 'pkcs1', format: 'pem'}), publicKey};
};

// A search item as GitHub's issue search writes one.
const item = (repo, number, title, mergedAt, author = 'octo-dev') => ({repository_url: `https://api.github.com/repos/${repo}`, number, title,
  user: {login: author, type: 'User'}, state: 'closed', closed_at: mergedAt, pull_request: {merged_at: mergedAt}, body: 'a body GitHub sends'});
const ITEMS = Object.freeze([
  item('astral-sh/uv', 9012, 'Add a --locked check to uv sync', '2026-12-01T10:00:00Z'),
  item('octo-dev/own-repo', 1, 'my own repository', '2026-12-02T10:00:00Z'),
  item('Octo-Dev/other-case', 2, 'my own repository, another case', '2026-12-02T11:00:00Z'),
  item('huggingface/tokenizers', 77, 'Fix the token offsets', '2026-11-28T10:00:00Z'),
  item('rust-lang/rust', 123456, `Caf${cp(0xe9)} docs: clarify ${cp(0x201c)}match${cp(0x201d)}${cp(0x202e)} now`, '2026-11-20T10:00:00Z'),
  {...item('nodejs/node', 5, 'opened by someone else', '2026-11-25T10:00:00Z'), user: {login: 'someone-else'}},
  item('nodejs/node', 6, 'never merged', null),
  item('../escape', 7, 'not a repository', '2026-11-26T10:00:00Z'),
  item('astral-sh/uv', 9012, 'the same pull request again', '2026-12-01T10:00:00Z'),
]);
// A fake of GitHub's issue search for the logins it knows ({merged, closed, recent, items}); any other is GitHub's 422.
// gh.mode, when set, answers every search instead.
function searchGitHub(logins = {}, {delayMs = 0} = {}) {
  const gh = scripted(async u => {
    if (delayMs) await new Promise(resolve => setTimeout(resolve, delayMs));
    if (u.pathname !== '/search/issues') return json(404, {message: 'Not Found'});
    if (typeof gh.mode === 'function') return gh.mode(u);
    const q = u.searchParams.get('q') ?? '';
    const who = logins[(/author:(\S+)/.exec(q)?.[1] ?? '').toLowerCase()];
    if (!who) return json(422, {message: 'Validation Failed', errors: [{message: 'The listed users cannot be searched'}]});
    const total = q.includes('is:merged') ? who.merged : q.includes('is:unmerged') ? who.closed : who.recent;
    return json(200, {total_count: total, incomplete_results: false, items: q.includes('is:merged') ? (who.items ?? []) : []},
      {'x-ratelimit-remaining': '29'});
  });
  gh.mode = null;
  return gh;
}
const OCTO = Object.freeze({'octo-dev': {merged: 42, closed: 3, recent: 4, items: ITEMS}});
const octoRecord = (now = T0) => buildGitHubPublicRecord('octo-dev', {mergedTotal: 42, closedUnmergedTotal: 3, recent7dTotal: 4, mergedItems: ITEMS, now});

function assertPng(buf, label) {
  assert.ok(buf.subarray(0, 8).equals(PNG_SIGNATURE), `${label}: PNG signature`);
  assert.equal(buf.subarray(12, 16).toString('latin1'), 'IHDR', label);
  assert.deepEqual([buf.readUInt32BE(16), buf.readUInt32BE(20)], [1200, 630], `${label}: 1200x630`);
  assert.ok(buf.length < 65536, `${label}: under 64 KiB`);
}

// ======================================================================================================================
// github-public-fetch/1: the lock, the cache, the sharing
// ======================================================================================================================
test('W82 github-public-fetch: https://api.github.com only, GET or HEAD with no body, redirect error, its own timeout, and never a caller credential', async () => {
  assert.equal(GITHUB_PUBLIC_FETCH_PROTOCOL, 'github-public-fetch/1');
  assert.deepEqual(GITHUB_APP_PUBLIC_PERMISSIONS, {metadata: 'read'});
  assert.ok(Object.isFrozen(GITHUB_APP_PUBLIC_PERMISSIONS) && Object.isFrozen(PUBLIC_FETCH_DEFAULTS));
  assert.deepEqual([PUBLIC_FETCH_DEFAULTS.maxEntries, PUBLIC_FETCH_DEFAULTS.maxBodyBytes, PUBLIC_FETCH_DEFAULTS.freshTtlMs, PUBLIC_FETCH_DEFAULTS.staleTtlMs],
    [1024, 524_288, 45_000, 3_600_000]);
  const gh = scripted(() => json(200, {ok: true}, {etag: 'W/"1"'}));
  const pub = createPublicGitHubFetch({fetchImpl: gh, clock: () => T0});
  const refusedUrls = ['http://api.github.com/repos/a/b', 'https://api.github.com.evil.example/x', 'https://evil.example/repos/a/b', 'https://api.github.com:8443/x',
    'https://someone:pw@api.github.com/x', 'https://raw.githubusercontent.com/a/b/main/AGENTS.md', 'not a url', 42, null, undefined,
    new Request('https://api.github.com/repos/a/b'), `https://api.github.com/${'x'.repeat(2100)}`];
  for (const bad of refusedUrls) {
    await assert.rejects(pub(bad), err => err instanceof TypeError && /only https:\/\/api\.github\.com is read/.test(err.message), String(bad).slice(0, 60));
  }
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']) await assert.rejects(pub(URL_A, {method}), /only GET and HEAD/, method);
  await assert.rejects(pub(URL_A, {body: '{}'}), /no request body/);
  assert.equal(gh.calls.length, 0, 'nothing refused reached GitHub');
  const callerValue = githubValue('ghp', 'c9');
  const r = await pub(URL_A, {headers: {Authorization: `Bearer ${callerValue}`, Cookie: 'session=1', 'X-Custom': 'y', Accept: 'application/vnd.github.diff',
    'User-Agent': 'caller/1'}});
  assert.equal(r.status, 200);
  assert.deepEqual(gh.calls[0].headers, {accept: 'application/vnd.github.diff', 'user-agent': 'caller/1', 'x-github-api-version': '2022-11-28'},
    'only Accept, User-Agent and the API version go out: no Authorization, no Cookie');
  assert.equal(gh.calls[0].redirect, 'error');
  assert.ok(gh.calls[0].signal instanceof AbortSignal, 'its own timeout');
  assert.equal(new URL(gh.calls[0].url).origin, 'https://api.github.com');
  const head = await pub(URL_A, {method: 'head'});
  assert.equal(head.status, 200);
  assert.equal(gh.calls.at(-1).method, 'HEAD');
  // A failing transport: the error names nothing it was given.
  const failing = createPublicGitHubFetch({fetchImpl: async () => { throw new Error(`socket closed ${callerValue}`); }});
  await assert.rejects(failing(URL_A, {headers: {Authorization: `Bearer ${callerValue}`}}),
    err => err instanceof TypeError && !`${err.message} ${err.stack}`.includes(callerValue) && err.cause === undefined);
  assert.throws(() => createPublicGitHubFetch({fetchImpl: 'nope'}), TypeError);
  assert.throws(() => createPublicGitHubFetch({maxEntries: 0}), TypeError);
  assert.throws(() => createPublicGitHubFetch({auth: 'everything'}), TypeError);
  assert.throws(() => createPublicGitHubFetch({maxBodyBytes: 2048, maxCacheBytes: 1024}), TypeError);
});

test('W82 github-public-fetch: a 200 is answered from memory in its fresh window (no request), then revalidated with If-None-Match; a 304 renews it; a call may ask its own window', async () => {
  let t = T0, version = 1;
  const gh = scripted((u, init) => {
    const etag = `W/"v${version}"`;
    if (init.headers['if-none-match'] === etag) return new Response(null, {status: 304, headers: {etag}});
    return json(200, {version, path: u.pathname}, {etag, 'x-ratelimit-remaining': '4999', link: '<https://api.github.com/x?page=2>; rel="next"'});
  });
  const pub = createPublicGitHubFetch({fetchImpl: gh, clock: () => t});
  const read = async init => {
    const r = await pub(URL_A, init);
    return {status: r.status, cache: r.headers.get(PUBLIC_CACHE_HEADER), body: await r.json(), r};
  };
  const first = await read();
  assert.deepEqual([first.status, first.cache, first.body.version, gh.calls.length], [200, 'miss', 1, 1]);
  assert.deepEqual([first.r.headers.get('x-ratelimit-remaining'), first.r.headers.get('etag'), first.r.headers.get('link')],
    ['4999', 'W/"v1"', '<https://api.github.com/x?page=2>; rel="next"'], 'a fresh read carries GitHub\'s live headers');
  const times = [];
  for (let i = 0; i < 201; i++) {
    const t0 = process.hrtime.bigint();
    const hit = await pub(URL_A);
    times.push(Number(process.hrtime.bigint() - t0) / 1e6);
    assert.equal(hit.headers.get(PUBLIC_CACHE_HEADER), 'hit');
    if (i === 0) {
      assert.deepEqual(await hit.json(), first.body);
      assert.equal(hit.headers.get('x-ratelimit-remaining'), null, 'an answer from memory carries no stale rate-limit figures');
    }
  }
  times.sort((a, b) => a - b);
  assert.equal(gh.calls.length, 1, 'no request at all in the fresh window');
  assert.ok(times[100] < 1, `a hit is answered from memory: median ${times[100].toFixed(3)} ms`);
  t += FRESH;
  const again = await read();
  assert.deepEqual([again.cache, again.body.version, gh.calls.length, gh.calls[1].headers['if-none-match']], ['revalidated', 1, 2, 'W/"v1"']);
  t += 1000;
  assert.equal((await read()).cache, 'hit', 'the 304 renewed the fresh window');
  assert.equal(gh.calls.length, 2);
  version = 2;
  t += FRESH;
  const changed = await read();
  assert.deepEqual([changed.cache, changed.body.version, gh.calls.length], ['miss', 2, 3], 'a changed resource is read again');
  t += 10_000;
  assert.equal((await read()).cache, 'hit', '10 s is inside the default window');
  assert.equal((await read({freshTtlMs: 5000})).cache, 'revalidated', 'a call asking 5 s revalidates');
  t += 120_000;
  assert.equal((await read({freshTtlMs: 600_000})).cache, 'hit', 'a call asking 10 minutes takes the kept answer');
  // Another Accept is another entry.
  const diff = await pub(URL_A, {headers: {Accept: 'application/vnd.github.diff'}});
  assert.equal(diff.headers.get(PUBLIC_CACHE_HEADER), 'miss');
  const stats = pub.stats();
  assert.deepEqual([stats.entries, stats.fresh_hits >= 203, stats.revalidated, stats.misses], [2, true, 2, 3]);
  pub.clear();
  assert.equal(pub.stats().entries, 0);
});

test('W82 github-public-fetch: stale-if-error for GitHub\'s limit (429, a rate-limit 403), 5xx and no answer, within the hour; a 404 or another 403 forgets the entry', async () => {
  let t = T0, answer = 'ok';
  const gh = scripted(() => {
    switch (answer) {
      case 'ok': return json(200, {n: 1}, {etag: 'W/"a"'});
      case '429': return json(429, {message: 'slow down'}, {'retry-after': '30'});
      case '403-remaining': return json(403, {message: 'API rate limit exceeded'}, {'x-ratelimit-remaining': '0'});
      case '403-retry': return json(403, {message: 'secondary'}, {'retry-after': '5'});
      case '403-message': return json(403, {message: 'You have exceeded a secondary rate limit.'});
      case '403-permission': return json(403, {message: 'Resource not accessible by integration'});
      case '404': return json(404, {message: 'Not Found'});
      case 'throw': throw new TypeError('socket hang up');
      default: return json(Number(answer), {message: 'unavailable'});
    }
  });
  const pub = createPublicGitHubFetch({fetchImpl: gh, clock: () => t});
  await (await pub(URL_A)).text();
  for (const kind of ['429', '403-remaining', '403-retry', '403-message', '500', '502', '503', '504', 'throw']) {
    t += FRESH;
    answer = kind;
    const r = await pub(URL_A);
    assert.deepEqual([r.status, r.headers.get(PUBLIC_CACHE_HEADER), await r.json()], [200, 'stale', {n: 1}], kind);
  }
  t += PUBLIC_FETCH_DEFAULTS.staleTtlMs;
  answer = '429';
  assert.equal((await pub(URL_A)).status, 429, 'past the hour: GitHub\'s own answer');
  answer = 'throw';
  await assert.rejects(pub(URL_A), TypeError, 'nothing kept and no answer: the read fails');
  for (const [url, forget] of [[URL_B, '404'], [URL_C, '403-permission']]) {
    answer = 'ok';
    await (await pub(url)).text();
    t += FRESH;
    answer = forget;
    assert.equal((await pub(url)).status, Number(forget.slice(0, 3)), forget);
    answer = '503';
    assert.equal((await pub(url)).status, 503, `${forget} forgot the entry: nothing stale to answer`);
  }
  assert.ok(pub.stats().stale_served >= 9);
});

test('W82 github-public-fetch: never keeps a private, internal or no-store answer; a body past 512 KiB passes through whole and is not kept', async () => {
  const big = 'diff --git a/x b/x\n'.repeat(Math.ceil((PUBLIC_FETCH_DEFAULTS.maxBodyBytes + 1000) / 19));
  const gh = scripted(u => {
    const name = u.pathname.split('/').pop();
    if (name === 'private') return new Response('{"id":1,"private":true,"full_name":"acme/private"}', {status: 200, headers: {'content-type': 'application/json', etag: 'W/"p"'}});
    if (name === 'internal') return json(200, {id: 2, visibility: 'internal'}, {etag: 'W/"i"'});
    if (name === 'nostore') return json(200, {id: 3}, {'cache-control': 'private, no-store', etag: 'W/"n"'});
    if (name === 'public') return json(200, {id: 4, private: false, visibility: 'public'}, {etag: 'W/"o"'});
    return new Response(big, {status: 200, headers: {'content-type': 'text/x-diff', etag: 'W/"b"'}});
  });
  const pub = createPublicGitHubFetch({fetchImpl: gh});
  for (const name of ['private', 'internal', 'nostore', 'public']) {
    for (let i = 0; i < 2; i++) await (await pub(`https://api.github.com/repos/acme/${name}`)).text();
  }
  assert.equal(gh.calls.length, 7, 'private, internal and no-store are read each time; the public answer once');
  for (let i = 0; i < 2; i++) {
    const r = await pub('https://api.github.com/repos/acme/demo/pulls/9', {headers: {Accept: 'application/vnd.github.diff'}});
    assert.equal(await r.text(), big, 'the whole body, through the stream');
  }
  assert.equal(gh.calls.length, 9, 'and never kept');
  assert.equal(pub.stats().entries, 1);
});

test('W82 github-public-fetch: identical reads in flight share one request; a caller that aborts leaves at once and the read still fills the cache', async () => {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const gh = scripted(async () => { await gate; return json(200, {shared: true}, {etag: 'W/"s"'}); });
  const pub = createPublicGitHubFetch({fetchImpl: gh});
  const controller = new AbortController();
  const reads = [pub(URL_A), pub(URL_A), pub(URL_A, {signal: controller.signal}), pub(URL_A, {headers: {Accept: 'application/vnd.github.diff'}})];
  controller.abort();
  await assert.rejects(reads[2], err => err.name === 'AbortError');
  release();
  const [a, b, , d] = await Promise.all([reads[0], reads[1], null, reads[3]]);
  assert.deepEqual([await a.json(), await b.json()], [{shared: true}, {shared: true}], 'each caller has its own body');
  await d.text();
  assert.equal(gh.calls.length, 2, 'one request for the three JSON reads, one for the diff (another Accept)');
  assert.equal(pub.stats().deduplicated, 2);
  assert.equal((await pub(URL_A)).headers.get(PUBLIC_CACHE_HEADER), 'hit');
  const already = AbortSignal.abort();
  await assert.rejects(pub(URL_A, {signal: already}), err => err.name === 'AbortError');
});

test('W82 github-public-fetch: bounded by entries and by bytes, least recently used first', async () => {
  const gh = scripted(u => json(200, {path: u.pathname, pad: 'p'.repeat(u.pathname.endsWith('/big') ? 900 : 300)}, {etag: 'W/"e"'}));
  const pub = createPublicGitHubFetch({fetchImpl: gh, maxEntries: 3, maxCacheBytes: 2048, maxBodyBytes: 1024});
  const get = async p => (await pub(`https://api.github.com/repos/acme/${p}`)).headers.get(PUBLIC_CACHE_HEADER);
  for (const p of ['one', 'two', 'three']) assert.equal(await get(p), 'miss');
  assert.equal(await get('one'), 'hit', 'one is now the most recently used');
  assert.equal(await get('four'), 'miss');
  assert.equal(pub.stats().entries, 3);
  assert.equal(await get('two'), 'miss', 'two, the least recently used, went first');
  assert.equal(await get('big'), 'miss');
  const s = pub.stats();
  assert.ok(s.bytes <= 2048 && s.entries <= 3, JSON.stringify(s));
});

// ======================================================================================================================
// The server's public credential
// ======================================================================================================================
test('W82 credentials: GITBILLS_PUBLIC_GITHUB_TOKEN once GET /rate_limit shows no repo scope; a repo-scoped, refused or misshapen one is never sent', async () => {
  const value = githubValue('ghp', 'A1b2');
  for (const [scopes, status, used] of [['', 200, true], ['public_repo, read:org', 200, true], [null, 200, true], ['repo, gist', 200, false],
    ['read:org,repo', 200, false], ['', 401, false]]) {
    const gh = scripted(u => (u.pathname === '/rate_limit' ? new Response('{}', {status, headers: scopes === null ? {} : {'x-oauth-scopes': scopes}}) : json(200, {ok: 1})));
    const pub = createPublicGitHubFetch({fetchImpl: gh, auth: 'env', env: {GITBILLS_PUBLIC_GITHUB_TOKEN: `  ${value}\n`}});
    await (await pub(URL_A)).text();
    await (await pub(URL_B)).text();
    const probes = gh.calls.filter(c => c.url === 'https://api.github.com/rate_limit');
    assert.equal(probes.length, 1, 'checked once');
    assert.equal(probes[0].headers.authorization, `Bearer ${value}`);
    for (const url of [URL_A, URL_B]) assert.equal(gh.calls.find(c => c.url === url).headers.authorization, used ? `Bearer ${value}` : undefined, `${scopes} ${status}`);
    assert.equal(pub.credential(), used ? 'token' : 'none');
  }
  const gh = scripted(() => json(200, {}));
  const pub = createPublicGitHubFetch({fetchImpl: gh, auth: {token: 'not-a-github-value-at-all'}});
  await (await pub(URL_A)).text();
  assert.deepEqual(gh.calls.map(c => [c.url, c.headers.authorization]), [[URL_A, undefined]], 'a value of another shape is never sent');
  // The public credential comes first: with it set, the App is never asked.
  const {pem} = appKey();
  const both = scripted(u => (u.pathname === '/rate_limit' ? new Response('{}', {status: 200}) : json(200, {})));
  const pubBoth = createPublicGitHubFetch({fetchImpl: both, auth: 'env', env: {GITBILLS_PUBLIC_GITHUB_TOKEN: value, GITBILLS_GITHUB_APP_ID: '42', GITBILLS_GITHUB_APP_PRIVATE_KEY: pem}});
  await (await pubBoth(URL_A)).text();
  assert.equal(both.calls.some(c => c.url.includes('/app/')), false);
  assert.equal(pubBoth.credential(), 'token');
});

test('W82 credentials: the App lists its installations, mints one grant asking {metadata: read} only (kept 50 minutes), and its reads carry it', async () => {
  const {pem, publicKey} = appKey();
  let t = T0, minted = 0;
  const grantOf = n => githubValue('ghs', `g${n}`);
  const gh = scripted((u, init) => {
    if (u.pathname === '/app/installations') return json(200, [{id: 5, suspended_at: '2026-01-01T00:00:00Z'}, {id: 77, suspended_at: null}]);
    if (u.pathname === '/app/installations/77/access_tokens' && init.method === 'POST') {
      minted++;
      return json(201, {token: grantOf(minted), expires_at: new Date(t + 3_600_000).toISOString(), permissions: {metadata: 'read'}});
    }
    return json(200, {path: u.pathname + u.search});
  });
  const env = {GITBILLS_GITHUB_APP_ID: '123456', GITBILLS_GITHUB_APP_PRIVATE_KEY: pem.replace(/\n/g, '\\n')};
  const pub = createPublicGitHubFetch({fetchImpl: gh, auth: 'env', env, clock: () => t});
  assert.equal((await pub(URL_A)).status, 200);
  const listing = gh.calls.find(c => c.url === 'https://api.github.com/app/installations?per_page=100');
  const mint = gh.calls.find(c => c.method === 'POST');
  const jwt = listing.headers.authorization.slice('Bearer '.length);
  const [h, p, s] = jwt.split('.');
  assert.deepEqual(JSON.parse(Buffer.from(h, 'base64url')), {alg: 'RS256', typ: 'JWT'});
  assert.equal(JSON.parse(Buffer.from(p, 'base64url')).iss, '123456');
  assert.ok(crypto.verify('RSA-SHA256', Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, 'base64url')), 'signed with the App key');
  assert.deepEqual([mint.url, mint.body, mint.headers['content-type'], mint.redirect],
    ['https://api.github.com/app/installations/77/access_tokens', '{"permissions":{"metadata":"read"}}', 'application/json', 'error'], 'the first active installation, metadata only');
  assert.equal(gh.calls.find(c => c.url === URL_A).headers.authorization, `Bearer ${grantOf(1)}`);
  assert.equal(pub.credential(), 'app');
  for (let i = 1; i <= 10; i++) {
    t += 290_000;
    await (await pub(`${URL_A}?page=${i}`)).text();
  }
  assert.equal(minted, 1, 'one grant for 48 minutes of reads');
  assert.ok(gh.calls.filter(c => c.url.startsWith(URL_A)).every(c => c.headers.authorization === `Bearer ${grantOf(1)}`));
  t += 4 * 60_000;
  await (await pub(`${URL_A}?page=99`)).text();
  assert.equal(minted, 2, 'a new grant once 50 minutes passed');
  assert.equal(gh.calls.at(-1).headers.authorization, `Bearer ${grantOf(2)}`);
  assert.equal(gh.calls.filter(c => c.url.startsWith('https://api.github.com/app/installations?')).length, 2, 'the installation list is kept 10 minutes');
  for (const c of gh.calls.filter(x => x.method === 'POST')) assert.deepEqual(JSON.parse(c.body), {permissions: {metadata: 'read'}});
  assert.equal(gh.calls.some(c => c.method === 'POST' && /contents|pull_requests/.test(c.body)), false, 'never contents, never pull requests');
});

test('W82 credentials: no installation, a 422, or a wider grant mean no credential, without error and without a wider ask; a 401 drops the grant', async () => {
  const {pem} = appKey();
  let t = T0;
  // No installation: remembered 5 minutes.
  const none = scripted(u => (u.pathname === '/app/installations' ? json(200, []) : json(200, {})));
  const pubNone = createPublicGitHubFetch({fetchImpl: none, auth: {appId: 99, privateKeyPem: pem}, clock: () => t});
  for (let i = 0; i < 5; i++) assert.equal((await pubNone(`${URL_A}?n=${i}`)).status, 200);
  assert.equal(none.calls.filter(c => c.url.includes('/app/installations')).length, 1, 'asked once');
  assert.ok(none.calls.filter(c => c.url.startsWith(URL_A)).every(c => c.headers.authorization === undefined));
  t += PUBLIC_FETCH_DEFAULTS.noInstallationMs;
  await (await pubNone(`${URL_A}?n=after`)).text();
  assert.equal(none.calls.filter(c => c.url.includes('/app/installations')).length, 2, 'asked again after 5 minutes');
  // 422: the installation cannot grant metadata alone. No other ask, no credential.
  for (const answer of [() => json(422, {message: 'The permissions requested are not granted to this installation.'}),
    () => json(201, {token: githubValue('ghs', 'w1'), expires_at: new Date(t + 3_600_000).toISOString(), permissions: {metadata: 'read', contents: 'read'}}),
    () => json(201, {token: githubValue('ghs', 'w2'), expires_at: new Date(t + 3_600_000).toISOString()}),
    () => json(201, {token: githubValue('ghs', 'w3'), expires_at: new Date(t + 300_000).toISOString(), permissions: {metadata: 'read'}})]) {
    const gh = scripted((u, init) => {
      if (u.pathname === '/app/installations') return json(200, [{id: 3, suspended_at: null}]);
      if (init.method === 'POST') return answer();
      return json(200, {});
    });
    const pub = createPublicGitHubFetch({fetchImpl: gh, auth: {appId: '99', privateKeyPem: pem}, clock: () => t});
    await (await pub(URL_A)).text();
    await (await pub(URL_B)).text();
    assert.equal(gh.calls.filter(c => c.method === 'POST').length, 1, 'one ask, never a wider one');
    assert.ok(gh.calls.filter(c => c.method === 'GET' && !c.url.includes('/app/')).every(c => c.headers.authorization === undefined), 'reads go with no credential');
    assert.deepEqual(JSON.parse(gh.calls.find(c => c.method === 'POST').body), {permissions: {metadata: 'read'}});
  }
  // A 401 on a read: the grant is dropped, the read goes once more with none, and the next read mints anew.
  let grants = 0, refuse = true;
  const gh = scripted((u, init) => {
    if (u.pathname === '/app/installations') return json(200, [{id: 8, suspended_at: null}]);
    if (init.method === 'POST') { grants++; return json(201, {token: githubValue('ghs', `r${grants}`), expires_at: new Date(t + 3_600_000).toISOString(), permissions: {metadata: 'read'}}); }
    if (init.headers.authorization && refuse) { refuse = false; return json(401, {message: 'Bad credentials'}); }
    return json(200, {fine: true});
  });
  const pub = createPublicGitHubFetch({fetchImpl: gh, auth: {appId: '99', privateKeyPem: pem}, clock: () => t});
  const r = await pub(URL_A);
  assert.deepEqual([r.status, await r.json()], [200, {fine: true}]);
  const reads = gh.calls.filter(c => c.url === URL_A);
  assert.deepEqual(reads.map(c => c.headers.authorization), [`Bearer ${githubValue('ghs', 'r1')}`, undefined]);
  await (await pub(URL_B)).text();
  assert.equal(grants, 2);
  assert.equal(gh.calls.at(-1).headers.authorization, `Bearer ${githubValue('ghs', 'r2')}`);
  // A key that is not usable: no credential, no error.
  const badKey = scripted(() => json(200, {}));
  const pubBad = createPublicGitHubFetch({fetchImpl: badKey, auth: {appId: '99', privateKeyPem: '-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----'}});
  assert.equal((await pubBad(URL_A)).status, 200);
  assert.deepEqual(badKey.calls.map(c => c.url), [URL_A]);
});

test('W82 credentials: a fetch of its own never brings a credential call behind its back; the process\'s instance passes straight through to a replaced globalThis.fetch', async () => {
  const {pem} = appKey();
  const gh = scripted(() => json(200, {}));
  const pub = createPublicGitHubFetch({fetchImpl: gh, env: {GITBILLS_GITHUB_APP_ID: '1', GITBILLS_GITHUB_APP_PRIVATE_KEY: pem,
    GITBILLS_PUBLIC_GITHUB_TOKEN: githubValue('ghp', 'z8')}});
  await (await pub(URL_A)).text();
  assert.deepEqual(gh.calls.map(c => [c.url, c.headers.authorization]), [[URL_A, undefined]], 'no /rate_limit, no /app/installations');
  assert.equal(pub.credential(), 'none');
  const saved = globalThis.fetch;
  const seen = [];
  globalThis.fetch = async (url, init = {}) => {
    seen.push({url: String(url), init});
    return String(url).includes('/contents/') ? json(404, {message: 'Not Found'}) : json(200, {n: seen.length}, {etag: 'W/"x"'});
  };
  try {
    const a = await defaultPublicGitHubFetch(URL_A, {headers: {Authorization: `Bearer ${githubValue('ghp', 'q7')}`}});
    const b = await defaultPublicGitHubFetch(URL_A);
    assert.deepEqual([await a.json(), await b.json()], [{n: 1}, {n: 2}], 'never cached over a replaced fetch');
    assert.equal(seen[0].init.headers.authorization, undefined, 'never a caller credential');
    assert.equal(seen[0].init.redirect, 'error');
    assert.equal(defaultPublicGitHubFetch.credential(), 'none');
    await assert.rejects(defaultPublicGitHubFetch('https://evil.example/'), TypeError, 'the lock holds');
    // gate-eval.mjs and gitbills-triage.mjs read through it by default: their own credential never leaves either.
    const vouched = await fetchDefaultBranchVouchedTd('acme', 'demo', 'main', {githubToken: githubValue('ghp', 'k5')});
    const owners = await fetchDefaultBranchCodeowners('acme', 'demo', 'main', {githubToken: githubValue('ghp', 'k6')});
    assert.deepEqual([vouched, owners], [null, null], 'no file on the default branch');
    const reads = seen.slice(2);
    assert.deepEqual(reads.map(c => new URL(c.url).pathname), ['/repos/acme/demo/contents/.github/VOUCHED.td', '/repos/acme/demo/contents/VOUCHED.td',
      '/repos/acme/demo/contents/.github/CODEOWNERS', '/repos/acme/demo/contents/CODEOWNERS', '/repos/acme/demo/contents/docs/CODEOWNERS']);
    assert.ok(reads.every(c => c.init.headers.authorization === undefined && c.init.redirect === 'error'), 'the readers\' own credential never left');
  } finally {
    globalThis.fetch = saved;
  }
  for (const f of ['lib/pilot/gate-eval.mjs', 'lib/pilot/gitbills-triage.mjs']) {
    const src = fs.readFileSync(path.join(ROOT, f), 'utf8');
    assert.doesNotMatch(src, /fetchImpl = globalThis\.fetch/, `${f}: the public fetch is the default`);
    // W82-RT: beside it, publicFetchMayAuthenticate (the readers hold W73-01 against the fetch's own credential).
    assert.match(src, /import \{defaultPublicGitHubFetch(?:, publicFetchMayAuthenticate)?\} from '\.\/github-public-fetch\.mjs';/, f);
  }
});

// ======================================================================================================================
// gitbills-github-record/1: the record and its reader
// ======================================================================================================================
test('W82 the public GitHub record: the merge rate to 4 decimals, the burst rule, and the tier (the warning first)', () => {
  assert.deepEqual(STANDING_TIERS, ['proven_contributor', 'emerging_contributor', 'high_volume_low_merge', 'newcomer']);
  const cases = [
    [[0, 0, 0], null, false, 'newcomer'],
    [[0, 0, 20], null, true, 'high_volume_low_merge'],
    [[1, 0, 0], 1, false, 'emerging_contributor'],
    [[4, 0, 0], 1, false, 'emerging_contributor'],
    [[5, 2, 0], 0.7143, false, 'proven_contributor'],
    [[5, 3, 0], 0.625, false, 'emerging_contributor'],
    [[2, 20, 0], 0.0909, false, 'high_volume_low_merge'],
    [[0, 5, 0], 0, false, 'high_volume_low_merge'],
    [[0, 4, 0], 0, false, 'newcomer'],
    [[128, 9, 16], 0.9343, false, 'proven_contributor'],
    [[3, 30, 15], 0.0909, true, 'high_volume_low_merge'],
    [[1, 3, 15], 0.25, false, 'emerging_contributor'],
    [[7, 1, 40], 0.875, false, 'proven_contributor'],
  ];
  for (const [[m, c, r], rate, burst, tier] of cases) {
    const rec = buildGitHubPublicRecord('octo-dev', {mergedTotal: m, closedUnmergedTotal: c, recent7dTotal: r, now: T0});
    const label = `${m} merged, ${c} closed unmerged, ${r} in 7 days`;
    assert.deepEqual([rec.external_resolved_prs, rec.external_merge_rate, rec.burst_warning, rec.standing_tier], [m + c, rate, burst, tier], label);
    assert.equal(githubStandingTier(rec), tier, label);
    assert.ok(Object.isFrozen(rec) && Object.isFrozen(rec.recent_external_merges), label);
  }
  for (const bad of [-1, 1.5, '3', null, 2e9]) assert.throws(() => buildGitHubPublicRecord('octo-dev', {mergedTotal: bad, closedUnmergedTotal: 0, recent7dTotal: 0}), /count/);
  assert.throws(() => buildGitHubPublicRecord('-bad-', {mergedTotal: 0, closedUnmergedTotal: 0, recent7dTotal: 0}), /login/);
});

test('W82 fetchPublicGitHubStanding: three public searches, samples by the login in other owners\' repositories only, plain ASCII titles, and the searches to check it', async () => {
  const gh = searchGitHub(OCTO);
  const rec = await fetchPublicGitHubStanding('octo-dev', {fetchImpl: gh, now: T0});
  assert.equal(gh.calls.length, GITHUB_SEARCHES_PER_READ);
  const urls = gh.calls.map(c => new URL(c.url));
  for (const u of urls) {
    assert.equal(`${u.origin}${u.pathname}`, 'https://api.github.com/search/issues');
    const words = (u.searchParams.get('q') ?? '').split(' ');
    for (const w of ['is:pr', 'author:octo-dev', '-user:octo-dev', 'is:public', 'archived:false']) assert.ok(words.includes(w), `${words.join(' ')}: ${w}`);
  }
  const byKind = kind => urls.find(u => u.searchParams.get('q').includes(kind));
  const merged = byKind('is:merged'), closed = byKind('is:unmerged'), recent = byKind('created:>=');
  assert.deepEqual([merged.searchParams.get('per_page'), merged.searchParams.get('sort'), merged.searchParams.get('order')], ['50', 'updated', 'desc']);
  assert.ok(closed.searchParams.get('q').split(' ').includes('is:closed'));
  assert.deepEqual([closed.searchParams.get('per_page'), recent.searchParams.get('per_page')], ['1', '1']);
  assert.ok(recent.searchParams.get('q').split(' ').includes('created:>=2026-11-29'), 'the day 7 days back');
  for (const c of gh.calls) assert.deepEqual([c.redirect, c.headers.Accept, c.headers['X-GitHub-Api-Version']], ['error', 'application/vnd.github+json', '2022-11-28']);
  assert.deepEqual([rec.protocol, rec.source, rec.login, rec.external_merged_prs, rec.external_closed_unmerged_prs, rec.external_resolved_prs,
    rec.external_merge_rate, rec.recent_7d_external_prs, rec.burst_warning, rec.standing_tier, rec.counts_are_receipts, rec.stale, rec.checked_at],
  [GITHUB_RECORD_PROTOCOL, 'github_public_search', 'octo-dev', 42, 3, 45, 0.9333, 4, false, 'proven_contributor', false, false, '2026-12-06T12:00:00.000Z']);
  assert.deepEqual(rec.recent_external_merges.map(s => `${s.repo}#${s.pr_number}`), ['astral-sh/uv#9012', 'huggingface/tokenizers#77', 'rust-lang/rust#123456'],
    'newest merge first; the login\'s own repositories, another author, no merge time, a bad name and a repeat left out');
  assert.deepEqual(rec.recent_external_merges[0], {repo: 'astral-sh/uv', pr_number: 9012, title: 'Add a --locked check to uv sync',
    merged_at: '2026-12-01T10:00:00.000Z', github_url: 'https://github.com/astral-sh/uv/pull/9012', gitbills_url: 'https://gitbills.com/astral-sh/uv/pull/9012'});
  assert.equal(rec.recent_external_merges[2].title, 'Cafe docs: clarify match now');
  for (const s of rec.recent_external_merges) assert.match(s.title, /^[\x20-\x7e]*$/);
  for (const [key, q] of [['merged', merged], ['closed_unmerged', closed], ['recent_7d', recent]]) {
    const page = new URL(rec.verify_urls[key]);
    assert.deepEqual([page.origin, page.pathname, page.searchParams.get('type'), page.searchParams.get('q')],
      ['https://github.com', '/search', 'pullrequests', q.searchParams.get('q')], key);
  }
  // The login as GitHub writes it, from the samples.
  const cased = searchGitHub({'octo-dev': {merged: 1, closed: 0, recent: 0, items: [item('a/b', 1, 't', '2026-12-01T00:00:00Z', 'Octo-Dev')]}});
  assert.equal((await fetchPublicGitHubStanding('OCTO-DEV', {fetchImpl: cased, now: T0})).login, 'Octo-Dev');
});

test('W82 the record reader: 60 minutes fresh, one read in flight per login, 12 searches a minute per address and 27 for everyone', async () => {
  assert.deepEqual([GITHUB_RECORD_FRESH_MS, GITHUB_SEARCH_PER_CLIENT_PER_MINUTE, GITHUB_SEARCH_PER_MINUTE, GITHUB_SEARCHES_PER_READ, GITHUB_RECORD_WAIT_MS],
    [3_600_000, 12, 27, 3, 4500]);
  const logins = {};
  for (let i = 1; i <= 15; i++) logins[`dev-${i}`] = {merged: i, closed: 0, recent: 0, items: []};
  const gh = searchGitHub(logins);
  let t = T0;
  const reader = createGitHubStandingReader({fetchImpl: gh, clock: () => t});
  assert.equal((await reader.read('dev-1', {clientKey: 'ip-1'})).external_merged_prs, 1);
  assert.equal(gh.calls.length, 3);
  assert.equal((await reader.read('DEV-1', {clientKey: 'ip-1'})).login, 'dev-1', 'the same record, any case, no search');
  assert.equal(gh.calls.length, 3);
  const [x, y] = await Promise.all([reader.read('dev-2', {clientKey: 'ip-2'}), reader.read('dev-2', {clientKey: 'ip-3'})]);
  assert.deepEqual([x.external_merged_prs, y.external_merged_prs, gh.calls.length], [2, 2, 6], 'one read in flight, shared');
  assert.ok(await reader.read('dev-3', {clientKey: 'ip-1'}));
  assert.ok(await reader.read('dev-4', {clientKey: 'ip-1'}));
  assert.ok(await reader.read('dev-5', {clientKey: 'ip-1'}));
  assert.equal(gh.calls.length, 15);
  assert.equal(await reader.read('dev-6', {clientKey: 'ip-1'}), null, 'ip-1 spent its 12 searches this minute');
  assert.equal(gh.calls.length, 15);
  for (const idx of [7, 8, 9, 10]) assert.ok(await reader.read(`dev-${idx}`, {clientKey: `ip-${idx}`}));
  assert.equal(gh.calls.length, 27);
  assert.equal(await reader.read('dev-11', {clientKey: 'ip-11'}), null, 'everyone spent the 27 searches this minute');
  assert.equal(gh.calls.length, 27);
  assert.equal((await reader.read('dev-1', {clientKey: 'ip-11'})).stale, false, 'a kept record is still answered');
  t += 60_000;
  assert.equal((await reader.read('dev-11', {clientKey: 'ip-11'})).external_merged_prs, 11, 'a minute later the budgets are back');
  // Past 60 minutes, with the budget spent: the kept record, stale.
  t += GITHUB_RECORD_FRESH_MS;
  for (const l of ['dev-12', 'dev-13', 'dev-14', 'dev-15', 'dev-7', 'dev-8', 'dev-9', 'dev-10', 'dev-11']) await reader.read(l, {clientKey: `ip-${l}`});
  const kept = await reader.read('dev-1', {clientKey: 'ip-other'});
  assert.deepEqual([kept.stale, kept.external_merged_prs, kept.checked_at], [true, 1, new Date(T0).toISOString()]);
  assert.equal(reader.peek('dev-1').stale, true);
  assert.equal(reader.peek('never-read'), null);
  assert.equal(reader.size, 14, 'a record for each login searched; none for dev-6, refused');
  assert.equal(githubStandingReaderFor(gh), githubStandingReaderFor(gh), 'one shared reader per fetch');
  assert.notEqual(githubStandingReaderFor(gh), githubStandingReaderFor(searchGitHub()));
});

test('W82 the record reader: GitHub\'s limit cools every search until it resets; a 422 is no record for 10 minutes; a failure keeps the last record; nothing ever throws', async () => {
  let t = T0;
  const gh = searchGitHub({'octo-dev': {merged: 42, closed: 3, recent: 4, items: ITEMS}});
  const reader = createGitHubStandingReader({fetchImpl: gh, clock: () => t});
  assert.equal((await reader.read('octo-dev')).stale, false);
  t += GITHUB_RECORD_FRESH_MS;
  gh.mode = () => json(403, {message: 'API rate limit exceeded'}, {'x-ratelimit-remaining': '0', 'retry-after': '120'});
  const stale = await reader.read('octo-dev');
  assert.deepEqual([stale.stale, stale.external_merged_prs, stale.checked_at], [true, 42, new Date(T0).toISOString()]);
  const calls = gh.calls.length;
  t += 60_000;
  assert.equal((await reader.read('octo-dev')).stale, true);
  assert.equal(await reader.read('another-dev'), null);
  assert.equal(gh.calls.length, calls, 'nothing searched while GitHub cools');
  t += 61_000;
  gh.mode = null;
  assert.equal((await reader.read('octo-dev')).stale, false, 'searched again once the limit reset');
  // GitHub's 422: no such login, no record, not asked again for 10 minutes.
  assert.equal(await reader.read('nobody-here'), null);
  const after = gh.calls.length;
  assert.equal(await reader.read('nobody-here'), null);
  assert.equal(gh.calls.length, after);
  // A failure (a 503, a malformed answer, an answer the fetch layer kept from before) keeps the last record a minute.
  for (const fail of [() => json(503, {}), () => json(200, {items: 'nope'}), () => json(200, {total_count: 1, items: []}, {[PUBLIC_CACHE_HEADER]: 'stale'})]) {
    t += GITHUB_RECORD_FRESH_MS + 60_000;
    gh.mode = fail;
    const r = await reader.read('octo-dev');
    assert.deepEqual([r.stale, r.external_merged_prs], [true, 42]);
    const n = gh.calls.length;
    t += 30_000;
    assert.equal((await reader.read('octo-dev')).stale, true);
    assert.equal(gh.calls.length, n, 'not asked again within the minute');
  }
  gh.mode = null;
  const broken = createGitHubStandingReader({fetchImpl: async () => { throw new Error('down'); }, clock: () => t});
  assert.equal(await broken.read('octo-dev'), null);
  for (const bad of ['', '-x', 'a'.repeat(40), 'a b', null, 42, '../x', 'dependabot[bot]']) assert.equal(await reader.read(bad), null, String(bad));
  assert.equal(await fetchPublicGitHubStanding('octo-dev', {fetchImpl: 'nope'}), null);
  assert.equal(await fetchPublicGitHubStanding('octo-dev', {reader: {read: () => { throw new Error('x'); }}}), null);
  assert.throws(() => createGitHubStandingReader({fetchImpl: null}), /fetchImpl/);
  assert.throws(() => createGitHubStandingReader({fetchImpl: gh, perMinute: 0}), /perMinute/);
});

test('W82 fetchPublicGitHubStanding waitMs: a slow GitHub answers null at once, and the read goes on to keep its record; searches through the public fetch keep 10 minutes', async () => {
  const slow = searchGitHub(OCTO, {delayMs: 200});
  const started = Date.now();
  assert.equal(await fetchPublicGitHubStanding('octo-dev', {fetchImpl: slow, waitMs: 20}), null);
  assert.ok(Date.now() - started < 180, 'answered before GitHub did');
  await new Promise(resolve => setTimeout(resolve, 300));
  assert.equal((await fetchPublicGitHubStanding('octo-dev', {fetchImpl: slow, waitMs: 20})).external_merged_prs, 42, 'the read kept its record');
  assert.equal(slow.calls.length, 3);
  // Through the public fetch: the searches ask a 10-minute window, so a reader that forgot its records reads none again.
  // The clock starts at T0 (noon UTC), never near midnight: the recent search names a date, and 5 minutes past 23:55 UTC
  // would name the next one (W83-RT: this test failed between 23:55 and midnight UTC).
  const gh = searchGitHub(OCTO);
  let t = T0;
  const layer = createPublicGitHubFetch({fetchImpl: gh, clock: () => t});
  const reader = createGitHubStandingReader({fetchImpl: layer, clock: () => t});
  await reader.read('octo-dev');
  reader.clear();
  t += 5 * 60_000;
  assert.equal((await reader.read('octo-dev')).external_merged_prs, 42);
  assert.equal(gh.calls.length, 3, 'the second read was answered from the fetch\'s memory');
  assert.equal(layer.stats().fresh_hits, 3);
});

// ======================================================================================================================
// The passport, its JSON, the API route and the card
// ======================================================================================================================
test('W82 the passport: github_public_record beside the receipts, never in them; the page section with links on each host and the two Markdown lines; no forbidden word', () => {
  const store = createStandingStore();
  const bare = createStandingResponse({loginParam: 'octo-dev', query: 'format=json', store, now: T0});
  assert.equal(bare.payload.github_public_record, null, 'no record read: null');
  const bareHtml = createStandingResponse({loginParam: 'octo-dev', store, now: T0}).body;
  assert.equal(bareHtml.includes('github-head'), false);
  assert.equal(createStandingResponse({loginParam: 'octo-dev', store, now: T0, githubPublicRecord: null}).body, bareHtml, 'the page as it was');
  const rec = octoRecord();
  for (const h of HOSTS) {
    const j = createStandingResponse({loginParam: 'octo-dev', query: 'format=json', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0, githubPublicRecord: rec});
    const g = j.payload.github_public_record;
    assert.deepEqual([j.status, j.payload.known, j.payload.stats.merged_prs, j.payload.merge_receipts.length, j.payload.scout_avals.length, j.payload.counts_are_receipts],
      [200, false, 0, 0, 0, true], `${h.name}: the receipts are as they were`);
    assert.deepEqual([g.protocol, g.login, g.external_merged_prs, g.external_closed_unmerged_prs, g.external_resolved_prs, g.external_merge_rate,
      g.recent_7d_external_prs, g.burst_warning, g.standing_tier, g.counts_are_receipts, g.stale],
    [GITHUB_RECORD_PROTOCOL, 'octo-dev', 42, 3, 45, 0.9333, 4, false, 'proven_contributor', false, false], h.name);
    assert.deepEqual(g.recent_external_merges.map(s => s.gitbills_url), [`${h.origin}${h.prefix}/astral-sh/uv/pull/9012`,
      `${h.origin}${h.prefix}/huggingface/%74%6F%6B%65%6Eizers/pull/77`, `${h.origin}${h.prefix}/rust-lang/rust/pull/123456`], h.name);
    const lines = g.receipt_markdown.split('\n');
    assert.equal(lines.length, 2);
    assert.equal(lines[0], standingBadgeMarkdown('octo-dev', h.origin));
    assert.equal(lines[1], 'GitHub public record: 42 merged pull requests in repositories of other owners, 93% merged of 45 resolved, tier proven contributor '
      + '(read 2026-12-06 from GitHub search; not GitBills receipts).');
    assert.deepEqual(JSON.parse(j.body), JSON.parse(JSON.stringify(j.payload)), 'the wire reads back as the payload');
    assert.match(j.body, /^[\x20-\x7e]*$/);
    assert.doesNotMatch(j.body, FORBIDDEN_RE);
    assert.equal(j.headers['X-Robots-Tag'], 'noindex', 'no receipt here yet: still noindex, whatever GitHub shows');
    const page = createStandingResponse({loginParam: 'octo-dev', store, origin: h.origin, isGitBillsHost: h.isGitBillsHost, now: T0, githubPublicRecord: rec});
    const html = page.body;
    for (const s of ['<h2 id="github-head">Public Open-Source Track Record (GitHub)</h2>', '<span class="stage stage-open">Proven contributor</span>',
      '<span class="label">External merged PRs</span><span class="index-amount">42</span>', '<span class="label">External merge rate</span><span class="index-amount">93%</span>',
      '<span class="label">7-day PR velocity</span><span class="index-amount">4</span>', '<span class="label">Closed unmerged</span><span class="index-amount">3</span>',
      '<a href="https://github.com/astral-sh/uv/pull/9012">astral-sh/uv#9012</a>', `<a href="${h.prefix}/astral-sh/uv/pull/9012">Receipt on GitBills</a>`,
      `<a href="${h.prefix}/huggingface/%74%6F%6B%65%6Eizers/pull/77">`, 'huggingface/[omitted]izers#77', '<td>Fix the token offsets</td>',
      '<pre class="bill-cmd" aria-label="Markdown standing receipt"><code>', 'not commit-pinned GitBills receipts', 'by @octo-dev in public, unarchived repositories',
      'No GitBills receipts yet. GitHub&#39;s public search shows 42 merged pull requests by this login in repositories of other owners (93% of 45 resolved)']) {
      assert.ok(html.includes(s), `${h.name}: ${s}`);
    }
    // W83, day 0 (no GitBills record yet): the record leads, then its badge, then the GitBills counts (all zero).
    assert.ok(html.indexOf('github-head') < html.indexOf('badge-head') && html.indexOf('badge-head') < html.indexOf('counts-head'),
      'the record leads, then the badge, then the zero counts');
    assert.doesNotMatch(html, /<script|\sstyle=|\son[a-z]+=/i);
    // As Wave 80's pages: valun.tech's own product nav names its network; everything else holds no forbidden word.
    const nav = h.isGitBillsHost ? gitBillsNav('/contributors') : productNav('/contributors');
    assert.ok(html.includes(nav), `${h.name}: the host's own nav`);
    assert.doesNotMatch((h.isGitBillsHost ? html : html.split(nav).join('')).replace('<td>Fix the token offsets</td>', ''), FORBIDDEN_RE);
    // The shared nav writes its separators as a literal middle dot; the page's own text is plain ASCII.
    assert.match(/<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)[1], /^[\x09\x0a\x20-\x7e]*$/);
    assert.equal(page.headers['Content-Security-Policy'], STANDING_CSP);
  }
  // A burst: the pill, the warning and the badge.
  const burst = buildGitHubPublicRecord('slop-bot-9000', {mergedTotal: 2, closedUnmergedTotal: 40, recent7dTotal: 31, now: T0});
  const bhtml = createStandingResponse({loginParam: 'slop-bot-9000', store, now: T0, githubPublicRecord: burst}).body;
  for (const s of ['<span class="stage verdict-flagged">High volume, low merge rate</span> <span class="stage verdict-flagged">Burst warning</span>',
    '<p class="ended"><strong>Burst warning.</strong> 31 pull requests opened in the last 7 days at a merge rate under 25%', '<strong class="ended">burst warning</strong>'])
    assert.ok(bhtml.includes(s), s);
  // A login holding a forbidden word: shown as [omitted], linked percent-encoded, still no forbidden word anywhere.
  const tm = buildGitHubPublicRecord('tokenmaster', {mergedTotal: 3, closedUnmergedTotal: 1, recent7dTotal: 0, mergedItems: [item('a/b', 1, 'x', '2026-12-01T00:00:00Z', 'tokenmaster')], now: T0});
  for (const query of ['', 'format=json']) {
    const r = createStandingResponse({loginParam: 'tokenmaster', query, store, now: T0, githubPublicRecord: tm});
    assert.doesNotMatch(r.body, FORBIDDEN_RE, query || 'html');
    assert.equal(r.payload.github_public_record.login, 'tokenmaster');
  }
  // A record with no activity: kept in the JSON, no section on the page.
  const quiet = buildGitHubPublicRecord('quiet-dev', {mergedTotal: 0, closedUnmergedTotal: 0, recent7dTotal: 0, now: T0});
  assert.equal(createStandingResponse({loginParam: 'quiet-dev', query: 'format=json', store, now: T0, githubPublicRecord: quiet}).payload.github_public_record.standing_tier, 'newcomer');
  assert.equal(createStandingResponse({loginParam: 'quiet-dev', store, now: T0, githubPublicRecord: quiet}).body.includes('github-head'), false);
  // A stale record says so.
  assert.ok(createStandingResponse({loginParam: 'octo-dev', store, now: T0, githubPublicRecord: {...rec, stale: true}}).body
    .includes('GitHub could not be read just now: these counts are from the last read.'));
});

test('W82 a record about another login, or whose rate, burst or tier its counts do not give, is left out; samples of the login\'s own repositories too', () => {
  const store = createStandingStore();
  const rec = octoRecord();
  const show = githubPublicRecord => createStandingResponse({loginParam: 'octo-dev', query: 'format=json', store, now: T0, githubPublicRecord}).payload.github_public_record;
  assert.ok(show(rec));
  assert.ok(show({...rec, login: 'OCTO-DEV'}), 'the login in any case');
  const forged = [{...rec, login: 'someone-else'}, {...rec, external_merge_rate: 0.99}, {...rec, external_merged_prs: 1, external_resolved_prs: 4},
    {...rec, burst_warning: true}, {...rec, standing_tier: 'newcomer'}, {...rec, protocol: 'gitbills-github-record/2'}, {...rec, external_resolved_prs: 999},
    {...rec, external_merged_prs: -1}, {...rec, recent_7d_external_prs: 1.5}, {...rec, checked_at: 'yesterday'}, 'a string', 42, [rec], {}];
  for (const f of forged) assert.equal(show(f), null, JSON.stringify(f).slice(0, 120));
  const own = {...rec, recent_external_merges: [...rec.recent_external_merges, {repo: 'octo-dev/mine', pr_number: 3, title: 't', merged_at: '2026-12-03T00:00:00Z'},
    {repo: 'a/../b', pr_number: 1, title: 't', merged_at: '2026-12-03T00:00:00Z'}, {repo: 'ok/repo', pr_number: 0, title: 't', merged_at: '2026-12-03T00:00:00Z'}]};
  assert.deepEqual(show(own).recent_external_merges.map(s => s.repo), ['astral-sh/uv', 'huggingface/tokenizers', 'rust-lang/rust']);
});

test('W82 GET /api/v1/standing/<login>: the passport as JSON (CORS *), format=json at most, JSON refusals that echo nothing; standingPassportLogin', () => {
  const store = createStandingStore();
  const rec = octoRecord();
  for (const query of [undefined, '', 'format=json', 'utm_source=x', new URLSearchParams([['format', 'json']])]) {
    const r = createStandingApiResponse({loginParam: 'octo-dev', query, store, now: T0, githubPublicRecord: rec});
    assert.deepEqual([r.status, r.headers['Content-Type'], r.headers['Access-Control-Allow-Origin']], [200, 'application/json; charset=utf-8', '*'], String(query));
    assert.equal(r.payload.github_public_record.external_merged_prs, 42);
    assert.deepEqual(JSON.parse(r.body), JSON.parse(createStandingResponse({loginParam: 'octo-dev', query: 'format=json', store, now: T0, githubPublicRecord: rec}).body));
  }
  for (const query of ['format=html', 'page=2', 'format=json&format=json', 'x=1']) {
    const r = createStandingApiResponse({loginParam: 'octo-dev', query, store, now: T0});
    assert.deepEqual([r.status, JSON.parse(r.body).error, r.headers['Cache-Control']], [400, 'invalid_query', 'no-store'], query);
  }
  for (const loginParam of ['-bad-', `${'a'.repeat(40)}`, '%3Cscript%3E', 'a%2Fb']) {
    const r = createStandingApiResponse({loginParam, store, now: T0});
    assert.deepEqual([r.status, JSON.parse(r.body).error], [400, 'invalid_login'], loginParam);
    assert.equal(r.body.includes(loginParam), false, 'echoes nothing');
  }
  assert.equal(standingPassportLogin({loginParam: 'octo-dev'}), 'octo-dev');
  assert.equal(standingPassportLogin({loginParam: '%6Fcto-dev', query: 'format=html'}), 'octo-dev');
  assert.equal(standingPassportLogin({loginParam: 'octo-dev', query: 'format=xml'}), null);
  assert.equal(standingPassportLogin({loginParam: 'octo-dev', query: 'format=html', api: true}), null);
  assert.equal(standingPassportLogin({loginParam: 'octo-dev', query: 'page=1'}), null, 'a passport takes no page');
  assert.equal(standingPassportLogin({loginParam: '-bad-'}), null);
  assert.equal(standingPassportLogin({loginParam: null}), null);
});

test('W82 the standing card: with no verified merge, GitHub\'s counts instead of zeros; receipts win; one card per set of counts', () => {
  const store = createStandingStore();
  const rec = octoRecord();
  const zero = createStandingCardResponse({loginParam: 'octo-dev', store, now: T0});
  const live = createStandingCardResponse({loginParam: 'octo-dev', store, now: T0, githubPublicRecord: rec});
  assertPng(live.body, 'the GitHub card');
  assert.equal(live.status, 200);
  assert.ok(!live.body.equals(zero.body), 'not the card of zeros');
  assert.equal(live.headers.ETag, `"${crypto.createHash('sha256').update(live.body).digest('hex')}"`);
  const later = createStandingCardResponse({loginParam: 'octo-dev', store, now: T0 + 60_000, githubPublicRecord: octoRecord(T0 + 60_000)});
  assert.equal(later.body, live.body, 'the same counts: the same card, from the cache');
  const counts = {external_merged_prs: 42, external_closed_unmerged_prs: 3, external_resolved_prs: 45, external_merge_rate: 0.9333, recent_7d_external_prs: 4,
    burst_warning: false, standing_tier: 'proven_contributor'};
  assert.ok(live.body.equals(renderStandingPng({login: 'octo-dev', github_public_record: counts})), 'the card draws the counts and tier, nothing else');
  assert.equal(renderStandingOgPng, renderStandingPng);
  const burst = renderStandingPng({login: 'slop-bot-9000', github_public_record: {...counts, external_merged_prs: 2, external_closed_unmerged_prs: 40,
    external_resolved_prs: 42, recent_7d_external_prs: 31, burst_warning: true, standing_tier: 'high_volume_low_merge'}});
  assertPng(burst, 'the burst card');
  assert.ok(!burst.equals(renderStandingPng({login: 'slop-bot-9000', github_public_record: {...counts, external_merged_prs: 2, external_closed_unmerged_prs: 40,
    external_resolved_prs: 42, recent_7d_external_prs: 31, burst_warning: false, standing_tier: 'high_volume_low_merge'}})), 'the burst is drawn');
  // Receipts win: a login with a verified merge draws its receipts' card whatever GitHub says.
  recordVerifiedMergeReceipt(store, {login: 'octo-dev', repo: 'acme/demo', prNumber: 1, headSha: 'a'.repeat(40), diffSha256: 'b'.repeat(64), now: T0});
  assert.ok(createStandingCardResponse({loginParam: 'octo-dev', store, now: T0, githubPublicRecord: rec}).body
    .equals(createStandingCardResponse({loginParam: 'octo-dev', store, now: T0}).body));
  assert.ok(renderStandingPng({login: 'x', stats: {merged_prs: 1}, github_public_record: counts}).equals(renderStandingPng({login: 'x', stats: {merged_prs: 1}})));
  // No activity, a malformed record, or one about another login: the card of zeros.
  const quiet = buildGitHubPublicRecord('quiet-dev', {mergedTotal: 0, closedUnmergedTotal: 0, recent7dTotal: 9, now: T0});
  assert.ok(createStandingCardResponse({loginParam: 'quiet-dev', store, now: T0, githubPublicRecord: quiet}).body
    .equals(createStandingCardResponse({loginParam: 'quiet-dev', store, now: T0}).body));
  assert.ok(createStandingCardResponse({loginParam: 'quiet-dev', store, now: T0, githubPublicRecord: rec}).body
    .equals(createStandingCardResponse({loginParam: 'quiet-dev', store, now: T0}).body), 'octo-dev\'s record is not quiet-dev\'s');
  for (const bad of [{...counts, standing_tier: 'genius'}, {...counts, external_merged_prs: -1}, {...counts, external_merged_prs: '42'}, null, 'x'])
    assert.ok(renderStandingPng({login: 'x', github_public_record: bad}).equals(renderStandingPng({login: 'x'})), JSON.stringify(bad));
  assert.ok(renderStandingPng({login: 'wallet-fan', github_public_record: counts}).equals(renderStandingPng({github_public_record: counts})),
    'a login holding a forbidden word is not drawn');
  assert.equal(createStandingCardResponse({loginParam: '-bad-', store, githubPublicRecord: rec}).status, 400);
});

// ======================================================================================================================
// Over HTTP
// ======================================================================================================================
function startServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
  });
}
const stopServer = server => new Promise(resolve => server.close(resolve));
function req(port, method, reqPath, {host = 'gitbills.com', headers = {}} = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: {Host: host, ...headers}}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks), text = raw.toString('utf8');
        let parsed = null;
        try { parsed = JSON.parse(text); } catch { /* not JSON */ }
        resolve({status: res.statusCode, headers: res.headers, raw, text, json: parsed});
      });
    });
    r.on('error', reject);
    r.end();
  });
}
function stubPilot() {
  return {s: {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
    generation: 1, mode: 'off', saves: 0, now: () => Date.now(), save() { this.saves++; }, byHandle: () => null, byPubkey: () => null};
}
async function networkServer(cfg) {
  const routes = createPilotRoutes({pilot: stubPilot(), cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 10_000, ...cfg}});
  return startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
}

test('W82 over HTTP: the passport, its JSON, /api/v1/standing/<login> and the card carry the public GitHub record; repeats search nothing; GitHub down is a 200 with no record', async () => {
  const gh = searchGitHub(OCTO);
  const {server, port} = await networkServer({fetchImpl: gh});
  try {
    const page = await req(port, 'GET', '/contributors/octo-dev');
    assert.deepEqual([page.status, page.headers['content-security-policy']], [200, STANDING_CSP]);
    for (const s of ['Public Open-Source Track Record (GitHub)', '<a href="/astral-sh/uv/pull/9012">Receipt on GitBills</a>', 'tier proven contributor'])
      assert.ok(page.text.includes(s), s);
    assert.ok(page.text.includes('<td>Fix the token offsets</td>'));
    assert.doesNotMatch(page.text.replace('<td>Fix the token offsets</td>', ''), FORBIDDEN_RE);
    assert.equal(gh.calls.length, 3, 'three searches');
    const j = await req(port, 'GET', '/contributors/octo-dev?format=json');
    assert.deepEqual([j.json.github_public_record.external_merged_prs, j.json.stats.merged_prs, j.json.known], [42, 0, false]);
    const api = await req(port, 'GET', '/api/v1/standing/octo-dev');
    assert.deepEqual([api.status, api.headers['access-control-allow-origin'], api.json.github_public_record.standing_tier], [200, '*', 'proven_contributor']);
    const valun = await req(port, 'GET', '/api/v1/standing/octo-dev', {host: 'valun.tech'});
    assert.equal(valun.json.github_public_record.recent_external_merges[0].gitbills_url, 'https://valun.tech/gitbills/astral-sh/uv/pull/9012');
    const headOnly = await req(port, 'HEAD', '/api/v1/standing/octo-dev');
    assert.deepEqual([headOnly.status, headOnly.raw.length], [200, 0]);
    const card = await req(port, 'GET', '/og/standing/octo-dev.png');
    assertPng(card.raw, 'the passport card');
    assert.equal(gh.calls.length, 3, 'every view above read the one kept record');
    const nobody = await req(port, 'GET', '/og/standing/nobody-here.png');
    assert.ok(!nobody.raw.equals(card.raw), 'a login GitHub does not know draws the card of zeros');
    assert.equal(gh.calls.length, 6);
    const before = gh.calls.length;
    for (const p of ['/contributors/-bad-', '/contributors/octo-dev?format=xml', '/api/v1/standing/-bad-', '/api/v1/standing/octo-dev?format=html',
      '/api/v1/standing/octo-dev?x=1', '/og/standing/-bad-.png']) assert.equal((await req(port, 'GET', p)).status, 400, p);
    assert.equal((await req(port, 'GET', '/contributors')).status, 200);
    assert.equal(gh.calls.length, before, 'a refusal and the directory read nothing from GitHub');
    gh.mode = () => json(503, {message: 'unavailable'});
    const down = await req(port, 'GET', '/contributors/new-dev?format=json');
    assert.deepEqual([down.status, down.json.github_public_record, down.json.known], [200, null, false], 'never a 503 for GitHub');
    assert.equal((await req(port, 'GET', '/contributors/new-dev')).status, 200);
    assert.equal((await req(port, 'GET', '/api/v1/standing/new-dev')).status, 200);
    assertPng((await req(port, 'GET', '/og/standing/new-dev.png')).raw, 'the card while GitHub is down');
  } finally {
    await stopServer(server);
  }
});

test('W82 over HTTP: a slow GitHub never holds a page past its wait; cfg.githubPublicStanding false reads nothing; the record without the network too', async () => {
  const slow = searchGitHub(OCTO, {delayMs: 400});
  const a = await networkServer({fetchImpl: slow, githubStandingWaitMs: 40});
  try {
    const started = Date.now();
    const page = await req(a.port, 'GET', '/contributors/octo-dev?format=json');
    assert.deepEqual([page.status, page.json.github_public_record], [200, null]);
    assert.ok(Date.now() - started < 350, `answered in ${Date.now() - started} ms`);
    await new Promise(resolve => setTimeout(resolve, 500));
    assert.equal((await req(a.port, 'GET', '/contributors/octo-dev?format=json')).json.github_public_record.external_merged_prs, 42, 'the read went on');
  } finally {
    await stopServer(a.server);
  }
  const quiet = searchGitHub(OCTO);
  const b = await networkServer({fetchImpl: quiet, githubPublicStanding: false});
  try {
    assert.equal((await req(b.port, 'GET', '/contributors/octo-dev?format=json')).json.github_public_record, null);
    assert.equal((await req(b.port, 'GET', '/api/v1/standing/octo-dev')).json.github_public_record, null);
    assert.equal(quiet.calls.length, 0);
  } finally {
    await stopServer(b.server);
  }
  const offline = searchGitHub(OCTO);
  const c = await startServer(createHandler({service: {}, mcp: {}, cfg: {fetchImpl: offline}, publicDir: PUBLIC_DIR, pilotRoutes: null}));
  try {
    const passport = await req(c.port, 'GET', '/contributors/octo-dev?format=json');
    assert.deepEqual([passport.status, passport.json.known, passport.json.github_public_record.external_merged_prs], [200, false, 42]);
    const api = await req(c.port, 'GET', '/api/v1/standing/octo-dev', {host: 'valun.tech'});
    assert.deepEqual([api.status, api.headers['access-control-allow-origin'], api.json.github_public_record.recent_external_merges[0].gitbills_url],
      [200, '*', 'https://valun.tech/gitbills/astral-sh/uv/pull/9012']);
    assertPng((await req(c.port, 'GET', '/og/standing/octo-dev.png')).raw, 'the offline card');
    assert.ok((await req(c.port, 'GET', '/gitbills/contributors/octo-dev', {host: 'valun.tech'})).text.includes('Public Open-Source Track Record (GitHub)'));
    assert.equal(offline.calls.length, 3);
    assert.equal((await req(c.port, 'GET', '/api/v1/standing/-bad-')).status, 400);
  } finally {
    await stopServer(c.server);
  }
});

// ======================================================================================================================
// Hygiene, docs and CI
// ======================================================================================================================
test('W82 source hygiene: plain ASCII, no invisible character, none of the publishing script\'s private words, clean under the 14 static rules', t => {
  const files = ['lib/pilot/github-public-fetch.mjs', 'lib/pilot/gitbills-standing.mjs', 'lib/pilot/gitbills-png-og.mjs', 'lib/http.mjs',
    'test/wave82-public-fetch-and-live-standing.unit.test.mjs'];
  for (const f of files) {
    const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
    assert.match(text, /^[\x09\x0a\x20-\x7e]*$/, `${f}: plain ASCII`);
    const lines = text.split('\n');
    const diff = `diff --git a/${f} b/${f}\nnew file mode 100644\n--- /dev/null\n+++ b/${f}\n@@ -0,0 +1,${lines.length} @@\n${lines.map(l => `+${l}`).join('\n')}\n`;
    assert.deepEqual(runDeepStaticSignals(diff).signals, [], f);
  }
  for (const f of ['lib/pilot/gate-eval.mjs', 'lib/pilot/gitbills-triage.mjs', 'lib/pilot/http.mjs']) {
    const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
    const lines = text.split('\n');
    const diff = `diff --git a/${f} b/${f}\nnew file mode 100644\n--- /dev/null\n+++ b/${f}\n@@ -0,0 +1,${lines.length} @@\n${lines.map(l => `+${l}`).join('\n')}\n`;
    assert.deepEqual(runDeepStaticSignals(diff).signals, [], f);
  }
  const fetchSrc = fs.readFileSync(path.join(ROOT, 'lib/pilot/github-public-fetch.mjs'), 'utf8');
  assert.deepEqual([...fetchSrc.matchAll(/^import .* from '([^']+)';$/gm)].map(m => m[1]), ['./gitbills-github-app.mjs'], 'no import cycle with gate-eval.mjs');
  assert.doesNotMatch(fetchSrc, /new PilotError|['"]rate_limited['"]/, 'no new refusal codes');
  assert.doesNotMatch(fetchSrc, /contents:\s*'read'|pull_requests:\s*'(?:read|write)'/, 'never asks for contents or pull requests');
  const own = fs.readFileSync(new URL(import.meta.url), 'utf8');
  const words = [['Sup', 'erior'], ['valun-fix', '-inbox'], ['fitzss/valun', '-app'], ['anti', 'gravity'], ['C:/Users/', 'fitzd'], ['Grok', ' bot'], ['fitzdoud', '@']]
    .map(p => p.join(''));
  // The docs' own Wave 82 section (older sections name the dev machine, which the publishing script redacts).
  const docs = fs.readFileSync(path.join(ROOT, 'docs', 'PILOT-API.md'), 'utf8');
  const w82 = docs.slice(docs.indexOf('## Wave 82'));
  assert.ok(w82.length > 1000, 'the Wave 82 section');
  for (const [f, text] of [...files.map(f => [f, fs.readFileSync(path.join(ROOT, f), 'utf8')]), ['docs/PILOT-API.md (Wave 82)', w82]]) {
    for (const word of words) assert.ok(!text.toLowerCase().includes(word.toLowerCase()), `${f} holds a private word`);
  }
  assert.match(w82, /^[\x09\x0a\x20-\x7e]*$/, 'the Wave 82 docs are plain ASCII');
  void own;
  const script = path.join(ROOT, 'scripts', 'ops', 'sync-open.py');
  if (!fs.existsSync(script)) { t.skip('the publishing script is not part of this copy'); return; }
  const py = fs.readFileSync(script, 'utf8');
  const leaks = [...(/^LEAKS = \[([^\]]*)\]/m.exec(py)?.[1] ?? '').matchAll(/'((?:[^'\\]|\\.)*)'/g)].map(m => m[1].replace(/\\\\/g, '\\'));
  const added = [...(/^ADDED_LEAKS = \[([\s\S]*?)^\]/m.exec(py)?.[1] ?? '').matchAll(/r'((?:[^'\\]|\\.)*)'/g)].map(m => new RegExp(m[1], 'i'));
  assert.ok(leaks.length >= 8 && added.length >= 8, `the lists were read: ${leaks.length}, ${added.length}`);
  for (const f of files) {
    const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
    for (const word of leaks) assert.ok(!text.includes(word), `${f} holds a private word`);
    for (const re of added) assert.doesNotMatch(text, re, f);
  }
});

test('W82 docs and CI: PILOT-API.md names the fetch, the credential order, the record, the route and the card; CI runs this file', () => {
  const doc = fs.readFileSync(path.join(ROOT, 'docs', 'PILOT-API.md'), 'utf8');
  for (const s of ['`github-public-fetch/1`', '`gitbills-github-record/1`', '`GET /api/v1/standing/{login}`', '`GITBILLS_PUBLIC_GITHUB_TOKEN`',
    '`GITBILLS_GITHUB_APP_ID`', '`GITBILLS_GITHUB_APP_PRIVATE_KEY`', '`{"permissions":{"metadata":"read"}}`', '`If-None-Match`', 'stale-if-error',
    '`x-gitbills-public-cache: hit`', 'Public Open-Source Track Record (GitHub)', '`high_volume_low_merge`', '`proven_contributor`', '`emerging_contributor`',
    '`newcomer`', '`cfg.githubPublicStanding: false`', '`GITHUB_TOKEN`', '`/og/standing/{login}.png`'])
    assert.ok(doc.includes(s), `PILOT-API.md: ${s}`);
  const ci = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.ok(ci.includes('test/wave82-public-fetch-and-live-standing.unit.test.mjs'), 'ci.yml runs this file');
});
