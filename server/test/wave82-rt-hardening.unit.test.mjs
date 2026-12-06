// Wave 82 red-team hardening (W82-RT) of lib/pilot/github-public-fetch.mjs and the readers behind it:
//   - RT-1: a JSON body GitHub writes as `"private": true` (with a space, as its REST API spaces it) is never kept;
//   - RT-2: a credentialed read GitHub refuses 403 for any reason but its limit goes once more with no credential, so a
//     private repository the App's metadata grant can see answers as an anonymous read does (404), never as a refusal
//     a visitor could tell from a missing repository by; the credential is kept;
//   - RT-3: a read shared by callers in flight is never aborted by one caller's signal or timeout, and a read every
//     caller left that then fails leaves no unhandled rejection;
//   - RT-4: the URL gate, the repo scan and triage hold W73-01 against the public fetch's own credential as against a
//     token of their own (publicFetchMayAuthenticate): metadata before any diff, every pull request naming its base
//     repository public, and an empty queue's repository saying itself that it is public;
//   - RT-5: a standing search hit that names a repository (or itself) as not public is never a sample.
// Every credential here is made at run time. This file is plain ASCII.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createPublicGitHubFetch, publicFetchMayAuthenticate, PUBLIC_CACHE_HEADER} from '../lib/pilot/github-public-fetch.mjs';
import {fetchPublicGithubPr, parseGithubPrUrl, scanPublicGithubRepoQueue} from '../lib/pilot/gate-eval.mjs';
import {triagePublicGithubRepo} from '../lib/pilot/gitbills-triage.mjs';
import {buildGitHubPublicRecord} from '../lib/pilot/gitbills-standing.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const T0 = Date.parse('2026-12-06T12:00:00Z');
const API = 'https://api.github.com';
const json = (status, value, headers = {}, space = 0) => new Response(JSON.stringify(value, null, space),
  {status, headers: {'content-type': 'application/json; charset=utf-8', ...headers}});
// GitHub's REST API spaces its JSON ("private": true): the bodies below are written the same way.
const pretty = (status, value, headers = {}) => json(status, value, headers, 2);
function scripted(answer) {
  const calls = [];
  const fake = async (url, init = {}) => {
    calls.push({url: String(url), method: init.method ?? 'GET', headers: {...(init.headers ?? {})}, signal: init.signal ?? null});
    return answer(new URL(String(url)), init, calls.length);
  };
  fake.calls = calls;
  return fake;
}
const githubValue = (prefix, unit) => `${prefix}_${unit.repeat(Math.ceil(36 / unit.length)).slice(0, 36)}`;
const TOKEN = githubValue('ghp', 'W82r');
// A public credential GitHub accepts with no repo scope (GET /rate_limit), over a fake GitHub.
const withToken = gh => createPublicGitHubFetch({fetchImpl: gh, auth: {token: TOKEN}, clock: () => T0});
const authOf = c => c.headers.authorization ?? null;
const pathOf = c => new URL(c.url).pathname;
const reads = gh => gh.calls.filter(c => pathOf(c) !== '/rate_limit');
const rejectsWith = (promise, code, status) => assert.rejects(promise, err => err?.code === code && err?.status === status, `${code} ${status}`);
// GitHub as an App's metadata grant sees it: a private repository of the installation is refused 403 to the credential and
// is missing (404) to anyone else.
const privateToCredential = (init, ok) => (init.headers.authorization ? pretty(403, {message: 'Resource not accessible by integration'})
  : ok ?? pretty(404, {message: 'Not Found'}));
const repoObject = (fullName, isPrivate) => ({full_name: fullName, private: isPrivate, visibility: isPrivate ? 'private' : 'public', default_branch: 'main'});
const prObject = (fullName, number, base = repoObject(fullName, false)) => ({number, title: `change ${number}`, state: 'open', user: {login: 'someone', type: 'User'},
  author_association: 'NONE', draft: false, head: {sha: 'a'.repeat(40), ref: 'feature'}, base: {sha: 'b'.repeat(40), ref: 'main', repo: base}});

// ======================================================================================================================
// RT-1: GitHub's spacing
// ======================================================================================================================
test('W82-RT-1: a private or internal answer is never kept, as GitHub spaces it ("private": true) or not; text that only quotes it is', async () => {
  const gh = scripted(u => {
    const name = u.pathname.split('/').pop();
    if (name === 'spaced') return pretty(200, {id: 1, full_name: 'acme/spaced', private: true}, {etag: 'W/"s"'});
    if (name === 'tabbed') return new Response('{"id":2,"private"\t:\ttrue}', {status: 200, headers: {'content-type': 'application/json', etag: 'W/"t"'}});
    if (name === 'internal') return pretty(200, {id: 3, private: false, visibility: 'internal'}, {etag: 'W/"i"'});
    if (name === 'quoted') return pretty(200, {id: 4, private: false, visibility: 'public', description: 'set "private": true in your config'}, {etag: 'W/"q"'});
    return pretty(200, {id: 5, private: false, visibility: 'public'}, {etag: 'W/"p"'});
  });
  const pub = createPublicGitHubFetch({fetchImpl: gh});
  const kinds = ['spaced', 'tabbed', 'internal', 'quoted', 'public'];
  for (const name of kinds) {
    for (let i = 0; i < 2; i++) {
      const r = await pub(`${API}/repos/acme/${name}`);
      assert.equal(r.status, 200);
      await r.text();
    }
  }
  const count = name => gh.calls.filter(c => c.url.endsWith(`/${name}`)).length;
  assert.deepEqual(kinds.map(count), [2, 2, 2, 1, 1], 'private and internal are read each time; a public body that quotes the words is kept');
  assert.equal(pub.stats().entries, 2);
});

// ======================================================================================================================
// RT-2: a credentialed refusal answers as an anonymous read
// ======================================================================================================================
test('W82-RT-2: a credentialed 403 that is not GitHub\'s limit goes once more with no credential (404 for a private repository); the credential is kept', async () => {
  const gh = scripted((u, init) => {
    if (u.pathname === '/rate_limit') return new Response('{}', {status: 200, headers: {'x-oauth-scopes': ''}});
    if (u.pathname === '/repos/acme/secret/pulls') return privateToCredential(init);
    if (u.pathname === '/repos/acme/public-but-refused') return privateToCredential(init, pretty(200, [{number: 1}]));
    if (u.pathname === '/repos/acme/limited-text') return pretty(403, {message: 'API rate limit exceeded for installation ID 7.'});
    if (u.pathname === '/repos/acme/limited-header') return pretty(403, {message: 'Forbidden'}, {'x-ratelimit-remaining': '0'});
    if (u.pathname === '/repos/acme/limited-retry') return pretty(403, {message: 'You have triggered an abuse detection mechanism.'}, {'retry-after': '60'});
    return pretty(200, {id: 1, private: false});
  });
  const pub = withToken(gh);
  // A private repository of the installation: 404, as a visitor without the credential is told.
  const r = await pub(`${API}/repos/acme/secret/pulls?state=open`);
  assert.equal(r.status, 404);
  assert.equal((await r.json()).message, 'Not Found');
  assert.deepEqual(reads(gh).map(authOf), [`Bearer ${TOKEN}`, null]);
  // A public resource the credential may not read is still read, with no credential.
  const p = await pub(`${API}/repos/acme/public-but-refused`);
  assert.deepEqual([p.status, await p.json()], [200, [{number: 1}]]);
  assert.equal(p.headers.get(PUBLIC_CACHE_HEADER), 'miss');
  // The credential is kept: the next read carries it, and it was checked once.
  await (await pub(`${API}/repos/acme/next`)).text();
  assert.equal(authOf(gh.calls.at(-1)), `Bearer ${TOKEN}`);
  assert.equal(pub.credential(), 'token');
  assert.equal(gh.calls.filter(c => pathOf(c) === '/rate_limit').length, 1);
  // GitHub's limit is never sent again: by its words, x-ratelimit-remaining: 0 or Retry-After. Its body still reaches
  // the caller.
  for (const name of ['limited-text', 'limited-header', 'limited-retry']) {
    const before = gh.calls.length;
    const l = await pub(`${API}/repos/acme/${name}`);
    assert.equal(l.status, 403, name);
    assert.ok((await l.json()).message.length > 0, name);
    assert.deepEqual(gh.calls.slice(before).map(authOf), [`Bearer ${TOKEN}`], `${name}: one read, with the credential`);
  }
  assert.equal(pub.stats().credential_refusals, 2);
  // The server's anonymous limit spent (or GitHub failing that read): still the 404 a visitor is told for a private
  // repository, never a "limited" a missing repository would not give.
  for (const anonymous of [() => pretty(403, {message: 'API rate limit exceeded for 203.0.113.9.'}, {'x-ratelimit-remaining': '0'}),
    () => pretty(429, {message: 'slow down'}, {'retry-after': '60'}), () => pretty(502, {message: 'Bad Gateway'}), () => { throw new TypeError('socket hang up'); }]) {
    const spent = scripted((u, init) => {
      if (u.pathname === '/rate_limit') return new Response('{}', {status: 200});
      return init.headers.authorization ? pretty(403, {message: 'Resource not accessible by integration'}) : anonymous();
    });
    const s = await withToken(spent)(`${API}/repos/acme/secret/pulls`);
    assert.equal(s.status, 404, String(anonymous));
    assert.deepEqual(reads(spent).map(authOf), [`Bearer ${TOKEN}`, null]);
  }
  // With no credential, a 403 is GitHub's answer as it was: nothing is sent again.
  const bare = scripted((u, init) => privateToCredential({headers: {authorization: 'x'}}));
  const none = createPublicGitHubFetch({fetchImpl: bare});
  assert.equal((await none(`${API}/repos/acme/secret/pulls`)).status, 403);
  assert.equal(bare.calls.length, 1);
});

test('W82-RT-2: the App grant, too: a 403 for a private repository of its installation is a 404, with no new grant minted', async () => {
  const {privateKey} = crypto.generateKeyPairSync('rsa', {modulusLength: 2048});
  const pem = privateKey.export({type: 'pkcs1', format: 'pem'});
  let minted = 0;
  const gh = scripted((u, init) => {
    if (u.pathname === '/app/installations') return json(200, [{id: 9, suspended_at: null}]);
    if (init.method === 'POST') {
      minted++;
      return json(201, {token: githubValue('ghs', `m${minted}`), expires_at: new Date(T0 + 3_600_000).toISOString(), permissions: {metadata: 'read'}});
    }
    if (u.pathname.startsWith('/repos/owner/private-repo/')) return privateToCredential(init);
    return pretty(200, {id: 1, private: false});
  });
  const pub = createPublicGitHubFetch({fetchImpl: gh, auth: {appId: '4242', privateKeyPem: pem}, clock: () => T0});
  assert.equal((await pub(`${API}/repos/owner/private-repo/pulls`)).status, 404);
  assert.equal((await pub(`${API}/repos/owner/private-repo/contents/README.md`)).status, 404);
  await (await pub(`${API}/repos/owner/public-repo`)).text();
  assert.equal(minted, 1, 'the grant is kept');
  assert.equal(authOf(gh.calls.at(-1)), `Bearer ${githubValue('ghs', 'm1')}`);
  for (const c of gh.calls.filter(x => x.method === 'POST')) assert.equal(c.url, `${API}/app/installations/9/access_tokens`);
});

// ======================================================================================================================
// RT-3: shared reads and aborts
// ======================================================================================================================
test('W82-RT-3: one caller\'s timeout never aborts a read shared in flight; a read every caller left that then fails is no unhandled rejection', async () => {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const gh = scripted(async () => { await gate; return json(200, {shared: true}, {etag: 'W/"s"'}); });
  const pub = createPublicGitHubFetch({fetchImpl: gh});
  const url = `${API}/repos/acme/demo/pulls/1`;
  const a = pub(url, {signal: AbortSignal.timeout(25)});
  const b = pub(url);
  const c = pub(url, {signal: new AbortController().signal});
  await assert.rejects(a, err => err?.name === 'TimeoutError', 'A leaves at its own timeout');
  assert.equal(gh.calls.length, 1, 'one read for the three');
  assert.equal(gh.calls[0].signal.aborted, false, 'A\'s timeout never reached the shared read');
  release();
  const [rb, rc] = await Promise.all([b, c]);
  assert.deepEqual([await rb.json(), await rc.json()], [{shared: true}, {shared: true}]);
  assert.equal((await pub(url)).headers.get(PUBLIC_CACHE_HEADER), 'hit', 'the read filled the cache for the next caller');

  let fail;
  const failing = new Promise((_, reject) => { fail = reject; });
  const broken = scripted(() => failing);
  const pub2 = createPublicGitHubFetch({fetchImpl: broken});
  const unhandled = [];
  const onUnhandled = reason => { unhandled.push(reason); };
  process.on('unhandledRejection', onUnhandled);
  try {
    const left = new AbortController();
    const pending = [pub2(url, {signal: left.signal}), pub2(url, {signal: left.signal})];
    left.abort();
    for (const p of pending) await assert.rejects(p, err => err?.name === 'AbortError');
    fail(new TypeError('socket hang up'));
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.deepEqual(unhandled, [], 'no unhandled rejection');
    assert.equal(pub2.stats().in_flight, 0, 'the failed read is no longer in flight');
    // The next caller starts a read of its own.
    await assert.rejects(pub2(url), TypeError);
    assert.equal(broken.calls.length, 2);
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

// ======================================================================================================================
// RT-4: the readers and the public fetch's own credential
// ======================================================================================================================
test('W82-RT-4: publicFetchMayAuthenticate names an instance with a credential configured, and nothing else', () => {
  const gh = scripted(() => json(200, {}));
  assert.equal(publicFetchMayAuthenticate(createPublicGitHubFetch({fetchImpl: gh})), false);
  assert.equal(publicFetchMayAuthenticate(createPublicGitHubFetch({fetchImpl: gh, auth: {token: TOKEN}})), true);
  assert.equal(publicFetchMayAuthenticate(createPublicGitHubFetch({fetchImpl: gh, auth: {token: 'not-a-github-value'}})), false);
  for (const v of [gh, null, undefined, {credential: () => 'token'}, async () => {}]) assert.equal(publicFetchMayAuthenticate(v), false);
  const throwing = Object.assign(async () => {}, {credential: () => { throw new Error('unknown'); }});
  assert.equal(publicFetchMayAuthenticate(throwing), true, 'when it cannot tell, a credential is assumed');
  assert.equal(gh.calls.length, 0, 'asking reads nothing');
});

test('W82-RT-4 triage: a private repository of the installation is not found (never "rate limited"); an empty queue must say it is public', async () => {
  const world = ({listOf = () => [], meta = repoObject('acme/widgets', false)} = {}) => scripted((u, init) => {
    if (u.pathname === '/rate_limit') return new Response('{}', {status: 200});
    if (u.pathname === '/repos/acme/secret/pulls') return privateToCredential(init);
    if (u.pathname === '/repos/acme/widgets/pulls') return pretty(200, listOf(u));
    if (u.pathname === '/repos/acme/widgets') return meta === null ? pretty(404, {message: 'Not Found'}) : pretty(200, meta);
    return pretty(404, {message: 'Not Found'});
  });
  // 1. A private repository the credential can see but not read: as for a missing one.
  const secret = world();
  await rejectsWith(triagePublicGithubRepo(null, {repo: 'acme/secret'}, {fetchImpl: withToken(secret), now: T0}), 'repo_not_found', 404);
  assert.deepEqual(reads(secret).map(c => [pathOf(c), authOf(c)]), [['/repos/acme/secret/pulls', `Bearer ${TOKEN}`], ['/repos/acme/secret/pulls', null]]);
  // 2. An empty queue: the repository's own metadata must say public.
  const empty = world();
  const ok = await triagePublicGithubRepo(null, {repo: 'acme/widgets'}, {fetchImpl: withToken(empty), now: T0});
  assert.equal(ok.prs.length, 0);
  assert.deepEqual(reads(empty).map(pathOf), ['/repos/acme/widgets/pulls', '/repos/acme/widgets']);
  for (const meta of [repoObject('acme/widgets', true), {...repoObject('acme/widgets', false), visibility: 'internal'}, {full_name: 'acme/widgets'}, null]) {
    await rejectsWith(triagePublicGithubRepo(null, {repo: 'acme/widgets'}, {fetchImpl: withToken(world({meta})), now: T0}), 'repo_not_found', 404);
  }
  // 3. A pull request that does not name its base repository public: nothing else is read.
  const silent = world({listOf: () => [{...prObject('acme/widgets', 7), base: {sha: 'b'.repeat(40), ref: 'main', repo: {full_name: 'acme/widgets'}}}]});
  await rejectsWith(triagePublicGithubRepo(null, {repo: 'acme/widgets'}, {fetchImpl: withToken(silent), now: T0}), 'repo_not_found', 404);
  assert.deepEqual(reads(silent).map(pathOf), ['/repos/acme/widgets/pulls']);
  // A fetch with no credential reads as before: an empty queue needs no metadata read.
  const plainWorld = world();
  await triagePublicGithubRepo(null, {repo: 'acme/widgets'}, {fetchImpl: createPublicGitHubFetch({fetchImpl: plainWorld}), now: T0});
  assert.deepEqual(plainWorld.calls.map(pathOf), ['/repos/acme/widgets/pulls']);
});

test('W82-RT-4 the URL gate: with the public fetch\'s credential, the metadata says public before any diff byte is asked for', async () => {
  const world = isPrivate => scripted((u, init) => {
    if (u.pathname === '/rate_limit') return new Response('{}', {status: 200});
    if (u.pathname !== '/repos/acme/demo/pulls/42') return pretty(404, {message: 'Not Found'});
    if (init.headers.accept === 'application/vnd.github.diff') return new Response('diff --git a/x b/x\n+private bytes\n', {status: 200, headers: {'content-type': 'text/plain'}});
    return pretty(200, prObject('acme/demo', 42, repoObject('acme/demo', isPrivate)));
  });
  const parsed = parseGithubPrUrl('acme/demo#42');
  const priv = world(true);
  await rejectsWith(fetchPublicGithubPr(parsed, {fetchImpl: withToken(priv)}), 'pr_not_found', 404);
  assert.deepEqual(reads(priv).map(c => c.headers.accept), ['application/vnd.github+json'], 'no diff read for a private repository');
  const pub = world(false);
  const got = await fetchPublicGithubPr(parsed, {fetchImpl: withToken(pub)});
  assert.equal(got.diff, 'diff --git a/x b/x\n+private bytes\n');
  assert.deepEqual(reads(pub).map(c => c.headers.accept), ['application/vnd.github+json', 'application/vnd.github.diff'], 'metadata first, then the diff');
  // A private repository of the installation (403 to the credential): not found, not "rate limited".
  const refusing = scripted((u, init) => (u.pathname === '/rate_limit' ? new Response('{}', {status: 200}) : privateToCredential(init)));
  await rejectsWith(fetchPublicGithubPr(parsed, {fetchImpl: withToken(refusing)}), 'pr_not_found', 404);
});

test('W82-RT-4 the repo scan: with the public fetch\'s credential, every pull request names its repository public, and an empty list\'s repository says it', async () => {
  const world = ({list = [], meta = repoObject('acme/widgets', false)} = {}) => scripted(u => {
    if (u.pathname === '/rate_limit') return new Response('{}', {status: 200});
    if (u.pathname === '/repos/acme/widgets/pulls') return pretty(200, list);
    if (u.pathname === '/repos/acme/widgets') return meta === null ? pretty(404, {message: 'Not Found'}) : pretty(200, meta);
    return pretty(404, {message: 'Not Found'});
  });
  const ok = world();
  const scan = await scanPublicGithubRepoQueue(null, {repo: 'acme/widgets'}, {fetchImpl: withToken(ok), now: T0});
  assert.equal(scan.summary.total_scanned, 0);
  assert.deepEqual(reads(ok).map(pathOf), ['/repos/acme/widgets/pulls', '/repos/acme/widgets']);
  for (const meta of [repoObject('acme/widgets', true), {full_name: 'acme/widgets'}, null]) {
    await rejectsWith(scanPublicGithubRepoQueue(null, {repo: 'acme/widgets'}, {fetchImpl: withToken(world({meta})), now: T0}), 'repo_not_found', 404);
  }
  const silent = world({list: [{...prObject('acme/widgets', 3), base: {sha: 'b'.repeat(40), ref: 'main', repo: {full_name: 'acme/widgets'}}}]});
  await rejectsWith(scanPublicGithubRepoQueue(null, {repo: 'acme/widgets'}, {fetchImpl: withToken(silent), now: T0}), 'repo_not_found', 404);
  assert.deepEqual(reads(silent).map(pathOf), ['/repos/acme/widgets/pulls'], 'nothing read past the list');
  // With no credential at all, an empty list reads nothing more, as before.
  const plainWorld = world();
  await scanPublicGithubRepoQueue(null, {repo: 'acme/widgets'}, {fetchImpl: plainWorld, now: T0});
  assert.deepEqual(plainWorld.calls.map(pathOf), ['/repos/acme/widgets/pulls']);
});

// ======================================================================================================================
// RT-5: standing samples
// ======================================================================================================================
test('W82-RT-5: a search hit that names itself or its repository as not public is never a sample', () => {
  const hit = (repo, number, extra = {}) => ({repository_url: `${API}/repos/${repo}`, number, title: `pull ${number}`, user: {login: 'octo-dev'},
    closed_at: '2026-12-01T10:00:00Z', pull_request: {merged_at: '2026-12-01T10:00:00Z'}, ...extra});
  const items = [
    hit('astral-sh/uv', 1),
    hit('acme/private-a', 2, {repository: {full_name: 'acme/private-a', private: true}}),
    hit('acme/private-b', 3, {private: true}),
    hit('acme/internal', 4, {repository: {full_name: 'acme/internal', private: false, visibility: 'internal'}}),
    hit('acme/unsaid', 5, {repository: {full_name: 'acme/unsaid'}}),
    hit('acme/odd', 6, {repository: 'acme/odd'}),
    hit('acme/hidden', 7, {visibility: 'private'}),
    hit('nodejs/node', 8, {repository: {full_name: 'nodejs/node', private: false, visibility: 'public'}}),
  ];
  const rec = buildGitHubPublicRecord('octo-dev', {mergedTotal: 8, closedUnmergedTotal: 0, recent7dTotal: 1, mergedItems: items, now: T0});
  assert.deepEqual(rec.recent_external_merges.map(s => `${s.repo}#${s.pr_number}`).sort(), ['astral-sh/uv#1', 'nodejs/node#8']);
});

// ======================================================================================================================
// Hygiene, docs and CI
// ======================================================================================================================
test('W82-RT hygiene, docs and CI: plain ASCII, clean under the static rules, PILOT-API.md names the hardening, CI runs both Wave 82B and W82-RT files', () => {
  // gate-eval.mjs and gitbills-triage.mjs write a middle dot in their Markdown, as they did before W82-RT.
  const ascii = new Set(['lib/pilot/github-public-fetch.mjs', 'lib/pilot/gitbills-standing.mjs', 'lib/pilot/gitbills-home.mjs', 'test/wave82-rt-hardening.unit.test.mjs']);
  for (const f of [...ascii, 'lib/pilot/gate-eval.mjs', 'lib/pilot/gitbills-triage.mjs']) {
    const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
    if (ascii.has(f)) assert.match(text, /^[\x09\x0a\x20-\x7e]*$/, `${f}: plain ASCII`);
    const lines = text.split('\n');
    const diff = `diff --git a/${f} b/${f}\nnew file mode 100644\n--- /dev/null\n+++ b/${f}\n@@ -0,0 +1,${lines.length} @@\n${lines.map(l => `+${l}`).join('\n')}\n`;
    assert.deepEqual(runDeepStaticSignals(diff).signals, [], f);
  }
  const doc = fs.readFileSync(path.join(ROOT, 'docs', 'PILOT-API.md'), 'utf8');
  for (const s of ['W82-RT', 'Resource not accessible by integration', '`publicFetchMayAuthenticate`', '`"private": true`', '`contributor_markdown`',
    '`/gitbills vouch {head_sha}`', '`uvx gitbills preflight`', '`fallback_action`', 'client: "gitbills==X.Y.Z"',
    '`hermes plugins install https://github.com/fitzss/hermes-plugin-gitbills`']) {
    assert.ok(doc.includes(s), `PILOT-API.md: ${s}`);
  }
  const ci = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
  for (const f of ['test/wave82-public-fetch-and-live-standing.unit.test.mjs', 'test/wave82-pure-gitbills-ux.unit.test.mjs', 'test/wave82-rt-hardening.unit.test.mjs']) {
    assert.ok(ci.includes(f), `ci.yml runs ${f}`);
  }
});
