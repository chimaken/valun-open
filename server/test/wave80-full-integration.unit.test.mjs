// Waves 78 to 80, end to end, through a real HTTP server (lib/http.mjs createHandler over lib/pilot/http.mjs
// createPilotRoutes) and an in-test fake of api.github.com and raw.githubusercontent.com:
//   - GitBills' front door (/, /docs, /pricing, /gitbills-home.js, /gitbills-home.css) on gitbills.com and valun.tech;
//   - the PNG cards (/og/gitbills.png, /og/pr/acme/demo/42.png, /og/repo/acme/demo.png, /og/standing/<login>.png) and the
//     URL swap's og:image;
//   - executable AGENTS.md (/policy, /policy/acme/demo, /api/v1/policy/acme/demo, /pilot/v1/gitbills/policy/acme/demo);
//   - portable standing (/contributors, /contributors/<login>, /badge/standing/<login>.svg) and Reciprocal Work Bills
//     (GET|POST /pilot/v1/gitbills/work-bills).
// The closed loop: a newcomer proposes a work bill and confirms it with `/gitbills work-bill <id>` on their pull request;
// the GitHub App webhook holds that pull request to the repository's AGENTS.md (no linked issue: the check fails); a scout
// co-signs it with `/gitbills vouch <sha> --scout`; a maintainer's `/gitbills vouch <sha>` clears the policy; the merge
// records the newcomer's Portable Merge Receipt and settles the scout's aval as merged; the standing pages, badge and
// card show both. The webhook secret and the repository credential are made at run time. This file is plain ASCII.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';
import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {HOME_CSP} from '../lib/pilot/gitbills-home.mjs';
import {handleGithubPrGateWebhook, createGithubDeliveryCache, createGithubVouchStore} from '../lib/pilot/gitbills-app-webhook.mjs';
import {createStandingStore} from '../lib/pilot/gitbills-standing.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
const SECRET = crypto.randomBytes(32).toString('hex');
const REPO_CREDENTIAL = `ghs_${crypto.randomBytes(18).toString('hex')}`;
const BOT = 'gitbills-gate[bot]';
const HEAD_SHA = 'ab12'.repeat(10), BASE_SHA = 'cd34'.repeat(10);
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
// The repository's AGENTS.md: prose, then an explicit section GitBills reads as policy.
const AGENTS_MD = [
  '# Contributing with agents', '', 'Open one pull request at a time and keep it small.', '',
  '## Pull requests from agents', '- agents: allowed_with_preflight', '- max_open_prs_per_author: 2', '- require_linked_issue: true', '',
].join('\n');
// A clean diff that only adds test assertions: the gate's needs_endorsement_or_bond for an author with no standing.
const DIFF = 'diff --git a/test/utf8.test.mjs b/test/utf8.test.mjs\n--- a/test/utf8.test.mjs\n+++ b/test/utf8.test.mjs\n'
  + '@@ -1,1 +1,4 @@\n import assert from \'node:assert/strict\';\n+  assert.equal(0, 0);\n+  assert.equal(1, 1);\n+  assert.equal(2, 2);\n';

function startServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
  });
}
const stopServer = server => new Promise(resolve => server.close(resolve));

function req(port, method, reqPath, {host = 'gitbills.com', headers = {}, body = null} = {}) {
  return new Promise((resolve, reject) => {
    const payload = body == null ? null : Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
    const h = {Host: host, ...headers};
    if (payload) {
      if (!h['Content-Type']) h['Content-Type'] = 'application/json';
      h['Content-Length'] = String(payload.length);
    }
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: h}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks);
        const text = raw.toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* not JSON */ }
        resolve({status: res.statusCode, headers: res.headers, raw, text, json});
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
    generation: 1, mode: 'off', saves: 0,
    now: () => Date.now(),
    save() { this.saves++; },
    byHandle: () => null,
    byPubkey: () => null,
  };
}

// A 1200x630 PNG card as gitbills-png-og.mjs serves it: its signature and IHDR size, under 64 KiB, its own CSP, CORS *,
// and an ETag that is the sha256 of the bytes.
function assertPngCard(r, label, status = 200) {
  assert.equal(r.status, status, label);
  assert.equal(r.headers['content-type'], 'image/png', label);
  assert.ok(r.raw.subarray(0, 8).equals(PNG_SIGNATURE), `${label}: PNG signature`);
  assert.equal(r.raw.subarray(12, 16).toString('latin1'), 'IHDR', label);
  assert.deepEqual([r.raw.readUInt32BE(16), r.raw.readUInt32BE(20)], [1200, 630], `${label}: 1200x630`);
  assert.ok(r.raw.length < 65536, `${label}: under 64 KiB`);
  assert.equal(r.headers.etag, `"${crypto.createHash('sha256').update(r.raw).digest('hex')}"`, `${label}: ETag`);
  assert.equal(r.headers['access-control-allow-origin'], '*', label);
  assert.equal(r.headers['content-security-policy'], "default-src 'none'; sandbox", label);
}

const prMeta = (extra = {}) => ({
  number: 42, state: 'open', draft: false, title: 'Add strict UTF-8 decoder tests', body: 'Adds decoder tests for the parser.',
  user: {login: 'newbie', type: 'User'}, author_association: 'NONE', created_at: '2026-12-05T11:00:00Z', updated_at: '2026-12-05T11:05:00Z',
  merged: false, merged_by: null, merged_at: null,
  head: {sha: HEAD_SHA, ref: 'feature', repo: {full_name: 'newbie/demo'}},
  base: {sha: BASE_SHA, ref: 'main', repo: {id: 4242, full_name: 'acme/demo', default_branch: 'main', private: false, visibility: 'public'}},
  ...extra,
});

// The fake GitHub: one public repository (acme/demo) with pull request #42, its sticky comments and check runs, and the
// default branch's AGENTS.md on raw.githubusercontent.com. Every call is recorded.
function fakeGitHub() {
  const gh = {calls: [], comments: [], checkRuns: [], nextId: 9000, agentsMd: AGENTS_MD, pr: prMeta()};
  const json = (status, value) => new Response(JSON.stringify(value), {status, headers: {'content-type': 'application/json'}});
  gh.fetch = async (url, init = {}) => {
    const u = new URL(String(url));
    const method = init.method ?? 'GET';
    const headers = init.headers ?? {};
    const accept = String(headers.Accept ?? headers.accept ?? '');
    gh.calls.push({method, host: u.host, path: u.pathname, url: String(url), headers, redirect: init.redirect});
    if (u.host === 'raw.githubusercontent.com') {
      return /^\/acme\/demo\/[^/]+\/AGENTS\.md$/.test(u.pathname) && gh.agentsMd !== null
        ? new Response(gh.agentsMd, {status: 200, headers: {'content-type': 'text/plain; charset=utf-8'}})
        : new Response('404: Not Found', {status: 404});
    }
    if (u.host !== 'api.github.com' || !u.pathname.startsWith('/repos/acme/demo')) return json(404, {message: 'Not Found'});
    const rest = u.pathname.slice('/repos/acme/demo'.length);
    let m;
    if (method === 'GET' && rest === '/pulls') return json(200, u.searchParams.get('state') === 'open' && gh.pr.state === 'open' ? [gh.pr] : []);
    if (method === 'GET' && rest === '/pulls/42') {
      return accept.includes('diff') ? new Response(DIFF, {status: 200, headers: {'content-type': 'text/x-diff'}}) : json(200, gh.pr);
    }
    // The receipt reads the same diff as the comparison of the base and head commits.
    if (method === 'GET' && rest === `/compare/${BASE_SHA}...${HEAD_SHA}` && accept.includes('diff')) {
      return new Response(DIFF, {status: 200, headers: {'content-type': 'text/x-diff'}});
    }
    if (method === 'GET' && rest.startsWith('/contents')) return json(404, {message: 'Not Found'});
    if (method === 'GET' && rest === '/issues/42/comments') {
      const page = Number(u.searchParams.get('page') ?? 1), per = Number(u.searchParams.get('per_page') ?? 30);
      return json(200, gh.comments.slice((page - 1) * per, page * per));
    }
    if (method === 'POST' && rest === '/issues/42/comments') {
      const comment = {id: ++gh.nextId, body: JSON.parse(init.body).body, user: {login: BOT, type: 'Bot'}, performed_via_github_app: null};
      gh.comments.push(comment);
      return json(201, comment);
    }
    if (method === 'PATCH' && (m = /^\/issues\/comments\/(\d+)$/.exec(rest))) {
      const comment = gh.comments.find(c => c.id === Number(m[1]));
      if (!comment) return json(404, {message: 'Not Found'});
      comment.body = JSON.parse(init.body).body;
      return json(200, comment);
    }
    if (method === 'POST' && rest === '/check-runs') {
      const run = {id: ++gh.nextId, ...JSON.parse(init.body)};
      gh.checkRuns.push(run);
      return json(201, run);
    }
    return json(404, {message: 'Not Found'});
  };
  return gh;
}

const sign = body => 'sha256=' + crypto.createHmac('sha256', SECRET).update(body).digest('hex');
const REPOSITORY = Object.freeze({id: 4242, full_name: 'acme/demo', private: false, visibility: 'public', default_branch: 'main'});
let deliveries = 0;
// One signed delivery to POST /pilot/v1/gitbills/github-webhook (each body differs, as GitHub's always do).
function deliver(port, event, payload) {
  deliveries += 1;
  const raw = Buffer.from(JSON.stringify({...payload, test_delivery: deliveries}));
  return req(port, 'POST', '/pilot/v1/gitbills/github-webhook', {body: raw,
    headers: {'X-GitHub-Event': event, 'X-GitHub-Delivery': `w80-integration-${deliveries}`, 'X-Hub-Signature-256': sign(raw)}});
}
const prEvent = (action, meta) => ({action, number: meta.number, pull_request: meta, repository: {...REPOSITORY},
  sender: {login: meta.user.login, type: 'User'}});
let commentIds = 31000;
const commentEvent = ({body, login, association}) => ({
  action: 'created',
  issue: {number: 42, state: 'open', user: {login: 'newbie'}, pull_request: {url: 'https://api.github.com/repos/acme/demo/pulls/42'}},
  comment: {id: ++commentIds, body, user: {login, type: 'User'}, author_association: association, created_at: new Date(Date.now() - 30_000).toISOString()},
  repository: {...REPOSITORY}, sender: {login, type: 'User'},
});
const sticky = gh => gh.comments.filter(c => c.user.login === BOT && c.body.startsWith('<!-- valun-gate -->'));

async function world() {
  const gh = fakeGitHub();
  const pilot = stubPilot();
  const routes = createPilotRoutes({pilot, cfg: {
    pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000,
    fetchImpl: gh.fetch,
    githubWebhookOptions: {secret: SECRET, githubToken: REPO_CREDENTIAL, postBack: true, botLogin: BOT, allowBootstrapScouts: true},
  }});
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  return {gh, pilot, server, port};
}

// ======================================================================================================================
// The front door
// ======================================================================================================================
test('W78 front door: /, /docs, /pricing, the script and the stylesheet on gitbills.com; their /gitbills/ forms on valun.tech', async () => {
  const w = await world();
  try {
    const home = await req(w.port, 'GET', '/?utm_source=x');
    assert.equal(home.status, 200);
    assert.equal(home.headers['content-security-policy'], HOME_CSP);
    assert.match(home.headers['content-type'], /^text\/html/);
    assert.ok(home.text.includes('<link rel="canonical" href="https://gitbills.com">'));
    assert.ok(home.text.includes('<meta property="og:image" content="https://gitbills.com/og/gitbills.png">'));
    assert.deepEqual([...home.text.matchAll(/<script\b[^>]*>/g)].map(m => m[0]), ['<script src="/gitbills-home.js" defer>']);
    assert.ok(home.text.includes('<link rel="stylesheet" href="/gitbills-home.css">'));
    assert.ok(home.text.includes('<a href="/" aria-current="page">Home</a>'), 'GITBILLS_NAV, Home current');
    assert.doesNotMatch(home.text, /Valun/);
    assert.doesNotMatch(home.text.replace(/<nav aria-label="Main">[\s\S]*?<\/nav>/, ''), FORBIDDEN_RE);
    const homeHead = await req(w.port, 'HEAD', '/');
    assert.deepEqual([homeHead.status, homeHead.raw.length, homeHead.headers['content-length']], [200, 0, home.headers['content-length']]);
    // valun.tech's own / is untouched; its GitBills overview is /gitbills/overview, in Valun's shell.
    const valunHome = await req(w.port, 'GET', '/', {host: 'valun.tech'});
    assert.equal(valunHome.status, 200);
    assert.ok(!valunHome.text.includes('gitbills-home.js'));
    const overview = await req(w.port, 'GET', '/gitbills/overview', {host: 'valun.tech'});
    assert.equal(overview.status, 200);
    assert.ok(overview.text.includes('<a class="brand" href="/">Valun</a>'));
    assert.ok(overview.text.includes('<link rel="canonical" href="https://valun.tech/gitbills/overview">'));
    // ?q= sends the inspect form to the swapped address on this host, from the validated parts only.
    const toPr = await req(w.port, 'GET', '/?q=acme%2Fdemo%2342');
    assert.deepEqual([toPr.status, toPr.headers.location], [302, '/acme/demo/pull/42']);
    const toRepo = await req(w.port, 'GET', '/gitbills/overview?q=https%3A%2F%2Fgithub.com%2Facme%2Fdemo', {host: 'valun.tech'});
    assert.deepEqual([toRepo.status, toRepo.headers.location], [302, '/gitbills/acme/demo']);
    const refused = await req(w.port, 'GET', '/?q=https%3A%2F%2Fevil.example%2Fx');
    assert.equal(refused.status, 400);
    assert.ok(!refused.text.includes('evil.example'), 'echoes nothing');
    const homeJson = await req(w.port, 'GET', '/?format=json');
    assert.deepEqual([homeJson.status, homeJson.json.protocol, homeJson.json.page, homeJson.headers['access-control-allow-origin']], [200, 'gitbills-home/1', 'home', '*']);
    // /docs and /pricing at gitbills.com's root; on valun.tech only under /gitbills/. Since Wave 83 /pricing is linked from
    // the front door's footer, not the main nav: Docs is the current nav link on /docs, and /pricing marks none.
    for (const [p, current] of [['/docs', 'Docs'], ['/pricing', null]]) {
      const page = await req(w.port, 'GET', p);
      assert.equal(page.status, 200, p);
      if (current) assert.ok(page.text.includes(`<a href="${p}" aria-current="page">${current}</a>`), p);
      else assert.ok(page.text.includes(`<li><a href="${p}">Pricing</a></li>`) && !page.text.includes('aria-current="page"'), `${p}: the footer's link, no current nav link`);
      assert.ok(page.text.includes(`<link rel="canonical" href="https://gitbills.com${p}">`), p);
      assert.equal((await req(w.port, 'GET', p, {host: 'valun.tech'})).status, 404, `valun.tech${p}`);
      const prefixed = await req(w.port, 'GET', `/gitbills${p}`, {host: 'valun.tech'});
      assert.equal(prefixed.status, 200, `/gitbills${p}`);
      assert.ok(prefixed.text.includes(`<link rel="canonical" href="https://valun.tech/gitbills${p}">`));
    }
    const docs = await req(w.port, 'GET', '/docs');
    assert.ok(docs.text.includes('The GitHub App reads the file from the default branch of a public repository on every pull request.'));
    const script = await req(w.port, 'GET', '/gitbills-home.js');
    assert.equal(script.status, 200);
    assert.match(script.headers['content-type'], /^text\/javascript/);
    assert.doesNotThrow(() => new vm.Script(script.text));
    const css = await req(w.port, 'GET', '/gitbills-home.css', {host: 'valun.tech'});
    assert.equal(css.status, 200);
    assert.match(css.headers['content-type'], /^text\/css/);
    assert.equal(css.text, fs.readFileSync(path.join(PUBLIC_DIR, 'gitbills-home.css'), 'utf8'));
    // The bounty index moved to /bounties on gitbills.com, and stays /gitbills on both hosts.
    for (const [p, host, canonical] of [['/bounties', 'gitbills.com', 'https://gitbills.com/bounties'], ['/gitbills', 'gitbills.com', 'https://gitbills.com/bounties']]) {
      const page = await req(w.port, 'GET', p, {host});
      assert.equal(page.status, 200, p);
      assert.ok(page.text.includes(`rel="canonical" href="${canonical}"`), p);
      assert.ok(page.text.includes('<nav aria-label="Main"><a href="/">Home</a>'), `${p}: GITBILLS_NAV on gitbills.com`);
      assert.ok(page.text.includes('<nav class="gb-sub" aria-label="Bounties"><ul><li><a href="/gate">PR Gate</a></li>'), `${p}: the bounty tools beneath it`);
    }
    // GitBills' own routes are never read as a repository by the URL swap.
    for (const p of ['/docs/x', '/pricing/x', '/policy/x', '/overview/x', '/bounties/x']) assert.equal((await req(w.port, 'GET', p)).status, 404, p);
  } finally {
    await stopServer(w.server);
  }
});

// ======================================================================================================================
// The closed loop
// ======================================================================================================================
test('W79/W80 closed loop: work bill, AGENTS.md policy block, scout aval, maintainer vouch, merge receipt, standing pages, badge and cards', async () => {
  const w = await world();
  const {gh, port} = w;
  try {
    // ---- the policy routes: one raw.githubusercontent.com read, no credential, then the shared cache ----
    const reader = await req(port, 'GET', '/policy');
    assert.equal(reader.status, 200);
    assert.ok(reader.text.includes('aria-current="page"') === false, '/policy is in no nav');
    const policyPage = await req(port, 'GET', '/policy/acme/demo');
    assert.equal(policyPage.status, 200);
    assert.match(policyPage.text, /EXECUTABLE POLICY/);
    const policyJson = await req(port, 'GET', '/api/v1/policy/acme/demo');
    assert.deepEqual([policyJson.status, policyJson.headers['access-control-allow-origin']], [200, '*']);
    assert.deepEqual([policyJson.json.protocol, policyJson.json.policy.source, policyJson.json.policy.rules.require_linked_issue, policyJson.json.repo],
      ['gitbills-agents-policy/1', 'explicit_section', true, 'acme/demo']);
    assert.deepEqual(policyJson.json.policy.explicit_keys, ['agents', 'max_open_prs_per_author', 'require_linked_issue']);
    const pilotPolicy = await req(port, 'GET', '/pilot/v1/gitbills/policy/acme/demo', {host: 'valun.tech'});
    assert.equal(pilotPolicy.status, 200);
    assert.equal(pilotPolicy.json.policy.policy_sha256, policyJson.json.policy.policy_sha256);
    assert.equal((await req(port, 'GET', '/gitbills/policy/acme/demo', {host: 'valun.tech'})).status, 200);
    assert.equal((await req(port, 'GET', '/policy/acme%2Fx/demo')).status, 400, 'a name it cannot take');
    const policyReads = gh.calls.filter(c => c.host === 'raw.githubusercontent.com');
    assert.deepEqual(policyReads.map(c => c.path), ['/acme/demo/HEAD/AGENTS.md'], 'read once, then answered from the cache');
    for (const c of policyReads) {
      assert.equal(Object.keys(c.headers).some(k => k.toLowerCase() === 'authorization'), false, 'no credential to raw.githubusercontent.com');
      assert.equal(c.redirect, 'error');
    }

    // ---- a work bill: proposed (pending), listed only once its proposer confirms it on the pull request ----
    const proposal = {proposer_login: 'newbie', target_repo: 'acme/demo', target_pr_number: 42, offer_kind: 'write_repro_tests',
      offer_summary: 'Write a failing repro test for the decoder bug before the fix lands.', requested_action: 'maintainer_review_48h'};
    const posted = await req(port, 'POST', '/pilot/v1/gitbills/work-bills', {body: proposal});
    assert.equal(posted.status, 201, posted.text);
    assert.equal(posted.headers['access-control-allow-origin'], undefined, 'not a cross-origin write');
    const bill = posted.json.work_bill;
    assert.match(bill.bill_id, /^gbw_[0-9a-f]{16}$/);
    assert.equal(bill.status, 'pending_confirmation');
    assert.equal(posted.json.next.confirm_command, `/gitbills work-bill ${bill.bill_id}`);
    assert.equal((await req(port, 'POST', '/pilot/v1/gitbills/work-bills', {body: proposal})).status, 200, 'the same offer again: the bill it made');
    const pendingList = await req(port, 'GET', '/pilot/v1/gitbills/work-bills?repo=acme/demo');
    assert.deepEqual([pendingList.status, pendingList.json.total, pendingList.headers['access-control-allow-origin']], [200, 0, '*']);
    assert.equal((await req(port, 'POST', '/pilot/v1/gitbills/work-bills', {body: {...proposal, bogus: 1}})).json.error, 'invalid_field');
    const oversized = await req(port, 'POST', '/pilot/v1/gitbills/work-bills', {body: JSON.stringify({...proposal, offer_summary: 'x'.repeat(9000)})});
    assert.deepEqual([oversized.status, oversized.json.error], [413, 'too_large']);
    const put = await req(port, 'PUT', '/pilot/v1/gitbills/work-bills', {body: proposal});
    assert.deepEqual([put.status, put.json.error, put.headers.allow], [405, 'method_not_allowed', 'GET, HEAD, POST']);
    const options = await req(port, 'OPTIONS', '/pilot/v1/gitbills/work-bills', {headers: {Origin: 'https://elsewhere.example', 'Access-Control-Request-Method': 'POST'}});
    assert.equal(options.status, 405, 'no CORS preflight for the write');
    assert.equal(options.headers['access-control-allow-origin'], undefined);

    const confirmed = await deliver(port, 'issue_comment', commentEvent({body: `/gitbills work-bill ${bill.bill_id}`, login: 'newbie', association: 'NONE'}));
    assert.equal(confirmed.status, 200, confirmed.text);
    assert.deepEqual([confirmed.json.work_bill.bill_id, confirmed.json.work_bill.status], [bill.bill_id, 'open']);
    const listed = await req(port, 'GET', '/pilot/v1/gitbills/work-bills?repo=acme/demo&proposer=newbie');
    assert.deepEqual([listed.json.total, listed.json.work_bills[0].bill_id], [1, bill.bill_id]);

    // ---- the pull request opened: AGENTS.md says require_linked_issue, the body names none: blocked ----
    const opened = await deliver(port, 'pull_request', prEvent('opened', gh.pr));
    assert.equal(opened.status, 200, opened.text);
    const o = opened.json;
    assert.deepEqual([o.decision, o.pass, o.conclusion], ['needs_endorsement_or_bond', false, 'failure']);
    assert.deepEqual(o.agents_policy, {
      protocol: 'gitbills-agents-policy/1', path: 'AGENTS.md', source: 'explicit_section', policy_sha256: policyJson.json.policy.policy_sha256,
      explicit_keys: ['agents', 'max_open_prs_per_author', 'require_linked_issue'], status: 'blocked_policy', compliant: false, exempt: null,
      violations: [{code: 'missing_linked_issue', rule: 'require_linked_issue', severity: 'high', status: 'blocked_policy'}], blocks_check: true,
    });
    const agentsReads = gh.calls.filter(c => c.host === 'raw.githubusercontent.com').slice(1);
    assert.deepEqual(agentsReads.map(c => c.path), ['/acme/demo/main/AGENTS.md'], 'the webhook reads the default branch\'s file');
    assert.ok(agentsReads.every(c => !Object.keys(c.headers).some(k => k.toLowerCase() === 'authorization')), 'never with the repository credential');
    assert.equal(sticky(gh).length, 1);
    let comment = sticky(gh)[0].body;
    assert.match(comment, /^## Valun PR Gate: Blocked by AGENTS\.md Policy \(`missing_linked_issue`\)$/m);
    assert.match(comment, /^### AGENTS\.md Policy$/m);
    assert.match(comment, /^- \*\*Status:\*\* `blocked_policy` \(`gitbills-agents-policy\/1` from `AGENTS\.md` on the default branch/m);
    assert.ok(comment.includes('- **Rules:** `agents: allowed_with_preflight`, `max_open_prs_per_author: 2`, `require_linked_issue: true`'));
    assert.match(comment, /^- \*\*Blocks:\*\* `missing_linked_issue` \(high, `blocked_policy`\): The repository asks every pull request to name an issue/m);
    assert.ok(!comment.includes('/badge/gate.svg'), 'no gate badge beside a policy block');
    assert.doesNotMatch(comment, FORBIDDEN_RE);
    assert.deepEqual([gh.checkRuns.at(-1).conclusion, gh.checkRuns.at(-1).output.title, gh.checkRuns.at(-1).head_sha],
      ['failure', 'Blocked by the repository\'s AGENTS.md policy: missing_linked_issue', HEAD_SHA]);

    // ---- a scout co-signs the exact commit: an aval is recorded, the policy still blocks ----
    const scouted = await deliver(port, 'issue_comment', commentEvent({body: `/gitbills vouch ${HEAD_SHA} --scout`, login: 'alice', association: 'NONE'}));
    assert.equal(scouted.status, 200, scouted.text);
    assert.equal(scouted.json.scout_attempt.recorded, true);
    assert.deepEqual([scouted.json.scout_aval.by, scouted.json.scout_aval.head_sha, scouted.json.scout_aval.status], ['alice', HEAD_SHA, 'open']);
    assert.deepEqual([scouted.json.conclusion, scouted.json.agents_policy.status], ['failure', 'blocked_policy'], 'a scout aval clears no linked-issue rule');
    assert.ok(sticky(gh)[0].body.includes(`Scout Aval recorded by \`@alice\` for commit \`${HEAD_SHA.slice(0, 12)}\``));

    // ---- the maintainer vouches for the commit: the vouch clears the policy, the check passes ----
    const vouched = await deliver(port, 'issue_comment', commentEvent({body: `/gitbills vouch ${HEAD_SHA}`, login: 'maintainer-mia', association: 'COLLABORATOR'}));
    assert.equal(vouched.status, 200, vouched.text);
    const v = vouched.json;
    assert.deepEqual([v.decision, v.pass, v.conclusion, v.bond_action], ['pass_maintainer_vouch', true, 'success', 'maintainer_comment_vouch']);
    assert.deepEqual(v.vouch, {by: 'maintainer-mia', head_sha: HEAD_SHA, applied: true});
    assert.deepEqual([v.agents_policy.status, v.agents_policy.violations, v.agents_policy.blocks_check], ['pass', [], false]);
    comment = sticky(gh)[0].body;
    assert.match(comment, /^## Valun PR Gate: Fast-Tracked by Collaborator Vouch/m);
    assert.match(comment, /^- \*\*Status:\*\* `pass`/m);
    assert.ok(!comment.includes('Blocked by AGENTS.md Policy'));
    assert.equal(sticky(gh).length, 1, 'one sticky comment, edited in place');
    assert.equal(gh.checkRuns.at(-1).conclusion, 'success');

    // ---- the receipt, its PNG card and the URL swap's og:image, while the pull request is open ----
    const receipt = await req(port, 'GET', '/acme/demo/pull/42');
    assert.equal(receipt.status, 200);
    assert.ok(receipt.text.includes('<meta property="og:image" content="https://gitbills.com/og/pr/acme/demo/42.png">'));
    assert.ok(receipt.text.includes('<meta name="twitter:image" content="https://gitbills.com/og/pr/acme/demo/42.png">'));
    const receiptJson = await req(port, 'GET', '/acme/demo/pull/42?format=json');
    assert.deepEqual([receiptJson.json.og_image_url, receiptJson.json.card_svg_url],
      ['https://gitbills.com/og/pr/acme/demo/42.png', 'https://gitbills.com/og/pr/acme/demo/42.svg']);
    const prCard = await req(port, 'GET', '/og/pr/acme/demo/42.png');
    assertPngCard(prCard, 'receipt card');
    assert.equal(prCard.headers['cache-control'], 'public, max-age=120');
    const svgCard = await req(port, 'GET', '/og/pr/acme/demo/42.svg');
    assert.deepEqual([svgCard.status, svgCard.headers['content-type']], [200, 'image/svg+xml; charset=utf-8'], 'the SVG card is unchanged');
    assertPngCard(await req(port, 'GET', '/og/pr/acme/demo/0.png'), 'an invalid receipt card', 400);
    const repoPage = await req(port, 'GET', '/acme/demo');
    assert.ok(repoPage.text.includes('<meta property="og:image" content="https://gitbills.com/og/repo/acme/demo.png">'));
    // The queue card: no triage held yet, so no counts; after a queue triage, its counts.
    const bareQueue = await req(port, 'GET', '/og/repo/acme/demo.png');
    assertPngCard(bareQueue, 'queue card without counts');
    assert.equal(bareQueue.headers['cache-control'], 'public, max-age=60');
    const triage = await req(port, 'POST', '/pilot/v1/gate/triage-repo', {body: {repo: 'acme/demo', limit: 5}});
    assert.equal(triage.status, 200, triage.text);
    const countedQueue = await req(port, 'GET', '/og/repo/acme/demo.png');
    assertPngCard(countedQueue, 'queue card with counts');
    assert.equal(countedQueue.headers['cache-control'], 'public, max-age=120');
    assert.notEqual(countedQueue.headers.etag, bareQueue.headers.etag, 'the counts are drawn');
    assertPngCard(await req(port, 'GET', '/og/repo/app/x.png'), 'a reserved owner', 400);

    // ---- the merge: the newcomer's Portable Merge Receipt, the scout's aval settled as merged ----
    gh.pr = prMeta({state: 'closed', merged: true, merged_by: {login: 'maintainer-mia', type: 'User'}, merged_at: new Date(Date.now() - 1000).toISOString()});
    const merged = await deliver(port, 'pull_request', prEvent('closed', gh.pr));
    assert.equal(merged.status, 200, merged.text);
    assert.equal(merged.json.merged, true);
    assert.deepEqual([merged.json.merge_receipt.login, merged.json.merge_receipt.head_sha, merged.json.merge_receipt.scout_login], ['newbie', HEAD_SHA, 'alice']);
    assert.equal(merged.json.scout_aval.status, 'merged');
    assert.ok(w.pilot.saves > 0, 'saved with the network\'s state');

    // ---- the standing pages, badge and card show both ----
    const newbie = await req(port, 'GET', '/contributors/newbie?format=json');
    assert.deepEqual([newbie.status, newbie.json.protocol, newbie.json.known, newbie.json.stats.merged_prs], [200, 'gitbills-standing/1', true, 1]);
    const alice = await req(port, 'GET', '/gitbills/contributors/alice?format=json', {host: 'valun.tech'});
    assert.deepEqual([alice.status, alice.json.stats.scouted_merged_prs, alice.json.circuit_breaker.tripped], [200, 1, false]);
    const directory = await req(port, 'GET', '/contributors');
    assert.equal(directory.status, 200);
    assert.ok(directory.text.includes('<a href="/contributors" aria-current="page">Standing</a>'));
    assert.ok(directory.text.includes('href="/contributors/newbie"'));
    const passport = await req(port, 'GET', '/contributors/newbie');
    assert.equal(passport.status, 200);
    assert.ok(passport.text.includes('/og/standing/newbie.png'), 'the passport\'s og:image is its card');
    assert.equal((await req(port, 'GET', '/contributors/-bad-')).status, 400);
    const badge = await req(port, 'GET', '/badge/standing/alice.svg');
    assert.equal(badge.status, 200);
    assert.match(badge.headers['content-type'], /^image\/svg\+xml/);
    assert.match(badge.text, /1 scouted/);
    assertPngCard(await req(port, 'GET', '/og/standing/newbie.png'), 'standing card');
    assertPngCard(await req(port, 'GET', '/og/standing/-bad-.png'), 'an invalid login', 400);
    const brand = await req(port, 'GET', '/og/gitbills.png', {host: 'valun.tech'});
    assertPngCard(brand, 'brand card');
    assert.equal(brand.headers['cache-control'], 'public, max-age=300');
    assert.ok(brand.raw.equals((await req(port, 'GET', '/og/gitbills.png')).raw), 'the same bytes every time');
    const brandHead = await req(port, 'HEAD', '/og/gitbills.png');
    assert.deepEqual([brandHead.status, brandHead.raw.length, Number(brandHead.headers['content-length'])], [200, 0, brand.raw.length]);
    // The confirmed work bill shows on the directory's JSON with the newcomer's.
    const directoryJson = await req(port, 'GET', '/contributors?format=json');
    assert.equal(directoryJson.status, 200);
    assert.ok(JSON.stringify(directoryJson.json).includes(bill.bill_id), 'the open work bill is listed');
    assert.ok(!gh.calls.some(c => c.host === 'raw.githubusercontent.com' && /private/.test(c.path)));
  } finally {
    await stopServer(w.server);
  }
});

// ======================================================================================================================
// Budgets, privacy and the stateless server
// ======================================================================================================================
test('W80 work bills: a POST spends the address\'s write budget (429 rate_limited with retry_after_ms)', async () => {
  const gh = fakeGitHub();
  const routes = createPilotRoutes({pilot: stubPilot(), cfg: {pilotRateLimitPerMinute: 10_000, pilotReadLimitPerMinute: 10_000,
    pilotIpWriteLimitPerMinute: 2, fetchImpl: gh.fetch}});
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  try {
    const body = n => ({proposer_login: `person${n}`, target_repo: 'acme/demo', target_pr_number: 42, offer_kind: 'triage_issues',
      offer_summary: 'Triage the open issues about the decoder.', requested_action: 'maintainer_review_48h'});
    assert.equal((await req(port, 'POST', '/pilot/v1/gitbills/work-bills', {body: body(1)})).status, 201);
    assert.equal((await req(port, 'POST', '/pilot/v1/gitbills/work-bills', {body: body(2)})).status, 201);
    const third = await req(port, 'POST', '/pilot/v1/gitbills/work-bills', {body: body(3)});
    assert.equal(third.status, 429);
    assert.equal(third.json.error, 'rate_limited');
    assert.ok(Number.isSafeInteger(third.json.retry_after_ms) && third.json.retry_after_ms > 0);
    assert.equal((await req(port, 'GET', '/pilot/v1/gitbills/work-bills')).status, 200, 'reads have their own budget');
  } finally {
    await stopServer(server);
  }
});

test('W79 webhook: AGENTS.md is read only with agentsPolicy, never for a private repository, and an unreadable file is no policy', async () => {
  const run = async ({repoPrivate = false, agentsPolicy = true, agentsMd = AGENTS_MD} = {}) => {
    const gh = fakeGitHub();
    gh.agentsMd = agentsMd;
    gh.pr = prMeta({base: {...prMeta().base, repo: {...prMeta().base.repo, private: repoPrivate, visibility: repoPrivate ? 'private' : 'public'}}});
    const rawBody = Buffer.from(JSON.stringify({...prEvent('opened', gh.pr), repository: {...REPOSITORY, private: repoPrivate, visibility: repoPrivate ? 'private' : 'public'}}));
    const r = await handleGithubPrGateWebhook({rawBody, secret: SECRET, headers: {'x-github-event': 'pull_request', 'x-github-delivery': `direct-${crypto.randomUUID()}`,
      'x-hub-signature-256': sign(rawBody)}, githubToken: REPO_CREDENTIAL, fetchImpl: gh.fetch, origin: 'https://gitbills.com', agentsPolicy,
      allowPrivateRepos: true, deliveries: createGithubDeliveryCache(), vouches: createGithubVouchStore(), standingStore: createStandingStore()});
    return {r, raw: gh.calls.filter(c => c.host === 'raw.githubusercontent.com')};
  };
  const pub = await run();
  assert.deepEqual([pub.r.body.conclusion, pub.r.body.agents_policy.status, pub.raw.length], ['failure', 'blocked_policy', 1]);
  const priv = await run({repoPrivate: true});
  assert.equal(priv.raw.length, 0, 'never read for a private repository');
  assert.equal(priv.r.body.agents_policy, undefined);
  assert.equal(priv.r.body.conclusion, 'neutral');
  const off = await run({agentsPolicy: false});
  assert.deepEqual([off.raw.length, off.r.body.agents_policy, off.r.body.conclusion], [0, undefined, 'neutral'], 'off unless the route asks');
  const missing = await run({agentsMd: null});
  assert.deepEqual([missing.raw.map(c => c.path), missing.r.body.agents_policy, missing.r.body.conclusion],
    [['/acme/demo/main/AGENTS.md', '/acme/demo/main/.github/AGENTS.md'], undefined, 'neutral'], 'no file: no policy');
  const proseOnly = await run({agentsMd: '# Agents\n\nPlease link an issue in every pull request.\n'});
  assert.deepEqual([proseOnly.r.body.agents_policy, proseOnly.r.body.conclusion], [undefined, 'neutral'], 'prose is advice, never enforced');
  const linked = await run({agentsMd: AGENTS_MD.replace('require_linked_issue: true', 'require_linked_issue: false')});
  assert.deepEqual([linked.r.body.agents_policy.status, linked.r.body.conclusion], ['pass', 'neutral']);
});

test('W78 to W80 without the network: the front door, the cards and the policy reader are served; standing reads an empty store', async () => {
  const gh = fakeGitHub();
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {fetchImpl: gh.fetch}, publicDir: PUBLIC_DIR, pilotRoutes: null}));
  try {
    const home = await req(port, 'GET', '/');
    assert.deepEqual([home.status, home.headers['content-security-policy']], [200, HOME_CSP]);
    assert.equal((await req(port, 'GET', '/pricing')).status, 200);
    assertPngCard(await req(port, 'GET', '/og/gitbills.png'), 'brand card offline');
    const prCard = await req(port, 'GET', '/og/pr/acme/demo/42.png');
    assertPngCard(prCard, 'receipt card offline', 503);
    assert.equal(prCard.headers['cache-control'], 'no-store');
    assertPngCard(await req(port, 'GET', '/og/repo/acme/demo.png'), 'queue card offline');
    assertPngCard(await req(port, 'GET', '/og/standing/alice.png'), 'standing card offline');
    const passport = await req(port, 'GET', '/contributors/alice?format=json');
    assert.deepEqual([passport.status, passport.json.known, passport.json.stats.merged_prs], [200, false, 0]);
    assert.equal((await req(port, 'GET', '/badge/standing/alice.svg')).status, 200);
    const policy = await req(port, 'GET', '/api/v1/policy/acme/demo');
    assert.deepEqual([policy.status, policy.json.policy.source], [200, 'explicit_section']);
    const pilotPolicy = await req(port, 'GET', '/pilot/v1/gitbills/policy/acme/demo');
    assert.deepEqual([pilotPolicy.status, pilotPolicy.json.policy.policy_sha256], [200, policy.json.policy.policy_sha256]);
    assert.equal(gh.calls.filter(c => c.host === 'raw.githubusercontent.com').length, 1, 'one read, then the handler\'s own cache');
    assert.equal((await req(port, 'GET', '/pilot/v1/gitbills/work-bills')).status, 404, 'work bills live on the network');
  } finally {
    await stopServer(server);
  }
});

test('this file is plain ASCII and names no private word', () => {
  const own = fs.readFileSync(new URL(import.meta.url), 'utf8');
  assert.match(own, /^[\x09\x0a\x20-\x7e]*$/);
  const words = [['Sup', 'erior'], ['valun-fix', '-inbox'], ['fitzss/valun', '-app'], ['anti', 'gravity'], ['C:/Users/', 'fitzd']].map(p => p.join(''));
  for (const word of words) assert.ok(!own.toLowerCase().includes(word.toLowerCase()), 'a private word');
});
