import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

import {createHandler} from '../lib/http.mjs';
import {createPilotRoutes} from '../lib/pilot/http.mjs';
import {alphaSkeleton, evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {
  createGitBillsHomeResponse,
  createGitBillsDocsResponse,
  createGitBillsPricingResponse,
  inspectPathOf,
  renderPureGitBillsLlmsTxt,
  GITBILLS_FAVICON_SVG,
} from '../lib/pilot/gitbills-home.mjs';
import {
  matchUrlSwapPath,
  contributorMarkdown,
  createGitHubAccountResolver,
  createUrlSwapAccountResponse,
  PR_RECEIPT_PER_MINUTE,
  PR_RECEIPT_IP_PER_MINUTE,
} from '../lib/pilot/gitbills-url-swap.mjs';
import {
  createGitHubStandingReader,
  createStandingStore,
  createStandingResponse,
  createStandingApiResponse,
  createStandingBadgeResponse,
  createStandingCardResponse,
  checkScoutEligibility,
  GITHUB_SEARCH_PER_MINUTE,
  GITHUB_SEARCH_PER_CLIENT_PER_MINUTE,
  GITHUB_RECORD_FRESH_MS,
  GITHUB_RECORD_MAX,
  GITHUB_RECORD_WAIT_MS,
  GITHUB_SEARCH_MERGED_PER_PAGE,
} from '../lib/pilot/gitbills-standing.mjs';
import {
  renderBrandOgPng,
  renderReportOgPng,
  renderRepoQueuePng,
  renderPrReceiptPng,
  renderStandingPng,
} from '../lib/pilot/gitbills-png-og.mjs';
import {parseAgentsMdPolicy, createAgentsPolicyResponse} from '../lib/pilot/gitbills-agents-policy.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PUBLIC_DIR = path.join(ROOT, 'public');

const ASCII_RE = /^[\x09\x0a\x20-\x7e]*$/;
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;

// Private words assembled from pieces so this test file itself stays 100% clean.
const PRIVATE_PATTERNS = [
  'Supe' + 'rior',
  'valun-' + 'muse-lab',
  'Muse' + ' lab',
  'fitzss/' + 'valun-app',
  'valun-' + 'fix-inbox',
  'Grok' + ' bot',
  'grok' + 'bot',
  'valun-' + 'tracker',
  'TR-' + '14',
  'fitzdoud' + '@',
  'anti' + 'gravity',
  'brain/' + 'e8dc',
  'C:/Users/' + 'fitzd',
  '/home/' + 'fitzd',
];

const ASCII_FILES = [
  'lib/pilot/gitbills-png-og.mjs',
  'lib/pilot/gitbills-home.mjs',
  'lib/pilot/gitbills-check.mjs',
  'lib/pilot/product-nav.mjs',
  'lib/pilot/gitbills-standing.mjs',
  'lib/pilot/gitbills-url-swap.mjs',
  'lib/pilot/gitbills-report.mjs',
  'lib/pilot/gitbills-agents-policy.mjs',
  'public/gitbills-home.css',
  'test/wave88-voss-and-viral.unit.test.mjs',
];

function assertPng1200x630(buf, label) {
  assert.ok(Buffer.isBuffer(buf), `${label}: must be Buffer`);
  assert.deepEqual([...buf.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10], `${label}: PNG signature`);
  assert.equal(buf.subarray(12, 16).toString('ascii'), 'IHDR', `${label}: IHDR chunk`);
  assert.equal(buf.readUInt32BE(16), 1200, `${label}: width 1200`);
  assert.equal(buf.readUInt32BE(20), 630, `${label}: height 630`);
}

function listen(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
  });
}

function closeServer(server) {
  return new Promise(resolve => server.close(() => resolve()));
}

function httpCall(port, method, urlPath, {host = 'gitbills.com', ip = '198.51.100.10', headers = {}, body = null} = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      method,
      path: urlPath,
      headers: {host, 'fly-client-ip': ip, ...headers},
    }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks);
        const text = raw.toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* non-JSON */ }
        resolve({status: res.statusCode, headers: res.headers, raw, text, json});
      });
    });
    req.once('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function mockGitHubApi({orgs = {'astral-sh': [{name: 'uv', description: 'An extremely fast Python package manager.', language: 'Rust', stargazers_count: 48200, open_issues_count: 310, pushed_at: '2026-12-07T12:00:00Z'}, {name: 'ruff', description: 'An extremely fast Python linter.', language: 'Rust', stargazers_count: 36500, open_issues_count: 420, pushed_at: '2026-12-07T11:00:00Z'}]}, users = {torvalds: {type: 'User', name: 'Linus Torvalds', bio: 'Linux kernel creator', public_repos: 9}}, searchRecords = {}} = {}) {
  return async urlStr => {
    const u = new URL(String(urlStr));
    if (u.pathname === '/search/issues') {
      const q = u.searchParams.get('q') || '';
      const authorMatch = /author:([A-Za-z0-9-]+)/.exec(q);
      const login = authorMatch ? authorMatch[1].toLowerCase() : '';
      if (Object.hasOwn(orgs, login)) {
        return new Response(JSON.stringify({message: 'Validation Failed'}), {status: 422, headers: {'content-type': 'application/json'}});
      }
      const rec = searchRecords[login];
      if (rec === 'rate_limited') {
        return new Response(JSON.stringify({message: 'API rate limit exceeded'}), {status: 429, headers: {'content-type': 'application/json', 'retry-after': '15'}});
      }
      if (q.includes('is:merged')) {
        const total = rec?.merged ?? 18;
        const owners = rec?.owners ?? ['fastapi', 'pydantic', 'encode'];
        const items = Array.from({length: Math.min(total, 15)}, (_, idx) => {
          const owner = owners[idx % owners.length];
          return {
            number: 100 + idx,
            title: `Improve HTTP connection pool handling #${idx + 1}`,
            html_url: `https://github.com/${owner}/project-${idx % 4}/pull/${100 + idx}`,
            repository_url: `https://api.github.com/repos/${owner}/project-${idx % 4}`,
            closed_at: '2026-11-20T10:00:00Z',
            user: {login: authorMatch ? authorMatch[1] : 'dev'},
          };
        });
        return new Response(JSON.stringify({total_count: total, incomplete_results: false, items}), {status: 200, headers: {'content-type': 'application/json'}});
      }
      if (q.includes('is:unmerged')) {
        return new Response(JSON.stringify({total_count: rec?.closed ?? 2, incomplete_results: false, items: []}), {status: 200, headers: {'content-type': 'application/json'}});
      }
      return new Response(JSON.stringify({total_count: rec?.recent ?? 1, incomplete_results: false, items: []}), {status: 200, headers: {'content-type': 'application/json'}});
    }
    let m = /^\/users\/([^/]+)$/.exec(u.pathname);
    if (m) {
      const key = decodeURIComponent(m[1]).toLowerCase();
      if (Object.hasOwn(orgs, key)) {
        return new Response(JSON.stringify({login: key, type: 'Organization', name: 'Astral', description: 'High-performance Python tooling.', public_repos: orgs[key].length}), {status: 200, headers: {'content-type': 'application/json'}});
      }
      if (Object.hasOwn(users, key)) {
        const usr = users[key];
        return new Response(JSON.stringify({login: key, type: usr.type || 'User', name: usr.name || key, bio: usr.bio || '', public_repos: usr.public_repos ?? 4}), {status: 200, headers: {'content-type': 'application/json'}});
      }
      return new Response(JSON.stringify({message: 'Not Found'}), {status: 404, headers: {'content-type': 'application/json'}});
    }
    m = /^\/orgs\/([^/]+)\/repos$/.exec(u.pathname);
    if (m) {
      const key = decodeURIComponent(m[1]).toLowerCase();
      const list = (orgs[key] || []).map(r => ({...r, private: false, archived: false}));
      return new Response(JSON.stringify(list), {status: 200, headers: {'content-type': 'application/json'}});
    }
    if (u.pathname === '/repos/mitmproxy/mitmproxy/pulls/8284') {
      const accept = '';
      void accept;
      return new Response(JSON.stringify({
        number: 8284,
        state: 'open',
        merged: false,
        title: 'fix: preserve quoted header parameters in HTTP parser',
        body: 'Fixes #8280 with unit test coverage.',
        html_url: 'https://github.com/mitmproxy/mitmproxy/pull/8284',
        author_association: 'NONE',
        user: {login: 'torvalds', id: 1024, type: 'User'},
        head: {sha: 'a'.repeat(40), ref: 'fix-header-quotes'},
        base: {ref: 'main', repo: {default_branch: 'main', owner: {login: 'mitmproxy', id: 2048}}},
        additions: 14,
        deletions: 3,
        changed_files: 2,
      }), {status: 200, headers: {'content-type': 'application/json'}});
    }
    return new Response(JSON.stringify({message: 'Not Found'}), {status: 404, headers: {'content-type': 'application/json'}});
  };
}

test('W88 ASCII & Zero-Private-Words gate across all Wave 88 modules and stylesheet', () => {
  for (const rel of ASCII_FILES) {
    const text = fs.readFileSync(path.join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
    assert.ok(ASCII_RE.test(text), `${rel} must contain plain ASCII only`);
    for (const bad of PRIVATE_PATTERNS) {
      assert.equal(text.toLowerCase().includes(bad.toLowerCase()), false, `${rel} must not contain private pattern`);
    }
  }
  for (const rel of [
    'lib/http.mjs',
    'lib/pilot/http.mjs',
    'lib/pilot/slop-gate.mjs',
    'lib/pilot/gitbills-gate.mjs',
    'lib/pilot/gitbills-triage.mjs',
    'lib/pilot/gitbills-app-install.mjs',
    'lib/pilot/gitbills-check.mjs',
    'lib/pilot/gitbills-radar.mjs',
    'lib/pilot/gitbills-study.mjs',
  ]) {
    const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    for (const bad of PRIVATE_PATTERNS) {
      assert.equal(text.toLowerCase().includes(bad.toLowerCase()), false, `${rel} must not contain private pattern`);
    }
  }
});

test('W88 Carbon SEV-1.1: alphaSkeleton preserves string literals while still catching unquoted identifier renames, and all 3 diff engines run cleanly', () => {
  // 1-line Tailwind class string bugfix (cline/cline#16015 pattern): string change must NOT collapse to $id.
  const removed = ['<div className="hidden md:flex items-center">'];
  const added = ['<div className="flex md:flex items-center">'];
  assert.notEqual(alphaSkeleton(removed), alphaSkeleton(added));

  const clineDiff = [
    'diff --git a/webview-ui/src/Header.tsx b/webview-ui/src/Header.tsx',
    'index 1111111..2222222 100644',
    '--- a/webview-ui/src/Header.tsx',
    '+++ b/webview-ui/src/Header.tsx',
    '@@ -12,1 +12,1 @@',
    '-  return <div className="hidden md:flex items-center">Toggle</div>;',
    '+  return <div className="flex md:flex items-center">Toggle</div>;',
  ].join('\n');
  const clineGate = evaluatePrSlopGate({
    title: 'fix: show header toggle button on mobile viewports',
    body: 'Fixes #16014 where mobile users could not see the header toggle.',
    diff: clineDiff,
  });
  assert.equal(clineGate.slop_detected, false, '1-line string literal bugfix must NOT be flagged as cosmetic');
  assert.equal(clineGate.reason_codes.includes('cosmetic_or_comment_only_bugfix_claim'), false);

  // Single-quoted with escaped quote and backtick template literal changes also stay distinct.
  assert.notEqual(alphaSkeleton(["const msg = 'it\\'s hidden';"]), alphaSkeleton(["const msg = 'it\\'s visible';"]));
  assert.notEqual(alphaSkeleton(['const url = `/api/v1/items`;']), alphaSkeleton(['const url = `/api/v2/items`;']));

  // Unquoted variable rename without tests (including JSX apostrophe in surrounding prose) STILL collapses to $id and flags!
  assert.equal(alphaSkeleton(["<p>Don't {oldCounter}</p>"]), alphaSkeleton(["<p>Don't {newCounter}</p>"]));
  const renameDiff = [
    'diff --git a/src/util.js b/src/util.js',
    'index 1111111..2222222 100644',
    '--- a/src/util.js',
    '+++ b/src/util.js',
    '@@ -4,1 +4,1 @@',
    '-  const tempValue = computeTotal(items);',
    '+  const finalTotal = computeTotal(items);',
  ].join('\n');
  const renameGate = evaluatePrSlopGate({
    title: 'fix: resolve calculation crash in computeTotal',
    body: 'Fixes crash when computing total.',
    diff: renameDiff,
  });
  assert.equal(renameGate.reason_codes.includes('cosmetic_or_comment_only_bugfix_claim'), true);

  // Linear O(N) runtime check on long unclosed and quoted inputs.
  const t0 = performance.now();
  const huge = [`const a = "${'x'.repeat(20_000)}";`, `const b = '${'y'.repeat(20_000)}`];
  assert.ok(alphaSkeleton(huge).length > 20_000);
  assert.ok(performance.now() - t0 < 200, 'alphaSkeleton must run in linear O(N) time');

  // Verify all 3 diff engines together (runDeepStaticSignals + auditPrDiff + evaluatePrSlopGate).
  const deepClean = runDeepStaticSignals(clineDiff);
  const auditClean = auditPrDiff(clineDiff);
  assert.equal(deepClean.risk_grade, 'A');
  assert.equal(auditClean.hunk_problems.length, 0);
  assert.equal(auditClean.secret_findings.length, 0);
});

test('W88 Carbon Deliverables A & B + SEV-0.5/0.6: 5-second Hero, 167-word Voss Skeptic FAQ, 2-tier /pricing, and prove-enabled /docs', () => {
  const home = createGitBillsHomeResponse('', {isGitBillsHost: true});
  assert.equal(home.status, 200);
  assert.ok(home.body.includes('A clean bill of health for pull requests.'));
  assert.ok(home.body.includes('Zero-checkout PR receipts &amp; execution proofs'));
  assert.ok(home.body.includes('uvx gitbills prove -- pytest tests/test_fix.py'));
  assert.ok(home.body.includes('uvx gitbills preflight'));
  assert.ok(home.body.includes('/mitmproxy/mitmproxy/pull/8284'));
  assert.ok(home.body.includes('/ghostty-org/ghostty'));
  assert.ok(home.body.includes('/thomass-dev'));
  assert.ok(home.body.includes('/report'));
  assert.ok(home.body.includes('href="/check"'));
  assert.ok(home.body.includes('<section class="gb-skeptic"'));
  assert.ok(/What GitBills isn(?:'|&#39;|&#x27;|&rsquo;)t/.test(home.body));
  for (const item of [
    'another AI bot grading AI slop?',
    'sounds like bounties, fees, or pay-to-review.',
    'social credit score that locks out newcomers?',
    'static rules spam false positives?',
    'execute untrusted fork code?',
  ]) {
    assert.ok(home.body.includes(item), `missing Voss FAQ item: ${item}`);
  }
  assert.equal(FORBIDDEN_RE.test(home.body), false);
  assert.equal(/valun/i.test(home.body), false);

  // /pricing: 2 clean tiers, zero Commercial Lanes / clearing fee / review bonds / Reviewer Share.
  const pricing = createGitBillsPricingResponse('', {isGitBillsHost: true});
  const pricingJson = createGitBillsPricingResponse('format=json', {isGitBillsHost: true});
  assert.equal(pricing.status, 200);
  assert.equal(pricingJson.payload.tiers.length, 2);
  assert.deepEqual(pricingJson.payload.tiers.map(t => t.id), ['open_source', 'team']);
  for (const leak of ['Commercial Lanes', 'clearing fee', 'review bonds', 'Reviewer Share']) {
    assert.equal(pricing.body.includes(leak), false, `/pricing must not mention ${leak}`);
    assert.equal(pricingJson.body.includes(leak), false, `/pricing?format=json must not mention ${leak}`);
  }

  // /docs: includes prove commands & gitbills_prove, zero Reviewer Share / Review Credits / work-bill / require_bond.
  const docs = createGitBillsDocsResponse('', {isGitBillsHost: true});
  assert.equal(docs.status, 200);
  assert.ok(docs.body.includes('uvx gitbills prove -- pytest'));
  assert.ok(docs.body.includes('uvx gitbills hook install'));
  assert.ok(docs.body.includes('brew install fitzss/tap/gitbills'));
  assert.ok(docs.body.includes('brew install fitzss/tap/gh-bills'));
  assert.ok(docs.body.includes('hermes plugins install gitbills'));
  assert.ok(docs.body.includes('gh bills prove -- pytest'));
  assert.ok(docs.body.includes('gitbills_prove'));
  for (const leak of ['Reviewer Share', 'Review Credits', 'work-bill', 'require_bond']) {
    assert.equal(docs.body.includes(leak), false, `/docs must not mention ${leak}`);
  }

  // Backwards-compatible internal AGENTS.md parser still parses require_bond if an external repo wrote it, while /policy hides require_bond on gitbills.com.
  const parsed = parseAgentsMdPolicy('## Pull requests from agents\n- commercial_vendor_prs: require_bond\n');
  assert.equal(parsed.rules.commercial_vendor_prs, 'require_bond');
});

test('W88 Neon P0-2 & P0-4: 3-way hub->bills inspectPathOf, matchUrlSwapPath, subpaths, trailing slashes, and GitHub UI query params', async () => {
  const reserved = ['app', 'docs', 'pricing', 'report', 'triage', 'policy', 'contributors', 'radar', 'check', 'study', 'gate', 'owner'];
  // 1-segment @username / bare username / github.com/<username>
  assert.equal(inspectPathOf('@torvalds', '', reserved), '/torvalds');
  assert.equal(inspectPathOf('torvalds', '', reserved), '/torvalds');
  assert.equal(inspectPathOf('https://github.com/astral-sh', '', reserved), '/astral-sh');
  assert.equal(inspectPathOf('https://github.com/astral-sh/?tab=repositories', '', reserved), '/astral-sh');
  assert.equal(inspectPathOf('@torvalds', '/gitbills', reserved), '/gitbills/contributors/torvalds');
  assert.equal(inspectPathOf('docs', '', reserved), null);
  assert.equal(inspectPathOf('owner', '', reserved), null);

  // PR review subpaths, issues->pull, repo subpaths, trailing slashes
  assert.equal(inspectPathOf('https://github.com/astral-sh/uv/pull/23505/files?w=1', '', reserved), '/astral-sh/uv/pull/23505');
  assert.equal(inspectPathOf('https://github.com/astral-sh/uv/pull/23505/changes', '', reserved), '/astral-sh/uv/pull/23505');
  assert.equal(inspectPathOf('https://github.com/astral-sh/uv/pull/23505/commits/abcdef1', '', reserved), '/astral-sh/uv/pull/23505');
  assert.equal(inspectPathOf('https://github.com/astral-sh/uv/pull/23505/checks', '', reserved), '/astral-sh/uv/pull/23505');
  assert.equal(inspectPathOf('https://github.com/astral-sh/uv/issues/23505', '', reserved), '/astral-sh/uv/pull/23505');
  assert.equal(inspectPathOf('https://github.com/astral-sh/uv/tree/main/crates', '', reserved), '/astral-sh/uv');
  assert.equal(inspectPathOf('https://github.com/astral-sh/uv/pulls?q=is%3Aopen', '', reserved), '/astral-sh/uv');
  assert.equal(inspectPathOf('astral-sh/uv/', '', reserved), '/astral-sh/uv');
  assert.equal(inspectPathOf('astral-sh/uv/pull/12/', '', reserved), '/astral-sh/uv/pull/12');

  // matchUrlSwapPath direct checks
  assert.deepEqual(matchUrlSwapPath('/torvalds', {isGitBillsHost: true}), {kind: 'account', login: 'torvalds', prefixed: false});
  assert.deepEqual(matchUrlSwapPath('/@torvalds', {isGitBillsHost: true}), {kind: 'redirect', location: '/torvalds', prefixed: false});
  assert.deepEqual(matchUrlSwapPath('/astral-sh/uv/pull/23505/files', {isGitBillsHost: true}), {kind: 'redirect', location: '/astral-sh/uv/pull/23505', prefixed: false});
  assert.deepEqual(matchUrlSwapPath('/astral-sh/uv/pull/23505/changes', {isGitBillsHost: true}), {kind: 'redirect', location: '/astral-sh/uv/pull/23505', prefixed: false});
  assert.deepEqual(matchUrlSwapPath('/astral-sh/uv/issues/23505', {isGitBillsHost: true}), {kind: 'redirect', location: '/astral-sh/uv/pull/23505', prefixed: false});
  assert.deepEqual(matchUrlSwapPath('/astral-sh/uv/tree/main/src', {isGitBillsHost: true}), {kind: 'redirect', location: '/astral-sh/uv', prefixed: false});
  assert.deepEqual(matchUrlSwapPath('/astral-sh/uv/', {isGitBillsHost: true}), {kind: 'redirect', location: '/astral-sh/uv', prefixed: false});
  assert.equal(matchUrlSwapPath('/torvalds', {isGitBillsHost: false}), null, 'valun.tech root 1-segment stays unmapped');
  assert.equal(matchUrlSwapPath('/gitbills/torvalds', {isGitBillsHost: true}), null, '/gitbills/<single> stays unmapped so reserved owner gitbills/x never matches');

  // Account resolver: Organization renders 200 Org PR Queues, User redirects 302 to /contributors/<login>
  const api = mockGitHubApi();
  const resolver = createGitHubAccountResolver({fetchImpl: api});
  const orgAcc = await resolver.resolve('astral-sh');
  assert.equal(orgAcc.kind, 'org');
  const orgHtml = createUrlSwapAccountResponse({login: 'astral-sh', prefixed: false}, 'tab=repositories', {account: orgAcc, isGitBillsHost: true});
  assert.equal(orgHtml.status, 200);
  assert.ok(orgHtml.body.includes('Organization PR Queues'));
  assert.ok(orgHtml.body.includes('/astral-sh/uv'));
  assert.ok(orgHtml.body.includes('/astral-sh/ruff'));
  const orgJson = createUrlSwapAccountResponse({login: 'astral-sh', prefixed: false}, 'format=json&tab=repositories', {account: orgAcc, isGitBillsHost: true});
  assert.equal(orgJson.status, 200);
  assert.equal(orgJson.payload.repositories.length, 2);

  const userAcc = await resolver.resolve('torvalds');
  assert.equal(userAcc.kind, 'user');
  const userResp = createUrlSwapAccountResponse({login: 'torvalds', prefixed: false}, '', {account: userAcc, isGitBillsHost: true});
  assert.equal(userResp.status, 302);
  assert.equal(userResp.headers.Location, '/contributors/torvalds');

  // /contributors?user=https://github.com/torvalds accepts full GitHub profile URLs
  const lookup = createStandingResponse({loginParam: null, query: 'user=https%3A%2F%2Fgithub.com%2Ftorvalds', store: createStandingStore(), isGitBillsHost: true});
  assert.equal(lookup.status, 302);
  assert.equal(lookup.headers.Location, '/contributors/torvalds');
});

test('W88 Neon P0-1, P1-1, P1-2, P1-4 & Carbon SEV-0.7: standing capacity, no-store when busy, prolific maintainer Day-0 waiver, zero [omitted], and viral share polish', async () => {
  assert.equal(GITHUB_SEARCH_PER_MINUTE, 27);
  assert.equal(GITHUB_SEARCH_PER_CLIENT_PER_MINUTE, 12);
  assert.equal(GITHUB_RECORD_FRESH_MS, 3_600_000);
  assert.equal(GITHUB_RECORD_MAX, 4096);
  assert.equal(GITHUB_RECORD_WAIT_MS, 4500);
  assert.equal(GITHUB_SEARCH_MERGED_PER_PAGE, 50);
  assert.equal(PR_RECEIPT_PER_MINUTE, 120);
  assert.equal(PR_RECEIPT_IP_PER_MINUTE, 12);

  // Prolific org maintainer (e.g. @charliermarsh: 400 merges in 1 external org at 95% merge rate) gets owner-diverse sampling & Day-0 co-sign waiver!
  const prolificFetch = async urlStr => {
    const q = new URL(String(urlStr)).searchParams.get('q') || '';
    if (q.includes('is:merged')) {
      // First 12 PRs in astral-sh/uv, 13th PR in python/cpython -> owner-diverse top-10 picks up python/cpython too!
      const items = Array.from({length: 15}, (_, i) => {
        const owner = i === 12 ? 'python' : 'astral-sh';
        const repo = i === 12 ? 'cpython' : 'uv';
        return {
          number: 500 + i,
          title: i === 0 ? 'bump valun to 0.7.3' : `Optimize resolver wheel cache #${i}`,
          html_url: `https://github.com/${owner}/${repo}/pull/${500 + i}`,
          repository_url: `https://api.github.com/repos/${owner}/${repo}`,
          closed_at: '2026-11-25T10:00:00Z',
          user: {login: 'charliermarsh'},
        };
      });
      return new Response(JSON.stringify({total_count: 120, incomplete_results: false, items}), {status: 200, headers: {'content-type': 'application/json'}});
    }
    return new Response(JSON.stringify({total_count: 5, incomplete_results: false, items: []}), {status: 200, headers: {'content-type': 'application/json'}});
  };
  const reader = createGitHubStandingReader({fetchImpl: prolificFetch});
  const recStatus = await reader.readStatus('charliermarsh', {clientKey: 'ip-1'});
  assert.equal(recStatus.status, 'ok');
  assert.ok(recStatus.record.distinct_external_owners >= 2, 'owner-diverse top-10 from 50 items finds second owner beyond position 10');

  // Also test single-owner prolific maintainer (>= 50 merges, >= 75% rate) Day-0 co-sign waiver!
  const store = createStandingStore();
  const singleOwnerSamples = (recStatus.record.samples ?? recStatus.record.sample_merged_prs ?? []).filter(s => s.repo.startsWith('astral-sh/'));
  const singleOwnerProlific = {
    ...recStatus.record,
    distinct_external_owners: 1,
    ...(Array.isArray(recStatus.record.samples) ? {samples: singleOwnerSamples} : {sample_merged_prs: singleOwnerSamples}),
  };
  const elig = checkScoutEligibility(store, {
    scoutLogin: 'charliermarsh',
    repo: 'fastapi/fastapi',
    bootstrap: true,
    scoutGithubRecord: singleOwnerProlific,
  });
  assert.equal(elig.ok ?? elig.eligible, true, 'prolific >=50 merges at >=75% merge rate qualifies for Day-0 starter co-signs');

  // Passport page: zero [omitted], proud og:title/description, badge preview <img>, Share on X, PNG link, Check another user form, and ?w=1 ignored.
  const passport = createStandingResponse({
    loginParam: 'charliermarsh',
    query: 'w=1&tab=repositories',
    store,
    isGitBillsHost: true,
    githubPublicRecord: recStatus.record,
  });
  assert.equal(passport.status, 200);
  assert.equal(passport.body.includes('[omitted]'), false, 'zero [omitted] censorship brackets');
  assert.equal(/valun/i.test(passport.body), false, 'valun-titled PR row omitted cleanly on gitbills.com');
  assert.ok(passport.body.includes('120 external merged PRs (96% merge rate)'));
  assert.ok(passport.body.includes('<img class="badge-preview" src="/badge/standing/charliermarsh.svg"'));
  assert.ok(passport.body.includes('Share on X'));
  assert.ok(passport.body.includes('Preview social card (PNG)'));
  assert.ok(passport.body.includes('Check another GitHub user'));

  // Neon P0-1: When search is rate-limited / busy, HTML, JSON, SVG badge, and PNG card ALL emit Cache-Control: no-store and honest busy state!
  const busyHtml = createStandingResponse({loginParam: 'new-visitor', query: '', store, isGitBillsHost: true, githubPublicRecord: null, githubSearchBusy: true});
  assert.equal(busyHtml.headers['Cache-Control'], 'no-store');
  assert.ok(busyHtml.body.includes('Live GitHub search is momentarily busy'));
  assert.equal(busyHtml.body.includes('0 verified merges across 0 repositories'), false);

  const busyApi = createStandingApiResponse({loginParam: 'new-visitor', query: '', store, isGitBillsHost: true, githubPublicRecord: null, githubSearchBusy: true});
  assert.equal(busyApi.headers['Cache-Control'], 'no-store');
  assert.equal(busyApi.payload.github_search_busy, true);

  const busyBadge = createStandingBadgeResponse({loginParam: 'new-visitor', store, githubPublicRecord: null, githubSearchBusy: true});
  assert.equal(busyBadge.headers['Cache-Control'], 'no-store');
  assert.ok(busyBadge.body.includes('GitHub search busy'));

  const busyCard = createStandingCardResponse({loginParam: 'new-visitor', store, githubPublicRecord: null, githubSearchBusy: true});
  assert.equal(busyCard.headers['Cache-Control'], 'no-store');
  assertPng1200x630(busyCard.body, 'busy standing PNG');

  // Organization banner on /contributors/astral-sh
  const orgPassport = createStandingResponse({loginParam: 'astral-sh', query: '', store, isGitBillsHost: true, githubPublicRecord: null, accountType: 'Organization'});
  assert.equal(orgPassport.status, 200);
  assert.ok(orgPassport.body.includes('Organization PR Queues'));
  assert.ok(orgPassport.body.includes('href="/astral-sh"'));

  // contributorMarkdown: external merge count for proven contributors + dignified newcomer line
  const provenMd = contributorMarkdown({
    verdict: 'ready_for_review',
    head_sha: 'a'.repeat(40),
    security: {risk_grade: 'A'},
    layer1: {flagged: false},
    standing: {decision: 'pass_github_public_record'},
    author_github_record: {external_merged_prs: 42, external_merge_rate: 0.913},
  }, {owner: 'mitmproxy', name: 'mitmproxy', number: 8284});
  assert.ok(provenMd.includes('Standing `42 external merges (91%)`'), provenMd);

  const newcomerMd = contributorMarkdown({
    verdict: 'awaiting_maintainer_vouch',
    head_sha: 'b'.repeat(40),
    security: {risk_grade: 'A'},
    layer1: {flagged: false},
    standing: {decision: 'needs_endorsement_or_bond'},
  }, {owner: 'mitmproxy', name: 'mitmproxy', number: 8284});
  assert.ok(newcomerMd.includes('Diff check clean | Security `A` | Needs maintainer vouch'), newcomerMd);
  assert.equal(newcomerMd.includes('No standing here yet'), false);
});

test('W88 Neon P0-5, P1-3, P1-5: PNG social cards (Brand, Report, Cold vs Warm Repo Queue, PR Receipt READY FOR REVIEW + merge note, Standing)', () => {
  const brand = renderBrandOgPng();
  const report = renderReportOgPng();
  const coldRepo = renderRepoQueuePng({repo: 'ghostty-org/ghostty'});
  const warmRepo = renderRepoQueuePng({repo: 'ghostty-org/ghostty', ready: 7, needs_vouch: 4, attention: 1});
  const prBase = renderPrReceiptPng({
    repo_display: 'mitmproxy/mitmproxy',
    pr_number: 8284,
    verdict: 'fast_tracked',
    title: 'fix: preserve quoted header parameters',
    security: {risk_grade: 'A', signal_count: 0},
    layer1: {score: 0, flagged: false},
    author: 'torvalds',
    standing: {passes: true, label: 'Cross-repo record'},
  });
  const prWithMerges = renderPrReceiptPng({
    repo_display: 'mitmproxy/mitmproxy',
    pr_number: 8284,
    verdict: 'ready_for_review',
    title: 'fix: preserve quoted header parameters',
    security: {risk_grade: 'A', signal_count: 0},
    layer1: {score: 0, flagged: false},
    author: 'torvalds',
    standing: {passes: true, label: 'Cross-repo record'},
    author_github_record: {external_merged_prs: 1063, external_merge_rate: 0.92},
  });
  const standing = renderStandingPng({
    login: 'torvalds',
    github_public_record: {
      external_merged_prs: 58,
      external_closed_unmerged_prs: 4,
      external_resolved_prs: 62,
      external_merge_rate: 0.9355,
      distinct_external_owners: 11,
      recent_7d_external_prs: 1,
      burst_warning: false,
      standing_tier: 'proven_contributor',
    },
  });
  for (const [buf, name] of [
    [brand, 'brand'],
    [report, 'report'],
    [coldRepo, 'coldRepo'],
    [warmRepo, 'warmRepo'],
    [prBase, 'prBase'],
    [prWithMerges, 'prWithMerges'],
    [standing, 'standing'],
  ]) {
    assertPng1200x630(buf, name);
  }
  assert.equal(brand.equals(report), false, 'report PNG has its own distinct 100-PR study graphic');
  assert.equal(coldRepo.equals(warmRepo), false, 'cold repo PNG draws Live PR Queue Triage instead of empty dashes');
  assert.equal(prBase.equals(prWithMerges), false, 'PR receipt PNG incorporates author external merge count sub-note');
});

test('W88 HTTP Integration: gitbills.com hermetic Valun/crypto seal, /gate 302, /robots.txt, /favicon.svg, pure /llms.txt, /og/report.png, HTML 404, & 3-way URL swap vs valun.tech preservation', async () => {
  const api = mockGitHubApi();
  const pilot = {
    s: {participants: {}, deals: {}, bills: {}, counters: {}, bonds: {}, endorsements: {}, tab_vouchers: {}, deep_audit_jobs: {}},
    generation: 1,
    mode: 'off',
    saves: 0,
    joinLimits: {per_minute: 10, per_day: 100},
    now: () => Date.parse('2026-12-07T12:00:00Z'),
    save() { this.saves++; },
    byHandle: () => null,
    byPubkey: () => null,
    info: async () => ({network: 'valun-testnet-1', participants: 0}),
  };
  const cfg = {
    trustFlyClientIp: true,
    fetchImpl: api,
    githubStandingFetch: api,
    githubAccountFetch: api,
    agentsPolicyFetch: async () => new Response('Not Found', {status: 404}),
    pilotRateLimitPerMinute: 5000,
    pilotReadLimitPerMinute: 5000,
    pilotIpReadLimitPerMinute: 5000,
  };
  const pilotRoutes = createPilotRoutes({pilot, cfg});
  const handler = createHandler({
    service: {status: async () => ({ok: true})},
    mcp: {handle: async () => null},
    cfg,
    publicDir: PUBLIC_DIR,
    pilotRoutes,
  });
  const {server, port} = await listen(handler);
  try {
    // 1. Sealed routes return 404 on gitbills.com (JSON for /pilot/ & ?format=json, GitBills HTML 404 otherwise)
    const sealedJson = [
      '/pilot/v1/info',
      '/pilot/v1/chain',
      '/pilot/v1/participants',
      '/pilot/v1/loops',
      '/pilot/v1/deals',
      '/pilot/v1/offers',
      '/pilot/v1/notes',
      '/pilot/v1/bills',
      '/pilot/v1/counters',
      '/pilot/v1/gitbills/cases',
      '/pilot/v1/gitbills/demo',
      '/pilot/v1/gitbills/specialists',
      '/.well-known/valun-release.json',
    ];
    for (const p of sealedJson) {
      const r = await httpCall(port, 'GET', p, {host: 'gitbills.com'});
      assert.equal(r.status, 404, `gitbills.com ${p} must be 404`);
      assert.equal(r.json?.error, 'not_found', `gitbills.com ${p} must return JSON not_found`);
    }
    const sealedHtml = [
      '/skill.md',
      '/skill-testnet.md',
      '/agents.md',
      '/llms-testnet.txt',
      '/feed.xml',
      '/bounties',
      '/gitbills',
      '/topup',
      '/audit',
      '/launch',
      '/leaderboard',
      '/demo',
      '/cases',
      '/specialists',
      '/claim',
      '/cover',
      '/probe',
      '/scan',
      '/xray',
      '/network',
      '/install',
      '/zcash',
      '/tab',
      '/coop',
      '/bond',
      '/tasks',
    ];
    for (const p of sealedHtml) {
      const r = await httpCall(port, 'GET', p, {host: 'gitbills.com'});
      assert.equal(r.status, 404, `gitbills.com ${p} must be 404`);
      assert.match(String(r.headers['content-type']), /^text\/html/, `gitbills.com ${p} must return HTML 404`);
      assert.ok(r.text.includes('Page not found'), `gitbills.com ${p} must render GitBills 404 page`);
    }

    // Wave 91: /circulate and /endorse redirect 302 -> /credit on gitbills.com; /credit, /houses, /verify, and /pilot/v1/endorse are unsealed.
    const circRedir = await httpCall(port, 'GET', '/circulate', {host: 'gitbills.com'});
    assert.equal(circRedir.status, 302);
    assert.equal(circRedir.headers.location, '/credit');
    assert.equal((await httpCall(port, 'GET', '/credit', {host: 'gitbills.com'})).status, 200);
    assert.equal((await httpCall(port, 'GET', '/houses', {host: 'gitbills.com'})).status, 200);
    assert.equal((await httpCall(port, 'GET', '/verify', {host: 'gitbills.com'})).status, 200);
    assert.equal((await httpCall(port, 'GET', '/pilot/v1/endorse', {host: 'gitbills.com'})).status, 200);
    assert.equal((await httpCall(port, 'GET', '/pilot/v1/endorse/scorecard', {host: 'gitbills.com'})).status, 200);

    // Meanwhile valun.tech preserves /.well-known/valun-release.json, /skill.md, /gitbills, /gate, and /gitbills/llms.txt!
    assert.equal((await httpCall(port, 'GET', '/.well-known/valun-release.json', {host: 'valun.tech'})).status, 200);
    assert.equal((await httpCall(port, 'GET', '/skill.md', {host: 'valun.tech'})).status, 200);
    assert.equal((await httpCall(port, 'GET', '/gitbills', {host: 'valun.tech'})).status, 200);
    assert.equal((await httpCall(port, 'GET', '/gate', {host: 'valun.tech'})).status, 200);
    const valunGbLlms = await httpCall(port, 'GET', '/gitbills/llms.txt', {host: 'valun.tech'});
    assert.equal(valunGbLlms.status, 200);
    assert.ok(valunGbLlms.text.includes('/pilot/v1/bills?state=open'));

    // 2. /gate on gitbills.com -> 302 redirect to /triage, /owner/repo/pull/N, or /owner/repo
    const gateBase = await httpCall(port, 'GET', '/gate', {host: 'gitbills.com'});
    assert.equal(gateBase.status, 302);
    assert.equal(gateBase.headers.location, '/triage');

    const gatePr = await httpCall(port, 'GET', '/gate?pr=astral-sh/uv%2323505', {host: 'gitbills.com'});
    assert.equal(gatePr.status, 302);
    assert.equal(gatePr.headers.location, '/astral-sh/uv/pull/23505');

    const gateScan = await httpCall(port, 'GET', '/gate?scan=ghostty-org/ghostty', {host: 'gitbills.com'});
    assert.equal(gateScan.status, 302);
    assert.equal(gateScan.headers.location, '/ghostty-org/ghostty');

    // 3. /robots.txt, /favicon.svg, /og/report.png, pure /llms.txt, and fallback HTML 404 on gitbills.com
    const robots = await httpCall(port, 'GET', '/robots.txt', {host: 'gitbills.com'});
    assert.equal(robots.status, 200);
    assert.ok(robots.text.includes('Allow: /\nDisallow: /pilot/\nDisallow: /api/'));

    const fav = await httpCall(port, 'GET', '/favicon.svg', {host: 'gitbills.com'});
    assert.equal(fav.status, 200);
    assert.equal(fav.text, GITBILLS_FAVICON_SVG);
    assert.ok(fav.text.includes('#3ddc97'));

    const repPng = await httpCall(port, 'GET', '/og/report.png', {host: 'gitbills.com'});
    assert.equal(repPng.status, 200);
    assertPng1200x630(repPng.raw, '/og/report.png');
    const rep304 = await httpCall(port, 'GET', '/og/report.png', {host: 'gitbills.com', headers: {'if-none-match': repPng.headers.etag}});
    assert.equal(rep304.status, 304);

    const gbLlms = await httpCall(port, 'GET', '/llms.txt', {host: 'gitbills.com'});
    assert.equal(gbLlms.status, 200);
    assert.equal(gbLlms.text, renderPureGitBillsLlmsTxt('https://gitbills.com'));
    assert.equal(gbLlms.text.trim().split('\n').length, 39);
    assert.ok(gbLlms.text.includes('uvx gitbills prove'));
    assert.ok(gbLlms.text.includes('uvx gitbills preflight'));
    assert.ok(gbLlms.text.includes('uvx gitbills id init'));
    assert.ok(gbLlms.text.includes('uvx gitbills endorse'));
    assert.ok(gbLlms.text.includes('uvx gitbills credit'));
    assert.ok(gbLlms.text.includes('uvx gitbills mcp'));
    assert.ok(gbLlms.text.includes('gitbills_verify_bill'));
    assert.ok(gbLlms.text.includes('gitbills_credit'));
    assert.ok(gbLlms.text.includes('gh extension install fitzss/gh-bills'));
    assert.equal(/valun|bounty|counter/i.test(gbLlms.text), false);
    assert.equal(FORBIDDEN_RE.test(gbLlms.text), false);

    const fallback404 = await httpCall(port, 'GET', '/unmapped/four/segments/here', {host: 'gitbills.com'});
    assert.equal(fallback404.status, 404);
    assert.match(String(fallback404.headers['content-type']), /^text\/html/);
    assert.ok(fallback404.text.includes('Page not found'));
    const fallbackJson404 = await httpCall(port, 'GET', '/unmapped/four/segments/here?format=json', {host: 'gitbills.com'});
    assert.equal(fallbackJson404.status, 404);
    assert.match(String(fallbackJson404.headers['content-type']), /^application\/json/);

    // 4. Live gitbills.com public pages: zero FORBIDDEN_RE, zero valun, zero /gitbills-gate-og.png, zero href="/gate", og:image:type="image/png"
    const publicPages = ['/', '/docs', '/pricing', '/report', '/triage', '/policy', '/contributors', '/app', '/radar', '/check', '/study'];
    for (const p of publicPages) {
      const r = await httpCall(port, 'GET', p, {host: 'gitbills.com'});
      assert.equal(r.status, 200, `GET ${p}`);
      assert.equal(FORBIDDEN_RE.test(r.text), false, `${p} must have zero FORBIDDEN_RE tokens`);
      assert.equal(/valun/i.test(r.text), false, `${p} must have zero valun mentions`);
      assert.equal(r.text.includes('/gitbills-gate-og.png'), false, `${p} must not reference /gitbills-gate-og.png`);
      assert.equal(r.text.includes('href="/gate"'), false, `${p} must not link to /gate`);
      assert.ok(r.text.includes('<meta property="og:image:type" content="image/png">'), `${p} must declare og:image:type image/png`);
      if (p === '/report') {
        assert.ok(r.text.includes('https://gitbills.com/og/report.png'));
      }
      const rj = await httpCall(port, 'GET', `${p === '/policy' ? '/api/v1/policy' : `${p}?format=json`}`, {host: 'gitbills.com'});
      assert.equal(rj.status, 200, `JSON ${p}`);
      assert.equal(FORBIDDEN_RE.test(rj.text), false, `JSON ${p} must have zero FORBIDDEN_RE tokens`);
      const strippedProtocols = rj.text.replace(/\bvalun-(?:slop-gate|pr-gate-eval|pr-audit|triage|check|gate|vouch-td)\/\d+/g, 'protocol');
      assert.equal(/valun/i.test(strippedProtocols), false, `JSON ${p} must have zero valun mentions`);
    }

    // 5. Universal 3-way URL swap over HTTP: /@torvalds -> /torvalds -> /contributors/torvalds, /astral-sh -> 200 Org Queues, /contributors/astral-sh -> Org banner, trailing slashes & subpaths
    const atUser = await httpCall(port, 'GET', '/@torvalds', {host: 'gitbills.com'});
    assert.equal(atUser.status, 302);
    assert.equal(atUser.headers.location, '/torvalds');

    const bareUser = await httpCall(port, 'GET', '/torvalds', {host: 'gitbills.com'});
    assert.equal(bareUser.status, 302);
    assert.equal(bareUser.headers.location, '/contributors/torvalds');

    const orgPage = await httpCall(port, 'GET', '/astral-sh?tab=repositories', {host: 'gitbills.com'});
    assert.equal(orgPage.status, 200);
    assert.ok(orgPage.text.includes('Organization PR Queues'));
    assert.ok(orgPage.text.includes('astral-sh/uv'));

    const orgContributor = await httpCall(port, 'GET', '/contributors/astral-sh', {host: 'gitbills.com'});
    assert.equal(orgContributor.status, 200);
    assert.ok(orgContributor.text.includes('Organization PR Queues'));
    assert.ok(orgContributor.text.includes('href="/astral-sh"'));

    const docsSlash = await httpCall(port, 'GET', '/docs/', {host: 'gitbills.com'});
    assert.equal(docsSlash.status, 302);
    assert.equal(docsSlash.headers.location, '/docs');

    const prFiles = await httpCall(port, 'GET', '/astral-sh/uv/pull/23505/files?w=1', {host: 'gitbills.com'});
    assert.equal(prFiles.status, 302);
    assert.equal(prFiles.headers.location, '/astral-sh/uv/pull/23505');

    const repoSwap = await httpCall(port, 'GET', '/astral-sh/uv?q=is%3Aopen', {host: 'gitbills.com'});
    assert.equal(repoSwap.status, 200);
    assert.ok(repoSwap.text.includes('Reading newest open pull requests live from GitHub API (zero checkout)...'));
  } finally {
    await closeServer(server);
  }
});
