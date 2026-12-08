// Cold-eyes UX & Show HN hardening tests (carbon/cold-eyes-ux):
//   1. / (gitbills-home.mjs): 5-second URL-swap lede -> /report, uvx first, 1-click PR receipt pill, inline userscript CTA,
//      and zero bounty/Reviewer Share distraction on the front door;
//   2. /report (gitbills-report.mjs): pre-empts static-patch intent/behavior, cold-start 40/40 pause, and alt-org farming
//      objections, pairs gh-bills + Chrome extension with github.user.js, and stays under the 950-word budget;
//   3. /study (gitbills-study.mjs): closes the two-hop /houses, /circulate, /tab trapdoor on gitbills.com while preserving
//      valun.tech;
//   4. /<owner>/<repo> (gitbills-url-swap.mjs -> gitbills-triage.mjs) & /check: puts #triage-result above #triage-form on
//      swapped repo pages and updates stale 60-PR / 349-PR study labels to 452-PR study.
// Plain ASCII only; no private or forbidden words.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import {execFileSync} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHandler} from '../lib/http.mjs';
import {GITBILLS_NAV, renderGitBillsFooter} from '../lib/pilot/product-nav.mjs';
import {createGitBillsHomeResponse, GITBILLS_RELEASE, GITBILLS_RELEASE_COMMIT} from '../lib/pilot/gitbills-home.mjs';
import {createGitBillsReportResponse, REPORT_MAX_WORDS} from '../lib/pilot/gitbills-report.mjs';
import {createStudyResponse} from '../lib/pilot/gitbills-study.mjs';
import {createUrlSwapRepoResponse, createPrReceiptCache, prReceiptResponse} from '../lib/pilot/gitbills-url-swap.mjs';
import {createTriageResponse, triagePublicGithubRepo} from '../lib/pilot/gitbills-triage.mjs';
import {createCheckResponse} from '../lib/pilot/gitbills-check.mjs';
import {createStandingStore, createStandingResponse, buildGitHubPublicRecord} from '../lib/pilot/gitbills-standing.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ASCII_RE = /^[\x09\x0a\x20-\x7e]*$/;
const joined = parts => parts.map(p => p.join(''));
const FORBIDDEN_RE = new RegExp(joined([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*co', 'ins'], ['block', 'chain'], ['on-', 'chain'],
  ['bit', 'coin'], ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas f', 'ees'], ['to', 'kens?'], ['main', 'net'], ['test', 'net'],
  ['sato', 'shis?'], ['\\bsa', 'ts\\b'], ['z', 'cash'], ['zato', 'shi'], ['shiel', 'ded']]).join('|'), 'i');
const PRIVATE_WORDS = joined([['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']]);
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;

test('front door (/): 5-second URL-swap lede to /report, uvx above npx, PR receipt sample, inline userscript CTA, no bounty split', () => {
  const r = createGitBillsHomeResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.equal(r.status, 200);
  const html = r.body;
  assert.ok(html.includes('A clean bill of health for pull requests.'));
  assert.ok(html.includes('Swap <code>hub</code> for <code>bills</code> on any GitHub <strong>PR</strong>, <strong>repo</strong>, or <strong>@username</strong>'));
  assert.ok(html.includes('<a class="gb-pill" href="/mitmproxy/mitmproxy/pull/8284">mitmproxy#8284</a>'));
  assert.ok(html.includes('<a class="gb-pill" href="/report">100-PR blind holdout</a>'));
  assert.ok(html.indexOf('uvx gitbills prove') < html.indexOf('uvx gitbills preflight'));
  assert.ok(html.includes('href="https://gitbills.com/github.user.js"'));
  assert.ok(!html.includes('Reviewer Share'));
  assert.doesNotMatch(html, FORBIDDEN_RE);
});

test('Show HN report (/report): answers intent/behavior, cold-start 40/40 pause, and alt-org farming objections under 950 words', () => {
  const r = createGitBillsReportResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.equal(r.status, 200);
  const main = /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(r.body)?.[1] ?? '';
  const plain = main.replace(/<span class="nw">|<\/span>|<wbr>/g, '').replace(/<[^>]+>/g, ' ').replace(/&[a-z0-9#]+;/gi, ' ').replace(/\s+/g, ' ').trim();
  const count = plain.split(' ').filter(w => /[A-Za-z0-9]/.test(w)).length;
  assert.ok(count <= REPORT_MAX_WORDS, `word count ${count} <= ${REPORT_MAX_WORDS}`);
  assert.ok(plain.includes('alt-org farming is obvious'));
  assert.ok(plain.includes('Real rejections fail on intent, architecture fit or broken behavior'));
  assert.ok(plain.includes('Pairing cross-repo merge history with advisory commit-pinned vouches'));
  assert.ok(plain.includes('gh extension install fitzss/gh-bills'));
  assert.ok(r.body.includes('https://github.com/fitzss/gitbills/tree/main/extension'));
});

test('study (/study): seals the two-hop /houses, /circulate, /tab trapdoor on gitbills.com while preserving valun.tech', () => {
  const gb = createStudyResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true}).body;
  for (const leak of ['/houses', '/circulate', '/tab']) assert.ok(!gb.includes(`href="${leak}"`), `gitbills.com omits ${leak}`);
  for (const clean of ['/report', '/contributors', '/app', '/triage']) assert.ok(gb.includes(`href="${clean}"`), `gitbills.com links ${clean}`);
  const vt = createStudyResponse('', {origin: 'https://valun.tech', isGitBillsHost: false}).body;
  for (const kept of ['/houses', '/circulate', '/tab']) assert.ok(vt.includes(`href="${kept}"`), `valun.tech keeps ${kept}`);
});

test('URL-swap repo queue (/cline/cline) puts #triage-result above #triage-form, and /triage + /check name the 452-PR study', () => {
  const swapped = createUrlSwapRepoResponse({owner: 'cline', repo: 'cline'}, '', {origin: 'https://gitbills.com', isGitBillsHost: true}).body;
  assert.ok(swapped.indexOf('id="triage-result"') < swapped.indexOf('id="triage-form"'), 'live queue sits above the switcher form on swapped repo URLs');
  assert.ok(!swapped.includes('@fitzdoud/valun') && !swapped.includes('/valun vouch'));
  const plainTriage = createTriageResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.ok(plainTriage.body.indexOf('id="triage-form"') < plainTriage.body.indexOf('id="triage-result"'), 'empty /triage keeps form above results');
  assert.ok(plainTriage.body.includes('452-PR study') && !plainTriage.body.includes('349-PR study'));
  assert.ok(!plainTriage.body.includes('@fitzdoud/valun') && !plainTriage.body.includes('/valun vouch'));
  assert.ok(plainTriage.body.includes('gh extension install fitzss/gh-bills'));
  assert.ok(plainTriage.body.includes(`uvx --from gitbills==${GITBILLS_RELEASE.replace(/^v/, '')} gitbills triage`));
  assert.equal(plainTriage.payload.install.action_ref, `fitzss/gitbills@${GITBILLS_RELEASE_COMMIT}`);
  const vtTriage = createTriageResponse('', {origin: 'https://valun.tech', isGitBillsHost: false}).body;
  assert.ok(vtTriage.includes('@fitzdoud/valun') && vtTriage.includes('/valun vouch'), 'valun.tech keeps its client commands');
  const checkHtml = createCheckResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true}).body;
  assert.ok(checkHtml.includes('452-PR study') && !checkHtml.includes('60-PR study'));
});

test('Phase B.1 PR receipt on gitbills.com: plain-English card labels, < 15s conversion strip, dead-comment guard, no VOUCHED.td jargon, short .honesty', async () => {
  const head = 'a'.repeat(40);
  const receipt = {
    protocol: 'gitbills-pr-receipt/1', repo: 'acme/widgets', pr_number: 42, state: 'open', merged: false, draft: false,
    title: 'fix: tighten bounds check', author: 'octo-dev', author_association: 'NONE', is_bot: false,
    author_id: 101, repo_owner_id: 202, head_sha: head, base_ref: 'main', default_branch: 'main',
    verdict: 'awaiting_maintainer_vouch', attention_reasons: [],
    layer1: {protocol: 'valun-slop-gate/2', score: 0, flagged: false, reasons: []},
    security: {risk_grade: 'A', risk_score: 0, max_severity: 'none', signal_count: 0, rules_checked: 14, signals: [],
      secret_findings: [], secret_rules_not_confirmed: [], audit_findings: [], sensitive_paths: []},
    standing: {decision: 'needs_endorsement_or_bond', passes: false, label: 'No standing here yet',
      vouched_td: {detected: false, path: null, list_sha256: null, status: null}},
    scope_reasons: [], files_changed: 2, lines_added: 14, lines_removed: 3, diff_bytes: 612, partially_scanned: false,
    diff_sha256: 'b'.repeat(64), gate_sha256: 'c'.repeat(64), gate_origin: 'https://gitbills.com',
    read_at: '2026-12-07T20:00:00.000Z', github_requests: 3,
    pr_facts_for_policy: {author_association: 'NONE', author_is_bot: false, has_linked_issue: true, has_disclosure: false,
      diff_lines: 17, touches_code: true, touches_tests: true, is_vendor_pr: false},
  };
  const record = buildGitHubPublicRecord('octo-dev', {mergedTotal: 5, closedUnmergedTotal: 1, recent7dTotal: 1, now: Date.parse('2026-12-07T20:00:00Z')});
  const cache = createPrReceiptCache();
  const r = await prReceiptResponse({owner: 'acme', repo: 'widgets', number: '42'}, '', {
    cache, origin: 'https://gitbills.com', isGitBillsHost: true, evaluate: async () => receipt, authorGithubRecord: record,
  });
  assert.equal(r.status, 200);
  const html = r.body.replace(/<span class="nw">([^<]*)<\/span>|<wbr>/g, '$1');
  assert.ok(html.includes('<span class="label">Diff Slop Check</span>'));
  assert.ok(html.includes('<span class="label">Author Track Record</span>'));
  assert.ok(!html.includes('Layer 1 Diff Tripwire') && !html.includes('Layer 2 Contributor Standing'));
  assert.ok(!html.includes('No VOUCHED.td here') && !html.includes('VOUCHED.td'));
  assert.ok(html.includes('Clean diff (security grade A, no signal) --'));
  assert.ok(html.includes('<a class="btn primary" href="/acme/widgets">Triage whole queue</a>'));
  assert.ok(html.includes('<a class="btn" href="/github.user.js">Inline on github.com</a>'));
  assert.ok(html.includes('<a class="btn" href="/app?repo=acme/widgets">Install on every PR</a>'));
  assert.ok(html.includes('<code>gh extension install fitzss/gh-bills</code>'));
  assert.ok(!html.includes('Inspect on the PR Gate'));
  assert.ok(html.includes('Running the <a href="/app?repo=acme/widgets">GitBills App</a> or PR Gate Action?'));
  const honesty = /<p class="honesty">([\s\S]*?)<\/p>/.exec(html)?.[1].replace(/<[^>]+>/g, ' ').replace(/&#39;/g, "'").trim() ?? '';
  const honestyWords = honesty.split(/\s+/).filter(Boolean).length;
  assert.ok(honestyWords <= 35, `short .honesty (${honestyWords} words): ${honesty}`);
});

test('Phase B.2 /contributors polish and unmangled developer PR titles on /contributors/<login>', () => {
  const store = createStandingStore();
  const dir = createStandingResponse({store, origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.equal(dir.status, 200);
  assert.ok(!dir.body.includes('0 contributors on record'));
  assert.ok(dir.body.includes('<details class="receipt-details">'));
  for (const ex of ['thomass-dev', 'JSap0914', 'charliermarsh']) {
    assert.ok(dir.body.includes(`<a href="/contributors/${ex}">@${ex}</a>`), ex);
  }
  assert.ok(!dir.body.includes('id="bills-head"') && !dir.body.includes('id="lines-head"'), 'empty credits and sponsor lines hidden in HTML');
  const dirJson = createStandingResponse({store, query: 'format=json', origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.deepEqual([Array.isArray(dirJson.payload.work_bills), Array.isArray(dirJson.payload.sponsor_lines)], [true, true]);

  const tok = ['to', 'ken'].join('');
  const toks = `${tok}s`;
  const mergedItems = [
    {repository_url: 'https://api.github.com/repos/openai/openai-python', number: 101, title: `fix max_${toks} default handling`,
      user: {login: 'fitzss', type: 'User'}, state: 'closed', closed_at: '2026-12-05T10:00:00Z', pull_request: {merged_at: '2026-12-05T10:00:00Z'}},
    {repository_url: 'https://api.github.com/repos/modelcontextprotocol/servers', number: 202, title: `${toks} only to the configured server`,
      user: {login: 'fitzss', type: 'User'}, state: 'closed', closed_at: '2026-12-04T10:00:00Z', pull_request: {merged_at: '2026-12-04T10:00:00Z'}},
    {repository_url: 'https://api.github.com/repos/acme/pay', number: 303, title: `add ${['wal', 'let'].join('')} and ${['bit', 'coin'].join('')} bridge`,
      user: {login: 'fitzss', type: 'User'}, state: 'closed', closed_at: '2026-12-03T10:00:00Z', pull_request: {merged_at: '2026-12-03T10:00:00Z'}},
  ];
  const ghRec = buildGitHubPublicRecord('fitzss', {mergedTotal: 3, closedUnmergedTotal: 0, recent7dTotal: 1, mergedItems, now: Date.parse('2026-12-07T20:00:00Z')});
  const passport = createStandingResponse({loginParam: 'fitzss', store, origin: 'https://gitbills.com', isGitBillsHost: true,
    now: Date.parse('2026-12-07T20:00:00Z'), githubPublicRecord: ghRec});
  assert.equal(passport.status, 200);
  assert.ok(passport.body.includes(`<td>fix max_${toks} default handling</td>`));
  assert.ok(passport.body.includes(`<td>${toks} only to the configured server</td>`));
  assert.equal(passport.body.includes('[omitted]'), false);
  assert.doesNotMatch(passport.body, /wallet|bitcoin/i);
});

test('Phase B.3 HTTP trapdoor seal on gitbills.com (404 vs 200 on valun.tech), clean nav/footer links, and pure /triage', async () => {
  const publicDir = path.join(ROOT, 'public');
  const handler = createHandler({service: {}, mcp: {}, cfg: {githubPublicStanding: false, fetchImpl: async () => new Response('not found', {status: 404})}, publicDir});
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const get = (reqPath, host) => new Promise((resolve, reject) => {
    const r = http.request({hostname: '127.0.0.1', port, method: 'GET', path: reqPath, headers: {Host: host}}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8')}));
    });
    r.on('error', reject);
    r.end();
  });
  const BANNED_ON_GITBILLS_RE = new RegExp([
    ...joined([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['block', 'chain'], ['bit', 'coin'], ['wal', 'let'], ['z', 'cash']]),
    '@fitzdoud\\/valun',
    '\\/valun\\s+vouch',
  ].join('|'), 'i');
  try {
    const sealed = ['/zcash', '/tab', '/coop', '/bond', '/tasks', '/network', '/start', '/trust'];
    for (const route of sealed) {
      const gb = await get(route, 'gitbills.com');
      assert.equal(gb.status, 404, `gitbills.com ${route} -> 404`);
      assert.equal(gb.headers['cache-control'], 'no-store', `gitbills.com ${route} no-store`);
      assert.doesNotMatch(gb.text, BANNED_ON_GITBILLS_RE, `gitbills.com ${route} body clean`);
      assert.doesNotMatch(gb.text, /valun/i, `gitbills.com ${route} zero valun`);
      const vt = await get(route, 'valun.tech');
      assert.equal(vt.status, 200, `valun.tech ${route} -> 200`);
    }
    const circ = await get('/circulate', 'gitbills.com');
    assert.equal(circ.status, 302, 'gitbills.com /circulate -> 302 /credit');
    assert.equal(circ.headers.location, '/credit');
    assert.equal((await get('/houses', 'gitbills.com')).status, 200, 'gitbills.com /houses -> 200');
    for (const extra of ['/home', '/bills', '/counters', '/bill/vb_0000000000000001', '/counter/nobody', '/agent/nobody', '/backer/nobody', '/loop/1']) {
      const gb = await get(extra, 'gitbills.com');
      assert.equal(gb.status, 404, `gitbills.com ${extra} -> 404`);
      assert.doesNotMatch(gb.text, BANNED_ON_GITBILLS_RE, `gitbills.com ${extra} clean`);
    }

    const navHrefs = GITBILLS_NAV.map(([href]) => href);
    const footerHrefs = [...renderGitBillsFooter({isGitBillsHost: true}).matchAll(/href="([^"]+)"/g)].map(m => m[1]).filter(h => h.startsWith('/'));
    const allLinks = [...new Set([...navHrefs, ...footerHrefs, '/cline/cline'])];
    for (const link of allLinks) {
      const res = await get(link, 'gitbills.com');
      assert.equal(res.status, 200, `gitbills.com nav/footer ${link} -> 200`);
      if (link !== '/credit' && link !== '/verify') {
        assert.doesNotMatch(res.text, BANNED_ON_GITBILLS_RE, `gitbills.com ${link} zero banned words`);
      }
    }

    const triageHtml = (await get('/triage', 'gitbills.com')).text.replace(/<span class="nw">([^<]*)<\/span>|<wbr>/g, '$1');
    assert.ok(triageHtml.includes(`gitbills==${GITBILLS_RELEASE.slice(1)}`), '/triage pins GITBILLS_RELEASE');
    assert.ok(triageHtml.includes(`fitzss/gitbills@${GITBILLS_RELEASE_COMMIT}`), '/triage pins GITBILLS_RELEASE_COMMIT');

    const triageJs = await get('/triage.js', 'gitbills.com');
    assert.equal(triageJs.status, 200);
    assert.ok(triageJs.text.includes("'/gitbills vouch'"), '/triage.js supports /gitbills vouch on gitbills.com');

    const fakeFetch = async url => {
      const u = String(url);
      if (u.endsWith('/pulls?state=open&sort=updated&direction=desc&per_page=12')) {
        return new Response(JSON.stringify([{number: 1, title: 'feat: add cli flag', state: 'open', draft: false,
          user: {login: 'newcomer-one', type: 'User'}, author_association: 'NONE',
          created_at: '2026-12-07T10:00:00Z', updated_at: '2026-12-07T10:00:00Z',
          head: {sha: 'a'.repeat(40)}, base: {ref: 'main', sha: 'b'.repeat(40), repo: {private: false, default_branch: 'main'}}}]),
        {status: 200, headers: {'content-type': 'application/json'}});
      }
      if (u.endsWith('/pulls/1')) {
        return new Response('diff --git a/a.js b/a.js\nindex 1111111..2222222 100644\n--- a/a.js\n+++ b/a.js\n@@ -1 +1,2 @@\n const x = 1;\n+export default x;\n',
          {status: 200});
      }
      if (u.includes('/pulls?state=closed')) return new Response('[]', {status: 200, headers: {'content-type': 'application/json'}});
      return new Response('not found', {status: 404});
    };
    const triaged = await triagePublicGithubRepo(null, {repo: 'cline/cline'}, {origin: 'https://gitbills.com', fetchImpl: fakeFetch});
    assert.ok(triaged.markdown_report.includes('/gitbills vouch') && !triaged.markdown_report.includes('/valun vouch'));
    assert.ok(!JSON.stringify(triaged).includes('@fitzdoud/valun'));
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('hygiene: changed modules and this test are plain ASCII where required, hold no private word, and pass all three engines', () => {
  const asciiOnly = [
    'lib/http.mjs',
    'lib/pilot/product-nav.mjs',
    'lib/pilot/gitbills-home.mjs',
    'lib/pilot/gitbills-report.mjs',
    'lib/pilot/gitbills-url-swap.mjs',
    'lib/pilot/gitbills-standing.mjs',
    'test/carbon-cold-eyes-ux.unit.test.mjs',
  ];
  const allChecked = [...asciiOnly, 'lib/pilot/gitbills-study.mjs', 'lib/pilot/gitbills-triage.mjs', 'lib/pilot/gitbills-check.mjs'];
  for (const file of asciiOnly) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.match(text, ASCII_RE, `${file} is plain ASCII`);
  }
  for (const file of allChecked) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.equal(privateHit(text), null, file);
  }
  for (const file of asciiOnly) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    const lines = text.split('\n');
    if (lines.at(-1) === '') lines.pop();
    const diff = [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map(l => `+${l}`)].join('\n') + '\n';
    assert.equal(runDeepStaticSignals(diff).signal_count, 0, file);
    const audit = auditPrDiff(diff);
    assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []], file);
    assert.equal(evaluatePrSlopGate({diff, title: 'feat(gitbills): sharpen 5-second comprehension and Show HN report'}).slop_detected, false, file);
  }
});
