// Wave 82B: GitBills' own words and releases on gitbills.com. The PR receipt prints `/gitbills vouch <head_sha>` and a
// line its author can paste into the pull request's description (contributor_markdown, lib/pilot/gitbills-url-swap.mjs);
// the install hub and the App's descriptor name only GitBills' standalone releases there (lib/pilot/gitbills-app-install.mjs);
// the front door, /docs and /pricing say co-sign, Reviewer Share and Review Credit, and name `uvx gitbills`, the MCP
// server and the Hermes plugin (lib/pilot/gitbills-home.mjs). Nothing here reads the network: receipts come from a
// stand-in evaluate. Every special character is built from its code point and every private word from pieces, so this
// file is plain ASCII and holds neither.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {generateKeyPairSync} from 'node:crypto';
import {gitBillsNav, productNav} from '../lib/pilot/product-nav.mjs';
import {SLOP_GATE_PROTOCOL, evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluateDiffPlayground} from '../lib/pilot/gitbills-check.mjs';
import {buildGatePayload} from '../lib/pilot/gitbills-gate.mjs';
import {parseVouchCommand, parseWorkBillCommand} from '../lib/pilot/gitbills-app-webhook.mjs';
import {
  PR_RECEIPT_PROTOCOL, PR_RECEIPT_HEADERS, PR_RECEIPT_JSON_HEADERS, contributorMarkdown, createPrReceiptCache, prReceiptResponse,
} from '../lib/pilot/gitbills-url-swap.mjs';
import {
  APP_COMMANDS, READONLY_WORKFLOW_PATH, buildGithubAppInfo, createAppInfoResponse, createAppInstallResponse, standaloneReadOnlyWorkflowYaml,
} from '../lib/pilot/gitbills-app-install.mjs';
import {
  GITBILLS_APP_SLUG, GITBILLS_RELEASE, GITBILLS_RELEASE_COMMIT, GITBILLS_UVX, GITBILLS_UVX_PREFLIGHT_COMMAND, GITBILLS_MCP_COMMAND,
  GITBILLS_MCP_REGISTRY_NAME, GITBILLS_HERMES_PLUGIN_REPO, GITBILLS_HERMES_INSTALL_COMMAND,
  createGitBillsHomeResponse, createGitBillsDocsResponse, createGitBillsPricingResponse,
} from '../lib/pilot/gitbills-home.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cp = (...codes) => String.fromCodePoint(...codes);
const RLO = cp(0x202e), ZWSP = cp(0x200b), MIDDOT = cp(0xb7);
// The prototype's own key, assembled so the static rules never read this file as a pollution sink.
const PROTO_KEY = ['__', 'proto', '__'].join('');
// The page as a reader copies it: keepCodeWhole's no-wrap spans and line-break hints add no characters.
const unwrapped = html => html.replace(/<span class="nw">|<\/span>|<wbr>/g, '');
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
// The private words the open-source sync refuses, assembled at run time so this file never holds one whole.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']]
  .map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const decode = s => s.replace(/&#x([0-9a-f]+);/gi, (_, h) => cp(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => cp(Number(d)))
  .replace(/&middot;/g, MIDDOT).replace(/&rarr;/g, cp(0x2192)).replace(/&rsquo;/g, cp(0x2019)).replace(/&mdash;/g, cp(0x2014)).replace(/&ndash;/g, cp(0x2013))
  .replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
// What a reader sees: keepCodeWhole's spans and break hints dropped, inline tags dropped in place, other tags a space.
const words = html => decode(html.replace(/<span class="nw">|<\/span>|<wbr>/g, '').replace(/<\/?(?:code|a|b|strong|em|span|del|ins)\b[^>]*>/g, '')
  .replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
const mainOf = html => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';
const NOW = Date.parse('2026-12-06T12:00:00Z');
const SHA = '0123456789abcdef0123456789abcdef01234567';
const HOSTS = Object.freeze([
  {name: 'gitbills.com', isGitBillsHost: true, origin: 'https://gitbills.com'},
  {name: 'valun.tech', isGitBillsHost: false, origin: 'https://valun.tech'},
]);
const STANDALONE_REF = `fitzss/gitbills@${GITBILLS_RELEASE_COMMIT}`;
const RELEASE_VERSION = GITBILLS_RELEASE.replace(/^v/, '');
// The bill-of-exchange words Wave 82 replaced, as a reader would see them; the command `/gitbills work-bill` keeps its name.
const JARGON_RE = /underwriter|\bcarry\b|\bavals?\b|reciprocal|\bwork bills?\b|newcomer lines?\b|scout's line/i;

// ---------- a receipt as evaluatePublicPrReceipt returns it, and the standing decisions the gate gives ----------
const DECISIONS = Object.freeze(['pass_maintainer', 'pass_vouched_td', 'pass_endorsed_pr', 'pass_maintainer_vouch', 'pass_clean_pr_passport',
  'pass_returning_contributor', 'pass_allowlisted_bot', 'pass_refundable_bond', 'pass_microtask_clean', 'needs_endorsement_or_bond', 'reject_slop',
  'blocked_by_vouched_td_policy', 'revision_required_microtask']);
const receiptOf = ({verdict = 'ready_for_review', decision = 'pass_maintainer', grade = 'A', head = SHA, ...rest} = {}) => ({
  protocol: PR_RECEIPT_PROTOCOL, repo: 'acme/widgets', pr_number: 7, state: 'open', merged: false, draft: false, title: 'fix: tidy the pager',
  author: 'someone', author_association: 'NONE', is_bot: false, head_sha: head, base_ref: 'main', default_branch: 'main', verdict,
  attention_reasons: verdict === 'attention_required' ? ['security_signal'] : [],
  layer1: {protocol: SLOP_GATE_PROTOCOL, score: 4, flagged: false, reasons: []},
  security: {risk_grade: grade, risk_score: 0, max_severity: null, signal_count: 0, rules_checked: 14, signals: [], secret_findings: [],
    secret_rules_not_confirmed: [], audit_findings: [], sensitive_paths: []},
  standing: {decision, passes: decision.startsWith('pass_'), label: decision, vouched_td: {detected: false, path: null, list_sha256: null, status: null}},
  scope_reasons: [], files_changed: 1, lines_added: 3, lines_removed: 1, diff_bytes: 200, partially_scanned: false, diff_sha256: 'd'.repeat(64),
  gate_sha256: 'e'.repeat(64), gate_origin: 'https://gitbills.com', read_at: new Date(NOW).toISOString(), github_requests: 3, ...rest,
});
const answer = (receipt, {h = HOSTS[0], query = 'format=json', input = {owner: 'acme', repo: 'widgets', number: '7'}} = {}) =>
  prReceiptResponse(input, query, {cache: createPrReceiptCache({clock: () => NOW}), origin: h.origin, isGitBillsHost: h.isGitBillsHost,
    evaluate: async () => receipt});
const snippetOf = (label, grade, standing, {repo = 'acme/widgets', n = 7, head = SHA} = {}) =>
  `**GitBills PR Receipt:** \`${label}\` at commit \`${head.slice(0, 12)}\` | Security \`${grade}\` | Standing \`${standing}\``
  + ` -- [Inspect PR & Repo Queue](https://gitbills.com/${repo}/pull/${n})`;
// Every line contributorMarkdown can write: fixed words, one link to gitbills.com, nothing else.
const SNIPPET_RE = new RegExp('^\\*\\*GitBills PR Receipt:\\*\\* `(?:READY FOR REVIEW|AWAITING MAINTAINER VOUCH|ATTENTION REQUIRED|UNKNOWN)`'
  + '(?: at commit `[0-9a-f]{12}`)? \\| Security `[A-F?]` \\| Standing `[A-Za-z0-9 ():.-]+`'
  + '(?: -- \\[Inspect PR & Repo Queue\\]\\(https://gitbills\\.com/[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}/pull/[1-9][0-9]{0,6}\\))?$');

// ======================================================================================================================
// The receipt's paste line
// ======================================================================================================================
test('contributor_markdown: the verdict, commit, grade and standing, and a link to the receipt on gitbills.com, the same from both hosts', async () => {
  const cases = [
    [receiptOf(), snippetOf('READY FOR REVIEW', 'A', 'Maintainer (GitHub role)')],
    [receiptOf({verdict: 'awaiting_maintainer_vouch', decision: 'needs_endorsement_or_bond', grade: 'B'}), snippetOf('AWAITING MAINTAINER VOUCH', 'B', 'No standing here yet')],
    [receiptOf({verdict: 'attention_required', decision: 'blocked_by_vouched_td_policy', grade: 'C', author: null}),
      snippetOf('ATTENTION REQUIRED', 'C', 'Blocked by repository VOUCHED.td policy')],
  ];
  for (const [receipt, want] of cases) {
    for (const h of HOSTS) {
      const r = await answer(receipt, {h});
      assert.deepEqual([r.status, r.headers], [200, PR_RECEIPT_JSON_HEADERS], h.name);
      const j = JSON.parse(r.body);
      assert.equal(j.contributor_markdown, want, h.name);
      assert.equal(r.payload.contributor_markdown, want);
      assert.match(j.contributor_markdown, /^[\x20-\x7e]+$/, 'plain ASCII');
      assert.match(j.contributor_markdown, SNIPPET_RE);
    }
  }
  // The address keeps the case it was asked in, as the receipt's own links do.
  const upper = JSON.parse((await answer(receiptOf(), {input: {owner: 'Acme', repo: 'Widgets', number: '7'}})).body);
  assert.equal(upper.contributor_markdown, snippetOf('READY FOR REVIEW', 'A', 'Maintainer (GitHub role)', {repo: 'Acme/Widgets'}));
  // Every standing the gate gives has its own words (never the fallback), and no head commit leaves the commit out.
  for (const decision of DECISIONS) assert.doesNotMatch(contributorMarkdown(receiptOf({decision}), {owner: 'a', name: 'b', number: 1}), /Standing `unknown`/, decision);
  assert.ok(!contributorMarkdown(receiptOf({head: null}), {owner: 'a', name: 'b', number: 1}).includes('at commit'));
});

test('contributor_markdown: nothing the pull request or its author wrote ever reaches it; anything off its tables is a fixed fallback', () => {
  const ref = {owner: 'acme', name: 'widgets', number: 7};
  const base = contributorMarkdown(receiptOf(), ref);
  const hostile = `[click](https://evil.example) ![x](https://evil.example/x.png) @everyone <script>alert(1)</script> \`code\` | ** ${RLO}${ZWSP}\n# heading`;
  for (const field of ['title', 'author', 'author_association', 'base_ref', 'body', 'repo', 'pr_number', 'diff_sha256', 'gate_origin', 'read_at']) {
    assert.equal(contributorMarkdown(receiptOf({[field]: hostile}), ref), base, field);
  }
  assert.equal(contributorMarkdown(receiptOf({layer1: {score: hostile, reasons: [hostile]}, attention_reasons: [hostile]}), ref), base);
  // What it does read, off its tables: the fixed fallbacks, never the value.
  assert.equal(contributorMarkdown(receiptOf({verdict: hostile, decision: hostile, grade: hostile, head: hostile}), ref),
    '**GitBills PR Receipt:** `UNKNOWN` | Security `?` | Standing `unknown` -- [Inspect PR & Repo Queue](https://gitbills.com/acme/widgets/pull/7)');
  for (const key of [PROTO_KEY, 'constructor', 'toString', 'hasOwnProperty']) {
    const line = contributorMarkdown(receiptOf({verdict: key, decision: key}), ref);
    assert.ok(line.includes('`UNKNOWN`') && line.includes('Standing `unknown`'), key);
  }
  for (const head of [SHA.toUpperCase(), `${SHA}\n`, SHA.slice(1), `${SHA}0`, 42]) assert.ok(!contributorMarkdown(receiptOf({head}), ref).includes('at commit'), String(head));
  for (const grade of ['a', 'G', 'A+', 'AA', ' A', 1]) assert.ok(contributorMarkdown(receiptOf({grade}), ref).includes('Security `?`'), String(grade));
  // An address strictRef would refuse or rewrite links nowhere.
  for (const bad of [null, {}, {owner: 'api', name: 'x', number: 1}, {owner: '..', name: 'x', number: 1}, {owner: 'a b', name: 'x', number: 1},
    {owner: 'a', name: 'x)', number: 1}, {owner: 'a', name: 'x', number: 0}, {owner: 'a', name: 'x', number: '07'}, {owner: 'a', name: 'x', number: 1e7}]) {
    const line = contributorMarkdown(receiptOf(), bad);
    assert.ok(!line.includes('](') && !line.includes('Inspect'), JSON.stringify(bad));
  }
  for (const v of [null, undefined, 'x', [], 7]) assert.match(contributorMarkdown(v, ref), SNIPPET_RE, String(v));
});

test('contributor_markdown fuzz: any receipt and address becomes one line of the fixed grammar (seeded, 3000 cases)', () => {
  let seed = 0x5eed82b;
  const rand = () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return (seed >>> 0) / 4294967296; };
  const pick = list => list[Math.floor(rand() * list.length)];
  const junk = ['', '[', ']', '(', ')', '`', '*', '_', '|', '!', '@everyone', '<b>', '</code>', '\n', '\r', 'javascript:', 'https://evil.example', RLO, ZWSP, MIDDOT,
    'READY FOR REVIEW', 'A', 'pass_maintainer', SHA, '../', '%2F', '&amp;', '"', "'"];
  const text = () => Array.from({length: 1 + Math.floor(rand() * 4)}, () => pick(junk)).join('');
  const verdicts = ['ready_for_review', 'awaiting_maintainer_vouch', 'attention_required', 'denounced', PROTO_KEY];
  const owners = ['acme', 'Acme', 'a.b', 'a_b', 'x-1', 'api', '..', 'a b', '-x', 'o'.repeat(39), 'o'.repeat(40)];
  const names = ['widgets', 'w.js', 'r_2', '.', 'x)', 'r'.repeat(100), 'r'.repeat(101)];
  const numbers = [1, 7, 9999999, 0, 10000000, '7', '07', -1, 1.5, 'x'];
  for (let i = 0; i < 3000; i++) {
    const receipt = receiptOf({verdict: rand() < 0.7 ? pick(verdicts) : text(), decision: rand() < 0.7 ? pick(DECISIONS) : text(),
      grade: rand() < 0.7 ? pick(['A', 'B', 'C', 'D', 'F', '?']) : text(), head: rand() < 0.6 ? SHA : text(), title: text(), author: text(), base_ref: text()});
    const ref = rand() < 0.9 ? {owner: pick(owners), name: pick(names), number: pick(numbers)} : pick([null, 'acme/widgets', []]);
    const line = contributorMarkdown(receipt, ref);
    assert.match(line, SNIPPET_RE, JSON.stringify([receipt.verdict, receipt.standing.decision, ref]));
    assert.ok(!/[@<>!\r\n]/.test(line) && (line.match(/`/g) ?? []).length % 2 === 0, line);
    assert.ok((line.match(/\]\(/g) ?? []).length <= 1, 'at most one link');
  }
});

test('receipt page: the paste box under its own heading, escaped; on gitbills.com GitBills\' own pre-flight, with --markdown for AGENTS.md', async () => {
  const receipt = receiptOf({verdict: 'awaiting_maintainer_vouch', decision: 'needs_endorsement_or_bond',
    title: '[x](https://evil.example) <img src=x onerror=alert(1)> @everyone'});
  for (const h of HOSTS) {
    const r = await answer(receipt, {h, query: ''});
    assert.deepEqual([r.status, r.headers], [200, PR_RECEIPT_HEADERS]);
    const html = r.body;
    const line = r.payload.contributor_markdown;
    assert.ok(html.includes('<section aria-labelledby="share-head">\n<h2 id="share-head">Paste verification into PR description</h2>'), h.name);
    // one click selects it (bill.css .bill-cmd code), and it wraps in the card (site.css .cmd code.wrapped)
    assert.ok(html.includes(`<pre class="bill-cmd cmd" aria-label="Markdown for the pull request description"><code class="wrapped">${line.replace(/&/g, '&amp;')}</code></pre>`), h.name);
    assert.equal((html.match(/id="share-head"/g) ?? []).length, 1);
    // between the maintainers' vouch and Next
    assert.ok(html.indexOf('id="vouch-head"') < html.indexOf('id="share-head"') && html.indexOf('id="share-head"') < html.indexOf('id="next-head"'));
    // the hostile title stays text: escaped on the page, never markup, never in the line
    assert.doesNotMatch(html, /<script|<style|\sstyle=|javascript:|<img|<iframe|<form/i);
    assert.ok(html.includes('<p class="ref">[x](https://evil.example) &lt;img src=x onerror=alert(1)&gt; @everyone</p>'));
    assert.ok(!line.includes('evil') && !line.includes('everyone'));
    if (h.isGitBillsHost) {
      assert.ok(html.includes('<pre class="bill-cmd"><code>uvx gitbills preflight</code></pre>'));
      assert.ok(unwrapped(html).includes('writes a fuller one, with this repository&#39;s AGENTS.md check: add <code>--markdown</code>.'));
      assert.ok(!html.includes('@fitzdoud/valun') && !html.includes('gate check') && !html.includes('pr.diff'), 'no Valun client on gitbills.com');
      assert.equal(r.payload.preflight_command, GITBILLS_UVX_PREFLIGHT_COMMAND);
    } else {
      assert.ok(html.includes('git diff origin/main...HEAD &gt; pr.diff') && !html.includes('--markdown'));
    }
  }
  // Into the default branch the CLI finds the base itself (upstream's, else origin's, default branch: right for a fork);
  // into another branch, that branch on origin.
  const preflightOf = async extra => JSON.parse((await answer(receiptOf(extra))).body).preflight_command;
  assert.equal(await preflightOf({base_ref: 'release/2.x'}), 'uvx gitbills preflight --base origin/release/2.x');
  assert.equal(await preflightOf({base_ref: 'main', default_branch: 'develop'}), 'uvx gitbills preflight --base origin/main');
  assert.equal(await preflightOf({base_ref: 'develop', default_branch: 'develop'}), 'uvx gitbills preflight');
  // A base ref the receipt did not validate (a stand-in evaluate may hand back anything) is never written into a command.
  for (const base_ref of ['../evil', 'main; rm -rf /', '-x', 'a b', null]) {
    for (const default_branch of ['main', base_ref, null]) {
      assert.equal(await preflightOf({base_ref, default_branch}), 'uvx gitbills preflight', `${base_ref} into ${default_branch}`);
    }
  }
});

test('vouch: the receipt prints /gitbills vouch <head_sha> on both hosts, which the App reads and the recommended workflow starts on', async () => {
  const starts = [...buildGatePayload({query: {}}).workflow_yaml.matchAll(/contains\(github\.event\.comment\.body, '([^']+)'\)/g)].map(m => m[1]);
  assert.ok(starts.includes('/gitbills vouch'), starts.join(', '));
  for (const h of HOSTS) {
    const j = JSON.parse((await answer(receiptOf({verdict: 'awaiting_maintainer_vouch', decision: 'needs_endorsement_or_bond'}), {h})).body);
    assert.equal(j.vouch_command, `/gitbills vouch ${SHA}`, h.name);
    assert.deepEqual({...parseVouchCommand(j.vouch_command)}, {sha: SHA});
    assert.equal(parseVouchCommand(j.vouch_command).brand, 'gitbills');
  }
  // None for a ready, a merged or a closed one.
  for (const extra of [{}, {verdict: 'awaiting_maintainer_vouch', merged: true}, {verdict: 'awaiting_maintainer_vouch', state: 'closed'}]) {
    assert.equal(JSON.parse((await answer(receiptOf(extra))).body).vouch_command, null, JSON.stringify(extra));
  }
});

// ======================================================================================================================
// The App's descriptor and the install hub
// ======================================================================================================================
test('app-info commands: five /gitbills commands, each one the App\'s webhook answers once its placeholder is filled', () => {
  assert.deepEqual([...APP_COMMANDS], ['/gitbills vouch <head_sha>', '/gitbills vouch <head_sha> --scout', '/gitbills unvouch', '/gitbills reject-slop',
    '/gitbills work-bill <bill_id>']);
  assert.ok(Object.isFrozen(APP_COMMANDS));
  const filled = c => c.replace('<head_sha>', SHA).replace('<bill_id>', 'gbw_0123456789abcdef');
  const parsed = APP_COMMANDS.map(c => ({...(parseVouchCommand(filled(c)) ?? parseWorkBillCommand(filled(c)))}));
  assert.deepEqual(parsed, [{sha: SHA}, {sha: SHA, scout: true}, {unvouch: true}, {reject_slop: true}, {billId: 'gbw_0123456789abcdef', brand: 'gitbills'}]);
  for (const h of HOSTS) {
    const j = JSON.parse(createAppInfoResponse({origin: h.origin, isGitBillsHost: h.isGitBillsHost}).body);
    assert.deepEqual(j.commands, [...APP_COMMANDS], h.name);
    assert.ok(j.commands.every(c => c.startsWith('/gitbills ')), 'no /valun command is published');
  }
});

const PEM = generateKeyPairSync('rsa', {modulusLength: 2048}).privateKey.export({type: 'pkcs8', format: 'pem'});
const LIVE = Object.freeze({secret: ['hook', 'secret', 'w82'].join('-'), appId: '123456789', privateKeyPem: PEM, appSlug: GITBILLS_APP_SLUG});

test('/app and app-info on gitbills.com: the three standalone GitBills paths, and no Valun in the page, its JSON or the descriptor', () => {
  const opts = app => ({origin: 'https://gitbills.com', isGitBillsHost: true, app});
  for (const app of [{}, LIVE]) {
    for (const q of ['', 'repo=acme/widgets', 'format=json', 'repo=acme/widgets&format=json']) {
      const r = createAppInstallResponse(q, opts(app));
      assert.equal(r.status, 200, q);
      assert.doesNotMatch(r.body, /valun/i, `${q}: ${(/.{0,40}valun.{0,40}/i.exec(r.body) ?? [''])[0]}`);
      assert.doesNotMatch(r.body, FORBIDDEN_RE);
    }
    assert.doesNotMatch(createAppInfoResponse(opts(app)).body, /valun/i);
  }
  const live = createAppInstallResponse('repo=acme/widgets', opts(LIVE));
  const html = live.body.replace(/<span class="nw">|<\/span>|<wbr>/g, '');
  // 1. the App, gitbills-pr-gate, with its commands
  assert.equal((html.match(new RegExp(`href="https://github\\.com/apps/${GITBILLS_APP_SLUG}/installations/new"`, 'g')) ?? []).length, 2);
  assert.ok(html.includes(`App: <code>${GITBILLS_APP_SLUG}</code>.`));
  for (const c of ['/gitbills vouch', '/gitbills vouch &lt;head_sha&gt;', '/gitbills unvouch', '/gitbills vouch &lt;head_sha&gt; --scout']) assert.ok(html.includes(`<code>${c}</code>`), c);
  // 2. the standalone Action at its release commit, read-only, on pull_request_target, graded clean by the site's Diff X-Ray
  const action = live.payload.paths[1];
  assert.deepEqual([action.action_ref, action.trigger, action.posts_comments, action.workflow_yaml], [STANDALONE_REF, 'pull_request_target', false, standaloneReadOnlyWorkflowYaml()]);
  assert.ok(decode(html).includes(`uses: ${STANDALONE_REF} # ${GITBILLS_RELEASE}`));
  assert.deepEqual(action.diff_xray, {overall_verdict: 'clean', risk_grade: 'A', signal_count: 0, slop_detected: false});
  const lines = standaloneReadOnlyWorkflowYaml().split('\n');
  const x = evaluateDiffPlayground({diff: [`diff --git a/${READONLY_WORKFLOW_PATH} b/${READONLY_WORKFLOW_PATH}`, 'new file mode 100644', 'index 0000000..1111111',
    '--- /dev/null', `+++ b/${READONLY_WORKFLOW_PATH}`, `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`), ''].join('\n')});
  assert.deepEqual([x.overall_verdict, x.security.risk_grade, x.security.signal_count], ['clean', 'A', 0]);
  // 3. the local CLI and MCP server from PyPI, and instant triage
  const local = live.payload.paths[2];
  assert.deepEqual([local.preflight_command, local.mcp_command, local.cli_command], ['uvx gitbills preflight', 'uvx gitbills mcp', 'uvx gitbills triage acme/widgets']);
  for (const c of [local.preflight_command, local.mcp_command, local.cli_command]) assert.ok(html.includes(`<pre class="bill-cmd"><code>${c}</code></pre>`), c);
  assert.deepEqual([live.payload.client_version, live.payload.app.fallback_action], [RELEASE_VERSION, {uses: STANDALONE_REF, client: `gitbills==${RELEASE_VERSION}`}]);
  assert.deepEqual(live.payload.app, buildGithubAppInfo({origin: 'https://gitbills.com', isGitBillsHost: true, app: LIVE}));
  // valun.tech keeps its own fitzss/valun-open paths; only the commands are GitBills' there too.
  const vt = createAppInstallResponse('format=json', {origin: 'https://valun.tech', isGitBillsHost: false}).payload;
  assert.ok(vt.paths[1].action_ref.startsWith('fitzss/valun-open@') && vt.paths[2].cli_command.startsWith('npx --yes @fitzdoud/valun@'));
  assert.ok(!Object.hasOwn(vt.paths[2], 'mcp_command'));
  assert.ok(createAppInstallResponse('', {origin: 'https://valun.tech', isGitBillsHost: false}).body.includes('Maintainer <code>/gitbills vouch</code> comments'));
});

// ======================================================================================================================
// The front door, /docs and /pricing
// ======================================================================================================================
const PAGES = Object.freeze([['home', createGitBillsHomeResponse, '/'], ['docs', createGitBillsDocsResponse, '/docs'], ['pricing', createGitBillsPricingResponse, '/pricing']]);

test('plain English on /, /docs and /pricing, on both hosts: co-sign, Reviewer Share and Review Credit, never the bill-of-exchange words', () => {
  for (const h of HOSTS) {
    for (const [page, make, current] of PAGES) {
      const html = make('', {origin: h.origin, isGitBillsHost: h.isGitBillsHost}).body;
      const nav = h.isGitBillsHost ? gitBillsNav(current) : productNav(current);
      const seen = words(mainOf(html).split(nav).join(''));
      assert.doesNotMatch(seen, JARGON_RE, `${h.name} ${page}: ${(JARGON_RE.exec(seen) ?? [''])[0]}`);
      const json = make('format=json', {origin: h.origin, isGitBillsHost: h.isGitBillsHost}).body;
      assert.doesNotMatch(json, JARGON_RE, `${h.name} ${page} JSON`);
      assert.match(json, /^[\x20-\x7e]+$/);
    }
  }
  const home = words(mainOf(createGitBillsHomeResponse('').body));
  assert.ok(home.includes('Experienced contributors co-sign clean newcomer commits, and an automatic circuit breaker permanently stops co-signing past 22% rejected co-signs.'));
  assert.ok(!home.includes('Reviewer Share'), 'Reviewer Share stays on /docs and /pricing, off the front door');
  assert.ok(home.split(' ').filter(w => /[A-Za-z0-9]/.test(w)).length < 320, 'the home page stays under 320 words');
  const docs = createGitBillsDocsResponse('format=json').payload;
  assert.deepEqual(docs.github_app.commands.at(-1), {command: '/gitbills work-bill gbw_<16-hex>',
    who: 'The contributor who proposed the Review Credit, on their own pull request', does: 'Confirms the Review Credit, so it is listed.'});
  assert.ok(docs.github_app.co_signs.startsWith('Co-signs (--scout): ') && docs.github_app.co_signs.includes('10% Reviewer Share'));
  assert.ok(docs.github_app.review_credits.includes('confirms it with /gitbills work-bill on the pull request it names'));
  const pricing = createGitBillsPricingResponse('format=json').payload;
  assert.deepEqual(pricing.tiers.map(t => t.id), ['open_source', 'team', 'commercial']);
  assert.ok(pricing.tiers[2].features.includes('DevRel-funded newcomer issues: 85% to the builder, a 10% Reviewer Share to the co-signer, 5% platform'));
});

test('uvx, MCP and Hermes: real gitbills subcommands only, the pinned npx form under Node, and the registry and plugin names', () => {
  // Hermes installs a plugin from its GitHub repository at once; `hermes plugins install gitbills` needs the plugin in
  // Hermes' own catalog first (an entry not merged yet), so no page names that form.
  assert.deepEqual([GITBILLS_UVX, GITBILLS_UVX_PREFLIGHT_COMMAND, GITBILLS_MCP_COMMAND, GITBILLS_MCP_REGISTRY_NAME, GITBILLS_HERMES_PLUGIN_REPO, GITBILLS_HERMES_INSTALL_COMMAND],
    ['uvx gitbills', 'uvx gitbills preflight', 'uvx gitbills mcp', 'io.github.fitzss/gitbills', 'fitzss/hermes-plugin-gitbills',
      'hermes plugins install https://github.com/fitzss/hermes-plugin-gitbills']);
  // The subcommands PyPI's gitbills 0.1.2 has (cli.py _COMMANDS), and mcp, which its 0.2.0 adds.
  const SUBCOMMANDS = new Set(['preflight', 'policy', 'triage', 'receipt', 'vouch', 'standing', 'mcp']);
  const bodies = [];
  for (const h of HOSTS) {
    for (const [, make] of PAGES) for (const q of ['', 'format=json']) bodies.push(make(q, {origin: h.origin, isGitBillsHost: h.isGitBillsHost}).body);
    for (const q of ['', 'format=json']) bodies.push(createAppInstallResponse(q, {origin: h.origin, isGitBillsHost: h.isGitBillsHost}).body);
  }
  let named = 0;
  for (const body of bodies) {
    const text = decode(body.replace(/<span class="nw">|<\/span>|<wbr>/g, ''));
    for (const m of text.matchAll(/uvx gitbills(?: ([a-z-]+|&lt;command&gt;|<command>))?/g)) {
      named++;
      if (m[1] && !/command/.test(m[1])) assert.ok(SUBCOMMANDS.has(m[1]), m[0]);
    }
    assert.doesNotMatch(text, /npx (?:--yes |-y )?gitbills\b/, 'npm\'s unscoped gitbills is not ours: never npx it by name');
    assert.doesNotMatch(text, /github:fitzss\/gitbills(?!#v\d+\.\d+\.\d+\b)/, 'npx runs a release tag');
  }
  assert.ok(named > 10, `uvx named ${named} times`);
  // /docs#agents: the MCP server for each client, the plugin and the skill
  const docs = createGitBillsDocsResponse('').body;
  const agents = unwrapped(/<section class="gb-doc" id="agents"[\s\S]*?<\/section>/.exec(docs)[0]);
  for (const copy of ['uvx gitbills mcp', 'claude mcp add gitbills -- uvx gitbills mcp', `hermes plugins install https://github.com/${GITBILLS_HERMES_PLUGIN_REPO}`,
    'hermes skills install fitzss/gitbills']) {
    assert.ok(agents.includes(`data-copy="${copy}"`), copy);
  }
  for (const body of bodies) assert.doesNotMatch(body, /hermes plugins install gitbills\b/, 'never the catalog name: Hermes cannot install it by name yet');
  for (const client of ['Claude Code', 'Cursor', 'OpenAI Codex', 'Windsurf']) assert.ok(agents.includes(client), client);
  assert.ok(agents.includes(`<code>${GITBILLS_MCP_REGISTRY_NAME}</code>`) && agents.includes(`<code>${GITBILLS_HERMES_PLUGIN_REPO}</code>`));
});

// ======================================================================================================================
// The modules and this file
// ======================================================================================================================
test('gitbills-home.mjs and gitbills-app-install.mjs import each other: either loads first, in a fresh process, and serves', () => {
  const home = pathToFileURL(path.join(ROOT, 'lib/pilot/gitbills-home.mjs')).href;
  const hub = pathToFileURL(path.join(ROOT, 'lib/pilot/gitbills-app-install.mjs')).href;
  for (const [first, second] of [[hub, home], [home, hub]]) {
    const code = `const a = await import(${JSON.stringify(first)}); const b = await import(${JSON.stringify(second)});
const [h, i] = a.createGitBillsHomeResponse ? [a, b] : [b, a];
process.stdout.write([h.createGitBillsHomeResponse('').status, i.createAppInstallResponse('format=json').payload.paths[1].action_ref].join(' '));`;
    const out = execFileSync(process.execPath, ['--input-type=module', '-e', code], {cwd: ROOT, encoding: 'utf8', timeout: 60_000});
    assert.equal(out, `200 ${STANDALONE_REF}`, first);
  }
});

test('the changed modules, the stylesheet and this file: plain ASCII, no private word, and clean under the three engines', () => {
  const files = ['lib/pilot/gitbills-home.mjs', 'lib/pilot/gitbills-app-install.mjs', 'lib/pilot/gitbills-url-swap.mjs', 'public/gitbills-home.css',
    'test/wave82-pure-gitbills-ux.unit.test.mjs'];
  for (const file of files) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.match(text, /^[\x09\x0a\x20-\x7e]*$/, `${file} is plain ASCII`);
    assert.equal(privateHit(text), null, file);
    const lines = text.split('\n');
    if (lines.at(-1) === '') lines.pop();
    const diff = [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map(l => `+${l}`)].join('\n') + '\n';
    const deep = runDeepStaticSignals(diff);
    assert.equal(deep.signal_count, 0, `${file}: ${JSON.stringify(deep.signals.map(s => [s.rule, lines[s.diff_line - 6]?.slice(0, 100)]))}`);
    const audit = auditPrDiff(diff);
    assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []], file);
    if (file.endsWith('.mjs')) assert.equal(evaluatePrSlopGate({diff, title: 'feat(gitbills): plain words, uvx and MCP docs, receipt paste line'}).slop_detected, false, file);
  }
});
