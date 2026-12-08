// Wave 77 (W77-2): the open-source PR weather radar (GET /radar and GET /gitbills/radar, lib/pilot/gitbills-radar.mjs)
// and the install hub's hub-to-bills note (GET /app, lib/pilot/gitbills-app-install.mjs). The radar's figures are the
// study's own (EMPIRICAL_STUDY_DATA, lib/pilot/gitbills-study.mjs), held here against an independent table; its
// directory against the languages GitHub reported on 2026-12-05 in the study's categories; its snippets against the
// first client release with `preflight`; its words against the gate's word list on both hosts; and the page and its
// JSON as served, with and without the network. Every special character here is built from its code point and every
// private word from pieces, so this file is plain ASCII and holds neither.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {fileURLToPath} from 'node:url';
import {Pilot, PilotStore, PILOT_DENOMINATION} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {CLIENT, ACTION_COMMIT_SHA} from '../lib/a2a.mjs';
import {PUBLIC_ORIGIN} from '../lib/pilot/units.mjs';
import {PRODUCT_NAV, GITBILLS_NAV, productNav, gitBillsNav, renderGitBillsFooter} from '../lib/pilot/product-nav.mjs';
import {EMPIRICAL_STUDY_DATA, STUDY_CSP, STUDY_PROTOCOL, createStudyResponse} from '../lib/pilot/gitbills-study.mjs';
import {APP_CSP, APP_PAGE_PROTOCOL, createAppInstallResponse} from '../lib/pilot/gitbills-app-install.mjs';
import {TRIAGE_PAGE_PATH, parseTriageRepo} from '../lib/pilot/gitbills-triage.mjs';
import {renderGitBillsLlmsTxt} from '../lib/pilot/discovery.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {
  RADAR_PROTOCOL, RADAR_PAGE_PATH, RADAR_CSP, RADAR_HEADERS, RADAR_JSON_HEADERS, RADAR_ERROR_HEADERS, RADAR_JSON_ERROR_HEADERS,
  PREFLIGHT_CLI_MIN_VERSION, PR_TEMPLATE_PATH, AGENT_RULE_FILES, RADAR_LANGUAGES, RADAR_DIRECTORY, RADAR_SWAP_EXAMPLES,
  createRadarResponse,
} from '../lib/pilot/gitbills-radar.mjs';

const PUBLIC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const MODULE_SOURCE = fs.readFileSync(new URL('../lib/pilot/gitbills-radar.mjs', import.meta.url), 'utf8');
const cp = (...codes) => String.fromCodePoint(...codes);
const ZWSP = cp(0x200b), RLO = cp(0x202e), MIDDOT = cp(0xb7), RARR = cp(0x2192);
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
// The private words the open-source sync refuses, assembled at run time so this file never holds one whole.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['bra', 'in/e8dc'],
  ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']].map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const HIDDEN_RANGES = [[0xad], [0x34f], [0x61c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180e], [0x200b, 0x200f], [0x2028, 0x202e],
  [0x2060, 0x206f], [0x3164], [0xfeff], [0xffa0], [0xe0000, 0xe007f]];
const hiddenIn = text => [...text].filter(c => HIDDEN_RANGES.some(([a, b = a]) => c.codePointAt(0) >= a && c.codePointAt(0) <= b));
const decode = s => s.replace(/&#x([0-9a-f]+);/gi, (_, h) => cp(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => cp(Number(d)))
  .replace(/&middot;/g, MIDDOT).replace(/&rarr;/g, RARR).replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
// The page as a reader copies it: keepCodeWhole's no-wrap spans and line-break hints add no characters.
const unwrapped = html => html.replace(/<span class="nw">|<\/span>(?=[^<]*<\/code>)|<wbr>/g, '');
// The page's words as a reader sees them: the head dropped, inline tags dropped in place, other tags as a space,
// entities decoded, white space collapsed.
const words = html => decode(html.replace(/<head>[\s\S]*?<\/head>/, ' ').replace(/<\/?(?:code|a|b|strong|em|span|wbr)\b[^>]*>/g, '')
  .replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ');
const D = EMPIRICAL_STUDY_DATA;
const C2 = D.cohort2_live_queues, C3 = D.cohort3_blind_holdout;
const VERSION = CLIENT.replace(/^valun==/, '');
const versionParts = v => v.split('.').map(Number);
const notOlder = (a, b) => {
  const [x, y] = [versionParts(a), versionParts(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return true;
};
// The release the snippets name for a client pin: the pin, or the first release with `preflight` when the pin is older.
const preflightFor = version => (notOlder(version, PREFLIGHT_CLI_MIN_VERSION) ? version : PREFLIGHT_CLI_MIN_VERSION);
const PREFLIGHT = preflightFor(VERSION);
const COMMAND = `npx --yes @fitzdoud/valun@${PREFLIGHT} preflight`;
const HOSTS = Object.freeze([
  {name: 'gitbills.com', isGitBillsHost: true, origin: 'https://gitbills.com', nav: gitBillsNav('/radar'), brand: 'GitBills', queuePrefix: ''},
  {name: 'valun.tech', isGitBillsHost: false, origin: 'https://valun.tech', nav: productNav('/radar'), brand: 'Valun', queuePrefix: '/gitbills'},
]);
// valun.tech's product nav names Valun's own Zcash page (W74-RT-09); everything else on either host keeps to the words.
const wordsChecked = (body, h) => (h.isGitBillsHost ? body : body.split(h.nav).join(''));
const radar = (q, h, extra = {}) => createRadarResponse(q, {origin: h.origin, isGitBillsHost: h.isGitBillsHost, client: CLIENT, ...extra});

// The study's languages, as an independent table: Cohort 1's and Cohort 3's repositories and PRs added up by hand,
// most repositories first.
const EXPECTED_LANGUAGES = [
  ['Rust', 'rust', 14, 28, 31], ['Python', 'python', 14, 25, 26], ['TypeScript', 'typescript', 11, 17, 13], ['C/C++', 'c-cpp', 10, 21, 21],
  ['Go', 'go', 9, 20, 20], ['Java', 'java', 7, 15, 15], ['Zig', 'zig', 5, 12, 12], ['Ruby', 'ruby', 2, 4, 4], ['Elixir', 'elixir', 2, 4, 4],
  ['PHP', 'php', 1, 2, 2], ['C#', 'csharp', 1, 2, 2],
];
const C1K = 'cohort1_balanced_benchmark', C2K = 'cohort2_live_queues', C3K = 'cohort3_blind_holdout';
// The directory as it must read: each repository's primary language as GitHub reported it on 2026-12-05, in the
// study's categories (GitHub lists neovim as Vim Script; the study files it under C/C++). mitchellh/vouch (Nushell, in
// Cohort 2 only) and the gate's own repository are in no cohort that recorded a language.
const EXPECTED_DIRECTORY = [
  ['fastapi/fastapi', 'Python', [C1K, C2K], false], ['ghostty-org/ghostty', 'Zig', [C1K, C2K], true], ['mitchellh/vouch', null, [C2K], true],
  ['sharkdp/bat', 'Rust'], ['BurntSushi/ripgrep', 'Rust'], ['juspay/hyperswitch', 'Rust'], ['gleam-lang/gleam', 'Rust'],
  ['PrefectHQ/prefect', 'Python'], ['encode/httpx', 'Python'], ['Textualize/rich', 'Python'],
  ['trpc/trpc', 'TypeScript'], ['TanStack/query', 'TypeScript'], ['excalidraw/excalidraw', 'TypeScript'],
  ['junegunn/fzf', 'Go'], ['gohugoio/hugo', 'Go'], ['go-gitea/gitea', 'Go'],
  ['neovim/neovim', 'C/C++'], ['redis/redis', 'C/C++'], ['raysan5/raylib', 'C/C++'],
  ['rails/rails', 'Ruby'], ['Homebrew/brew', 'Ruby'], ['mockito/mockito', 'Java'], ['jenkinsci/jenkins', 'Java'],
  ['elixir-lang/elixir', 'Elixir'], ['phoenixframework/phoenix', 'Elixir'], ['laravel/framework', 'PHP'], ['zigtools/zls', 'Zig'],
  ['jellyfin/jellyfin', 'C#'],
  ['fitzss/valun-open', null, [], false],
].map(([repo, language, cohorts = [C3K], vouched = false]) => ({repo, language, cohorts, vouched_td: vouched}));
// The repositories the lane's brief named for the directory.
const BRIEF_REPOS = ['fastapi/fastapi', 'BurntSushi/ripgrep', 'sharkdp/bat', 'Textualize/rich', 'encode/httpx', 'PrefectHQ/prefect', 'trpc/trpc',
  'TanStack/query', 'excalidraw/excalidraw', 'junegunn/fzf', 'gohugoio/hugo', 'neovim/neovim', 'redis/redis', 'rails/rails', 'Homebrew/brew',
  'mockito/mockito', 'elixir-lang/elixir', 'phoenixframework/phoenix', 'laravel/framework', 'zigtools/zls', 'jellyfin/jellyfin',
  'mitchellh/vouch', 'ghostty-org/ghostty', 'fitzss/valun-open'];

// ---------- HTTP helpers ----------
function startServer(handler) {
  return new Promise(resolve => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({server, port: server.address().port}));
  });
}
const stopServer = server => new Promise(resolve => server.close(resolve));
function req(port, method, reqPath, {host = 'gitbills.com'} = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({hostname: '127.0.0.1', port, method, path: reqPath, headers: {Host: host}}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* not JSON */ }
        resolve({status: res.statusCode, headers: res.headers, text, json});
      });
    });
    r.on('error', reject);
    r.end();
  });
}
// A network server (a real Pilot on a scratch store) with the given route settings, or none.
async function withServer(cfg, fn) {
  let dir = null, pilotRoutes = null;
  if (cfg) {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w77-2-'));
    const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
    const pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}});
    pilotRoutes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 10_000, publicCacheMs: PUBLIC_CACHE_MS, ...cfg}});
  }
  const {server, port} = await startServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes}));
  try { return await fn(port); } finally {
    await stopServer(server);
    if (dir) fs.rmSync(dir, {recursive: true, force: true});
  }
}

// ======================================================================================================================
// Constants
// ======================================================================================================================
test('constants: protocol, path, /study\'s CSP, frozen headers, and the first client release with preflight', () => {
  assert.equal(RADAR_PROTOCOL, 'gitbills-radar/1');
  assert.equal(RADAR_PAGE_PATH, '/radar');
  assert.equal(RADAR_CSP, STUDY_CSP, '/study\'s policy');
  assert.equal(RADAR_CSP, APP_CSP, '/app\'s too');
  for (const part of ["default-src 'none'", "script-src 'none'", "connect-src 'none'", "form-action 'self'", "frame-ancestors 'none'"]) assert.ok(RADAR_CSP.includes(part), part);
  assert.deepEqual(RADAR_HEADERS, {'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': RADAR_CSP, 'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer', 'Cache-Control': 'public, max-age=300'});
  assert.deepEqual(RADAR_JSON_HEADERS, {...RADAR_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*'});
  assert.deepEqual(RADAR_ERROR_HEADERS, {...RADAR_HEADERS, 'Cache-Control': 'no-store'});
  assert.deepEqual(RADAR_JSON_ERROR_HEADERS, {...RADAR_JSON_HEADERS, 'Cache-Control': 'no-store'});
  for (const frozen of [RADAR_HEADERS, RADAR_JSON_HEADERS, RADAR_ERROR_HEADERS, RADAR_JSON_ERROR_HEADERS, AGENT_RULE_FILES, RADAR_LANGUAGES,
    RADAR_DIRECTORY, RADAR_SWAP_EXAMPLES, RADAR_DIRECTORY[0], RADAR_DIRECTORY[0].cohorts, RADAR_LANGUAGES[0].cohort1]) assert.ok(Object.isFrozen(frozen));
  // A floor, not the pin: the release after the last one without `preflight` (written in pieces, so a pin bump's
  // replace of the old version never rewrites it here).
  assert.equal(PREFLIGHT_CLI_MIN_VERSION, ['0', '9', '20'].join('.'));
  const lastWithout = ['0', '9', '19'].join('.');
  assert.ok(notOlder(PREFLIGHT_CLI_MIN_VERSION, lastWithout) && PREFLIGHT_CLI_MIN_VERSION !== lastWithout);
  assert.equal(PR_TEMPLATE_PATH, '.github/PULL_REQUEST_TEMPLATE.md');
  assert.deepEqual([...AGENT_RULE_FILES], ['AGENTS.md', 'CLAUDE.md']);
  // Wave 78 put the radar in GITBILLS_NAV; Wave 83's five-link nav leaves it to the front door's footer, which still
  // links it. PRODUCT_NAV is as Wave 75 left it.
  assert.ok(!PRODUCT_NAV.some(([href]) => href === '/radar'));
  assert.ok(!GITBILLS_NAV.some(([href]) => href === '/radar'));
  assert.ok(!renderGitBillsFooter().includes('<a href="/radar">Radar</a>') && renderGitBillsFooter({isGitBillsHost: false}).includes('<a href="/radar">Radar</a>'));
  assert.deepEqual([GITBILLS_NAV.length, PRODUCT_NAV.length], [6, 14]);
});

// ======================================================================================================================
// The data: the study's, and nothing else
// ======================================================================================================================
test('languages: Cohorts 1 and 3 added up by language, most repositories first; 76 of 88 repos, 150 merged and 150 rejected PRs', () => {
  assert.deepEqual(RADAR_LANGUAGES.map(r => [r.language, r.slug, r.repos, r.merged_prs, r.rejected_prs]), EXPECTED_LANGUAGES);
  // Each row is its two cohorts' figures for that language, and nothing else.
  for (const r of RADAR_LANGUAGES) {
    const c1 = D.cohort1_balanced_benchmark.languages.find(l => l.language === r.language) ?? {repos: 0, merged_prs: 0, rejected_prs: 0};
    const c3 = C3.languages.find(l => l.language === r.language) ?? {repos: 0, merged_prs: 0, rejected_prs: 0};
    assert.deepEqual(r.cohort1, {repos: c1.repos, merged_prs: c1.merged_prs, rejected_prs: c1.rejected_prs}, r.language);
    assert.deepEqual(r.cohort3, {repos: c3.repos, merged_prs: c3.merged_prs, rejected_prs: c3.rejected_prs}, r.language);
    assert.deepEqual([r.repos, r.merged_prs, r.rejected_prs], [c1.repos + c3.repos, c1.merged_prs + c3.merged_prs, c1.rejected_prs + c3.rejected_prs]);
  }
  // The two cohorts share no repository and no PR, so their sums count each once.
  assert.deepEqual(C3.shared_with_tuned_cohorts, {prs: 0, repos: 0});
  const repos = RADAR_LANGUAGES.reduce((a, r) => a + r.repos, 0);
  assert.equal(repos, D.cohort1_balanced_benchmark.distinct_oss_repos + C3.distinct_oss_repos);
  assert.equal(repos, 76);
  // The other 12 of the 88 are Cohort 2's live queues that Cohort 1 did not also draw.
  assert.equal(D.scope.distinct_oss_repos - repos, C2.distinct_oss_repos - D.scope.repos_in_both_cohorts.length);
  assert.equal(D.scope.distinct_oss_repos - repos, 12);
  assert.equal(RADAR_LANGUAGES.reduce((a, r) => a + r.merged_prs, 0), D.cohort1_balanced_benchmark.merged_prs + C3.merged_prs);
  assert.equal(RADAR_LANGUAGES.reduce((a, r) => a + r.rejected_prs, 0), D.cohort1_balanced_benchmark.maintainer_rejected_prs + C3.maintainer_rejected_prs);
  assert.equal(RADAR_LANGUAGES.length, C3.languages.length, 'the blind holdout alone spans all 11');
  for (const r of RADAR_LANGUAGES) assert.match(r.slug, /^[a-z][a-z0-9-]{0,20}$/, r.language);
});

test('directory: 29 public repositories, the brief\'s 24 and the rest of the blind holdout, each language and cohort as the study holds it', () => {
  assert.deepEqual(RADAR_DIRECTORY.map(e => ({...e, cohorts: [...e.cohorts]})), EXPECTED_DIRECTORY);
  assert.equal(RADAR_DIRECTORY.length, 29);
  assert.ok(RADAR_DIRECTORY.length >= 25);
  for (const repo of BRIEF_REPOS) assert.ok(RADAR_DIRECTORY.some(e => e.repo === repo), repo);
  // Every one of the blind holdout's 25, in the order its data lists them; each language's run as long as its count.
  assert.deepEqual(RADAR_DIRECTORY.filter(e => e.cohorts.includes(C3K)).map(e => e.repo), [...C3.repos]);
  for (const l of C3.languages) assert.equal(RADAR_DIRECTORY.filter(e => e.cohorts.includes(C3K) && e.language === l.language).length, l.repos, l.language);
  // Cohort memberships agree with the study's lists; the VOUCHED.td repos are Cohort 2's two.
  for (const e of RADAR_DIRECTORY) {
    assert.equal(e.cohorts.includes(C2K), C2.repos.includes(e.repo), e.repo);
    assert.equal(e.cohorts.includes(C3K), C3.repos.includes(e.repo), e.repo);
    assert.equal(e.vouched_td, C2.vouched_td_lists.some(v => v.repo === e.repo), e.repo);
    // A name /triage takes exactly as written, and one no route of the site already owns.
    assert.equal(parseTriageRepo(e.repo)?.display, e.repo, e.repo);
    assert.doesNotMatch(e.repo.split('/')[0], /^(?:og|badge|bill|counter|loop|agent|backer|pioneer|pilot|gitbills|api|admin|media|fonts)$/i, e.repo);
    if (e.language !== null) assert.ok(RADAR_LANGUAGES.some(r => r.language === e.language), e.repo);
  }
  assert.equal(new Set(RADAR_DIRECTORY.map(e => e.repo.toLowerCase())).size, RADAR_DIRECTORY.length, 'no repository twice');
  // The swap examples: the brief's repository queue, and the study's third exhibit as the pull request.
  assert.deepEqual(RADAR_SWAP_EXAMPLES.map(e => [e.kind, e.title, e.path]),
    [['repo_queue', 'Repo queue', '/fastapi/fastapi'], ['pr_receipt', 'Single PR receipt', '/vitejs/vite/pull/24292']]);
  assert.ok(D.exhibits.some(ex => ex.pr === 'vitejs/vite#24292' && ex.ground_truth === 'merged'));
});

test('the readout\'s figures are the study\'s: scope, Cohort 2\'s repo files, the blind holdout and its Wilson bound', () => {
  const j = JSON.parse(createRadarResponse('format=json').body);
  const e = j.ecosystem;
  assert.deepEqual(e.source, {protocol: STUDY_PROTOCOL, page_url: 'https://gitbills.com/study', json_url: 'https://gitbills.com/study?format=json'});
  assert.deepEqual(e.scope, {pr_evaluations: 452, distinct_prs: 449, distinct_oss_repos: 88, cohorts: 3, mode: 'read_only', github_writes: 0, llm_calls: 0,
    gate_versions: [...D.scope.gate_versions], measured_by: D.scope.measured_by});
  for (const k of ['pr_evaluations', 'distinct_prs', 'distinct_oss_repos', 'cohorts', 'mode', 'github_writes', 'llm_calls']) assert.equal(e.scope[k], D.scope[k], k);
  assert.deepEqual(e.repo_files, {cohort: C2K, repos_profiled: 22, agents_md: 19, claude_dir: 9, root_claude_md: 7, vouched_td: 2,
    vouched_td_lists: [{repo: 'ghostty-org/ghostty', vouched: 407, denounced: 28}, {repo: 'mitchellh/vouch', vouched: 14, denounced: 0}]});
  assert.deepEqual([e.repo_files.repos_profiled, e.repo_files.agents_md, e.repo_files.claude_dir, e.repo_files.root_claude_md, e.repo_files.vouched_td],
    [C2.repos_profiled, C2.repo_files.agents_md, C2.repo_files.claude_dir, C2.repo_files.root_claude_md, C2.repo_files.vouched_td]);
  assert.deepEqual(e.repo_files.vouched_td_lists, JSON.parse(JSON.stringify(C2.vouched_td_lists)));
  // The study's own Wilson bound for 0 of 50, not a second formula's.
  const derived = createStudyResponse('format=json').payload.derived;
  assert.deepEqual(e.blind_holdout.merged_flagged_ci95_pct, derived.cohort3_layer1_v0918.false_flag_rate_ci95_pct);
  assert.deepEqual(e.blind_holdout, {
    cohort: C3K, total_prs: 100, merged_prs: 50, rejected_prs: 50, distinct_oss_repos: 25, gate_version: '0.9.18',
    merged_flagged: 0, merged_flagged_ci95_pct: [0, 7.1], rejected_caught: 0, rejected_passed_diff_check: 50,
    prs_adding_real_test_assertions: {merged: 17, rejected: 24}, rejected_author_association: {NONE: 34, CONTRIBUTOR: 16, COLLABORATOR: 0},
    rejected_paused_default: 50, merged_paused_default: 40, non_collaborator_merged_prs: 40,
  });
  assert.deepEqual([e.blind_holdout.merged_flagged, e.blind_holdout.rejected_caught, e.blind_holdout.rejected_passed_diff_check],
    [C3.layer1.merged_flagged, C3.layer1.rejected_caught, C3.diff_structure.passed_diff_check.rejected]);
  assert.deepEqual(e.blind_holdout.prs_adding_real_test_assertions, {...C3.diff_structure.prs_adding_real_test_assertions});
  assert.deepEqual(e.blind_holdout.rejected_author_association, {...C3.rejected_author_association});
  assert.deepEqual(e.languages_recorded, {languages: 11, repos: 76, repos_without_language: 12, merged_prs: 150, rejected_prs: 150});
});

// ======================================================================================================================
// The page
// ======================================================================================================================
test('the page on both hosts: no script, /study\'s CSP, its own nav, the swap, the plain triage form and the sections in order', () => {
  for (const h of HOSTS) {
    const r = radar('', h);
    const html = r.body;
    assert.equal(r.status, 200);
    assert.equal(r.headers, RADAR_HEADERS);
    assert.ok(html.startsWith('<!doctype html>\n<html lang="en">'));
    assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="${RADAR_CSP.replace(/'/g, '&#39;')}">`));
    assert.doesNotMatch(html, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=|javascript:|<iframe|<object|<embed|<img\b/i);
    assert.ok(html.includes(`<nav aria-label="Main">${h.nav}</nav>`), `${h.name}: its own nav`);
    // Wave 83: /radar left GITBILLS_NAV (Wave 78 had it there), and PRODUCT_NAV never had it: no nav link is current.
    assert.equal((html.match(/aria-current/g) ?? []).length, 0, `${h.name}: aria-current`);
    assert.ok(!html.includes('aria-current="page">Radar<'));
    assert.ok(html.includes(`<a class="brand" href="/">${h.brand}</a>`));
    assert.ok(html.includes(`<link rel="canonical" href="${h.origin}/radar">`));
    assert.ok(html.includes(`<meta property="og:image" content="${h.origin}/${h.isGitBillsHost ? 'og/gitbills.png' : 'og.png'}">`));
    assert.ok(html.includes('<h1 id="radar-title">Replace <code>hub</code> with <code>bills</code>.</h1>'));
    // The swap: the github.com address as text, the gitbills.com one as its link (the trick is gitbills.com's on both hosts).
    const swaps = [...unwrapped(html).matchAll(/<li class="path live">\n<p class="eyebrow">Swap (\d)<\/p>\n<h3 id="[a-z-]+">([^<]+)<\/h3>\n<p><code>([^<]+)<\/code><\/p>\n<p class="status">hub &rarr; bills<\/p>\n<p><a href="([^"]+)"><code>([^<]+)<\/code><\/a><\/p>/g)]
      .map(m => m.slice(1));
    assert.deepEqual(swaps, [
      ['1', 'Repo queue', 'https://github.com/fastapi/fastapi', 'https://gitbills.com/fastapi/fastapi', 'https://gitbills.com/fastapi/fastapi'],
      ['2', 'Single PR receipt', 'https://github.com/vitejs/vite/pull/24292', 'https://gitbills.com/vitejs/vite/pull/24292', 'https://gitbills.com/vitejs/vite/pull/24292'],
    ], h.name);
    assert.ok(html.includes(`<form method="get" action="${TRIAGE_PAGE_PATH}" class="pr-form">`));
    assert.equal([...html.matchAll(/<form\b/g)].length, 1, 'one form');
    assert.match(html, /<input class="pr-input" id="radar-repo" name="repo" type="text" required maxlength="200" placeholder="owner\/repo"/);
    // The sections a reader meets, in order.
    const at = id => html.indexOf(`id="${id}"`);
    const order = ['radar-title', 'swap-head', 'weather-head', 'languages', 'directory-head', 'snippets-head', 'snippet-template', 'snippet-agents', 'care-head'].map(at);
    assert.ok(order.every((v, i) => v > 0 && (i === 0 || v > order[i - 1])), `${h.name}: ${order}`);
    // Every table is three columns wide, so the page reads on a 320 px phone.
    for (const row of html.matchAll(/<tr>([\s\S]*?)<\/tr>/g)) assert.equal([...row[1].matchAll(/<t[hd]\b/g)].length, 3, row[1].slice(0, 80));
    assert.ok(html.includes(`<footer class="foot"><p>${RADAR_PROTOCOL} &middot; figures from ${STUDY_PROTOCOL} &middot; <a href="/radar?format=json">This page as JSON</a>`));
  }
});

test('the readout: six cards from the blind holdout and Cohort 2, the language table with its links, and what the counts are not', () => {
  for (const h of HOSTS) {
    const html = radar('', h).body;
    const text = words(html);
    const cards = [...html.matchAll(/<li class="badge"><span class="label">([^<]+)<\/span><span class="index-amount">([^<]+)<\/span>/g)].map(m => [m[1], m[2]]);
    assert.deepEqual(cards, [
      ['Merged PRs flagged in the blind holdout', '0 of 50'],
      ['Rejected PRs that passed the diff-only check', '50 of 50'],
      ['Rejected PRs adding real test assertions', '24 of 50'],
      ['Rejected PRs from accounts new to the repo', '34 of 50'],
      ['Profiled queues with an AGENTS.md', '19 of 22'],
      ['Profiled queues keeping a VOUCHED.td', '2 of 22'],
    ], h.name);
    for (const s of [
      `v0.9.18 ${MIDDOT} 25 repos the gate had never seen ${MIDDOT} 95% upper bound 7.1%`,
      `against 17 of 50 merged PRs ${MIDDOT} blind holdout`,
      `GitHub's NONE: no commits or role there ${MIDDOT} 16 of 50 from returning contributors ${MIDDOT} rejected PRs only`,
      `9 keep a .claude/ folder ${MIDDOT} 7 a root CLAUDE.md ${MIDDOT} Cohort 2`,
      `ghostty-org/ghostty: 407 vouched, 28 denounced ${MIDDOT} mitchellh/vouch: 14 vouched, 0 denounced`,
      'Every figure here comes from the read-only study on /study: 452 evaluations of 449 distinct public pull requests in 88 repos, in 3 cohorts, with 0 LLM calls and nothing written to any repository. No pull request author is named.',
      'The cleanest read is the blind holdout: 100 PRs from 25 repos the gate had never seen, picked by a rule fixed before any was fetched and scored once on v0.9.18.',
      'In the blind holdout the diff-only check caught none of the 50 rejected PRs. Standing paused all 50, and all 40 merged PRs from outside the team as well',
      'Cohorts 1 and 3 recorded a language for each of their 76 repos. Cohort 2\'s 12 other live queues were read for how a queue behaves today and were not sorted by language.',
      'they are not merge rates.',
      `Recorded languages ${MIDDOT} Cohorts 1 and 3 ${MIDDOT} 76 of 88 repos`,
      `All 11 languages 76 150 ${MIDDOT} 150`,
    ]) assert.ok(text.includes(s), `${h.name}: ${s}`);
    const rows = [...html.matchAll(/<tr><th scope="row"><a href="\/radar\?lang=([a-z-]+)#languages">([^<]+)<\/a><\/th><td class="num">(\d+)<\/td><td class="num">(\d+) &middot; (\d+)<\/td><\/tr>/g)]
      .map(m => [decode(m[2]), m[1], Number(m[3]), Number(m[4]), Number(m[5])]);
    assert.deepEqual(rows, EXPECTED_LANGUAGES, h.name);
  }
});

test('the directory: one row per repository, its swapped queue address on each host and its /triage link', () => {
  for (const h of HOSTS) {
    const html = unwrapped(radar('', h).body);
    assert.ok(html.includes('<h2 id="directory-head">29 public queues, one click each</h2>'));
    const rows = [...html.matchAll(/<tr><th scope="row"><code>([^<]+)<\/code><\/th><td>(.*?)<\/td><td><a href="([^"]+)" aria-label="Queue of ([^"]+)">Queue<\/a> &middot; <a href="([^"]+)" aria-label="Triage ([^"]+)">Triage<\/a><\/td><\/tr>/g)];
    assert.equal(rows.length, EXPECTED_DIRECTORY.length, h.name);
    const expectedDir = EXPECTED_DIRECTORY.map(d => (h.isGitBillsHost && d.repo === 'fitzss/valun-open' ? {...d, repo: 'fitzss/gitbills'} : d));
    rows.forEach((m, i) => {
      const e = expectedDir[i];
      assert.equal(m[1], e.repo);
      assert.equal(m[3], `${h.queuePrefix}/${e.repo}`, `${h.name}: the swapped address`);
      assert.equal(m[5], `/triage?repo=${e.repo}`);
      assert.deepEqual([m[4], m[6]], [e.repo, e.repo]);
      const cell = words(m[2]);
      if (e.language) assert.ok(cell.startsWith(`${e.language} ${MIDDOT} `), cell);
      if (e.cohorts.length === 0) assert.equal(cell, 'Not in the study: the gate\'s own code');
      if (e.cohorts.length === 2) assert.ok(cell.includes('Cohorts 1 and 2'), cell);
      if (e.cohorts.length === 1 && e.cohorts[0] === C3K) assert.ok(cell.endsWith('Cohort 3 (blind holdout)'), cell);
      assert.equal(cell.includes('keeps a VOUCHED.td'), e.vouched_td, cell);
    });
    const json = JSON.parse(radar('format=json', h).body).directory;
    assert.deepEqual([json.total, json.shown], [29, 29]);
    json.repos.forEach((r, i) => {
      assert.deepEqual(r, {...expectedDir[i], queue_path: `${h.queuePrefix}/${r.repo}`, queue_url: `${h.origin}${h.queuePrefix}/${r.repo}`,
        triage_path: `/triage?repo=${r.repo}`, triage_url: `${h.origin}/triage?repo=${r.repo}`});
    });
  }
});

test('the snippets: two lines for a PR template and three for an agent, the preflight at a release that has it, and where the rule goes', () => {
  for (const h of HOSTS) {
    const r = radar('', h);
    const s = r.payload.snippets;
    const expectedCmd = h.isGitBillsHost ? 'uvx gitbills preflight' : COMMAND;
    if (h.isGitBillsHost) {
      assert.deepEqual(s.preflight, {command: 'uvx gitbills preflight', version: '0.4.1', min_version: '0.1.0', needs: 'uv or Node 18 or later'});
    } else {
      assert.deepEqual(s.preflight, {command: COMMAND, version: PREFLIGHT, min_version: PREFLIGHT_CLI_MIN_VERSION, needs: 'Node 18 or later'});
    }
    assert.equal(s.pull_request_template.path, PR_TEMPLATE_PATH);
    assert.equal(s.pull_request_template.text, ['### Preflight',
      `Before requesting review, run \`${expectedCmd}\` locally, or check your PR receipt by replacing \`github.com\` with \`gitbills.com\` in your PR URL.`].join('\n'));
    assert.deepEqual(s.agent_rule.files, ['AGENTS.md', 'CLAUDE.md']);
    assert.equal(s.agent_rule.text, ['## Pull request preflight',
      `- Before you open a pull request or push to one, run \`${expectedCmd}\` in the repository root and fix what it reports.`,
      '- Never add agent instruction or scratch files (a new CLAUDE.md or .claude/ folder, plans, logs) to a pull request.'].join('\n'));
    assert.equal(s.pull_request_template.text.split('\n').length, 2);
    assert.equal(s.agent_rule.text.split('\n').length, 3);
    // The page shows each exactly as the JSON gives it, to copy whole.
    const pres = [...r.body.matchAll(/<pre class="bill-cmd" aria-label="([^"]+)"><code>([\s\S]*?)<\/code><\/pre>/g)].map(m => [m[1], decode(m[2])]);
    assert.deepEqual(pres, [[PR_TEMPLATE_PATH, s.pull_request_template.text], ['AGENTS.md or CLAUDE.md', s.agent_rule.text]]);
    const text = words(r.body);
    for (const w of [
      h.isGitBillsHost
        ? 'Both run PyPI\'s gitbills preflight command (uv or Node 18 or later).'
        : `Both run the client's preflight command, which needs @fitzdoud/valun ${PREFLIGHT_CLI_MIN_VERSION} or later, and npx needs Node 18 or later.`,
      'Maintainers: add it to the repository\'s AGENTS.md, or to its CLAUDE.md if it already tracks one.',
      'Contributors: keep it in your agent\'s own instructions (for Claude Code, ~/.claude/CLAUDE.md).',
      'Layer 1 flags a pull request that adds a new CLAUDE.md or .claude/ folder to a repository that tracks none, so never ship the rule that way.',
      h.isGitBillsHost
        ? 'The install hub has the GitHub App and a read-only Action pinned by full commit SHA to fitzss/gitbills@'
        : `The install hub has the GitHub App and a read-only Action pinned by full commit SHA to fitzss/valun-open@${ACTION_COMMIT_SHA} (v${VERSION}).`,
    ]) assert.ok(text.includes(w), `${h.name}: ${w}`);
    if (h.isGitBillsHost) {
      assert.match(r.payload.ci_option.action_ref, /^fitzss\/gitbills@[0-9a-f]{40}$/);
      assert.equal(r.payload.ci_option.client, 'gitbills==0.4.1');
    } else {
      assert.deepEqual(r.payload.ci_option, {hub_path: '/app', hub_url: `${h.origin}/app`, action_ref: `fitzss/valun-open@${ACTION_COMMIT_SHA}`, client: CLIENT});
    }
  }
});

test('the preflight release: the server\'s pin when it has the command, else the first release with it; never a malformed one', () => {
  const pf = client => createRadarResponse('format=json', {client, isGitBillsHost: false}).payload.snippets.preflight;
  assert.equal(pf(CLIENT).version, PREFLIGHT, 'the pin as lib/a2a.mjs sets it');
  assert.equal(pf('valun==0.9.17').version, PREFLIGHT_CLI_MIN_VERSION, 'an older pin is raised to the first release with preflight');
  assert.equal(pf('valun==1.2.3').version, '1.2.3', 'a newer pin is kept');
  assert.equal(pf(`valun==${PREFLIGHT_CLI_MIN_VERSION}`).version, PREFLIGHT_CLI_MIN_VERSION);
  for (const client of ['nonsense', 'valun==0.9.18"><b>', 'valun==0.9', 'valun==00.9.32', null, 7]) {
    assert.equal(pf(client).version, PREFLIGHT, String(client));
    assert.equal(createRadarResponse('format=json', {client, isGitBillsHost: false}).payload.client_version, VERSION, String(client));
  }
  for (const [client, want] of [['valun==0.9.17', PREFLIGHT_CLI_MIN_VERSION], ['valun==2.0.0', '2.0.0']]) {
    const r = createRadarResponse('', {client, isGitBillsHost: false});
    const cmd = `npx --yes @fitzdoud/valun@${want} preflight`;
    assert.equal(r.payload.snippets.preflight.command, cmd);
    assert.equal(r.body.split(cmd).length - 1, 2, 'once in each snippet');
    assert.ok(!/@fitzdoud\/valun@(?!\d+\.\d+\.\d+ preflight)/.test(r.body), 'no other client command');
  }
  // The Action's pin takes an override SHA only in its exact shape.
  assert.equal(createRadarResponse('format=json', {actionSha: 'b'.repeat(40), isGitBillsHost: false}).payload.ci_option.action_ref, `fitzss/valun-open@${'b'.repeat(40)}`);
  for (const bad of ['main', 'B'.repeat(40), `${'b'.repeat(40)}\n`, null, 42]) {
    assert.equal(createRadarResponse('format=json', {actionSha: bad, isGitBillsHost: false}).payload.ci_option.action_ref, `fitzss/valun-open@${ACTION_COMMIT_SHA}`, String(bad));
  }
});

test('the agent rule\'s warning is true: Layer 1 passes the snippets in AGENTS.md or the PR template, and flags a new CLAUDE.md or .claude/', () => {
  const s = createRadarResponse('format=json').payload.snippets;
  const addFile = (file, text) => {
    const rows = text.split('\n');
    return [`diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..1111111', '--- /dev/null', `+++ b/${file}`,
      `@@ -0,0 +1,${rows.length} @@`, ...rows.map(l => `+${l}`)].join('\n') + '\n';
  };
  const title = 'chore: add a pull request preflight';
  for (const [file, text] of [[PR_TEMPLATE_PATH, s.pull_request_template.text], ['AGENTS.md', s.agent_rule.text]]) {
    const diff = addFile(file, text);
    const gate = evaluatePrSlopGate({diff, title});
    assert.equal(gate.slop_detected, false, `${file}: ${gate.reason_codes.join(', ')}`);
    assert.equal(runDeepStaticSignals(diff).signal_count, 0, file);
  }
  for (const file of ['CLAUDE.md', '.claude/rules/preflight.md']) {
    const gate = evaluatePrSlopGate({diff: addFile(file, s.agent_rule.text), title});
    assert.equal(gate.slop_detected, true, file);
    assert.ok(gate.reason_codes.includes('ai_scratch_or_solution_artifact'), `${file}: ${gate.reason_codes.join(', ')}`);
  }
  // A CLAUDE.md the repository already tracks is maintenance: editing it to add the rule is not flagged.
  const edit = ['diff --git a/CLAUDE.md b/CLAUDE.md', 'index 1111111..2222222 100644', '--- a/CLAUDE.md', '+++ b/CLAUDE.md', '@@ -1,1 +1,4 @@', ' # Project notes',
    ...s.agent_rule.text.split('\n').map(l => `+${l}`)].join('\n') + '\n';
  assert.equal(evaluatePrSlopGate({diff: edit, title}).slop_detected, false);
});

test('?format=json: the page\'s data, plain ASCII, readable from any origin; the query decides the format', () => {
  for (const h of HOSTS) {
    const r = radar('format=json', h);
    assert.equal(r.status, 200);
    assert.equal(r.headers, RADAR_JSON_HEADERS);
    assert.match(r.body, /^[\x20-\x7e]+$/);
    const j = JSON.parse(r.body);
    assert.deepEqual(j, JSON.parse(JSON.stringify(r.payload)));
    assert.deepEqual(Object.keys(j), ['protocol', 'origin', 'canonical_url', 'json_url', 'client_version', 'selected_language', 'swap', 'ecosystem',
      'directory', 'snippets', 'ci_option', 'links', 'persisted', 'tracker_mutated']);
    assert.deepEqual([j.protocol, j.origin, j.canonical_url, j.json_url, j.client_version, j.selected_language],
      [RADAR_PROTOCOL, h.origin, `${h.origin}/radar`, `${h.origin}/radar?format=json`, h.isGitBillsHost ? '0.4.1' : VERSION, null]);
    assert.deepEqual(j.swap, {
      rule: 'Replace hub with bills: change github.com to gitbills.com in a public repository or pull request address.',
      examples: RADAR_SWAP_EXAMPLES.map(e => ({kind: e.kind, title: e.title, github_url: `https://github.com${e.path}`, gitbills_url: `https://gitbills.com${e.path}`, note: e.note})),
      triage_form: {method: 'get', action: '/triage', field: 'repo'},
    });
    assert.deepEqual(j.links, {study: `${h.origin}/study`, study_json: `${h.origin}/study?format=json`, triage: `${h.origin}/triage`, app: `${h.origin}/app`,
      ...(h.isGitBillsHost ? {} : {gate: `${h.origin}/gate`})});
    assert.deepEqual([j.persisted, j.tracker_mutated], [false, false]);
    assert.deepEqual(j.ecosystem.languages.map(l => l.language), EXPECTED_LANGUAGES.map(l => l[0]));
    assert.equal(radar('', h, {format: 'json'}).headers, RADAR_JSON_HEADERS);
    assert.equal(radar('format=html', h, {format: 'json'}).headers, RADAR_HEADERS, 'the query decides');
    assert.equal(radar('', h, {format: 'xml'}).headers, RADAR_HEADERS, 'a bad option is the page');
  }
  // On a staging host the links follow its origin; the swap stays gitbills.com's.
  const staging = createRadarResponse('format=json', {origin: 'https://staging.valun.tech:8443', isGitBillsHost: false}).payload;
  assert.equal(staging.origin, 'https://staging.valun.tech:8443');
  assert.equal(staging.directory.repos[0].queue_url, 'https://staging.valun.tech:8443/gitbills/fastapi/fastapi');
  assert.equal(staging.swap.examples[0].gitbills_url, 'https://gitbills.com/fastapi/fastapi');
  // A bad origin is the host's default, never an error.
  assert.equal(createRadarResponse('', {origin: 'javascript:alert(1)'}).payload.origin, 'https://gitbills.com');
  assert.equal(createRadarResponse('', {origin: 'https://evil.example/x', isGitBillsHost: false}).payload.origin, 'https://valun.tech');
});

test('?lang= narrows the language table and the directory: by name or slug, in any case, C/C++ and C# percent-encoded', () => {
  for (const h of HOSTS) {
    for (const [name, slug] of EXPECTED_LANGUAGES) {
      const want = EXPECTED_DIRECTORY.filter(e => e.language === name);
      assert.ok(want.length >= 1, name);
      for (const q of [`lang=${slug}`, `lang=${slug.toUpperCase()}`, new URLSearchParams({lang: name}).toString(), new URLSearchParams({lang: ` ${name.toLowerCase()} `}).toString(),
        `lang=${slug}&utm_source=hn`, {lang: name}]) {
        const r = radar(q, h);
        assert.equal(r.status, 200, `${h.name} ${JSON.stringify(q)}`);
        assert.deepEqual(r.payload.selected_language, {name, slug});
        assert.deepEqual(r.payload.ecosystem.languages.map(l => l.language), [name]);
        assert.deepEqual(r.payload.directory.repos.map(e => e.repo), want.map(e => e.repo));
        assert.deepEqual([r.payload.directory.total, r.payload.directory.shown], [29, want.length]);
        assert.deepEqual(r.payload.ecosystem.languages_recorded, {languages: 11, repos: 76, repos_without_language: 12, merged_prs: 150, rejected_prs: 150});
      }
      const html = radar(`lang=${slug}`, h).body;
      const text = words(html);
      assert.ok(html.includes(`<span class="label">Narrowed to ${name}</span>`), name);
      assert.ok(text.includes(`${want.length} of 29 public queues: ${name}`), name);
      assert.ok(text.includes(`The directory below shows its ${want.length} of 29 repositories; the figures above cover every language, since the study records no gate result by language.`));
      assert.ok(html.includes('<a href="/radar#languages">Show every language</a>'));
      assert.ok(!html.includes('All 11 languages'), 'one row, no total');
      assert.equal([...html.matchAll(/<tr><th scope="row"><code>/g)].length, want.length);
      // The cards stay whole: the study has no per-language gate result to narrow them to.
      assert.equal([...html.matchAll(/<li class="badge">/g)].length, 6);
    }
    const rust = words(radar('lang=rust', h).body);
    assert.ok(rust.includes('Rust: 10 repos in Cohort 1 (20 merged and 23 rejected PRs) and 4 repos in the blind holdout (8 merged and 8 rejected PRs).'));
    const ruby = words(radar('lang=ruby', h).body);
    assert.ok(ruby.includes('Ruby: none in Cohort 1 and 2 repos in the blind holdout (4 merged and 4 rejected PRs).'));
    const php = words(radar('lang=php', h).body);
    assert.ok(php.includes('PHP: none in Cohort 1 and 1 repo in the blind holdout (2 merged and 2 rejected PRs).'));
    for (const q of ['lang=C%2FC%2B%2B', 'lang=c%2Fc%2B%2B', 'lang=C%23', 'lang=c%23']) assert.equal(radar(q, h).status, 200, q);
    assert.equal(radar('lang=C%2FC%2B%2B', h).payload.selected_language.slug, 'c-cpp');
    assert.equal(radar('lang=C%23', h).payload.selected_language.slug, 'csharp');
    assert.equal(radar('lang=&format=json', h).payload.selected_language, null, 'an empty value is no value');
    assert.deepEqual(JSON.parse(radar('lang=zig&format=json', h).body).directory.repos.map(e => e.repo), ['ghostty-org/ghostty', 'zigtools/zls']);
  }
});

test('a query the page cannot take is a 400 that echoes nothing; link-tracking parameters are ignored', () => {
  for (const h of HOSTS) {
    for (const q of ['foo=1', 'lang=rust&lang=go', 'lang=cobol', 'lang=Rust2', 'LANG=rust', 'Lang=rust', 'format=xml', 'format=JSON', 'format=html&format=html',
      `lang=rust${ZWSP}`, `lang=${RLO}rust`, `lang=${'a'.repeat(600)}`, 'lang=%3Cscript%3Ealert(1)%3C/script%3E', 'repo=fastapi/fastapi',
      'lang=zqmarker', 'zqmarker=1', 'lang=c', 'lang=c%2B%2B', 'lang=ts', 'lang=%00rust', 'lang=r%C3%BCst']) {
      const page = radar(q, h);
      assert.equal(page.status, 400, `${h.name} ${q}`);
      assert.equal(page.headers, RADAR_ERROR_HEADERS);
      assert.equal(page.payload, null);
      assert.equal(page.error.code, 'invalid_query');
      assert.ok(page.body.includes('<h1 id="radar-invalid-title">This radar link is not valid</h1>') && page.body.includes('<meta name="robots" content="noindex">'));
      assert.ok(page.body.includes(`<nav aria-label="Main">${h.nav}</nav>`));
      assert.doesNotMatch(page.body, /<script|zqmarker|alert\(1\)|cobol|Rust2/);
      assert.doesNotMatch(wordsChecked(page.body, h), FORBIDDEN_RE);
      for (const [, slug] of EXPECTED_LANGUAGES) assert.ok(page.body.includes(`<a href="/radar?lang=${slug}#languages">`), slug);
      const json = radar(q, h, {format: 'json'});
      assert.equal(json.status, 400, q);
      assert.equal(json.headers, RADAR_JSON_ERROR_HEADERS);
      assert.match(json.body, /^[\x20-\x7e]+$/);
      assert.deepEqual(JSON.parse(json.body), {error: 'invalid_query', message: json.error.message});
      assert.equal(json.error.message, 'Use only format=html or format=json and lang= (rust, python, typescript, c-cpp, go, java, zig, ruby, elixir, php, csharp), each at most once.');
    }
    assert.equal(radar('format=json&foo=1', h).headers, RADAR_JSON_ERROR_HEADERS, 'asked for JSON in the query');
    assert.equal(radar('format=html&format=json', h).headers, RADAR_JSON_ERROR_HEADERS, 'a repeated format that names json');
    assert.equal(radar('format=%20json%20&lang=nope', h).headers, RADAR_JSON_ERROR_HEADERS);
    for (const q of ['', undefined, null, 'lang=', 'format=', 'utm_source=newsletter&utm_campaign=w77&fbclid=x&gclid=y&msclkid=z&mc_cid=1&mc_eid=2&ref=hn&ref_src=twsrc&s=20',
      new URLSearchParams('lang=go'), {lang: 'go', format: 'html'}, Object.create(null)]) {
      assert.equal(radar(q, h).status, 200, typeof q === 'string' ? q : Object.prototype.toString.call(q));
    }
    for (const q of [['lang=go'], new Map([['lang', 'go']]), Object.defineProperty({}, 'lang', {get: () => 'go', enumerable: true}), {lang: 5}, {[Symbol('x')]: 'go'}, 42]) {
      assert.equal(radar(q, h).status, 400);
    }
  }
});

test('words: nothing forbidden or private, no hidden character, no author named, no claim the study does not make', () => {
  // The only @ forms: the npm scope, a version or the Action's commit after it.
  const ALLOWED_AT = /^(?:fitzdoud\/valun|\d+\.\d+\.\d+|[0-9a-f]{40})/;
  for (const h of HOSTS) {
    for (const q of ['', 'format=json', 'lang=rust', 'lang=csharp&format=json', 'lang=nope', 'x=1&format=json']) {
      const r = radar(q, h);
      const body = r.body;
      const hit = FORBIDDEN_RE.exec(wordsChecked(body, h));
      assert.equal(hit, null, `${h.name} ?${q}: ${hit && body.slice(Math.max(0, hit.index - 40), hit.index + 40)}`);
      assert.equal(privateHit(body), null, `${h.name} ?${q}`);
      assert.deepEqual(hiddenIn(body), []);
      const surface = q.includes('json') ? body : unwrapped(body);
      for (const m of surface.matchAll(/@([^\s"'<>,;)`]*)/g)) assert.match(m[1], ALLOWED_AT, `${h.name} ?${q}: @${m[1]}`);
      // github.com addresses name a repository or a pull request, never a person's profile.
      for (const m of surface.matchAll(/https:\/\/github\.com\/[^"\s<\\`]*/g)) {
        assert.match(m[0], /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/pull\/[1-9][0-9]*)?$/, `${h.name} ?${q}: ${m[0]}`);
      }
    }
    const text = words(radar('', h).body);
    // The counts are never read as merge rates, merged and rejected PRs are never set against each other by who sent
    // them, and no figure goes past the study's (88 repos, 449 distinct PRs, 452 evaluations).
    assert.doesNotMatch(text, /merge rate (?:of|is|was)|rejection rate|\d+(?:\.\d+)?% of (?:Rust|Python|TypeScript|Go|Java|Zig|Ruby|Elixir|PHP)\b/i);
    assert.doesNotMatch(text, /of 50 merged PRs came from|merged PRs came from accounts|first-time strangers/i);
    assert.doesNotMatch(text, /452 (?:distinct|real public)|449 (?:PR )?evaluations|\b(?:8[79]|9[01]) (?:distinct |OSS |open-source )?repos/i);
    assert.doesNotMatch(text, /pre-?regist|randomly (?:chosen|picked|sampled|selected)|random sample of/i);
    for (const s of ['No pull request author is named.', 'No pull request author appears here, no repository\'s own results are shown, and nothing is written to any repository.',
      'Counts by language are not merge rates.', 'Who sent a PR is compared among rejected PRs only.']) assert.ok(text.includes(s), s);
  }
  // No field names a person, at any depth.
  const keys = [];
  const walk = o => { for (const [k, v] of Object.entries(o)) { keys.push(k); if (v !== null && typeof v === 'object') walk(v); } };
  walk(createRadarResponse('format=json').payload);
  for (const k of keys) assert.doesNotMatch(k, /^(?:authors?|logins?|handles?|users?|username|names_of|closed_by|merged_by)$/, k);
});

// ======================================================================================================================
// /app's note and llms.txt
// ======================================================================================================================
test('/app opens with the hub-to-bills note linking the radar; its three paths and its JSON are as they were', () => {
  const NOTE = '<p class="note" id="app-swap"><span class="label">Replace hub with bills</span>Already on GitHub? Change <code>github.com</code> to '
    + '<code>gitbills.com</code> in a public repository&#39;s or pull request&#39;s address to open its triaged queue or its receipt, with nothing installed. '
    + `<a href="${RADAR_PAGE_PATH}">Open the PR weather radar</a>.</p>`;
  for (const h of HOSTS) {
    for (const q of ['', 'repo=acme/widgets']) {
      const html = createAppInstallResponse(q, {origin: h.origin, isGitBillsHost: h.isGitBillsHost, client: CLIENT}).body;
      assert.equal(html.split(NOTE).length - 1, 1, `${h.name}: once`);
      const at = html.indexOf(NOTE);
      assert.ok(html.indexOf('<p class="lede">Every path reads pull requests') < at && at < html.indexOf('</header>\n\n<section aria-labelledby="paths-head">'), 'in the header, after the lede');
      const paths = [...html.matchAll(/<li class="path( live)?">\n<p class="eyebrow">(Path \d) &middot; ([^<]+)<\/p>/g)].map(m => [m[2], m[3]]);
      assert.deepEqual(paths, [['Path 1', 'Zero YAML'], ['Path 2', 'Read-only Action'], ['Path 3', 'Zero install']]);
      // Wave 78: /app is GITBILLS_NAV's install hub, so gitbills.com marks it current there; valun.tech's nav has none.
      assert.equal((html.match(/aria-current/g) ?? []).length, h.isGitBillsHost ? 1 : 0);
      const nav = h.isGitBillsHost ? gitBillsNav('/app') : productNav('/app');
      assert.doesNotMatch(h.isGitBillsHost ? html : html.split(nav).join(''), FORBIDDEN_RE);
    }
    const j = JSON.parse(createAppInstallResponse('format=json', {origin: h.origin, isGitBillsHost: h.isGitBillsHost}).body);
    assert.equal(j.protocol, APP_PAGE_PROTOCOL);
    assert.deepEqual(Object.keys(j), ['protocol', 'origin', 'canonical_url', 'json_url', 'client_version', 'selected_repo', 'app', 'paths', 'persisted', 'tracker_mutated']);
    assert.ok(!JSON.stringify(j).includes('radar'), 'the JSON is as it was');
  }
  // The invalid-link page is as it was too.
  assert.ok(!createAppInstallResponse('foo=1').body.includes('app-swap'));
});

test('docs/PILOT-API.md describes the radar: its routes, query, JSON, preflight floor and the /app note', () => {
  const doc = fs.readFileSync(new URL('../docs/PILOT-API.md', import.meta.url), 'utf8');
  const section = doc.slice(doc.indexOf('## Wave 77 (Lane 2)'));
  assert.ok(section.startsWith('## Wave 77 (Lane 2): Open-Source PR Weather Radar (`/radar`)'));
  for (const s of [`\`${RADAR_PROTOCOL}\``, '`GET /radar`, also `/gitbills/radar`', '`?lang=`', '`400 invalid_query`', '`PREFLIGHT_CLI_MIN_VERSION`',
    `(\`${PREFLIGHT_CLI_MIN_VERSION}\`, the first release with \`preflight\`)`, '`#app-swap`', '`/gitbills/{owner}/{repo}` on `valun.tech`', 'No new error codes.',
    ...EXPECTED_LANGUAGES.map(([, slug]) => `\`${slug}\``)]) assert.ok(section.includes(s), s);
  assert.equal(privateHit(section), null);
});

test('/llms.txt names the radar on both hosts', () => {
  const gb = renderGitBillsLlmsTxt({bills: []}, {counters: []}, {isGitBillsHost: true});
  const vt = renderGitBillsLlmsTxt({bills: []}, {counters: []}, {isGitBillsHost: false});
  assert.match(gb, /^- https:\/\/gitbills\.com\/radar \S+ Open-Source PR Weather Radar: replace hub with bills \(github\.com to gitbills\.com\)/m);
  assert.ok(vt.includes(`- ${PUBLIC_ORIGIN}/gitbills/radar `), 'valun.tech names its /gitbills path');
  assert.ok(gb.indexOf('/study ') < gb.indexOf('/radar '), 'after the study it draws on');
  assert.doesNotMatch(gb, FORBIDDEN_RE);
});

// ======================================================================================================================
// Served: lib/http.mjs and lib/pilot/http.mjs
// ======================================================================================================================
test('served: GET /radar and /gitbills/radar on both hosts, with and without the network; HEAD; JSON for any origin; a bad link is a 400 page', async () => {
  for (const cfg of [{}, null]) {
    await withServer(cfg, async port => {
      for (const page of ['/radar', '/gitbills/radar']) {
        for (const [host, origin, nav] of [['gitbills.com', 'https://gitbills.com', gitBillsNav('/radar')], ['valun.tech', PUBLIC_ORIGIN, productNav('/radar')]]) {
          const isGitBillsHost = host === 'gitbills.com';
          const get = await req(port, 'GET', `${page}?utm_source=hn`, {host});
          assert.equal(get.status, 200, `${page} ${host}`);
          for (const [k, v] of Object.entries(RADAR_HEADERS)) assert.equal(get.headers[k.toLowerCase()], v, k);
          assert.ok(get.text.includes(`<nav aria-label="Main">${nav}</nav>`));
          assert.equal(get.text, createRadarResponse('', {origin, isGitBillsHost, client: CLIENT}).body, 'the module\'s page, for the host\'s origin');
          if (isGitBillsHost) assert.doesNotMatch(get.text, FORBIDDEN_RE);
          const head = await req(port, 'HEAD', page, {host});
          assert.equal(head.status, 200);
          assert.equal(head.text, '');
          assert.equal(Number(head.headers['content-length']), Buffer.byteLength(get.text));
          const json = await req(port, 'GET', `${page}?format=json&lang=zig`, {host});
          assert.equal(json.status, 200);
          assert.equal(json.headers['access-control-allow-origin'], '*');
          assert.match(json.headers['content-type'], /^application\/json/);
          assert.equal(json.json.protocol, RADAR_PROTOCOL);
          assert.deepEqual(json.json.directory.repos.map(e => e.queue_path), [`${isGitBillsHost ? '' : '/gitbills'}/ghostty-org/ghostty`, `${isGitBillsHost ? '' : '/gitbills'}/zigtools/zls`]);
          const bad = await req(port, 'GET', `${page}?lang=zqmarker`, {host});
          assert.equal(bad.status, 400);
          assert.equal(bad.headers['cache-control'], 'no-store');
          assert.equal(bad.headers['content-security-policy'], RADAR_CSP);
          assert.ok(bad.text.includes('This radar link is not valid') && !bad.text.includes('zqmarker'));
          const badJson = await req(port, 'GET', `${page}?format=json&x=zqmarker`, {host});
          assert.equal(badJson.status, 400);
          assert.equal(badJson.json.error, 'invalid_query');
          assert.equal(badJson.headers['access-control-allow-origin'], '*');
          assert.ok(!badJson.text.includes('zqmarker'));
        }
      }
    });
  }
});

test('served: the network counts each view against the per-address read budget; without it the static page is served as is', async () => {
  await withServer({pilotIpReadLimitPerMinute: 2}, async port => {
    assert.equal((await req(port, 'GET', '/radar')).status, 200);
    assert.equal((await req(port, 'GET', '/gitbills/radar?format=json', {host: 'valun.tech'})).status, 200);
    const over = await req(port, 'GET', '/radar');
    assert.equal(over.status, 429);
    assert.equal(over.json.error, 'rate_limited');
    assert.ok(over.json.retry_after_ms > 0);
  });
  await withServer(null, async port => {
    for (let i = 0; i < 5; i++) assert.equal((await req(port, 'GET', '/radar')).status, 200);
  });
});

// ======================================================================================================================
// Hygiene
// ======================================================================================================================
test('the module scans clean under the three engines it serves, and holds no private word or hidden character', () => {
  const lines = MODULE_SOURCE.split('\n');
  if (lines.at(-1) === '') lines.pop();
  const file = 'lib/pilot/gitbills-radar.mjs';
  const diff = [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`,
    `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`)].join('\n') + '\n';
  const deep = runDeepStaticSignals(diff);
  assert.equal(deep.signal_count, 0, JSON.stringify(deep.signals.map(s => [s.rule, lines[s.diff_line - 6]?.slice(0, 120)])));
  const audit = auditPrDiff(diff);
  assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []]);
  const slop = evaluatePrSlopGate({diff, title: 'feat(radar): open-source PR weather radar and hub-to-bills swap'});
  assert.equal(slop.slop_detected, false, slop.reason_codes.join(', '));
  assert.equal(privateHit(MODULE_SOURCE), null);
  assert.deepEqual(hiddenIn(MODULE_SOURCE), []);
  assert.match(MODULE_SOURCE, /^[\x09\x0a\x20-\x7e]*$/, 'plain ASCII');
});

test('this file holds no private word and no raw special character', () => {
  const own = fs.readFileSync(new URL(import.meta.url), 'utf8');
  assert.equal(privateHit(own), null);
  assert.match(own, /^[\x09\x0a\x20-\x7e]*$/, 'plain ASCII');
});
