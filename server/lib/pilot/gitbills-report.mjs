// GET /report on gitbills.com and GET /gitbills/report on valun.tech (gitbills-report/1): a short field report for
// maintainers, with its live tools, as HTML or (?format=json) the same content as data. Four sections, in reading order:
//   1. The GitHub blind spot: GitHub's author_association reads the same for a veteran and a burst account on their first
//      pull request in a repository; a GitBills receipt adds the author's record in other owners' public repositories.
//      The two authors shown are made up (EXAMPLE_AUTHORS), their rates and burst warning drawn through the receipts' own
//      rules (gitbills-standing.mjs buildGitHubPublicRecord), so the illustration never claims what the product would not.
//   2. The blind holdout and the benchmark: figures from EMPIRICAL_STUDY_DATA (gitbills-study.mjs, the frozen data /study
//      publishes) and from nothing else, the 95% Wilson bound as /study computes it.
//   3. Why busy repositories close outside pull requests: open pull request counts and contributing rules as read on
//      2026-12-06 (QUEUE_PRESSURE, dated so on the page), then executable AGENTS.md, portable standing, commit-pinned
//      vouches and co-signs with their circuit breaker (gitbills-standing.mjs MAX_ADVERSE_RATE, at
//      CIRCUIT_BREAKER_MIN_RESOLVED judged co-signs).
//   4. Try it: two plain GET forms that hand off to routes that exist: q= to the home page (/ on gitbills.com,
//      /gitbills/overview on valun.tech), a 302 to the swapped address; user= to the directory (/contributors,
//      /gitbills/contributors), a 302 to the passport. Then the userscript, the uvx commands and the GitHub App.
// The page: public/site.css then public/gitbills-home.css (the look of /, /docs and /pricing), no script at all
// (REPORT_CSP: script-src 'none'), no inline style, no event-handler attribute, forms to this origin only. It names no
// author of any pull request. Its words and its JSON keep to the gate's word list (on valun.tech only Valun's own nav
// names one), its <main> stays under 950 words, and it reads and writes nothing (persisted: false). The query takes
// format=html|json at most once; link-tracking parameters are ignored, unread; anything else is a 400 invalid_query with
// fixed words that echo nothing.
//
// Wiring (the release integrator's): lib/http.mjs routes GET /report (gitbills.com) and GET /gitbills/report (both hosts)
// to createGitBillsReportResponse as it routes /docs, with origin and isGitBillsHost; the URL swap's
// RESERVED_FIRST_SEGMENTS (and with it GITBILLS_HOME_RESERVED) adds 'report'; renderGitBillsFooter may link the page.
import {PilotError} from './core.mjs';
import {renderGitBillsTopHeader, renderGitBillsFooter} from './product-nav.mjs';
import {EMPIRICAL_STUDY_DATA, STUDY_PROTOCOL} from './gitbills-study.mjs';
import {GITBILLS_APP_INSTALL_URL, GITBILLS_AGENTS_SNIPPET, GITBILLS_EXTENSION_URL, GITBILLS_GH_EXTENSION_INSTALL_COMMAND, GITBILLS_HOME_STYLE_PATH,
  GITBILLS_MCP_COMMAND, GITBILLS_OG_IMAGE_PATH, GITBILLS_PAGE_PATHS, GITBILLS_UVX_PREFLIGHT_COMMAND} from './gitbills-home.mjs';
import {buildGitHubPublicRecord, CIRCUIT_BREAKER_MIN_RESOLVED, MAX_ADVERSE_RATE, STANDING_TIER_RULES} from './gitbills-standing.mjs';
import {APP_PERMISSIONS, APP_SLUG_RE} from './gitbills-app-install.mjs';
import {cleanGateOrigin} from './slop-gate.mjs';
import {keepCodeWhole} from '../code-words.mjs';

export const REPORT_PROTOCOL = 'gitbills-report/1';
export const GITBILLS_REPORT_OG_IMAGE_PATH = '/og/report.png';
export const GITBILLS_REPORT_PATHS = Object.freeze({gitbills: '/report', valun: '/gitbills/report'});
// The userscript Wave 84A serves (GET /github.user.js); readers install it from gitbills.com on either host.
export const GITBILLS_USERSCRIPT_URL = 'https://gitbills.com/github.user.js';
// No script at all; styles and fonts from this origin; images from it and data: (the tab icon); forms back to it.
export const REPORT_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
// The same policy in the page's own <meta>, less frame-ancestors, which a browser reads from the header only.
export const REPORT_META_CSP = REPORT_CSP.replace(" frame-ancestors 'none';", '');
export const REPORT_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': REPORT_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
});
// The report as data: public, static and read-only, so any origin may read it.
export const REPORT_JSON_HEADERS = Object.freeze({...REPORT_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*'});
// A refusal is never kept on the way.
export const REPORT_ERROR_HEADERS = Object.freeze({...REPORT_HEADERS, 'Cache-Control': 'no-store'});
export const REPORT_JSON_ERROR_HEADERS = Object.freeze({...REPORT_JSON_HEADERS, 'Cache-Control': 'no-store'});
// The most words <main> may hold (test/wave84-report.unit.test.mjs counts them).
export const REPORT_MAX_WORDS = 950;

const GITBILLS_SITE = 'https://gitbills.com';
const VALUN_SITE = 'https://valun.tech';
const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};
const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const ownDataKeys = o => Reflect.ownKeys(o).every(k => typeof k === 'string' && Object.hasOwn(Object.getOwnPropertyDescriptor(o, k), 'value'));
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
// JSON for a response body, in plain ASCII: <, >, & and every character past U+007E as escapes.
const safeJson = v => JSON.stringify(v).replace(/[<>&]|[^\x00-\x7e]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const commas = n => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const of = (part, whole) => `${commas(part)} of ${commas(whole)}`;
const plural = (n, word) => `${commas(n)} ${word}${n === 1 ? '' : 's'}`;
const pctWords = v => (Number.isInteger(v) ? String(v) : v.toFixed(1));
const code = v => `<code>${esc(v)}</code>`;
// The gate's forbidden words (test FORBIDDEN_RE), put together from pieces so this file holds none whole: an App slug
// holding one is never linked.
const FORBIDDEN_RE = new RegExp([['nano', 'erg'], ['t', 'erg'], ['er', 'go'], ['test\\s*co', 'ins'], ['block', 'chain'], ['on-', 'chain'],
  ['bit', 'coin'], ['light', 'ning'], ['cry', 'pto'], ['wal', 'let'], ['gas f', 'ees'], ['to', 'kens?'], ['main', 'net'], ['test', 'net'],
  ['sato', 'shis?'], ['\\bsa', 'ts\\b'], ['z', 'cash'], ['zato', 'shi'], ['shiel', 'ded']].map(p => p.join('')).join('|'), 'i');

// A 95% Wilson score interval for part/whole, in percent to one decimal (/study's, for the same counts).
const Z95 = 1.959963984540054;
function wilson(part, whole) {
  const p = part / whole, z2 = Z95 * Z95, d = 1 + z2 / whole;
  const center = (p + z2 / (2 * whole)) / d;
  const half = Z95 * Math.sqrt(p * (1 - p) / whole + z2 / (4 * whole * whole)) / d;
  return [Math.max(0, center - half), Math.min(1, center + half)].map(x => Number((x * 100).toFixed(1)));
}

// ------------------------------------------------------------------------------------------------ the evidence
const D = EMPIRICAL_STUDY_DATA;
const C1 = D.cohort1_balanced_benchmark;
const C3 = D.cohort3_blind_holdout;
const TUNED = D.scope.tuned_cohorts;
const C3_DEFAULT = C3.layer2.default_settings;
const LATENCY = C1.layer1.latency_ms;
const MISSED = C3.maintainer_rejected_prs - C3.layer1.rejected_caught;
const EVIDENCE = deepFreeze({
  study_protocol: STUDY_PROTOCOL,
  blind_holdout: {
    prs: C3.total_prs,
    merged_prs: C3.merged_prs,
    rejected_prs: C3.maintainer_rejected_prs,
    repos: C3.distinct_oss_repos,
    languages: C3.languages.length,
    gate_version: C3.gate_version,
    scored_once: C3.scored_once,
    rule_changes: C3.rule_changes,
    selection_fixed_before_fetch: C3.selection_fixed_before_fetch,
    rejected_missed_by_diff_only_check: MISSED,
    rejected_passed_diff_only_check: C3.diff_structure.passed_diff_check.rejected,
    merged_passed_diff_only_check: C3.diff_structure.passed_diff_check.merged,
    merged_flagged: C3.layer1.merged_flagged,
    rejected_caught: C3.layer1.rejected_caught,
    merged_flagged_ci95_upper_pct: wilson(C3.layer1.merged_flagged, C3.merged_prs)[1],
    median_lines_added: {...C3.diff_structure.median_lines_added},
    median_files_changed: {...C3.diff_structure.median_files_changed},
    median_diff_bytes: {...C3.diff_structure.median_diff_bytes},
    prs_adding_real_test_assertions: {...C3.diff_structure.prs_adding_real_test_assertions},
    standing_default_settings: {
      rejected_from_outside_team: C3.layer2.non_collaborator_rejected_prs,
      rejected_paused: C3_DEFAULT.rejected_paused,
      rejected_blocked: C3_DEFAULT.rejected_blocked,
      merged_from_outside_team: C3.layer2.non_collaborator_merged_prs,
      merged_paused: C3_DEFAULT.merged_paused,
      merged_collaborators_passed: C3_DEFAULT.merged_collaborators_passed,
    },
    standing_live_scan_settings: {
      rejected_paused: C3.layer2.live_scan_settings.rejected_paused,
      rejected_returning_contributors_passed: C3.layer2.live_scan_settings.rejected_returning_contributors_passed,
    },
    same_digest: {matching: C3.determinism.matching, total: C3.determinism.total, digest_fields: [...C3.determinism.digest_fields],
      runtimes: [...C3.determinism.runtimes]},
  },
  tuned_cohorts: {pr_evaluations: TUNED.pr_evaluations, distinct_prs: TUNED.distinct_prs, repos: TUNED.distinct_oss_repos},
  balanced_benchmark: {prs: C1.total_prs, rejected_prs: C1.maintainer_rejected_prs, repos: C1.distinct_oss_repos,
    rejected_passed_diff_only_check_v0916: C1.diff_structure.passed_diff_check.v0916.rejected},
  layer1: {protocol: C3.layer1.protocol, llm_calls: C3.layer1.llm_calls, js_p50_ms: LATENCY.js_p50, js_p95_ms: LATENCY.js_p95,
    latency_measured_on: LATENCY.measured_on, latency_sample_prs: C1.total_prs, fork_safe: D.honesty.fork_safe,
    executes_pr_code: D.honesty.executes_untrusted_pr_code},
  study: {pr_evaluations: D.scope.pr_evaluations, distinct_prs: D.scope.distinct_prs, repos: D.scope.distinct_oss_repos, mode: D.scope.mode,
    llm_calls: D.scope.llm_calls, github_writes: D.scope.github_writes, measured_by: D.scope.measured_by},
});
const H = EVIDENCE.blind_holdout;

// ------------------------------------------------------------------------------------------------ the copy
const HEADLINE = `Why Diff-Only Checks Missed ${MISSED} of ${C3.maintainer_rejected_prs} Rejected Pull Requests`;
// Two made-up authors with the same GitHub label and the same diff, as a GitBills receipt would show them. The receipts'
// own rules draw their rates, burst warning and tier (no login of theirs is ever shown).
const EXAMPLE_NOW = Date.parse('2026-12-06T00:00:00Z');
const GITHUB_SHOWS = deepFreeze({author_association: 'FIRST_TIME_CONTRIBUTOR', diff: '+42/-18', ci: 'green'});
const ratePct = r => Math.round(r.external_merge_rate * 100);
const recordLine = r => `${plural(r.external_merged_prs, 'external merge')} / ${commas(r.external_closed_unmerged_prs)} closed unmerged (${ratePct(r)}%)`;
const velocityLine = r => `${plural(r.recent_7d_external_prs, 'PR')} in 7d`;
export const EXAMPLE_AUTHORS = deepFreeze([
  {id: 'author_a', label: 'Author A', login: 'example-a', merged: 18, closed: 2, recent: 1},
  {id: 'author_b', label: 'Author B', login: 'example-b', merged: 1, closed: 34, recent: 40},
].map(a => {
  const r = buildGitHubPublicRecord(a.login, {mergedTotal: a.merged, closedUnmergedTotal: a.closed, recent7dTotal: a.recent, now: EXAMPLE_NOW});
  return {id: a.id, label: a.label, github_shows: {...GITHUB_SHOWS},
    external_merged_prs: r.external_merged_prs, external_closed_unmerged_prs: r.external_closed_unmerged_prs,
    external_merge_rate: r.external_merge_rate, recent_7d_external_prs: r.recent_7d_external_prs, burst_warning: r.burst_warning,
    standing_tier: r.standing_tier,
    gitbills_shows: `${recordLine(r)} - ${velocityLine(r)}${r.burst_warning ? ' - Burst warning' : ''}`};
}));
const [AUTHOR_A, AUTHOR_B] = EXAMPLE_AUTHORS;
const LEDE = `Code generation dropped to near-zero cost, but maintainer review didn't. Across busy open-source repositories, GitHub still labels both a ${ratePct(AUTHOR_A)}%-merge veteran engineer and a ${AUTHOR_B.recent_7d_external_prs}-PR-a-week slop bot with the exact same word: \`${GITHUB_SHOWS.author_association}\`.`;
const DESCRIPTION = `In a blind holdout of ${H.prs} public pull requests from ${H.repos} repositories, a deterministic diff-only check passed all ${H.rejected_passed_diff_only_check} that maintainers rejected. What it cannot see is standing: who sent the pull request, and their record elsewhere. The data, the method, and a live tool.`;
const OG_ALT = 'GitBills: Code is free now. Maintainer review isn\'t. Replace hub with bills in any GitHub pull request address.';
const BURST = STANDING_TIER_RULES;
const BREAKER_PCT = Math.round(MAX_ADVERSE_RATE * 100);

export const REPORT_SECTIONS = deepFreeze([
  {id: 'blind-spot', title: '1. The GitHub blind spot: `FIRST_TIME_CONTRIBUTOR`'},
  {id: 'holdout', title: `2. What happened in our ${H.prs}-PR blind holdout and ${TUNED.pr_evaluations}-evaluation benchmark`},
  {id: 'lockout', title: '3. Why repositories started locking out newcomers (and the better way)'},
  {id: 'try', title: '4. Try it now: zero install, zero login'},
]);

// Public facts as read on 2026-12-06: each repository's open pull request count on GitHub, and the rule its own
// contributing guide or pull request template stated that day, quoted word for word.
export const QUEUE_PRESSURE = deepFreeze({
  as_of: '2026-12-06',
  as_of_words: 'December 6, 2026',
  largest_queues: [
    {repo: 'BerriAI/litellm', open_prs: 4500},
    {repo: 'openclaw/openclaw', open_prs: 4032},
    {repo: 'anomalyco/opencode', open_prs: 1272},
    {repo: 'vercel/ai', open_prs: 1240},
  ],
  rules: [
    {repo: 'openclaw/openclaw', open_prs: 4032, kind: 'per_author_cap', source: 'CONTRIBUTING.md',
      lead: '', quote: 'We cap at 20 open PRs per author.', then: 'Past the cap, a PR is auto-closed.'},
    {repo: 'pydantic/pydantic-ai', open_prs: 772, kind: 'prior_permission', source: 'docs/contributing.md and the PR template',
      lead: '', quote: 'Unassigned PRs may be auto-closed.', then: ''},
    {repo: 'mastra-ai/mastra', open_prs: 292, kind: 'prior_permission', source: 'CONTRIBUTING.md',
      lead: '', quote: 'This repository disabled pull requests for outside contributors.', then: ''},
    {repo: 'langchain-ai/langgraph', open_prs: 137, kind: 'prior_permission', source: 'the PR template',
      lead: '', quote: 'PRs without prior approval will be closed.', then: ''},
    {repo: 'modelcontextprotocol/python-sdk', open_prs: 122, kind: 'prior_permission', source: 'CONTRIBUTING.md',
      lead: 'Outside PRs are', quote: 'only reviewed when a maintainer has assigned you the linked issue, and others are closed automatically.', then: ''},
  ],
});
const PRIOR_PERMISSION = QUEUE_PRESSURE.rules.filter(r => r.kind === 'prior_permission').length;
const NUMBER_WORDS = ['zero', 'one', 'two', 'three', 'four', 'five', 'six'];
const countWords = n => NUMBER_WORDS[n] ?? commas(n);

const BETTER_WAY = deepFreeze([
  {id: 'agents_md', title: 'Executable AGENTS.md', snippet: GITBILLS_AGENTS_SNIPPET,
    summary: 'Put your contributing rules in `AGENTS.md`. The GitHub App checks every pull request against them; one that breaks a blocking rule fails the check until a maintainer vouches for its commit. Nothing is closed.'},
  {id: 'standing', title: 'Portable standing',
    summary: 'A GitBills receipt shows the author\'s record in other owners\' public repositories: a veteran is visible on their first pull request here, and so is a burst account.'},
  {id: 'vouch', title: 'Commit-pinned vouches', command: '/gitbills vouch <sha>',
    summary: 'One maintainer comment passes one exact commit. A new push needs a new vouch.'},
  {id: 'scout', title: 'Co-signs with a breaker', command: '/gitbills vouch <sha> --scout',
    summary: `A contributor with standing elsewhere co-signs a newcomer's clean pull request. Once ${CIRCUIT_BREAKER_MIN_RESOLVED} or more of their co-signs are judged, more than ${BREAKER_PCT}% rejected as slop ends their co-signing for good.`},
]);
const APP_WORDS = 'Free for public repositories, zero YAML, on the repositories you pick. It reads code, metadata and issues, and writes pull request comments and checks.';
const INSPECT_ACCEPTS = Object.freeze(['owner/repo', 'owner/repo#123', 'https://github.com/owner/repo/pull/123']);
const INSPECT_SAMPLES = deepFreeze([
  {label: 'fastapi/fastapi', path: '/fastapi/fastapi'},
  {label: 'vitejs/vite#24292', path: '/vitejs/vite/pull/24292'},
]);
const TRACKING_PARAM_RE = /^(?:utm_[a-z_]{1,32}|fbclid|gclid|gbraid|wbraid|dclid|msclkid|yclid|twclid|ttclid|igshid|li_fat_id|mc_[ce]id|_hsenc|_hsmi|trk|ref|ref_src|s|si)$/;
const QUERY_HELP = 'Use only format=html or format=json, at most once.';
const QUERY_MAX = 1024;
const FORMATS = new Set(['html', 'json']);

// ------------------------------------------------------------------------------------------------ the query
/**
 * The report's query: {format: 'html'|'json'|null}. format at most once; link-tracking parameters ignored; an empty value
 * is no value. A string, URLSearchParams or a plain object of own data properties; anything else throws PilotError
 * invalid_query (400) with fixed words.
 */
export function parseGitBillsReportQuery(query) {
  const invalid = () => { throw new PilotError('invalid_query', QUERY_HELP, 400); };
  const out = {format: null};
  if (query === undefined || query === null || query === '') return out;
  let entries;
  if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalid();
    entries = [...new URLSearchParams(query)];
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > QUERY_MAX) invalid();
    entries = [...query];
  } else if (plain(query)) {
    if (!ownDataKeys(query)) invalid();
    entries = Object.entries(query);
  } else invalid();
  let seen = false;
  for (const [key, raw] of entries) {
    if (TRACKING_PARAM_RE.test(key)) continue;
    if (key !== 'format' || seen || typeof raw !== 'string') invalid();
    seen = true;
    const value = raw.trim();
    if (value === '') continue;
    if (!FORMATS.has(value)) invalid();
    out.format = value;
  }
  return out;
}
// Whether a refused query asked for JSON (a format whose trimmed value is json), read without calling a getter.
function asksForJson(query) {
  try {
    let entries = [];
    if (typeof query === 'string') entries = new URLSearchParams(query);
    else if (query instanceof URLSearchParams) entries = query;
    else if (plain(query)) {
      const d = Object.getOwnPropertyDescriptor(query, 'format');
      entries = d && Object.hasOwn(d, 'value') ? [['format', d.value]] : [];
    }
    for (const [key, value] of entries) if (key === 'format' && typeof value === 'string' && value.trim() === 'json') return true;
  } catch { /* unreadable: not a JSON request */ }
  return false;
}

// ------------------------------------------------------------------------------------------------ the payload
// The site's own origin for links: an https origin (http on a loopback name) with no path, else the host's default.
function siteOrigin(origin, gitBills) {
  const fallback = gitBills ? GITBILLS_SITE : VALUN_SITE;
  if (typeof origin !== 'string' || !origin.trim()) return fallback;
  const cleaned = cleanGateOrigin(origin);
  return cleaned === VALUN_SITE && !/^\s*https:\/\/valun\.tech\/?\s*$/i.test(origin) ? fallback : cleaned;
}
function installUrlOf(app) {
  const a = plain(app) ? app : {};
  const slug = [a.appSlug, a.app_slug].find(s => typeof s === 'string' && APP_SLUG_RE.test(s) && !FORBIDDEN_RE.test(s));
  return slug ? `https://github.com/apps/${slug}/installations/new` : GITBILLS_APP_INSTALL_URL;
}
// A GitBills-only page on this host (/docs, or /gitbills/docs on valun.tech); a path that starts with / is one both hosts
// serve at the root (/study, /triage, /radar, /app).
const pagePath = (path, gitBills) => (path.startsWith('/') ? path : gitBills ? `/${path}` : `/gitbills/${path}`);
const swapPrefix = gitBills => (gitBills ? '' : '/gitbills');
const bare = s => s.replace(/`/g, '');

function reportPayload({origin, gitBills, app}) {
  const path = GITBILLS_REPORT_PATHS[gitBills ? 'gitbills' : 'valun'];
  const prefix = swapPrefix(gitBills);
  const at = p => `${origin}${pagePath(p, gitBills)}`;
  return {
    protocol: REPORT_PROTOCOL,
    page: 'report',
    brand: 'GitBills',
    origin,
    path,
    canonical_url: `${origin}${path}`,
    json_url: `${origin}${path}?format=json`,
    og_image_url: `${origin}${GITBILLS_REPORT_OG_IMAGE_PATH}`,
    headline: HEADLINE,
    lede: bare(LEDE),
    description: DESCRIPTION,
    sections: REPORT_SECTIONS.map(s => ({id: s.id, title: bare(s.title)})),
    blind_spot: {
      illustration: true,
      note: 'Two made-up authors. Their rates, burst warning and tier follow the rules GitBills receipts use.',
      github_shows: {...GITHUB_SHOWS},
      authors: EXAMPLE_AUTHORS.map(a => ({...a, github_shows: {...a.github_shows}})),
      burst_rule: {min_prs_7d: BURST.burst_min_prs_7d, merge_rate_below: BURST.low_merge_rate},
      record_scope: 'pull requests the author opened in public, unarchived repositories of other owners, from GitHub\'s public search',
      changes_verdict: false,
      url_swap: {from: 'github.com/owner/repo/pull/42', to: 'gitbills.com/owner/repo/pull/42'},
    },
    evidence: {...EVIDENCE, source_url: `${origin}/study`, source_json_url: `${origin}/study?format=json`},
    queue_pressure: {
      as_of: QUEUE_PRESSURE.as_of,
      largest_queues: QUEUE_PRESSURE.largest_queues.map(q => ({...q, github_url: `https://github.com/${q.repo}/pulls`})),
      rules: QUEUE_PRESSURE.rules.map(r => ({...r, github_url: `https://github.com/${r.repo}/pulls`, gitbills_queue_url: `${origin}${prefix}/${r.repo}`})),
      prior_permission_rules: PRIOR_PERMISSION,
    },
    better_way: {
      items: BETTER_WAY.map(b => ({id: b.id, title: b.title, summary: bare(b.summary), ...(b.command ? {command: b.command} : {}),
        ...(b.snippet ? {snippet: b.snippet} : {})})),
      co_sign_breaker: {min_judged: CIRCUIT_BREAKER_MIN_RESOLVED, max_rejected_pct: BREAKER_PCT},
    },
    try_it: {
      inspect: {method: 'GET', action: GITBILLS_PAGE_PATHS.home[gitBills ? 'gitbills' : 'valun'], field: 'q', accepts: [...INSPECT_ACCEPTS],
        samples: INSPECT_SAMPLES.map(s => ({label: s.label, path: `${prefix}${s.path}`, url: `${origin}${prefix}${s.path}`}))},
      contributor: {method: 'GET', action: pagePath('contributors', gitBills), field: 'user', accepts: ['username', '@username']},
    },
    adopt: {
      userscript_url: GITBILLS_USERSCRIPT_URL,
      extension_url: GITBILLS_EXTENSION_URL,
      gh_extension_command: GITBILLS_GH_EXTENSION_INSTALL_COMMAND,
      preflight_command: GITBILLS_UVX_PREFLIGHT_COMMAND,
      mcp_command: GITBILLS_MCP_COMMAND,
      app_install_url: installUrlOf(app),
      app_permissions: {...APP_PERMISSIONS},
      app: APP_WORDS,
    },
    links: {home: at(GITBILLS_PAGE_PATHS.home[gitBills ? 'gitbills' : 'valun']), study: at('/study'), study_json: `${origin}/study?format=json`,
      docs: at('docs'), contributors: at('contributors'), triage: at('/triage'), radar: at('/radar'), install_hub: at('/app')},
    persisted: false,
  };
}

// ------------------------------------------------------------------------------------------------ the page
// The tab icon on gitbills.com: GitBills' own mark (an emerald G) as a data: URL, as the home page draws it.
const GITBILLS_ICON = `data:image/svg+xml,${encodeURIComponent("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='14' fill='#3ddc97'/><path d='M41.6 20.5A15 15 0 1 0 47 32H34' fill='none' stroke='#07090e' stroke-width='7' stroke-linecap='round' stroke-linejoin='round'/></svg>")}`;
// Copy written once for the page and the JSON: `x` is inline code on the page and plain x in the JSON.
const rich = s => esc(s).replace(/`([^`]+)`/g, '<code>$1</code>');
const hostOf = origin => { try { return new URL(origin).host; } catch { return 'gitbills.com'; } };

function shell({p, title, description, ogTitle, gitBills, bodyClass, main, robots = false}) {
  const site = gitBills ? 'GitBills' : 'Valun';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(REPORT_META_CSP)}">
<meta name="referrer" content="no-referrer">
${robots ? '<meta name="robots" content="noindex">\n' : ''}<title>${esc(title)} &middot; GitBills</title>
<meta name="description" content="${esc(description)}">
<link rel="canonical" href="${esc(p.canonical_url)}">
<link rel="icon" href="${gitBills ? GITBILLS_ICON : '/favicon.svg'}" type="image/svg+xml">
<meta property="og:type" content="article">
<meta property="og:site_name" content="${site}">
<meta property="og:url" content="${esc(p.canonical_url)}">
<meta property="og:title" content="${esc(ogTitle)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:image" content="${esc(p.og_image_url)}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(OG_ALT)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@gitbills">
<meta name="twitter:creator" content="@Fitz_Doud">
<meta name="twitter:title" content="${esc(ogTitle)}">
<meta name="twitter:description" content="${esc(description)}">
<meta name="twitter:image" content="${esc(p.og_image_url)}">
<meta name="twitter:image:alt" content="${esc(OG_ALT)}">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="${GITBILLS_HOME_STYLE_PATH}">
</head>
<body class="gb ${bodyClass}">
<a class="skip" href="#main">Skip to content</a>
${renderGitBillsTopHeader(GITBILLS_REPORT_PATHS.gitbills, {isGitBillsHost: gitBills})}
<main id="main" class="gb-main">
${main}
</main>
${renderGitBillsFooter({isGitBillsHost: gitBills})}
</body>
</html>`;
}

const sectionHead = s => `<h2 id="${s.id}-title">${rich(s.title)}</h2>`;
const cell = (row, cells) => `<tr><th scope="row">${row}</th>${cells.map(c => `<td>${c}</td>`).join('')}</tr>`;

function blindSpotSection(p, s) {
  const github = `${code(GITHUB_SHOWS.author_association)} &middot; ${code(GITHUB_SHOWS.diff)} &middot; CI ${esc(GITHUB_SHOWS.ci)}`;
  const shows = a => `<strong>${esc(recordLine(a))}</strong> &middot; ${esc(velocityLine(a))}${a.burst_warning ? ' &middot; <strong>Burst warning</strong>' : ''}`;
  return `<section class="gb-doc" id="${s.id}" aria-labelledby="${s.id}-title">
${sectionHead(s)}
<p>GitHub&rsquo;s ${code('author_association')} describes an author&rsquo;s history with one repository, nothing more. On a first pull request there, a veteran and a bot read the same:</p>
<div class="gb-table-wrap"><table class="gb-table">
<caption>Illustration: two made-up authors, drawn with the receipts&rsquo; own rules</caption>
<thead><tr><th scope="col">Author</th><th scope="col">What GitHub shows</th><th scope="col">What GitBills shows, one URL swap later</th></tr></thead>
<tbody>
${p.blind_spot.authors.map(a => cell(esc(a.label), [github, shows(a)])).join('\n')}
</tbody>
</table></div>
<p>Counts come from GitHub&rsquo;s public search across other owners&rsquo; repositories, each query and merge linked so alt-org farming is obvious, never hidden behind a score. The burst warning is a fixed rule (${BURST.burst_min_prs_7d} or more in 7 days, under ${Math.round(BURST.low_merge_rate * 100)}% merged). It informs a reviewer and closes nothing.</p>
<figure class="gb-swap">
<div class="gb-swap-diff">
<div class="gb-swap-line gb-swap-del"><span class="gb-swap-sign" aria-hidden="true">-</span><code>git<del>hub</del>.com/owner/repo/pull/42</code></div>
<div class="gb-swap-line gb-swap-add"><span class="gb-swap-sign" aria-hidden="true">+</span><code>git<ins>bills</ins>.com/owner/repo/pull/42</code></div>
</div>
<figcaption>Replace <strong>hub</strong> with <strong>bills</strong> in any public pull request&rsquo;s address.</figcaption>
</figure>
</section>`;
}

function holdoutSection(p, s) {
  const e = p.evidence, h = e.blind_holdout, sd = h.standing_default_settings, l1 = e.layer1;
  const rows = [
    cell('Passed the diff-only check', [of(h.merged_passed_diff_only_check, h.merged_prs), `<strong>${of(h.rejected_passed_diff_only_check, h.rejected_prs)}</strong>`]),
    cell('Median lines added', [`+${h.median_lines_added.merged}`, `+${h.median_lines_added.rejected}`]),
    cell('Median files changed', [String(h.median_files_changed.merged), String(h.median_files_changed.rejected)]),
    cell('Added real test assertions', [of(h.prs_adding_real_test_assertions.merged, h.merged_prs), of(h.prs_adding_real_test_assertions.rejected, h.rejected_prs)]),
    cell('Paused by standing (outside the team)',[of(sd.merged_paused, sd.merged_from_outside_team), of(sd.rejected_paused, sd.rejected_from_outside_team)]),
  ];
  const runtimes = h.same_digest.runtimes.length === 3 ? 'The server and both open-source clients' : `${countWords(h.same_digest.runtimes.length)} runtimes`;
  return `<section class="gb-doc" id="${s.id}" aria-labelledby="${s.id}-title">
${sectionHead(s)}
<p>We tuned a deterministic diff check on ${commas(e.tuned_cohorts.pr_evaluations)} evaluations of ${commas(e.tuned_cohorts.distinct_prs)} public pull requests in ${e.tuned_cohorts.repos} repositories, then tested it blind: ${h.prs} pull requests (${h.merged_prs} merged, ${h.rejected_prs} closed unmerged by a maintainer) from ${h.repos} repositories it had never seen, picked by a rule fixed before fetching any, and scored once with no rule changes.</p>
<div class="gb-table-wrap"><table class="gb-table">
<caption>Blind holdout &middot; v${esc(h.gate_version)} &middot; scored once</caption>
<thead><tr><th scope="col">Measure</th><th scope="col">Merged</th><th scope="col">Rejected</th></tr></thead>
<tbody>
${rows.join('\n')}
</tbody>
</table></div>
<p><strong>The check flagged ${of(h.merged_flagged, h.merged_prs)} merged pull requests and caught ${of(h.rejected_caught, h.rejected_prs)} rejected ones</strong> (95% upper bound on its false-flag rate: ${pctWords(h.merged_flagged_ci95_upper_pct)}%). Real rejections fail on intent, architecture fit or broken behavior: none of that shows in a static patch. In our ${e.balanced_benchmark.prs}-PR balanced benchmark, ${of(e.balanced_benchmark.rejected_passed_diff_only_check_v0916, e.balanced_benchmark.rejected_prs)} rejected pull requests passed it too (v0.9.16).</p>
<p>Single-repo standing held what the diff missed, at a published cold-start cost: with no vouches on file, it paused all ${sd.rejected_paused} rejected pull requests and all ${sd.merged_paused} merged ones from outside each team. Pairing cross-repo merge history with advisory commit-pinned vouches lets veterans stand out on PR #1 while giving newcomers a fair path; nothing fails or closes.</p>
<p>Layer 1 reads a diff in a ${l1.js_p50_ms} ms median on Node.js (${l1.js_p95_ms} ms p95 over the benchmark&rsquo;s ${l1.latency_sample_prs} PRs), with no checkout, no code execution and ${l1.llm_calls} LLM calls. ${runtimes} gave identical digests on ${of(h.same_digest.matching, h.same_digest.total)} holdout PRs. The method, the cohorts and the exhibits: <a href="/study">/study</a> (<a href="/study?format=json">JSON</a>).</p>
</section>`;
}

function lockoutSection(p, s, gitBills) {
  const q = p.queue_pressure;
  const [first, ...rest] = q.largest_queues;
  const restWords = rest.map(x => `${esc(x.repo)} ${commas(x.open_prs)}`);
  const bigWords = `${esc(first.repo)} had ${commas(first.open_prs)} open pull requests, ${restWords.slice(0, -1).join(', ')} and ${restWords[restWords.length - 1]}`;
  const rows = q.rules.map(r => cell(`<a href="${esc(`${swapPrefix(gitBills)}/${r.repo}`)}">${code(r.repo)}</a>`,
    [commas(r.open_prs), `${r.lead ? `${esc(r.lead)} ` : ''}&ldquo;${esc(r.quote)}&rdquo;${r.then ? ` ${esc(r.then)}` : ''}`]));
  const cards = BETTER_WAY.map(b => {
    const id = `way-${b.id.replace('_', '-')}`;
    const artifact = b.snippet ? `<pre class="gb-snippet"><code>${esc(b.snippet)}</code></pre>` : b.command ? `<p class="gb-role-cmd">${code(b.command)}</p>` : '';
    return `<article class="gb-role" aria-labelledby="${id}">
<h3 id="${id}">${esc(b.title)}</h3>
<p>${rich(b.summary)}</p>
${artifact}
</article>`;
  }).join('\n');
  return `<section class="gb-doc" id="${s.id}" aria-labelledby="${s.id}-title">
${sectionHead(s)}
<p>On ${esc(QUEUE_PRESSURE.as_of_words)}, ${bigWords}. Busy repositories answer with rules like these, quoted from their contributing guides that day:</p>
<div class="gb-table-wrap"><table class="gb-table">
<caption>${esc(QUEUE_PRESSURE.as_of_words)} &middot; each name opens its queue on GitBills</caption>
<thead><tr><th scope="col">Repository</th><th scope="col">Open PRs</th><th scope="col">Its rule</th></tr></thead>
<tbody>
${rows.join('\n')}
</tbody>
</table></div>
<p>Each is a fair answer to a flood. But ${countWords(q.prior_permission_rules)} of the ${countWords(q.rules.length)} turn on prior permission (an assignment, an approval, a seat on the team), so a stranger&rsquo;s good first pull request goes out with the spam. Only the per-author cap reads behavior. The better way reads behavior and record:</p>
<div class="gb-grid">
${cards}
</div>
</section>`;
}

function trySection(p, s, gitBills) {
  const host = hostOf(p.origin);
  const prefix = swapPrefix(gitBills);
  const t = p.try_it, a = p.adopt;
  const samples = t.inspect.samples.map(x => `<a class="gb-pill" href="${esc(x.path)}">${esc(x.label)}</a>`).join(' ');
  return `<section class="gb-doc" id="${s.id}" aria-labelledby="${s.id}-title">
${sectionHead(s)}
<ul class="gb-integrations">
<li><h3 id="try-inspect">Inspect any public repo or pull request</h3>
<form class="gb-inspect" method="get" action="${esc(t.inspect.action)}" role="search" aria-labelledby="try-inspect">
<label class="gb-sr" for="gb-report-q">Public GitHub repository or pull request</label>
<span class="gb-inspect-prefix" aria-hidden="true">${esc(host)}${prefix}/</span>
<input class="gb-inspect-input" id="gb-report-q" name="${t.inspect.field}" type="text" required maxlength="300" placeholder="owner/repo or owner/repo#123" autocomplete="off" autocapitalize="off" spellcheck="false">
<button class="gb-btn gb-btn-primary" type="submit">Inspect &rarr;</button>
</form>
<p class="gb-samples"><span>Try</span> ${samples}</p>
</li>
<li><h3 id="try-user">Check any contributor&rsquo;s cross-repo record</h3>
<form class="gb-inspect" method="get" action="${esc(t.contributor.action)}" role="search" aria-labelledby="try-user">
<label class="gb-sr" for="gb-report-user">GitHub username</label>
<span class="gb-inspect-prefix" aria-hidden="true">${esc(host)}${esc(t.contributor.action)}/</span>
<input class="gb-inspect-input" id="gb-report-user" name="${t.contributor.field}" type="text" required maxlength="120" placeholder="@username" autocomplete="off" autocapitalize="off" spellcheck="false">
<button class="gb-btn gb-btn-primary" type="submit">Check record &rarr;</button>
</form>
</li>
</ul>
<p><strong>Keep it in your workflow:</strong></p>
<ul class="gb-integrations">
<li><h3>Receipts inside GitHub or your terminal</h3>
<p>Add inline receipts on github.com (Chrome extension, or a userscript for Tampermonkey or Violentmonkey) or triage from ${code('gh')}.</p>
<p><a class="gb-btn" href="${esc(a.userscript_url)}" rel="noopener noreferrer">Install the userscript</a> <a class="gb-btn" href="${esc(a.extension_url)}" rel="noopener noreferrer">Chrome extension</a></p>
<div class="gb-cmds"><div class="gb-cmd">${code(a.gh_extension_command)}</div></div></li>
<li><h3>Before you open a pull request</h3>
<p>Offline checks on your branch, or an MCP server for your coding agent.</p>
<div class="gb-cmds"><div class="gb-cmd">${code(a.preflight_command)}</div><div class="gb-cmd">${code(a.mcp_command)}</div></div></li>
<li><h3>Gate your repositories</h3>
<p>${esc(a.app)}</p>
<p><a class="gb-btn gb-btn-primary" href="${esc(a.app_install_url)}" rel="noopener noreferrer">Install GitHub App</a></p></li>
</ul>
</section>`;
}

function renderReport(p, {gitBills}) {
  const [s1, s2, s3, s4] = REPORT_SECTIONS;
  const main = `<article aria-labelledby="gb-report-title">
<header class="gb-page-head">
<p class="gb-eyebrow">GitBills &middot; Field report &middot; December 2026</p>
<h1 id="gb-report-title">${esc(p.headline)}</h1>
<p class="gb-lede">${rich(LEDE)}</p>
<p class="gb-cta-note">Measured read-only on public data by the team that builds GitBills. The method and the errors we found: <a href="/study">/study</a> &middot; <a href="${esc(p.path)}?format=json">JSON</a></p>
</header>
${blindSpotSection(p, s1)}
${holdoutSection(p, s2)}
${lockoutSection(p, s3, gitBills)}
${trySection(p, s4, gitBills)}
</article>`;
  return shell({p, title: p.headline, description: DESCRIPTION, ogTitle: p.headline, gitBills, bodyClass: 'gb-report-page', main});
}

function renderInvalidPage({gitBills, site}) {
  const path = GITBILLS_REPORT_PATHS[gitBills ? 'gitbills' : 'valun'];
  const p = {canonical_url: `${site}${path}`, og_image_url: `${site}${GITBILLS_OG_IMAGE_PATH}`};
  const main = `<section class="gb-hero gb-invalid" aria-labelledby="gb-invalid-title">
<h1 id="gb-invalid-title">This link isn&rsquo;t valid</h1>
<p class="gb-lede">${esc(QUERY_HELP)}</p>
<p><a class="gb-btn gb-btn-primary" href="${esc(path)}">Open the report</a></p>
</section>`;
  return shell({p, title: 'This link is not valid', description: QUERY_HELP, ogTitle: 'This link is not valid', gitBills, bodyClass: 'gb-invalid-page', main, robots: true});
}

// ------------------------------------------------------------------------------------------------ the response
/**
 * GET /report on gitbills.com (GET /gitbills/report on valun.tech): the report, or with format=json its content.
 * Options: origin (the site's own https origin; left out, the host's), isGitBillsHost, app (the GitHub App's settings: a
 * valid appSlug names the install link; else the public gitbills-pr-gate App). Returns {status, headers, body, payload}
 * (payload null and error {code, message} on a 400, as HTML, or as JSON when the query asks for it). Reads nothing.
 */
export function createGitBillsReportResponse(query, {origin, isGitBillsHost = true, app = null} = {}) {
  const gitBills = isGitBillsHost !== false;
  const site = siteOrigin(origin, gitBills);
  let q;
  try {
    q = parseGitBillsReportQuery(query);
  } catch (err) {
    if (!(err instanceof PilotError) || err.status !== 400) throw err;
    const error = {code: 'invalid_query', message: QUERY_HELP};
    if (asksForJson(query)) return {status: 400, headers: REPORT_JSON_ERROR_HEADERS, body: safeJson({error: error.code, message: error.message}), payload: null, error};
    return {status: 400, headers: REPORT_ERROR_HEADERS, body: keepCodeWhole(renderInvalidPage({gitBills, site})), payload: null, error};
  }
  const payload = reportPayload({origin: site, gitBills, app});
  if (q.format === 'json') return {status: 200, headers: REPORT_JSON_HEADERS, body: safeJson(payload), payload};
  return {status: 200, headers: REPORT_HEADERS, body: keepCodeWhole(renderReport(payload, {gitBills})), payload};
}
