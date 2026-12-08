// GET /radar and GET /gitbills/radar (gitbills-radar/1): the open-source PR weather radar, a page for whoever arrives
// from a shared link, and the same data as JSON (?format=json). Four parts, in reading order:
//   1. Replace hub with bills: change github.com to gitbills.com in a public GitHub address and the same thing opens on
//      GitBills (a repository's address: its open pull request queue, triaged; a pull request's: its receipt). Two
//      examples side by side (RADAR_SWAP_EXAMPLES), and a plain GET form that opens PR Queue Triage (/triage) for any
//      public repository.
//   2. The ecosystem readout: figures taken from EMPIRICAL_STUDY_DATA (lib/pilot/gitbills-study.mjs, the frozen data
//      /study publishes) and from nothing else: the study's scope, the repo files Cohort 2's profiled queues keep, the
//      blind holdout's results, and the languages Cohorts 1 and 3 recorded for their repositories (RADAR_LANGUAGES).
//      ?lang= narrows the language table and the directory to one of those languages.
//   3. A directory of public repositories (RADAR_DIRECTORY), each with its swapped queue address (/owner/repo on
//      gitbills.com, /gitbills/owner/repo on valun.tech) and a /triage link.
//   4. Two zero-CI snippets: two lines for a pull request template and a three-line rule for coding agents, both running
//      the client's `preflight` command at the release the server pins (lib/a2a.mjs CLIENT), or at the first release
//      with the command (PREFLIGHT_CLI_MIN_VERSION) while the pin is older, so neither names a release without it.
// It names no author of any pull request and shows no outcome of any one repository. The page has no script at all
// (RADAR_CSP is /study's: script-src 'none'), no inline style and no event-handler attribute; it wears GITBILLS_NAV on
// gitbills.com and PRODUCT_NAV on valun.tech (neither lists /radar), and its words and its JSON keep to the gate's word
// list on both hosts. A query it cannot take answers 400 invalid_query with fixed text, nothing of it echoed. Nothing
// here reads GitHub or writes anything (persisted: false, tracker_mutated: false).
//
// Wiring: lib/http.mjs routes GET /radar and /gitbills/radar to the network's radarPage (lib/pilot/http.mjs: the
// per-address read budget, then createRadarResponse), or without the network straight to createRadarResponse.
import {PilotError} from './core.mjs';
import {productNav, gitBillsNav} from './product-nav.mjs';
import {valunActionPin} from './gitbills-gate.mjs';
import {EMPIRICAL_STUDY_DATA, STUDY_CSP, STUDY_PROTOCOL} from './gitbills-study.mjs';
import {TRIAGE_PAGE_PATH} from './gitbills-triage.mjs';
import {cleanGateOrigin} from './slop-gate.mjs';
import {keepCodeWhole} from '../code-words.mjs';
import {CLIENT} from '../a2a.mjs';

export const RADAR_PROTOCOL = 'gitbills-radar/1';
export const RADAR_PAGE_PATH = '/radar';
// /study's policy: no script, its own styles, images from this origin only, forms to this origin (the triage form).
export const RADAR_CSP = STUDY_CSP;
export const RADAR_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': RADAR_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
});
// The radar as data: public, static and read-only, so any origin may read it.
export const RADAR_JSON_HEADERS = Object.freeze({...RADAR_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*'});
// A refusal (a query the page cannot take) is never kept on the way: as HTML under the page's policy, as JSON for any
// origin.
export const RADAR_ERROR_HEADERS = Object.freeze({...RADAR_HEADERS, 'Cache-Control': 'no-store'});
export const RADAR_JSON_ERROR_HEADERS = Object.freeze({...RADAR_JSON_HEADERS, 'Cache-Control': 'no-store'});
// The first client release with the `preflight` command (valun-open v0.9.20). A snippet never names an older
// release: while the server's pin is older, it names this one.
export const PREFLIGHT_CLI_MIN_VERSION = '0.9.20';
// Where the two snippets go.
export const PR_TEMPLATE_PATH = '.github/PULL_REQUEST_TEMPLATE.md';
export const AGENT_RULE_FILES = Object.freeze(['AGENTS.md', 'CLAUDE.md']);

const GITBILLS_SITE = 'https://gitbills.com';
const VALUN_SITE = 'https://valun.tech';
const D = EMPIRICAL_STUDY_DATA;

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
const sum = (xs, f) => xs.reduce((a, x) => a + f(x), 0);
const pctWords = v => (Number.isInteger(v) ? String(v) : v.toFixed(1));
const listWords = items => (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`);
const code = v => `<code>${esc(v)}</code>`;

// A 95% Wilson score interval for part/whole, in percent to one decimal (/study's, for the same counts).
const Z95 = 1.959963984540054;
function wilson(part, whole) {
  const p = part / whole, z2 = Z95 * Z95, d = 1 + z2 / whole;
  const center = (p + z2 / (2 * whole)) / d;
  const half = Z95 * Math.sqrt(p * (1 - p) / whole + z2 / (4 * whole * whole)) / d;
  return [Math.max(0, center - half), Math.min(1, center + half)].map(x => Number((x * 100).toFixed(1)));
}

// The client release the server pins: X.Y.Z of valun==X.Y.Z; anything else is never interpolated (CLIENT's then).
const CLIENT_RE = /^valun==((?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,3}))$/;
const clientVersion = client => (typeof client === 'string' && CLIENT_RE.exec(client)?.[1]) || CLIENT_RE.exec(CLIENT)[1];
const versionParts = v => v.split('.').map(Number);
const notOlder = (a, b) => {
  const [x, y] = [versionParts(a), versionParts(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return true;
};
const preflightVersion = version => (notOlder(version, PREFLIGHT_CLI_MIN_VERSION) ? version : PREFLIGHT_CLI_MIN_VERSION);

// The site's own origin for links: an https origin (http on a loopback name) with no path, else the host's default.
function siteOrigin(origin, gitBills) {
  const fallback = gitBills ? GITBILLS_SITE : VALUN_SITE;
  if (typeof origin !== 'string' || !origin.trim()) return fallback;
  const cleaned = cleanGateOrigin(origin);
  return cleaned === VALUN_SITE && !/^\s*https:\/\/valun\.tech\/?\s*$/i.test(origin) ? fallback : cleaned;
}

// ------------------------------------------------------------------------------------------------ the data
// A language as a query value names it: lowercase, + as p, # as sharp (C/C++ is c-cpp, C# is csharp).
const slugOf = name => name.toLowerCase().replace(/\+/g, 'p').replace(/#/g, 'sharp').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

// The languages Cohorts 1 and 3 recorded, most repositories first: each with its repositories and PRs in all and in
// each cohort. Cohort 1 drew as many rejected PRs as merged ones and Cohort 3 two of each per repository, so the
// counts follow the sampling design: they are not merge rates. The two cohorts share no repository and no PR.
function languageRows() {
  const rows = new Map();
  const add = (cohort, l) => {
    const none = {repos: 0, merged_prs: 0, rejected_prs: 0};
    const row = rows.get(l.language) ?? {language: l.language, slug: slugOf(l.language), repos: 0, merged_prs: 0, rejected_prs: 0,
      cohort1: {...none}, cohort3: {...none}};
    row.repos += l.repos;
    row.merged_prs += l.merged_prs;
    row.rejected_prs += l.rejected_prs;
    row[cohort] = {repos: l.repos, merged_prs: l.merged_prs, rejected_prs: l.rejected_prs};
    rows.set(l.language, row);
  };
  for (const l of D.cohort1_balanced_benchmark.languages) add('cohort1', l);
  for (const l of D.cohort3_blind_holdout.languages) add('cohort3', l);
  return [...rows.values()].sort((a, b) => b.repos - a.repos);
}
export const RADAR_LANGUAGES = deepFreeze(languageRows());

// The blind holdout's repositories with their languages: its data lists the repositories language by language, in the
// order of its languages and as many of each as that language has, so the n-th run of them is the n-th language's.
// Should the counts ever disagree with the list, no repository gets a language.
function holdoutRepoLanguages() {
  const c3 = D.cohort3_blind_holdout;
  const out = [];
  for (const l of c3.languages) for (let k = 0; k < l.repos; k++) out.push([c3.repos[out.length], l.language]);
  return out.length === c3.repos.length && out.every(([repo]) => typeof repo === 'string') ? out : c3.repos.map(repo => [repo, null]);
}

// The directory, in order: three of Cohort 2's live queues (fastapi and ghostty are Cohort 1's Python and Zig
// repositories too; mitchellh/vouch is in no cohort that recorded a language), the blind holdout's 25 repositories as
// its data lists them, and the gate's own repository, which no cohort holds.
const LEADING_REPOS = Object.freeze([['fastapi/fastapi', 'Python'], ['ghostty-org/ghostty', 'Zig'], ['mitchellh/vouch', null]]);
const OWN_REPO = 'fitzss/valun-open';
const GITBILLS_OWN_REPO = 'fitzss/gitbills';
const GITBILLS_STANDALONE_VERSION = '0.4.1';
const GITBILLS_STANDALONE_COMMIT = 'cefced26a3d629fd5de0b447acfe609e9bc14014';
const COHORTS = Object.freeze([
  ['cohort1_balanced_benchmark', 'Cohort 1'], ['cohort2_live_queues', 'Cohort 2'], ['cohort3_blind_holdout', 'Cohort 3'],
].map(Object.freeze));

function directoryEntries() {
  const {scope, cohort2_live_queues: c2, cohort3_blind_holdout: c3} = D;
  const has = (list, repo) => list.some(r => r.toLowerCase() === repo.toLowerCase());
  // The data names Cohort 1's repositories only where Cohort 2 drew them too (scope.repos_in_both_cohorts).
  const members = [scope.repos_in_both_cohorts, c2.repos, c3.repos];
  return [...LEADING_REPOS, ...holdoutRepoLanguages(), [OWN_REPO, null]].map(([repo, language]) => ({
    repo,
    language,
    cohorts: COHORTS.filter((_, i) => has(members[i], repo)).map(([key]) => key),
    vouched_td: c2.vouched_td_lists.some(v => v.repo.toLowerCase() === repo.toLowerCase()),
  }));
}
export const RADAR_DIRECTORY = deepFreeze(directoryEntries());

// The two addresses the page swaps: a repository's (its queue) and a pull request's (its receipt; /study's third
// exhibit).
export const RADAR_SWAP_EXAMPLES = deepFreeze([
  {kind: 'repo_queue', title: 'Repo queue', path: '/fastapi/fastapi', note: 'Its open pull requests, sorted into four action buckets.'},
  {kind: 'pr_receipt', title: 'Single PR receipt', path: '/vitejs/vite/pull/24292', note: 'Its receipt from the PR Gate: what the diff shows, and the standing of whoever sent it.'},
]);

// The two snippets, for a preflight command.
const templateSnippet = command => [
  '### Preflight',
  `Before requesting review, run \`${command}\` locally, or check your PR receipt by replacing \`github.com\` with \`gitbills.com\` in your PR URL.`,
].join('\n');
const agentRuleSnippet = command => [
  '## Pull request preflight',
  `- Before you open a pull request or push to one, run \`${command}\` in the repository root and fix what it reports.`,
  '- Never add agent instruction or scratch files (a new CLAUDE.md or .claude/ folder, plans, logs) to a pull request.',
].join('\n');

// ------------------------------------------------------------------------------------------------ the query
const PAGE_FIELDS = new Set(['format', 'lang']);
// W74-RT-11's rule: the link-tracking parameters sharing adds by itself are ignored, their values unread.
const TRACKING_PARAM_RE = /^(?:utm_[a-z_]{1,32}|fbclid|gclid|msclkid|mc_[ce]id|ref|ref_src|s)$/;
const FORMATS = new Set(['html', 'json']);
const QUERY_MAX = 512;
const LANG_VALUE_RE = /^[\x21-\x7e]{1,40}$/;
const LANGUAGE_BY_KEY = new Map(RADAR_LANGUAGES.flatMap(r => [[r.slug, r.language], [r.language.toLowerCase(), r.language]]));
const QUERY_HELP = `Use only format=html or format=json and lang= (${RADAR_LANGUAGES.map(r => r.slug).join(', ')}), each at most once.`;
const INVALID_LINK_HELP = `The address of this page may hold only format=html or format=json and lang= with one of the ${RADAR_LANGUAGES.length} `
  + 'languages the study recorded, each at most once. Link-tracking parameters such as utm_source and fbclid are ignored.';
const invalidQuery = () => { throw new PilotError('invalid_query', QUERY_HELP, 400); };

// format and lang, each at most once; nothing else but ignored link-tracking parameters. An empty value is no value. A
// language is matched without regard to case, by its name or its slug.
function parseRadarQuery(query) {
  const out = {format: null, lang: null};
  if (query === undefined || query === null || query === '') return out;
  let entries;
  if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalidQuery();
    entries = [...new URLSearchParams(query)];
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > QUERY_MAX) invalidQuery();
    entries = [...query];
  } else if (plain(query)) {
    if (!ownDataKeys(query)) invalidQuery();
    entries = Object.entries(query);
  } else invalidQuery();
  const seen = new Set();
  for (const [key, raw] of entries) {
    if (TRACKING_PARAM_RE.test(key)) continue;
    if (!PAGE_FIELDS.has(key) || seen.has(key) || typeof raw !== 'string') invalidQuery();
    seen.add(key);
    const value = raw.trim();
    if (value === '') continue;
    if (key === 'format') {
      if (!FORMATS.has(value)) invalidQuery();
      out.format = value;
    } else {
      if (!LANG_VALUE_RE.test(value)) invalidQuery();
      out.lang = LANGUAGE_BY_KEY.get(value.toLowerCase()) ?? invalidQuery();
    }
  }
  return out;
}

// Whether a query the page refused asked for JSON (a format whose trimmed value is json), read without calling a getter.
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
function buildRadarPayload({origin, gitBills, version, actionSha, language}) {
  const {scope, cohort2_live_queues: c2, cohort3_blind_holdout: c3} = D;
  const swapOrigin = gitBills ? origin : GITBILLS_SITE;
  const queuePrefix = gitBills ? '' : '/gitbills';
  const recorded = sum(RADAR_LANGUAGES, r => r.repos);
  const preflight = gitBills ? GITBILLS_STANDALONE_VERSION : preflightVersion(version);
  const command = gitBills ? 'uvx gitbills preflight' : `npx --yes @fitzdoud/valun@${preflight} preflight`;
  const entries = RADAR_DIRECTORY
    .map(e => (gitBills && e.repo === OWN_REPO ? {...e, repo: GITBILLS_OWN_REPO} : e))
    .filter(e => !language || e.language === language);
  return {
    protocol: RADAR_PROTOCOL,
    origin,
    canonical_url: `${origin}${RADAR_PAGE_PATH}`,
    json_url: `${origin}${RADAR_PAGE_PATH}?format=json`,
    client_version: gitBills ? GITBILLS_STANDALONE_VERSION : version,
    selected_language: language ? {name: language, slug: slugOf(language)} : null,
    swap: {
      rule: 'Replace hub with bills: change github.com to gitbills.com in a public repository or pull request address.',
      examples: RADAR_SWAP_EXAMPLES.map(e => ({kind: e.kind, title: e.title, github_url: `https://github.com${e.path}`, gitbills_url: `${swapOrigin}${e.path}`, note: e.note})),
      triage_form: {method: 'get', action: TRIAGE_PAGE_PATH, field: 'repo'},
    },
    ecosystem: {
      source: {protocol: STUDY_PROTOCOL, page_url: `${origin}/study`, json_url: `${origin}/study?format=json`},
      scope: {
        pr_evaluations: scope.pr_evaluations, distinct_prs: scope.distinct_prs, distinct_oss_repos: scope.distinct_oss_repos,
        cohorts: scope.cohorts, mode: scope.mode, github_writes: scope.github_writes, llm_calls: scope.llm_calls,
        gate_versions: [...scope.gate_versions], measured_by: scope.measured_by,
      },
      repo_files: {
        cohort: 'cohort2_live_queues',
        repos_profiled: c2.repos_profiled,
        agents_md: c2.repo_files.agents_md,
        claude_dir: c2.repo_files.claude_dir,
        root_claude_md: c2.repo_files.root_claude_md,
        vouched_td: c2.repo_files.vouched_td,
        vouched_td_lists: c2.vouched_td_lists.map(v => ({repo: v.repo, vouched: v.vouched, denounced: v.denounced})),
      },
      blind_holdout: {
        cohort: 'cohort3_blind_holdout',
        total_prs: c3.total_prs,
        merged_prs: c3.merged_prs,
        rejected_prs: c3.maintainer_rejected_prs,
        distinct_oss_repos: c3.distinct_oss_repos,
        gate_version: c3.gate_version,
        merged_flagged: c3.layer1.merged_flagged,
        merged_flagged_ci95_pct: wilson(c3.layer1.merged_flagged, c3.merged_prs),
        rejected_caught: c3.layer1.rejected_caught,
        rejected_passed_diff_check: c3.diff_structure.passed_diff_check.rejected,
        prs_adding_real_test_assertions: {...c3.diff_structure.prs_adding_real_test_assertions},
        rejected_author_association: {...c3.rejected_author_association},
        rejected_paused_default: c3.layer2.default_settings.rejected_paused,
        merged_paused_default: c3.layer2.default_settings.merged_paused,
        non_collaborator_merged_prs: c3.layer2.non_collaborator_merged_prs,
      },
      languages_recorded: {languages: RADAR_LANGUAGES.length, repos: recorded, repos_without_language: scope.distinct_oss_repos - recorded,
        merged_prs: sum(RADAR_LANGUAGES, r => r.merged_prs), rejected_prs: sum(RADAR_LANGUAGES, r => r.rejected_prs)},
      languages: RADAR_LANGUAGES.filter(r => !language || r.language === language).map(r => ({...r, cohort1: {...r.cohort1}, cohort3: {...r.cohort3}})),
    },
    directory: {
      total: RADAR_DIRECTORY.length,
      shown: entries.length,
      repos: entries.map(e => ({
        repo: e.repo,
        language: e.language,
        cohorts: [...e.cohorts],
        vouched_td: e.vouched_td,
        queue_path: `${queuePrefix}/${e.repo}`,
        queue_url: `${origin}${queuePrefix}/${e.repo}`,
        triage_path: `${TRIAGE_PAGE_PATH}?repo=${e.repo}`,
        triage_url: `${origin}${TRIAGE_PAGE_PATH}?repo=${e.repo}`,
      })),
    },
    snippets: {
      preflight: gitBills
        ? {command, version: GITBILLS_STANDALONE_VERSION, min_version: '0.1.0', needs: 'uv or Node 18 or later'}
        : {command, version: preflight, min_version: PREFLIGHT_CLI_MIN_VERSION, needs: 'Node 18 or later'},
      pull_request_template: {path: PR_TEMPLATE_PATH, text: templateSnippet(command)},
      agent_rule: {files: [...AGENT_RULE_FILES], text: agentRuleSnippet(command)},
    },
    ci_option: gitBills
      ? {hub_path: '/app', hub_url: `${origin}/app`, action_ref: `${GITBILLS_OWN_REPO}@${GITBILLS_STANDALONE_COMMIT}`, client: `gitbills==${GITBILLS_STANDALONE_VERSION}`}
      : {hub_path: '/app', hub_url: `${origin}/app`, action_ref: valunActionPin(version, actionSha).ref, client: `valun==${version}`},
    links: {
      study: `${origin}/study`,
      study_json: `${origin}/study?format=json`,
      triage: `${origin}${TRIAGE_PAGE_PATH}`,
      app: `${origin}/app`,
      ...(gitBills ? {} : {gate: `${origin}/gate`}),
    },
    persisted: false,
    tracker_mutated: false,
  };
}

// ------------------------------------------------------------------------------------------------ the page
const nav = isGitBillsHost => (isGitBillsHost ? gitBillsNav(RADAR_PAGE_PATH) : productNav(RADAR_PAGE_PATH));
const SHORT_TITLE = 'PR Weather Radar: replace hub with bills in a GitHub repo or PR address';
const OG_TITLE = 'Replace hub with bills: the open-source PR weather radar';
// The alt text describes the card image itself (public/gitbills-gate-og.png, as /study's and /app's say it).
const OG_ALT = 'GitBills PR Gate: block AI PR slop in a 0.41 ms median; 0 of 30 merged PRs flagged across 60 real PRs in 20 OSS repos; crewAI #5951 rejected as slop, astral-sh/uv #23505 clean and paused for a vouch.';
const VALUN_OG_ALT = 'Valun: credit begins between two. Three agents clearing notes in a loop.';

function renderInvalidLinkPage({isGitBillsHost}) {
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const languageLinks = RADAR_LANGUAGES.map(r => `<a href="${RADAR_PAGE_PATH}?lang=${esc(r.slug)}#languages">${esc(r.language)}</a>`).join(' &middot; ');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(RADAR_CSP)}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>Invalid radar link &middot; ${brand}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(isGitBillsHost)}</nav></header>
<main id="main" class="bill">
<article aria-labelledby="radar-invalid-title">
<h1 id="radar-invalid-title">This radar link is not valid</h1>
<p class="lede">${esc(INVALID_LINK_HELP)}</p>
<p class="small">Languages: ${languageLinks}</p>
<p class="cta"><a class="btn primary" href="${RADAR_PAGE_PATH}">Open the radar</a> <a class="btn" href="/study">Read the study</a></p>
</article>
</main>
</body>
</html>`;
}

// What a directory row says of a repository's place in the study.
function studyWords(e) {
  const names = COHORTS.filter(([key]) => e.cohorts.includes(key)).map(([, name]) => name);
  const where = names.length === 0 ? 'Not in the study: the gate&#39;s own code'
    : names.length === 1 ? `${names[0]}${e.cohorts[0] === 'cohort3_blind_holdout' ? ' (blind holdout)' : e.cohorts[0] === 'cohort2_live_queues' ? ' (live queues)' : ''}`
      : `Cohorts ${listWords(names.map(n => n.replace('Cohort ', '')))}`;
  return [e.language ? esc(e.language) : null, where, e.vouched_td ? `keeps a ${code('VOUCHED.td')}` : null].filter(Boolean).join(' &middot; ');
}

// One cohort's share of a language, in words.
const cohortShare = (c, name) => (c.repos === 0 ? `none in ${name}`
  : `${c.repos} ${c.repos === 1 ? 'repo' : 'repos'} in ${name} (${c.merged_prs} merged and ${c.rejected_prs} rejected PRs)`);

function renderRadarPage(p, {isGitBillsHost}) {
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const ogImage = `${p.origin}/${isGitBillsHost ? 'og/gitbills.png' : 'og.png'}`;
  const ogAlt = isGitBillsHost ? OG_ALT : VALUN_OG_ALT;
  const eco = p.ecosystem, scope = eco.scope, files = eco.repo_files, hold = eco.blind_holdout, rec = eco.languages_recorded;
  const tests = hold.prs_adding_real_test_assertions, assoc = hold.rejected_author_association;
  const lang = p.selected_language;
  const dir = p.directory;
  const pf = p.snippets.preflight;
  const description = `Change github.com to gitbills.com in a public repository or pull request address to read it through the PR Gate. `
    + `What ${scope.pr_evaluations} read-only PR evaluations in ${scope.distinct_oss_repos} open-source repos show, ${dir.total} live queues `
    + 'one click away, and two zero-CI snippets that put a preflight before every pull request.';

  const swapCards = p.swap.examples.map((ex, i) => `<li class="path live">
<p class="eyebrow">Swap ${i + 1}</p>
<h3 id="swap-${esc(ex.kind.replace('_', '-'))}">${esc(ex.title)}</h3>
<p>${code(ex.github_url)}</p>
<p class="status">hub &rarr; bills</p>
<p><a href="${esc(ex.gitbills_url)}">${code(ex.gitbills_url)}</a></p>
<p class="small">${esc(ex.note)}</p>
</li>`).join('\n');

  const card = (label, amount, small) => `<li class="badge"><span class="label">${label}</span><span class="index-amount">${amount}</span><span class="small">${small}</span></li>`;
  const vouchedWords = files.vouched_td_lists.map(v => `${esc(v.repo)}: ${commas(v.vouched)} vouched, ${commas(v.denounced)} denounced`).join(' &middot; ');
  const cards = [
    card('Merged PRs flagged in the blind holdout', of(hold.merged_flagged, hold.merged_prs),
      `v${esc(hold.gate_version)} &middot; ${hold.distinct_oss_repos} repos the gate had never seen &middot; 95% upper bound ${pctWords(hold.merged_flagged_ci95_pct[1])}%`),
    card('Rejected PRs that passed the diff-only check', of(hold.rejected_passed_diff_check, hold.rejected_prs),
      'blind holdout &middot; the diff alone did not tell them from merged ones'),
    card('Rejected PRs adding real test assertions', of(tests.rejected, hold.rejected_prs),
      `against ${of(tests.merged, hold.merged_prs)} merged PRs &middot; blind holdout`),
    card('Rejected PRs from accounts new to the repo', of(assoc.NONE, hold.rejected_prs),
      `GitHub&#39;s ${code('NONE')}: no commits or role there &middot; ${of(assoc.CONTRIBUTOR, hold.rejected_prs)} from returning contributors &middot; rejected PRs only`),
    card('Profiled queues with an AGENTS.md', of(files.agents_md, files.repos_profiled),
      `${files.claude_dir} keep a ${code('.claude/')} folder &middot; ${files.root_claude_md} a root ${code('CLAUDE.md')} &middot; Cohort 2`),
    card('Profiled queues keeping a VOUCHED.td', of(files.vouched_td, files.repos_profiled), vouchedWords),
  ].join('\n');

  const languageTableRows = eco.languages.map(r => `<tr><th scope="row">${lang ? esc(r.language) : `<a href="${RADAR_PAGE_PATH}?lang=${esc(r.slug)}#languages">${esc(r.language)}</a>`}</th>`
    + `<td class="num">${r.repos}</td><td class="num">${r.merged_prs} &middot; ${r.rejected_prs}</td></tr>`).join('\n');
  const totalRow = lang ? '' : `\n<tr><th scope="row">All ${rec.languages} languages</th><td class="num">${rec.repos}</td><td class="num">${rec.merged_prs} &middot; ${rec.rejected_prs}</td></tr>`;
  const picked = lang ? eco.languages[0] : null;
  const filterNote = picked
    ? `<div class="note"><span class="label">Narrowed to ${esc(picked.language)}</span><p>${esc(picked.language)}: ${cohortShare(picked.cohort1, 'Cohort 1')} and ${cohortShare(picked.cohort3, 'the blind holdout')}. The directory below shows its ${dir.shown} of ${dir.total} repositories; the figures above cover every language, since the study records no gate result by language. <a href="${RADAR_PAGE_PATH}#languages">Show every language</a>.</p></div>`
    : '';

  const directoryRows = dir.repos.map(e => `<tr><th scope="row">${code(e.repo)}</th><td>${studyWords(e)}</td>`
    + `<td><a href="${esc(e.queue_path)}" aria-label="${esc(`Queue of ${e.repo}`)}">Queue</a> &middot; <a href="${esc(e.triage_path)}" aria-label="${esc(`Triage ${e.repo}`)}">Triage</a></td></tr>`).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(RADAR_CSP)}">
<meta name="referrer" content="no-referrer">
<title>${esc(SHORT_TITLE)} &middot; ${brand}</title>
<meta name="description" content="${esc(description)}">
<link rel="canonical" href="${esc(p.canonical_url)}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${brand}">
<meta property="og:url" content="${esc(p.canonical_url)}">
<meta property="og:title" content="${esc(OG_TITLE)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:image" content="${esc(ogImage)}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(ogAlt)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${esc(OG_TITLE)}">
<meta name="twitter:description" content="${esc(description)}">
<meta name="twitter:image" content="${esc(ogImage)}">
<meta name="twitter:image:alt" content="${esc(ogAlt)}">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(isGitBillsHost)}</nav></header>
<main id="main" class="bill">
<article aria-labelledby="radar-title">
<header>
<p class="eyebrow">${RADAR_PROTOCOL} &middot; Open-source PR weather radar &middot; ${scope.distinct_oss_repos} OSS repos &middot; ${scope.pr_evaluations} PR evaluations &middot; read-only</p>
<h1 id="radar-title">Replace <code>hub</code> with <code>bills</code>.</h1>
<p class="lede">Take a public repository or pull request address on GitHub and change ${code('github.com')} to ${code('gitbills.com')}. A repository&#39;s address opens its open pull request queue, triaged; a pull request&#39;s address opens its receipt from the PR Gate. Nothing to install, no login, nothing posted to the repository.</p>
</header>

<section aria-labelledby="swap-head">
<h2 id="swap-head" class="sr-only">The address-bar swap</h2>
<ol class="paths">
${swapCards}
<li class="path">
<p class="eyebrow">Any repository</p>
<h3 id="swap-form">Type it instead</h3>
<form method="get" action="${TRIAGE_PAGE_PATH}" class="pr-form">
<label for="radar-repo">Public GitHub repository (owner/repo or its github.com address)</label>
<input class="pr-input" id="radar-repo" name="repo" type="text" required maxlength="200" placeholder="owner/repo" autocomplete="off" autocapitalize="off" spellcheck="false">
<button type="submit">Triage its queue</button>
</form>
<p class="small">A plain form: this page runs no script. PR Queue Triage opens with the repository you name.</p>
</li>
</ol>
</section>

<section class="section" aria-labelledby="weather-head">
<p class="eyebrow">Section 1 &middot; Ecosystem weather</p>
<h2 id="weather-head">What ${scope.pr_evaluations} PR evaluations in ${scope.distinct_oss_repos} open-source repos show</h2>
<p class="measure">Every figure here comes from the read-only study on <a href="/study">/study</a>: ${scope.pr_evaluations} evaluations of ${commas(scope.distinct_prs)} distinct public pull requests in ${scope.distinct_oss_repos} repos, in ${scope.cohorts} cohorts, with ${scope.llm_calls} LLM calls and nothing written to any repository. No pull request author is named. The cleanest read is the blind holdout: ${hold.total_prs} PRs from ${hold.distinct_oss_repos} repos the gate had never seen, picked by a rule fixed before any was fetched and scored once on v${esc(hold.gate_version)}.</p>
<ul class="badges">
${cards}
</ul>
<p class="measure">In the blind holdout the diff-only check caught ${hold.rejected_caught === 0 ? 'none' : commas(hold.rejected_caught)} of the ${hold.rejected_prs} rejected PRs. Standing paused all ${hold.rejected_paused_default}, and all ${hold.merged_paused_default} merged PRs from outside the team as well: on repos the gate has never seen, its protection is the pause, and so is its cost. A pause is advisory, and one vouch moves a good newcomer on.</p>
<h3 id="languages">By language</h3>
<p class="measure">Cohorts 1 and 3 recorded a language for each of their ${rec.repos} repos. Cohort 2&#39;s ${rec.repos_without_language} other live queues were read for how a queue behaves today and were not sorted by language. Pick a language to narrow the table and the directory. Merged and rejected counts follow each cohort&#39;s sampling design (Cohort 1 drew as many rejected PRs as merged ones, the blind holdout two of each per repo): they are not merge rates.</p>
${filterNote}
<div class="table-wrap"><table class="plain">
<caption>Recorded languages &middot; Cohorts 1 and 3 &middot; ${rec.repos} of ${scope.distinct_oss_repos} repos</caption>
<thead><tr><th scope="col">Language</th><th scope="col" class="num">Repos</th><th scope="col" class="num">PRs (merged &middot; rejected)</th></tr></thead>
<tbody>
${languageTableRows}${totalRow}
</tbody>
</table></div>
</section>

<section class="section" aria-labelledby="directory-head">
<p class="eyebrow">Section 2 &middot; Live queues</p>
<h2 id="directory-head">${lang ? `${dir.shown} of ${dir.total} public queues: ${esc(lang.name)}` : `${dir.total} public queues, one click each`}</h2>
<p class="measure"><strong>Queue</strong> opens a repository&#39;s swapped address; <strong>Triage</strong> runs PR Queue Triage on its newest open pull requests. Queues change by the hour, so each run reads GitHub at that moment, while the study&#39;s figures stay as they were measured.</p>
<div class="table-wrap"><table class="plain">
<caption>Featured public repositories${lang ? ` &middot; ${esc(lang.name)}` : ''} &middot; ${dir.shown}</caption>
<thead><tr><th scope="col">Repository</th><th scope="col">In the study</th><th scope="col">Open</th></tr></thead>
<tbody>
${directoryRows}
</tbody>
</table></div>
</section>

<section class="section" aria-labelledby="snippets-head">
<p class="eyebrow">Section 3 &middot; Zero CI</p>
<h2 id="snippets-head">Two snippets: a preflight before every pull request</h2>
<p class="measure">No workflow, no permissions, no keys. Two lines for the people who open pull requests and a rule for the coding agents that open them. ${isGitBillsHost ? `Both run PyPI&#39;s ${code('gitbills')} ${code('preflight')} command (${esc(pf.needs)}).` : `Both run the client&#39;s ${code('preflight')} command, which needs ${code('@fitzdoud/valun')} ${code(pf.min_version)} or later, and ${code('npx')} needs ${esc(pf.needs)}.`}</p>
<h3 id="snippet-template">For people: ${code(p.snippets.pull_request_template.path)}</h3>
<p class="measure">Paste these two lines into your pull request template. A contributor without Node can still read the PR receipt by swapping the address.</p>
<pre class="bill-cmd" aria-label="${esc(p.snippets.pull_request_template.path)}"><code>${esc(p.snippets.pull_request_template.text)}</code></pre>
<h3 id="snippet-agents">For coding agents: ${p.snippets.agent_rule.files.map(code).join(' or ')}</h3>
<p class="measure">Three lines, so that Claude Code, Cursor, Windsurf, Hermes or any other agent that reads the file runs the preflight before it opens a pull request.</p>
<pre class="bill-cmd" aria-label="${esc(p.snippets.agent_rule.files.join(' or '))}"><code>${esc(p.snippets.agent_rule.text)}</code></pre>
<div class="note"><span class="label">Where the rule goes</span><p>Maintainers: add it to the repository&#39;s ${code('AGENTS.md')}, or to its ${code('CLAUDE.md')} if it already tracks one. Contributors: keep it in your agent&#39;s own instructions (for Claude Code, ${code('~/.claude/CLAUDE.md')}). Layer 1 flags a pull request that adds a new ${code('CLAUDE.md')} or ${code('.claude/')} folder to a repository that tracks none, so never ship the rule that way.</p></div>
<p class="measure">Want a check on every pull request as well? The <a href="/app">install hub</a> has the GitHub App and a read-only Action pinned by full commit SHA to ${code(p.ci_option.action_ref)} (v${esc(p.client_version)}).</p>
</section>

<section class="section" aria-labelledby="care-head">
<p class="eyebrow">Read with care</p>
<h2 id="care-head">What this radar is, and what it is not</h2>
<ol class="list">
<li><strong>Measured by ${esc(scope.measured_by)}.</strong> Every figure is the study&#39;s, collected in December 2026 and published whole on <a href="/study">/study</a> (<a href="/study?format=json">as JSON</a>). The live links read GitHub when you open them.</li>
<li><strong>Counts by language are not merge rates.</strong> They follow the sampling design: Cohort 1 drew as many rejected PRs as merged ones, the blind holdout two of each per repo.</li>
<li><strong>Who sent a PR is compared among rejected PRs only.</strong> GitHub reports an author&#39;s standing as it is when read, and a merge makes its author a contributor, so merged PRs are never set against rejected ones by who sent them.</li>
<li><strong>The diff alone is not enough.</strong> In the blind holdout Layer 1 flagged ${of(hold.merged_flagged, hold.merged_prs)} merged PRs and caught ${of(hold.rejected_caught, hold.rejected_prs)} rejected ones; standing did the rest, at the cost of pausing good newcomers until someone vouches.</li>
<li><strong>No one is named.</strong> No pull request author appears here, no repository&#39;s own results are shown, and nothing is written to any repository.</li>
</ol>
</section>
</article>
</main>
<footer class="foot"><p>${RADAR_PROTOCOL} &middot; figures from ${STUDY_PROTOCOL} &middot; <a href="${RADAR_PAGE_PATH}?format=json">This page as JSON</a> &middot; <a href="/study">Study</a> &middot; <a href="${TRIAGE_PAGE_PATH}">Triage</a> &middot; <a href="/app">Install hub</a>${isGitBillsHost ? '' : ' &middot; <a href="/gate">PR Gate</a>'}</p></footer>
</body>
</html>`;
}

/**
 * GET /radar and GET /gitbills/radar: the page (or with format=json, its data). The query's format=html|json, when
 * given, decides; else the format option. lang= narrows the language table and the directory to one language the study
 * recorded. Options: origin, isGitBillsHost, format, client (valun==X.Y.Z: the release the snippets and the Action pin
 * name), actionSha (tests). Returns {status, headers, body, payload} (payload null on a 400, with error {code, message}).
 */
export function createRadarResponse(query, {origin, isGitBillsHost = true, format = 'html', client = CLIENT, actionSha} = {}) {
  const gitBills = isGitBillsHost === true;
  const fallbackFormat = FORMATS.has(format) ? format : 'html';
  let q;
  try {
    q = parseRadarQuery(query);
  } catch (err) {
    if (!(err instanceof PilotError) || err.status !== 400) throw err;
    const error = {code: 'invalid_query', message: QUERY_HELP};
    if (fallbackFormat === 'json' || asksForJson(query)) {
      return {status: 400, headers: RADAR_JSON_ERROR_HEADERS, body: safeJson({error: error.code, message: error.message}), payload: null, error};
    }
    return {status: 400, headers: RADAR_ERROR_HEADERS, body: renderInvalidLinkPage({isGitBillsHost: gitBills}), payload: null, error};
  }
  const fmt = q.format ?? fallbackFormat;
  const payload = buildRadarPayload({origin: siteOrigin(origin, gitBills), gitBills, version: clientVersion(client), actionSha, language: q.lang});
  if (fmt === 'json') return {status: 200, headers: RADAR_JSON_HEADERS, body: safeJson(payload), payload};
  return {status: 200, headers: RADAR_HEADERS, body: keepCodeWhole(renderRadarPage(payload, {isGitBillsHost: gitBills})), payload};
}
