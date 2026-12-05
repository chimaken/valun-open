// GET /study and GET /gitbills/study (gitbills-study/1): the 60-PR empirical AI-slop study, a page for open-source
// maintainers and the same evidence as JSON (?format=json). Every figure comes from EMPIRICAL_STUDY_DATA, frozen here:
// the read-only study of 60 real pull requests and, kept apart from it, the seeded 2,000-PR model of intake regimes
// (simulated: true). No request reads or writes a record. The page has no script at all (STUDY_CSP script-src 'none';
// /site.css and /bill.css style it), no inline style and no event-handler attribute, and its words and its JSON stay
// clear of the gate's forbidden words (test FORBIDDEN_RE): maintainers read PR-review evidence only. Its two forms are
// plain GETs: the queue scanner submits to /gate (?scan=), the install form back to /study (?repo=&payee=), which
// tailors the workflow exactly as /gate does (buildGatePayload), so the two pages never publish different YAML. Inline
// code keeps its words whole on a narrow screen (lib/code-words.mjs keepCodeWhole), and no table is wider than three
// columns, so the page reads on a 320 px phone without sideways scrolling outside its code blocks.
import {PilotError} from './core.mjs';
import {productNav, gitBillsNav} from './product-nav.mjs';
import {buildGatePayload} from './gitbills-gate.mjs';
import {keepCodeWhole} from '../code-words.mjs';

export const STUDY_PROTOCOL = 'gitbills-study/1';
export const STUDY_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const STUDY_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': STUDY_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
});
// The study as data: public, static and read-only, so any origin may read it.
export const STUDY_JSON_HEADERS = Object.freeze({
  ...STUDY_HEADERS,
  'Content-Type': 'application/json; charset=utf-8',
  'Access-Control-Allow-Origin': '*',
});

const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};

// The figures, exactly as verified. sample to exhibits: the read-only study of 60 real PRs (30 merged, 30 rejected by
// their maintainers) in 20 OSS repos. simulation_comparison: a separate seeded model of 2,000 synthetic PRs, never part
// of the study's counts. honesty: what the records are worth and what the gate never does.
export const EMPIRICAL_STUDY_DATA = deepFreeze({
  sample: {total_prs: 60, merged_prs: 30, maintainer_rejected_prs: 30, distinct_oss_repos: 20, mode: 'read_only', valid_syntax_rejected_prs: 15},
  layer1_diff_only: {llm_calls: 0, merged_flagged: 0, merged_clean: 30, rejected_caught: 7, median_latency_ms: 0.41, runtime: 'Node.js', protocol: 'valun-slop-gate/2'},
  layer2_standing: {
    remaining_rejected_paused: 23,
    decision: 'needs_endorsement_or_bond',
    zero_bond_fast_tracks: ['repo_collaborator', 'prior_clean_merged_pr', 'sha_pinned_valun_vouch'],
    advisory_note: 'Good first-time PRs without prior standing also pause in advisory mode; nothing is auto-closed.',
  },
  determinism: {matching_cases: 160, total_cases: 160, real_prs: 60, synthetic_corpus: 100, runtimes: ['server JS', 'npm @fitzdoud/valun', 'PyPI valun'], digest_field: 'gate_sha256'},
  exhibits: [
    {pr: 'crewAIInc/crewAI#5951', layer: 'Layer 1 (Diff)', outcome: 'reject_slop',
      summary: 'Added a root CLAUDE md instruction file; caught deterministically in <1ms with zero LLM calls.'},
    {pr: 'astral-sh/uv#23505', layer: 'Layer 2 (Standing)', outcome: 'needs_endorsement_or_bond',
      summary: 'Clean diff syntax with no prior collaborator standing or SHA-pinned vouch; paused cleanly in advisory mode.'},
  ],
  simulation_comparison: {
    simulated: true,
    seed: 2026120469,
    total_synthetic_prs: 2000,
    separate_from_live_study: true,
    unfiltered: {slop_leaked: 1000, slop_total: 1000, slop_leakage_pct: 100.0, zero_capital_legit_merged: 471, zero_capital_legit_total: 471},
    static_layer1_only: {slop_leaked: 767, slop_total: 1000, slop_leakage_pct: 76.7, zero_capital_legit_merged: 471, zero_capital_legit_total: 471},
    upfront_cash_bond_only: {slop_leaked: 0, slop_total: 1000, slop_leakage_pct: 0.0, zero_capital_legit_merged: 0, zero_capital_legit_total: 471},
    competitive_acceptance_houses: {slop_leaked: 27, slop_total: 1000, slop_leakage_pct: 2.7, zero_capital_legit_merged: 456, zero_capital_legit_total: 471,
      breaker_threshold_pct: 22.0, rubber_stamp_halted_epoch: 1},
  },
  honesty: {usd_value: 0, first_light: 0, executes_untrusted_pr_code: false, fork_safe: true},
});

const HEADLINE = 'We Checked 60 Real OSS Pull Requests Across 20 Repos: Half of Rejected PRs Had Valid Syntax.';
const SHORT_TITLE = '60 Real OSS PRs, 20 Repos: Half of Rejected PRs Had Valid Syntax';
const WORKFLOW_PATH = '.github/workflows/valun-gate.yml';
const DEFAULT_VERSION = '0.9.17';
const SCAN_EXAMPLE_REPO = 'fitzss/valun-open';
// The gate's live-PR circuit breaker (lib/pilot/endorse.mjs CIRCUIT_BREAKER_POLICY: more than 2,200 bps of faults at
// 25 or more judged outcomes); the page names the judged-outcome floor next to the model's 22% threshold. Kept here so
// this page does not load the endorsement engine; the test holds both figures to the live policy.
const BREAKER_MIN_JUDGED = 25;

const QUERY_FIELDS = new Set(['format', 'repo', 'payee']);
const FORMATS = new Set(['html', 'json']);
const QUERY_MAX = 512;
const REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
const PAYEE_RE = /^(?:vp_[0-9a-f]{12}|[a-z][a-z0-9_-]{2,23})$/;
const CLIENT_RE = /^valun==((?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,3}))$/;
const EXHIBIT_PR_RE = /^([A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100})#([1-9][0-9]{0,7})$/;
const QUERY_HELP = 'Use only format=html or format=json, repo=owner/repo, and payee=<a Valun handle or vp_ participant ID>, each at most once.';

const invalidQuery = (message = QUERY_HELP) => { throw new PilotError('invalid_query', message, 400); };
const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
// JSON for a page or a script: <, >, & and the two Unicode line terminators (U+2028, U+2029) as \u escapes.
const JSON_UNSAFE_RE = new RegExp(`[<>&${String.fromCharCode(0x2028, 0x2029)}]`, 'g');
const safeJson = v => JSON.stringify(v).replace(JSON_UNSAFE_RE, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const commas = n => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const of = (part, whole) => `${commas(part)} of ${commas(whole)}`;
const over = (part, whole) => `${commas(part)}/${commas(whole)}`;
const pct = (part, whole, digits) => (part / whole * 100).toFixed(digits);
const validRepo = v => REPO_RE.test(v) && v.split('/').every(seg => seg !== '.' && seg !== '..');

// The query of /study: format, repo and payee, each at most once; nothing else. An empty value is no value; a value is
// trimmed of surrounding whitespace, then must match its pattern whole.
function parseStudyQuery(query) {
  const out = {format: null, repo: null, payee: null};
  if (query === undefined || query === null || query === '') return out;
  let entries;
  if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalidQuery();
    entries = [...new URLSearchParams(query)];
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > QUERY_MAX) invalidQuery();
    entries = [...query];
  } else if (plain(query)) {
    if (Reflect.ownKeys(query).some(k => typeof k !== 'string' || !Object.hasOwn(Object.getOwnPropertyDescriptor(query, k), 'value'))) invalidQuery();
    entries = Object.entries(query);
  } else invalidQuery();
  const seen = new Set();
  for (const [key, raw] of entries) {
    if (!QUERY_FIELDS.has(key) || seen.has(key) || typeof raw !== 'string') invalidQuery();
    seen.add(key);
    const value = raw.trim();
    if (value === '') continue;
    if (key === 'format') {
      if (!FORMATS.has(value)) invalidQuery();
      out.format = value;
    } else if (key === 'repo') {
      if (!validRepo(value)) invalidQuery();
      out.repo = value;
    } else {
      if (!PAYEE_RE.test(value)) invalidQuery();
      out.payee = value;
    }
  }
  return out;
}

// An origin as the page names itself: https (or http on a loopback name), a host and an optional port, nothing else:
// no credentials, path, query or fragment.
function publicOrigin(value) {
  const bad = () => invalidQuery('Invalid origin URL.');
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value) || /[%\\<>"'`]/.test(value)
    || !/^https?:\/\/[^/?#@]+\/?$/i.test(value)) bad();
  let url;
  try { url = new URL(value); } catch { bad(); }
  const host = url.hostname;
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(host);
  const domain = local || (host.includes('.') && !host.startsWith('.') && !host.endsWith('.')
    && host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)));
  if (!domain || !(url.protocol === 'https:' || (local && url.protocol === 'http:')) || url.username || url.password
    || url.pathname !== '/' || url.search || url.hash) bad();
  return url.origin;
}

// The client release the commands pin: X.Y.Z from valun==X.Y.Z; anything else is never interpolated.
const studyClientVersion = client => (typeof client === 'string' && CLIENT_RE.exec(client)?.[1]) || DEFAULT_VERSION;

const exhibitLinks = pr => {
  const m = EXHIBIT_PR_RE.exec(pr);
  return {gate: `/gate?pr=${encodeURIComponent(pr)}`, github: m ? `https://github.com/${m[1]}/pull/${m[2]}` : null};
};

const FAST_TRACK_LABELS = Object.freeze({
  repo_collaborator: 'a repo collaborator',
  prior_clean_merged_pr: 'an author with a prior clean merged PR',
  sha_pinned_valun_vouch: 'a SHA-pinned /valun vouch',
});

const REGIMES = Object.freeze([
  ['unfiltered', 'Unfiltered queue', 'No gate at all.'],
  ['static_layer1_only', 'Layer 1 diff-only check alone', 'The static check from this study, without standing.'],
  ['upfront_cash_bond_only', 'Upfront cash bond only', 'Every author must post a bond before review.'],
  ['competitive_acceptance_houses', 'Competitive acceptance houses', `Reviewers vouch for PRs and are scored on every outcome; a ${EMPIRICAL_STUDY_DATA.simulation_comparison.competitive_acceptance_houses.breaker_threshold_pct}% fault circuit breaker halts careless houses.`],
]);

function derivedFigures() {
  const {sample: s, simulation_comparison: sim} = EMPIRICAL_STUDY_DATA;
  const houses = sim.competitive_acceptance_houses;
  return {
    rejected_valid_syntax_pct: Number(pct(s.valid_syntax_rejected_prs, s.maintainer_rejected_prs, 1)),
    houses_zero_capital_merged_pct: Number(pct(houses.zero_capital_legit_merged, houses.zero_capital_legit_total, 2)),
    houses_slop_reduction_vs_unfiltered_pct: Number(((1 - houses.slop_leaked / sim.unfiltered.slop_leaked) * 100).toFixed(1)),
  };
}

function renderStudyPage(p, {isGitBillsHost}) {
  const d = EMPIRICAL_STUDY_DATA;
  const {sample: s, layer1_diff_only: l1, layer2_standing: l2, determinism: det, simulation_comparison: sim, honesty: hon} = d;
  const houses = sim.competitive_acceptance_houses, cash = sim.upfront_cash_bond_only;
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const ogImage = `${p.origin}/${isGitBillsHost ? 'gitbills-gate-og.png' : 'og.png'}`;
  const ogAlt = isGitBillsHost
    ? 'GitBills PR Gate: block AI PR slop in a 0.41 ms median; 0 of 30 merged PRs flagged across 60 real PRs in 20 OSS repos; crewAI #5951 rejected as slop, astral-sh/uv #23505 clean and paused for a vouch.'
    : 'Valun: credit begins between two. Three agents clearing notes in a loop.';
  const description = `A two-layer PR gate replayed on ${s.total_prs} real pull requests in ${s.distinct_oss_repos} OSS repos, read-only. `
    + `Layer 1 flagged ${of(l1.merged_flagged, s.merged_prs)} merged PRs and caught ${of(l1.rejected_caught, s.maintainer_rejected_prs)} rejected ones `
    + `in a ${l1.median_latency_ms} ms median with ${l1.llm_calls} LLM calls. ${of(s.valid_syntax_rejected_prs, s.maintainer_rejected_prs)} rejected PRs `
    + `had valid syntax; Layer 2 (standing) pauses the ${l2.remaining_rejected_paused} that Layer 1 let through for a vouch instead of closing them.`;
  const fig = p.derived;
  const install = p.install;
  const scanHref = `/gate?scan=${encodeURIComponent(SCAN_EXAMPLE_REPO)}`;
  const fastTracks = l2.zero_bond_fast_tracks.map(k => FAST_TRACK_LABELS[k] ?? k);
  const listWords = (items, conj) => (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')}, ${conj} ${items[items.length - 1]}`);

  // One stacked entry per exhibit (bill.css .index-list), not a four-column table: it reads whole on a 320 px phone.
  const exhibitItems = d.exhibits.map((ex, i) => {
    const links = exhibitLinks(ex.pr);
    return `<li class="index-item"><div>`
      + `<p class="index-meta"><span class="tag">Exhibit ${i + 1}</span> <span class="tag">${esc(ex.layer)}</span> <code>${esc(ex.outcome)}</code></p>`
      + `<h3><code>${esc(ex.pr)}</code></h3><p>${esc(ex.summary)}</p>`
      + `<p class="small"><a href="${esc(links.gate)}">Re-run it live on /gate</a>`
      + `${links.github ? ` · <a href="${esc(links.github)}">View the PR on GitHub</a>` : ''}</p></div></li>`;
  }).join('\n');

  const regimeRows = REGIMES.map(([key, label, note]) => {
    const r = sim[key];
    const lockedOut = r.zero_capital_legit_total - r.zero_capital_legit_merged;
    const merged = `${over(r.zero_capital_legit_merged, r.zero_capital_legit_total)} (${pct(r.zero_capital_legit_merged, r.zero_capital_legit_total, key === 'competitive_acceptance_houses' ? 2 : 1)}%)`;
    return `<tr><th scope="row">${esc(label)}<br><span class="small">${esc(note)}</span></th>`
      + `<td class="num">${over(r.slop_leaked, r.slop_total)} (${r.slop_leakage_pct.toFixed(1)}%)</td>`
      + `<td class="num">${merged}${r.zero_capital_legit_merged === 0 ? `<br><strong>${over(lockedOut, r.zero_capital_legit_total)} locked out</strong>` : ''}</td></tr>`;
  }).join('\n');

  const tailoredNote = install.customized
    ? `<p class="measure">Tailored for <code>${esc(install.repo)}</code> with payee <code>${esc(install.payee)}</code>. <a href="/study">Reset to the example</a>.</p>`
    : `<p class="measure">The snippet uses example values: replace <code>${esc(install.repo)}</code> and <code>${esc(install.payee)}</code> with your repository and your Valun handle, or fill in the form below and the page rewrites it for you.</p>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(STUDY_CSP)}">
<meta name="referrer" content="no-referrer">
<title>${esc(SHORT_TITLE)} · ${brand}</title>
<meta name="description" content="${esc(description)}">
<link rel="canonical" href="${esc(p.canonical_url)}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="article">
<meta property="og:site_name" content="${brand}">
<meta property="og:url" content="${esc(p.canonical_url)}">
<meta property="og:title" content="${esc(HEADLINE.replace(/\.$/, ''))}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:image" content="${esc(ogImage)}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(ogAlt)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${esc(HEADLINE.replace(/\.$/, ''))}">
<meta name="twitter:description" content="${esc(description)}">
<meta name="twitter:image" content="${esc(ogImage)}">
<meta name="twitter:image:alt" content="${esc(ogAlt)}">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${isGitBillsHost ? gitBillsNav('/study') : productNav('/study')}</nav></header>
<main id="main" class="bill">
<article aria-labelledby="study-title">
<header>
<p class="eyebrow">${STUDY_PROTOCOL} · Empirical PR-review study · ${s.total_prs} PRs · ${s.distinct_oss_repos} OSS repos · read-only</p>
<h1 id="study-title">${esc(HEADLINE)}</h1>
<p class="lede">We replayed ${s.merged_prs} merged and ${s.maintainer_rejected_prs} maintainer-rejected PRs from ${s.distinct_oss_repos} open-source repos through a two-layer gate, read-only. A diff-only check flagged <strong>${of(l1.merged_flagged, s.merged_prs)}</strong> merged PRs and caught <strong>${of(l1.rejected_caught, s.maintainer_rejected_prs)}</strong> rejected ones (${l1.median_latency_ms} ms median, ${l1.llm_calls} LLM calls). But <strong>${of(s.valid_syntax_rejected_prs, s.maintainer_rejected_prs)}</strong> rejected PRs had valid syntax, so a second layer, standing, decides the <strong>${of(l2.remaining_rejected_paused, s.maintainer_rejected_prs)}</strong> the diff check let through: they pause for a vouch instead of being closed.</p>
</header>

<section class="launch-cta measure" aria-labelledby="scan-head">
<h2 id="scan-head">Scan your own PR queue, live</h2>
<p>Enter a public <code>owner/repo</code>. The PR Gate reads its latest open pull requests through GitHub's API and runs the same two-layer check: no checkout, no login, no LLM calls, nothing posted to the repository.</p>
<form method="get" action="/gate" class="pr-form">
<label for="study-scan">Public GitHub repository (owner/repo)</label>
<input name="scan" placeholder="owner/repo" class="pr-input" id="study-scan" type="text" required maxlength="140" pattern="[A-Za-z0-9_.\\-]{1,39}/[A-Za-z0-9_.\\-]{1,100}" title="owner/repo, for example ${esc(SCAN_EXAMPLE_REPO)}" autocomplete="off" autocapitalize="off" spellcheck="false">
<button type="submit">Scan open PRs</button>
</form>
<p class="pr-samples"><span>Or open a live result:</span> <a href="${esc(exhibitLinks(d.exhibits[0].pr).gate)}">crewAIInc/crewAI#5951 (caught by Layer 1)</a> <a href="${esc(exhibitLinks(d.exhibits[1].pr).gate)}">astral-sh/uv#23505 (paused at Layer 2)</a> <a href="${esc(scanHref)}">Scan ${esc(SCAN_EXAMPLE_REPO)}</a></p>
</section>

<section class="section" aria-labelledby="findings-head">
<p class="eyebrow">Section 1 · Findings</p>
<h2 id="findings-head">The two-layer empirical findings (${s.total_prs} real PRs, ${s.distinct_oss_repos} OSS repos, read-only)</h2>
<div class="measure">
<ul class="badges">
<li class="badge"><span class="label">Merged PRs flagged by Layer 1</span><span class="index-amount">${of(l1.merged_flagged, s.merged_prs)}</span><span class="small">${of(l1.merged_clean, s.merged_prs)} scored clean: no false flags</span></li>
<li class="badge"><span class="label">Rejected PRs caught by Layer 1</span><span class="index-amount">${of(l1.rejected_caught, s.maintainer_rejected_prs)}</span><span class="small">${l1.median_latency_ms} ms median · ${l1.llm_calls} LLM calls</span></li>
<li class="badge"><span class="label">Rejected PRs with valid syntax</span><span class="index-amount">${of(s.valid_syntax_rejected_prs, s.maintainer_rejected_prs)}</span><span class="small">Half of all rejections (${fig.rejected_valid_syntax_pct}%)</span></li>
<li class="badge"><span class="label">Rejected PRs paused by Layer 2</span><span class="index-amount">${of(l2.remaining_rejected_paused, s.maintainer_rejected_prs)}</span><span class="small"><code>${esc(l2.decision)}</code> · none auto-closed</span></li>
</ul>
</div>
<div class="table-wrap"><table class="plain">
<caption>Two-layer results · ${s.total_prs} real pull requests · read-only replay</caption>
<thead><tr><th scope="col">Layer</th><th scope="col">Measure</th><th scope="col" class="num">Result</th></tr></thead>
<tbody>
<tr><th scope="row">Sample</th><td>Pull requests merged by maintainers / rejected by maintainers</td><td class="num">${s.merged_prs} / ${s.maintainer_rejected_prs}</td></tr>
<tr><th scope="row">Sample</th><td>Distinct open-source repositories</td><td class="num">${s.distinct_oss_repos}</td></tr>
<tr><th scope="row">Sample</th><td>Rejected PRs with valid syntax</td><td class="num">${of(s.valid_syntax_rejected_prs, s.maintainer_rejected_prs)}</td></tr>
<tr><th scope="row">Layer 1 · diff only</th><td>Merged PRs flagged (false flags)</td><td class="num">${of(l1.merged_flagged, s.merged_prs)}</td></tr>
<tr><th scope="row">Layer 1 · diff only</th><td>Merged PRs scored clean</td><td class="num">${of(l1.merged_clean, s.merged_prs)}</td></tr>
<tr><th scope="row">Layer 1 · diff only</th><td>Rejected PRs caught (<code>reject_slop</code>)</td><td class="num">${of(l1.rejected_caught, s.maintainer_rejected_prs)}</td></tr>
<tr><th scope="row">Layer 1 · diff only</th><td>Median latency per PR (${esc(l1.runtime)}, <code>${esc(l1.protocol)}</code>)</td><td class="num">${l1.median_latency_ms} ms</td></tr>
<tr><th scope="row">Layer 1 · diff only</th><td>LLM calls</td><td class="num">${l1.llm_calls}</td></tr>
<tr><th scope="row">Layer 2 · standing</th><td>Remaining rejected PRs paused (<code>${esc(l2.decision)}</code>)</td><td class="num">${of(l2.remaining_rejected_paused, s.maintainer_rejected_prs)}</td></tr>
<tr><th scope="row">Layer 2 · standing</th><td>PRs auto-closed (advisory mode)</td><td class="num">0</td></tr>
</tbody>
</table></div>
<div class="note">
<span class="label">Plain-English honesty box</span>
<p><strong>Why Layer 1 stops at ${of(l1.rejected_caught, s.maintainer_rejected_prs)}.</strong> Layer 1 reads only the diff: changed paths, added lines, and known AI-tool artifacts such as a committed root CLAUDE md instruction file. It decided each PR in a ${l1.median_latency_ms} ms median on ${esc(l1.runtime)} with ${l1.llm_calls} LLM calls, and it flagged ${of(l1.merged_flagged, s.merged_prs)} merged PRs. That precision has a price: ${of(s.valid_syntax_rejected_prs, s.maintainer_rejected_prs)} rejected PRs had valid syntax, so a rule strict enough to reject them from the diff alone would start rejecting good PRs too.</p>
<p><strong>Why Layer 2 pauses instead of closing.</strong> The ${of(l2.remaining_rejected_paused, s.maintainer_rejected_prs)} rejected PRs that Layer 1 let through are decided by standing, not by guessing: ${esc(listWords(fastTracks, 'or'))} fast-tracks a PR with no bond, and anything else gets <code>${esc(l2.decision)}</code>. ${esc(l2.advisory_note)} One vouch moves a good newcomer on.</p>
</div>
</section>

<section class="section" aria-labelledby="exhibits-head">
<p class="eyebrow">Section 2 · Exhibits and parity</p>
<h2 id="exhibits-head">Verifiable exhibits and ${over(det.matching_cases, det.total_cases)} cross-language parity</h2>
<p class="measure">One PR from each layer. Each live link re-runs today's gate on the public PR, so you can compare its decision with the study's; every live result also prints its <code>${esc(det.digest_field)}</code>.</p>
<ol class="index-list" aria-label="Exhibits">
${exhibitItems}
</ol>
<h3>${over(det.matching_cases, det.total_cases)}: the same digest in three runtimes</h3>
<p class="measure">All ${det.total_cases} cases (the ${det.real_prs} real PRs plus a ${det.synthetic_corpus}-case synthetic corpus) produced the same <code>${esc(det.digest_field)}</code> in ${esc(listWords(det.runtimes, 'and'))}: <strong>${over(det.matching_cases, det.total_cases)}</strong> matching. A gate decision can be re-derived with either client and checked against the server's.</p>
<div class="table-wrap"><table class="plain">
<caption>Determinism check</caption>
<tbody>
<tr><th scope="row">Cases</th><td>${det.total_cases} (${det.real_prs} real PRs + ${det.synthetic_corpus} synthetic corpus cases)</td></tr>
<tr><th scope="row">Runtimes</th><td>${det.runtimes.map(esc).join(' · ')}</td></tr>
<tr><th scope="row">Digest field</th><td><code>${esc(det.digest_field)}</code></td></tr>
<tr><th scope="row">Matching</th><td>${over(det.matching_cases, det.total_cases)}</td></tr>
</tbody>
</table></div>
</section>

<section class="section" aria-labelledby="sim-head">
<p class="eyebrow">Section 3 · Model</p>
<h2 id="sim-head">Why upfront cash bonds fail, and how /valun vouch and acceptance houses solve it</h2>
<p><span class="tag example">SIMULATED MODEL · SEED ${sim.seed} (${commas(sim.total_synthetic_prs)} SYNTHETIC PRs — SEPARATE FROM ${s.total_prs}-PR LIVE STUDY)</span></p>
<p class="measure">The ${s.total_prs}-PR study measures today's gate. What happens at scale when every newcomer must post a cash bond, or when reviewers vouch and are scored for it, is a modelling question, so we answered it separately: ${commas(sim.total_synthetic_prs)} synthetic PRs, of which ${commas(cash.slop_total)} are slop and ${commas(cash.zero_capital_legit_total)} are legitimate PRs from zero-capital authors (no money to post a bond), seed ${sim.seed}. These are model outputs, not observations. The model is calibrated to the live study: its diff-only regime lets ${sim.static_layer1_only.slop_leakage_pct.toFixed(1)}% of slop through, the same share as the ${of(l2.remaining_rejected_paused, s.maintainer_rejected_prs)} rejected PRs Layer 1 let through, so that row restates the study rather than confirming it.</p>
<div class="table-wrap"><table class="plain">
<caption>Simulated intake regimes · seed ${sim.seed} · ${commas(sim.total_synthetic_prs)} synthetic PRs</caption>
<thead><tr><th scope="col">Regime</th><th scope="col" class="num">Slop reaching maintainers</th><th scope="col" class="num">Zero-capital legitimate PRs merged</th></tr></thead>
<tbody>
${regimeRows}
</tbody>
</table></div>
<div class="note">
<span class="label">What the model shows</span>
<p><strong>Cash bonds fail the other way.</strong> Requiring an upfront bond stopped all slop (${over(cash.slop_leaked, cash.slop_total)}) and locked out <strong>${over(cash.zero_capital_legit_total - cash.zero_capital_legit_merged, cash.zero_capital_legit_total)}</strong> zero-capital newcomers: every legitimate PR from an author who could not post money.</p>
<p><strong>Vouching keeps both.</strong> A collaborator's <code>/valun vouch</code> fast-tracks a clean newcomer without a bond. Acceptance houses do the same at scale and are scored on every outcome: in the model they cut slop reaching maintainers by <strong>${fig.houses_slop_reduction_vs_unfiltered_pct}%</strong> against an unfiltered queue (${over(houses.slop_leaked, houses.slop_total)}) while still merging <strong>${fig.houses_zero_capital_merged_pct}%</strong> (${over(houses.zero_capital_legit_merged, houses.zero_capital_legit_total)}) of zero-capital legitimate PRs. The <strong>${houses.breaker_threshold_pct}%</strong> fault circuit breaker is live in the gate: after ${BREAKER_MIN_JUDGED} or more judged outcomes, a house whose vouched PRs fault more than ${houses.breaker_threshold_pct}% of the time is suspended. In the model, the rubber-stamp house tripped it and was halted in epoch ${houses.rubber_stamp_halted_epoch}.</p>
</div>
<p class="cta"><a class="btn primary" href="/houses">Acceptance House Observatory</a> <a class="btn" href="/circulate">Vouch and circulate</a></p>
</section>

<section class="section" aria-labelledby="install-head">
<p class="eyebrow">Section 4 · Install</p>
<h2 id="install-head">15-second maintainer install (zero checkout · zero API key · zero secrets)</h2>
<p class="measure">One workflow file, pinned to <code>fitzss/valun-open</code> <code>v${esc(p.client_version)}</code> by its full commit SHA, so a moved tag never changes the code that runs. It runs on <code>pull_request_target</code>, reads each PR's diff through GitHub's API, and never checks out or runs the PR's code. No API key and no secrets: it uses only the workflow's built-in GitHub permissions (<code>contents: read</code>, <code>pull-requests: write</code>). It starts in advisory mode: Layer 1 slop fails the check, each PR keeps one scorecard comment, nothing is auto-closed, and a collaborator's <code>/valun vouch</code> comment fast-tracks a clean newcomer.</p>
<ol class="list">
<li>Save the workflow below as <code>${esc(install.workflow_path)}</code>.</li>
<li>Commit it to your default branch. <code>pull_request_target</code> workflows run from there, so a fork cannot change the gate it is checked by.</li>
<li>Open or update a pull request: the gate keeps one scorecard comment on it, and the job's outputs carry the decision and its <code>gate-sha256</code>.</li>
</ol>
<pre class="bill-cmd" aria-label="${esc(install.workflow_path)}"><code>${esc(install.workflow_yaml)}</code></pre>
<h3>Or let the CLI write a standalone version to the same path</h3>
<pre class="bill-cmd"><code>${esc(install.init_command)}</code></pre>
${tailoredNote}
<form method="get" action="/study" class="pr-form measure">
<label for="study-repo">Your repository (owner/repo)</label>
<input class="pr-input" id="study-repo" name="repo" type="text" maxlength="140" pattern="[A-Za-z0-9_.\\-]{1,39}/[A-Za-z0-9_.\\-]{1,100}" placeholder="owner/repo" value="${install.customized ? esc(install.repo) : ''}" autocomplete="off" autocapitalize="off" spellcheck="false">
<label for="study-payee">Your Valun handle (the workflow's payee)</label>
<input class="pr-input" id="study-payee" name="payee" type="text" maxlength="24" pattern="vp_[0-9a-f]{12}|[a-z][a-z0-9_\\-]{2,23}" placeholder="your-handle" value="${install.customized ? esc(install.payee) : ''}" autocomplete="off" autocapitalize="off" spellcheck="false">
<button type="submit">Tailor the workflow</button>
</form>
<p class="cta"><a class="btn primary" href="/gate">Open the PR Gate</a> <a class="btn" href="/houses">Acceptance House Observatory</a> <a class="btn" href="/tab">Agent Tabs</a> <a class="btn" href="/study?format=json">This study as JSON</a></p>
</section>

<section class="section" aria-labelledby="honesty-head">
<p class="eyebrow">Evidence honesty</p>
<h2 id="honesty-head">What this evidence is, and what it is not</h2>
<div class="table-wrap"><table class="plain">
<caption>Scope and limits</caption>
<tbody>
<tr><th scope="row">Study scope</th><td>Read-only: the study only read public data of ${s.total_prs} pull requests (${s.merged_prs} merged, ${s.maintainer_rejected_prs} rejected by maintainers) in ${s.distinct_oss_repos} OSS repos and wrote nothing to any of them.</td></tr>
<tr><th scope="row">Gate mode</th><td>Advisory: <code>${esc(l2.decision)}</code> pauses a PR for a vouch; nothing is auto-closed.</td></tr>
<tr><th scope="row">Record value</th><td>Advisory scorecards, standing and credit claims are worth ${hon.usd_value} USD. Nothing here is money.</td></tr>
<tr><th scope="row">Outside adoption</th><td><code>first_light=${hon.first_light}</code> at the time of this study: no independent outside party had yet accepted a credit claim second-hand.</td></tr>
<tr><th scope="row">PR code executed</th><td>${hon.executes_untrusted_pr_code ? 'Some' : 'None'}. The gate is ${hon.fork_safe ? 'fork-safe' : 'not fork-safe'}: it reads diffs and metadata and never checks out or runs untrusted PR code.</td></tr>
<tr><th scope="row">Model vs. study</th><td>The ${commas(sim.total_synthetic_prs)}-PR comparison (seed ${sim.seed}) is a simulation, kept separate from the ${s.total_prs}-PR study and never counted in it.</td></tr>
</tbody>
</table></div>
</section>
</article>
</main>
<footer class="foot"><p>${STUDY_PROTOCOL} · Layer 1: ${esc(l1.protocol)} · digest: ${esc(det.digest_field)} · <a href="/study?format=json">Data as JSON</a> · <a href="/gate">PR Gate</a> · <a href="/houses">Acceptance House Observatory</a></p></footer>
</body>
</html>`;
}

// GET /study and GET /gitbills/study. The query's format=html|json, when given, decides; else the format option. An
// invalid query, format or origin throws PilotError invalid_query (400), as lib/http.mjs answers any PilotError.
// actionSha overrides the SHA the install workflow pins (tests); left out, it is the release's (buildGatePayload).
export function createStudyResponse(query, {origin = 'https://gitbills.com', isGitBillsHost = true, format = 'html', client = 'valun==0.9.17', actionSha} = {}) {
  const q = parseStudyQuery(query);
  const fmt = q.format ?? format;
  if (!FORMATS.has(fmt)) invalidQuery();
  const cleanOrigin = publicOrigin(origin);
  const gitBills = isGitBillsHost === true;
  const version = studyClientVersion(client);
  const gate = buildGatePayload({
    query: {...(q.repo ? {repo: q.repo} : {}), ...(q.payee ? {payee: q.payee} : {})},
    client: `valun==${version}`,
    origin: cleanOrigin,
    isGitBillsHost: gitBills,
    actionSha,
  });
  const payload = {
    protocol: STUDY_PROTOCOL,
    origin: cleanOrigin,
    canonical_url: `${cleanOrigin}/study`,
    json_url: `${cleanOrigin}/study?format=json`,
    client_version: version,
    study: EMPIRICAL_STUDY_DATA,
    derived: derivedFigures(),
    install: {
      customized: Boolean(q.repo || q.payee),
      repo: gate.repo,
      payee: gate.payee,
      workflow_path: WORKFLOW_PATH,
      // W74-RT-05: what the workflow's `uses:` names: the Action pinned to its release commit by full SHA.
      action_ref: gate.action_ref,
      workflow_yaml: gate.workflow_yaml,
      init_command: gate.init_command,
    },
    links: {
      gate: `${cleanOrigin}/gate`,
      scan_example: `${cleanOrigin}/gate?scan=${encodeURIComponent(SCAN_EXAMPLE_REPO)}`,
      exhibits: EMPIRICAL_STUDY_DATA.exhibits.map(ex => `${cleanOrigin}${exhibitLinks(ex.pr).gate}`),
      houses: `${cleanOrigin}/houses`,
      circulate: `${cleanOrigin}/circulate`,
      tab: `${cleanOrigin}/tab`,
    },
  };
  if (fmt === 'json') return {status: 200, headers: STUDY_JSON_HEADERS, body: safeJson(payload), payload};
  return {status: 200, headers: STUDY_HEADERS, body: keepCodeWhole(renderStudyPage(payload, {isGitBillsHost: gitBills})), payload};
}
