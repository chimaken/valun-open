// Wave 73 (Track D), extended in Waves 75 and 76: the empirical PR-gate study and maintainer funnel
// (lib/pilot/gitbills-study.mjs, served at GET /study and GET /gitbills/study). This file holds the page's contract (CSP,
// forms, nav, install, queries, JSON) and the first edition's 60-PR figures, which later editions keep as their
// calibration cohort; test/wave75-study-352pr.unit.test.mjs holds Cohorts 1 and 2 (the second edition), and
// test/wave76-study-blind-holdout.unit.test.mjs the third edition's blind holdout (Cohort 3). Pure: no server, no
// network, no record.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {PilotError} from '../lib/pilot/core.mjs';
import {productNav, gitBillsNav} from '../lib/pilot/product-nav.mjs';
import {buildGatePayload} from '../lib/pilot/gitbills-gate.mjs';
import {ACTION_COMMIT_SHA} from '../lib/a2a.mjs';
import {keepCodeWhole} from '../lib/code-words.mjs';
import {CIRCUIT_BREAKER_POLICY} from '../lib/pilot/endorse.mjs';
import {
  STUDY_PROTOCOL, STUDY_CSP, STUDY_HEADERS, STUDY_JSON_HEADERS, EMPIRICAL_STUDY_DATA, createStudyResponse,
} from '../lib/pilot/gitbills-study.mjs';

const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
const HOSTS = Object.freeze([
  {name: 'gitbills.com', opts: {origin: 'https://gitbills.com', isGitBillsHost: true}, brand: 'GitBills', og: 'https://gitbills.com/og/gitbills.png',
    nav: `<nav aria-label="Main">${gitBillsNav('/study')}</nav>`},
  {name: 'valun.tech', opts: {origin: 'https://valun.tech', isGitBillsHost: false}, brand: 'Valun', og: 'https://valun.tech/og.png',
    nav: `<nav aria-label="Main">${productNav('/study')}</nav>`},
]);
// W74-RT-09: valun.tech's product nav names Valun's own Zcash page; everything else on either host is held to the words.
const checkedText = (body, h) => (h.opts.isGitBillsHost ? body : body.replace(h.nav, ''));
const LINE_SEP = String.fromCharCode(0x2028), PARA_SEP = String.fromCharCode(0x2029);
const HEADLINE = '452 Real Pull-Request Evaluations, 88 Open-Source Repos: 91% of Rejected PRs Passed a Diff-Only Check, and 50 of 50 in a Blind Holdout.';
// The page's words as a reader sees them: the head dropped, inline tags (and keepCodeWhole's spans and <wbr>) dropped
// in place, other tags as a space, entities decoded, whitespace collapsed.
const words = html => html.replace(/<head>[\s\S]*?<\/head>/, ' ').replace(/<\/?(?:code|a|b|strong|em|span|wbr)\b[^>]*>/g, '')
  .replace(/<[^>]+>/g, ' ')
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&')
  .replace(/\s+/g, ' ');
const attr = s => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const refused = (fn, label) => assert.throws(fn, err => err instanceof PilotError && err.code === 'invalid_query' && err.status === 400, label);

test('EMPIRICAL_STUDY_DATA keeps the first edition\'s verified figures, frozen all the way down and consistent', () => {
  // The second edition adds fields after these (test/wave75-study-352pr.unit.test.mjs); the first edition's keep their
  // place, their values and their meaning, so a reader of its JSON reads the same figures.
  assert.deepEqual(Object.keys(EMPIRICAL_STUDY_DATA).slice(0, 7),
    ['sample', 'layer1_diff_only', 'layer2_standing', 'determinism', 'exhibits', 'simulation_comparison', 'honesty']);
  const {sample, layer1_diff_only, layer2_standing, determinism, exhibits, simulation_comparison, honesty} = EMPIRICAL_STUDY_DATA;
  const firstEdition = {sample, layer1_diff_only, layer2_standing, determinism,
    exhibits: exhibits.slice(0, 2).map(ex => ({pr: ex.pr, layer: ex.layer, outcome: ex.outcome, summary: ex.summary})), simulation_comparison, honesty};
  assert.deepEqual(firstEdition, {
    sample: {total_prs: 60, merged_prs: 30, maintainer_rejected_prs: 30, distinct_oss_repos: 20, mode: 'read_only', valid_syntax_rejected_prs: 15},
    layer1_diff_only: {llm_calls: 0, merged_flagged: 0, merged_clean: 30, rejected_caught: 7, median_latency_ms: 0.41, runtime: 'Node.js', protocol: 'valun-slop-gate/2'},
    layer2_standing: {remaining_rejected_paused: 23, decision: 'needs_endorsement_or_bond',
      zero_bond_fast_tracks: ['repo_collaborator', 'prior_clean_merged_pr', 'sha_pinned_valun_vouch'],
      advisory_note: 'Good first-time PRs without prior standing also pause in advisory mode; nothing is auto-closed.'},
    determinism: {matching_cases: 160, total_cases: 160, real_prs: 60, synthetic_corpus: 100, runtimes: ['server JS', 'npm @fitzdoud/valun', 'PyPI valun'], digest_field: 'gate_sha256'},
    exhibits: [
      {pr: 'crewAIInc/crewAI#5951', layer: 'Layer 1 (Diff)', outcome: 'reject_slop',
        summary: 'Added a root CLAUDE md instruction file; caught deterministically in <1ms with zero LLM calls.'},
      {pr: 'astral-sh/uv#23505', layer: 'Layer 2 (Standing)', outcome: 'needs_endorsement_or_bond',
        summary: 'Clean diff syntax with no prior collaborator standing or SHA-pinned vouch; paused cleanly in advisory mode.'},
    ],
    simulation_comparison: {
      simulated: true, seed: 2026120469, total_synthetic_prs: 2000, separate_from_live_study: true,
      unfiltered: {slop_leaked: 1000, slop_total: 1000, slop_leakage_pct: 100.0, zero_capital_legit_merged: 471, zero_capital_legit_total: 471},
      static_layer1_only: {slop_leaked: 767, slop_total: 1000, slop_leakage_pct: 76.7, zero_capital_legit_merged: 471, zero_capital_legit_total: 471},
      upfront_cash_bond_only: {slop_leaked: 0, slop_total: 1000, slop_leakage_pct: 0.0, zero_capital_legit_merged: 0, zero_capital_legit_total: 471},
      competitive_acceptance_houses: {slop_leaked: 27, slop_total: 1000, slop_leakage_pct: 2.7, zero_capital_legit_merged: 456, zero_capital_legit_total: 471,
        breaker_threshold_pct: 22.0, rubber_stamp_halted_epoch: 1},
    },
    honesty: {usd_value: 0, first_light: 0, executes_untrusted_pr_code: false, fork_safe: true},
  });
  const deepFrozen = o => Object.isFrozen(o) && Object.values(o).every(v => v === null || typeof v !== 'object' || deepFrozen(v));
  assert.ok(deepFrozen(EMPIRICAL_STUDY_DATA));
  assert.throws(() => { EMPIRICAL_STUDY_DATA.sample.total_prs = 61; }, TypeError);
  assert.throws(() => { EMPIRICAL_STUDY_DATA.exhibits.push({}); }, TypeError);

  const {sample: s, layer1_diff_only: l1, layer2_standing: l2, determinism: det, simulation_comparison: sim} = EMPIRICAL_STUDY_DATA;
  assert.equal(s.merged_prs + s.maintainer_rejected_prs, s.total_prs);
  assert.equal(l1.merged_flagged + l1.merged_clean, s.merged_prs);
  assert.equal(l1.rejected_caught + l2.remaining_rejected_paused, s.maintainer_rejected_prs);
  assert.equal(s.valid_syntax_rejected_prs * 2, s.maintainer_rejected_prs, 'the headline says half');
  assert.equal(det.real_prs + det.synthetic_corpus, det.total_cases);
  assert.equal(det.real_prs, s.total_prs);
  for (const key of ['unfiltered', 'static_layer1_only', 'upfront_cash_bond_only', 'competitive_acceptance_houses']) {
    const r = sim[key];
    assert.equal(Number((r.slop_leaked / r.slop_total * 100).toFixed(1)), r.slop_leakage_pct, key);
    assert.ok(r.zero_capital_legit_merged <= r.zero_capital_legit_total, key);
  }
});

test('HTML on gitbills.com and valun.tech: strict CSP, no script, no inline style, no handlers, canonical, per-host card', () => {
  assert.equal(STUDY_PROTOCOL, 'gitbills-study/1');
  assert.equal(STUDY_CSP, "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  assert.match(STUDY_CSP, /script-src 'none'/);
  assert.ok(Object.isFrozen(STUDY_HEADERS) && Object.isFrozen(STUDY_JSON_HEADERS));
  for (const h of HOSTS) {
    const r = createStudyResponse('', h.opts);
    assert.equal(r.status, 200, h.name);
    assert.equal(r.headers, STUDY_HEADERS);
    assert.equal(r.headers['Content-Type'], 'text/html; charset=utf-8');
    assert.equal(r.headers['Content-Security-Policy'], STUDY_CSP);
    assert.equal(r.headers['X-Content-Type-Options'], 'nosniff');
    assert.equal(r.headers['Referrer-Policy'], 'no-referrer');
    const html = r.body;
    assert.ok(html.startsWith('<!doctype html>\n<html lang="en">'), h.name);
    assert.match(html, /<meta name="color-scheme" content="dark">/);
    assert.doesNotMatch(html, /<script\b/i, 'no script, inline or external');
    assert.doesNotMatch(html, /<style\b/i, 'no inline style element');
    assert.doesNotMatch(html, /<[^>]*\sstyle\s*=/i, 'no style attribute');
    assert.doesNotMatch(html, /<[^>]*\son[a-z]+\s*=/i, 'no on* handler attribute');
    assert.doesNotMatch(html, /javascript:/i);
    assert.doesNotMatch(html, /<(?:img|iframe|object|embed|video|audio|source|base)\b/i);
    assert.deepEqual([...html.matchAll(/<link rel="stylesheet" href="([^"]+)">/g)].map(m => m[1]), ['/site.css', '/bill.css']);
    const metaCsp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html);
    assert.equal(attr(metaCsp?.[1] ?? ''), STUDY_CSP);

    assert.ok(html.includes(`<link rel="canonical" href="${h.opts.origin}/study">`), h.name);
    assert.ok(html.includes(`<meta property="og:url" content="${h.opts.origin}/study">`), h.name);
    assert.ok(html.includes(`<meta property="og:image" content="${h.og}">`), h.name);
    assert.ok(html.includes(`<meta name="twitter:image" content="${h.og}">`), h.name);
    assert.ok(html.includes('<meta name="twitter:card" content="summary_large_image">'));
    assert.ok(html.includes(`<meta property="og:title" content="${HEADLINE.slice(0, -1)}">`));
    if (h.opts.isGitBillsHost) assert.doesNotMatch(html, /\/og\.png/);
    else assert.doesNotMatch(html, /gitbills-gate-og\.png/);
    assert.ok(html.includes(`<a class="brand" href="/">${h.brand}</a>`), h.name);
    // W74-RT-09: GitBills' own nav on gitbills.com, Valun's product nav on valun.tech.
    assert.ok(html.includes(h.nav), `${h.name}: its own main nav`);
    if (h.opts.isGitBillsHost) {
      const nav = /<nav aria-label="Main">([\s\S]*?)<\/nav>/.exec(html)?.[1] ?? '';
      assert.doesNotMatch(nav, /zcash|href="\/(?:tab|coop|houses|circulate|tasks|bond|network|start)"/i, 'no Valun page in the GitBills nav');
    }

    const forms = [...html.matchAll(/<form\b[^>]*>/g)].map(m => m[0]);
    if (h.opts.isGitBillsHost) {
      assert.deepEqual(forms, ['<form method="get" action="/triage" class="pr-form">'], 'gitbills.com routes scanner to /triage with no Valun payee form');
    } else {
      assert.deepEqual(forms, ['<form method="get" action="/gate" class="pr-form">', '<form method="get" action="/study" class="pr-form measure">'],
        'every form is a same-origin GET');
    }

    // Built for a phone: inline code never splits a handle or a flag at a line's end (the page is a fixed point of
    // lib/code-words.mjs keepCodeWhole); no table is wider than three columns; the exhibits stack as list entries.
    assert.equal(keepCodeWhole(html), html);
    const expectedCodeWords = h.opts.isGitBillsHost
      ? ['astral-sh/uv#23505', 'pull-requests:', 'gitbills-slop-gate/2']
      : ['valun-auditor', 'astral-sh/uv#23505', 'pull-requests:', 'valun-slop-gate/2'];
    for (const c of expectedCodeWords) assert.ok(html.includes(`<span class="nw">${c}</span>`), c);
    const tables = [...html.matchAll(/<table\b[\s\S]*?<\/table>/g)].map(m => m[0]);
    assert.equal(tables.length, h.opts.isGitBillsHost ? 10 : 11, 'gitbills.com omits the Valun cash-bond/houses simulation table');
    for (const t of tables) {
      for (const row of t.matchAll(/<tr>([\s\S]*?)<\/tr>/g)) assert.ok([...row[1].matchAll(/<t[hd]\b/g)].length <= 3, row[1].slice(0, 80));
    }
    assert.equal([...html.matchAll(/<li class="index-item">/g)].length, EMPIRICAL_STUDY_DATA.exhibits.length);
    // A <pre> never sits inside a list item, where site.css's inline-code box (li code) would frame each of its lines.
    assert.doesNotMatch(html, /<li\b[^>]*>(?:(?!<\/li>)[\s\S])*<pre\b/);
    assert.equal([...html.matchAll(/<pre class="bill-cmd"/g)].length, 2, 'the workflow and the CLI command');
  }
  assert.equal(createStudyResponse().payload.canonical_url, 'https://gitbills.com/study', 'defaults: gitbills.com');
  assert.match(createStudyResponse().body, /<a class="brand" href="\/">GitBills<\/a>/);
});

test('the queue scanner sits above the fold; exhibits and next steps link live', () => {
  for (const h of HOSTS.filter(x => !x.opts.isGitBillsHost)) {
    const html = createStudyResponse('', h.opts).body;
    assert.ok(html.includes(`<h1 id="study-title">${HEADLINE}</h1>`), h.name);
    const scanAction = h.opts.isGitBillsHost ? 'action="/triage"' : 'action="/gate"';
    const scanAt = html.indexOf(scanAction);
    assert.ok(scanAt > html.indexOf('<h1') && scanAt < html.indexOf('id="findings-head"'), 'the scanner comes right after the headline');
    if (h.opts.isGitBillsHost) {
      for (const href of ['/crewAIInc/crewAI/pull/5951', '/astral-sh/uv/pull/23505', '/fitzss/gitbills',
        'https://github.com/crewAIInc/crewAI/pull/5951', 'https://github.com/astral-sh/uv/pull/23505',
        '/vitejs/vite/pull/24292', 'https://github.com/vitejs/vite/pull/24292',
        '/modelcontextprotocol/servers/pull/5795', 'https://github.com/modelcontextprotocol/servers/pull/5795',
        '/triage', '/study?format=json']) assert.ok(html.includes(`href="${href}"`), `${h.name}: ${href}`);
      for (const href of ['/houses', '/circulate', '/tab', '/gate']) assert.ok(!html.includes(`href="${href}"`), `${h.name}: omits ${href}`);
      for (const href of ['/report', '/contributors', '/app', '/triage']) assert.ok(html.includes(`href="${href}"`), `${h.name}: ${href}`);
    } else {
      const form = /<form method="get" action="\/gate" class="pr-form">([\s\S]*?)<\/form>/.exec(html)?.[1] ?? '';
      assert.match(form, /<input name="scan" placeholder="owner\/repo" [^>]*\brequired\b/);
      for (const href of ['/gate?pr=crewAIInc%2FcrewAI%235951', '/gate?pr=astral-sh%2Fuv%2323505', '/gate?scan=fitzss%2Fvalun-open',
        'https://github.com/crewAIInc/crewAI/pull/5951', 'https://github.com/astral-sh/uv/pull/23505',
        '/gate?pr=vitejs%2Fvite%2324292', 'https://github.com/vitejs/vite/pull/24292',
        '/gate?pr=modelcontextprotocol%2Fservers%235795', 'https://github.com/modelcontextprotocol/servers/pull/5795',
        '/gate', '/study?format=json']) assert.ok(html.includes(`href="${href}"`), `${h.name}: ${href}`);
      for (const href of ['/houses', '/circulate', '/tab']) assert.ok(html.includes(`href="${href}"`), `${h.name}: ${href}`);
      const samples = /<p class="pr-samples">([\s\S]*?)<\/p>/.exec(html)?.[1] ?? '';
      assert.deepEqual([...samples.matchAll(/<a href="([^"]+)">([^<]+)<\/a>/g)].map(m => [m[1], m[2]]), [
        ['/gate?pr=crewAIInc%2FcrewAI%235951', 'crewAIInc/crewAI#5951 (caught by Layer 1)'],
        ['/gate?pr=astral-sh%2Fuv%2323505', 'astral-sh/uv#23505 (clean diff, decided by standing)'],
        ['/gate?pr=vitejs%2Fvite%2324292', 'vitejs/vite#24292 (a false flag, fixed in v0.9.17)'],
        ['/gate?scan=fitzss%2Fvalun-open', 'Scan fitzss/valun-open'],
      ]);
      const patterns = [...html.matchAll(/ pattern="([^"]+)"/g)].map(m => new RegExp(`^(?:${attr(m[1])})$`, 'v'));
      assert.equal(patterns.length, 3);
      for (const re of [patterns[0], patterns[1]]) {
        for (const repo of ['fitzss/valun-open', 'astral-sh/uv', 'a.b/c_d-e', 'fitzss', 'fitzss/valun open', 'https://github.com/a/b',
          'a/b/c', `${'a'.repeat(40)}/b`, 'owner/repo#1']) assert.equal(re.test(repo), serverAccepts({repo}), repo);
      }
      for (const payee of ['alice-dev', 'vp_0123456789ab', 'vp_xyz', 'Alice', 'ab', '9lives', 'alice!', `a${'b'.repeat(23)}`, `a${'b'.repeat(24)}`]) {
        assert.equal(patterns[2].test(payee), serverAccepts({payee}), payee);
      }
    }
  }
});

function serverAccepts(query) {
  try { createStudyResponse(query); return true; } catch (err) { if (err instanceof PilotError) return false; throw err; }
}

test('the page states every exact figure: the first edition\'s 60 PRs (15, 0, 7 and 23 of 30, 0.41 ms, 160/160) as the calibration cohort, the headline figures, the model, first_light', () => {
  for (const h of HOSTS.filter(x => !x.opts.isGitBillsHost)) {
    const html = createStudyResponse('', h.opts).body;
    const text = words(html);
    for (const s of [
      // The first edition, kept as the calibration cohort.
      'The first edition of this study used 60 PRs from 20 repos', 'Calibration · 60 PRs, 20 repos', '15 of 30', '0 of 30', '7 of 30', '23 of 30',
      '0.41 ms', '160/160', '60 real PRs + 100 synthetic corpus cases', 'server JS', 'npm @fitzdoud/valun', 'PyPI valun',
      // The headline figures (the cohorts' own figures: test/wave75-study-352pr.unit.test.mjs for Cohorts 1 and 2,
      // test/wave76-study-blind-holdout.unit.test.mjs for Cohort 3).
      '452 PR evaluations · 449 distinct PRs · 88 OSS repos · read-only', '91 of 100', '0 of 156', '96 of 96', '0 of 93', '200/200', '0.35 ms',
      '0 of 50', '50 of 50', '100/100',
      '0 LLM calls', 'gate_sha256', 'valun-slop-gate/2', 'valun-gate/1',
      'reject_slop', 'needs_endorsement_or_bond', 'crewAIInc/crewAI#5951', 'astral-sh/uv#23505', 'vitejs/vite#24292', 'modelcontextprotocol/servers#5795',
      // The model, apart from the study.
      '1,000/1,000 (100.0%)', '767/1,000 (76.7%)', '0/1,000 (0.0%)', '27/1,000 (2.7%)', '471/471 (100.0%)', '0/471 (0.0%)', '471/471 locked out',
      '456/471 (96.82%)', '96.82%', '97.3%', '22%', 'after 25 or more judged outcomes', 'halted in epoch 1',
      'SEED 2026120469', '2,000 synthetic PRs · separate from the 452-evaluation study · never counted in it', 'These are model outputs, not observations.',
      'first_light=0', 'worth 0 USD', 'Read-only', 'fork-safe', 'never checks out or runs untrusted PR code',
      'zero checkout · zero API key · zero secrets', '.github/workflows/valun-gate.yml']) assert.ok(text.includes(s), `${h.name}: ${s}`);
    assert.ok(text.includes(EMPIRICAL_STUDY_DATA.layer2_standing.advisory_note));
    // "The 22% fault circuit breaker is live in the gate: after 25 or more judged outcomes ...": held to the live policy.
    const breaker = EMPIRICAL_STUDY_DATA.simulation_comparison.competitive_acceptance_houses.breaker_threshold_pct;
    assert.equal(CIRCUIT_BREAKER_POLICY.max_realized_default_bps, breaker * 100, 'the live breaker is the model\'s 22%');
    assert.ok(text.includes(`The ${breaker}% fault circuit breaker is live in the gate: after ${CIRCUIT_BREAKER_POLICY.min_resolved_for_breaker} or more judged outcomes`));
    for (const ex of EMPIRICAL_STUDY_DATA.exhibits) assert.ok(text.includes(ex.summary), ex.pr);
    assert.ok(html.includes('<span class="tag example">SIMULATED MODEL · SEED 2026120469 · NOT LIVE ACTIVITY</span>'));
    // The simulation is never reported as the study: the badge comes before the model's table, in its own section.
    const sim = html.indexOf('id="sim-head"');
    assert.ok(sim > html.indexOf('id="exhibits-head"') && html.indexOf('SIMULATED MODEL') > sim && html.indexOf('471/471') > sim);
  }
});

test('the install pins the client release, publishes /gate\'s own workflow on valun.tech and standalone gitbills on gitbills.com, and ?repo=&payee= tailor it', () => {
  const r = createStudyResponse('', {client: 'valun==0.9.32', isGitBillsHost: false, origin: 'https://valun.tech'});
  const gate = buildGatePayload({query: {}, client: 'valun==0.9.32'});
  assert.equal(r.payload.client_version, '0.9.32');
  assert.equal(r.payload.install.workflow_yaml, gate.workflow_yaml, 'the same YAML /gate publishes');
  assert.equal(r.payload.install.init_command, gate.init_command);
  assert.equal(r.payload.install.workflow_path, '.github/workflows/valun-gate.yml');
  // W74-RT-05: the Action pinned to its release commit by full SHA, the version in a comment.
  assert.equal(r.payload.install.action_ref, `fitzss/valun-open@${ACTION_COMMIT_SHA}`);
  assert.equal(r.payload.install.customized, false);
  const text = words(r.body);
  assert.ok(text.includes(`uses: fitzss/valun-open@${ACTION_COMMIT_SHA} # v0.9.32`));
  assert.ok(text.includes('pinned to fitzss/valun-open v0.9.32 by its full commit SHA'));
  assert.ok(text.includes("policy-mode: 'advisory'"));
  // W74-RT-03: no placeholder --repo; the CLI reads the repository's own git origin.
  assert.ok(text.includes('npx --yes @fitzdoud/valun@0.9.32 gate init --maintainer valun-auditor --write'));
  assert.ok(!text.includes('gate init --repo example-org/example-repo'));
  assert.ok(text.includes('The snippet uses example values'));

  const v = createStudyResponse('', {client: 'valun==1.2.3', isGitBillsHost: false, origin: 'https://valun.tech'});
  assert.ok(v.body.includes(`fitzss/valun-open@${ACTION_COMMIT_SHA} # v1.2.3`) && v.body.includes('@fitzdoud/valun@1.2.3'));
  for (const client of ['valun==0.9', 'valun==01.2.3', 'valun==0.9.32\n', 'pip install valun', 'valun==0.9.32"><b>x</b>', '', null, 42]) {
    const f = createStudyResponse('', {client, isGitBillsHost: false, origin: 'https://valun.tech'});
    assert.equal(f.payload.client_version, '0.9.32', String(client));
    assert.ok(f.body.includes(`fitzss/valun-open@${ACTION_COMMIT_SHA} # v0.9.32`), String(client));
    assert.doesNotMatch(f.body, /<b>/);
  }

  for (const h of HOSTS.filter(x => !x.opts.isGitBillsHost)) {
    const t = createStudyResponse('repo=acme/widgets&payee=alice-dev', h.opts);
    assert.equal(t.payload.install.customized, true);
    assert.equal(t.payload.install.repo, 'acme/widgets');
    assert.equal(t.payload.install.payee, 'alice-dev');
    assert.equal(t.payload.install.workflow_yaml, buildGatePayload({query: {repo: 'acme/widgets', payee: 'alice-dev'}, client: 'valun==0.9.32'}).workflow_yaml);
    const tt = words(t.body);
    assert.ok(tt.includes("payee: 'alice-dev'") && tt.includes('(acme/widgets)'));
    assert.ok(tt.includes('gate init --repo acme/widgets --maintainer alice-dev --write'));
    assert.ok(tt.includes('Tailored for acme/widgets with payee alice-dev'));
    assert.ok(t.body.includes('value="acme/widgets"') && t.body.includes('value="alice-dev"'));
  }
  const p = createStudyResponse({payee: 'vp_0123456789ab'}, {isGitBillsHost: false, origin: 'https://valun.tech'});
  assert.equal(p.payload.install.payee, 'vp_0123456789ab');
  assert.equal(p.payload.install.repo, 'example-org/example-repo');
  // An empty value is no value; surrounding whitespace is trimmed.
  assert.equal(createStudyResponse('repo=&payee=&format=', {isGitBillsHost: false}).payload.install.customized, false);
  assert.equal(createStudyResponse('repo=+acme%2Fwidgets+').payload.install.repo, 'acme/widgets');
});

test('JSON mode (option or ?format=json): exact data, XSS-safe escaping, CORS, same payload as the page', () => {
  for (const h of HOSTS) {
    const responses = [
      createStudyResponse('format=json', h.opts),
      createStudyResponse('?format=json', h.opts),
      createStudyResponse('', {...h.opts, format: 'json'}),
      createStudyResponse(new URLSearchParams({format: 'json'}), h.opts),
      createStudyResponse({format: 'json'}, h.opts),
    ];
    for (const r of responses) {
      assert.equal(r.status, 200);
      assert.equal(r.headers, STUDY_JSON_HEADERS);
      assert.equal(r.headers['Content-Type'], 'application/json; charset=utf-8');
      assert.equal(r.headers['Content-Security-Policy'], STUDY_CSP);
      assert.equal(r.headers['Access-Control-Allow-Origin'], '*');
      assert.doesNotMatch(r.body, FORBIDDEN_RE, h.name);
      assert.doesNotMatch(r.body, /[<>&]/, 'no raw <, > or &');
      assert.ok(!r.body.includes(LINE_SEP) && !r.body.includes(PARA_SEP), 'no raw U+2028 or U+2029');
      assert.ok(r.body.includes('in \\u003c1ms'), 'the exhibit\'s < is escaped');
      if (!h.opts.isGitBillsHost) assert.ok(r.body.includes('\\u0026\\u0026'), 'the workflow\'s && is escaped');
      const j = JSON.parse(r.body);
      assert.deepEqual(j, JSON.parse(JSON.stringify(r.payload)));
      assert.equal(j.protocol, STUDY_PROTOCOL);
      assert.equal(j.canonical_url, `${h.opts.origin}/study`);
      assert.equal(j.json_url, `${h.opts.origin}/study?format=json`);
      if (h.opts.isGitBillsHost) {
        assert.equal(j.derived.rejected_valid_syntax_pct, 50);
        assert.equal(j.study.simulation_comparison, undefined);
        assert.deepEqual(j.study.honesty, {executes_untrusted_pr_code: false, fork_safe: true});
        assert.deepEqual(j.links.exhibits, [`${h.opts.origin}/crewAIInc/crewAI/pull/5951`, `${h.opts.origin}/astral-sh/uv/pull/23505`,
          `${h.opts.origin}/vitejs/vite/pull/24292`, `${h.opts.origin}/modelcontextprotocol/servers/pull/5795`]);
      } else {
        assert.deepEqual(j.study, JSON.parse(JSON.stringify(EMPIRICAL_STUDY_DATA)));
        assert.equal(r.payload.study, EMPIRICAL_STUDY_DATA);
        const {rejected_valid_syntax_pct, houses_zero_capital_merged_pct, houses_slop_reduction_vs_unfiltered_pct} = j.derived;
        assert.deepEqual({rejected_valid_syntax_pct, houses_zero_capital_merged_pct, houses_slop_reduction_vs_unfiltered_pct},
          {rejected_valid_syntax_pct: 50, houses_zero_capital_merged_pct: 96.82, houses_slop_reduction_vs_unfiltered_pct: 97.3});
        assert.equal(j.study.simulation_comparison.simulated, true);
        assert.equal(j.study.simulation_comparison.separate_from_live_study, true);
        assert.deepEqual(j.study.honesty, {usd_value: 0, first_light: 0, executes_untrusted_pr_code: false, fork_safe: true});
        assert.deepEqual(j.links.exhibits, [`${h.opts.origin}/gate?pr=crewAIInc%2FcrewAI%235951`, `${h.opts.origin}/gate?pr=astral-sh%2Fuv%2323505`,
          `${h.opts.origin}/gate?pr=vitejs%2Fvite%2324292`, `${h.opts.origin}/gate?pr=modelcontextprotocol%2Fservers%235795`]);
        assert.equal(j.links.houses, `${h.opts.origin}/houses`);
      }
    }
  }
  // The query's format decides over the option; html and json carry the same payload.
  const html = createStudyResponse('format=html', {format: 'json'});
  assert.equal(html.headers, STUDY_HEADERS);
  assert.deepEqual(html.payload, createStudyResponse('format=json').payload);
});

test('an unknown, repeated or malformed parameter is refused with 400 invalid_query', () => {
  const strings = ['foo=1', 'format=json&format=json', 'format=json&format=html', 'format=xml', 'format=JSON', 'FORMAT=json',
    'ref=alice', 'pr=acme%2Fwidgets%2312', 'scan=acme/widgets', 'handle=alice', 'repo=acme', 'repo=acme/', 'repo=../x', 'repo=acme/..',
    'repo=acme/w%0Aidgets', 'repo=acme/widgets&repo=acme/widgets', 'repo=&repo=', 'payee=Bad Handle', 'payee=ab', 'payee=vp_XYZ',
    'payee=alice&payee=bob', 'format=json%00', `repo=a/${'b'.repeat(600)}`, 'format=json\u0000', `format=json${String.fromCharCode(0x202e)}`];
  for (const q of strings) refused(() => createStudyResponse(q), q);
  const others = [new URLSearchParams('foo=1'), new URLSearchParams([['format', 'json'], ['format', 'html']]), {foo: '1'}, {format: 1},
    {repo: ['acme/widgets']}, ['format=json'], new Map([['format', 'json']]), 42, true, Object.create({format: 'json'}),
    Object.defineProperty({}, 'format', {get: () => 'json', enumerable: true}), {[Symbol('format')]: 'json'}];
  for (const q of others) refused(() => createStudyResponse(q), String(q));
  for (const format of ['xml', '', null, 'HTML']) refused(() => createStudyResponse('', {format}), String(format));
});

test('an origin that is not a bare https origin (or http on a loopback name) is refused with 400 invalid_query', () => {
  for (const origin of ['http://gitbills.com', 'https://user:pw@gitbills.com', 'https://@gitbills.com', 'https://gitbills.com/study',
    'https://gitbills.com/?x=1', 'https://gitbills.com?', 'https://gitbills.com/#top', 'https://gitbills.com#', 'javascript:alert(1)',
    'ftp://gitbills.com', 'https://gitbills.com"><script>', 'https://gitbills', 'https://-gitbills.com', 'https://gitbills.com.',
    'https://gitbills..com', 'https://bücher.de', 'https://gitbills.com /', ' https://gitbills.com', '//gitbills.com', '',
    'https://gitbills.com%2F', 'https://gitbills.com\\', 'http://localhost.example.com', `https://${'a'.repeat(250)}.com`, null, 42, {}]) {
    refused(() => createStudyResponse('', {origin}), String(origin));
    refused(() => createStudyResponse('format=json', {origin}), `json ${origin}`);
  }
  for (const [origin, clean] of [['https://gitbills.com', 'https://gitbills.com'], ['https://gitbills.com/', 'https://gitbills.com'],
    ['https://GitBills.com', 'https://gitbills.com'], ['https://valun.tech:443', 'https://valun.tech'], ['https://staging.valun.tech:8443', 'https://staging.valun.tech:8443'],
    ['http://localhost:3000', 'http://localhost:3000'], ['http://127.0.0.1:8080', 'http://127.0.0.1:8080'], ['http://[::1]:3000', 'http://[::1]:3000']]) {
    const r = createStudyResponse('', {origin});
    assert.ok(r.body.includes(`<link rel="canonical" href="${clean}/study">`), origin);
    assert.equal(r.payload.origin, clean);
  }
});

test('no forbidden word reaches any page or JSON: both hosts, both formats, example and tailored snippets, any client pin', () => {
  for (const h of HOSTS) {
    for (const q of ['', 'repo=acme/widgets&payee=alice-dev', 'payee=vp_0123456789ab', 'format=json', 'format=json&repo=acme/widgets&payee=alice-dev']) {
      for (const client of ['valun==0.9.32', 'valun==0.9.19', 'valun==10.20.300', 'nonsense']) {
        const r = createStudyResponse(q, {...h.opts, client});
        const body = checkedText(r.body, h);
        const hit = FORBIDDEN_RE.exec(body);
        assert.equal(hit, null, `${h.name} ?${q} ${client}: ${hit && body.slice(Math.max(0, hit.index - 40), hit.index + 40)}`);
      }
    }
  }
});
