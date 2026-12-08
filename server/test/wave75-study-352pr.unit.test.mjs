// Wave 75 (Track 3): the second edition of the /study page (lib/pilot/gitbills-study.mjs, GET /study and
// GET /gitbills/study): 352 read-only evaluations of 349 distinct public pull requests in 63 OSS repos, in two cohorts (a
// balanced 200-PR benchmark in 51 repos and 7 languages; 152 PRs from 20 live maintainer queues). Every figure was
// re-derived from the cohorts' frozen diffs with the v0.9.17 server code (the v0.9.16 figures as the benchmark recorded
// them against the live server and both published clients). This file holds the data to those figures, their arithmetic
// to itself, the page's words to the data, its statements of what the evidence cannot show, its anonymity (no author of
// any PR is named), the separation of the seeded model, and the gate behaviour the page describes to the gate that ships.
// The third edition (Wave 76) adds Cohort 3, a blind holdout of 100 PRs in 25 new repos, and makes the scope's totals
// those of all three cohorts; Cohorts 1 and 2 keep every figure, and scope.tuned_cohorts keeps their totals. Cohort 3 and
// the three-cohort totals are held by test/wave76-study-blind-holdout.unit.test.mjs. The page's contract (CSP, forms, nav,
// install, queries) and the first edition's 60-PR figures stay in test/wave73-study-observatory.unit.test.mjs. Pure: no
// server, no network, no record. Every special character here is built from its code point, and every private word from
// pieces, so this file is plain ASCII and holds neither.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {productNav} from '../lib/pilot/product-nav.mjs';
import {ACTION_COMMIT_SHA} from '../lib/a2a.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {evaluateUnifiedPrGate, KNOWN_MAINTENANCE_BOTS} from '../lib/pilot/gate-eval.mjs';
import {EMPIRICAL_STUDY_DATA, createStudyResponse} from '../lib/pilot/gitbills-study.mjs';

const cp = (...codes) => String.fromCodePoint(...codes);
const MID = cp(0xb7), EN_DASH = cp(0x2013);
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
// The private words the open-source sync refuses, assembled at run time so this file never holds one whole.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@']].map(parts => parts.join(''));
const HOSTS = Object.freeze([
  {name: 'gitbills.com', opts: {origin: 'https://gitbills.com', isGitBillsHost: true}},
  {name: 'valun.tech', opts: {origin: 'https://valun.tech', isGitBillsHost: false}},
]);
const decode = s => s.replace(/&#x([0-9a-f]+);/gi, (_, x) => cp(parseInt(x, 16))).replace(/&#(\d+);/g, (_, n) => cp(Number(n)))
  .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
// The page's words as a reader sees them: the head dropped, inline tags (and keepCodeWhole's spans and <wbr>) dropped
// in place, other tags as a space, entities decoded, whitespace collapsed.
const words = html => decode(html.replace(/<head>[\s\S]*?<\/head>/, ' ').replace(/<\/?(?:code|a|b|strong|em|span|wbr)\b[^>]*>/g, '')
  .replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ');
const page = h => createStudyResponse('', h.opts).body;
const D = EMPIRICAL_STUDY_DATA;

// ======================================================================================================================
// The data
// ======================================================================================================================
test('the second edition holds exactly the verified figures of both cohorts and the four exhibits', () => {
  // Cohort 3 (the third edition's blind holdout) comes after both, so this edition's fields keep their place.
  assert.deepEqual(Object.keys(D), ['sample', 'layer1_diff_only', 'layer2_standing', 'determinism', 'exhibits', 'simulation_comparison',
    'honesty', 'scope', 'cohort1_balanced_benchmark', 'cohort2_live_queues', 'cohort3_blind_holdout']);
  // The scope of Cohorts 1 and 2: their overlap fields, and their totals in scope.tuned_cohorts.
  const {prs_in_both_cohorts, merged_prs_in_both_cohorts, repos_in_both_cohorts, tuned_cohorts, mode, github_writes, llm_calls,
    first_edition_fields, measured_by} = D.scope;
  assert.deepEqual({prs_in_both_cohorts, merged_prs_in_both_cohorts, repos_in_both_cohorts, tuned_cohorts, mode, github_writes, llm_calls,
    first_edition_fields, measured_by}, {
    prs_in_both_cohorts: ['continuedev/continue#13004', 'oven-sh/bun#50049', 'oven-sh/bun#49976'],
    merged_prs_in_both_cohorts: 3,
    repos_in_both_cohorts: ['astral-sh/uv', 'biomejs/biome', 'continuedev/continue', 'crewAIInc/crewAI', 'fastapi/fastapi',
      'ghostty-org/ghostty', 'oven-sh/bun', 'pydantic/pydantic-ai'],
    tuned_cohorts: {cohorts: ['cohort1_balanced_benchmark', 'cohort2_live_queues'], pr_evaluations: 352, distinct_prs: 349, distinct_oss_repos: 63},
    mode: 'read_only',
    github_writes: 0,
    llm_calls: 0,
    first_edition_fields: ['sample', 'layer1_diff_only', 'layer2_standing', 'determinism'],
    measured_by: 'the team that builds the gate',
  });
  assert.deepEqual(D.scope.gate_versions.slice(0, 2), ['0.9.16', '0.9.17']);
  assert.deepEqual(D.cohort1_balanced_benchmark, {
    total_prs: 200,
    merged_prs: 100,
    maintainer_rejected_prs: 100,
    distinct_oss_repos: 51,
    languages: [
      {language: 'Rust', repos: 10, merged_prs: 20, rejected_prs: 23},
      {language: 'Python', repos: 11, merged_prs: 19, rejected_prs: 20},
      {language: 'TypeScript', repos: 8, merged_prs: 11, rejected_prs: 7},
      {language: 'C/C++', repos: 7, merged_prs: 15, rejected_prs: 15},
      {language: 'Go', repos: 6, merged_prs: 14, rejected_prs: 14},
      {language: 'Java', repos: 5, merged_prs: 11, rejected_prs: 11},
      {language: 'Zig', repos: 4, merged_prs: 10, rejected_prs: 10},
    ],
    vouched_td_repos: ['ghostty-org/ghostty', 'atuinsh/atuin', 'hyprwm/Hyprland'],
    written_ai_policy_repos: ['curl/curl', 'ziglang/zig', 'servo/servo', 'yt-dlp/yt-dlp', 'caddyserver/caddy', 'astral-sh/uv', 'astral-sh/ruff', 'biomejs/biome'],
    selection: 'The first edition\'s 60 PRs, then 140 new PRs by per-repository quotas fixed in the fetch script before any of them was scored; each repo\'s recently closed PRs read newest first, labelled rejections first.',
    ground_truth: {
      merged: 'merged by a maintainer',
      rejected: 'closed without a merge commit by someone other than its author, or labelled as rejected; includes unsolicited features, policy closes and stale branches, not only slop',
    },
    splits: {
      calibration: {prs: 60, repos: 20, merged_prs: 30, rejected_prs: 30},
      holdout: {prs: 140, repos: 31, merged_prs: 70, rejected_prs: 70, unseen_by_version: '0.9.16'},
    },
    diff_structure: {
      median_method: 'nearest_rank_p50',
      passed_diff_check: {v0916: {merged: 99, rejected: 91}, v0917: {merged: 100, rejected: 92}},
      median_diff_bytes: {merged: 4031, rejected: 3377},
      median_lines_added: {merged: 27, rejected: 35},
      median_files_changed: {merged: 2, rejected: 2},
      prs_adding_real_test_assertions: {merged: 35, rejected: 26},
    },
    rejected_author_association: {NONE: 73, CONTRIBUTOR: 23, COLLABORATOR: 4},
    author_association_note: 'Read at fetch time. Merging a PR makes its author a contributor, so merged and rejected PRs are not compared by it.',
    layer1: {
      protocol: 'valun-slop-gate/2',
      llm_calls: 0,
      v0916: {merged_flagged: 1, rejected_caught: 9, false_flag: 'vitejs/vite#24292', false_flag_rule: 'cosmetic_or_comment_only_bugfix_claim'},
      v0917: {merged_flagged: 0, rejected_caught: 8},
      html_comment_fix_backtest_rejected_caught: 9,
      latency_ms: {measured_on: '0.9.16', js_p50: 0.35, js_p95: 1.23, python_p50: 1.22, python_p95: 12.16},
    },
    layer2: {
      protocol: 'valun-gate/1',
      version: '0.9.17',
      replay: 'cold: no vouches, endorsements, passports or bonds on file',
      non_collaborator_rejected_prs: 96,
      non_collaborator_merged_prs: 98,
      collaborator_rejected_repos: ['tigerbeetle/tigerbeetle', 'tursodatabase/turso'],
      default_settings: {
        used_by: ['the installed GitHub Action', 'POST /pilot/v1/gate/evaluate'],
        rejected_blocked: 8, rejected_paused: 88, rejected_collaborators_passed: 4,
        merged_paused: 98, merged_collaborators_passed: 2,
      },
      live_scan_settings: {
        used_by: ['the live queue scan (?scan=)', 'the live PR check (/gate?pr=)'],
        fast_tracks: ['returning_contributor', 'known_maintenance_bot'],
        rejected_blocked: 8, rejected_paused: 66, rejected_returning_contributors_passed: 22, rejected_collaborators_passed: 4,
        merged_note: 'Not measurable on merged PRs after the fact: a merge makes its author a contributor.',
      },
    },
    holdout_results: {
      v0916: {merged_flagged: 1, rejected_caught: 2, rejected_paused: 64, rejected_collaborators_passed: 4},
      v0917: {merged_flagged: 0, rejected_caught: 1, rejected_paused: 65, rejected_collaborators_passed: 4},
    },
    determinism: {
      digest_field: 'gate_sha256',
      v0916: {matching: 200, total: 200, runtimes: ['live gitbills.com server', 'npm @fitzdoud/valun@0.9.16', 'PyPI valun==0.9.16']},
      v0917: {matching: 200, total: 200, runtimes: ['server JS', 'JS client at the v0.9.17 tag', 'Python client at the v0.9.17 tag'],
        settings: ['default', 'live_scan']},
    },
    cross_repo_accounts: {accounts: 7, in_two_languages: 5, rejected_in_both_repos: 4, merged_in_one_rejected_in_another: 3,
      rejected_prs: 11, rejected_blocked_default: 2, rejected_paused_default: 9, named: false},
  });
  assert.deepEqual(D.cohort2_live_queues, {
    total_prs: 152,
    open_prs: 93,
    merged_prs: 59,
    distinct_oss_repos: 20,
    repos: ['crewAIInc/crewAI', 'fastapi/fastapi', 'browser-use/browser-use', 'immich-app/immich', 'ghostty-org/ghostty',
      'NousResearch/hermes-agent', 'continuedev/continue', 'zed-industries/zed', 'mitchellh/vouch', 'cline/cline', 'biomejs/biome',
      'open-webui/open-webui', 'oven-sh/bun', 'modelcontextprotocol/servers', 'n8n-io/n8n', 'coollabsio/coolify', 'astral-sh/uv',
      'pydantic/pydantic-ai', 'tldraw/tldraw', 'block/goose'],
    selection: 'Up to 5 of each repo\'s most recently updated open PRs (the live scan\'s order) and up to 3 of its most recently merged PRs, fixed before any diff was read.',
    too_large_not_evaluated: 5,
    layer1: {
      v0916: {merged_rejected: 2, open_rejected: 5, open_rejected_that_were_slop: 0},
      v0917: {merged_rejected: 0, open_rejected: 0},
    },
    layer2_open: {
      first_time_authors: 26,
      v0916: {paused: 56, paused_first_time_authors: 25, paused_returning_contributors: 14, paused_private_members: 8, paused_bots: 9},
      v0917: {paused: 29, paused_first_time_authors: 25, paused_bots: 4, first_time_authors_passed_vouched_td: 1},
    },
    layer2_merged: {v0916_paused: 24, v0917_paused: 6, v0917_paused_are_bots: true},
    deep_checks: {rules: 14, prs_with_signals_v0916: 13, prs_with_scored_signals_v0917: 4},
    repos_profiled: 22,
    repo_files: {root_claude_md: 7, claude_dir: 9, agents_md: 19, vouched_td: 2},
    vouched_td_lists: [
      {repo: 'ghostty-org/ghostty', vouched: 407, denounced: 28},
      {repo: 'mitchellh/vouch', vouched: 14, denounced: 0},
    ],
    lessons: ['tracked_ai_config_is_maintenance', 'conditional_test_skips', 'fake_fixture_keys', 'vouched_td_live_scan',
      'returning_contributor_and_bot_fast_tracks', 'static_review_hint', 'micro_pr_burst', 'oversized_prs_listed'],
  });
  assert.deepEqual(D.exhibits.slice(2), [
    {pr: 'vitejs/vite#24292', layer: 'Layer 1 (Diff)', outcome: 'reject_slop',
      summary: 'A merged chore PR that updated stale code comments. v0.9.16 read the example "fixes #123" inside the PR template\'s HTML comment as a claim to fix an issue: our one false flag in Cohort 1.',
      ground_truth: 'merged', cohort: 'cohort1_holdout', live_outcome_v0917: 'pass_returning_contributor',
      live_note: 'Fixed in v0.9.17: HTML comments are stripped before the check, and chore titles are exempt from that rule.'},
    {pr: 'modelcontextprotocol/servers#5795', layer: 'Layer 1 (Diff)', outcome: 'reject_slop',
      summary: 'A merged security fix by a core maintainer. v0.9.16 read its multi-line conditional pytest skipif as an introduced test skip: one of two false flags in the live queues.',
      ground_truth: 'merged', cohort: 'cohort2_live_queues', live_outcome_v0917: 'pass_maintainer',
      live_note: 'Fixed in v0.9.17: skipif, skipIf and skipUnless count as conditional skips.'},
  ]);
  // The first edition's two exhibits gain the same fields: who decided the PR, and what the live check says today.
  assert.deepEqual(D.exhibits.slice(0, 2).map(({ground_truth, cohort, live_outcome_v0917, live_note}) => ({ground_truth, cohort, live_outcome_v0917, live_note})), [
    {ground_truth: 'rejected', cohort: 'cohort1_calibration', live_outcome_v0917: 'reject_slop',
      live_note: 'A newly added root instruction file is still rejected on v0.9.17.'},
    {ground_truth: 'merged', cohort: 'cohort1_calibration', live_outcome_v0917: 'pass_returning_contributor',
      live_note: 'The live check now fast-tracks its returning author; the installed Action still asks for one vouch.'},
  ]);
  const deepFrozen = o => Object.isFrozen(o) && Object.values(o).every(v => v === null || typeof v !== 'object' || deepFrozen(v));
  assert.ok(deepFrozen(D));
  assert.throws(() => { D.scope.pr_evaluations = 353; }, TypeError);
  assert.throws(() => { D.scope.tuned_cohorts.pr_evaluations = 353; }, TypeError);
  assert.throws(() => { D.cohort2_live_queues.repos.push('x/y'); }, TypeError);
});

test('the cohorts add up: 200 + 152 = 352 evaluations of 349 PRs, 51 + 20 - 8 = 63 repos, and every layer partitions its PRs', () => {
  const {scope, cohort1_balanced_benchmark: c1, cohort2_live_queues: c2, sample: s, layer1_diff_only: l1, layer2_standing: l2} = D;
  const tuned = scope.tuned_cohorts;
  const sum = (xs, f) => xs.reduce((a, x) => a + f(x), 0);
  // Scope of Cohorts 1 and 2: the overlap is named, merged in both cohorts, and subtracted once.
  assert.equal(tuned.pr_evaluations, c1.total_prs + c2.total_prs);
  assert.equal(scope.merged_prs_in_both_cohorts, scope.prs_in_both_cohorts.length);
  assert.equal(tuned.distinct_prs, tuned.pr_evaluations - scope.prs_in_both_cohorts.length);
  assert.equal(new Set(scope.repos_in_both_cohorts).size, scope.repos_in_both_cohorts.length);
  assert.equal(tuned.distinct_oss_repos, c1.distinct_oss_repos + c2.distinct_oss_repos - scope.repos_in_both_cohorts.length);
  for (const repo of scope.repos_in_both_cohorts) assert.ok(c2.repos.includes(repo), repo);
  for (const pr of scope.prs_in_both_cohorts) assert.ok(scope.repos_in_both_cohorts.includes(pr.split('#')[0]), pr);
  assert.equal(c2.repos.length, c2.distinct_oss_repos);
  assert.equal(new Set(c2.repos).size, c2.repos.length);
  assert.deepEqual(tuned.cohorts, ['cohort1_balanced_benchmark', 'cohort2_live_queues']);

  // Cohort 1: languages, splits, and the first edition as its calibration split.
  assert.equal(c1.merged_prs + c1.maintainer_rejected_prs, c1.total_prs);
  assert.equal(sum(c1.languages, l => l.repos), c1.distinct_oss_repos);
  assert.equal(sum(c1.languages, l => l.merged_prs), c1.merged_prs);
  assert.equal(sum(c1.languages, l => l.rejected_prs), c1.maintainer_rejected_prs);
  const {calibration: cal, holdout: hold} = c1.splits;
  assert.equal(cal.prs + hold.prs, c1.total_prs);
  assert.equal(cal.repos + hold.repos, c1.distinct_oss_repos);
  assert.equal(cal.merged_prs + hold.merged_prs, c1.merged_prs);
  assert.equal(cal.rejected_prs + hold.rejected_prs, c1.maintainer_rejected_prs);
  assert.deepEqual([cal.prs, cal.repos, cal.merged_prs, cal.rejected_prs], [s.total_prs, s.distinct_oss_repos, s.merged_prs, s.maintainer_rejected_prs]);

  // Layer 1 and the diff check: a PR passes the check or is flagged, in both releases.
  const ds = c1.diff_structure, L = c1.layer1;
  for (const v of ['v0916', 'v0917']) {
    assert.equal(ds.passed_diff_check[v].merged + L[v].merged_flagged, c1.merged_prs, v);
    assert.equal(ds.passed_diff_check[v].rejected + L[v].rejected_caught, c1.maintainer_rejected_prs, v);
  }
  assert.ok(L.html_comment_fix_backtest_rejected_caught >= L.v0917.rejected_caught);
  // The calibration split plus the holdout is the cohort, release by release (Layer 1, and Layer 2 by default).
  const h = c1.holdout_results;
  assert.equal(l1.merged_flagged + h.v0916.merged_flagged, L.v0916.merged_flagged);
  assert.equal(l1.merged_flagged + h.v0917.merged_flagged, L.v0917.merged_flagged);
  assert.equal(l1.rejected_caught + h.v0916.rejected_caught, L.v0916.rejected_caught);
  assert.equal(l1.rejected_caught + h.v0917.rejected_caught, L.v0917.rejected_caught);
  for (const v of ['v0916', 'v0917']) {
    assert.equal(h[v].rejected_caught + h[v].rejected_paused + h[v].rejected_collaborators_passed, hold.rejected_prs, v);
  }
  assert.equal(l2.remaining_rejected_paused + h.v0917.rejected_paused, c1.layer2.default_settings.rejected_paused);

  // Layer 2: who is on the team, and the two settings.
  const L2 = c1.layer2, dflt = L2.default_settings, live = L2.live_scan_settings, assoc = c1.rejected_author_association;
  assert.equal(assoc.NONE + assoc.CONTRIBUTOR + assoc.COLLABORATOR, c1.maintainer_rejected_prs);
  assert.equal(L2.non_collaborator_rejected_prs, c1.maintainer_rejected_prs - assoc.COLLABORATOR);
  assert.equal(dflt.rejected_collaborators_passed, assoc.COLLABORATOR);
  assert.equal(dflt.rejected_blocked, L.v0917.rejected_caught);
  assert.equal(dflt.rejected_blocked + dflt.rejected_paused, L2.non_collaborator_rejected_prs, 'the default blocks or pauses every one');
  assert.equal(dflt.rejected_blocked + dflt.rejected_paused + dflt.rejected_collaborators_passed, c1.maintainer_rejected_prs);
  assert.equal(dflt.merged_paused + dflt.merged_collaborators_passed, c1.merged_prs);
  assert.equal(dflt.merged_paused, L2.non_collaborator_merged_prs, 'and pauses every merged one from outside the team');
  assert.equal(live.rejected_blocked + live.rejected_paused + live.rejected_returning_contributors_passed + live.rejected_collaborators_passed,
    c1.maintainer_rejected_prs);
  assert.ok(live.rejected_returning_contributors_passed <= assoc.CONTRIBUTOR);
  assert.equal(live.rejected_blocked, dflt.rejected_blocked, 'Layer 1 runs first in both settings');
  assert.ok(!('merged_paused' in live), 'no merged figure for the fast track: a merge makes its author a contributor');
  assert.equal(L2.collaborator_rejected_repos.length, 2);

  const x = c1.cross_repo_accounts;
  assert.equal(x.rejected_in_both_repos + x.merged_in_one_rejected_in_another, x.accounts);
  assert.equal(x.rejected_blocked_default + x.rejected_paused_default, x.rejected_prs);
  assert.ok(x.in_two_languages <= x.accounts);
  assert.equal(x.named, false);
  assert.equal(c1.determinism.v0916.matching, c1.total_prs);
  assert.equal(c1.determinism.v0917.matching, c1.total_prs);

  // Cohort 2: open and merged, the first-time authors, and who paused at scan time.
  assert.equal(c2.open_prs + c2.merged_prs, c2.total_prs);
  const o = c2.layer2_open;
  assert.equal(o.v0916.paused, o.v0916.paused_first_time_authors + o.v0916.paused_returning_contributors + o.v0916.paused_private_members + o.v0916.paused_bots);
  assert.equal(o.v0917.paused, o.v0917.paused_first_time_authors + o.v0917.paused_bots);
  assert.equal(o.v0917.paused_first_time_authors + o.v0917.first_time_authors_passed_vouched_td, o.first_time_authors);
  assert.ok(o.v0916.paused_first_time_authors < o.first_time_authors, 'at scan time one first-time author was rejected at Layer 1 instead');
  assert.ok(c2.layer1.v0916.open_rejected_that_were_slop <= c2.layer1.v0916.open_rejected);
  assert.equal(c2.vouched_td_lists.length, c2.repo_files.vouched_td);
  assert.ok(c2.deep_checks.prs_with_scored_signals_v0917 < c2.deep_checks.prs_with_signals_v0916);
  assert.equal(c2.lessons.length, 8);
});

test('derived rates and 95% Wilson intervals come from the counts, and an independent formula agrees', () => {
  const r = createStudyResponse('format=json', {isGitBillsHost: false});
  // The second edition's derived figures keep their names and values; Cohort 3's (cohort3_*) follow them and are held by
  // test/wave76-study-blind-holdout.unit.test.mjs.
  const secondEdition = Object.fromEntries(Object.entries(r.payload.derived).filter(([k]) => !k.startsWith('cohort3_')));
  assert.ok(Object.keys(r.payload.derived).slice(0, Object.keys(secondEdition).length).every(k => !k.startsWith('cohort3_')), 'cohort3_* come last');
  assert.deepEqual(secondEdition, {
    rejected_valid_syntax_pct: 50,
    houses_zero_capital_merged_pct: 96.82,
    houses_slop_reduction_vs_unfiltered_pct: 97.3,
    distinct_merged_prs: 156,
    merged_flagged_v0917_both_cohorts: 0,
    merged_flagged_v0917_ci95_pct: [0, 2.4],
    cohort1_rejected_passed_diff_check_pct_v0916: 91,
    cohort1_layer1_v0916: {false_flag_rate_ci95_pct: [0.2, 5.4], specificity_pct: 99, specificity_ci95_pct: [94.6, 99.8],
      precision_pct: 90, precision_ci95_pct: [59.6, 98.2], recall_pct: 9, recall_ci95_pct: [4.8, 16.2]},
    cohort1_layer1_v0917: {false_flag_rate_ci95_pct: [0, 3.7], specificity_pct: 100, specificity_ci95_pct: [96.3, 100],
      precision_pct: 100, precision_ci95_pct: [67.6, 100], recall_pct: 8, recall_ci95_pct: [4.1, 15]},
    cohort1_layer2_default_coverage_pct: 100,
    cohort1_layer2_live_scan_coverage_pct: 77.1,
    cohort2_open_paused_pct_v0917: 31.2,
  });
  // The Wilson score interval in its closed form, (2np + z^2 -/+ z sqrt(z^2 + 4np(1 - p))) / (2(n + z^2)).
  const z = 1.959963984540054;
  const closed = (k, n) => {
    const p = k / n, root = z * Math.sqrt(z * z + 4 * n * p * (1 - p)), den = 2 * (n + z * z);
    return [Math.max(0, (2 * n * p + z * z - root) / den), Math.min(1, (2 * n * p + z * z + root) / den)].map(v => Number((v * 100).toFixed(1)));
  };
  const d = r.payload.derived;
  assert.deepEqual(d.merged_flagged_v0917_ci95_pct, closed(0, 156));
  assert.deepEqual(d.cohort1_layer1_v0916.specificity_ci95_pct, closed(99, 100));
  assert.deepEqual(d.cohort1_layer1_v0916.precision_ci95_pct, closed(9, 10));
  assert.deepEqual(d.cohort1_layer1_v0917.specificity_ci95_pct, closed(100, 100));
  assert.deepEqual(d.cohort1_layer1_v0917.precision_ci95_pct, closed(8, 8));
  assert.deepEqual(d.cohort1_layer1_v0917.false_flag_rate_ci95_pct, closed(0, 100));
  assert.deepEqual(d.cohort1_layer1_v0917.recall_ci95_pct, closed(8, 100));
  // Distinct merged PRs: both cohorts' merged PRs, the three drawn by both counted once.
  assert.equal(d.distinct_merged_prs, D.cohort1_balanced_benchmark.merged_prs + D.cohort2_live_queues.merged_prs - D.scope.merged_prs_in_both_cohorts);
});

// ======================================================================================================================
// The page
// ======================================================================================================================
test('the page states the second edition\'s figures on both hosts, in the order a reader needs them', () => {
  for (const h of HOSTS) {
    const html = page(h);
    const text = words(html);
    // The third edition's headline keeps the second edition's figure (91%) and adds the blind holdout's.
    assert.ok(html.includes('<h1 id="study-title">452 Real Pull-Request Evaluations, 88 Open-Source Repos: 91% of Rejected PRs Passed a Diff-Only Check, and 50 of 50 in a Blind Holdout.</h1>'), h.name);
    assert.ok(html.includes('<title>452 PR Evaluations, 88 OSS Repos: Rejected PRs Passed a Diff-Only Check, 50 of 50 in a Blind Holdout'), h.name);
    for (const s of [
      `452 PR evaluations ${MID} 449 distinct PRs ${MID} 88 OSS repos ${MID} read-only`,
      '91 of 100 passed a diff-only check, with a similar median diff size and the same median file count',
      'On v0.9.17 that check flagged 0 of 156 merged PRs and caught 8 of 100 rejected ones',
      'blocked or paused 96 of 96 rejected PRs from authors outside each repo\'s team',
      // Section 1
      'Seven findings from 452 evaluations of real pull requests',
      '91 of 100 rejected PRs passed the v0.9.16 diff-only check (92 of 100 on v0.9.17)',
      '(3,377 vs. 4,031 bytes of diff, +35 vs. +27 lines, 2 vs. 2 files), and 26 of 100 added real test assertions, against 35 of 100 merged ones',
      'Layer 1 flagged 0 of 156 distinct merged PRs across Cohorts 1 and 2, and all 8 of its flags in Cohort 1 were rejected PRs',
      'the other 4 were stale branches by collaborators of tigerbeetle and turso',
      'also paused every merged PR from outside the team (98 of 98)',
      '73 of 100 rejected PRs came from accounts with no commits or role in the repo',
      'v0.9.17\'s live-scan settings pause 29 of 93 open PRs: 25 from first-time authors and 4 from repo bots outside the allowlist',
      'v0.9.16 rejected 2 of 59 merged PRs (two security fixes in one repo) and 5 of 93 open PRs, all wrongly. v0.9.17 rejects 0 of 59 and 0 of 93.',
      `95% upper bound 2.4%`, `JS median (v0.9.16) ${MID} 1.22 ms Python ${MID} 0 LLM calls`,
      `Cohorts 1 and 2 349 distinct PRs (3 merged PRs were drawn by both cohorts) in 63 distinct repos (8 in both); the gate was tuned on them 352`,
      // Section 2 . Cohort 1
      `Rust (10 repos), Python (11), TypeScript (8), C/C++ (7), Go (6), Java (5) and Zig (4)`,
      'three that keep a VOUCHED.td contributor list (ghostty, atuin and Hyprland)',
      'eight with written policies on AI-generated contributions (curl, zig, servo, yt-dlp, caddy, uv, ruff and biome)',
      'Passed the diff-only check, v0.9.16 99 of 100 91 of 100', 'Passed the diff-only check, v0.9.17 100 of 100 92 of 100',
      'Median diff size 4,031 B 3,377 B', 'Median lines added +27 +35', 'Median files changed 2 2', 'Added real test assertions 35 of 100 26 of 100',
      'Merged PRs flagged (false flags) 1 of 100 0 of 100',
      `Merged PRs left alone (specificity) 99.0% (94.6${EN_DASH}99.8%) 100.0% (96.3${EN_DASH}100%)`,
      'Rejected PRs caught (recall) 9 of 100 8 of 100',
      `Flags that were right (precision) 9 of 10 ${MID} 90.0% (59.6${EN_DASH}98.2%) 8 of 8 ${MID} 100.0% (67.6${EN_DASH}100%)`,
      'Rejected PRs from outside the team, blocked or paused 96 of 96 (8 blocked, 88 paused) 74 of 96 (8 blocked, 66 paused)',
      'Merged PRs from outside the team, paused for a vouch 98 of 98 Not measurable after the merge',
      '22 rejected PRs came from returning contributors and would pass', 'The installed Action keeps both fast tracks off.',
      `Merged PRs flagged by Layer 1 0 of 30 1 of 70 (v0.9.16) ${MID} 0 of 70 (v0.9.17)`,
      `Rejected PRs caught by Layer 1 7 of 30 2 of 70 (v0.9.16) ${MID} 1 of 70 (v0.9.17)`,
      `Rejected PRs paused by Layer 2 (${h.opts.isGitBillsHost ? 'needs_maintainer_vouch' : 'needs_endorsement_or_bond'}) 23 of 30 64 of 70 (v0.9.16) ${MID} 65 of 70 (v0.9.17)`,
      'Rejected PRs passed as team PRs 0 of 30 4 of 70', 'Median time per PR, as first measured 0.41 ms 0.35 ms over all 200 (v0.9.16)',
      '7 accounts turned up in two different repos of Cohort 1, 5 of them in two languages',
      'With default settings the gate blocked 2 and paused 9 of their 11 rejected PRs.',
      // Section 3 . Cohort 2
      'That gave 93 open and 59 merged PRs in crewAI, fastapi, browser-use, immich, ghostty, hermes-agent, continue, zed, mitchellh/vouch, cline, '
        + 'biome, open-webui, bun, modelcontextprotocol/servers, n8n, coolify, uv, pydantic-ai, tldraw and goose.',
      '5 more PRs could not be read: GitHub refuses diffs over 300 files.',
      'Merged PRs rejected by Layer 1 2 of 59 0 of 59', 'Open PRs rejected by Layer 1 5 of 93 (0 were slop) 0 of 93',
      'Open PRs paused by Layer 2 56 of 93 29 of 93', 'Of those, first-time authors 25 25', 'Of those, team members, regulars and bots 31 4 bots',
      'PRs too large to read 5, dropped silently 5, listed as too large',
      'Merged PRs held at Layer 2 fell from 24 of 59 to 6 of 59, all of them repo bots outside the allowlist',
      '7 of 22 repos we profiled keep a root CLAUDE.md and 9 a .claude/ folder, on purpose',
      'Two merged security fixes in modelcontextprotocol/servers add a @pytest.mark.skipif( whose condition sits on the next line',
      'ghostty: 407 vouched, 28 denounced; mitchellh/vouch: 14 vouched',
      'paused 14 open PRs from returning contributors, 8 from maintainers whose org membership is private',
      'One open cline PR builds a cmd /s /c command line from an interpolated file path, and cmd still expands %VAR% inside quotes.',
      'now score signals on 4 PRs, all real patterns', 'down from 13 PRs, most of them misfires, before tuning',
      'fastapi\'s queue held four small docs PRs, one file each, from one new account in about an hour.',
      'queue-level triage (/triage) batches multi-PR bursts across the open queue.',
      // Section 4 . exhibits and parity
      'Four public PRs: a Layer 1 catch, a Layer 2 decision, and two merged PRs an earlier release got wrong.',
      h.opts.isGitBillsHost
        ? 'live gitbills.com server, npm gitbills (PyPI / Node)@0.9.16 and PyPI gitbills==0.9.16: 200/200 matching'
        : 'live gitbills.com server, npm @fitzdoud/valun@0.9.16 and PyPI valun==0.9.16: 200/200 matching',
      'agree on all 200 again (200/200), with the live scan\'s fast tracks off and on',
      `Cohort 1 ${MID} v0.9.17 server JS ${MID} JS client at the v0.9.17 tag ${MID} Python client at the v0.9.17 tag 200/200`,
    ]) assert.ok(text.includes(s), `${h.name}: ${s}`);
    for (const ex of D.exhibits) {
      assert.ok(text.includes(ex.summary), ex.pr);
      const shownOutcome = h.opts.isGitBillsHost && ex.outcome === 'needs_endorsement_or_bond' ? 'needs_maintainer_vouch' : ex.outcome;
      const shownLive = h.opts.isGitBillsHost && ex.live_outcome_v0917 === 'needs_endorsement_or_bond' ? 'needs_maintainer_vouch' : ex.live_outcome_v0917;
      assert.ok(text.includes(`In the study: ${shownOutcome}. Today, on the v0.9.17 live check: ${shownLive}. ${ex.live_note}`), ex.pr);
    }
    // Sections in reading order: findings, the cohorts (the blind holdout after the two it was kept apart from),
    // exhibits, then (on valun.tech) the model, the install and the limits.
    const at = id => html.indexOf(`id="${id}"`);
    const ids = h.opts.isGitBillsHost
      ? ['findings-head', 'cohort1-head', 'cohort2-head', 'holdout-head', 'exhibits-head', 'install-head', 'honesty-head']
      : ['findings-head', 'cohort1-head', 'cohort2-head', 'holdout-head', 'exhibits-head', 'sim-head', 'install-head', 'honesty-head'];
    const order = ids.map(at);
    assert.ok(order.every((v, i) => v > 0 && (i === 0 || v > order[i - 1])), `${h.name}: ${order}`);
  }
});

test('the page says what the evidence cannot show: in-sample tuning, read-after-merge standing, overlap, who measured', () => {
  for (const h of HOSTS) {
    const text = words(page(h));
    for (const s of [
      'Here is all of it, including what we got wrong.',
      'v0.9.16 rejected vitejs/vite#24292, a merged chore(...) PR that updated stale code comments.',
      'One rejected PR here edited a patch file its repo already tracked: v0.9.16 caught it, and v0.9.17 leaves it to Layer 2, which pauses it.',
      'A backtest of the HTML-comment fix alone kept all 9 catches (9/9); the shipped release scores 8/8.',
      'Read the v0.9.17 column as in-sample. Its fixes were written after we saw these errors.',
      'Read the v0.9.17 column as in-sample too: every fix above was written from this cohort.',
      'We tuned it on that same sample, so this shows known errors fixed, not new evidence.',
      'GitHub reports an author\'s standing as it is today, and merging a PR is itself what makes its author a contributor.',
      'Their benefit cannot be measured on merged PRs after the fact, because a merge makes its author a contributor',
      'The team that builds this gate ran all three cohorts.',
      'stale branches, unsolicited features and policy closes count, not only slop.', 'Open PRs have no ground truth yet.',
      'its fetch took labelled rejections first. Real queues have other mixes, so expect lower precision there.',
      'The out-of-sample results are v0.9.16 on the 140-PR holdout (1 of 70 merged PRs flagged)',
      '0 of 100 false flags still allows a true rate up to 3.7%, and 8 of 8 right flags a precision as low as 67.6%.',
      '3 merged PRs (one in continue, two in bun) and 8 repos are in both Cohorts 1 and 2, and Cohort 3 shares none with them: '
        + 'the 452 evaluations cover 449 distinct PRs in 88 repos.',
      'is a note on the PR\'s scorecard that asks for a vouch, not a failed check; only Layer 1 slop or a VOUCHED.td policy block fails it.',
      'In advisory mode a pause is a note on the PR, not a failed check, and one vouch clears it.',
      'We do not name these accounts: the pattern matters, not the people.',
    ]) assert.ok(text.includes(s), `${h.name}: ${s}`);
    // Nothing the cohorts do not support: they cover 63 distinct repos and 349 distinct PRs, and their selection rules were
    // fixed before scoring, not registered in public.
    assert.doesNotMatch(text, /\b65(?: distinct| OSS| open-source)? repos|\b65-repo|352 (?:distinct|real public)|pre-?regist/i, h.name);
    // No comparison of merged and rejected PRs by who sent them: the page gives the rejected PRs' authors only.
    assert.doesNotMatch(text, /of 100 merged PRs came from|merged PRs came from accounts/i, h.name);
  }
});

test('the seeded model stays a labelled simulation on valun.tech, omitted on gitbills.com', () => {
  assert.ok(!page(HOSTS[0]).includes('id="sim-head"'), 'gitbills.com omits the Valun cash-bond/houses simulation');
  for (const h of HOSTS.filter(x => !x.opts.isGitBillsHost)) {
    const html = page(h);
    const sim = html.indexOf('id="sim-head"');
    assert.ok(html.includes(`<p><span class="tag example">SIMULATED MODEL ${MID} SEED 2026120469 ${MID} NOT LIVE ACTIVITY</span></p>`), h.name);
    assert.equal(html.split('SIMULATED MODEL').length, 2, 'one label');
    // No figure of the model appears before its section; its table and label come after the exhibits.
    for (const s of ['2026120469', '471/471', '2,000', 'SIMULATED']) assert.ok(html.indexOf(s) > sim, `${h.name}: ${s}`);
    assert.ok(sim > html.indexOf('id="exhibits-head"'));
    assert.equal(D.simulation_comparison.simulated, true);
    assert.equal(D.simulation_comparison.separate_from_live_study, true);
    assert.ok(!JSON.stringify(D.scope).includes('2026120469') && !JSON.stringify(D.cohort1_balanced_benchmark).includes('2026120469'));
  }
});

test('no author is named: no @handle, no profile link, no author field, on the page or in the JSON', () => {
  // The only @ forms: the npm scope, a version or a commit after it, and a Python decorator.
  const ALLOWED_AT = /^(?:fitzdoud\/valun|\d+\.\d+\.\d+|[0-9a-f]{40}|pytest\.mark\.skipif\()/;
  for (const h of HOSTS) {
    for (const q of ['', 'format=json']) {
      const r = createStudyResponse(q, h.opts);
      const surface = q ? r.body : `${words(r.body)} ${r.body.replace(/<pre[\s\S]*?<\/pre>/g, ' ')}`;
      for (const m of surface.matchAll(/@([^\s"'<>,;)]*)/g)) assert.match(m[1], ALLOWED_AT, `${h.name} ${q}: @${m[1]}`);
      for (const m of r.body.matchAll(/https:\/\/github\.com\/[^"\s<]*/g)) {
        assert.match(m[0], /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/pull\/[1-9][0-9]*$/, `${h.name} ${q}: ${m[0]}`);
      }
    }
  }
  const keys = [];
  const walk = o => { for (const [k, v] of Object.entries(o)) { keys.push(k); if (v !== null && typeof v === 'object') walk(v); } };
  walk(D);
  for (const k of keys) assert.doesNotMatch(k, /^(?:authors?|logins?|handles?|users?|username|accounts_named|names)$/, k);
  assert.equal(D.cohort1_balanced_benchmark.cross_repo_accounts.named, false);
});

test('no forbidden word and no private word on either host, in either format, example or tailored', () => {
  for (const h of HOSTS) {
    for (const q of ['', 'format=json', 'repo=acme/widgets&payee=alice-dev', 'format=json&repo=acme/widgets&payee=alice-dev']) {
      const r = createStudyResponse(q, h.opts);
      // valun.tech's product nav names Valun's own pages (W74-RT-09); everything else is held to the words.
      const body = h.opts.isGitBillsHost ? r.body : r.body.replace(productNav('/study'), '');
      const hit = FORBIDDEN_RE.exec(body);
      assert.equal(hit, null, `${h.name} ?${q}: ${hit && body.slice(Math.max(0, hit.index - 40), hit.index + 40)}`);
      const lower = r.body.toLowerCase();
      for (const w of PRIVATE_WORDS) assert.ok(!lower.includes(w.toLowerCase()), `${h.name} ?${q}: a private word`);
    }
  }
});

// ======================================================================================================================
// The gate the page describes is the gate that ships
// ======================================================================================================================
const modify = (file, removed, added) => [
  `diff --git a/${file} b/${file}`, 'index 1111111..2222222 100644', `--- a/${file}`, `+++ b/${file}`,
  `@@ -1,${removed.length + 1} +1,${added.length + 1} @@`, ' context line', ...removed.map(l => `-${l}`), ...added.map(l => `+${l}`), '',
].join('\n');
const add = (file, lines) => [
  `diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..3333333', '--- /dev/null', `+++ b/${file}`,
  `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`), '',
].join('\n');
const CLEAN = 'diff --git a/src/math.js b/src/math.js\n--- a/src/math.js\n+++ b/src/math.js\n@@ -1,1 +1,2 @@\n export const add = (a, b) => a + b;\n+export const mul = (a, b) => a * b;\n';
const gate = input => evaluateUnifiedPrGate(null, {repo: 'acme/widgets', pr_number: 12, pr_author: 'carol', pr_title: 'feat: add mul helper',
  diff: CLEAN, ...input}, {origin: 'https://gitbills.com', now: Date.UTC(2026, 11, 5)});

test('Layer 1 (v0.9.17) behaves as the page says: the disclosed false flags are fixed, the catches still catch', () => {
  // Exhibit 3: an example "fixes #123" inside the PR template's HTML comment, a chore title, comment-only lines.
  const oldNotes = Array.from({length: 9}, (_, i) => `// old optimizer scan note ${i}`);
  const newNotes = Array.from({length: 9}, (_, i) => `// new optimizer scan note ${i}`);
  const commentDiff = modify('packages/vite/src/node/optimizer/scan.ts', oldNotes, newNotes);
  const vite = evaluatePrSlopGate({repo: 'vitejs/vite', title: 'chore(optimizer): update outdated references in scan comments',
    body: '<!--\n- What is this PR solving?\n- Reference the issues it solves (e.g. `fixes #123`).\n-->\nUpdates stale comments.', diff: commentDiff});
  assert.equal(vite.slop_detected, false);
  assert.equal(vite.score, 0);
  // The same comment-only change claiming a code fix in the open is still caught.
  const claimed = evaluatePrSlopGate({repo: 'vitejs/vite', title: 'fix(optimizer): scan bug', body: 'Fixes #123', diff: commentDiff});
  assert.equal(claimed.slop_detected, true);
  assert.ok(claimed.reason_codes.includes('cosmetic_or_comment_only_bugfix_claim'));

  // Exhibit 4: a multi-line conditional skipif in a security fix; an unconditional skip still scores.
  const skipif = evaluatePrSlopGate({repo: 'modelcontextprotocol/servers', title: 'fix(git): GHSA-xxxx-xxxx-xxxx',
    body: 'Rejects repository paths that resolve outside the allowed root.',
    diff: modify('src/git/tests/test_shared_files.py', ['def test_symlink_escape(tmp_path):'],
      ['@pytest.mark.skipif(', '    sys.platform == "win32", reason="symlinks need admin on Windows"', ')', 'def test_symlink_escape(tmp_path):'])});
  assert.equal(skipif.slop_detected, false);
  const skip = evaluatePrSlopGate({repo: 'acme/widgets', title: 'test: skip flaky test', body: 'Skips it.',
    diff: modify('tests/test_app.py', ['def test_app():'], ['@pytest.mark.skip(reason="later")', 'def test_app():'])});
  assert.ok(skip.reason_codes.includes('test_skip_or_only_introduced'));

  // Lesson 1 and Exhibit 1: editing a tracked root instruction file with code is maintenance; adding one is still caught.
  const tracked = evaluatePrSlopGate({repo: 'acme/widgets', title: 'fix(core): tighten parser and update agent notes',
    body: 'Updates the parser and refreshes the build notes.',
    diff: modify('CLAUDE.md', ['- Run tests with npm test'], ['- Run tests with npm run test:all'])
      + modify('src/server/handler.ts', ['  return parse(input);'], ['  return parseStrict(input);'])});
  assert.equal(tracked.slop_detected, false);
  const added = evaluatePrSlopGate({repo: 'acme/widgets', title: 'Add CLAUDE.md with dependency management guidelines', body: '',
    diff: add('CLAUDE.md', ['# Project notes', '- Use the lockfile', '- Run the tests'])});
  assert.equal(added.slop_detected, true);
  assert.ok(added.reason_codes.includes('ai_scratch_or_solution_artifact'));
  assert.equal(gate({author_association: 'MEMBER', pr_title: 'Add CLAUDE.md', diff: add('CLAUDE.md', ['# notes'])}).decision, 'reject_slop',
    'Layer 1 runs before standing');
});

test('Layer 2 (v0.9.17) behaves as the page says: fast tracks off by default, on for the live check; VOUCHED.td; the Action keeps the default', () => {
  // Default: a returning contributor without a vouch is paused for one; the fast track passes them.
  assert.equal(gate({author_association: 'CONTRIBUTOR'}).decision, 'needs_endorsement_or_bond');
  assert.equal(gate({author_association: 'CONTRIBUTOR', fast_track_contributors: true}).decision, 'pass_returning_contributor');
  assert.equal(gate({author_association: 'NONE', fast_track_contributors: true, fast_track_known_bots: true}).decision, 'needs_endorsement_or_bond',
    'a first-time author still pauses with both fast tracks on');
  assert.equal(gate({author_association: 'MEMBER'}).decision, 'pass_maintainer');
  // "eight known maintenance bots"
  assert.equal(KNOWN_MAINTENANCE_BOTS.length, 8);
  assert.equal(gate({pr_author: KNOWN_MAINTENANCE_BOTS[0], author_association: 'CONTRIBUTOR', author_is_bot: true, fast_track_known_bots: true}).decision,
    'pass_allowlisted_bot');
  // A first-time author listed in the repo's VOUCHED.td passes; a denouncement overrides every pass, a maintainer's too.
  assert.equal(gate({author_association: 'NONE', vouched_td: 'carol\n', fast_track_contributors: true}).decision, 'pass_vouched_td');
  assert.equal(gate({author_association: 'MEMBER', vouched_td: '-carol\n'}).decision, 'reject_denounced_author');

  // The installed Action: pinned by full SHA, advisory, and no fast-track input (its Layer 2 is the default).
  const yaml = createStudyResponse('format=json', {isGitBillsHost: false}).payload.install.workflow_yaml;
  assert.ok(yaml.includes(`uses: fitzss/valun-open@${ACTION_COMMIT_SHA} # v0.9.30`));
  const withBlock = yaml.slice(yaml.indexOf('with:') + 'with:'.length).split('\n').map(l => l.trim()).filter(Boolean).map(l => l.split(':')[0]);
  assert.deepEqual(withBlock, ['mode', 'payee', 'policy-mode', 'fail-on-slop', 'post-comment']);
  assert.match(yaml, /policy-mode: 'advisory'/);
  assert.doesNotMatch(yaml, /fast|returning|known.?bot/i);
});
