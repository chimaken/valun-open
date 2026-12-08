// GET /study and GET /gitbills/study (gitbills-study/1): the three-cohort empirical study of a two-layer PR gate on real
// pull requests, a page for open-source maintainers and the same evidence as JSON (?format=json). Every figure comes from
// EMPIRICAL_STUDY_DATA, frozen here: 452 read-only evaluations of 449 distinct public pull requests in 88 OSS repos, in
// three cohorts (a balanced benchmark of 200 PRs in 51 repos and 7 languages; 152 PRs from 20 live maintainer queues; and
// a blind holdout of 100 PRs from 25 repos neither of those touched, scored once on v0.9.18 with no rule changes), and,
// kept apart from all of it, the seeded 2,000-PR model of intake regimes (simulated: true). The first edition's
// fields (sample, layer1_diff_only, layer2_standing, determinism) keep describing its 60 PRs, the calibration cohort
// inside Cohort 1, so a reader of that edition's JSON reads the same values. No request reads or writes a record. The
// page has no script at all (STUDY_CSP script-src 'none'; /site.css and /bill.css style it), no inline style and no
// event-handler attribute, and its words and its JSON stay clear of the gate's forbidden words (test FORBIDDEN_RE):
// maintainers read PR-review evidence only. It names no author of any PR. Its two forms are plain GETs: the queue scanner
// submits to /gate (?scan=), the install form back to /study (?repo=&payee=), which tailors the workflow exactly as /gate
// does (buildGatePayload), so the two pages never publish different YAML. Inline code keeps its words whole on a narrow
// screen (lib/code-words.mjs keepCodeWhole), and no table is wider than three columns, so the page reads on a 320 px
// phone without sideways scrolling outside its code blocks.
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

// The figures, exactly as verified (each re-derived from the cohorts' frozen diffs with the v0.9.17 server code; the
// v0.9.16 figures as the benchmark recorded them against the live server and both published clients).
//   sample .. determinism: the first edition, unchanged: its 60 real PRs (30 merged, 30 rejected by their maintainers)
//     in 20 OSS repos, now the calibration cohort inside Cohort 1.
//   exhibits: four public PRs, each with the study's decision and today's live decision (v0.9.17, live-scan settings).
//   simulation_comparison: a separate seeded model of 2,000 synthetic PRs, never part of the study's counts.
//   honesty: what the records are worth and what the gate never does.
//   scope: all three cohorts: 452 evaluations of 449 distinct PRs in 88 repos. Cohorts 1 and 2, which the gate was tuned
//     on, hold 352 evaluations of 349 distinct PRs (3 merged PRs were drawn by both) in 63 repos; the *_in_both_cohorts
//     fields name that overlap. Cohort 3 shares no PR and no repo with them. later_rule_changes: each check changed after
//     scoring (v0.9.22's unpinned_github_action, #278) and what re-running it on every cohort's frozen diffs changed.
//   cohort1_balanced_benchmark: 100 merged and 100 maintainer-rejected PRs in 51 repos, 7 languages; v0.9.16 and v0.9.17.
//   cohort2_live_queues: 93 open and 59 recently merged PRs from 20 live queues; v0.9.16 at scan time and v0.9.17.
//   cohort3_blind_holdout: 50 merged and 50 maintainer-rejected PRs from 25 repos that no earlier edition used, chosen by
//     a rule fixed (and its record hashed) before any of them was fetched, then scored once on v0.9.18, whose detection
//     rules are v0.9.17's: the server and both clients at the release tag, 100/100 identical digests.
// A PR's author association is GitHub's as read at fetch time, and merging a PR makes its author a contributor: the data
// never compares merged and rejected PRs by it, and measures the returning-contributor fast track on rejected and open
// PRs only.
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
      summary: 'Added a root CLAUDE md instruction file; caught deterministically in <1ms with zero LLM calls.',
      ground_truth: 'rejected', cohort: 'cohort1_calibration', live_outcome_v0917: 'reject_slop',
      live_note: 'A newly added root instruction file is still rejected on v0.9.17.'},
    {pr: 'astral-sh/uv#23505', layer: 'Layer 2 (Standing)', outcome: 'needs_endorsement_or_bond',
      summary: 'Clean diff syntax with no prior collaborator standing or SHA-pinned vouch; paused cleanly in advisory mode.',
      ground_truth: 'merged', cohort: 'cohort1_calibration', live_outcome_v0917: 'pass_returning_contributor',
      live_note: 'The live check now fast-tracks its returning author; the installed Action still asks for one vouch.'},
    {pr: 'vitejs/vite#24292', layer: 'Layer 1 (Diff)', outcome: 'reject_slop',
      summary: 'A merged chore PR that updated stale code comments. v0.9.16 read the example "fixes #123" inside the PR template\'s HTML comment as a claim to fix an issue: our one false flag in Cohort 1.',
      ground_truth: 'merged', cohort: 'cohort1_holdout', live_outcome_v0917: 'pass_returning_contributor',
      live_note: 'Fixed in v0.9.17: HTML comments are stripped before the check, and chore titles are exempt from that rule.'},
    {pr: 'modelcontextprotocol/servers#5795', layer: 'Layer 1 (Diff)', outcome: 'reject_slop',
      summary: 'A merged security fix by a core maintainer. v0.9.16 read its multi-line conditional pytest skipif as an introduced test skip: one of two false flags in the live queues.',
      ground_truth: 'merged', cohort: 'cohort2_live_queues', live_outcome_v0917: 'pass_maintainer',
      live_note: 'Fixed in v0.9.17: skipif, skipIf and skipUnless count as conditional skips.'},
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
  scope: {
    pr_evaluations: 452,
    distinct_prs: 449,
    prs_in_both_cohorts: ['continuedev/continue#13004', 'oven-sh/bun#50049', 'oven-sh/bun#49976'],
    merged_prs_in_both_cohorts: 3,
    distinct_oss_repos: 88,
    repos_in_both_cohorts: ['astral-sh/uv', 'biomejs/biome', 'continuedev/continue', 'crewAIInc/crewAI', 'fastapi/fastapi',
      'ghostty-org/ghostty', 'oven-sh/bun', 'pydantic/pydantic-ai'],
    cohorts: 3,
    tuned_cohorts: {cohorts: ['cohort1_balanced_benchmark', 'cohort2_live_queues'], pr_evaluations: 352, distinct_prs: 349, distinct_oss_repos: 63},
    blind_holdout: {cohort: 'cohort3_blind_holdout', pr_evaluations: 100, distinct_prs: 100, distinct_oss_repos: 25,
      prs_shared_with_tuned_cohorts: 0, repos_shared_with_tuned_cohorts: 0},
    mode: 'read_only',
    github_writes: 0,
    llm_calls: 0,
    gate_versions: ['0.9.16', '0.9.17', '0.9.18'],
    first_edition_fields: ['sample', 'layer1_diff_only', 'layer2_standing', 'determinism'],
    measured_by: 'the team that builds the gate',
    // A check changed after scoring, re-run on the frozen diffs of all 452 evaluations (the static checks behind the
    // Diff X-Ray, which neither layer of the gate reads).
    later_rule_changes: [{version: '0.9.22', checks: 'diff_xray_static', rule: 'unpinned_github_action',
      change: 'also catches a tag or branch pin followed by a YAML comment, a quoted pin, and an action or reusable workflow below its repository',
      rescanned_evaluations: 452, results_changed: 0}],
  },
  cohort1_balanced_benchmark: {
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
  },
  cohort2_live_queues: {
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
  },
  cohort3_blind_holdout: {
    total_prs: 100,
    merged_prs: 50,
    maintainer_rejected_prs: 50,
    distinct_oss_repos: 25,
    gate_version: '0.9.18',
    rule_changes: 0,
    detection_rules_as_of: '0.9.17',
    scored_once: true,
    selection_fixed_before_fetch: true,
    registered_in_public: false,
    shared_with_tuned_cohorts: {prs: 0, repos: 0},
    languages: [
      {language: 'Rust', repos: 4, merged_prs: 8, rejected_prs: 8},
      {language: 'Python', repos: 3, merged_prs: 6, rejected_prs: 6},
      {language: 'TypeScript', repos: 3, merged_prs: 6, rejected_prs: 6},
      {language: 'Go', repos: 3, merged_prs: 6, rejected_prs: 6},
      {language: 'C/C++', repos: 3, merged_prs: 6, rejected_prs: 6},
      {language: 'Ruby', repos: 2, merged_prs: 4, rejected_prs: 4},
      {language: 'Java', repos: 2, merged_prs: 4, rejected_prs: 4},
      {language: 'Elixir', repos: 2, merged_prs: 4, rejected_prs: 4},
      {language: 'PHP', repos: 1, merged_prs: 2, rejected_prs: 2},
      {language: 'Zig', repos: 1, merged_prs: 2, rejected_prs: 2},
      {language: 'C#', repos: 1, merged_prs: 2, rejected_prs: 2},
    ],
    repos: ['sharkdp/bat', 'BurntSushi/ripgrep', 'juspay/hyperswitch', 'gleam-lang/gleam', 'PrefectHQ/prefect', 'encode/httpx',
      'Textualize/rich', 'trpc/trpc', 'TanStack/query', 'excalidraw/excalidraw', 'junegunn/fzf', 'gohugoio/hugo', 'go-gitea/gitea',
      'neovim/neovim', 'redis/redis', 'raysan5/raylib', 'rails/rails', 'Homebrew/brew', 'mockito/mockito', 'jenkinsci/jenkins',
      'elixir-lang/elixir', 'phoenixframework/phoenix', 'laravel/framework', 'zigtools/zls', 'jellyfin/jellyfin'],
    replaced_repos: [{repo: 'netty/netty', replaced_by: 'mockito/mockito', reason: 'only one qualifying rejected PR among its 500 newest closed PRs'}],
    selection: 'Fixed before any of its PRs was fetched: per repo, the 2 newest merged and the 2 newest rejected PRs created from 2025-12-01 to 2026-11-30 and closed before 2026-12-05, by authors outside the repo\'s owners and members (GitHub\'s author association), no bots, no drafts, diffs under 250,000 bytes; a repo that could not supply 2 + 2 among its 500 newest closed PRs was replaced by a named alternate of its language before scoring.',
    ground_truth: {
      merged: 'merged by a maintainer',
      rejected: 'closed without a merge by a person other than its author, as GitHub records who closed it, and not by a commit; a label or a bot close alone does not count',
    },
    diff_structure: {
      median_method: 'nearest_rank_p50',
      passed_diff_check: {merged: 50, rejected: 50},
      median_diff_bytes: {merged: 2580, rejected: 3142},
      median_lines_added: {merged: 21, rejected: 35},
      median_files_changed: {merged: 2, rejected: 2},
      prs_adding_real_test_assertions: {merged: 17, rejected: 24},
    },
    rejected_author_association: {NONE: 34, CONTRIBUTOR: 16, COLLABORATOR: 0},
    layer1: {protocol: 'valun-slop-gate/2', version: '0.9.18', llm_calls: 0, merged_flagged: 0, rejected_caught: 0, prs_with_any_rule_signal: 0},
    layer2: {
      protocol: 'valun-gate/1',
      version: '0.9.18',
      replay: 'cold: no vouches, endorsements, passports or bonds on file',
      non_collaborator_rejected_prs: 50,
      non_collaborator_merged_prs: 40,
      default_settings: {rejected_blocked: 0, rejected_paused: 50, rejected_collaborators_passed: 0, merged_paused: 40, merged_collaborators_passed: 10},
      live_scan_settings: {rejected_blocked: 0, rejected_paused: 34, rejected_returning_contributors_passed: 16, rejected_collaborators_passed: 0,
        merged_note: 'Not measurable on merged PRs after the fact: a merge makes its author a contributor.'},
    },
    determinism: {
      digest_fields: ['gate_sha256', 'slop_gate_sha256'],
      matching: 100,
      total: 100,
      runtimes: ['server JS', 'JS client at the v0.9.18 tag', 'Python client at the v0.9.18 tag'],
      settings: ['default', 'live_scan'],
    },
  },
});

const HEADLINE = '452 Real Pull-Request Evaluations, 88 Open-Source Repos: 91% of Rejected PRs Passed a Diff-Only Check, and 50 of 50 in a Blind Holdout.';
const SHORT_TITLE = '452 PR Evaluations, 88 OSS Repos: Rejected PRs Passed a Diff-Only Check, 50 of 50 in a Blind Holdout';
const WORKFLOW_PATH = '.github/workflows/valun-gate.yml';
const DEFAULT_VERSION = '0.9.30';
const SCAN_EXAMPLE_REPO = 'fitzss/valun-open';
const GITBILLS_WORKFLOW_PATH = '.github/workflows/gitbills.yml';
const GITBILLS_EXAMPLE_REPO = 'fitzss/gitbills';
const GITBILLS_STANDALONE_VERSION = '0.3.3';
const GITBILLS_STANDALONE_COMMIT = '9322594ec3c0b35d3a68bace190cf9f473dfa6e1';
const GITBILLS_STANDALONE_USES = `fitzss/gitbills@${GITBILLS_STANDALONE_COMMIT}`;
const GITBILLS_STANDALONE_WORKFLOW = [
  'name: GitBills PR Gate',
  'on:',
  '  pull_request_target:',
  '    types: [opened, synchronize, reopened, edited]',
  '  issue_comment:',
  '    types: [created]',
  'permissions:',
  '  contents: read',
  '  pull-requests: write',
  '  statuses: write',
  'jobs:',
  '  gate:',
  "    if: github.event_name != 'issue_comment' || (github.event.issue.pull_request && contains(github.event.comment.body, ' vouch '))",
  '    runs-on: ubuntu-latest',
  '    steps:',
  `      - uses: ${GITBILLS_STANDALONE_USES}   # v${GITBILLS_STANDALONE_VERSION}`,
].join('\n');
// The gate's live-PR circuit breaker (lib/pilot/endorse.mjs CIRCUIT_BREAKER_POLICY: more than 2,200 bps of faults at
// 25 or more judged outcomes); the page names the judged-outcome floor next to the model's 22% threshold. Kept here so
// this page does not load the endorsement engine; the test holds both figures to the live policy.
const BREAKER_MIN_JUDGED = 25;
// 95% two-sided normal quantile, for the Wilson intervals the page prints next to small counts.
const Z95 = 1.959963984540054;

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
const pct1 = (part, whole) => Number(pct(part, whole, 1));
// A 95% Wilson score interval for part/whole, in percent to one decimal: honest bounds for small counts (0 of 100 false
// flags still allows a true rate of a few percent).
function wilson(part, whole) {
  const p = part / whole, z2 = Z95 * Z95, d = 1 + z2 / whole;
  const center = (p + z2 / (2 * whole)) / d;
  const half = Z95 * Math.sqrt(p * (1 - p) / whole + z2 / (4 * whole * whole)) / d;
  return [Math.max(0, center - half), Math.min(1, center + half)].map(x => Number((x * 100).toFixed(1)));
}
const pctWords = v => (Number.isInteger(v) ? String(v) : v.toFixed(1));
const interval = ([lo, hi]) => `${pctWords(lo)}–${pctWords(hi)}%`;
const validRepo = v => REPO_RE.test(v) && v.split('/').every(seg => seg !== '.' && seg !== '..');
// A repository as the page names it in prose: its name, or owner/name where the name alone says too little.
const FULL_NAME_REPOS = new Set(['mitchellh/vouch', 'modelcontextprotocol/servers']);
const repoName = slug => (FULL_NAME_REPOS.has(slug) ? slug : slug.split('/')[1]);

const TRACKING_PARAM_RE = /^(?:utm_[a-z_]{1,32}|fbclid|gclid|msclkid|mc_[ce]id|ref_src|s)$/;

// The query of /study: format, repo and payee, each at most once; link-tracking parameters ignored; nothing else. An empty value is no value; a value is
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
    if (typeof raw !== 'string') invalidQuery();
    if (TRACKING_PARAM_RE.test(key)) continue;
    if (!QUERY_FIELDS.has(key) || seen.has(key)) invalidQuery();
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

const exhibitLinks = (pr, gitBills = false) => {
  const m = EXHIBIT_PR_RE.exec(pr);
  return {
    gate: gitBills && m ? `/${m[1]}/pull/${m[2]}` : `/gate?pr=${encodeURIComponent(pr)}`,
    github: m ? `https://github.com/${m[1]}/pull/${m[2]}` : null,
  };
};

const COHORT_LABELS = Object.freeze({
  cohort1_calibration: 'Cohort 1 · calibration',
  cohort1_holdout: 'Cohort 1 · holdout',
  cohort2_live_queues: 'Cohort 2 · live queue',
});
// The live-result links under the queue scanner: the first three exhibits, each with what it shows.
const SAMPLE_NOTES = Object.freeze(['caught by Layer 1', 'clean diff, decided by standing', 'a false flag, fixed in v0.9.17']);

const REGIMES = Object.freeze([
  ['unfiltered', 'Unfiltered queue', 'No gate at all.'],
  ['static_layer1_only', 'Layer 1 diff-only check alone', 'The static check from this study, without standing.'],
  ['upfront_cash_bond_only', 'Upfront cash bond only', 'Every author must post a bond before review.'],
  ['competitive_acceptance_houses', 'Competitive acceptance houses', `Reviewers vouch for PRs and are scored on every outcome; a ${EMPIRICAL_STUDY_DATA.simulation_comparison.competitive_acceptance_houses.breaker_threshold_pct}% fault circuit breaker halts careless houses.`],
]);

// Every figure the page computes rather than states: the first edition's three, then the three cohorts' rates, each with
// its 95% Wilson interval where the count is small. A layer that flags nothing has no precision (null), not 0 or 100%.
function derivedFigures() {
  const {sample: s, simulation_comparison: sim, scope, cohort1_balanced_benchmark: c1, cohort2_live_queues: c2, cohort3_blind_holdout: c3} = EMPIRICAL_STUDY_DATA;
  const houses = sim.competitive_acceptance_houses;
  const layer1Rates = (mergedFlagged, merged, rejectedCaught, rejected) => {
    const flags = rejectedCaught + mergedFlagged;
    const clean = merged - mergedFlagged;
    return {
      false_flag_rate_ci95_pct: wilson(mergedFlagged, merged),
      specificity_pct: pct1(clean, merged),
      specificity_ci95_pct: wilson(clean, merged),
      precision_pct: flags ? pct1(rejectedCaught, flags) : null,
      precision_ci95_pct: flags ? wilson(rejectedCaught, flags) : null,
      recall_pct: pct1(rejectedCaught, rejected),
      recall_ci95_pct: wilson(rejectedCaught, rejected),
    };
  };
  const layer1 = release => {
    const r = c1.layer1[release];
    return layer1Rates(r.merged_flagged, c1.merged_prs, r.rejected_caught, c1.maintainer_rejected_prs);
  };
  const l2 = c1.layer2;
  const c3l2 = c3.layer2, c3d = c3l2.default_settings, c3live = c3l2.live_scan_settings;
  const distinctMerged = c1.merged_prs + c2.merged_prs - scope.merged_prs_in_both_cohorts;
  const mergedFlagged = c1.layer1.v0917.merged_flagged + c2.layer1.v0917.merged_rejected;
  return {
    rejected_valid_syntax_pct: Number(pct(s.valid_syntax_rejected_prs, s.maintainer_rejected_prs, 1)),
    houses_zero_capital_merged_pct: Number(pct(houses.zero_capital_legit_merged, houses.zero_capital_legit_total, 2)),
    houses_slop_reduction_vs_unfiltered_pct: Number(((1 - houses.slop_leaked / sim.unfiltered.slop_leaked) * 100).toFixed(1)),
    distinct_merged_prs: distinctMerged,
    merged_flagged_v0917_both_cohorts: mergedFlagged,
    merged_flagged_v0917_ci95_pct: wilson(mergedFlagged, distinctMerged),
    cohort1_rejected_passed_diff_check_pct_v0916: pct1(c1.diff_structure.passed_diff_check.v0916.rejected, c1.maintainer_rejected_prs),
    cohort1_layer1_v0916: layer1('v0916'),
    cohort1_layer1_v0917: layer1('v0917'),
    cohort1_layer2_default_coverage_pct: pct1(l2.default_settings.rejected_blocked + l2.default_settings.rejected_paused, l2.non_collaborator_rejected_prs),
    cohort1_layer2_live_scan_coverage_pct: pct1(l2.live_scan_settings.rejected_blocked + l2.live_scan_settings.rejected_paused, l2.non_collaborator_rejected_prs),
    cohort2_open_paused_pct_v0917: pct1(c2.layer2_open.v0917.paused, c2.open_prs),
    cohort3_layer1_v0918: layer1Rates(c3.layer1.merged_flagged, c3.merged_prs, c3.layer1.rejected_caught, c3.maintainer_rejected_prs),
    cohort3_rejected_passed_diff_check_pct: pct1(c3.diff_structure.passed_diff_check.rejected, c3.maintainer_rejected_prs),
    cohort3_layer2_default_coverage_pct: pct1(c3d.rejected_blocked + c3d.rejected_paused, c3l2.non_collaborator_rejected_prs),
    cohort3_layer2_default_coverage_ci95_pct: wilson(c3d.rejected_blocked + c3d.rejected_paused, c3l2.non_collaborator_rejected_prs),
    cohort3_layer2_default_merged_paused_ci95_pct: wilson(c3d.merged_paused, c3l2.non_collaborator_merged_prs),
    cohort3_layer2_live_scan_coverage_pct: pct1(c3live.rejected_blocked + c3live.rejected_paused, c3l2.non_collaborator_rejected_prs),
    cohort3_layer2_live_scan_coverage_ci95_pct: wilson(c3live.rejected_blocked + c3live.rejected_paused, c3l2.non_collaborator_rejected_prs),
  };
}

// One row of a plain table: a row header, then its cells; `num` names the cells (by index) set as numbers.
const tr = (head, cells, num = []) => `<tr><th scope="row">${head}</th>${cells.map((c, i) => `<td${num.includes(i) ? ' class="num"' : ''}>${c}</td>`).join('')}</tr>`;
const listWords = (items, conj) => (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} ${conj} ${items[items.length - 1]}`);

function renderStudyPage(p, {isGitBillsHost}) {
  const d = p.study;
  const {sample: s, layer1_diff_only: l1, layer2_standing: l2, determinism: det, honesty: hon} = d;
  const sim = EMPIRICAL_STUDY_DATA.simulation_comparison;
  const {scope, cohort1_balanced_benchmark: c1, cohort2_live_queues: c2, cohort3_blind_holdout: c3} = d;
  const tuned = scope.tuned_cohorts;
  const houses = sim.competitive_acceptance_houses, cash = sim.upfront_cash_bond_only;
  const fig = p.derived;
  const install = p.install;
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const ogImage = `${p.origin}/${isGitBillsHost ? 'og/gitbills.png' : 'og.png'}`;
  // The alt text describes the card image itself (the first edition's figures), not this edition's text.
  const ogAlt = isGitBillsHost
    ? 'GitBills PR Gate: block AI PR slop in a 0.41 ms median; 0 of 30 merged PRs flagged across 60 real PRs in 20 OSS repos; crewAI #5951 rejected as slop, astral-sh/uv #23505 clean and paused for a vouch.'
    : 'Valun: credit begins between two. Three agents clearing notes in a loop.';
  const l1Proto = isGitBillsHost ? 'gitbills-slop-gate/2' : l1.protocol;
  const l2Proto = isGitBillsHost ? 'gitbills-gate/1' : c1.layer2.protocol;
  const l2Decision = isGitBillsHost ? 'needs_maintainer_vouch' : l2.decision;
  const vouchCmd = isGitBillsHost ? '/gitbills vouch <sha>' : '/valun vouch';
  const exampleRepo = isGitBillsHost ? GITBILLS_EXAMPLE_REPO : SCAN_EXAMPLE_REPO;

  const c1l1 = c1.layer1, c1l2 = c1.layer2, ds = c1.diff_structure;
  const v16 = c1l1.v0916, v17 = c1l1.v0917;
  const f16 = fig.cohort1_layer1_v0916, f17 = fig.cohort1_layer1_v0917;
  const dflt = c1l2.default_settings, live = c1l2.live_scan_settings;
  const cal = c1.splits.calibration, hold = c1.splits.holdout, h16 = c1.holdout_results.v0916, h17 = c1.holdout_results.v0917;
  const o16 = c2.layer2_open.v0916, o17 = c2.layer2_open.v0917;
  const cross = c1.cross_repo_accounts;
  const lat = c1l1.latency_ms;
  const det16 = c1.determinism.v0916, det17 = c1.determinism.v0917;
  const vouchedLists = c2.vouched_td_lists;
  const ghostty = vouchedLists.find(v => v.repo === 'ghostty-org/ghostty'), vouchList = vouchedLists.find(v => v.repo === 'mitchellh/vouch');
  const defaultCovered = dflt.rejected_blocked + dflt.rejected_paused, liveCovered = live.rejected_blocked + live.rejected_paused;
  const passedRejected16 = ds.passed_diff_check.v0916.rejected, passedRejected17 = ds.passed_diff_check.v0917.rejected;
  const mergedPrsDistinct = fig.distinct_merged_prs;
  const languages = c1.languages.map((l, i) => `${esc(l.language)} (${l.repos}${i === 0 ? ' repos' : ''})`);
  const nameList = slugs => listWords(slugs.map(slug => esc(repoName(slug))), 'and');
  // Cohort 3, the blind holdout: v0.9.18, scored once.
  const c3l1 = c3.layer1, c3l2 = c3.layer2, c3d = c3l2.default_settings, c3live = c3l2.live_scan_settings, c3ds = c3.diff_structure;
  const f3 = fig.cohort3_layer1_v0918;
  const c3Covered = c3d.rejected_blocked + c3d.rejected_paused, c3LiveCovered = c3live.rejected_blocked + c3live.rejected_paused;
  const c3Languages = c3.languages.map((l, i) => `${esc(l.language)} (${l.repos}${i === 0 ? ' repos' : ''})`);
  const c3Replaced = c3.replaced_repos[0];
  const det3 = c3.determinism;
  const calCaught = l1.rejected_caught;
  const prReach = (k, n) => (k === 0 ? `none of ${commas(n)}` : of(k, n));

  const description = `A two-layer PR gate replayed read-only on ${scope.pr_evaluations} evaluations of ${scope.distinct_prs} real PRs in ${scope.distinct_oss_repos} OSS repos. `
    + `${of(passedRejected16, c1.maintainer_rejected_prs)} maintainer-rejected PRs passed its diff-only check, which flagged ${of(fig.merged_flagged_v0917_both_cohorts, mergedPrsDistinct)} merged PRs on v0.9.17; `
    + `standing blocked or paused ${of(defaultCovered, c1l2.non_collaborator_rejected_prs)} rejected PRs from outside each repo's team, at a cost the study reports. `
    + `In a blind holdout of ${c3.total_prs} PRs from ${c3.distinct_oss_repos} unseen repos, v${esc(c3l1.version)} flagged ${of(c3l1.merged_flagged, c3.merged_prs)} merged PRs and caught ${of(c3l1.rejected_caught, c3.maintainer_rejected_prs)} rejected ones.`;
  const scanHref = isGitBillsHost ? `/${exampleRepo}` : `/gate?scan=${encodeURIComponent(SCAN_EXAMPLE_REPO)}`;
  const sampleLinks = d.exhibits.slice(0, SAMPLE_NOTES.length)
    .map((ex, i) => `<a href="${esc(exhibitLinks(ex.pr, isGitBillsHost).gate)}">${esc(ex.pr)} (${esc(SAMPLE_NOTES[i])})</a>`).join(' ');

  // One stacked entry per exhibit (bill.css .index-list), not a wide table: it reads whole on a 320 px phone.
  const exhibitItems = d.exhibits.map((ex, i) => {
    const links = exhibitLinks(ex.pr, isGitBillsHost);
    const shownOutcome = isGitBillsHost && ex.outcome === 'needs_endorsement_or_bond' ? 'needs_maintainer_vouch' : ex.outcome;
    const shownLive = isGitBillsHost && ex.live_outcome_v0917 === 'needs_endorsement_or_bond' ? 'needs_maintainer_vouch' : ex.live_outcome_v0917;
    const runLabel = isGitBillsHost ? 'Open live PR receipt' : 'Re-run it live on /gate';
    return `<li class="index-item"><div>`
      + `<p class="index-meta"><span class="tag">Exhibit ${i + 1}</span> <span class="tag">${esc(ex.layer)}</span> <span class="tag">${esc(COHORT_LABELS[ex.cohort] ?? ex.cohort)}</span> <code>${esc(shownOutcome)}</code></p>`
      + `<h3><code>${esc(ex.pr)}</code></h3><p>${esc(ex.summary)}</p>`
      + `<p class="small">${ex.ground_truth === 'merged' ? 'Merged by its maintainers' : 'Closed unmerged by its maintainers'}. In the study: <code>${esc(shownOutcome)}</code>. Today, on the v0.9.17 live check: <code>${esc(shownLive)}</code>. ${esc(ex.live_note)}</p>`
      + `<p class="small"><a href="${esc(links.gate)}">${runLabel}</a>`
      + `${links.github ? ` · <a href="${esc(links.github)}" rel="noopener noreferrer">View the PR on GitHub</a>` : ''}</p></div></li>`;
  }).join('\n');

  const regimeRows = REGIMES.map(([key, label, note]) => {
    const r = sim[key];
    const lockedOut = r.zero_capital_legit_total - r.zero_capital_legit_merged;
    const merged = `${over(r.zero_capital_legit_merged, r.zero_capital_legit_total)} (${pct(r.zero_capital_legit_merged, r.zero_capital_legit_total, key === 'competitive_acceptance_houses' ? 2 : 1)}%)`;
    return `<tr><th scope="row">${esc(label)}<br><span class="small">${esc(note)}</span></th>`
      + `<td class="num">${over(r.slop_leaked, r.slop_total)} (${r.slop_leakage_pct.toFixed(1)}%)</td>`
      + `<td class="num">${merged}${r.zero_capital_legit_merged === 0 ? `<br><strong>${over(lockedOut, r.zero_capital_legit_total)} locked out</strong>` : ''}</td></tr>`;
  }).join('\n');

  const tailoredNote = isGitBillsHost
    ? (install.customized
      ? `<p class="measure">Tailored for <code>${esc(install.repo)}</code>. <a href="/study">Reset to the example</a>.</p>`
      : '')
    : install.customized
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
<meta property="og:image:type" content="image/png">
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
<p class="eyebrow">${STUDY_PROTOCOL} · Empirical PR-review study · ${scope.pr_evaluations} PR evaluations · ${scope.distinct_prs} distinct PRs · ${scope.distinct_oss_repos} OSS repos · read-only</p>
<h1 id="study-title">${esc(HEADLINE)}</h1>
<p class="lede">We replayed three cohorts of public GitHub pull requests through a two-layer PR gate, read-only. Cohort 1 is a balanced benchmark: ${c1.merged_prs} PRs that maintainers merged and ${c1.maintainer_rejected_prs} they closed without merging, from ${c1.distinct_oss_repos} repos in ${c1.languages.length} languages. Cohort 2 is the live queues of ${c2.distinct_oss_repos} busy repos: ${c2.open_prs} open and ${c2.merged_prs} recently merged PRs. Rejected PRs looked like merged ones: <strong>${of(passedRejected16, c1.maintainer_rejected_prs)}</strong> passed a diff-only check, with a similar median diff size and the same median file count. On v0.9.17 that check flagged <strong>${of(fig.merged_flagged_v0917_both_cohorts, mergedPrsDistinct)}</strong> merged PRs and caught <strong>${of(v17.rejected_caught, c1.maintainer_rejected_prs)}</strong> rejected ones. A second layer, standing, blocked or paused <strong>${of(defaultCovered, c1l2.non_collaborator_rejected_prs)}</strong> rejected PRs from authors outside each repo's team, and, with no vouches on file, paused every merged PR from outside the team as well. We tuned the gate on those two cohorts, so Cohort 3 is a blind holdout: ${c3.total_prs} PRs from ${c3.distinct_oss_repos} repos it had never seen, picked by a rule fixed before any was fetched and scored once on v${esc(c3l1.version)}. There the diff-only check flagged <strong>${of(c3l1.merged_flagged, c3.merged_prs)}</strong> merged PRs and caught <strong>${of(c3l1.rejected_caught, c3.maintainer_rejected_prs)}</strong> rejected ones, and standing paused all ${c3d.rejected_paused} rejected PRs. Here is all of it, including what we got wrong.</p>
<p class="small">Data collected December 2026 · gate releases v0.9.16, v0.9.17 and v0.9.18 · Layer 1 <code>${esc(l1Proto)}</code> · Layer 2 <code>${esc(l2Proto)}</code> · <a href="/study?format=json">this study as JSON</a></p>
</header>

<section class="launch-cta measure" aria-labelledby="scan-head">
<h2 id="scan-head">Scan your own PR queue, live</h2>
<p>Enter a public <code>owner/repo</code>. The PR Gate reads its latest open pull requests through GitHub's API and runs the same two-layer check: no checkout, no login, no LLM calls, nothing posted to the repository.</p>
<form method="get" action="${isGitBillsHost ? '/triage' : '/gate'}" class="pr-form">
<label for="study-scan">Public GitHub repository (owner/repo)</label>
<input name="${isGitBillsHost ? 'repo' : 'scan'}" placeholder="owner/repo" class="pr-input" id="study-scan" type="text" required maxlength="140" pattern="[A-Za-z0-9_.\\-]{1,39}/[A-Za-z0-9_.\\-]{1,100}" title="owner/repo, for example ${esc(exampleRepo)}" autocomplete="off" autocapitalize="off" spellcheck="false">
<button type="submit">Scan open PRs</button>
</form>
<p class="pr-samples"><span>Or open a live result:</span> ${sampleLinks} <a href="${esc(scanHref)}">Scan ${esc(exampleRepo)}</a></p>
</section>

<section class="section" aria-labelledby="findings-head">
<p class="eyebrow">Section 1 · Findings</p>
<h2 id="findings-head">Seven findings from ${scope.pr_evaluations} evaluations of real pull requests</h2>
<ol class="list">
<li><strong>Rejected PRs look like merged ones.</strong> ${of(passedRejected16, c1.maintainer_rejected_prs)} rejected PRs passed the v0.9.16 diff-only check (${of(passedRejected17, c1.maintainer_rejected_prs)} on v0.9.17). Their medians were close to the merged PRs' (${commas(ds.median_diff_bytes.rejected)} vs. ${commas(ds.median_diff_bytes.merged)} bytes of diff, +${ds.median_lines_added.rejected} vs. +${ds.median_lines_added.merged} lines, ${ds.median_files_changed.rejected} vs. ${ds.median_files_changed.merged} files), and ${of(ds.prs_adding_real_test_assertions.rejected, c1.maintainer_rejected_prs)} added real test assertions, against ${of(ds.prs_adding_real_test_assertions.merged, c1.merged_prs)} merged ones.</li>
<li><strong>A diff check can be precise, not broad.</strong> On v0.9.17, Layer 1 flagged ${of(fig.merged_flagged_v0917_both_cohorts, mergedPrsDistinct)} distinct merged PRs across Cohorts 1 and 2, and all ${v17.rejected_caught} of its flags in Cohort 1 were rejected PRs. But it catches only what is visibly wrong in a diff: ${of(v17.rejected_caught, c1.maintainer_rejected_prs)} rejected PRs. Its one false flag on v0.9.16, <code>${esc(v16.false_flag)}</code>, is disclosed below and fixed.</li>
<li><strong>A blind holdout kept the precision and showed the limit.</strong> On ${c3.total_prs} PRs from ${c3.distinct_oss_repos} repos the gate had never seen, chosen by a rule fixed before any was fetched and scored once on v${esc(c3l1.version)} with no rule changes, Layer 1 flagged ${of(c3l1.merged_flagged, c3.merged_prs)} merged PRs (95% upper bound ${pctWords(f3.false_flag_rate_ci95_pct[1])}%) and caught ${of(c3l1.rejected_caught, c3.maintainer_rejected_prs)} rejected ones. ${calCaught} of its ${v17.rejected_caught} Cohort 1 catches came from the ${cal.prs} PRs its rules were tuned on. Standing paused all ${c3d.rejected_paused} rejected PRs, and all ${c3d.merged_paused} merged PRs from outside the team.</li>
<li><strong>Standing covers the rest, and we report its cost.</strong> With default settings, Layer 2 blocked or paused all ${commas(defaultCovered)} rejected PRs from authors outside the repo's team (${of(defaultCovered, c1l2.non_collaborator_rejected_prs)}); the other ${dflt.rejected_collaborators_passed} were stale branches by collaborators of ${nameList(c1l2.collaborator_rejected_repos)}. With no vouches on file, the same replay also paused every merged PR from outside the team (${of(dflt.merged_paused, c1l2.non_collaborator_merged_prs)}). In advisory mode a pause is a note on the PR, not a failed check, and one vouch clears it.</li>
<li><strong>Most rejected PRs came from people new to the repo.</strong> ${of(c1.rejected_author_association.NONE, c1.maintainer_rejected_prs)} rejected PRs came from accounts with no commits or role in the repo. In the ${c2.distinct_oss_repos} live queues, v0.9.17's live-scan settings pause ${of(o17.paused, c2.open_prs)} open PRs: ${o17.paused_first_time_authors} from first-time authors and ${o17.paused_bots} from repo bots outside the allowlist. One more first-time author passes because ghostty's <code>VOUCHED.td</code> vouches for them.</li>
<li><strong>Live queues found mistakes the benchmark missed.</strong> At scan time, v0.9.16 rejected ${of(c2.layer1.v0916.merged_rejected, c2.merged_prs)} merged PRs (two security fixes in one repo) and ${of(c2.layer1.v0916.open_rejected, c2.open_prs)} open PRs, all wrongly. v0.9.17 rejects ${of(c2.layer1.v0917.merged_rejected, c2.merged_prs)} and ${of(c2.layer1.v0917.open_rejected, c2.open_prs)}. We tuned it on that same sample, so this shows known errors fixed, not new evidence.</li>
<li><strong>One answer in three runtimes.</strong> All ${det16.total} Cohort 1 PRs got the same <code>${esc(c1.determinism.digest_field)}</code> from the live server, the npm client and the PyPI client on v0.9.16 (${over(det16.matching, det16.total)}), and again from v0.9.17's server and both clients at the release tag (${over(det17.matching, det17.total)}). All ${det3.total} blind-holdout PRs got the same <code>gate_sha256</code> and <code>slop_gate_sha256</code> from v0.9.18's server and both clients (${over(det3.matching, det3.total)}).</li>
</ol>
<div class="measure">
<ul class="badges">
<li class="badge"><span class="label">Merged PRs flagged by Layer 1</span><span class="index-amount">${of(fig.merged_flagged_v0917_both_cohorts, mergedPrsDistinct)}</span><span class="small">v0.9.17 · Cohorts 1 and 2 · in-sample · 95% upper bound ${pctWords(fig.merged_flagged_v0917_ci95_pct[1])}%</span></li>
<li class="badge"><span class="label">Merged PRs flagged in the blind holdout</span><span class="index-amount">${of(c3l1.merged_flagged, c3.merged_prs)}</span><span class="small">v${esc(c3l1.version)} · ${c3.distinct_oss_repos} unseen repos · 95% upper bound ${pctWords(f3.false_flag_rate_ci95_pct[1])}% · ${of(c3l1.rejected_caught, c3.maintainer_rejected_prs)} rejected caught</span></li>
<li class="badge"><span class="label">Rejected PRs that passed the diff check</span><span class="index-amount">${of(passedRejected16, c1.maintainer_rejected_prs)}</span><span class="small">v0.9.16 · ${of(passedRejected17, c1.maintainer_rejected_prs)} on v0.9.17</span></li>
<li class="badge"><span class="label">Rejected PRs from outside the team, blocked or paused</span><span class="index-amount">${of(defaultCovered, c1l2.non_collaborator_rejected_prs)}</span><span class="small">default settings · ${dflt.rejected_blocked} blocked · ${dflt.rejected_paused} paused · none closed</span></li>
<li class="badge"><span class="label">Open PRs rejected by Layer 1</span><span class="index-amount">${of(c2.layer1.v0917.open_rejected, c2.open_prs)}</span><span class="small">v0.9.17 · ${c2.distinct_oss_repos} live queues · v0.9.16 rejected ${c2.layer1.v0916.open_rejected}, all wrongly</span></li>
<li class="badge"><span class="label">Same digest in three runtimes</span><span class="index-amount">${over(det16.matching, det16.total)}</span><span class="small"><code>${esc(c1.determinism.digest_field)}</code> · server · npm · PyPI</span></li>
<li class="badge"><span class="label">Layer 1 time per PR</span><span class="index-amount">${lat.js_p50} ms</span><span class="small">JS median (v${esc(lat.measured_on)}) · ${lat.python_p50} ms Python · ${c1l1.llm_calls} LLM calls</span></li>
</ul>
</div>
<div class="table-wrap"><table class="plain">
<caption>Study scope · three cohorts · read-only</caption>
<thead><tr><th scope="col">Cohort</th><th scope="col">What it is</th><th scope="col" class="num">PRs</th></tr></thead>
<tbody>
${tr('Cohort 1 · balanced benchmark', [`${c1.merged_prs} merged and ${c1.maintainer_rejected_prs} maintainer-rejected PRs in ${c1.distinct_oss_repos} repos, ${c1.languages.length} languages`, commas(c1.total_prs)], [1])}
${tr('Cohort 1 · calibration', [`The first edition's ${cal.prs} PRs in ${cal.repos} repos; the gate's rules were tuned on these`, commas(cal.prs)], [1])}
${tr('Cohort 1 · holdout', [`${hold.prs} PRs in ${hold.repos} more repos, never seen by v${esc(hold.unseen_by_version)}`, commas(hold.prs)], [1])}
${tr('Cohort 2 · live queues', [`${c2.open_prs} open and ${c2.merged_prs} recently merged PRs in ${c2.distinct_oss_repos} busy repos`, commas(c2.total_prs)], [1])}
${tr('Cohorts 1 and 2', [`${commas(tuned.distinct_prs)} distinct PRs (${scope.merged_prs_in_both_cohorts} merged PRs were drawn by both cohorts) in ${tuned.distinct_oss_repos} distinct repos (${scope.repos_in_both_cohorts.length} in both); the gate was tuned on them`, commas(tuned.pr_evaluations)], [1])}
${tr('Cohort 3 · blind holdout', [`${c3.merged_prs} merged and ${c3.maintainer_rejected_prs} maintainer-rejected PRs in ${c3.distinct_oss_repos} new repos, ${c3.languages.length} languages, scored once on v${esc(c3l1.version)}`, commas(c3.total_prs)], [1])}
${tr('All three cohorts', [`${commas(scope.distinct_prs)} distinct PRs in ${scope.distinct_oss_repos} distinct repos; Cohort 3 shares no PR and no repo with the other two`, commas(scope.pr_evaluations)], [1])}
</tbody>
</table></div>
<div class="note">
<span class="label">Plain-English honesty box</span>
<p><strong>Why Layer 1 stops at ${of(v17.rejected_caught, c1.maintainer_rejected_prs)}.</strong> Layer 1 reads only the diff: changed paths, added lines, and known AI-tool artifacts such as a newly committed root CLAUDE md instruction file. It decided each PR in a ${lat.js_p50} ms median on ${esc(l1.runtime)} with ${c1l1.llm_calls} LLM calls, and on v0.9.17 it flagged ${of(fig.merged_flagged_v0917_both_cohorts, mergedPrsDistinct)} merged PRs. That precision has a price: ${of(passedRejected16, c1.maintainer_rejected_prs)} rejected PRs passed it, so a rule strict enough to reject them from the diff alone would start rejecting good PRs too. Outside the ${cal.prs} calibration PRs it catches even less: ${of(h17.rejected_caught, hold.rejected_prs)} rejected PRs in Cohort 1's holdout, and ${prReach(c3l1.rejected_caught, c3.maintainer_rejected_prs)} in the blind holdout.</p>
<p><strong>Why Layer 2 pauses instead of closing.</strong> What Layer 1 lets through is decided by standing, not by guessing: a maintainer's own PR, a collaborator's <code>${esc(vouchCmd)}</code> pinned to the PR's commit, a listing in the repo's <code>VOUCHED.td</code>, a peer co-sign or a verified merge record passes${isGitBillsHost ? '' : ' with no bond'}, and anything else gets <code>${esc(l2Decision)}</code>. ${esc(l2.advisory_note)} One vouch moves a good newcomer on.</p>
</div>
</section>

<section class="section" aria-labelledby="cohort1-head">
<p class="eyebrow">Section 2 · Cohort 1</p>
<h2 id="cohort1-head">Cohort 1: ${c1.total_prs} PRs, ${c1.distinct_oss_repos} repos, ${c1.languages.length} languages, half merged and half rejected</h2>
<p class="measure">The ${c1.distinct_oss_repos} repos span ${listWords(languages, 'and')}. They include three that keep a <code>VOUCHED.td</code> contributor list (${nameList(c1.vouched_td_repos)}) and eight with written policies on AI-generated contributions (${nameList(c1.written_ai_policy_repos)}). The first edition's ${cal.prs} PRs come first; for the ${hold.prs} new ones, per-repository quotas were fixed in the fetch script before any of them was scored, and each repo's recently closed PRs were read newest first, labelled rejections first. <strong>Merged</strong> means a maintainer merged it. <strong>Rejected</strong> means it was closed without a merge commit by someone other than its author, or labelled as rejected: unsolicited features, policy closes and stale branches count, not only slop.</p>
<h3>Diffs alone do not separate them</h3>
<div class="table-wrap"><table class="plain">
<caption>What the diff shows · merged vs. rejected · medians are nearest-rank p50</caption>
<thead><tr><th scope="col">Measure</th><th scope="col" class="num">Merged</th><th scope="col" class="num">Rejected</th></tr></thead>
<tbody>
${tr('Passed the diff-only check, v0.9.16', [of(ds.passed_diff_check.v0916.merged, c1.merged_prs), of(ds.passed_diff_check.v0916.rejected, c1.maintainer_rejected_prs)], [0, 1])}
${tr('Passed the diff-only check, v0.9.17', [of(ds.passed_diff_check.v0917.merged, c1.merged_prs), of(ds.passed_diff_check.v0917.rejected, c1.maintainer_rejected_prs)], [0, 1])}
${tr('Median diff size', [`${commas(ds.median_diff_bytes.merged)} B`, `${commas(ds.median_diff_bytes.rejected)} B`], [0, 1])}
${tr('Median lines added', [`+${ds.median_lines_added.merged}`, `+${ds.median_lines_added.rejected}`], [0, 1])}
${tr('Median files changed', [String(ds.median_files_changed.merged), String(ds.median_files_changed.rejected)], [0, 1])}
${tr('Added real test assertions', [of(ds.prs_adding_real_test_assertions.merged, c1.merged_prs), of(ds.prs_adding_real_test_assertions.rejected, c1.maintainer_rejected_prs)], [0, 1])}
</tbody>
</table></div>
<p class="measure">Who sent them is a different story, and it has to be read with care. ${of(c1.rejected_author_association.NONE, c1.maintainer_rejected_prs)} rejected PRs came from accounts GitHub lists with no commits or role in the repo (<code>NONE</code>), ${c1.rejected_author_association.CONTRIBUTOR} from returning contributors and ${c1.rejected_author_association.COLLABORATOR} from collaborators. We do not set that against the merged PRs: GitHub reports an author's standing as it is today, and merging a PR is itself what makes its author a contributor.</p>
<h3>Layer 1 (<code>${esc(l1Proto)}</code>): precise, not broad</h3>
<div class="table-wrap"><table class="plain">
<caption>Layer 1 · diff only · ${c1l1.llm_calls} LLM calls · 95% Wilson intervals</caption>
<thead><tr><th scope="col">Measure</th><th scope="col" class="num">v0.9.16</th><th scope="col" class="num">v0.9.17</th></tr></thead>
<tbody>
${tr('Merged PRs flagged (false flags)', [of(v16.merged_flagged, c1.merged_prs), of(v17.merged_flagged, c1.merged_prs)], [0, 1])}
${tr('Merged PRs left alone (specificity)', [`${f16.specificity_pct.toFixed(1)}% (${interval(f16.specificity_ci95_pct)})`, `${f17.specificity_pct.toFixed(1)}% (${interval(f17.specificity_ci95_pct)})`], [0, 1])}
${tr('Rejected PRs caught (recall)', [of(v16.rejected_caught, c1.maintainer_rejected_prs), of(v17.rejected_caught, c1.maintainer_rejected_prs)], [0, 1])}
${tr('Flags that were right (precision)', [`${of(v16.rejected_caught, v16.rejected_caught + v16.merged_flagged)} · ${f16.precision_pct.toFixed(1)}% (${interval(f16.precision_ci95_pct)})`, `${of(v17.rejected_caught, v17.rejected_caught + v17.merged_flagged)} · ${f17.precision_pct.toFixed(1)}% (${interval(f17.precision_ci95_pct)})`], [0, 1])}
</tbody>
</table></div>
<div class="note caution">
<span class="label">What changed, and what we got wrong</span>
<p><strong>The one false flag.</strong> v0.9.16 rejected <code>${esc(v16.false_flag)}</code>, a merged <code>chore(...)</code> PR that updated stale code comments. Vite's pull-request template holds an HTML comment with the example text <code>fixes #123</code>, which the gate read as a claim to fix an issue, and its comment-only rule (<code>${esc(v16.false_flag_rule)}</code>) lacked the exemption for hygiene titles that a sibling rule had. v0.9.17 strips HTML comments in one linear pass before it looks for such claims, and adds the exemption.</p>
<p><strong>One catch moved to Layer 2.</strong> After maintainers' own edits were flagged in the live queues (Cohort 2), v0.9.17 also stopped flagging edits to files a repo already tracks. One rejected PR here edited a patch file its repo already tracked: v0.9.16 caught it, and v0.9.17 leaves it to Layer 2, which pauses it. A backtest of the HTML-comment fix alone kept all ${c1l1.html_comment_fix_backtest_rejected_caught} catches (${over(c1l1.html_comment_fix_backtest_rejected_caught, c1l1.html_comment_fix_backtest_rejected_caught)}); the shipped release scores ${over(v17.rejected_caught, v17.rejected_caught)}.</p>
<p><strong>Read the v0.9.17 column as in-sample.</strong> Its fixes were written after we saw these errors. The out-of-sample test is v0.9.16 on the ${hold.prs}-PR holdout below.</p>
</div>
<h3>Layer 2 (<code>${esc(l2Proto)}</code>): standing decides what the diff cannot</h3>
<div class="table-wrap"><table class="plain">
<caption>Layer 2 · v${esc(c1l2.version)} · cold replay: ${isGitBillsHost ? 'no vouches or co-signs on file' : 'no vouches, endorsements, passports or bonds on file'}</caption>
<thead><tr><th scope="col">Measure</th><th scope="col">Default settings</th><th scope="col">Live-scan settings</th></tr></thead>
<tbody>
${tr('Used by', ['The installed GitHub Action and <code>POST /pilot/v1/gate/evaluate</code>', isGitBillsHost ? 'Live queue triage (<code>/triage</code>) and PR receipts (<code>/owner/repo/pull/N</code>)' : 'The live queue scan (<code>?scan=</code>) and the live PR check (<code>/gate?pr=</code>)'])}
${tr('Rejected PRs from outside the team, blocked or paused', [`${of(defaultCovered, c1l2.non_collaborator_rejected_prs)} (${dflt.rejected_blocked} blocked, ${dflt.rejected_paused} paused)`, `${of(liveCovered, c1l2.non_collaborator_rejected_prs)} (${live.rejected_blocked} blocked, ${live.rejected_paused} paused)`])}
${tr('Merged PRs from outside the team, paused for a vouch', [of(dflt.merged_paused, c1l2.non_collaborator_merged_prs), 'Not measurable after the merge'])}
${tr('Team PRs passed (collaborators and members)', [`${dflt.rejected_collaborators_passed} rejected · ${dflt.merged_collaborators_passed} merged`, `${live.rejected_collaborators_passed} rejected · ${dflt.merged_collaborators_passed} merged`])}
</tbody>
</table></div>
<p class="measure">A cold replay has nothing on file to vouch for anyone, so the default holds every PR from outside the team that Layer 1 lets through: ${dflt.rejected_paused} rejected ones, and all ${dflt.merged_paused} merged ones too. That pause is advisory: nothing is closed or failed, and one collaborator's <code>${esc(vouchCmd)}</code> moves a good PR on. The live scan adds two fast tracks, returning contributors (GitHub's <code>CONTRIBUTOR</code>: the author already has commits in the repo) and eight known maintenance bots. Here they cost coverage: ${live.rejected_returning_contributors_passed} rejected PRs came from returning contributors and would pass. Their benefit cannot be measured on merged PRs after the fact, because a merge makes its author a contributor; the live queues of Cohort 2 measure it instead. The installed Action keeps both fast tracks off.</p>
<h3>Calibration and holdout</h3>
<p class="measure">The first edition of this study used ${cal.prs} PRs from ${cal.repos} repos, and the gate's rules were tuned on them. Cohort 1 adds ${hold.prs} PRs from ${hold.repos} repos that v${esc(hold.unseen_by_version)} had never seen. The calibration results are the same on v0.9.16 and v0.9.17.</p>
<div class="table-wrap"><table class="plain">
<caption>Calibration (first edition) vs. holdout · Layer 1 and default Layer 2</caption>
<thead><tr><th scope="col">Measure</th><th scope="col" class="num">Calibration · ${cal.prs} PRs, ${cal.repos} repos</th><th scope="col" class="num">Holdout · ${hold.prs} PRs, ${hold.repos} repos</th></tr></thead>
<tbody>
${tr('Merged PRs flagged by Layer 1', [of(l1.merged_flagged, s.merged_prs), `${of(h16.merged_flagged, hold.merged_prs)} (v0.9.16) · ${of(h17.merged_flagged, hold.merged_prs)} (v0.9.17)`], [0, 1])}
${tr('Rejected PRs caught by Layer 1', [of(l1.rejected_caught, s.maintainer_rejected_prs), `${of(h16.rejected_caught, hold.rejected_prs)} (v0.9.16) · ${of(h17.rejected_caught, hold.rejected_prs)} (v0.9.17)`], [0, 1])}
${tr(`Rejected PRs paused by Layer 2 (<code>${esc(l2Decision)}</code>)`, [of(l2.remaining_rejected_paused, s.maintainer_rejected_prs), `${of(h16.rejected_paused, hold.rejected_prs)} (v0.9.16) · ${of(h17.rejected_paused, hold.rejected_prs)} (v0.9.17)`], [0, 1])}
${tr('Rejected PRs passed as team PRs', [of(s.maintainer_rejected_prs - l1.rejected_caught - l2.remaining_rejected_paused, s.maintainer_rejected_prs), of(h17.rejected_collaborators_passed, hold.rejected_prs)], [0, 1])}
${tr('Rejected PRs with valid syntax (the first edition\'s measure)', [of(s.valid_syntax_rejected_prs, s.maintainer_rejected_prs), 'Not measured'], [0, 1])}
${tr('Median time per PR, as first measured', [`${l1.median_latency_ms} ms`, `${lat.js_p50} ms over all ${c1.total_prs} (v${esc(lat.measured_on)})`], [0, 1])}
</tbody>
</table></div>
<h3>Seven accounts in two repos each</h3>
<p class="measure">We never filtered by author, yet ${cross.accounts} accounts turned up in two different repos of Cohort 1, ${cross.in_two_languages} of them in two languages. ${cross.rejected_in_both_repos} had PRs rejected in both repos. ${cross.merged_in_one_rejected_in_another} had a PR merged in one repo and another rejected elsewhere, which is why the gate scores each PR on its own instead of trusting or blocking people for good. With default settings the gate blocked ${cross.rejected_blocked_default} and paused ${cross.rejected_paused_default} of their ${cross.rejected_prs} rejected PRs. We do not name these accounts: the pattern matters, not the people.</p>
</section>

<section class="section" aria-labelledby="cohort2-head">
<p class="eyebrow">Section 3 · Cohort 2</p>
<h2 id="cohort2-head">Cohort 2: ${c2.total_prs} PRs from ${c2.distinct_oss_repos} live maintainer queues</h2>
<p class="measure">A benchmark cannot show what a maintainer would see today, so we also read live queues: up to 5 of each repo's most recently updated open PRs (the order the live scan uses) and up to 3 of its most recently merged ones, a rule fixed before any diff was read. That gave ${c2.open_prs} open and ${c2.merged_prs} merged PRs in ${nameList(c2.repos)}. ${c2.too_large_not_evaluated} more PRs could not be read: GitHub refuses diffs over 300 files.</p>
<div class="table-wrap"><table class="plain">
<caption>Live queues · the same ${c2.total_prs} diffs · live-scan settings</caption>
<thead><tr><th scope="col">Measure</th><th scope="col" class="num">v0.9.16, at scan time</th><th scope="col" class="num">v0.9.17</th></tr></thead>
<tbody>
${tr('Merged PRs rejected by Layer 1', [of(c2.layer1.v0916.merged_rejected, c2.merged_prs), of(c2.layer1.v0917.merged_rejected, c2.merged_prs)], [0, 1])}
${tr('Open PRs rejected by Layer 1', [`${of(c2.layer1.v0916.open_rejected, c2.open_prs)} (${c2.layer1.v0916.open_rejected_that_were_slop} were slop)`, of(c2.layer1.v0917.open_rejected, c2.open_prs)], [0, 1])}
${tr('Open PRs paused by Layer 2', [of(o16.paused, c2.open_prs), of(o17.paused, c2.open_prs)], [0, 1])}
${tr('Of those, first-time authors', [String(o16.paused_first_time_authors), String(o17.paused_first_time_authors)], [0, 1])}
${tr('Of those, team members, regulars and bots', [String(o16.paused_returning_contributors + o16.paused_private_members + o16.paused_bots), `${o17.paused_bots} bots`], [0, 1])}
${tr('PRs too large to read', [`${c2.too_large_not_evaluated}, dropped silently`, `${c2.too_large_not_evaluated}, listed as too large`], [0, 1])}
</tbody>
</table></div>
<p class="measure">Merged PRs held at Layer 2 fell from ${of(c2.layer2_merged.v0916_paused, c2.merged_prs)} to ${of(c2.layer2_merged.v0917_paused, c2.merged_prs)}, all of them repo bots outside the allowlist; read that with the same care as above, since a merge makes its author a contributor.</p>
<h3>What ${c2.distinct_oss_repos} live queues taught the gate</h3>
<ol class="list">
<li><strong>Tracked agent files are maintenance.</strong> ${of(c2.repo_files.root_claude_md, c2.repos_profiled)} repos we profiled keep a root <code>CLAUDE.md</code> and ${c2.repo_files.claude_dir} a <code>.claude/</code> folder, on purpose. v0.9.16 rejected maintainers' own edits to them: 3 of the 4 open PRs in modelcontextprotocol/servers and 1 in bun. v0.9.17 counts only agent files a PR newly adds; a drive-by new root instruction file is still rejected, as Exhibit 1 shows.</li>
<li><strong>A conditional skip is not sabotage.</strong> Two merged security fixes in modelcontextprotocol/servers add a <code>@pytest.mark.skipif(</code> whose condition sits on the next line, and v0.9.16 read each as an introduced test skip and rejected it. v0.9.17 treats <code>skipif</code>, <code>skipIf</code> and <code>skipUnless</code> as conditional unless the condition is a literal true value on the same line.</li>
<li><strong>Fake keys in test fixtures are not leaks.</strong> A first-time contributor's crewAI test fixture held key-shaped values explicitly marked as fake, and v0.9.16's scan labelled the PR as leaking a secret. v0.9.17 skips such values in test and fixture paths when they carry an explicit fake marker or are only words; a realistic key in a test file is still rejected.</li>
<li><strong>Read the repo's own trust list.</strong> ${c2.repo_files.vouched_td} of the ${c2.repos_profiled} repos keep a <code>VOUCHED.td</code> (ghostty: ${commas(ghostty.vouched)} vouched, ${ghostty.denounced} denounced; mitchellh/vouch: ${vouchList.vouched} vouched). v0.9.16's scan ignored it and asked ghostty for vouches it had already given. v0.9.17's scan reads <code>VOUCHED.td</code> from the default branch, never from the PR head, and a denouncement overrides every pass.</li>
<li><strong>Returning contributors and bots are not newcomers.</strong> At scan time the live scan paused ${o16.paused_returning_contributors} open PRs from returning contributors, ${o16.paused_private_members} from maintainers whose org membership is private (GitHub shows them as contributors) and ${o16.paused_bots} from the repos' own bots. v0.9.17's live scan fast-tracks GitHub's <code>CONTRIBUTOR</code> and eight known maintenance bots; ${o17.paused_bots} repo-specific bots still pause until someone vouches.</li>
<li><strong>A static hint worth a reviewer's eye.</strong> One open cline PR builds a <code>cmd /s /c</code> command line from an interpolated file path, and cmd still expands <code>%VAR%</code> inside quotes. Across the ${c2.total_prs} PRs, the ${c2.deep_checks.rules} deep checks behind the Diff X-Ray (<code>/check</code>) now score signals on ${c2.deep_checks.prs_with_scored_signals_v0917} PRs, all real patterns (that one, two PRs pinning Actions to tags and one line too long to scan), down from ${c2.deep_checks.prs_with_signals_v0916} PRs, most of them misfires, before tuning.</li>
<li><strong>A burst is a queue-level signal.</strong> fastapi's queue held four small docs PRs, one file each, from one new account in about an hour. Each is fine on its own, so Layer 1 scored all four clean, and Layer 2 paused all four as first-time PRs; queue-level triage (<code>/triage</code>) batches multi-PR bursts across the open queue.</li>
<li><strong>Oversized PRs must not vanish.</strong> GitHub refuses diffs over 300 files. v0.9.16's scan dropped those ${c2.too_large_not_evaluated} PRs without a word; v0.9.17 lists them as too large to scan.</li>
</ol>
<p class="measure">Read the v0.9.17 column as in-sample too: every fix above was written from this cohort. Re-run on v0.9.17, the ${cal.prs} calibration PRs give the first edition's results again (${of(l1.merged_flagged, s.merged_prs)} merged flagged, ${of(l1.rejected_caught, s.maintainer_rejected_prs)} rejected caught).</p>
</section>

<section class="section" aria-labelledby="holdout-head">
<p class="eyebrow">Section 4 · Cohort 3</p>
<h2 id="holdout-head">Cohort 3: a blind holdout of ${c3.total_prs} PRs from ${c3.distinct_oss_repos} repos the gate had never seen, scored once</h2>
<p class="measure">Every fix in v0.9.17 was written from Cohorts 1 and 2, so its results there are in-sample. For this edition we fixed ${c3.distinct_oss_repos} new repos and a sampling rule before fetching a single PR from them, and recorded both by hash. None of the ${tuned.distinct_oss_repos} earlier repos is among them, and they span ${listWords(c3Languages, 'and')}: ${listWords(c3.repos.map(esc), 'and')}. From each we took the 2 newest merged PRs and the 2 newest rejected ones created from December 2025 through November 2026, by authors outside the repo's owners and members, skipping bots, drafts and diffs of 250,000 bytes or more. <strong>Rejected</strong> is stricter here than in Cohort 1: GitHub's record shows that a person other than the author closed the PR without merging it, and not by a commit; a label or a bot close alone does not count. ${esc(c3Replaced.repo)} had ${esc(c3Replaced.reason)}, so the rule replaced it with ${esc(c3Replaced.replaced_by)} before anything was scored. Then we ran v${esc(c3l1.version)} once, in three runtimes. Its detection rules are v${esc(c3.detection_rules_as_of)}'s, and no rule was changed after scoring.${scope.later_rule_changes.map(ch => ` Since then, v${esc(ch.version)} has widened <code>${esc(ch.rule)}</code>, one of the ${c2.deep_checks.rules} static checks behind the Diff X-Ray, so it also catches a tag or branch pin followed by a YAML comment. Re-run on the frozen diffs of all ${commas(ch.rescanned_evaluations)} evaluations, it changes ${ch.results_changed === 0 ? 'no result in any cohort' : `${commas(ch.results_changed)} results`}; neither layer of the gate reads it.`).join('')}</p>
<div class="table-wrap"><table class="plain">
<caption>Blind holdout · v${esc(c3l1.version)} · scored once · 95% Wilson intervals</caption>
<thead><tr><th scope="col">Measure</th><th scope="col" class="num">Result</th><th scope="col" class="num">95% interval</th></tr></thead>
<tbody>
${tr('Merged PRs flagged by Layer 1 (false flags)', [of(c3l1.merged_flagged, c3.merged_prs), interval(f3.false_flag_rate_ci95_pct)], [0, 1])}
${tr('Rejected PRs caught by Layer 1 (recall)', [of(c3l1.rejected_caught, c3.maintainer_rejected_prs), interval(f3.recall_ci95_pct)], [0, 1])}
${tr('Rejected PRs from outside the team, blocked or paused (default settings)', [`${of(c3Covered, c3l2.non_collaborator_rejected_prs)} (${c3d.rejected_blocked} blocked, ${c3d.rejected_paused} paused)`, interval(fig.cohort3_layer2_default_coverage_ci95_pct)], [0, 1])}
${tr('Merged PRs from outside the team, paused for a vouch (default settings)', [of(c3d.merged_paused, c3l2.non_collaborator_merged_prs), interval(fig.cohort3_layer2_default_merged_paused_ci95_pct)], [0, 1])}
${tr('Rejected PRs still paused with the live scan\'s fast tracks on', [of(c3LiveCovered, c3l2.non_collaborator_rejected_prs), interval(fig.cohort3_layer2_live_scan_coverage_ci95_pct)], [0, 1])}
</tbody>
</table></div>
<p class="measure">The precision held: Layer 1 flagged no merged PR in ${c3.distinct_oss_repos} code bases it had never seen, though ${commas(c3.merged_prs)} PRs still allow a true false-flag rate up to ${pctWords(f3.false_flag_rate_ci95_pct[1])}%. The catches did not: no rule fired on any of the ${commas(c3.total_prs)} PRs, not even below the threshold. In their diffs, the rejected PRs looked like the merged ones. All ${c3ds.passed_diff_check.rejected} passed the diff-only check, with a median of ${commas(c3ds.median_diff_bytes.rejected)} bytes of diff against ${commas(c3ds.median_diff_bytes.merged)} for merged PRs, +${c3ds.median_lines_added.rejected} against +${c3ds.median_lines_added.merged} lines, ${c3ds.median_files_changed.rejected} against ${c3ds.median_files_changed.merged} files, and ${of(c3ds.prs_adding_real_test_assertions.rejected, c3.maintainer_rejected_prs)} adding real test assertions against ${of(c3ds.prs_adding_real_test_assertions.merged, c3.merged_prs)} merged ones.</p>
<div class="table-wrap"><table class="plain">
<caption>Layer 1 in and out of sample · what the rules were tuned on, and what they had never seen</caption>
<thead><tr><th scope="col">Sample</th><th scope="col" class="num">Merged PRs flagged</th><th scope="col" class="num">Rejected PRs caught</th></tr></thead>
<tbody>
${tr(`Calibration · the first edition's ${cal.prs} PRs, which the rules were tuned on`, [of(l1.merged_flagged, s.merged_prs), of(l1.rejected_caught, s.maintainer_rejected_prs)], [0, 1])}
${tr('Cohort 1 holdout · v0.9.16, before it was seen', [of(h16.merged_flagged, hold.merged_prs), of(h16.rejected_caught, hold.rejected_prs)], [0, 1])}
${tr('Cohort 1 holdout · v0.9.17, after one fix written from it', [of(h17.merged_flagged, hold.merged_prs), of(h17.rejected_caught, hold.rejected_prs)], [0, 1])}
${tr(`Cohort 3 · blind holdout · v${esc(c3l1.version)}, scored once`, [of(c3l1.merged_flagged, c3.merged_prs), of(c3l1.rejected_caught, c3.maintainer_rejected_prs)], [0, 1])}
</tbody>
</table></div>
<p class="measure">Standing did in Cohort 3 what it does in any cold replay. With no vouches on file it paused all ${c3d.rejected_paused} rejected PRs, every one from outside the team (${c3.rejected_author_association.NONE} from accounts with no commits or role in the repo, ${c3.rejected_author_association.CONTRIBUTOR} from returning contributors), and it paused all ${c3d.merged_paused} merged PRs from outside the team as well; the ${c3d.merged_collaborators_passed} merged PRs by collaborators passed. With the live scan's fast tracks on, the ${c3live.rejected_returning_contributors_passed} rejected PRs from returning contributors would pass. On repos the gate has never seen, its protection is the pause, and so is its cost: a good newcomer waits for one vouch.</p>
<p class="measure">The server and the JS and Python clients at the v${esc(c3l1.version)} tag returned the same <code>gate_sha256</code> and <code>slop_gate_sha256</code> for all ${det3.total} PRs, with the live scan's fast tracks off and on (${over(det3.matching, det3.total)}).</p>
</section>

<section class="section" aria-labelledby="exhibits-head">
<p class="eyebrow">Section 5 · Exhibits and parity</p>
<h2 id="exhibits-head">Verifiable exhibits and ${over(det16.matching, det16.total)} cross-language parity</h2>
<p class="measure">Four public PRs: a Layer 1 catch, a Layer 2 decision, and two merged PRs an earlier release got wrong. Each live link re-runs today's gate on the public PR with the live-scan settings, so you can compare its decision with the study's; every live result also prints its <code>${esc(det.digest_field)}</code>.</p>
<ol class="index-list" aria-label="Exhibits">
${exhibitItems}
</ol>
<h3>${over(det16.matching, det16.total)}: the same digest in three runtimes</h3>
<p class="measure">All ${det16.total} Cohort 1 PRs produced the same <code>${esc(c1.determinism.digest_field)}</code> on the ${esc(listWords(det16.runtimes, 'and'))}: <strong>${over(det16.matching, det16.total)}</strong> matching. On v0.9.17 the server and the JS and Python clients at the release tag agree on all ${det17.total} again (${over(det17.matching, det17.total)}), with the live scan's fast tracks off and on. On v0.9.18 they agree on all ${det3.total} blind-holdout PRs, for both <code>gate_sha256</code> and <code>slop_gate_sha256</code> (${over(det3.matching, det3.total)}). The first edition's check covered ${det.total_cases} cases (the ${det.real_prs} real PRs plus a ${det.synthetic_corpus}-case synthetic corpus) in ${esc(listWords(det.runtimes, 'and'))}: ${over(det.matching_cases, det.total_cases)}. A gate decision can be re-derived with either client and checked against the server's.</p>
<div class="table-wrap"><table class="plain">
<caption>Determinism check · digest field ${esc(det.digest_field)}</caption>
<thead><tr><th scope="col">Run</th><th scope="col">Runtimes</th><th scope="col" class="num">Matching</th></tr></thead>
<tbody>
${tr('Cohort 1 · v0.9.16', [det16.runtimes.map(esc).join(' · '), over(det16.matching, det16.total)], [1])}
${tr('Cohort 1 · v0.9.17', [det17.runtimes.map(esc).join(' · '), over(det17.matching, det17.total)], [1])}
${tr('Cohort 3 · v0.9.18', [`${det3.runtimes.map(esc).join(' · ')} · also <code>slop_gate_sha256</code>`, over(det3.matching, det3.total)], [1])}
${tr('First edition', [`${det.real_prs} real PRs + ${det.synthetic_corpus} synthetic corpus cases · ${det.runtimes.map(esc).join(' · ')}`, over(det.matching_cases, det.total_cases)], [1])}
</tbody>
</table></div>
</section>

${isGitBillsHost ? '' : `<section class="section" aria-labelledby="sim-head">
<p class="eyebrow">Section 6 · Model</p>
<h2 id="sim-head">Why upfront cash bonds fail, and how /valun vouch and acceptance houses solve it</h2>
<p><span class="tag example">SIMULATED MODEL · SEED ${sim.seed} · NOT LIVE ACTIVITY</span></p>
<p class="small">${commas(sim.total_synthetic_prs)} synthetic PRs · separate from the ${scope.pr_evaluations}-evaluation study · never counted in it</p>
<p class="measure">The study measures today's gate. What happens at scale when every newcomer must post a cash bond, or when reviewers vouch and are scored for it, is a modelling question, so we answered it separately: ${commas(sim.total_synthetic_prs)} synthetic PRs, of which ${commas(cash.slop_total)} are slop and ${commas(cash.zero_capital_legit_total)} are legitimate PRs from zero-capital authors (no money to post a bond), seed ${sim.seed}. These are model outputs, not observations. The model is calibrated to the first edition: its diff-only regime lets ${sim.static_layer1_only.slop_leakage_pct.toFixed(1)}% of slop through, the same share as the ${of(l2.remaining_rejected_paused, s.maintainer_rejected_prs)} rejected PRs Layer 1 let through there, so that row restates the study rather than confirming it.</p>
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
`}
<section class="section" aria-labelledby="install-head">
<p class="eyebrow">Section ${isGitBillsHost ? '6' : '7'} · Install</p>
<h2 id="install-head">15-second maintainer install (zero checkout · zero API key · zero secrets)</h2>
<p class="measure">One workflow file, pinned to <code>${isGitBillsHost ? 'fitzss/gitbills' : 'fitzss/valun-open'}</code> <code>v${esc(p.client_version)}</code> by its full commit SHA, so a moved tag never changes the code that runs. It runs on <code>pull_request_target</code>, reads each PR's diff through GitHub's API, and never checks out or runs the PR's code. No API key and no secrets: it uses only the workflow's built-in GitHub permissions (<code>contents: read</code>, <code>pull-requests: write</code>). It starts in advisory mode: Layer 1 slop fails the check, each PR keeps one scorecard comment, nothing is auto-closed, and a collaborator's <code>${esc(vouchCmd)}</code> comment fast-tracks a clean newcomer. Its Layer 2 uses the default settings measured in Cohort 1.</p>
<ol class="list">
<li>Save the workflow below as <code>${esc(install.workflow_path)}</code>.</li>
<li>Commit it to your default branch. <code>pull_request_target</code> workflows run from there, so a fork cannot change the gate it is checked by.</li>
<li>Open or update a pull request: the gate keeps one scorecard comment on it, and the job's outputs carry the decision and its <code>gate-sha256</code>.</li>
</ol>
<pre class="bill-cmd" aria-label="${esc(install.workflow_path)}"><code>${esc(install.workflow_yaml)}</code></pre>
<h3>${isGitBillsHost ? 'Or run the preflight locally with uv' : 'Or let the CLI write a standalone version to the same path'}</h3>
<pre class="bill-cmd"><code>${esc(install.init_command)}</code></pre>
${tailoredNote}
${isGitBillsHost ? '' : `<form method="get" action="/study" class="pr-form measure">
<label for="study-repo">Your repository (owner/repo)</label>
<input class="pr-input" id="study-repo" name="repo" type="text" maxlength="140" pattern="[A-Za-z0-9_.\\-]{1,39}/[A-Za-z0-9_.\\-]{1,100}" placeholder="owner/repo" value="${install.customized ? esc(install.repo) : ''}" autocomplete="off" autocapitalize="off" spellcheck="false">
<label for="study-payee">Your Valun handle (the workflow's payee)</label>
<input class="pr-input" id="study-payee" name="payee" type="text" maxlength="24" pattern="vp_[0-9a-f]{12}|[a-z][a-z0-9_\\-]{2,23}" placeholder="your-handle" value="${install.customized ? esc(install.payee) : ''}" autocomplete="off" autocapitalize="off" spellcheck="false">
<button type="submit">Tailor the workflow</button>
</form>`}
${isGitBillsHost
  ? '<p class="cta"><a class="btn primary" href="/app">Install GitHub App</a> <a class="btn" href="/triage">PR Queue Triage</a> <a class="btn" href="/contributors">Contributor Track Records</a> <a class="btn" href="/report">Field Report</a> <a class="btn" href="/study?format=json">This study as JSON</a></p>'
  : '<p class="cta"><a class="btn primary" href="/gate">Open the PR Gate</a> <a class="btn" href="/houses">Acceptance House Observatory</a> <a class="btn" href="/tab">Agent Tabs</a> <a class="btn" href="/study?format=json">This study as JSON</a></p>'}
</section>

<section class="section" aria-labelledby="honesty-head">
<p class="eyebrow">Evidence honesty</p>
<h2 id="honesty-head">What this evidence is, and what it is not</h2>
<div class="table-wrap"><table class="plain">
<caption>Scope and limits</caption>
<tbody>
${tr('Who measured', [isGitBillsHost
  ? `The team that builds this gate ran all three cohorts. Every PR is public, the gate's code is open source (<code>fitzss/gitbills</code>), and any repository can be triaged live on <a href="/triage">/triage</a>.`
  : `The team that builds this gate ran all three cohorts. Every PR is public, the gate's code is open source (<code>fitzss/valun-open</code>), and any decision can be re-run live on <a href="/gate">/gate</a>.`])}
${tr('Study scope', [`Read-only: the study only read public data of ${scope.pr_evaluations} evaluations of ${commas(scope.distinct_prs)} distinct pull requests in ${scope.distinct_oss_repos} OSS repos, wrote nothing to any of them (no comments, issues or PRs) and made ${scope.llm_calls} LLM calls.`])}
${tr('Ground truth', ['Merged means a maintainer merged it. Rejected means it was closed without a merge commit by someone other than its author, or labelled as rejected: stale branches, unsolicited features and policy closes count, not only slop. In Cohort 3 a label or a bot close alone does not count: a person other than the author must have closed it. Open PRs have no ground truth yet.'])}
${tr('Sample design', [`Cohort 1 is half merged and half rejected by design, and its fetch took labelled rejections first. Real queues have other mixes, so expect lower precision there. PRs cluster by repo: about ${Math.round(c1.total_prs / c1.distinct_oss_repos)} per repo in Cohort 1, and exactly ${Math.round(c3.total_prs / c3.distinct_oss_repos)} in Cohort 3, which took each repo's newest qualifying PRs: a recent sample, not a random one.`])}
${tr('In-sample tuning', [`v0.9.17's fixes were written after we saw the false flags in Cohorts 1 and 2, so its zero-false-flag results there are in-sample. The out-of-sample results are v0.9.16 on the ${hold.prs}-PR holdout (${of(h16.merged_flagged, hold.merged_prs)} merged PRs flagged) and v${esc(c3l1.version)}, with v${esc(c3.detection_rules_as_of)}'s rules, on the blind holdout (${of(c3l1.merged_flagged, c3.merged_prs)}).`])}
${tr('Blind holdout', [`Its ${c3.distinct_oss_repos} repos, its sampling rule and its scoring were fixed, and recorded by hash, before any of its PRs was fetched. That record is our own, not a public registration. One repo (${esc(repoName(c3Replaced.repo))}) was replaced under the rule before scoring. Nothing was rescored or removed afterwards.`])}
${tr('Small numbers', [`95% Wilson intervals: ${of(v17.merged_flagged, c1.merged_prs)} false flags still allows a true rate up to ${pctWords(f17.false_flag_rate_ci95_pct[1])}%, and ${of(v17.rejected_caught, v17.rejected_caught + v17.merged_flagged)} right flags a precision as low as ${pctWords(f17.precision_ci95_pct[0])}%. In the blind holdout, ${of(c3l1.merged_flagged, c3.merged_prs)} allows up to ${pctWords(f3.false_flag_rate_ci95_pct[1])}%, and with no flags at all there is no precision to report.`])}
${tr('Standing data', ['GitHub reports an author\'s standing as it is today, and from public org membership only. A merge turns its author into a contributor, so merged PRs cannot show how a fast track would have treated them on the day they were opened.'])}
${tr('Overlap', [`${scope.merged_prs_in_both_cohorts} merged PRs (one in continue, two in bun) and ${scope.repos_in_both_cohorts.length} repos are in both Cohorts 1 and 2, and Cohort 3 shares none with them: the ${scope.pr_evaluations} evaluations cover ${commas(scope.distinct_prs)} distinct PRs in ${scope.distinct_oss_repos} repos.`])}
${tr('Gate mode', [`Advisory: <code>${esc(l2Decision)}</code> is a note on the PR's scorecard that asks for a vouch, not a failed check; only Layer 1 slop or a <code>VOUCHED.td</code> policy block fails it. Nothing is auto-closed.`])}
${isGitBillsHost ? '' : tr('Record value', [`Advisory scorecards, standing and credit claims are worth ${hon.usd_value} USD. Nothing here is money.`])}
${isGitBillsHost ? '' : tr('Outside adoption', [`<code>first_light=${hon.first_light}</code> at the time of this study: no independent outside party had yet accepted a credit claim second-hand.`])}
${tr('PR code executed', [`${hon.executes_untrusted_pr_code ? 'Some' : 'None'}. The gate is ${hon.fork_safe ? 'fork-safe' : 'not fork-safe'}: it reads diffs and metadata and never checks out or runs untrusted PR code.`])}
${isGitBillsHost ? '' : tr('Model vs. study', [`The ${commas(sim.total_synthetic_prs)}-PR comparison (seed ${sim.seed}) is a simulation, kept separate from the ${scope.pr_evaluations}-evaluation study and never counted in it.`])}
</tbody>
</table></div>
</section>
</article>
</main>
<footer class="foot"><p>${STUDY_PROTOCOL} · Layer 1: ${esc(l1Proto)} · Layer 2: ${esc(l2Proto)} · digest: ${esc(det.digest_field)} · <a href="/study?format=json">Data as JSON</a>${isGitBillsHost ? ' · <a href="/triage">Triage</a>' : ' · <a href="/gate">PR Gate</a>'} · ${isGitBillsHost ? '<a href="/report">Field Report</a>' : '<a href="/houses">Acceptance House Observatory</a>'}</p></footer>
</body>
</html>`;
}

// GET /study and GET /gitbills/study. The query's format=html|json, when given, decides; else the format option. An
// invalid query, format or origin throws PilotError invalid_query (400), as lib/http.mjs answers any PilotError.
// actionSha overrides the SHA the install workflow pins (tests); left out, it is the release's (buildGatePayload).
function gitBillsStudyJsonView(data) {
  const {simulation_comparison: _sim, ...rest} = JSON.parse(
    JSON.stringify(data)
      .replace(/valun-slop-gate\/2/g, 'gitbills-slop-gate/2')
      .replace(/valun-gate\/1/g, 'gitbills-gate/1')
      .replace(/needs_endorsement_or_bond/g, 'needs_maintainer_vouch')
      .replace(/valun\.tech/g, 'gitbills.com')
      .replace(/@fitzdoud\/valun/g, 'gitbills (PyPI / Node)')
      .replace(/\bvalun \(PyPI\)/g, 'gitbills (PyPI)')
      .replace(/PyPI valun/g, 'PyPI gitbills')
      .replace(/sha_pinned_valun_vouch/g, 'sha_pinned_gitbills_vouch'),
  );
  if (rest.honesty) {
    const {first_light: _fl, usd_value: _usd, ...cleanHonesty} = rest.honesty;
    rest.honesty = cleanHonesty;
  }
  if (rest.layer2_standing) {
    const {zero_bond_fast_tracks: fastTracks, ...l2Rest} = rest.layer2_standing;
    rest.layer2_standing = {...l2Rest, fast_tracks: fastTracks};
  }
  return rest;
}

export function createStudyResponse(query, {origin = 'https://gitbills.com', isGitBillsHost = true, format = 'html', client = 'valun==0.9.30', actionSha} = {}) {
  const q = parseStudyQuery(query);
  const fmt = q.format ?? format;
  if (!FORMATS.has(fmt)) invalidQuery();
  const cleanOrigin = publicOrigin(origin);
  const gitBills = isGitBillsHost === true;
  const version = studyClientVersion(client);
  const gate = gitBills ? null : buildGatePayload({
    query: {...(q.repo ? {repo: q.repo} : {}), ...(q.payee ? {payee: q.payee} : {})},
    client: `valun==${version}`,
    origin: cleanOrigin,
    isGitBillsHost: false,
    actionSha,
  });
  const allDerived = derivedFigures();
  const {houses_zero_capital_merged_pct: _h1, houses_slop_reduction_vs_unfiltered_pct: _h2, ...gbDerived} = allDerived;
  const payload = {
    protocol: STUDY_PROTOCOL,
    origin: cleanOrigin,
    canonical_url: `${cleanOrigin}/study`,
    json_url: `${cleanOrigin}/study?format=json`,
    client_version: gitBills ? GITBILLS_STANDALONE_VERSION : version,
    study: gitBills ? gitBillsStudyJsonView(EMPIRICAL_STUDY_DATA) : EMPIRICAL_STUDY_DATA,
    derived: gitBills ? gbDerived : allDerived,
    install: gitBills ? {
      customized: Boolean(q.repo),
      repo: q.repo ?? GITBILLS_EXAMPLE_REPO,
      workflow_path: GITBILLS_WORKFLOW_PATH,
      action_ref: GITBILLS_STANDALONE_USES,
      workflow_yaml: GITBILLS_STANDALONE_WORKFLOW,
      init_command: 'uvx gitbills preflight',
    } : {
      customized: Boolean(q.repo || q.payee),
      repo: gate.repo,
      payee: gate.payee,
      workflow_path: WORKFLOW_PATH,
      // W74-RT-05: what the workflow's `uses:` names: the Action pinned to its release commit by full SHA.
      action_ref: gate.action_ref,
      workflow_yaml: gate.workflow_yaml,
      init_command: gate.init_command,
    },
    links: gitBills ? {
      triage: `${cleanOrigin}/triage`,
      scan_example: `${cleanOrigin}/${GITBILLS_EXAMPLE_REPO}`,
      exhibits: EMPIRICAL_STUDY_DATA.exhibits.map(ex => `${cleanOrigin}${exhibitLinks(ex.pr, true).gate}`),
      report: `${cleanOrigin}/report`,
      contributors: `${cleanOrigin}/contributors`,
      app: `${cleanOrigin}/app`,
    } : {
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
