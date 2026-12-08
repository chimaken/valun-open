// Wave 76 (W76-1): the third edition of the /study page (lib/pilot/gitbills-study.mjs, GET /study and
// GET /gitbills/study): 452 read-only evaluations of 449 distinct public pull requests in 88 OSS repos. Cohorts 1 and 2
// (349 distinct PRs in 63 repos, which the gate was tuned on; test/wave75-study-352pr.unit.test.mjs) are joined by
// Cohort 3, a blind holdout: 100 PRs (50 merged, 50 closed without a merge by a person other than their author) from 25
// repos that no earlier edition used, chosen by a rule fixed before any of them was fetched and scored once on v0.9.18,
// whose detection rules are v0.9.17's, in the server and both clients (100/100 identical digests). This file holds
// Cohort 3's figures, the three cohorts' arithmetic (200 + 152 + 100 = 452 evaluations, 349 + 100 = 449 distinct PRs,
// 63 + 25 = 88 repos, with zero overlap), the derived rates against an independent Wilson formula, the page's words to the
// data on both hosts, what the page must never claim, and its anonymity (no author of any PR, no forbidden or private
// word). Pure: no server, no network, no record. Every special character here is built from its code point, and every
// private word from pieces, so this file is plain ASCII and holds neither.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {productNav} from '../lib/pilot/product-nav.mjs';
import {SLOP_GATE_PROTOCOL} from '../lib/pilot/slop-gate.mjs';
import {GATE_EVAL_PROTOCOL} from '../lib/pilot/gate-eval.mjs';
import {EMPIRICAL_STUDY_DATA, STUDY_CSP, createStudyResponse} from '../lib/pilot/gitbills-study.mjs';

const cp = (...codes) => String.fromCodePoint(...codes);
const MID = cp(0xb7), EN_DASH = cp(0x2013);
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
// The private words the open-source sync refuses, assembled at run time so this file never holds one whole.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['bra', 'in/e8dc']]
  .map(parts => parts.join(''));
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
const C3 = D.cohort3_blind_holdout;
const sum = (xs, f) => xs.reduce((a, x) => a + f(x), 0);

// The 51 repos of Cohort 1 as the 200-PR benchmark recorded them (its dataset's sample.repos). The page names only some
// of them; the holdout must share none of the 51, nor any of Cohort 2's 20 (EMPIRICAL_STUDY_DATA.cohort2_live_queues.repos).
const COHORT1_REPOS = Object.freeze([
  '567-labs/instructor', 'BerriAI/litellm', 'JabRef/jabref', 'ZcashFoundation/zebra', 'anthropics/claude-code', 'astral-sh/ruff',
  'astral-sh/uv', 'atuinsh/atuin', 'biomejs/biome', 'caddyserver/caddy', 'checkstyle/checkstyle', 'cli/cli', 'colinhacks/zod',
  'continuedev/continue', 'crewAIInc/crewAI', 'curl/curl', 'denoland/deno', 'fastapi/fastapi', 'fastify/fastify', 'fmtlib/fmt',
  'ggml-org/llama.cpp', 'ghostty-org/ghostty', 'godotengine/godot', 'gofiber/fiber', 'honojs/hono', 'huggingface/transformers',
  'hyprwm/Hyprland', 'keycloak/keycloak', 'langchain-ai/langchain', 'langchain-ai/langgraph', 'modelcontextprotocol/python-sdk',
  'modelcontextprotocol/typescript-sdk', 'nlohmann/json', 'ollama/ollama', 'oven-sh/bun', 'prometheus/prometheus',
  'pydantic/pydantic-ai', 'quarkusio/quarkus', 'ratatui/ratatui', 'servo/servo', 'spring-projects/spring-boot',
  'syncthing/syncthing', 'tigerbeetle/tigerbeetle', 'tokio-rs/tokio', 'tursodatabase/turso', 'valkey-io/valkey', 'vercel/ai',
  'vitejs/vite', 'vllm-project/vllm', 'yt-dlp/yt-dlp', 'ziglang/zig',
]);
const lower = xs => xs.map(x => x.toLowerCase());

// ======================================================================================================================
// The data
// ======================================================================================================================
test('the third edition holds exactly the blind holdout\'s verified figures and the three cohorts\' scope', () => {
  assert.deepEqual(Object.keys(D).slice(-1), ['cohort3_blind_holdout'], 'Cohort 3 comes after the cohorts it was kept apart from');
  assert.deepEqual(D.scope, {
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
    // W81 (#278): re-run on the frozen diffs of Cohorts 1 to 3 (200, 152 and 100), the widened rule changed no static
    // check's answer: Cohort 2 still has 4 PRs with scored signals, 2 of them unpinned_github_action.
    later_rule_changes: [{version: '0.9.22', checks: 'diff_xray_static', rule: 'unpinned_github_action',
      change: 'also catches a tag or branch pin followed by a YAML comment, a quoted pin, and an action or reusable workflow below its repository',
      rescanned_evaluations: 452, results_changed: 0}],
  });
  assert.deepEqual(C3, {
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
  });
  const deepFrozen = o => Object.isFrozen(o) && Object.values(o).every(v => v === null || typeof v !== 'object' || deepFrozen(v));
  assert.ok(deepFrozen(D));
  assert.throws(() => { C3.layer1.merged_flagged = 1; }, TypeError);
  assert.throws(() => { C3.repos.push('x/y'); }, TypeError);
  assert.throws(() => { D.scope.blind_holdout.distinct_oss_repos = 26; }, TypeError);
  // The protocols the page names are the ones the gate ships.
  assert.equal(C3.layer1.protocol, SLOP_GATE_PROTOCOL);
  assert.equal(C3.layer2.protocol, GATE_EVAL_PROTOCOL);
});

test('the three cohorts add up: 200 + 152 + 100 = 452 evaluations, 349 + 100 = 449 distinct PRs, 63 + 25 = 88 repos, no overlap', () => {
  const {scope, cohort1_balanced_benchmark: c1, cohort2_live_queues: c2} = D;
  const tuned = scope.tuned_cohorts, blind = scope.blind_holdout;
  // Evaluations: every cohort's PRs, counted once per cohort.
  assert.equal(c1.total_prs + c2.total_prs + C3.total_prs, 452);
  assert.equal(scope.pr_evaluations, c1.total_prs + c2.total_prs + C3.total_prs);
  assert.equal(scope.pr_evaluations, tuned.pr_evaluations + blind.pr_evaluations);
  assert.equal(blind.pr_evaluations, C3.total_prs);
  // Distinct PRs: Cohorts 1 and 2 share 3 merged PRs; Cohort 3 shares none (its repos are new).
  assert.equal(tuned.distinct_prs, c1.total_prs + c2.total_prs - scope.prs_in_both_cohorts.length);
  assert.equal(blind.distinct_prs, C3.total_prs);
  assert.equal(blind.prs_shared_with_tuned_cohorts, 0);
  assert.equal(scope.distinct_prs, tuned.distinct_prs + blind.distinct_prs);
  assert.equal(scope.distinct_prs, 449);
  // Distinct repos: the 51 and the 20 share 8, giving 63; the 25 share none of them, giving 88.
  assert.equal(new Set(lower(COHORT1_REPOS)).size, c1.distinct_oss_repos);
  assert.equal(new Set(lower(c2.repos)).size, c2.distinct_oss_repos);
  const tunedRepos = new Set([...lower(COHORT1_REPOS), ...lower(c2.repos)]);
  assert.equal(tunedRepos.size, tuned.distinct_oss_repos);
  assert.equal(tuned.distinct_oss_repos, c1.distinct_oss_repos + c2.distinct_oss_repos - scope.repos_in_both_cohorts.length);
  for (const repo of scope.repos_in_both_cohorts) assert.ok(lower(COHORT1_REPOS).includes(repo.toLowerCase()) && c2.repos.includes(repo), repo);
  assert.equal(new Set(lower(C3.repos)).size, C3.distinct_oss_repos, 'Cohort 3 names 25 distinct repos');
  for (const repo of C3.repos) assert.ok(!tunedRepos.has(repo.toLowerCase()), `${repo} was in Cohort 1 or 2`);
  assert.equal(blind.repos_shared_with_tuned_cohorts, 0);
  assert.deepEqual(C3.shared_with_tuned_cohorts, {prs: 0, repos: 0});
  assert.equal(new Set([...tunedRepos, ...lower(C3.repos)]).size, scope.distinct_oss_repos);
  assert.equal(scope.distinct_oss_repos, tuned.distinct_oss_repos + blind.distinct_oss_repos);
  assert.equal(scope.cohorts, 3);
  // No PR the page names (the exhibits, the PRs drawn by both earlier cohorts) is in a Cohort 3 repo.
  for (const pr of [...D.exhibits.map(ex => ex.pr), ...scope.prs_in_both_cohorts]) {
    assert.ok(!lower(C3.repos).includes(pr.split('#')[0].toLowerCase()), pr);
  }
  // The replaced repo is out of the sample, its alternate in it, and neither was in Cohorts 1 or 2.
  for (const r of C3.replaced_repos) {
    assert.ok(!C3.repos.includes(r.repo) && C3.repos.includes(r.replaced_by), r.repo);
    assert.ok(!tunedRepos.has(r.repo.toLowerCase()) && !tunedRepos.has(r.replaced_by.toLowerCase()), r.repo);
  }
});

test('Cohort 3\'s layers partition its 100 PRs: languages, the diff check, standing in both settings, three-way parity', () => {
  const L1 = C3.layer1, L2 = C3.layer2, dflt = L2.default_settings, live = L2.live_scan_settings, assoc = C3.rejected_author_association;
  const ds = C3.diff_structure;
  // 50 merged and 50 rejected, 2 + 2 in each of 25 repos, spread over 11 languages.
  assert.equal(C3.merged_prs + C3.maintainer_rejected_prs, C3.total_prs);
  assert.equal(C3.languages.length, 11);
  assert.equal(sum(C3.languages, l => l.repos), C3.distinct_oss_repos);
  assert.equal(sum(C3.languages, l => l.merged_prs), C3.merged_prs);
  assert.equal(sum(C3.languages, l => l.rejected_prs), C3.maintainer_rejected_prs);
  for (const l of C3.languages) assert.deepEqual([l.merged_prs, l.rejected_prs], [2 * l.repos, 2 * l.repos], l.language);
  assert.equal(C3.repos.length, C3.distinct_oss_repos);
  assert.equal(C3.total_prs / C3.distinct_oss_repos, 4);
  // Layer 1: every PR passes the diff check or is flagged; this time none was flagged, and no rule fired at all.
  assert.equal(ds.passed_diff_check.merged + L1.merged_flagged, C3.merged_prs);
  assert.equal(ds.passed_diff_check.rejected + L1.rejected_caught, C3.maintainer_rejected_prs);
  assert.ok(L1.prs_with_any_rule_signal >= L1.merged_flagged + L1.rejected_caught);
  assert.equal(L1.prs_with_any_rule_signal, 0);
  assert.equal(L1.llm_calls, 0);
  assert.ok(ds.prs_adding_real_test_assertions.merged <= C3.merged_prs && ds.prs_adding_real_test_assertions.rejected <= C3.maintainer_rejected_prs);
  // Layer 2: who is on the team (no owners or members by selection), and the two settings.
  assert.equal(assoc.NONE + assoc.CONTRIBUTOR + assoc.COLLABORATOR, C3.maintainer_rejected_prs);
  assert.equal(L2.non_collaborator_rejected_prs, C3.maintainer_rejected_prs - assoc.COLLABORATOR);
  assert.equal(dflt.rejected_collaborators_passed, assoc.COLLABORATOR);
  assert.equal(dflt.rejected_blocked, L1.rejected_caught, 'only Layer 1 blocks');
  assert.equal(dflt.rejected_blocked + dflt.rejected_paused + dflt.rejected_collaborators_passed, C3.maintainer_rejected_prs);
  assert.equal(dflt.rejected_blocked + dflt.rejected_paused, L2.non_collaborator_rejected_prs, 'the default blocks or pauses every one from outside the team');
  assert.equal(dflt.merged_paused + dflt.merged_collaborators_passed, C3.merged_prs);
  assert.equal(dflt.merged_paused, L2.non_collaborator_merged_prs, 'and pauses every merged one from outside the team');
  assert.equal(live.rejected_blocked + live.rejected_paused + live.rejected_returning_contributors_passed + live.rejected_collaborators_passed,
    C3.maintainer_rejected_prs);
  assert.equal(live.rejected_returning_contributors_passed, assoc.CONTRIBUTOR, 'every returning contributor passes the fast track');
  assert.equal(live.rejected_blocked, dflt.rejected_blocked, 'Layer 1 runs first in both settings');
  assert.ok(!('merged_paused' in live), 'no merged figure for the fast track: a merge makes its author a contributor');
  // Parity: every PR, both digests, both settings, three runtimes.
  assert.equal(C3.determinism.matching, C3.total_prs);
  assert.equal(C3.determinism.total, C3.total_prs);
  assert.deepEqual(C3.determinism.settings, ['default', 'live_scan']);
  assert.equal(C3.determinism.runtimes.length, 3);
  // Out of sample versus in sample: the calibration split caught 7 of 30, Cohort 1's holdout 1 of 70 on v0.9.17, and
  // Cohort 3 none; 7 of Cohort 1's 8 catches on v0.9.17 are calibration PRs.
  const c1 = D.cohort1_balanced_benchmark;
  assert.equal(D.layer1_diff_only.rejected_caught + c1.holdout_results.v0917.rejected_caught, c1.layer1.v0917.rejected_caught);
  assert.deepEqual([D.layer1_diff_only.rejected_caught, c1.holdout_results.v0917.rejected_caught, L1.rejected_caught], [7, 1, 0]);
});

test('derived Cohort 3 rates come from the counts, an independent Wilson formula agrees, and no flags means no precision', () => {
  const d = createStudyResponse('format=json').payload.derived;
  const c3 = Object.fromEntries(Object.entries(d).filter(([k]) => k.startsWith('cohort3_')));
  assert.deepEqual(c3, {
    cohort3_layer1_v0918: {false_flag_rate_ci95_pct: [0, 7.1], specificity_pct: 100, specificity_ci95_pct: [92.9, 100],
      precision_pct: null, precision_ci95_pct: null, recall_pct: 0, recall_ci95_pct: [0, 7.1]},
    cohort3_rejected_passed_diff_check_pct: 100,
    cohort3_layer2_default_coverage_pct: 100,
    cohort3_layer2_default_coverage_ci95_pct: [92.9, 100],
    cohort3_layer2_default_merged_paused_ci95_pct: [91.2, 100],
    cohort3_layer2_live_scan_coverage_pct: 68,
    cohort3_layer2_live_scan_coverage_ci95_pct: [54.2, 79.2],
  });
  // The Wilson score interval in its closed form, (2np + z^2 -/+ z sqrt(z^2 + 4np(1 - p))) / (2(n + z^2)).
  const z = 1.959963984540054;
  const closed = (k, n) => {
    const p = k / n, root = z * Math.sqrt(z * z + 4 * n * p * (1 - p)), den = 2 * (n + z * z);
    return [Math.max(0, (2 * n * p + z * z - root) / den), Math.min(1, (2 * n * p + z * z + root) / den)].map(v => Number((v * 100).toFixed(1)));
  };
  const L1 = C3.layer1, L2 = C3.layer2;
  assert.deepEqual(d.cohort3_layer1_v0918.false_flag_rate_ci95_pct, closed(L1.merged_flagged, C3.merged_prs));
  assert.deepEqual(d.cohort3_layer1_v0918.specificity_ci95_pct, closed(C3.merged_prs - L1.merged_flagged, C3.merged_prs));
  assert.deepEqual(d.cohort3_layer1_v0918.recall_ci95_pct, closed(L1.rejected_caught, C3.maintainer_rejected_prs));
  const dflt = L2.default_settings, live = L2.live_scan_settings;
  assert.deepEqual(d.cohort3_layer2_default_coverage_ci95_pct, closed(dflt.rejected_blocked + dflt.rejected_paused, L2.non_collaborator_rejected_prs));
  assert.deepEqual(d.cohort3_layer2_default_merged_paused_ci95_pct, closed(dflt.merged_paused, L2.non_collaborator_merged_prs));
  assert.deepEqual(d.cohort3_layer2_live_scan_coverage_ci95_pct, closed(live.rejected_blocked + live.rejected_paused, L2.non_collaborator_rejected_prs));
  assert.equal(d.cohort3_layer2_live_scan_coverage_pct, Number(((live.rejected_blocked + live.rejected_paused) / L2.non_collaborator_rejected_prs * 100).toFixed(1)));
  // With no flags at all, precision is undefined: null, never 0% or 100%.
  assert.equal(L1.merged_flagged + L1.rejected_caught, 0);
  assert.equal(d.cohort3_layer1_v0918.precision_pct, null);
  assert.equal(d.cohort3_layer1_v0918.precision_ci95_pct, null);
  // The JSON carries Cohort 3 and the derived figures as they are.
  const j = JSON.parse(createStudyResponse('format=json', {isGitBillsHost: false}).body);
  assert.deepEqual(j.study.cohort3_blind_holdout, JSON.parse(JSON.stringify(C3)));
  assert.deepEqual(j.derived.cohort3_layer1_v0918, d.cohort3_layer1_v0918);
});

// ======================================================================================================================
// The page
// ======================================================================================================================
test('the page states the third edition and its blind holdout on both hosts, in the order a reader needs them', () => {
  for (const h of HOSTS) {
    const html = page(h);
    const text = words(html);
    assert.ok(html.includes('<h1 id="study-title">452 Real Pull-Request Evaluations, 88 Open-Source Repos: 91% of Rejected PRs Passed a Diff-Only Check, and 50 of 50 in a Blind Holdout.</h1>'), h.name);
    assert.ok(html.includes('<title>452 PR Evaluations, 88 OSS Repos: Rejected PRs Passed a Diff-Only Check, 50 of 50 in a Blind Holdout'), h.name);
    assert.ok(html.includes('<meta property="og:title" content="452 Real Pull-Request Evaluations, 88 Open-Source Repos: 91% of Rejected PRs Passed a Diff-Only Check, and 50 of 50 in a Blind Holdout">'), h.name);
    assert.match(html, /<meta name="description" content="[^"]*In a blind holdout of 100 PRs from 25 unseen repos, v0\.9\.18 flagged 0 of 50 merged PRs and caught 0 of 50 rejected ones\.">/);
    for (const s of [
      // Header
      `452 PR evaluations ${MID} 449 distinct PRs ${MID} 88 OSS repos ${MID} read-only`,
      'We replayed three cohorts of public GitHub pull requests through a two-layer PR gate, read-only.',
      'We tuned the gate on those two cohorts, so Cohort 3 is a blind holdout: 100 PRs from 25 repos it had never seen, picked by a rule fixed before any was fetched and scored once on v0.9.18.',
      'There the diff-only check flagged 0 of 50 merged PRs and caught 0 of 50 rejected ones, and standing paused all 50 rejected PRs.',
      `Data collected December 2026 ${MID} gate releases v0.9.16, v0.9.17 and v0.9.18`,
      // Section 1
      'Seven findings from 452 evaluations of real pull requests',
      'A blind holdout kept the precision and showed the limit. On 100 PRs from 25 repos the gate had never seen, chosen by a rule fixed before any was fetched and scored once on v0.9.18 with no rule changes, Layer 1 flagged 0 of 50 merged PRs (95% upper bound 7.1%) and caught 0 of 50 rejected ones.',
      '7 of its 8 Cohort 1 catches came from the 60 PRs its rules were tuned on. Standing paused all 50 rejected PRs, and all 40 merged PRs from outside the team.',
      'All 100 blind-holdout PRs got the same gate_sha256 and slop_gate_sha256 from v0.9.18\'s server and both clients (100/100).',
      `v0.9.17 ${MID} Cohorts 1 and 2 ${MID} in-sample ${MID} 95% upper bound 2.4%`,
      `v0.9.18 ${MID} 25 unseen repos ${MID} 95% upper bound 7.1% ${MID} 0 of 50 rejected caught`,
      `Study scope ${MID} three cohorts ${MID} read-only`,
      `Cohort 3 ${MID} blind holdout 50 merged and 50 maintainer-rejected PRs in 25 new repos, 11 languages, scored once on v0.9.18 100`,
      'All three cohorts 449 distinct PRs in 88 distinct repos; Cohort 3 shares no PR and no repo with the other two 452',
      'Outside the 60 calibration PRs it catches even less: 1 of 70 rejected PRs in Cohort 1\'s holdout, and none of 50 in the blind holdout.',
      // Section 4 . Cohort 3
      `Section 4 ${MID} Cohort 3 Cohort 3: a blind holdout of 100 PRs from 25 repos the gate had never seen, scored once`,
      'Every fix in v0.9.17 was written from Cohorts 1 and 2, so its results there are in-sample.',
      'For this edition we fixed 25 new repos and a sampling rule before fetching a single PR from them, and recorded both by hash.',
      'None of the 63 earlier repos is among them, and they span Rust (4 repos), Python (3), TypeScript (3), Go (3), C/C++ (3), Ruby (2), '
        + 'Java (2), Elixir (2), PHP (1), Zig (1) and C# (1): sharkdp/bat, BurntSushi/ripgrep, juspay/hyperswitch, gleam-lang/gleam, '
        + 'PrefectHQ/prefect, encode/httpx, Textualize/rich, trpc/trpc, TanStack/query, excalidraw/excalidraw, junegunn/fzf, gohugoio/hugo, '
        + 'go-gitea/gitea, neovim/neovim, redis/redis, raysan5/raylib, rails/rails, Homebrew/brew, mockito/mockito, jenkinsci/jenkins, '
        + 'elixir-lang/elixir, phoenixframework/phoenix, laravel/framework, zigtools/zls and jellyfin/jellyfin.',
      'From each we took the 2 newest merged PRs and the 2 newest rejected ones created from December 2025 through November 2026, by authors outside the repo\'s owners and members, skipping bots, drafts and diffs of 250,000 bytes or more.',
      'Rejected is stricter here than in Cohort 1: GitHub\'s record shows that a person other than the author closed the PR without merging it, and not by a commit; a label or a bot close alone does not count.',
      'netty/netty had only one qualifying rejected PR among its 500 newest closed PRs, so the rule replaced it with mockito/mockito before anything was scored.',
      'Then we ran v0.9.18 once, in three runtimes. Its detection rules are v0.9.17\'s, and no rule was changed after scoring.',
      'Since then, v0.9.22 has widened unpinned_github_action, one of the 14 static checks behind the Diff X-Ray, so it also catches a tag or branch pin followed by a YAML comment.',
      'Re-run on the frozen diffs of all 452 evaluations, it changes no result in any cohort; neither layer of the gate reads it.',
      `Blind holdout ${MID} v0.9.18 ${MID} scored once ${MID} 95% Wilson intervals Measure Result 95% interval`,
      `Merged PRs flagged by Layer 1 (false flags) 0 of 50 0${EN_DASH}7.1%`,
      `Rejected PRs caught by Layer 1 (recall) 0 of 50 0${EN_DASH}7.1%`,
      `Rejected PRs from outside the team, blocked or paused (default settings) 50 of 50 (0 blocked, 50 paused) 92.9${EN_DASH}100%`,
      `Merged PRs from outside the team, paused for a vouch (default settings) 40 of 40 91.2${EN_DASH}100%`,
      `Rejected PRs still paused with the live scan's fast tracks on 34 of 50 54.2${EN_DASH}79.2%`,
      'The precision held: Layer 1 flagged no merged PR in 25 code bases it had never seen, though 50 PRs still allow a true false-flag rate up to 7.1%.',
      'The catches did not: no rule fired on any of the 100 PRs, not even below the threshold.',
      'All 50 passed the diff-only check, with a median of 3,142 bytes of diff against 2,580 for merged PRs, +35 against +21 lines, 2 against 2 files, and 24 of 50 adding real test assertions against 17 of 50 merged ones.',
      `Calibration ${MID} the first edition's 60 PRs, which the rules were tuned on 0 of 30 7 of 30`,
      `Cohort 1 holdout ${MID} v0.9.16, before it was seen 1 of 70 2 of 70`,
      `Cohort 1 holdout ${MID} v0.9.17, after one fix written from it 0 of 70 1 of 70`,
      `Cohort 3 ${MID} blind holdout ${MID} v0.9.18, scored once 0 of 50 0 of 50`,
      'With no vouches on file it paused all 50 rejected PRs, every one from outside the team (34 from accounts with no commits or role in the repo, 16 from returning contributors), and it paused all 40 merged PRs from outside the team as well; the 10 merged PRs by collaborators passed.',
      'With the live scan\'s fast tracks on, the 16 rejected PRs from returning contributors would pass.',
      'On repos the gate has never seen, its protection is the pause, and so is its cost: a good newcomer waits for one vouch.',
      'The server and the JS and Python clients at the v0.9.18 tag returned the same gate_sha256 and slop_gate_sha256 for all 100 PRs, with the live scan\'s fast tracks off and on (100/100).',
      // Section 5 . exhibits and parity
      `Section 5 ${MID} Exhibits and parity`,
      'On v0.9.18 they agree on all 100 blind-holdout PRs, for both gate_sha256 and slop_gate_sha256 (100/100).',
      `Cohort 3 ${MID} v0.9.18 server JS ${MID} JS client at the v0.9.18 tag ${MID} Python client at the v0.9.18 tag ${MID} also slop_gate_sha256 100/100`,
      ...(h.opts.isGitBillsHost
        ? [`Section 6 ${MID} Install`]
        : [`Section 6 ${MID} Model`, `2,000 synthetic PRs ${MID} separate from the 452-evaluation study ${MID} never counted in it`, `Section 7 ${MID} Install`]),
    ]) assert.ok(text.includes(s), `${h.name}: ${s}`);
    // The badge row: the in-sample figure, then the blind holdout's, each with its own value.
    assert.match(html, /<span class="label">Merged PRs flagged in the blind holdout<\/span><span class="index-amount">0 of 50<\/span>/);
    // Sections in reading order, the blind holdout after both cohorts it was kept apart from and before the exhibits.
    const at = id => html.indexOf(`id="${id}"`);
    const ids = h.opts.isGitBillsHost
      ? ['findings-head', 'cohort1-head', 'cohort2-head', 'holdout-head', 'exhibits-head', 'install-head', 'honesty-head']
      : ['findings-head', 'cohort1-head', 'cohort2-head', 'holdout-head', 'exhibits-head', 'sim-head', 'install-head', 'honesty-head'];
    const order = ids.map(at);
    assert.ok(order.every((v, i) => v > 0 && (i === 0 || v > order[i - 1])), `${h.name}: ${order}`);
    // The holdout section's two tables are plain three-column tables, as every table on the page.
    const section = html.slice(at('holdout-head'), at('exhibits-head'));
    const tables = [...section.matchAll(/<table\b[\s\S]*?<\/table>/g)].map(m => m[0]);
    assert.equal(tables.length, 2);
    for (const t of tables) {
      for (const row of t.matchAll(/<tr>([\s\S]*?)<\/tr>/g)) assert.equal([...row[1].matchAll(/<t[hd]\b/g)].length, 3, row[1].slice(0, 80));
    }
    assert.equal([...tables[0].matchAll(/<tr><th scope="row">/g)].length, 5);
    assert.equal([...tables[1].matchAll(/<tr><th scope="row">/g)].length, 4);
  }
});

test('the page says what the blind holdout cannot show, and never claims more than it measured', () => {
  for (const h of HOSTS) {
    const text = words(page(h));
    for (const s of [
      'The team that builds this gate ran all three cohorts.',
      'In Cohort 3 a label or a bot close alone does not count: a person other than the author must have closed it.',
      'PRs cluster by repo: about 4 per repo in Cohort 1, and exactly 4 in Cohort 3, which took each repo\'s newest qualifying PRs: a recent sample, not a random one.',
      'v0.9.17\'s fixes were written after we saw the false flags in Cohorts 1 and 2, so its zero-false-flag results there are in-sample.',
      'The out-of-sample results are v0.9.16 on the 140-PR holdout (1 of 70 merged PRs flagged) and v0.9.18, with v0.9.17\'s rules, on the blind holdout (0 of 50).',
      'Blind holdout Its 25 repos, its sampling rule and its scoring were fixed, and recorded by hash, before any of its PRs was fetched.',
      'That record is our own, not a public registration. One repo (netty) was replaced under the rule before scoring. Nothing was rescored or removed afterwards.',
      'In the blind holdout, 0 of 50 allows up to 7.1%, and with no flags at all there is no precision to report.',
      '3 merged PRs (one in continue, two in bun) and 8 repos are in both Cohorts 1 and 2, and Cohort 3 shares none with them: the 452 evaluations cover 449 distinct PRs in 88 repos.',
      'Read-only: the study only read public data of 452 evaluations of 449 distinct pull requests in 88 OSS repos, wrote nothing to any of them',
    ]) assert.ok(text.includes(s), `${h.name}: ${s}`);
    // Nothing the cohorts do not support: 449 distinct PRs (not 452) in 88 repos; the rule was fixed before scoring, not
    // registered in public, and is not a random sample; Cohort 3 has no precision; in-sample and out-of-sample counts
    // are never summed into one false-flag figure.
    assert.doesNotMatch(text, /452 (?:distinct|real public)|449 (?:PR )?evaluations|\b(?:8[79]|9[01]) (?:distinct |OSS |open-source )?repos|pre-?regist|randomly (?:chosen|picked|sampled|selected)|random sample of/i, h.name);
    assert.doesNotMatch(text, /0 of 206|206 (?:distinct )?merged|\b(?:0|8) of 150 rejected|0 of 150 merged/i, h.name);
    assert.doesNotMatch(text, /(?:holdout|Cohort 3)[^.]{0,80}precision (?:of|is|was) \d/i, h.name);
    // Standing is never compared between merged and rejected PRs by who sent them.
    assert.doesNotMatch(text, /of 50 merged PRs came from|merged PRs came from accounts/i, h.name);
  }
});

test('no author is named and no forbidden or private word appears: both hosts, both formats, example and tailored', () => {
  // The only @ forms: the npm scope, a version or a commit after it, and a Python decorator.
  const ALLOWED_AT = /^(?:fitzdoud\/valun|\d+\.\d+\.\d+|[0-9a-f]{40}|pytest\.mark\.skipif\()/;
  for (const h of HOSTS) {
    for (const q of ['', 'format=json', 'repo=acme/widgets&payee=alice-dev', 'format=json&repo=acme/widgets&payee=alice-dev']) {
      const r = createStudyResponse(q, h.opts);
      const json = q.includes('format=json');
      const surface = json ? r.body : `${words(r.body)} ${r.body.replace(/<pre[\s\S]*?<\/pre>/g, ' ')}`;
      for (const m of surface.matchAll(/@([^\s"'<>,;)]*)/g)) assert.match(m[1], ALLOWED_AT, `${h.name} ${q}: @${m[1]}`);
      // GitHub links go to pull requests only, never to a profile; no holdout PR is linked (none was flagged).
      for (const m of r.body.matchAll(/https:\/\/github\.com\/[^"\s<]*/g)) {
        assert.match(m[0], /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/pull\/[1-9][0-9]*$/, `${h.name} ${q}: ${m[0]}`);
        assert.ok(!C3.repos.some(repo => m[0].toLowerCase().startsWith(`https://github.com/${repo.toLowerCase()}/`)), m[0]);
      }
      // valun.tech's product nav names Valun's own pages (W74-RT-09); everything else is held to the words.
      const body = h.opts.isGitBillsHost ? r.body : r.body.replace(productNav('/study'), '');
      const hit = FORBIDDEN_RE.exec(body);
      assert.equal(hit, null, `${h.name} ?${q}: ${hit && body.slice(Math.max(0, hit.index - 40), hit.index + 40)}`);
      const low = r.body.toLowerCase();
      for (const w of PRIVATE_WORDS) assert.ok(!low.includes(w.toLowerCase()), `${h.name} ?${q}: a private word`);
      if (!json) assert.equal(r.headers['Content-Security-Policy'], STUDY_CSP);
      if (!json) assert.doesNotMatch(r.body, /<script\b|\son[a-z]+\s*=|\sstyle\s*=/i);
    }
  }
  // No field of the study names a person: no author, login, handle, user or name key, at any depth.
  const keys = [];
  const walk = o => { for (const [k, v] of Object.entries(o)) { keys.push(k); if (v !== null && typeof v === 'object') walk(v); } };
  walk(C3);
  walk(D.scope);
  for (const k of keys) assert.doesNotMatch(k, /^(?:authors?|logins?|handles?|users?|username|accounts_named|names|closed_by|merged_by)$/, k);
  // The holdout's repos and alternates are named as owner/repo slugs only.
  for (const repo of [...C3.repos, ...C3.replaced_repos.flatMap(r => [r.repo, r.replaced_by])]) {
    assert.match(repo, /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/, repo);
    assert.doesNotMatch(repo, FORBIDDEN_RE, repo);
  }
});
