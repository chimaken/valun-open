// Wave 81 (0.9.22): two fix-inbox findings, on the server.
//   - #278: the Diff X-Ray rule unpinned_github_action (lib/pilot/tab-clearing.mjs) caught `uses: owner/repo@main` but not
//     the same pin followed by a YAML comment (`@main  # v1`, the form its own fix text recommends for a SHA pin), a
//     quoted pin, or an action or reusable workflow below its repository. A 40-hex SHA pin with its version in a comment
//     stays clean. The rule is held byte for byte with both clients (valun-open spec/vectors/wave75-security-scan.json),
//     and /study says what re-running it on the study's frozen diffs changed (nothing).
//   - #279: the AGENTS.md reader (lib/pilot/gitbills-agents-policy.mjs) reads the dialect the standalone fitzss/gitbills
//     CLI and Action write (`- Max lines changed: 800`, `- Tests: required for code changes`, `- Preflight: ...`) as the
//     directives it names, without a warning. The eight directives and policy_sha256 are unchanged, and prose with a
//     colon stays prose (valun-open spec/vectors/wave78-agents-policy.json holds the same answers for both clients).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {evaluateDiffPlayground} from '../lib/pilot/gitbills-check.mjs';
import {
  AGENTS_POLICY_KEYS, createAgentsPolicyResponse, evaluatePrAgainstAgentsPolicy, parseAgentsMdPolicy, renderAgentsMdSnippet,
} from '../lib/pilot/gitbills-agents-policy.mjs';
import {EMPIRICAL_STUDY_DATA, createStudyResponse} from '../lib/pilot/gitbills-study.mjs';

const SHA = '0123456789abcdef0123456789abcdef01234567';
const workflow = (...lines) => ['diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml', 'new file mode 100644',
  'index 0000000..1111111', '--- /dev/null', '+++ b/.github/workflows/ci.yml', `@@ -0,0 +1,${lines.length} @@`,
  ...lines.map(l => `+${l}`)].join('\n') + '\n';
const rulesOf = diff => runDeepStaticSignals(diff).signals.map(s => s.rule);
const H = '## Pull requests from agents';
const md = (...lines) => lines.join('\n');
// The block fitzss/gitbills' README and `gitbills policy --init` suggest (its src/policy.js POLICY_BLOCK).
const GITBILLS_BLOCK = md(H,
  '- Preflight: run `npx --yes github:fitzss/gitbills#v0.1.2 preflight --markdown` and paste its receipt into the PR body.',
  '- Max files changed: 25', '- Max lines changed: 800', '- Tests: required for code changes', '- Protected paths: .github/workflows/, LICENSE');
const warned = p => p.parse_warnings.map(w => [w.line, w.key, w.reason]);

// ======================================================================================================================
// #278
// ======================================================================================================================
test('#278: a tag or branch pin with a trailing comment, a quoted pin and one below its repository are unpinned', () => {
  for (const line of [
    '      - uses: fitzss/gitbills@v0.1.0   # v0.1.0',          // the line the issue reported clean
    'uses: acme/act@v1 # comment', '      - uses: acme/act@main   # v1', '      - uses: actions/checkout@V4\t# after a tab',
    '      - uses: actions/checkout@v4#no-space', "      - uses: 'actions/checkout@v4'", '      - uses: "actions/setup-node@v4" # quoted',
    '      - uses: github/codeql-action/init@v3  # v3', '    uses: octo-org/ci/.github/workflows/build.yml@main',
    '      - uses: actions/checkout@v4', '      - uses: actions/checkout@HEAD', '      - uses: actions/checkout@latest # moves',
  ]) assert.deepEqual(rulesOf(workflow(line)), ['unpinned_github_action'], line);
});

test('#278: a full commit pin with its version in a comment stays clean, and so does what never was a pin', () => {
  for (const line of [
    `      - uses: acme/act@${SHA} # v1.0.0`, `      - uses: acme/act@${SHA}`, `      - uses: "actions/setup-node@${SHA}" # v4.0.0`,
    `      - uses: fitzss/gitbills@${SHA}   # v0.1.1`, `    uses: octo-org/ci/.github/workflows/build.yml@${SHA} # v2`,
    '      # - uses: actions/checkout@v4', '      - uses: ./local/action', '      - uses: docker://alpine:3.8',
    '      - uses: actions/checkout@v4 and more', '      - uses: actions/checkout@v4-beta # c', '      - uses: actions/checkout@stable # c',
  ]) assert.deepEqual(rulesOf(workflow(line)), [], line);
});

test('#278: the reported workflow is blocked in /check, and its commit-pinned form grades A', () => {
  const body = ['on: pull_request', 'jobs:', '  gate:', '    runs-on: ubuntu-latest', '    steps:'];
  const tagged = evaluateDiffPlayground({diff: workflow(...body, '      - uses: fitzss/gitbills@v0.1.0   # v0.1.0'), title: 'ci: add the gate', body: ''});
  assert.deepEqual([tagged.overall_verdict, tagged.security.risk_grade, tagged.security.signals.map(s => s.rule)],
    ['blocked_security', 'B', ['unpinned_github_action']]);
  const pinned = evaluateDiffPlayground({diff: workflow(...body, `      - uses: fitzss/gitbills@${SHA}   # v0.1.0`), title: 'ci: add the gate', body: ''});
  assert.deepEqual([pinned.security.risk_grade, pinned.security.signals], ['A', []]);
});

test('#278: the rule stays linear on hostile lines', () => {
  for (const line of ['uses: a/' + '/'.repeat(250_000), 'uses: a/b@v' + '1.'.repeat(125_000), 'uses: a/b@main' + ' '.repeat(250_000) + 'x',
    ('uses: a/b@main ' + '#'.repeat(10)).repeat(15_000), 'uses: "a/' + 'b.'.repeat(125_000) + '@']) {
    const t0 = performance.now();
    runDeepStaticSignals(workflow(line));
    assert.ok(performance.now() - t0 < 2000, line.slice(0, 16));
  }
});

test('#278 on /study: the widened check, re-run on the frozen diffs of all 452 evaluations, changed no result', () => {
  assert.deepEqual(EMPIRICAL_STUDY_DATA.scope.later_rule_changes.map(c => [c.version, c.rule, c.rescanned_evaluations, c.results_changed]),
    [['0.9.22', 'unpinned_github_action', 452, 0]]);
  assert.equal(EMPIRICAL_STUDY_DATA.cohort2_live_queues.deep_checks.prs_with_scored_signals_v0917, 4);
  const r = createStudyResponse('', {format: 'html'});
  assert.ok(r.body.includes('Since then, v0.9.22 has widened <code>unpinned_github_action</code>, one of the 14 static checks behind the Diff X-Ray'));
  assert.ok(r.body.includes('Re-run on the frozen diffs of all 452 evaluations, it changes no result in any cohort; neither layer of the gate reads it.'));
  assert.deepEqual(JSON.parse(createStudyResponse('format=json').body).study.scope.later_rule_changes, EMPIRICAL_STUDY_DATA.scope.later_rule_changes);
});

// ======================================================================================================================
// #279
// ======================================================================================================================
test('#279: the fitzss/gitbills README block reads as three directives, with no warning, and is enforced', () => {
  const p = parseAgentsMdPolicy(GITBILLS_BLOCK);
  assert.deepEqual(p.rules, {agents: 'allowed_with_preflight', max_open_prs_per_author: null, max_diff_lines: 800, require_linked_issue: false,
    require_disclosure: false, require_tests_for_code: true, commercial_vendor_prs: 'require_vouch', scout_vouches: 'allow'});
  assert.deepEqual([p.explicit_keys, p.parse_warnings, p.source], [['agents', 'max_diff_lines', 'require_tests_for_code'], [], 'explicit_section']);
  // Still eight directives and one digest: the same rules in the site's own dialect hash alike.
  assert.deepEqual(AGENTS_POLICY_KEYS, ['agents', 'max_open_prs_per_author', 'max_diff_lines', 'require_linked_issue', 'require_disclosure',
    'require_tests_for_code', 'commercial_vendor_prs', 'scout_vouches']);
  assert.equal(p.policy_sha256, parseAgentsMdPolicy(md(H, 'agents: allowed_with_preflight', 'max_diff_lines: 800', 'require_tests_for_code: true')).policy_sha256);
  const codes = pr => evaluatePrAgainstAgentsPolicy(p, pr).violations.map(v => v.code);
  assert.deepEqual(codes({touchesCode: true, diffLines: 120}), ['missing_tests_for_code']);
  assert.deepEqual(codes({touchesCode: true, touchesTests: true, diffLines: 801}), ['max_diff_lines_exceeded']);
  assert.deepEqual(codes({touchesCode: true, touchesTests: true, diffLines: 800}), []);
});

test('#279: gitbills key names (several words, any case, wrapped), booleans in words and its choice names', () => {
  const p = parseAgentsMdPolicy(md(H, '**Max lines changed:** 300', '__AI disclosure__: required', '`Linked issue`: yes', '- Max-Open PRs: 3',
    'Agent PRs: vouched_only', 'Vendor PRs: require_bond', 'Scout vouches: maintainers_only', 'Tests: must come with code'));
  assert.deepEqual(p.rules, {agents: 'vouch_required', max_open_prs_per_author: 3, max_diff_lines: 300, require_linked_issue: true,
    require_disclosure: true, require_tests_for_code: true, commercial_vendor_prs: 'require_bond', scout_vouches: 'disabled'});
  assert.deepEqual(p.parse_warnings, []);
  const off = parseAgentsMdPolicy(md(H, 'Tests: optional for docs', 'Issue link: not required', 'AI disclosure: never', 'agents: allowed'));
  assert.deepEqual([off.rules.require_tests_for_code, off.rules.require_linked_issue, off.rules.require_disclosure, off.rules.agents],
    [false, false, false, 'welcome']);
  assert.deepEqual(off.explicit_keys, ['agents', 'require_linked_issue', 'require_disclosure', 'require_tests_for_code']);
  // Words that settle nothing are still not_a_boolean, Wave 79's `maybe` among them; gitbills' reject has no counterpart.
  assert.deepEqual(warned(parseAgentsMdPolicy(md(H, 'Tests: maybe', 'Issue link: requires discussion', 'require_linked_issue: maybe',
    'commercial_vendor_prs: reject'))), [[2, 'tests', 'not_a_boolean'], [3, 'issue_link', 'not_a_boolean'], [4, 'require_linked_issue', 'not_a_boolean'],
    [5, 'commercial_vendor_prs', 'invalid_choice']]);
});

test('#279: prose with a colon stays prose; a key of several words counts only when it names a rule', () => {
  const p = parseAgentsMdPolicy(md(H, 'Please open an issue before submitting a pull request: see CONTRIBUTING.md', 'Max lines changed per file: 10',
    'See the docs: https://example.com/policy', 'Note that agents: welcome', 'Max lines: 400'));
  assert.deepEqual([p.explicit_keys, p.parse_warnings, p.rules.max_diff_lines, p.rules.agents], [['max_diff_lines'], [], 400, 'allowed_with_preflight']);
  // Indented 4 or more, a gitbills name is code, as a directive is.
  assert.deepEqual(warned(parseAgentsMdPolicy(md(H, '    Max lines changed: 800', '\t- Tests: required'))),
    [[2, 'max_lines_changed', 'indented_too_deep'], [3, 'tests', 'indented_too_deep']]);
});

test('#279: gitbills preflight and vouch lines set agents when no agents line does; an agents line wins without a duplicate_key', () => {
  const agentsOf = (...lines) => {
    const p = parseAgentsMdPolicy(md(H, ...lines));
    return [p.rules.agents, p.explicit_keys.includes('agents'), warned(p)];
  };
  assert.deepEqual(agentsOf('- Preflight: required'), ['allowed_with_preflight', true, []]);
  assert.deepEqual(agentsOf('- Preflight: optional (we read every PR)'), ['welcome', true, []]);
  assert.deepEqual(agentsOf('- Preflight: run it', '- First-time contributors: vouch required'), ['vouch_required', true, []]);
  assert.deepEqual(agentsOf('- Vouch: no'), ['allowed_with_preflight', true, []]);
  assert.deepEqual(agentsOf('- Vouch: false', '- Preflight: off'), ['welcome', true, []]);
  assert.deepEqual(agentsOf('- Preflight: no', '- Vouch: required', '- agents: maintainers_only'), ['maintainers_only', true, []]);
  assert.deepEqual(agentsOf('Preflight: run it', 'preflight: never', 'Vouch: required', 'First-time contributors: optional'),
    ['vouch_required', true, [[3, 'preflight', 'duplicate_key'], [5, 'first_time_contributors', 'duplicate_key']]]);
  // A newcomer under a required vouch waits for one.
  const held = parseAgentsMdPolicy(md(H, '- First-time contributors: vouch required'));
  assert.equal(evaluatePrAgainstAgentsPolicy(held, {authorAssociation: 'FIRST_TIME_CONTRIBUTOR'}).status, 'needs_vouch');
});

test('#279: the rules only gitbills enforces are read without a warning and set nothing; a value they cannot hold is still said', () => {
  const p = parseAgentsMdPolicy(md(H, 'Max files changed: 25', 'Max files: 3', 'Protected paths: .github/workflows/, LICENSE',
    'Forbidden paths: secrets/', 'Do not touch: vendor/', 'Dependencies: none', 'New dependencies:', `Runtime dependencies: ${'x'.repeat(201)}`));
  assert.deepEqual([p.rules, p.explicit_keys, p.source], [parseAgentsMdPolicy(null).rules, [], 'explicit_section']);
  assert.deepEqual(warned(p), [[8, 'new_dependencies', 'empty_value'], [9, 'runtime_dependencies', 'value_too_long']]);
});

test('#279: values as gitbills writes them are written as the directives take them, and the reader says so', async () => {
  assert.equal(renderAgentsMdSnippet({agents: 'vouched_only', require_tests_for_code: 'required for code changes', scout_vouches: 'maintainers_only'}),
    md(H, '- agents: vouch_required', '- max_open_prs_per_author: 2', '- require_linked_issue: true', '- require_disclosure: true',
      '- require_tests_for_code: true', '- commercial_vendor_prs: require_vouch', '- scout_vouches: disabled'));
  const page = await createAgentsPolicyResponse({origin: 'https://gitbills.com', isGitBillsHost: true, clientIpKey: '203.0.113.81'});
  assert.ok(page.body.includes('<strong>The gitbills CLI\'s lines count too.</strong>'));
  assert.ok(page.body.includes('(or <code>yes</code> | <code>no</code>, <code>required</code> | <code>optional</code>)'));
});

// ======================================================================================================================
// Hygiene
// ======================================================================================================================
test('Wave 81 source hygiene: the reader and this file scan clean and are plain ASCII; no changed file holds a private word', t => {
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  const asNewFile = f => {
    const lines = fs.readFileSync(path.join(root, f), 'utf8').split('\n');
    return `diff --git a/${f} b/${f}\nnew file mode 100644\n--- /dev/null\n+++ b/${f}\n@@ -0,0 +1,${lines.length} @@\n${lines.map(l => `+${l}`).join('\n')}\n`;
  };
  for (const f of ['lib/pilot/gitbills-agents-policy.mjs', 'test/wave81-action-pins-and-agents-dialect.unit.test.mjs']) {
    assert.deepEqual(runDeepStaticSignals(asNewFile(f)).signals, [], f);
    assert.ok(/^[\x09\x0a\x20-\x7e]*$/.test(fs.readFileSync(path.join(root, f), 'utf8')), `${f} is plain ASCII`);
  }
  const script = path.join(root, 'scripts', 'ops', 'sync-open.py');
  if (!fs.existsSync(script)) { t.skip('the publishing script is not part of this copy'); return; }
  const py = fs.readFileSync(script, 'utf8');
  const leaks = [...(/^LEAKS = \[([^\]]*)\]/m.exec(py)?.[1] ?? '').matchAll(/'((?:[^'\\]|\\.)*)'/g)].map(m => m[1].replace(/\\\\/g, '\\'));
  const added = [...(/^ADDED_LEAKS = \[([\s\S]*?)^\]/m.exec(py)?.[1] ?? '').matchAll(/r'((?:[^'\\]|\\.)*)'/g)].map(m => new RegExp(m[1], 'i'));
  assert.ok(leaks.length >= 8 && added.length >= 8, `the lists were read: ${leaks.length}, ${added.length}`);
  for (const f of ['lib/pilot/tab-clearing.mjs', 'lib/pilot/gitbills-agents-policy.mjs', 'lib/pilot/gitbills-study.mjs',
    'test/wave81-action-pins-and-agents-dialect.unit.test.mjs']) {
    const text = fs.readFileSync(path.join(root, f), 'utf8');
    for (const word of leaks) assert.ok(!text.includes(word), `${f} holds a private word`);
    for (const re of added) assert.doesNotMatch(text, re, f);
  }
});
