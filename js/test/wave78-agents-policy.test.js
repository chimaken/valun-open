// Wave 78: the executable AGENTS.md policy (js/src/agents_policy.js, gitbills-agents-policy/1), `valun policy` and
// `gitbills policy`, preflight's AGENTS.md check, the gitbills command name, and MCP valun_repo_policy in the gate toolset.
//   - spec/vectors/wave78-agents-policy.json (spec/vectors/generate_wave78.mjs): every pinned answer, replayed here, by
//     python/tests/test_wave78_agents_policy.py and by spec/vectors/check_python.py.
//   - live: a seeded corpus of hostile AGENTS.md texts and pull requests through this engine and Python's, byte for byte.
//   - linear time on pathological inputs; both CLIs on real checkouts (symbolic links refused); MCP; exports.
// Hidden characters are built with String.fromCharCode, so this file stays plain ASCII.
import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync, spawnSync} from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import * as api from '../src/index.js';
import * as ap from '../src/agents_policy.js';
import {GATE_TOOL_NAMES, dispatchFlagshipMcpTool, gateMcpTools, repoPolicyMcpTool} from '../src/flagship_mcp.js';
import {GITBILLS_USAGE, cliBrandOf, runCli} from '../src/cli.js';
import {evaluatePrPreflight, formatPreflightTerminal} from '../src/preflight.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const PYTHON_SRC = path.join(ROOT, 'python', 'src');
const VECTORS = JSON.parse(fs.readFileSync(path.join(ROOT, 'spec', 'vectors', 'wave78-agents-policy.json'), 'utf8'));
const PKG = JSON.parse(fs.readFileSync(path.join(ROOT, 'js', 'package.json'), 'utf8'));
const ch = String.fromCharCode;
const cp = String.fromCodePoint;
const H = '## Pull requests from agents';
const asciiJson = v => JSON.stringify(v).replace(/[^\x00-\x7e]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const markdownOf = input => (input.markdown_parts ? input.markdown_parts.map(([f, n]) => f.repeat(n)).join('') : input.markdown);
const parseOptions = input => ({...(input.path === undefined ? {} : {path: input.path}),
  ...(input.truncated === undefined ? {} : {truncated: input.truncated})});
const policyOf = input => (Object.hasOwn(input, 'policy') ? input.policy : ap.parseAgentsMdPolicy(input.markdown, parseOptions(input)));
const plain = v => JSON.parse(JSON.stringify(v));

function python(code, input) {
  const r = spawnSync(process.env.PYTHON || 'python', ['-B', '-c', code], {
    cwd: ROOT, input, encoding: 'utf8', timeout: 300_000, windowsHide: true, maxBuffer: 256 * 1024 * 1024,
    env: {...process.env, PYTHONPATH: PYTHON_SRC, PYTHONDONTWRITEBYTECODE: '1', PYTHONIOENCODING: 'utf-8'},
  });
  assert.ifError(r.error);
  assert.equal(r.status, 0, r.stderr);
  return r.stdout;
}

// ------------------------------------------------------------------------------------------------------------------
test('Wave 78 vectors: every pinned policy, check, block, diff summary, refusal and text', () => {
  assert.equal(VECTORS.protocol, 'valun-spec-vectors/wave78-agents-policy');
  for (const c of VECTORS.parse) {
    const policy = ap.parseAgentsMdPolicy(markdownOf(c.input), parseOptions(c.input));
    assert.deepEqual(plain(policy), c.expect, c.name);
    assert.equal(ap.formatAgentsPolicyTerminal(policy), c.expect_terminal, c.name);
  }
  for (const c of VECTORS.evaluate) {
    const policy = policyOf(c.input);
    const check = ap.evaluatePrAgainstAgentsPolicy(policy, c.input.pr);
    assert.deepEqual(check, c.expect, c.name);
    assert.equal(ap.formatAgentsPolicyTerminal(policy, check, {command: 'gitbills'}), c.expect_terminal, c.name);
    assert.equal(ap.formatAgentsPolicyTerminal(policy, check, {command: 'gitbills', brief: true}), c.expect_brief, c.name);
    assert.equal(ap.agentsPolicyMarkdownLine(policy, check), c.expect_markdown, c.name);
  }
  for (const c of VECTORS.snippet) {
    if (typeof c.expect === 'string') assert.equal(ap.renderAgentsMdSnippet(c.input), c.expect, c.name);
    else assert.throws(() => ap.renderAgentsMdSnippet(c.input), e => e instanceof ap.AgentsPolicyError && e.code === c.expect.code
      && e.message === c.expect.message, c.name);
  }
  for (const c of VECTORS.diff_summary) assert.deepEqual(ap.summarizeDiffForAgentsPolicy(c.input), c.expect, c.name);
  for (const c of VECTORS.errors) {
    const i = c.input;
    const call = {
      parse: () => ap.parseAgentsMdPolicy(i.markdown, Object.hasOwn(i, 'options') ? i.options : {path: i.path}),
      evaluate: () => ap.evaluatePrAgainstAgentsPolicy(i.policy, i.pr),
      snippet: () => ap.renderAgentsMdSnippet(i.overrides),
      summarize: () => ap.summarizeDiffForAgentsPolicy(i.diff),
    }[i.fn];
    assert.throws(call, e => e instanceof ap.AgentsPolicyError && e.code === c.expect.code && e.message === c.expect.message, c.name);
  }
  for (const c of VECTORS.terminal) {
    assert.equal(ap.formatAgentsPolicyTerminal(c.input.policy, c.input.evaluation, c.input.options), c.expect, c.name);
    assert.equal(ap.agentsPolicyMarkdownLine(c.input.policy, c.input.evaluation), c.expect_markdown, c.name);
  }
  // The vectors reach every source, warning reason, hint, status and violation, an exemption and a truncation.
  const policies = VECTORS.parse.map(c => c.expect);
  const checks = VECTORS.evaluate.map(c => c.expect);
  assert.deepEqual([...new Set(policies.map(p => p.source))].sort(), [...ap.AGENTS_POLICY_SOURCES].sort());
  assert.deepEqual([...new Set(policies.flatMap(p => p.parse_warnings.map(w => w.reason)))].sort(), [...ap.AGENTS_POLICY_WARNING_REASONS].sort());
  assert.deepEqual([...new Set(policies.flatMap(p => p.inferred_hints))].sort(), [...ap.AGENTS_POLICY_HINTS].sort());
  assert.deepEqual([...new Set(checks.map(e => e.status))].sort(), [...ap.AGENTS_POLICY_STATUSES].sort());
  assert.deepEqual([...new Set(checks.flatMap(e => e.violations.map(v => v.code)))].sort(), [...ap.AGENTS_POLICY_VIOLATION_CODES].sort());
  assert.ok(checks.some(e => e.exempt === 'maintainer'));
  assert.ok(policies.some(p => p.truncated));
  assert.ok(VECTORS.parse.length + VECTORS.evaluate.length >= 25);
});

test('Wave 78 headline answers: fences, comments, sections, warnings, exemption, scouts, bonds, issues and caps', () => {
  const parsed = name => VECTORS.parse.find(c => c.name === name).expect;
  const checked = name => VECTORS.evaluate.find(c => c.name === name).expect;
  assert.equal(parsed('no AGENTS.md (null): the default policy').source, 'default');
  assert.deepEqual(parsed('no AGENTS.md (null): the default policy').rules, {...ap.AGENTS_POLICY_DEFAULT_RULES});
  assert.equal(parsed('code fence immunity: fenced examples are never read').source, 'prose_only');
  assert.deepEqual(parsed('HTML comments: commented-out headings and directives are ignored').explicit_keys,
    ['agents', 'max_open_prs_per_author']);
  assert.deepEqual(parsed('an unclosed HTML comment at the start of a line hides the rest').explicit_keys, ['agents']);
  assert.equal(parsed('an unclosed <!-- inside a line is plain text').rules.agents, 'vouch_required');
  assert.equal(parsed('a <!-- inside a code span starts no comment').rules.agents, 'maintainers_only');
  assert.equal(parsed('two policy sections are read in order: the first valid value applies').rules.agents, 'welcome');
  assert.deepEqual(parsed('the first valid value applies; a later different or invalid one is a duplicate_key').parse_warnings
    .map(w => [w.reason, w.line]), [['invalid_choice', 2], ['duplicate_key', 5], ['duplicate_key', 6]]);
  assert.deepEqual(parsed('keys in backticks or bold, and a whole directive in bold').explicit_keys,
    ['agents', 'max_diff_lines', 'require_linked_issue', 'commercial_vendor_prs', 'scout_vouches']);
  assert.equal(parsed('heading forms: emphasis, code marks, extra spaces and a closing colon').source, 'explicit_section');
  assert.equal(parsed('a hint reads a whole paragraph: its lines joined by spaces').source, 'inferred_prose');
  assert.equal(parsed('a section runs to the next heading of its level; deeper headings stay inside').rules.require_disclosure, false);
  const many = parsed('more than 50 warnings: 49 and too_many_warnings').parse_warnings;
  assert.deepEqual([many.length, many.at(-1)], [ap.AGENTS_POLICY_MAX_WARNINGS, {key: null, value: null, reason: 'too_many_warnings', line: null}]);
  assert.equal(parsed('a warning value is cut to 80 code points').parse_warnings[0].value.length > 80, true);   // UTF-16 units
  assert.equal(Array.from(parsed('a warning value is cut to 80 code points').parse_warnings[0].value).length, 80);
  assert.deepEqual(parsed('control, format and surrogate characters leave a warning value').parse_warnings.map(w => w.value),
    ['emoclew', '[31mredx', `caf${ch(0xe9)} ${cp(0x1f600)}`]);
  const truncated = parsed('over 262,144 bytes: cut at a whole character, truncated');
  assert.deepEqual([truncated.truncated, truncated.rules.agents], [true, 'vouch_required']);
  const exempt = checked('maintainer exemption: a member (any case, any spacing) is exempt from every rule');
  assert.deepEqual([exempt.exempt, exempt.status], ['maintainer', 'pass']);
  assert.equal(checked('require_disclosure: a Co-authored-by trailer counts').status, 'pass');
  assert.equal(checked('require_disclosure: a preflight receipt counts').status, 'pass');
  assert.equal(checked('require_linked_issue: owner/repo#N and GH-N name an issue too').status, 'pass');
  assert.equal(checked('require_linked_issue: #0, a word#12, an entity and a pull request URL are no issue').status, 'blocked_policy');
  assert.deepEqual(checked('facts of another type read as their defaults').violations.map(v => v.code), ['agents_maintainers_only']);
  assert.equal(checked('a bot is never exempt, even as a collaborator').status, 'blocked_policy');
  assert.equal(checked('vouch_required: a scout aval passes when scout vouches are allowed').status, 'pass');
  assert.equal(checked('vouch_required: a scout aval is not enough when scout vouches are disabled').status, 'needs_vouch');
  assert.equal(checked('require_bond: a vendor pull request needs a bond').status, 'needs_bond');
  assert.equal(checked('require_linked_issue: no issue blocks').status, 'blocked_policy');
  assert.equal(checked('require_linked_issue: #123 in the body').status, 'pass');
  assert.equal(checked('max_diff_lines: over the cap needs a vouch').violations[0].code, 'max_diff_lines_exceeded');
  assert.equal(checked('max_open_prs_per_author: over the cap blocks').status, 'blocked_policy');
  assert.equal(checked('several violations: the status is the worst').violations.length, 6);
});

test('Wave 81 (#279): the fitzss/gitbills dialect reads as the directives it names; the 126 Wave 78 answers stay', () => {
  const parsed = name => VECTORS.parse.find(c => c.name === name).expect;
  const checked = name => VECTORS.evaluate.find(c => c.name === name).expect;
  const warned = name => parsed(name).parse_warnings.map(w => [w.line, w.key, w.reason]);
  // gitbills' README block: three directives and no warning; the rules only gitbills enforces set nothing here.
  const block = parsed('W81 the fitzss/gitbills README block: read whole, without a warning');
  assert.deepEqual(block.rules, {...ap.AGENTS_POLICY_DEFAULT_RULES, max_diff_lines: 800, require_tests_for_code: true});
  assert.deepEqual([block.explicit_keys, block.parse_warnings, block.source],
    [['agents', 'max_diff_lines', 'require_tests_for_code'], [], 'explicit_section']);
  // The same rules in the site's own dialect hash alike: still eight directives, one digest.
  assert.deepEqual(ap.AGENTS_POLICY_RULE_KEYS, ['agents', 'max_open_prs_per_author', 'max_diff_lines', 'require_linked_issue',
    'require_disclosure', 'require_tests_for_code', 'commercial_vendor_prs', 'scout_vouches']);
  assert.equal(block.policy_sha256, ap.parseAgentsMdPolicy([H, 'agents: allowed_with_preflight', 'max_diff_lines: 800',
    'require_tests_for_code: true'].join('\n')).policy_sha256);
  // Prose with a colon stays prose; a key of several words counts only when it names a rule.
  assert.deepEqual(parsed('W81 prose with a colon stays prose: only keys of several words that name a rule count').explicit_keys, ['max_diff_lines']);
  assert.deepEqual(warned('W81 prose with a colon stays prose: only keys of several words that name a rule count'), []);
  assert.equal(parsed('W81 a key of several words is at most 64 characters; the blanks before its colon are no part of it').rules.max_diff_lines, 900);
  // gitbills' preflight and vouch set agents when no agents line does; an agents line wins with no duplicate_key.
  assert.equal(parsed('W81 a preflight expected: allowed_with_preflight').rules.agents, 'allowed_with_preflight');
  assert.equal(parsed('W81 a preflight turned off welcomes agents').rules.agents, 'welcome');
  assert.equal(parsed('W81 a required vouch outranks the preflight').rules.agents, 'vouch_required');
  assert.equal(parsed('W81 a vouch made optional: allowed_with_preflight').rules.agents, 'allowed_with_preflight');
  assert.equal(parsed('W81 a vouch made optional and a preflight turned off: welcome').rules.agents, 'welcome');
  assert.deepEqual([parsed('W81 an agents line outranks preflight and vouch, with no duplicate_key').rules.agents,
    warned('W81 an agents line outranks preflight and vouch, with no duplicate_key')], ['allowed_with_preflight', []]);
  assert.deepEqual(warned('W81 a later preflight or vouch that changes the first is a duplicate_key'),
    [[3, 'preflight', 'duplicate_key'], [6, 'first_time_contributors', 'duplicate_key']]);
  // Booleans in words; words that settle nothing stay not_a_boolean (Wave 78's `maybe` among them).
  assert.deepEqual(parsed('W81 booleans in words: required, must, always, yes, true').explicit_keys,
    ['require_linked_issue', 'require_disclosure', 'require_tests_for_code']);
  assert.deepEqual(warned('W81 booleans in words: optional, not required, never, off, no, false'), []);
  assert.deepEqual(warned('W81 words that settle nothing are still not_a_boolean').map(w => w[2]), Array(5).fill('not_a_boolean'));
  // gitbills' choice names; its reject has no counterpart here.
  const choices = parsed('W81 gitbills choice names: agents allowed and vouched_only, scout_vouches maintainers_only');
  assert.deepEqual([choices.rules.agents, choices.rules.scout_vouches], ['welcome', 'disabled']);
  assert.deepEqual(warned('W81 gitbills choice names: agents allowed and vouched_only, scout_vouches maintainers_only'),
    [[4, 'commercial_vendor_prs', 'invalid_choice'], [6, 'agents', 'duplicate_key']]);
  // The rules only gitbills enforces: no unknown_key, no rule; a value they cannot hold at all is still said.
  assert.deepEqual(warned('W81 rules only gitbills enforces: read without a warning, nothing set; an empty or long value is still said'),
    [[9, 'new_dependencies', 'empty_value'], [10, 'runtime_dependencies', 'value_too_long']]);
  assert.deepEqual(warned('W81 limits keep their range; the first valid value of a directive applies under any of its names'),
    [[2, 'max_lines_changed', 'out_of_range'], [4, 'max_lines', 'duplicate_key'], [6, 'max_open_prs', 'out_of_range']]);
  // Enforced as the directives they name.
  assert.deepEqual(checked('W81 the gitbills README block: code without tests waits for a vouch').violations.map(v => v.code), ['missing_tests_for_code']);
  assert.deepEqual(checked('W81 the gitbills README block: over 800 changed lines waits for a vouch').violations.map(v => v.code), ['max_diff_lines_exceeded']);
  assert.equal(checked('W81 the gitbills README block: a tested change within its caps passes').status, 'pass');
  assert.equal(checked('W81 first-time contributors: vouch required holds a newcomer').status, 'needs_vouch');
  assert.equal(checked('W81 gitbills names for every rule: a pull request that breaks them all').violations.length, 7);
  // Wave 78's 126 cases are all still here, beside the W81 ones (whose answers the server's engine and Python share).
  const wave78 = ['parse', 'evaluate', 'snippet', 'diff_summary', 'errors', 'terminal'].flatMap(k => VECTORS[k].filter(c => !c.name.startsWith('W81 ')));
  assert.equal(wave78.length, 126);
});

// The policy's and the check's shape, on the vectors and on any result.
function checkPolicyShape(p, where) {
  assert.deepEqual(Object.keys(p), ['protocol', 'present', 'path', 'source', 'truncated', 'rules', 'explicit_keys', 'inferred_hints',
    'parse_warnings', 'policy_sha256'], where);
  assert.deepEqual(Object.keys(p.rules), [...ap.AGENTS_POLICY_RULE_KEYS], where);
  assert.match(p.policy_sha256, /^[0-9a-f]{64}$/, where);
  // policy_sha256: SHA-256 of JSON.stringify({protocol, rules}), the rules in protocol order (the server's digest).
  const json = JSON.stringify({protocol: ap.AGENTS_POLICY_PROTOCOL, rules: p.rules});
  assert.equal(p.policy_sha256, crypto.createHash('sha256').update(json, 'utf8').digest('hex'), where);
  for (const w of p.parse_warnings) assert.deepEqual(Object.keys(w), ['key', 'value', 'reason', 'line'], where);
}

test('Wave 78 contract: key order, frozen results, the digest, null policies and the snippet round trip', () => {
  for (const c of VECTORS.parse) checkPolicyShape(c.expect, c.name);
  for (const c of VECTORS.evaluate) {
    assert.deepEqual(Object.keys(c.expect), ['protocol', 'compliant', 'status', 'exempt', 'violations', 'inferred_hints', 'policy_sha256'], c.name);
    assert.equal(c.expect.compliant, c.expect.violations.length === 0, c.name);
    for (const v of c.expect.violations) assert.deepEqual(Object.keys(v), ['code', 'rule', 'severity', 'status', 'message'], c.name);
  }
  const p = ap.parseAgentsMdPolicy([H, 'agents: welcome', 'max_diff_lines: x'].join('\n'));
  for (const v of [p, p.rules, p.explicit_keys, p.inferred_hints, p.parse_warnings, p.parse_warnings[0]]) assert.ok(Object.isFrozen(v));
  // A frozen policy is read, never changed; null is the default policy.
  const pr = {is_vendor_pr: true, title: 'x'};
  assert.deepEqual(ap.evaluatePrAgainstAgentsPolicy(null, pr), ap.evaluatePrAgainstAgentsPolicy(ap.parseAgentsMdPolicy(''), pr));
  assert.equal(ap.parseAgentsMdPolicy(null).policy_sha256, ap.parseAgentsMdPolicy(undefined).policy_sha256);
  // The digest is the rules': the same rules in another file, order, path or prose hash alike.
  assert.equal(ap.parseAgentsMdPolicy(null).policy_sha256, ap.parseAgentsMdPolicy(null, {path: '.github/AGENTS.md'}).policy_sha256);
  const a = ap.parseAgentsMdPolicy([H, 'agents: welcome', 'max_diff_lines: 40'].join('\n'));
  const b = ap.parseAgentsMdPolicy(['# Title', 'Link an issue first.', '', H, '- max_diff_lines: 40', '- agents: Welcome'].join('\n'),
    {path: 'docs/AGENTS.md'});
  assert.equal(a.policy_sha256, b.policy_sha256);
  assert.notEqual(a.policy_sha256, ap.parseAgentsMdPolicy([H, 'agents: welcome'].join('\n')).policy_sha256);
  // The snippet parses back to the rules it names, for any valid overrides.
  let seed = 78_001;
  const rnd = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
  const pick = list => list[Math.floor(rnd() * list.length)];
  for (let i = 0; i < 300; i++) {
    const o = {};
    if (rnd() < 0.5) o.agents = pick(ap.AGENTS_POLICY_AGENTS_VALUES);
    if (rnd() < 0.5) o.max_open_prs_per_author = pick([null, 1, 7, 20]);
    if (rnd() < 0.5) o.max_diff_lines = pick([null, 10, 400, 10_000]);
    for (const k of ['require_linked_issue', 'require_disclosure', 'require_tests_for_code']) if (rnd() < 0.5) o[k] = rnd() < 0.5;
    if (rnd() < 0.5) o.commercial_vendor_prs = pick(ap.AGENTS_POLICY_VENDOR_VALUES);
    if (rnd() < 0.5) o.scout_vouches = pick(ap.AGENTS_POLICY_SCOUT_VALUES);
    const block = ap.renderAgentsMdSnippet(o);
    const back = ap.parseAgentsMdPolicy(block);
    assert.equal(back.source, 'explicit_section');
    assert.deepEqual(back.rules, {...ap.AGENTS_POLICY_DEFAULT_RULES, ...ap.AGENTS_POLICY_SNIPPET_STARTER, ...o}, block);
    assert.equal(back.parse_warnings.length, 0);
    assert.ok(block.startsWith(`${ap.AGENTS_POLICY_SNIPPET_HEADING}\n- `) && !block.endsWith('\n'));
  }
  assert.equal(ap.renderAgentsMdSnippet().split('\n').length, 6);
});

// ------------------------------------------------------------------------------------------------------------------
// A seeded corpus of hostile AGENTS.md texts and pull requests (this file's grammar; Python's test has its own).
const FRAGMENTS = [H, '### GitBills', '## gitbills policy', '# Title', '## Other', '#### deep', '##', '## Agent Pull Requests ##',
  '##\tGitBills  #', '    ## GitBills', '   ### gitbills', '## GitBills#', 'agents: welcome', '- agents: vouch-required',
  '* agents: MAINTAINERS_ONLY # x', 'agents: "welcome"', "agents: 'nope'", 'agents:', 'max_open_prs_per_author: 3',
  'max-open-prs-per-author: 0', 'max_open_prs_per_author: 007', 'max_open_prs_per_author: none', 'max_diff_lines: 400',
  'max_diff_lines: 9', 'max_diff_lines: 99999999999999999999', 'require_linked_issue: yes', 'require_disclosure: no',
  'require_tests_for_code: maybe', 'commercial_vendor_prs: require-bond', 'commercial_vendor_prs: allow', 'scout_vouches: disabled',
  `agents: welcome${ch(0x2028)}x`, 'agents: wel#come', 'agents: "welcome # all" # c', '\tagents: welcome', '-agents: welcome',
  'unknown_key: 5', 'Note: be nice', '```', '~~~', '````md', '  ```', '<!--', '-->', '<!-- agents: welcome -->', '<!-->', '<!--->',
  'x <!-- y', 'z --> agents: welcome', 'One PR at a time.', 'please link an issue', 'Open an issue first', 'disclose AI use',
  'AI-generated code must be disclosed', `ai generated${ch(0x2028)}disclose`, 'Run the tests before submitting.',
  'No AI-generated PRs', `one${ch(0xa0)}PR at a time`, `${ch(0xfeff)}## GitBills`, `caf${ch(0xe9)}: ${cp(0x1f600)}`,
  `${ch(0x202e)}agents: welcome`, `agents: ${ch(0x202e)}x`, `${ch(0x1b)}[31mred`, '', ' ', `K${ch(0x212a)} gitbills`,
  // W81 (#279): the fitzss/gitbills dialect, its look-alikes and prose with a colon.
  '- Max lines changed: 800', '- Tests: required for code changes', '- Preflight: run `gitbills preflight`', '- Preflight: no',
  '- First-time contributors: vouch required', 'Vouch: optional', '- Protected paths: .github/workflows/, LICENSE',
  '**AI disclosure:** optional', '__Issue link__: must', 'Agent PRs: vouched_only', 'scout_vouches: maintainers_only',
  'agents: allowed', 'Note that agents: welcome', 'Tests: maybe', `Tests: ye${ch(0x17f)}`, `Tests: requ${ch(0x130)}red`,
  `Max lines${ch(0xa0)}changed: 80`, `Max  lines\tchanged: 70`, 'Dependencies:', 'max_files: lots'];
function corpus(seed, n) {
  const rnd = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
  const pick = list => list[Math.floor(rnd() * list.length)];
  const out = [];
  for (let i = 0; i < n; i++) {
    const lines = Array.from({length: Math.floor(rnd() * 14)}, () => pick(FRAGMENTS));
    const sep = pick(['\n', '\r\n', '\r']);
    const pr = {};
    const maybe = (k, v) => { if (rnd() < 0.5) pr[k] = v; };
    maybe(rnd() < 0.5 ? 'author_association' : 'authorAssociation', pick(['NONE', 'owner', 'Member', 'COLLABORATOR', 'CONTRIBUTOR']));
    maybe(rnd() < 0.5 ? 'author_is_bot' : 'authorIsBot', rnd() < 0.5);
    maybe('has_maintainer_vouch', rnd() < 0.3);
    maybe('hasScoutAval', rnd() < 0.5);
    maybe('has_review_bond', rnd() < 0.3);
    maybe('open_prs_by_author', pick([null, 0, 1, 2, 3, 25]));
    maybe('diffLines', pick([null, 5, 50, 500, 20_000]));
    maybe('touches_code', rnd() < 0.5);
    maybe('touchesTests', rnd() < 0.5);
    maybe('is_vendor_pr', rnd() < 0.5);
    maybe('title', pick(['fix #12', 'fix', 'Fixes acme/widget#3', '#0 nope']));
    maybe('body', pick(['', 'see https://GitHub.com/a/b/issues/9', 'AI-assisted', 'Co-authored-by: X', 'Co-authored-by:X', 'ran preflight']));
    out.push({md: lines.join(sep), path: rnd() < 0.2 ? '.github/AGENTS.md' : 'AGENTS.md', pr, command: rnd() < 0.5 ? 'gitbills' : 'valun'});
  }
  return out;
}
const tryRun = f => { try { return f(); } catch (e) { return {error: e.code ?? String(e), message: e.message}; } };
function runJs(c) {
  const p = tryRun(() => ap.parseAgentsMdPolicy(c.md, {path: c.path}));
  const e = p.error ? null : tryRun(() => ap.evaluatePrAgainstAgentsPolicy(p, c.pr));
  return [p, e, p.error ? null : ap.formatAgentsPolicyTerminal(p, e, {command: c.command}),
    p.error ? null : ap.formatAgentsPolicyTerminal(p, e, {command: c.command, brief: true}),
    p.error ? null : ap.agentsPolicyMarkdownLine(p, e), tryRun(() => ap.summarizeDiffForAgentsPolicy(c.md))];
}
const PY_RUN = String.raw`
import json, sys
from valun import agents_policy as ap
cases = json.loads(sys.stdin.buffer.read().decode('utf-8'))
def attempt(f):
    try:
        return f()
    except ap.AgentsPolicyError as e:
        return {'error': e.code, 'message': e.message}
out = []
for c in cases:
    p = attempt(lambda: ap.parse_agents_md_policy(c['md'], path=c['path']))
    bad = 'error' in p
    e = None if bad else attempt(lambda: ap.evaluate_pr_against_agents_policy(p, c['pr']))
    out.append([p, e, None if bad else ap.format_agents_policy_terminal(p, e, command=c['command']),
                None if bad else ap.format_agents_policy_terminal(p, e, command=c['command'], brief=True),
                None if bad else ap.agents_policy_markdown_line(p, e), attempt(lambda: ap.summarize_diff_for_agents_policy(c['md']))])
sys.stdout.write(json.dumps(out, ensure_ascii=True, separators=(',', ':')))
`;

test('Wave 78 live parity: a seeded corpus through Python gives the same answers and texts, byte for byte', () => {
  const cases = corpus(78_003, 500);
  const mine = asciiJson(cases.map(runJs));
  const theirs = python(PY_RUN, JSON.stringify(cases));
  if (mine !== theirs) {
    const a = JSON.parse(mine), b = JSON.parse(theirs);
    const i = a.findIndex((x, k) => JSON.stringify(x) !== JSON.stringify(b[k]));
    assert.fail(`case ${i} differs:\n${JSON.stringify(cases[i]).slice(0, 600)}\n${JSON.stringify(a[i]).slice(0, 1500)}\n${JSON.stringify(b[i]).slice(0, 1500)}`);
  }
  const parsed = JSON.parse(mine);
  const sources = new Set(parsed.map(x => x[0].source));
  for (const s of ap.AGENTS_POLICY_SOURCES) assert.ok(sources.has(s), `the corpus reaches ${s}`);
  assert.ok(parsed.some(x => x[0].parse_warnings?.length) && parsed.some(x => x[1]?.violations?.length) && parsed.some(x => x[1]?.exempt));
});

test('Wave 78 timing: a typical AGENTS.md well under 1 ms, and 256 KiB of pathological text stays linear', () => {
  const typical = ['# AGENTS.md', '', 'Run the tests before submitting. One PR at a time.', '', H, '- agents: vouch_required',
    '- max_open_prs_per_author: 2', '- require_linked_issue: true', '', '## Build', 'npm test'].join('\n');
  for (let i = 0; i < 50; i++) ap.parseAgentsMdPolicy(typical);
  const times = [];
  for (let i = 0; i < 101; i++) { const t0 = performance.now(); ap.parseAgentsMdPolicy(typical); times.push(performance.now() - t0); }
  times.sort((x, y) => x - y);
  assert.ok(times[50] < 1, `median ${times[50]} ms`);
  const N = 262_000;
  const hostile = {
    comment_openers: '<!--'.repeat(N / 4), unclosed_comment: `<!-- ${'x'.repeat(N)}`, heading_spaces: `## ${' '.repeat(N)}x`,
    heading_hashes: `## a${' #'.repeat(N / 2)} b`, directive_spaces: `${H}\nagents:${' '.repeat(N)}${ch(0x2028)}`,
    directive_value_spaces: `${H}\nagents: a${' '.repeat(N)}b`, ai_generated: 'AI-generated '.repeat(N / 13), hashes: '#'.repeat(N),
    backticks: '`'.repeat(N), fences: '~~~\n'.repeat(N / 4), keys: `${H}\n${'a: b\n'.repeat(N / 5)}`, headings: '## GitBills\n'.repeat(N / 12),
    one_pr: '1 '.repeat(N / 2), quotes: `${H}\nagents: "${'#'.repeat(N)}`, comment_hashes: `${H}\nagents: ${' #'.repeat(N / 2)}`,
  };
  for (const [name, text] of Object.entries(hostile)) {
    const t0 = performance.now();
    ap.parseAgentsMdPolicy(text);
    const ms = performance.now() - t0;
    assert.ok(ms < 250, `${name}: ${ms.toFixed(1)} ms`);
  }
});

// ------------------------------------------------------------------------------------------------------------------
async function cli(args, {cwd, brand, stdin = null} = {}) {
  const out = [], err = [];
  const readStdin = max => {
    const bytes = Buffer.from(stdin ?? '', 'utf8');
    return bytes.length > max ? {over: true} : {bytes};
  };
  const code = await runCli(args, {cwd, out: s => out.push(s), err: s => err.push(s), readStdin, ...(brand ? {brand} : {})});
  return {code, out: out.join('\n'), err: err.join('\n')};
}
const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w78-'));
const PROSE = '# Agents\r\nRun the tests before submitting.';
const DIFF = 'diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n';

test('Wave 78 CLI: policy reads, checks, prints and appends the block, and refuses what it must', async () => {
  const dir = tmpDir();
  try {
    // No AGENTS.md: the default policy, and the advice to add one.
    let r = await cli(['policy'], {cwd: dir});
    assert.deepEqual([r.code, r.err], [0, '']);
    assert.equal(r.out, ap.formatAgentsPolicyTerminal(ap.parseAgentsMdPolicy(null)));
    r = await cli(['policy', '--json'], {cwd: dir});
    assert.deepEqual(JSON.parse(r.out), {policy: plain(ap.parseAgentsMdPolicy(null)), evaluation: null});
    r = await cli(['policy', '--init'], {cwd: dir});
    assert.deepEqual([r.code, r.out], [0, ap.renderAgentsMdSnippet()]);
    assert.ok(!fs.existsSync(path.join(dir, 'AGENTS.md')), '--init alone writes nothing');
    // --init --write creates AGENTS.md; a second run writes nothing.
    r = await cli(['policy', '--init', '--write'], {cwd: dir, brand: 'gitbills'});
    assert.deepEqual([r.code, r.out], [0, `Created AGENTS.md:\n${ap.renderAgentsMdSnippet()}`]);
    assert.equal(fs.readFileSync(path.join(dir, 'AGENTS.md'), 'utf8'), `${ap.renderAgentsMdSnippet()}\n`);
    r = await cli(['policy', '--init', '--write'], {cwd: dir});
    assert.deepEqual([r.code, r.out], [0, `AGENTS.md has a policy section already ("${H}"): nothing written`]);
    // A prose AGENTS.md with CRLF line ends: the block is appended after a blank line, in CRLF.
    fs.writeFileSync(path.join(dir, 'AGENTS.md'), PROSE);
    r = await cli(['policy'], {cwd: dir, brand: 'gitbills'});
    assert.match(r.out, /has no policy section: the default rules apply \(prose hints below\)/);
    assert.match(r.out, /Add a policy: gitbills policy --init prints/);
    r = await cli(['policy', '--init', '--write'], {cwd: dir});
    assert.equal(r.code, 0);
    const written = fs.readFileSync(path.join(dir, 'AGENTS.md'), 'utf8');
    assert.equal(written, `${PROSE}\r\n\r\n${ap.renderAgentsMdSnippet().replace(/\n/g, '\r\n')}\r\n`);
    assert.equal(ap.parseAgentsMdPolicy(written).source, 'explicit_section');
    // A pull request against it: no linked issue blocks (exit 1); one passes.
    fs.writeFileSync(path.join(dir, 'pr.diff'), DIFF);
    r = await cli(['policy', '--title', 'fix it', '--diff', 'pr.diff'], {cwd: dir});
    assert.equal(r.code, 1);
    assert.match(r.out, /Pull request: blocked_policy \(1 violation\(s\)\)\n  - high missing_linked_issue: /);
    r = await cli(['policy', '--title', 'fix #3', '--diff', 'pr.diff', '--json'], {cwd: dir});
    const policy = ap.parseAgentsMdPolicy(written);
    assert.deepEqual([r.code, JSON.parse(r.out)], [0, {policy: plain(policy), evaluation: ap.evaluatePrAgainstAgentsPolicy(policy,
      {title: 'fix #3', body: '', diff_lines: 2, touches_code: true, touches_tests: false})}]);
    r = await cli(['policy', '--body', 'see #9', '--diff', '-'], {cwd: dir, stdin: DIFF});
    assert.equal(r.code, 0);
    // .github/AGENTS.md is read when there is no AGENTS.md (outside a checkout, --cwd is the root its path is named from);
    // --file names another.
    fs.mkdirSync(path.join(dir, 'sub', '.github'), {recursive: true});
    fs.writeFileSync(path.join(dir, 'sub', '.github', 'AGENTS.md'), `${H}\nagents: maintainers_only\n`);
    r = await cli(['policy', '--json', '--cwd', 'sub'], {cwd: dir});
    assert.deepEqual([JSON.parse(r.out).policy.path, JSON.parse(r.out).policy.rules.agents], ['.github/AGENTS.md', 'maintainers_only']);
    r = await cli(['gate', 'policy', '--json', '--file', 'sub/.github/AGENTS.md'], {cwd: dir});
    assert.equal(JSON.parse(r.out).policy.rules.agents, 'maintainers_only');
    // Refusals: exit 2, nothing on standard output.
    for (const [args, message] of [
      [['policy', '--write'], /--write needs --init/], [['policy', '--init', '--json'], /--init takes only --write, --file and --cwd/],
      [['policy', '--bogus'], /unknown option --bogus/], [['policy', '--file', 'nope.md'], /--file nope\.md: no such file/],
      [['policy', '--cwd', 'nope'], /--cwd is not a folder/], [['policy', '--title'], /missing value for --title/],
      [['policy', '--json=1'], /--json takes no value/], [['policy', '--diff', 'missing.diff', '--title', 'x'], /no such file/],
      [['policy', 'extra'], /unexpected argument extra/],
    ]) {
      r = await cli(args, {cwd: dir});
      assert.deepEqual([r.code, r.out], [2, ''], args.join(' '));
      assert.match(r.err, message, args.join(' '));
    }
    // An AGENTS.md over 262,144 bytes takes no block at its end.
    fs.writeFileSync(path.join(dir, 'AGENTS.md'), `${'x'.repeat(300_000)}\n`);
    r = await cli(['policy', '--init', '--write'], {cwd: dir});
    assert.equal(r.code, 2);
    assert.match(r.err, /over 262,144 bytes: a block at its end would not be read/);
    assert.equal(fs.statSync(path.join(dir, 'AGENTS.md')).size, 300_001);
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('Wave 78 CLI: an AGENTS.md reached through a symbolic link or a junction is never read or written', async t => {
  const dir = tmpDir();
  try {
    const real = path.join(dir, 'real');
    const empty = path.join(dir, 'empty');
    fs.mkdirSync(real);
    fs.mkdirSync(empty);
    fs.writeFileSync(path.join(real, 'AGENTS.md'), `${H}\nagents: welcome\n`);
    // work is a checkout (its .git/config is read as a file; git is never run), so links below it are checked.
    const work = path.join(dir, 'work');
    fs.mkdirSync(path.join(work, '.git'), {recursive: true});
    fs.writeFileSync(path.join(work, '.git', 'config'), '[remote "origin"]\n\turl = https://github.com/acme/widget.git\n');
    const dirLink = (target, link) => fs.symlinkSync(target, link, process.platform === 'win32' ? 'junction' : 'dir');
    try {
      dirLink(empty, path.join(work, 'linked'));
    } catch {
      t.skip('symbolic links are not available here');
      return;
    }
    // A new AGENTS.md is never created through a linked folder --file names; --cwd naming that folder writes the repository
    // root's AGENTS.md (W78-RT L5: the only one the App reads), never one behind the link.
    let r = await cli(['policy', '--init', '--write', '--file', 'linked/AGENTS.md'], {cwd: work});
    assert.deepEqual([r.code, r.out], [2, '']);
    assert.match(r.err, /symbolic link/);
    r = await cli(['policy', '--init', '--write', '--cwd', 'linked'], {cwd: work});
    assert.deepEqual([r.code, r.out.split('\n')[0]], [0, 'Created AGENTS.md:']);
    assert.ok(fs.statSync(path.join(work, 'AGENTS.md')).isFile());
    assert.deepEqual(fs.readdirSync(empty), [], 'nothing was created through the link');
    fs.rmSync(path.join(work, 'AGENTS.md'));
    // An existing one behind a linked .github is neither read nor written.
    dirLink(real, path.join(work, '.github'));
    r = await cli(['policy'], {cwd: work});
    assert.deepEqual([r.code, r.out], [2, '']);
    assert.match(r.err, /^policy: \.github\/AGENTS\.md: a symbolic link is not read/);
    r = await cli(['policy', '--init', '--write', '--file', '.github/AGENTS.md'], {cwd: work});
    assert.deepEqual([r.code, r.out], [2, '']);
    r = await cli(['preflight', '--diff', '-', '--agents-md', '.github/AGENTS.md'], {cwd: work, stdin: DIFF});
    assert.equal(r.code, 2);
    assert.match(r.err, /--agents-md \.github\/AGENTS\.md: a symbolic link is not read/);
    assert.equal(fs.readFileSync(path.join(real, 'AGENTS.md'), 'utf8'), `${H}\nagents: welcome\n`, 'the target is untouched');
    try {
      fs.symlinkSync(path.join(real, 'AGENTS.md'), path.join(work, 'AGENTS.md'));
    } catch (e) {
      if (e?.code !== 'EPERM' && e?.code !== 'EACCES') throw e;     // Windows without the symlink privilege
      return;
    }
    r = await cli(['policy', '--init', '--write'], {cwd: work});
    assert.equal(r.code, 2);
    assert.match(r.err, /AGENTS\.md: a symbolic link is not read/);
    assert.equal(fs.readFileSync(path.join(real, 'AGENTS.md'), 'utf8'), `${H}\nagents: welcome\n`);
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

const GIT_OK = (() => { try { execFileSync('git', ['--version'], {stdio: 'ignore'}); return true; } catch { return false; } })();

function gitCheckout(agentsMd) {
  const dir = tmpDir();
  const env = {...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 'w78', GIT_AUTHOR_EMAIL: 'w78@example.invalid',
    GIT_COMMITTER_NAME: 'w78', GIT_COMMITTER_EMAIL: 'w78@example.invalid'};
  const g = (...args) => execFileSync('git', args, {cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe']}).toString('utf8');
  g('init', '-q');
  g('symbolic-ref', 'HEAD', 'refs/heads/main');
  for (const [k, v] of [['core.autocrlf', 'false'], ['commit.gpgsign', 'false'], ['core.hooksPath', '.no-hooks']]) g('config', k, v);
  g('remote', 'add', 'origin', 'https://github.com/Acme/Widget.git');
  fs.mkdirSync(path.join(dir, 'src'));
  fs.writeFileSync(path.join(dir, 'src', 'a.py'), 'def a():\n    return 1\n');
  if (agentsMd !== null) fs.writeFileSync(path.join(dir, 'AGENTS.md'), agentsMd);
  g('add', '-A');
  g('commit', '-q', '-m', 'base');
  fs.writeFileSync(path.join(dir, 'src', 'a.py'), 'def a():\n    return 2\n');
  return dir;
}

test('Wave 78 CLI on git: preflight checks the AGENTS.md policy (blocked_policy exits 1), --agents-md and --no-agents-md', {skip: !GIT_OK}, async () => {
  const policyText = `# Agents\n\n${H}\n- require_linked_issue: true\n- require_tests_for_code: true\n- max_diff_lines: nope\n`;
  const dir = gitCheckout(policyText);
  try {
    let r = await cli(['preflight', '--json', '--title', 'fix: a'], {cwd: dir});
    assert.equal(r.code, 1);
    const report = JSON.parse(r.out);
    assert.deepEqual(Object.keys(report).at(-1), 'agents_policy');
    assert.equal(report.verdict, 'ready');
    assert.equal(report.agents_policy.policy.path, 'AGENTS.md');
    assert.deepEqual(report.agents_policy.evaluation.violations.map(v => v.code), ['missing_linked_issue', 'missing_tests_for_code']);
    assert.deepEqual(report.agents_policy.evaluation, ap.evaluatePrAgainstAgentsPolicy(ap.parseAgentsMdPolicy(policyText),
      {title: 'fix: a', diff_lines: 2, touches_code: true, touches_tests: false}));
    r = await cli(['preflight', '--title', 'fix: a (#3)'], {cwd: dir, brand: 'gitbills'});
    assert.equal(r.code, 0);
    assert.match(r.out, /Ready: gitbills preflight --markdown prints a receipt/);
    assert.match(r.out, /AGENTS\.md policy \(gitbills-agents-policy\/1\): the policy section of AGENTS\.md\n  Ignored 1 directive line\(s\): gitbills policy lists them\n  Pull request: needs_vouch \(1 violation\(s\)\)/);
    r = await cli(['preflight', '--markdown', '--title', 'fix: a'], {cwd: dir});
    assert.equal(r.code, 1);
    assert.equal(r.out.split('\n').length, 3);
    assert.match(r.out.split('\n')[2], /^\*\*AGENTS\.md policy:\*\* `blocked_policy`, 2 violation\(s\)/);
    r = await cli(['preflight', '--json', '--no-agents-md', '--title', 'fix: a'], {cwd: dir});
    assert.equal(r.code, 0);
    assert.ok(!('agents_policy' in JSON.parse(r.out)));
    // --diff alone reads no AGENTS.md; --agents-md names one.
    fs.writeFileSync(path.join(dir, 'pr.diff'), DIFF);
    r = await cli(['preflight', '--diff', 'pr.diff', '--json'], {cwd: dir});
    assert.ok(!('agents_policy' in JSON.parse(r.out)));
    r = await cli(['preflight', '--diff', 'pr.diff', '--agents-md', 'AGENTS.md', '--title', 'x'], {cwd: dir});
    assert.equal(r.code, 1);
    for (const [args, message] of [[['preflight', '--agents-md', 'AGENTS.md', '--no-agents-md'], /cannot be combined/],
      [['preflight', '--agents-md', 'nope.md'], /--agents-md nope\.md: no such file/], [['preflight', '--agents-md='], /needs a file path/],
      [['preflight', '--claude-rule', '--no-agents-md'], /--claude-rule takes only --repo and --cwd/]]) {
      r = await cli(args, {cwd: dir});
      assert.deepEqual([r.code, r.out], [2, ''], args.join(' '));
      assert.match(r.err, message, args.join(' '));
    }
    // An empty diff: the policy is read but nothing is checked.
    execFileSync('git', ['checkout', '--', 'src/a.py'], {cwd: dir});
    r = await cli(['preflight', '--json'], {cwd: dir});
    assert.deepEqual([r.code, JSON.parse(r.out).verdict, JSON.parse(r.out).agents_policy.evaluation], [0, 'empty_diff', null]);
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('Wave 78 CLI on git: a linked AGENTS.md is skipped with a note, and the check goes on', {skip: !GIT_OK}, async t => {
  const dir = gitCheckout(null);
  try {
    const outside = tmpDir();
    fs.writeFileSync(path.join(outside, 'AGENTS.md'), `${H}\nagents: maintainers_only\n`);
    try {
      fs.symlinkSync(path.join(outside, 'AGENTS.md'), path.join(dir, 'AGENTS.md'));
    } catch (e) {
      if (e?.code !== 'EPERM' && e?.code !== 'EACCES') throw e;
      t.skip('symbolic links are not available here');
      return;
    }
    const r = await cli(['preflight', '--json'], {cwd: dir});
    assert.equal(r.code, 0);
    assert.ok(!('agents_policy' in JSON.parse(r.out)));
    assert.match(r.err, /preflight: note: AGENTS\.md was not read \(a symbolic link is not read: pass the file itself\)/);
    fs.rmSync(outside, {recursive: true, force: true});
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('Wave 78 gitbills: --help, --brand, the bin name, --version and the preflight advice', async () => {
  for (const name of ['gitbills preflight', 'gitbills triage OWNER/REPO', 'gitbills policy [--title', 'gitbills policy --init [--write]',
    '/gitbills vouch <sha>']) {
    assert.ok(GITBILLS_USAGE.includes(name), name);
  }
  assert.ok(/^[\x0a\x20-\x7e]*$/.test(GITBILLS_USAGE));
  for (const [args, opts] of [[['--help'], {brand: 'gitbills'}], [[], {brand: 'gitbills'}], [['--brand', 'gitbills'], {}],
    [['-h', '--brand=gitbills'], {}]]) {
    const r = await cli(args, opts);
    assert.deepEqual([r.code, r.out], [0, GITBILLS_USAGE], args.join(' '));
  }
  let r = await cli(['--help']);
  assert.match(r.out, /^Usage: valun <command> \[options\]  \(also available as gitbills\)/);
  assert.match(r.out, /\n  policy \[--file PATH\]/);
  r = await cli(['--brand', 'gitbills', '--version']);
  assert.deepEqual([r.code, r.out], [0, `gitbills ${PKG.version}`]);
  r = await cli(['--version'], {brand: 'gitbills'});
  assert.equal(r.out, `gitbills ${PKG.version}`);
  r = await cli(['--brand', 'valun', '--version'], {brand: 'gitbills'});
  assert.equal(r.out, `valun ${PKG.version}`);
  for (const args of [['--brand'], ['--brand', 'hub'], ['--brand=']]) {
    r = await cli(args);
    assert.deepEqual([r.code, r.err], [2, '--brand must be gitbills or valun'], args.join(' '));
  }
  r = await cli(['preflight', '--help'], {brand: 'gitbills'});
  assert.match(r.out, /^Usage: gitbills preflight /);
  assert.match(r.out, /\nAlso: gitbills gate preflight\.$/);
  r = await cli(['policy', '--help'], {brand: 'gitbills'});
  assert.match(r.out, /^Usage: gitbills policy /);
  assert.deepEqual([cliBrandOf('/usr/local/bin/gitbills'), cliBrandOf('C:\\npm\\gitbills.cmd'), cliBrandOf('GitBills.exe'),
    cliBrandOf('/x/valun'), cliBrandOf(undefined), cliBrandOf('/x/js/src/cli.js')], ['gitbills', 'gitbills', 'gitbills', 'valun', 'valun', 'valun']);
  // The engine's advice names the command; the default is unchanged (the Wave 77 vectors pin it).
  const report = evaluatePrPreflight({diff: DIFF});
  assert.match(formatPreflightTerminal(report, {command: 'gitbills'}), /Ready: gitbills preflight --markdown/);
  assert.equal(formatPreflightTerminal(report, {command: 'gitbills'}).replaceAll('gitbills preflight', 'valun preflight'), formatPreflightTerminal(report));
  assert.equal(formatPreflightTerminal(report, null), formatPreflightTerminal(report));
});

test('Wave 78 gitbills: the bin, run under that name through a link, prints the GitBills help', async t => {
  const dir = tmpDir();
  try {
    const link = path.join(dir, 'gitbills');
    try {
      fs.symlinkSync(path.join(ROOT, 'js', 'src', 'cli.js'), link);
    } catch (e) {
      if (e?.code !== 'EPERM' && e?.code !== 'EACCES') throw e;
      t.skip('symbolic links are not available here');
      return;
    }
    const run = args => spawnSync(process.execPath, [link, ...args], {encoding: 'utf8', timeout: 60_000, windowsHide: true});
    let r = run(['--help']);
    assert.deepEqual([r.status, r.stdout.replace(/\r?\n$/, '')], [0, GITBILLS_USAGE]);
    r = run(['--version']);
    assert.equal(r.stdout.trim(), `gitbills ${PKG.version}`);
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

// ------------------------------------------------------------------------------------------------------------------
test('Wave 78 MCP: valun_repo_policy joins the gate toolset, pure and offline', async () => {
  assert.equal(GATE_TOOL_NAMES.at(-1), 'valun_repo_policy');
  const tool = repoPolicyMcpTool();
  assert.deepEqual(gateMcpTools().map(t => t.name), [...GATE_TOOL_NAMES]);
  assert.deepEqual(gateMcpTools().at(-1), tool);
  assert.deepEqual(Object.keys(tool.inputSchema.properties), ['agents_md', 'path', 'title', 'body', 'diff_lines', 'touches_code', 'touches_tests',
    'author_is_bot']);
  assert.deepEqual(tool.inputSchema.required, ['agents_md']);
  assert.equal(tool.inputSchema.additionalProperties, false);
  assert.deepEqual(tool.annotations, {readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false});
  assert.ok(/^[\x20-\x7e]+$/.test(tool.description));
  const noFetch = () => { throw new Error('network used'); };
  const text = `${H}\n- agents: vouch_required\n- require_linked_issue: true\n- max_diff_lines: 100\n`;
  let r = await dispatchFlagshipMcpTool('valun_repo_policy', {agents_md: text}, {fetchImpl: noFetch});
  assert.equal(r.isError, false);
  assert.deepEqual(r.structuredContent, {policy: ap.parseAgentsMdPolicy(text), evaluation: null});
  assert.deepEqual(JSON.parse(r.content[0].text), plain(r.structuredContent));
  r = await dispatchFlagshipMcpTool('valun_repo_policy', {agents_md: text, path: 'docs/AGENTS.md', title: 'fix', diff_lines: 500,
    touches_code: true, touches_tests: false}, {fetchImpl: noFetch});
  const policy = ap.parseAgentsMdPolicy(text, {path: 'docs/AGENTS.md'});
  assert.deepEqual(r.structuredContent, {policy, evaluation: ap.evaluatePrAgainstAgentsPolicy(policy,
    {title: 'fix', diff_lines: 500, touches_code: true, touches_tests: false})});
  assert.equal(r.structuredContent.evaluation.status, 'blocked_policy');
  r = await dispatchFlagshipMcpTool('valun_repo_policy', {agents_md: '', body: 'x'}, {fetchImpl: noFetch});
  assert.deepEqual([r.structuredContent.policy.source, r.structuredContent.evaluation.status], ['default', 'pass']);
  const err = async (a, code) => {
    const res = await dispatchFlagshipMcpTool('valun_repo_policy', a, {fetchImpl: noFetch});
    assert.deepEqual([res.isError, res.structuredContent.error], [true, code], JSON.stringify(a).slice(0, 80));
  };
  await err({agents_md: text, cwd: '.'}, 'bad_arguments');
  await err({agents_md: text, author_association: 'OWNER'}, 'bad_arguments');
  await err({}, 'bad_arguments');
  await err({agents_md: 5}, 'bad_arguments');
  await err([text], 'bad_arguments');
  await err({agents_md: text, path: ''}, 'invalid_path');
  await err({agents_md: text, diff_lines: -1}, 'invalid_field');
  await err({agents_md: text, touches_code: 'yes'}, 'invalid_field');
  await err({agents_md: text, title: 7}, 'invalid_field');
  await err({agents_md: text, diff_lines: 2.5}, 'invalid_field');
  await err({agents_md: 'x', path: 'my docs/AGENTS.md'}, 'invalid_path');
  // A lone surrogate is read as the server reads it (no refusal); a fact of the right type is never refused.
  r = await dispatchFlagshipMcpTool('valun_repo_policy', {agents_md: `${H}\n- agents: welcome ${ch(0xd800)}`}, {fetchImpl: noFetch});
  assert.equal(r.isError, false);
});

test('Wave 78 exports: the SDK surface, the typings, a browser-safe engine and plain-ASCII sources', () => {
  for (const name of ['AGENTS_POLICY_PROTOCOL', 'AGENTS_POLICY_DEFAULT_RULES', 'AGENTS_POLICY_RULE_KEYS', 'AGENTS_POLICY_HINTS',
    'AGENTS_POLICY_STATUSES', 'AgentsPolicyError', 'parseAgentsMdPolicy', 'evaluatePrAgainstAgentsPolicy', 'renderAgentsMdSnippet',
    'agentsPolicyOverridesFromHints', 'summarizeDiffForAgentsPolicy', 'formatAgentsPolicyTerminal', 'agentsPolicyMarkdownLine',
    'repoPolicyMcpTool']) {
    assert.ok(api[name] !== undefined, name);
  }
  assert.equal(api.agentsPolicy.parseAgentsMdPolicy, ap.parseAgentsMdPolicy);
  assert.equal(api.AGENTS_POLICY_PROTOCOL, 'gitbills-agents-policy/1');
  assert.deepEqual(PKG.exports['./policy'], {types: './src/agents_policy.d.ts', default: './src/agents_policy.js'});
  assert.deepEqual(PKG.bin, {valun: './src/cli.js', gitbills: './src/gitbills.js'});   // W78-RT INFO 1
  const src = fs.readFileSync(path.join(ROOT, 'js', 'src', 'agents_policy.js'), 'utf8');
  assert.ok(!/['"]node:/.test(src) && !/\bBuffer\b/.test(src) && !/\bprocess\./.test(src), 'agents_policy.js stays browser-safe');
  assert.deepEqual([...src.matchAll(/^import .* from '(.+)';$/gm)].map(m => m[1]), ['./sha256.js', './bytes.js']);
  const dts = fs.readFileSync(path.join(ROOT, 'js', 'src', 'index.d.ts'), 'utf8');
  for (const name of ['parseAgentsMdPolicy', 'evaluatePrAgainstAgentsPolicy', 'renderAgentsMdSnippet', 'repoPolicyMcpTool']) {
    assert.match(dts, new RegExp(`export function ${name}\\b`));
  }
  for (const rel of ['js/src/agents_policy.js', 'js/src/agents_policy.d.ts', 'js/src/preflight.js', 'python/src/valun/agents_policy.py',
    'spec/vectors/generate_wave78.mjs', 'spec/vectors/wave78-agents-policy.json', 'js/test/wave78-agents-policy.test.js',
    'python/tests/test_wave78_agents_policy.py']) {
    const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.ok(/^[\x09\x0a\x0d\x20-\x7e]*$/.test(text), `${rel} is plain ASCII`);
  }
});
