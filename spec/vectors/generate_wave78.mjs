#!/usr/bin/env node
// Wave 78 vectors, written next to this file:
//
//   node spec/vectors/generate_wave78.mjs [--check]
//   VALUN_APP_DIR=<a valun-app checkout> node spec/vectors/generate_wave78.mjs --check
//
// wave78-agents-policy.json: the executable AGENTS.md policy (gitbills-agents-policy/1, js/src/agents_policy.js and
// python/src/valun/agents_policy.py), whose answers equal the GitBills server's (valun-app
// lib/pilot/gitbills-agents-policy.mjs, Wave 79) byte for byte.
//   parse         parseAgentsMdPolicy inputs: no file, prose, the five prose hints (over paragraphs), explicit sections
//                 (every heading form, emphasis and colons, bullets, wrapped keys, quotes, comments, case and dashes),
//                 fenced examples, HTML comments and code spans, every warning reason with its line, the first valid
//                 value applying, line endings, a byte order mark, hidden characters, the 50-warning and 262,144-byte
//                 caps; and (W81, #279) the standalone fitzss/gitbills dialect: its README block, its key names (several
//                 words, any case, wrapped), booleans in words, its choice names, its preflight and vouch rules setting
//                 agents, its own rules read without a warning, and prose with a colon left alone. expect is the policy,
//                 expect_terminal formatAgentsPolicyTerminal(policy).
//   evaluate      evaluatePrAgainstAgentsPolicy over every rule: maintainer exemption, bots, vendor vouch and bond, scout
//                 vouches allowed and disabled, the open-PR and diff-line caps, issue references, disclosure (and a
//                 preflight receipt), tests for code, several violations, facts of another type, camelCase and
//                 snake_case names, hand-made policies. expect is the check, expect_terminal formatAgentsPolicyTerminal(
//                 policy, check, {command: 'gitbills'}), expect_brief the same with brief, expect_markdown
//                 agentsPolicyMarkdownLine(policy, check).
//   snippet       renderAgentsMdSnippet overrides (expect: the block, or {code, message}).
//   diff_summary  summarizeDiffForAgentsPolicy diffs.
//   errors        inputs the engine refuses (expect: {code, message}); js_only marks an options shape only JavaScript has.
//   terminal      formatAgentsPolicyTerminal and agentsPolicyMarkdownLine over hand-made or hostile objects.
// js/test/wave78-agents-policy.test.js, python/tests/test_wave78_agents_policy.py and spec/vectors/check_python.py
// replay the file. A long input is stored as `markdown_parts` ([fragment, repeat] pairs, joined in order). The script
// refuses to write a file Python gives a different answer for (set PYTHON to choose the interpreter), and, with
// VALUN_APP_DIR, one the server's engine gives a different parse, check or block for (snake_case facts and overrides are
// the client's own, so those cases are left out of that comparison). --check: exit 1 when the file is not what the script
// would write.
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath, pathToFileURL} from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
const CHECK = process.argv.includes('--check');
const OUT = path.join(HERE, 'wave78-agents-policy.json');
const ap = await import(pathToFileURL(path.join(ROOT, 'js', 'src', 'agents_policy.js')).href);
const BS = String.fromCharCode(92);
const asciiJson = v => `${JSON.stringify(v, null, 1).replace(/[^\x00-\x7e]/g, c => `${BS}u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)}\n`;
const ch = String.fromCharCode;
const cp = String.fromCodePoint;
const md = (...lines) => lines.join('\n');
const H = '## Pull requests from agents';
const FENCE = '`'.repeat(3);
// W81: the block fitzss/gitbills' README and `gitbills policy --init` suggest (its src/policy.js POLICY_BLOCK, v0.1.2).
const GITBILLS_BLOCK = md(H,
  '- Preflight: run `npx --yes github:fitzss/gitbills#v0.1.2 preflight --markdown` and paste its receipt into the PR body.',
  '- Max files changed: 25', '- Max lines changed: 800', '- Tests: required for code changes', '- Protected paths: .github/workflows/, LICENSE');

// ---------------------------------------------------------------------------------------------------------------------
// parse
const ALL_RULES = md(H,
  'agents: maintainers_only', 'max_open_prs_per_author: 1', 'max_diff_lines: 10000', 'require_linked_issue: true',
  'require_disclosure: true', 'require_tests_for_code: true', 'commercial_vendor_prs: require_bond', 'scout_vouches: disabled');
const parse = [
  ['no AGENTS.md (null): the default policy', {markdown: null}],
  ['an empty AGENTS.md reads as no file', {markdown: ''}],
  ['whitespace only: present, prose_only', {markdown: '  \n\t\n'}],
  ['prose only: no policy section and no hint', {markdown: md('# Contributing', '', 'Be kind and keep changes small.', '')}],
  ['prose hints only: inferred_prose, the default rules', {markdown: md('# AGENTS.md', '', 'Please open an issue first.',
    'Keep one PR at a time.', 'Run the tests before submitting.', '')}],
  ['all five prose hints', {markdown: md('# Agents', 'Link an issue in every pull request.', '', 'Only 1 open pull request at a time.',
    '', 'Disclose AI assistance in the description.', '', 'Run tests before opening a pull request.', '', 'No AI-generated PRs, please.')}],
  ['a hint reads a whole paragraph: its lines joined by spaces', {markdown: md('Keep one PR', 'at a time, please.')}],
  ['a blank line or a heading ends the paragraph a hint reads', {markdown: md('Keep one PR', '', 'at a time.', '## One PR', 'at a time')}],
  ['a heading\'s own text is read for hints', {markdown: md('## Run the tests before opening a pull request')}],
  ['disclose_ai second form: AI-generated, then disclos later in the paragraph', {markdown: md('AI-generated code', 'must be disclosed.')}],
  ['hint words need their word boundaries and whitespace', {markdown: md('onePR at a time', '', 'reissue', '', 'disclose aim', '',
    `one${ch(0xa0)}PR at a time`)}],
  ['explicit section: every directive set', {markdown: ALL_RULES}],
  ['explicit section: bullets, quotes, comments, case and dashes', {markdown: md('# AGENTS.md', '', H,
    '- Agents: Vouch-Required   # strict for now', '* max-open-prs-per-author: "3"', "  - require_linked_issue: 'YES'",
    'Scout_Vouches: DISABLED', 'commercial_vendor_prs: "require_bond" # bonded vendors only', 'max_diff_lines: 400')}],
  ['keys in backticks or bold, and a whole directive in bold', {markdown: md(H, '- `agents`: vouch_required', '**max_diff_lines**: 300',
    '__scout_vouches__: disabled', '**require_linked_issue: yes**', '`commercial_vendor_prs: allow`')}],
  ['choices take spaces or dashes; limits take null, none, unlimited or ~', {markdown: md(H, 'agents: vouch required',
    'commercial_vendor_prs: Require - Bond', 'max_open_prs_per_author: unlimited', 'max_diff_lines: ~')}],
  ['heading forms: ### GitBills with a closing sequence', {markdown: md('# Repo', '### GitBills ###', 'agents: welcome')}],
  ['heading forms: emphasis, code marks, extra spaces and a closing colon', {markdown: md('## **Pull  requests** from `agents`:',
    'require_disclosure: yes')}],
  ['heading forms: tabs, case and a closing period', {markdown: md(`##\tGitBills Policy.`, 'require_tests_for_code: true')}],
  ['two policy sections are read in order: the first valid value applies', {markdown: md('## Agent pull requests', 'agents: welcome',
    'max_diff_lines: 200', '## Other', 'agents: maintainers_only', '## gitbills', 'agents: vouch_required', 'max_diff_lines: 200')}],
  ['no policy heading: level 1, 4 spaces, a tab, no space after #, extra words', {markdown: md('# GitBills', 'agents: welcome',
    '    ## GitBills', 'agents: welcome', '\t## GitBills', 'agents: welcome', '##GitBills', 'agents: welcome',
    '## GitBills rules', 'agents: welcome', '#### GitBills', 'agents: welcome')}],
  ['a section runs to the next heading of its level; deeper headings stay inside', {markdown: md(H, 'agents: welcome',
    '### Notes', 'require_tests_for_code: true', '#### More', 'max_diff_lines: 50', '## Unrelated', 'require_disclosure: true')}],
  ['a level-3 section ends at a level-2 heading, which may open the next', {markdown: md('### gitbills', 'agents: welcome',
    `${H} ##`, 'scout_vouches: disabled')}],
  ['code fence immunity: fenced examples are never read', {markdown: md('# AGENTS.md', 'Example:', '', `${FENCE}markdown`, H,
    'agents: maintainers_only', FENCE, '', '~~~', '## GitBills', 'require_linked_issue: true', '~~~', 'Done.')}],
  ['fenced directives inside a real section are ignored', {markdown: md(H, 'agents: vouch_required', FENCE, 'agents: welcome',
    'max_diff_lines: 20', FENCE, 'require_linked_issue: true')}],
  ['a backtick fence with a backtick in its info string is no fence', {markdown: md(H, `${FENCE}js \`x\``, 'agents: welcome')}],
  ['a shorter fence does not close a longer one; a longer one does', {markdown: md('````', FENCE, H, 'agents: welcome',
    '`````', '## GitBills', 'agents: maintainers_only')}],
  ['an unclosed fence hides the rest', {markdown: md('# AGENTS.md', '~~~~', H, 'agents: maintainers_only')}],
  ['HTML comments: commented-out headings and directives are ignored', {markdown: md(H,
    '<!-- agents: maintainers_only -->', 'agents: welcome <!-- for now -->', '<!--', '## GitBills', 'require_disclosure: true',
    '-->', 'max_open_prs_per_author: 4')}],
  ['an unclosed HTML comment at the start of a line hides the rest', {markdown: md(H, 'agents: welcome', '<!-- draft',
    'max_diff_lines: 30')}],
  ['an unclosed <!-- inside a line is plain text', {markdown: md(H, 'Never write <!-- here.', 'agents: vouch_required')}],
  ['a <!-- inside a code span starts no comment', {markdown: md('Do not use `<!--` in templates.', H, 'agents: maintainers_only')}],
  ['<!--> and <!---> close at once', {markdown: md('<!-->', H, '<!--->', 'agents: vouch_required')}],
  ['warnings: each reason with its line, the default kept', {markdown: md(H, 'agents:', 'agents: everyone', 'require_linked_issue: maybe',
    'max_open_prs_per_author: 1e3', 'max_open_prs_per_author: 21', 'max_diff_lines: 007', 'max_diff_lines: 99999999999999999999',
    `commercial_vendor_prs: ${'x'.repeat(201)}`, 'max_open_pr_per_author: 2', 'scout_vouches: off', '    agents: welcome',
    'Note: prose with a colon is no directive')}],
  ['the first valid value applies; a later different or invalid one is a duplicate_key', {markdown: md(H, 'agents: nobody',
    'agents: welcome', 'agents: welcome', 'agents: vouch_required', 'agents: nobody')}],
  ['unknown keys, URLs and prose in a section', {markdown: md(H, 'Note: be kind to maintainers.', 'see https://example.com/policy',
    'agents welcome', '-agents: welcome', '1. agents: welcome', '+ agents: welcome', 'agents: welcome')}],
  ['a # comment needs a space before it; a quoted value keeps its #', {markdown: md(H, 'agents: wel#come', 'agents: welcome#x',
    'scout_vouches: "disabled # yes" # no', 'require_disclosure: # nothing')}],
  ['CRLF and lone CR line endings', {markdown: `# AGENTS.md\r\n\r\n${H}\r\nagents: vouch_required\rrequire_linked_issue: true\r\n`}],
  ['a byte order mark at the start is skipped', {markdown: `${ch(0xfeff)}${H}\nagents: welcome`}],
  ['control, format and surrogate characters leave a warning value', {markdown: md(H, `agents: ${ch(0x202e)}emoclew${ch(0x7)}`,
    `scout_vouches: ${ch(0x1b)}[31mred${ch(0x200b)}x`, `commercial_vendor_prs: caf${ch(0xe9)} ${cp(0x1f600)}`)}],
  ['a warning value is cut to 80 code points', {markdown: md(H, `agents: ${'ab'.repeat(30)}${cp(0x1f600).repeat(60)}`)}],
  ['more than 50 warnings: 49 and too_many_warnings', {markdown: md(H, ...Array.from({length: 60}, (_, i) => `max_diff_lines: x${i}`))}],
  ['.github/AGENTS.md: the path is reported, the digest is the rules\'', {markdown: md(H, 'agents: welcome'), path: '.github/AGENTS.md'}],
  ['the caller cut the text: truncated', {markdown: md(H, 'agents: welcome'), truncated: true}],
  ['over 262,144 bytes: cut at a whole character, truncated', {markdown_parts: [[`${H}\nagents: vouch_required\n`, 1],
    [`${ch(0xe9)}`, 131_100], ['\n## GitBills\nagents: maintainers_only\n', 1]]}],
  // W81 (#279): the dialect of the standalone fitzss/gitbills CLI and Action.
  ['W81 the fitzss/gitbills README block: read whole, without a warning', {markdown: GITBILLS_BLOCK}],
  ['W81 the README block inside an AGENTS.md, beside prose and a fenced example', {markdown: md('# AGENTS.md', '',
    'Run the tests before opening a pull request.', '', FENCE, '## Pull requests from agents', '- Max lines changed: 5', FENCE, '',
    GITBILLS_BLOCK, '', '## Style', 'Max lines changed: 5')}],
  ['W81 keys of several words: any case, dashes, bold, backticks and a __ wrap', {markdown: md(H, '**Max lines changed:** 300',
    '__AI disclosure__: required', '`Linked issue`: yes', '- Max-Open PRs: 3', '* Require  tests\tfor code: true')}],
  ['W81 every gitbills name of a directive', {markdown: md(H, 'Agent PRs: maintainers_only', 'max_open_prs: 4',
    'Max changed lines: 250', 'Tests required: yes', 'Issue link: required', 'AI disclosure: true', 'Vendor PRs: require_bond')}],
  ['W81 the other gitbills names: ai_prs, max_lines, require_tests, linked_issue, disclose_ai, disclosure', {markdown: md(H,
    'AI PRs: welcome', 'Max lines: 60', 'Require tests: required', 'Linked issue: no', 'Disclose AI: optional', 'Disclosure: true')}],
  ['W81 booleans in words: required, must, always, yes, true', {markdown: md(H, 'Tests: required for code changes',
    'Issue link: must name an issue', 'AI disclosure: Always, in the description')}],
  ['W81 booleans in words: optional, not required, never, off, no, false', {markdown: md(H, 'Tests: optional for docs',
    'Issue link: Not  required', 'AI disclosure: never', '## GitBills', 'require_tests_for_code: off', 'require_linked_issue: No, thanks',
    'require_disclosure: false (for now)')}],
  ['W81 words that settle nothing are still not_a_boolean', {markdown: md(H, 'Tests: maybe', 'Issue link: requires discussion',
    'AI disclosure: nope', 'require_linked_issue: maybe', 'require_tests_for_code: on')}],
  ['W81 a preflight expected: allowed_with_preflight', {markdown: md(H, '- Preflight: required')}],
  ['W81 a preflight turned off welcomes agents', {markdown: md(H, '- Preflight: optional (we read every PR)')}],
  ['W81 a required vouch outranks the preflight', {markdown: md(H, '- Preflight: run `gitbills preflight`',
    '- First-time contributors: vouch required')}],
  ['W81 a vouch made optional: allowed_with_preflight', {markdown: md(H, '- Vouch: no')}],
  ['W81 a vouch made optional and a preflight turned off: welcome', {markdown: md(H, '- First-time contributors: false',
    '## GitBills', 'vouch: optional', 'preflight: off')}],
  ['W81 an agents line outranks preflight and vouch, with no duplicate_key', {markdown: md(H, '- Preflight: no',
    '- Vouch: required', '- agents: allowed_with_preflight')}],
  ['W81 a later preflight or vouch that changes the first is a duplicate_key', {markdown: md(H, 'Preflight: run it',
    'preflight: never', 'Preflight: yes', 'Vouch: required', 'First-time contributors: optional', 'vouch: always')}],
  ['W81 gitbills choice names: agents allowed and vouched_only, scout_vouches maintainers_only', {markdown: md(H,
    'agents: Allowed', 'scout_vouches: Maintainers Only', 'commercial_vendor_prs: reject', '## GitBills', 'agents: vouched-only')}],
  ['W81 rules only gitbills enforces: read without a warning, nothing set; an empty or long value is still said', {markdown: md(H,
    'Max files changed: 25', 'max_changed_files: lots', 'Max files: 3', 'Protected paths: .github/workflows/, LICENSE',
    'Forbidden paths: secrets/', 'Do not touch: vendor/', 'Dependencies: none', 'New dependencies:', `Runtime dependencies: ${'x'.repeat(201)}`)}],
  ['W81 prose with a colon stays prose: only keys of several words that name a rule count', {markdown: md(H,
    'Please open an issue before submitting a pull request: see CONTRIBUTING.md', 'Max lines changed per file: 10',
    'See the docs: https://example.com/policy', 'Note that agents: welcome', 'Max lines: 400')}],
  ['W81 gitbills names indented 4 or more are code: indented_too_deep', {markdown: md(H, '    Max lines changed: 800',
    '\t- Tests: required', '   - Issue link: required')}],
  ['W81 limits keep their range; the first valid value of a directive applies under any of its names', {markdown: md(H,
    'Max lines changed: 20000', 'max_diff_lines: 400', 'Max lines: 800', 'Max changed lines: 400', 'Max open PRs: 0',
    'max_open_prs_per_author: 2')}],
  ['W81 a key of several words is at most 64 characters; the blanks before its colon are no part of it', {markdown: md(H,
    `Max${' '.repeat(60)}lines changed: 800`, `Max lines changed${' '.repeat(50)}: 900`)}],
];

// ---------------------------------------------------------------------------------------------------------------------
// evaluate
const P = (...lines) => md(H, ...lines);
const evaluate = [
  ['default policy (null): a plain pull request passes', {markdown: null, pr: {title: 'fix: parser'}}],
  ['default policy: a commercial vendor pull request needs a vouch', {markdown: null, pr: {isVendorPr: true}}],
  ['require_vouch: a review bond also clears a vendor pull request', {markdown: null, pr: {isVendorPr: true, hasReviewBond: true}}],
  ['require_bond: a vendor pull request needs a bond', {markdown: P('commercial_vendor_prs: require_bond'), pr: {isVendorPr: true}}],
  ["require_bond: a maintainer's vouch clears it", {markdown: P('commercial_vendor_prs: require_bond'),
    pr: {isVendorPr: true, hasMaintainerVouch: true}}],
  ['allow: vendor pull requests pass', {markdown: P('commercial_vendor_prs: allow'), pr: {isVendorPr: true}}],
  ['maintainers_only blocks an outside contributor', {markdown: P('agents: maintainers_only'), pr: {authorAssociation: 'CONTRIBUTOR'}}],
  ["maintainers_only: a maintainer's vouch clears it", {markdown: P('agents: maintainers_only'), pr: {hasMaintainerVouch: true}}],
  ['maintainer exemption: a member (any case, any spacing) is exempt from every rule', {markdown: ALL_RULES,
    pr: {authorAssociation: ' member ', isVendorPr: true, openPrsByAuthor: 9, diffLines: 50000, touchesCode: true}}],
  ['a bot is never exempt, even as a collaborator', {markdown: P('agents: maintainers_only'),
    pr: {authorAssociation: 'COLLABORATOR', authorIsBot: true}}],
  ['vouch_required: a scout aval passes when scout vouches are allowed', {markdown: P('agents: vouch_required'), pr: {hasScoutAval: true}}],
  ['vouch_required: a scout aval is not enough when scout vouches are disabled', {markdown: P('agents: vouch_required',
    'scout_vouches: disabled'), pr: {hasScoutAval: true}}],
  ['vouch_required with no vouch at all', {markdown: P('agents: vouch_required'), pr: {}}],
  ['max_open_prs_per_author: over the cap blocks', {markdown: P('max_open_prs_per_author: 2'), pr: {openPrsByAuthor: 3}}],
  ['max_open_prs_per_author: at the cap passes', {markdown: P('max_open_prs_per_author: 2'), pr: {openPrsByAuthor: 2}}],
  ['max_diff_lines: over the cap needs a vouch', {markdown: P('max_diff_lines: 400'), pr: {diffLines: 401}}],
  ["max_diff_lines: a maintainer's vouch clears it", {markdown: P('max_diff_lines: 400'), pr: {diffLines: 5000, hasMaintainerVouch: true}}],
  ['both caps: an unknown (null) count is not checked', {markdown: P('max_open_prs_per_author: 1', 'max_diff_lines: 10'),
    pr: {openPrsByAuthor: null, diffLines: null}}],
  ['require_linked_issue: no issue blocks', {markdown: P('require_linked_issue: true'), pr: {title: 'fix: crash', body: 'Fixes the crash.'}}],
  ['require_linked_issue: #123 in the body', {markdown: P('require_linked_issue: true'), pr: {title: 'fix: crash', body: 'Fixes #123'}}],
  ['require_linked_issue: an issue URL', {markdown: P('require_linked_issue: true'),
    pr: {body: 'See HTTPS://GitHub.com/acme/widget/issues/7 for context.'}}],
  ['require_linked_issue: owner/repo#N and GH-N name an issue too', {markdown: P('require_linked_issue: true'),
    pr: {title: 'Fixes acme/widget#3 (GH-4)'}}],
  ['require_linked_issue: #0, a word#12, an entity and a pull request URL are no issue', {markdown: P('require_linked_issue: true'),
    pr: {title: 'fix #0 abc#12', body: '&#123; https://github.com/acme/widget/pull/9'}}],
  ['require_linked_issue: a title is read up to 1,024 characters', {markdown: P('require_linked_issue: true'),
    pr: {title: `${'x'.repeat(1024)} #9`}}],
  ['require_disclosure: a bot without a disclosure needs a vouch', {markdown: P('require_disclosure: true'),
    pr: {authorIsBot: true, body: 'Refactor the parser.'}}],
  ['require_disclosure: AI-assisted in the body', {markdown: P('require_disclosure: true'), pr: {authorIsBot: true, body: 'AI-assisted change.'}}],
  ['require_disclosure: a Co-authored-by trailer counts', {markdown: P('require_disclosure: true'),
    pr: {authorIsBot: true, body: 'Co-authored-by: Helper <h@example.invalid>'}}],
  ['require_disclosure: a GitBills receipt URL', {markdown: P('require_disclosure: true'),
    pr: {authorIsBot: true, body: 'Receipt: https://gitbills.com/acme/widget/pull/12'}}],
  ['require_disclosure: a preflight receipt counts', {markdown: P('require_disclosure: true'),
    pr: {authorIsBot: true, hasPreflightReceipt: true, body: 'Refactor.'}}],
  ['require_disclosure: a human author is not asked', {markdown: P('require_disclosure: true'), pr: {body: 'Plain change.'}}],
  ['require_tests_for_code: code without tests needs a vouch', {markdown: P('require_tests_for_code: true'), pr: {touchesCode: true}}],
  ['require_tests_for_code: code with tests passes', {markdown: P('require_tests_for_code: true'), pr: {touchesCode: true, touchesTests: true}}],
  ['several violations: the status is the worst', {markdown: P('agents: vouch_required', 'max_open_prs_per_author: 1',
    'max_diff_lines: 100', 'require_linked_issue: true', 'require_tests_for_code: true', 'commercial_vendor_prs: require_bond'),
  pr: {openPrsByAuthor: 4, diffLines: 900, touchesCode: true, isVendorPr: true, title: 'feat: everything'}}],
  ['needs_bond outranks needs_vouch', {markdown: P('commercial_vendor_prs: require_bond', 'require_tests_for_code: true'),
    pr: {isVendorPr: true, touchesCode: true}}],
  ['facts of another type read as their defaults', {markdown: P('agents: maintainers_only', 'max_diff_lines: 10'),
    pr: {authorAssociation: 7, authorIsBot: 'true', hasMaintainerVouch: 1, diffLines: '500', title: 42}}],
  ['snake_case fact names (the client\'s own)', {markdown: P('max_diff_lines: 10', 'require_tests_for_code: true'),
    pr: {author_association: 'NONE', diff_lines: 11, touches_code: true, touches_tests: false}, client_only: true}],
  ['prose hints ride along on the check', {markdown: md('# AGENTS.md', 'Please link an issue.', '', P('agents: welcome')),
    pr: {authorAssociation: 'FIRST_TIME_CONTRIBUTOR', diffLines: 3, openPrsByAuthor: 1}}],
  ['a hand-made policy: rules only; the digest is computed from them', {policy: {rules: {agents: 'vouch_required', max_diff_lines: 50}},
    pr: {diffLines: 51}}],
  ['a hand-made policy: rule values as lines give them, and values it cannot hold read as defaults', {policy: {
    rules: {agents: 'Vouch-Required', max_diff_lines: '60', require_linked_issue: 'yes', scout_vouches: 'never', max_open_prs_per_author: 0},
    inferred_hints: ['link_issue', 'bogus', 3], policy_sha256: 'ab'.repeat(32)}, pr: {title: 'docs', diffLines: 61}}],
  // W81 (#279): the fitzss/gitbills dialect, enforced as the eight directives it names.
  ['W81 the gitbills README block: code without tests waits for a vouch', {markdown: GITBILLS_BLOCK,
    pr: {authorAssociation: 'NONE', touchesCode: true, diffLines: 120}}],
  ['W81 the gitbills README block: over 800 changed lines waits for a vouch', {markdown: GITBILLS_BLOCK,
    pr: {authorAssociation: 'CONTRIBUTOR', touchesCode: true, touchesTests: true, diffLines: 801}}],
  ['W81 the gitbills README block: a tested change within its caps passes', {markdown: GITBILLS_BLOCK,
    pr: {authorAssociation: 'FIRST_TIME_CONTRIBUTOR', touchesCode: true, touchesTests: true, diffLines: 800}}],
  ['W81 first-time contributors: vouch required holds a newcomer', {markdown: md(H, '- First-time contributors: vouch required'),
    pr: {authorAssociation: 'FIRST_TIME_CONTRIBUTOR'}}],
  ['W81 first-time contributors: vouch required, and a scout vouch clears it where scout vouches count', {markdown: md(H,
    '- First-time contributors: vouch required'), pr: {authorAssociation: 'FIRST_TIME_CONTRIBUTOR', hasScoutAval: true}}],
  ['W81 gitbills names for every rule: a pull request that breaks them all', {markdown: md(H, 'Agent PRs: vouched_only',
    'Max open PRs: 1', 'Max lines changed: 100', 'Issue link: required', 'AI disclosure: required', 'Tests: required',
    'Vendor PRs: require_bond', 'Scout vouches: maintainers_only'), pr: {authorIsBot: true, hasScoutAval: true, openPrsByAuthor: 2,
    diffLines: 101, touchesCode: true, isVendorPr: true, title: 'feat: add a provider'}}],
];

// ---------------------------------------------------------------------------------------------------------------------
// snippet
const snippet = [
  ['no overrides: the six-line starter block', {}],
  ['null overrides: the same block', null],
  ['overrides: stricter agents, a diff cap, scout vouches off', {agents: 'vouch_required', max_diff_lines: 400, scout_vouches: 'disabled'}],
  ['a null limit is written as null', {max_open_prs_per_author: null}],
  ['an override set to its default is written too', {require_tests_for_code: false, scout_vouches: 'allow'}],
  ['values as lines give them', {agents: ' Vouch-Required ', max_diff_lines: '250', require_tests_for_code: 'yes', max_open_prs_per_author: 'none'}],
  ['camelCase overrides (the client\'s own)', {maxOpenPrsPerAuthor: 1, requireTestsForCode: true, commercialVendorPrs: 'require_bond'}, true],
  ['an unknown rule is refused', {max_prs: 3}],
  ['a value out of range is refused', {max_diff_lines: 5}],
  ['a number for a boolean is refused', {require_disclosure: 1}],
  ['a value that is no choice is refused', {agents: 'everyone'}],
  ['W81 values as gitbills writes them are written as the directives take them', {agents: 'vouched_only',
    require_tests_for_code: 'required for code changes', require_disclosure: 'optional', scout_vouches: 'maintainers_only'}],
];

// ---------------------------------------------------------------------------------------------------------------------
// diff_summary
const edit = (rel, removed, added) => `diff --git a/${rel} b/${rel}\n--- a/${rel}\n+++ b/${rel}\n`
  + `@@ -1,${removed.length} +1,${added.length} @@\n${removed.map(l => `-${l}\n`).join('')}${added.map(l => `+${l}\n`).join('')}`;
const newFile = (rel, lines) => `diff --git a/${rel} b/${rel}\nnew file mode 100644\n--- /dev/null\n+++ b/${rel}\n`
  + `@@ -0,0 +1,${lines.length} @@\n${lines.map(l => `+${l}\n`).join('')}`;
const diffSummary = [
  ['a code change without tests', edit('src/parser.py', ['x = 1'], ['x = 2', 'y = 3'])],
  ['a code change with its test', edit('lib/a.js', ['a'], ['b']) + newFile('test/a.test.js', ['ok'])],
  ['docs and config only', edit('README.md', ['old'], ['new']) + edit('package.json', ['{}'], ['{"a": 1}'])],
  ['test files only (every naming)', newFile('tests/test_x.py', ['t']) + newFile('pkg/foo_test.go', ['t'])
    + newFile('src/FooTest.java', ['t']) + newFile('web/a.spec.ts', ['t']) + newFile('conftest.py', ['t'])],
  ['a deleted file and a removed line that starts with --', `diff --git a/old.rb b/old.rb\ndeleted file mode 100644\n--- a/old.rb\n`
    + '+++ /dev/null\n@@ -1,2 +0,0 @@\n-puts 1\n--- comment\n'],
  ['a quoted path and CRLF line ends', 'diff --git "a/src/ma ths.ts" "b/src/ma ths.ts"\r\n--- "a/src/ma ths.ts"\r\n'
    + '+++ "b/src/ma ths.ts"\r\n@@ -1 +1 @@\r\n-let a = 1\r\n+let a = 2\r\n'],
  ['a plain unified diff without git headers', '--- a/app.go\n+++ b/app.go\n@@ -3,2 +3,3 @@\n ctx\n-x\n+y\n+z\n'],
  ['context lines and a no-newline marker are not counted', edit('src/m.rs', ['a'], ['b']).replace('@@ -1,1 +1,1 @@\n',
    '@@ -1,3 +1,3 @@\n keep\n\n') + `${BS} No newline at end of file\n`],
  ['a hunk header with a huge count', 'diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,99999999999999999999 +1,1 @@\n+a\n-b\n'],
  ['an empty diff', ''],
  ['dot files and extensionless files are not code', newFile('.eslintrc', ['{}']) + newFile('Makefile', ['all:'])
    + newFile('bin/run', ['#!/bin/sh'])],
];

// ---------------------------------------------------------------------------------------------------------------------
// errors
const errors = [
  ['parse: a number is no AGENTS.md text', {fn: 'parse', markdown: 42}],
  ['parse: an empty path', {fn: 'parse', markdown: 'x', path: ''}],
  ['parse: a path with a space', {fn: 'parse', markdown: 'x', path: 'my docs/AGENTS.md'}],
  ['parse: a path that is not ASCII', {fn: 'parse', markdown: 'x', path: `caf${ch(0xe9)}/AGENTS.md`}],
  ['parse: a path with a .. part', {fn: 'parse', markdown: 'x', path: 'docs/../AGENTS.md'}],
  ['parse: a path of six parts', {fn: 'parse', markdown: 'x', path: 'a/b/c/d/e/AGENTS.md'}],
  ['parse: an unknown option', {fn: 'parse', markdown: 'x', options: {path: 'AGENTS.md', strict: true}}, true],
  ['parse: options that are not an object', {fn: 'parse', markdown: 'x', options: ['AGENTS.md']}, true],
  ['evaluate: a policy that is an array', {fn: 'evaluate', policy: [], pr: {}}],
  ['evaluate: a policy that is a string', {fn: 'evaluate', policy: 'agents: welcome', pr: {}}],
  ['evaluate: a pull request that is an array', {fn: 'evaluate', policy: null, pr: []}],
  ['evaluate: a pull request that is a number', {fn: 'evaluate', policy: null, pr: 5}],
  ['snippet: overrides that are not an object', {fn: 'snippet', overrides: 'strict'}],
  ['snippet: overrides that are an array', {fn: 'snippet', overrides: ['agents']}],
  ['summarize: a diff that is not a string', {fn: 'summarize', diff: ['diff']}],
];

// ---------------------------------------------------------------------------------------------------------------------
// terminal
const terminal = [
  ['an empty object and no check', {policy: {}, evaluation: null, options: {}}],
  ['not an object at all', {policy: 'AGENTS.md', evaluation: 7, options: null}],
  ['hostile strings are shown, never run', {policy: {protocol: `x${ch(0x1b)}]8;;https://x.invalid${ch(7)}y`,
    path: `AGENTS${ch(0x202e)}.md`, source: 'explicit_section', rules: {agents: `w${ch(0x0a)}x`, max_diff_lines: 2.0,
      require_disclosure: 'yes'}, explicit_keys: ['agents', 7], inferred_hints: ['link_issue', 'bogus', 3],
    parse_warnings: [{key: `k${ch(0x0d)}`, value: 'a"b\\c', reason: 'r', line: 'x'}, {key: null, value: null, reason: 'too_many_warnings',
      line: null}, 'nope'], policy_sha256: 'nothex'},
  evaluation: {status: ['blocked_policy'], violations: [{severity: 'high', code: 'c', message: `m${ch(0x2029)}n`}, 5]},
  options: {command: 'gitbills'}}],
  ['brief mode with warnings, hints and a blocked check', {policy: ap.parseAgentsMdPolicy(md('Open an issue first.', '', H,
    'require_linked_issue: true', 'max_diff_lines: huge')), evaluation: null, options: {brief: true, command: 'gitbills'},
  check: {title: 'no link'}}],
  ['an exempt maintainer', {policy: ap.parseAgentsMdPolicy(P('agents: maintainers_only')), evaluation: null,
    options: {command: 'valun'}, check: {authorAssociation: 'OWNER'}}],
  ['a truncated policy and an unknown command name', {policy: {protocol: 'gitbills-agents-policy/1', present: true,
    source: 'prose_only', truncated: true, path: 'AGENTS.md'}, evaluation: {status: 'pass', exempt: null, violations: []},
  options: {command: 'other', brief: 'yes'}}],
];

// ---------------------------------------------------------------------------------------------------------------------
const attempt = f => {
  try {
    return {value: f()};
  } catch (e) {
    if (!(e instanceof ap.AgentsPolicyError)) throw e;
    return {error: {code: e.code, message: e.message}};
  }
};
const markdownOf = input => (input.markdown_parts ? input.markdown_parts.map(([f, n]) => f.repeat(n)).join('') : input.markdown);
const parseOptions = input => ({...(input.path === undefined ? {} : {path: input.path}), ...(input.truncated === undefined ? {} : {truncated: input.truncated})});
const policyOf = (engine, input) => (Object.hasOwn(input, 'policy') ? input.policy : engine.parseAgentsMdPolicy(input.markdown, parseOptions(input)));
const plain = v => JSON.parse(JSON.stringify(v));

const vectors = {
  protocol: 'valun-spec-vectors/wave78-agents-policy',
  generated_by: 'spec/vectors/generate_wave78.mjs',
  note: 'parse expect is js/src/agents_policy.js parseAgentsMdPolicy(markdown, {path, truncated}) and expect_terminal its '
    + 'formatAgentsPolicyTerminal(policy); evaluate expect is evaluatePrAgainstAgentsPolicy(policy, pr) where policy is '
    + 'input.policy when given, else parseAgentsMdPolicy(input.markdown, {path, truncated}), expect_terminal '
    + "formatAgentsPolicyTerminal(policy, check, {command: 'gitbills'}), expect_brief the same with brief: true and "
    + 'expect_markdown agentsPolicyMarkdownLine(policy, check); snippet expect is renderAgentsMdSnippet(input) or {code, '
    + 'message}; diff_summary expect is summarizeDiffForAgentsPolicy(input); errors expect {code, message} of the '
    + 'AgentsPolicyError (js_only: an options shape only JavaScript can pass); terminal expect is formatAgentsPolicyTerminal('
    + 'policy, evaluation, options) and expect_markdown agentsPolicyMarkdownLine(policy, evaluation). '
    + 'python/src/valun/agents_policy.py must give each exactly (keywords path and truncated; command and brief). parse, '
    + 'evaluate and snippet answers are also the GitBills server engine\'s (valun-app lib/pilot/gitbills-agents-policy.mjs), '
    + 'but for cases marked client_only (snake_case or camelCase names the server does not read). A parse input holds '
    + 'markdown, or markdown_parts ([fragment, repeat] pairs, joined in order).',
  parse: parse.map(([name, input]) => {
    const policy = ap.parseAgentsMdPolicy(markdownOf(input), parseOptions(input));
    return {name, input, expect: plain(policy), expect_terminal: ap.formatAgentsPolicyTerminal(policy)};
  }),
  evaluate: evaluate.map(([name, input]) => {
    const {client_only: clientOnly, ...stored} = input;
    const policy = policyOf(ap, stored);
    const check = ap.evaluatePrAgainstAgentsPolicy(policy, stored.pr);
    return {name, input: stored, ...(clientOnly ? {client_only: true} : {}), expect: plain(check),
      expect_terminal: ap.formatAgentsPolicyTerminal(policy, check, {command: 'gitbills'}),
      expect_brief: ap.formatAgentsPolicyTerminal(policy, check, {command: 'gitbills', brief: true}),
      expect_markdown: ap.agentsPolicyMarkdownLine(policy, check)};
  }),
  snippet: snippet.map(([name, input, clientOnly]) => {
    const r = attempt(() => ap.renderAgentsMdSnippet(input));
    return {name, input, ...(clientOnly ? {client_only: true} : {}), expect: r.error ?? r.value};
  }),
  diff_summary: diffSummary.map(([name, input]) => ({name, input, expect: ap.summarizeDiffForAgentsPolicy(input)})),
  errors: errors.map(([name, input, jsOnly]) => {
    const r = attempt(() => {
      if (input.fn === 'parse') return ap.parseAgentsMdPolicy(input.markdown, Object.hasOwn(input, 'options') ? input.options : {path: input.path});
      if (input.fn === 'evaluate') return ap.evaluatePrAgainstAgentsPolicy(input.policy, input.pr);
      if (input.fn === 'snippet') return ap.renderAgentsMdSnippet(input.overrides);
      return ap.summarizeDiffForAgentsPolicy(input.diff);
    });
    if (!r.error) throw new Error(`errors case "${name}" did not fail`);
    return {name, input, ...(jsOnly ? {js_only: true} : {}), expect: r.error};
  }),
  terminal: terminal.map(([name, input]) => {
    const policy = plain(input.policy);
    const evaluation = input.check ? ap.evaluatePrAgainstAgentsPolicy(input.policy, input.check) : input.evaluation;
    const stored = {policy, evaluation: evaluation === undefined ? null : plain(evaluation), options: input.options};
    return {name, input: stored, expect: ap.formatAgentsPolicyTerminal(stored.policy, stored.evaluation, stored.options),
      expect_markdown: ap.agentsPolicyMarkdownLine(stored.policy, stored.evaluation)};
  }),
};

// With VALUN_APP_DIR, the GitBills server's engine must give every parse, check and block (its errors are TypeErrors).
if (process.env.VALUN_APP_DIR) {
  const srv = await import(pathToFileURL(path.join(process.env.VALUN_APP_DIR, 'lib', 'pilot', 'gitbills-agents-policy.mjs')).href);
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  for (const c of vectors.parse) {
    if (!same(srv.parseAgentsMdPolicy(markdownOf(c.input), parseOptions(c.input)), c.expect)) throw new Error(`the server disagrees on parse case "${c.name}"`);
  }
  for (const c of vectors.evaluate) {
    if (c.client_only) continue;
    if (!same(srv.evaluatePrAgainstAgentsPolicy(policyOf(srv, c.input), c.input.pr), c.expect)) throw new Error(`the server disagrees on evaluate case "${c.name}"`);
  }
  for (const c of vectors.snippet) {
    if (c.client_only) continue;
    let got;
    try { got = srv.renderAgentsMdSnippet(c.input ?? {}); } catch { got = null; }
    if (typeof c.expect === 'string' ? got !== c.expect : got !== null) throw new Error(`the server disagrees on snippet case "${c.name}"`);
  }
  console.log(`the server engine at ${process.env.VALUN_APP_DIR} agrees`);
}

// Python must give the same answers before the file is written.
const PY = String.raw`
import json, sys
sys.path.insert(0, sys.argv[1])
from valun import agents_policy as ap
v = json.loads(sys.stdin.buffer.read().decode('utf-8'))
def markdown_of(inp):
    return ''.join(f * n for f, n in inp['markdown_parts']) if 'markdown_parts' in inp else inp.get('markdown')
def parse_kw(inp):
    return {k: inp[k] for k in ('path', 'truncated') if k in inp}
def attempt(f):
    try:
        return f()
    except ap.AgentsPolicyError as e:
        return {'code': e.code, 'message': e.message}
def options_kw(o):
    o = o if isinstance(o, dict) else {}
    return {k: o[k] for k in ('command', 'brief') if k in o}
out = {'parse': [], 'evaluate': [], 'snippet': [], 'diff_summary': [], 'errors': [], 'terminal': []}
for c in v['parse']:
    p = ap.parse_agents_md_policy(markdown_of(c['input']), **parse_kw(c['input']))
    out['parse'].append([p, ap.format_agents_policy_terminal(p)])
for c in v['evaluate']:
    inp = c['input']
    p = inp['policy'] if 'policy' in inp else ap.parse_agents_md_policy(inp.get('markdown'), **parse_kw(inp))
    e = ap.evaluate_pr_against_agents_policy(p, inp['pr'])
    out['evaluate'].append([e, ap.format_agents_policy_terminal(p, e, command='gitbills'),
                            ap.format_agents_policy_terminal(p, e, command='gitbills', brief=True),
                            ap.agents_policy_markdown_line(p, e)])
for c in v['snippet']:
    out['snippet'].append(attempt(lambda: ap.render_agents_md_snippet(c['input'])))
for c in v['diff_summary']:
    out['diff_summary'].append(ap.summarize_diff_for_agents_policy(c['input']))
for c in v['errors']:
    inp = c['input']
    if c.get('js_only'):
        out['errors'].append(None)
    elif inp['fn'] == 'parse':
        out['errors'].append(attempt(lambda: ap.parse_agents_md_policy(inp['markdown'], **parse_kw(inp))))
    elif inp['fn'] == 'evaluate':
        out['errors'].append(attempt(lambda: ap.evaluate_pr_against_agents_policy(inp['policy'], inp['pr'])))
    elif inp['fn'] == 'snippet':
        out['errors'].append(attempt(lambda: ap.render_agents_md_snippet(inp['overrides'])))
    else:
        out['errors'].append(attempt(lambda: ap.summarize_diff_for_agents_policy(inp['diff'])))
for c in v['terminal']:
    inp = c['input']
    out['terminal'].append([ap.format_agents_policy_terminal(inp['policy'], inp['evaluation'], **options_kw(inp['options'])),
                            ap.agents_policy_markdown_line(inp['policy'], inp['evaluation'])])
sys.stdout.write(json.dumps(out, ensure_ascii=True, separators=(',', ':')))
`;
const py = spawnSync(process.env.PYTHON || 'python', ['-B', '-c', PY, path.join(ROOT, 'python', 'src')], {
  input: JSON.stringify(vectors), encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, windowsHide: true,
  env: {...process.env, PYTHONDONTWRITEBYTECODE: '1', PYTHONIOENCODING: 'utf-8'},
});
if (py.status !== 0) throw new Error(`python failed: ${py.stderr}`);
const answers = JSON.parse(py.stdout);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
vectors.parse.forEach((c, i) => {
  if (!same(answers.parse[i], [c.expect, c.expect_terminal])) throw new Error(`python disagrees on parse case "${c.name}"`);
});
vectors.evaluate.forEach((c, i) => {
  if (!same(answers.evaluate[i], [c.expect, c.expect_terminal, c.expect_brief, c.expect_markdown])) {
    throw new Error(`python disagrees on evaluate case "${c.name}"`);
  }
});
vectors.snippet.forEach((c, i) => {
  if (!same(answers.snippet[i], c.expect)) throw new Error(`python disagrees on snippet case "${c.name}"`);
});
vectors.diff_summary.forEach((c, i) => {
  if (!same(answers.diff_summary[i], c.expect)) throw new Error(`python disagrees on diff_summary case "${c.name}"`);
});
vectors.errors.forEach((c, i) => {
  if (!c.js_only && !same(answers.errors[i], c.expect)) throw new Error(`python disagrees on errors case "${c.name}"`);
});
vectors.terminal.forEach((c, i) => {
  if (!same(answers.terminal[i], [c.expect, c.expect_markdown])) throw new Error(`python disagrees on terminal case "${c.name}"`);
});

const text = asciiJson(vectors);
const counts = ['parse', 'evaluate', 'snippet', 'diff_summary', 'errors', 'terminal'].map(k => `${vectors[k].length} ${k}`).join(', ');
if (CHECK) {
  const current = fs.existsSync(OUT) ? fs.readFileSync(OUT, 'utf8') : '';
  if (current !== text) {
    console.error(`${path.relative(ROOT, OUT)} is not what the generator writes: run node spec/vectors/generate_wave78.mjs`);
    process.exit(1);
  }
  console.log(`${path.relative(ROOT, OUT)}: up to date (${counts}; Python agrees)`);
} else {
  fs.writeFileSync(OUT, text);
  console.log(`wrote ${path.relative(ROOT, OUT)} (${counts}; Python agrees)`);
}
