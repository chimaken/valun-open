// Wave 79: a repository's AGENTS.md as executable policy for pull requests from agents (gitbills-agents-policy/1,
// lib/pilot/gitbills-agents-policy.mjs). The parser against its rules (fenced code and HTML comments never apply, a
// section's bounds, strict values with warnings, prose hints that never bind, the byte cap) and against time bounds on
// pathological input; the evaluator rule by rule; the section to paste, round trip; the raw.githubusercontent.com
// reader's refusals before any read, its bounded read and what it never sends; the cache and its two budgets; and the
// pages and JSON as served on both hosts, against the CSP and the gate's word list. Every special character here is
// built from its code point and every private word from pieces, so this file is plain ASCII and holds neither.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {PilotError} from '../lib/pilot/core.mjs';
import {productNav, gitBillsNav} from '../lib/pilot/product-nav.mjs';
import {EMPIRICAL_STUDY_DATA, STUDY_CSP} from '../lib/pilot/gitbills-study.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {auditPrDiff} from '../lib/pilot/gitbills-audit.mjs';
import {evaluatePrSlopGate} from '../lib/pilot/slop-gate.mjs';
import {
  AGENTS_POLICY_PROTOCOL, AGENTS_POLICY_MAX_BYTES, AGENTS_POLICY_DEFAULTS, AGENTS_POLICY_KEYS, AGENTS_POLICY_HEADINGS, AGENTS_POLICY_HINTS,
  AGENTS_POLICY_VIOLATIONS, AGENTS_POLICY_STATUSES, AGENTS_POLICY_SNIPPET_HEADING, AGENTS_POLICY_SNIPPET_DEFAULTS, AGENTS_POLICY_CSP,
  AGENTS_POLICY_HEADERS, AGENTS_POLICY_JSON_HEADERS, AGENTS_POLICY_SAMPLE_PR, AGENTS_POLICY_FILE_PATHS, AGENTS_POLICY_CACHE_MS,
  AGENTS_POLICY_CHOICES, AGENTS_POLICY_RANGES, MAX_PARSE_WARNINGS,
  parseAgentsMdPolicy, evaluatePrAgainstAgentsPolicy, renderAgentsMdSnippet, agentsPolicyOverridesFromHints, fetchDefaultBranchAgentsMd,
  createAgentsPolicyCache, createAgentsPolicyResponse, matchAgentsPolicyPath,
} from '../lib/pilot/gitbills-agents-policy.mjs';

const MODULE_FILE = 'lib/pilot/gitbills-agents-policy.mjs';
const MODULE_SOURCE = fs.readFileSync(new URL(`../${MODULE_FILE}`, import.meta.url), 'utf8');
const cp = (...codes) => String.fromCodePoint(...codes);
const ZWSP = cp(0x200b), RLO = cp(0x202e), BOM = cp(0xfeff), EURO = cp(0x20ac), E_ACUTE = cp(0xe9), GRIN = cp(0x1f600);
const REPLACEMENT = cp(0xfffd), NUL = cp(0), TAB = cp(9), CR = cp(13), BACKSLASH = cp(92);
// The gate's word list as the spec gives it, and as /radar's tests hold gitbills.com to it (Zcash's words too).
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const FORBIDDEN_GITBILLS_RE = new RegExp(`${FORBIDDEN_RE.source}|zcash|zatoshi|shielded`, 'i');
// The private words the open-source sync refuses, assembled at run time so this file never holds one whole.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['bra', 'in/e8dc'],
  ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']].map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const plainAscii = text => [...text].every(c => {
  const n = c.codePointAt(0);
  return n === 9 || n === 10 || (n >= 32 && n <= 126);
});
// A page as a reader copies it: keepCodeWhole's no-wrap spans and line-break hints add no characters.
const unwrapped = html => html.replace(/<span class="nw">|<\/span>(?=[^<]*<\/code>)|<wbr>/g, '');
const md = (...lines) => lines.join('\n');
const parse = (...lines) => parseAgentsMdPolicy(md(...lines));
const ordered = rules => Object.fromEntries(AGENTS_POLICY_KEYS.map(k => [k, rules[k]]));
const sha = rules => createHash('sha256').update(JSON.stringify({protocol: 'gitbills-agents-policy/1', rules: ordered(rules)})).digest('hex');
const DEFAULT_SHA = sha(AGENTS_POLICY_DEFAULTS);
const T0 = Date.UTC(2026, 11, 5, 12, 0, 0);
const clockAt = (start = T0) => {
  const c = {now: start};
  c.fn = () => c.now;
  return c;
};
// The fastest of a few runs in milliseconds, after one to warm up.
function fastest(fn, runs = 3) {
  fn();
  let best = Infinity;
  for (let i = 0; i < runs; i++) {
    const t = process.hrtime.bigint();
    fn();
    best = Math.min(best, Number(process.hrtime.bigint() - t) / 1e6);
  }
  return best;
}
// A stand-in for raw.githubusercontent.com: files by lowercase owner/repo, each a text (its AGENTS.md), {file, text} (a
// text at another path) or a status (every path answers it); anything else is a 404. Every call is recorded.
function rawGithub(files = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({url, init});
    const m = /^https:\/\/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/([^/]+)\/(.+)$/.exec(url);
    assert.ok(m, url);
    const entry = files[`${m[1]}/${m[2]}`.toLowerCase()];
    if (typeof entry === 'number') return new Response('', {status: entry});
    if (typeof entry === 'string' && m[4] === 'AGENTS.md') return new Response(entry, {status: 200});
    if (entry && typeof entry === 'object' && entry.file === m[4]) return new Response(entry.text, {status: 200});
    return new Response('404: Not Found', {status: 404});
  };
  const reads = repo => calls.filter(c => c.url.toLowerCase().includes(`.com/${repo.toLowerCase()}/`)).length;
  return {fetchImpl, calls, reads};
}
const respond = (opts = {}) => createAgentsPolicyResponse({origin: 'https://gitbills.com', isGitBillsHost: true, clientIpKey: '203.0.113.7', ...opts});
const policyOf = rules => parse('## GitBills', ...Object.entries(rules).map(([k, v]) => `- ${k}: ${v === null ? 'null' : v}`));
const STRICT = policyOf({agents: 'maintainers_only', max_open_prs_per_author: 1, max_diff_lines: 100, require_linked_issue: true, require_disclosure: true,
  require_tests_for_code: true, commercial_vendor_prs: 'require_bond', scout_vouches: 'disabled'});
const codes = r => r.violations.map(v => v.code);
const addFile = (file, text) => {
  const rows = text.split('\n');
  return [`diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..1111111', '--- /dev/null', `+++ b/${file}`,
    `@@ -0,0 +1,${rows.length} @@`, ...rows.map(l => `+${l}`)].join('\n') + '\n';
};

// ======================================================================================================================
// The parser
// ======================================================================================================================
test('no file: the default policy, present false, source default, frozen, with the hash of the default rules', () => {
  for (const none of [null, undefined, '']) {
    const p = parseAgentsMdPolicy(none);
    assert.deepEqual(p, {protocol: AGENTS_POLICY_PROTOCOL, present: false, path: 'AGENTS.md', source: 'default', truncated: false,
      rules: AGENTS_POLICY_DEFAULTS, explicit_keys: [], inferred_hints: [], parse_warnings: [], policy_sha256: DEFAULT_SHA});
    assert.deepEqual(Object.keys(p), ['protocol', 'present', 'path', 'source', 'truncated', 'rules', 'explicit_keys', 'inferred_hints', 'parse_warnings', 'policy_sha256']);
    for (const part of [p, p.rules, p.explicit_keys, p.inferred_hints, p.parse_warnings]) assert.ok(Object.isFrozen(part));
    assert.throws(() => { p.rules.agents = 'welcome'; }, TypeError);
  }
  assert.equal(AGENTS_POLICY_PROTOCOL, 'gitbills-agents-policy/1');
  assert.deepEqual(AGENTS_POLICY_HEADINGS, ['pull requests from agents', 'agent pull requests', 'gitbills', 'gitbills policy']);
  assert.deepEqual(AGENTS_POLICY_DEFAULTS, {agents: 'allowed_with_preflight', max_open_prs_per_author: null, max_diff_lines: null, require_linked_issue: false,
    require_disclosure: false, require_tests_for_code: false, commercial_vendor_prs: 'require_vouch', scout_vouches: 'allow'});
  assert.deepEqual(AGENTS_POLICY_CHOICES, {agents: ['welcome', 'allowed_with_preflight', 'vouch_required', 'maintainers_only'],
    commercial_vendor_prs: ['allow', 'require_vouch', 'require_bond'], scout_vouches: ['allow', 'disabled']});
  assert.deepEqual(AGENTS_POLICY_RANGES, {max_open_prs_per_author: [1, 20], max_diff_lines: [10, 10000]});
  // A file that is there but blank is present, with no rules in it; the path is reported as given.
  assert.deepEqual([parseAgentsMdPolicy('   ').present, parseAgentsMdPolicy('   ').source], [true, 'prose_only']);
  assert.equal(parseAgentsMdPolicy('x', {path: '.github/AGENTS.md'}).path, '.github/AGENTS.md');
});

test('what is not text, or not a repository path, is a TypeError', () => {
  for (const bad of [42, {}, [], true, Buffer.from('## GitBills'), Symbol('x')]) assert.throws(() => parseAgentsMdPolicy(bad), TypeError, String(typeof bad));
  for (const path of ['', '../AGENTS.md', 'a/../b', '/AGENTS.md', 'a//b', 'x'.repeat(101), 'a b', 5, null]) {
    assert.throws(() => parseAgentsMdPolicy('x', {path}), TypeError, String(path));
  }
});

test('an explicit section sets each directive it names; the keys and the hash do not depend on the order or the dress of the lines', () => {
  const rules = {agents: 'vouch_required', max_open_prs_per_author: 3, max_diff_lines: 800, require_linked_issue: true, require_disclosure: true,
    require_tests_for_code: true, commercial_vendor_prs: 'require_bond', scout_vouches: 'disabled'};
  const forward = policyOf(rules);
  const backward = parse('### GitBills policy', ...Object.entries(rules).reverse().map(([k, v]) => `* **${k.toUpperCase()}**: ${String(v).toUpperCase()}   # set by the maintainers`));
  for (const p of [forward, backward]) {
    assert.equal(p.source, 'explicit_section');
    assert.deepEqual(p.rules, rules);
    assert.deepEqual(p.explicit_keys, AGENTS_POLICY_KEYS);
    assert.deepEqual(p.parse_warnings, []);
    assert.equal(p.policy_sha256, sha(rules));
  }
  assert.notEqual(forward.policy_sha256, DEFAULT_SHA);
  // A section that sets nothing is still a section.
  const empty = parse('## GitBills', 'We read pull requests on Fridays.');
  assert.deepEqual([empty.source, empty.explicit_keys, empty.policy_sha256], ['explicit_section', [], DEFAULT_SHA]);
});

test('headings: the four names at level 2 or 3, in any case and dress; nothing else opens a section', () => {
  const body = '- agents: vouch_required';
  for (const h of ['## Pull requests from agents', '### Agent pull requests', '## GitBills', '### GitBills policy', '## PULL REQUESTS FROM AGENTS',
    '##   Pull   requests   from   agents   ##', '## **GitBills** Policy:', '## `GitBills`', '   ### gitbills policy.', '## GitBills ###',
    '## Pull requests from agents <!-- the policy -->', `##${TAB}GitBills`]) {
    const p = parse('# Project', h, body);
    assert.equal(p.source, 'explicit_section', h);
    assert.equal(p.rules.agents, 'vouch_required', h);
  }
  for (const h of ['# GitBills', '#### GitBills', '##GitBills', '    ## GitBills', `${TAB}## GitBills`, '## GitBills rules', '## Pull requests from AI agents',
    '## Agent PRs', '> ## GitBills', '- ## GitBills', '<!-- ## GitBills -->', `## ${'GitBills '.repeat(30)}`]) {
    const p = parse('# Project', h, body);
    assert.equal(p.source, 'prose_only', h);
    assert.equal(p.rules.agents, 'allowed_with_preflight', h);
  }
  // A setext heading is no ATX heading.
  assert.equal(parse('GitBills', '========', body).source, 'prose_only');
});

test('a section runs to the next heading of the same or a higher level; deeper headings stay inside; every matching section is read', () => {
  const p = parse(
    '## GitBills',
    '- agents: vouch_required',
    '### Limits',
    '- max_open_prs_per_author: 3',
    '#### Even deeper',
    '- max_diff_lines: 400',
    '## Development',
    '- require_linked_issue: true',
    '# Appendix',
    '### Agent pull requests',
    '- require_tests_for_code: yes',
    '- agents: welcome',
    '### Next',
    '- scout_vouches: disabled',
  );
  assert.deepEqual(p.rules, {...AGENTS_POLICY_DEFAULTS, agents: 'vouch_required', max_open_prs_per_author: 3, max_diff_lines: 400, require_tests_for_code: true});
  assert.deepEqual(p.explicit_keys, ['agents', 'max_open_prs_per_author', 'max_diff_lines', 'require_tests_for_code']);
  assert.deepEqual(p.parse_warnings, [{key: 'agents', value: 'welcome', reason: 'duplicate_key', line: 12}]);
});

test('fenced code: a sample section inside ``` or ~~~ never applies, by CommonMark\'s fence rules', () => {
  const sample = ['## Pull requests from agents', '- agents: maintainers_only', '- max_diff_lines: 50'];
  for (const [open, close] of [['```', '```'], ['~~~', '~~~'], ['```markdown', '```'], ['~~~ md', '~~~'], ['   ```', '```'], ['````', '`````'], ['```', '   ```   ']]) {
    const p = parse('# Contributing', open, ...sample, close, 'Thanks.');
    assert.equal(p.source, 'prose_only', open);
    assert.deepEqual(p.rules, AGENTS_POLICY_DEFAULTS, open);
  }
  // A shorter fence or the other character closes nothing; the section after the real close applies.
  const inner = parse('````', '```', ...sample, '~~~~', '````', '## GitBills', '- agents: vouch_required');
  assert.deepEqual([inner.rules.agents, inner.rules.max_diff_lines], ['vouch_required', null]);
  // A closing fence has nothing after its run; a backtick fence's info string holds no backtick (else it is no fence).
  assert.deepEqual(parse('```', '``` not a close', ...sample, '```').rules, AGENTS_POLICY_DEFAULTS);
  assert.equal(parse('``` a`b', ...sample).rules.agents, 'maintainers_only');
  // Four spaces in is no fence, so what follows is real.
  assert.equal(parse('    ```', ...sample, '    ```').rules.agents, 'maintainers_only');
  // A fence never closed hides the rest of the file; a fence inside the section hides only its own lines.
  assert.deepEqual(parse('~~~', ...sample).rules, AGENTS_POLICY_DEFAULTS);
  const within = parse('## GitBills', '- agents: vouch_required', '```yaml', '- max_diff_lines: 50', '- agents: welcome', '```', '- max_diff_lines: 300');
  assert.deepEqual([within.rules.agents, within.rules.max_diff_lines, within.parse_warnings], ['vouch_required', 300, []]);
  // A sample with prose rules inside a fence gives no hint either.
  assert.deepEqual(parse('```', 'No AI-generated PRs.', 'Open an issue first.', '```').inferred_hints, []);
});

test('HTML comments: commented-out headings and directives never apply; a comment on a directive line is dropped', () => {
  const p = parse(
    '<!--',
    '## GitBills',
    '- agents: welcome',
    '-->',
    '## Pull requests from agents <!-- the real one -->',
    '- agents: vouch_required <!-- was welcome -->',
    '<!-- - max_diff_lines: 50 -->',
    '- max_open_prs_per_author: <!-->3',
    '- require_linked_issue: <!--->yes',
    '- require_disclosure: yes <!-- a note',
    '- require_tests_for_code: true',
    'that goes on -->',
  );
  assert.deepEqual(p.rules, {...AGENTS_POLICY_DEFAULTS, agents: 'vouch_required', max_open_prs_per_author: 3, require_linked_issue: true, require_disclosure: true});
  assert.deepEqual(p.parse_warnings, []);
  // Commented-out prose gives no hint.
  assert.deepEqual(parse('<!-- No AI-generated PRs. -->', 'Hello.').inferred_hints, []);
});

test('a <!-- inside a code span is text, so it hides nothing; an unclosed one hides the rest only when it starts a line', () => {
  const section = ['## GitBills', '- agents: maintainers_only'];
  assert.equal(parse('Start a note with `<!--` in Markdown.', ...section).rules.agents, 'maintainers_only');
  assert.equal(parse('Start a note with `<!--` and end it with `-->`.', '', ...section).rules.agents, 'maintainers_only');
  assert.equal(parse('Double: `` <!-- `` here.', ...section, 'Later: `-->`.').rules.agents, 'maintainers_only');
  // Outside a code span and closed nowhere after it: plain text in the middle of a line, an HTML block at its start.
  assert.equal(parse('Never write <!-- in a title.', ...section).rules.agents, 'maintainers_only');
  assert.deepEqual(parse('<!-- TODO: finish this file', ...section).rules, AGENTS_POLICY_DEFAULTS);
  assert.deepEqual(parse('   <!-- TODO', ...section).rules, AGENTS_POLICY_DEFAULTS);
  // A backtick that pairs with nothing is text, and the comment after it counts.
  assert.deepEqual(parse('One ` tick <!-- hidden', ...section, '-->').rules, AGENTS_POLICY_DEFAULTS);
  // Inside a fence, <!-- is code: it opens no comment that would hide the section after the fence.
  assert.equal(parse('```html', '<!-- an example', '```', ...section).rules.agents, 'maintainers_only');
});

test('pathological input: 50 KB parses in under 20 ms and 256 KiB in well under a second, with no catastrophic backtracking', () => {
  const fill = (unit, bytes) => unit.repeat(Math.ceil(bytes / unit.length)).slice(0, bytes);
  const ticks = n => {
    let s = '';
    for (let k = 1; s.length < n; k++) s += `${'`'.repeat(k)} x `;
    return s.slice(0, n);
  };
  const cases = {
    unclosed_openers: s => fill('<!--', s),
    unclosed_openers_mid_line: s => `x ${fill('<!--', s)}`,
    closed_comments: s => fill('<!---->', s),
    openers_in_code_spans: s => fill('`<!--` ', s),
    unpaired_ticks_and_openers: s => fill('` <!-- ', s),
    growing_tick_runs: s => `${ticks(s - 8)} <!-- x`,
    dashes_after_opener: s => `<!--${fill('-', s)}`,
    comment_left_open: s => `<!--\n${fill('x\n', s)}`,
    mixed_lines: s => fill('`` <!-- ` --> ```\n', s),
    fence_toggles: s => fill('```\n', s),
    unclosed_tilde_fence: s => `~~~\n${fill('## GitBills\nagents: welcome\n', s)}`,
    long_heading_spaces: s => `## ${fill(' ', s)}x`,
    hashes: s => fill('#', s),
    section_of_unknown_keys: s => `## GitBills\n${fill(`- a_b: ${' '.repeat(20)}\n`, s)}`,
    directive_spaces: s => `## GitBills\n- agents:${fill(' ', s)}x`,
    unclosed_quote: s => `## GitBills\n- agents: "${fill('#', s)}`,
    ai_notes_no_disclosure: s => fill('ai-generated ', s),
    ai_notes_lines: s => fill('ai-generated\n', s),
    one_and_spaces: s => fill(`one ${' '.repeat(50)}`, s),
    link_and_spaces: s => fill('link   a   ', s),
    tiny_paragraphs: s => fill('a\n\n', s),
  };
  for (const [name, make] of Object.entries(cases)) {
    const small = make(51_200);
    const smallMs = fastest(() => parseAgentsMdPolicy(small));
    assert.ok(smallMs < 20, `${name}: ${smallMs.toFixed(2)} ms for 50 KB`);
    const big = make(AGENTS_POLICY_MAX_BYTES);
    const bigMs = fastest(() => parseAgentsMdPolicy(big), 2);
    assert.ok(bigMs < 250, `${name}: ${bigMs.toFixed(2)} ms for 256 KiB`);
  }
  // Far past the cap, only the cap is read.
  const huge = 'a'.repeat(5_000_000);
  assert.ok(fastest(() => parseAgentsMdPolicy(huge), 1) < 100);
  assert.equal(parseAgentsMdPolicy(huge).truncated, true);
});

test('directive lines: list markers, key dress, quotes, comments and case all read the same', () => {
  const p = parse(
    '## GitBills policy',
    'agents: Vouch-Required',
    '* **max_open_prs_per_author:** 3',
    '- `max-diff-lines`: "400" # keep diffs reviewable',
    '- __REQUIRE_LINKED_ISSUE__: Yes',
    "- require_disclosure : 'TRUE'",
    '- `require_tests_for_code: no`',
    '- commercial_vendor_prs: `require bond`',
    '   - scout_vouches: disabled   # three spaces in',
  );
  assert.deepEqual(p.rules, {agents: 'vouch_required', max_open_prs_per_author: 3, max_diff_lines: 400, require_linked_issue: true,
    require_disclosure: true, require_tests_for_code: false, commercial_vendor_prs: 'require_bond', scout_vouches: 'disabled'});
  assert.deepEqual(p.explicit_keys, AGENTS_POLICY_KEYS);
  assert.deepEqual(p.parse_warnings, []);
  // Line endings and a byte order mark change nothing.
  for (const text of [md('## GitBills', '- agents: welcome').replace(/\n/g, `${CR}\n`), md('## GitBills', '- agents: welcome').replace(/\n/g, CR),
    `${BOM}${md('## GitBills', '- agents: welcome')}`]) {
    assert.equal(parseAgentsMdPolicy(text).rules.agents, 'welcome');
  }
});

test('strict values: a value a directive does not take is ignored with a warning, and the directive keeps its default', () => {
  const tooLong = 'x'.repeat(201);
  const p = parse(
    '## GitBills',
    '- agents: everyone',
    '- max_open_prs_per_author: 0',
    '- max_open_prs_per_author: 21',
    '- max_open_prs_per_author: 2.5',
    '- max_diff_lines: 9',
    '- max_diff_lines: 10001',
    '- max_diff_lines: 1e3',
    '- max_diff_lines: -50',
    '- max_diff_lines: 0400',
    '- require_linked_issue: maybe',
    '- require_disclosure: 1',
    '- require_tests_for_code:',
    `- commercial_vendor_prs: ${tooLong}`,
    '- scout_vouches: # nothing but a comment',
  );
  assert.deepEqual(p.rules, AGENTS_POLICY_DEFAULTS);
  assert.deepEqual([p.source, p.explicit_keys, p.policy_sha256], ['explicit_section', [], DEFAULT_SHA]);
  assert.deepEqual(p.parse_warnings.map(w => [w.line, w.key, w.reason]), [
    [2, 'agents', 'invalid_choice'], [3, 'max_open_prs_per_author', 'out_of_range'], [4, 'max_open_prs_per_author', 'out_of_range'],
    [5, 'max_open_prs_per_author', 'not_an_integer'], [6, 'max_diff_lines', 'out_of_range'], [7, 'max_diff_lines', 'out_of_range'],
    [8, 'max_diff_lines', 'not_an_integer'], [9, 'max_diff_lines', 'not_an_integer'], [10, 'max_diff_lines', 'not_an_integer'],
    [11, 'require_linked_issue', 'not_a_boolean'], [12, 'require_disclosure', 'not_a_boolean'], [13, 'require_tests_for_code', 'empty_value'],
    [14, 'commercial_vendor_prs', 'value_too_long'], [15, 'scout_vouches', 'empty_value'],
  ]);
  assert.deepEqual(p.parse_warnings.slice(0, 2).map(w => w.value), ['everyone', '0']);
  assert.equal(p.parse_warnings[12].value, 'x'.repeat(80));
  // The ends of each range hold, and four words mean no limit.
  const edges = parse('## GitBills', '- max_open_prs_per_author: 20', '- max_diff_lines: 10');
  assert.deepEqual([edges.rules.max_open_prs_per_author, edges.rules.max_diff_lines], [20, 10]);
  assert.deepEqual(parse('## GitBills', '- max_open_prs_per_author: 1', '- max_diff_lines: 10000').rules.max_diff_lines, 10000);
  for (const word of ['null', 'None', 'UNLIMITED', '~']) {
    const q = parse('## GitBills', `- max_diff_lines: ${word}`);
    assert.deepEqual([q.rules.max_diff_lines, q.explicit_keys, q.parse_warnings], [null, ['max_diff_lines'], []], word);
  }
  for (const [word, value] of [['true', true], ['YES', true], ['False', false], ['no', false]]) {
    assert.equal(parse('## GitBills', `- require_linked_issue: ${word}`).rules.require_linked_issue, value, word);
  }
});

test('a directive given twice: the first valid value applies, a different later one is a warning, an equal one is not', () => {
  const p = parse(
    '## GitBills',
    '- agents: wide-open',
    '- agents: vouch_required',
    '- agents: VOUCH_REQUIRED',
    '- agents: welcome',
    '- agents: nonsense',
  );
  assert.equal(p.rules.agents, 'vouch_required');
  assert.deepEqual(p.parse_warnings.map(w => [w.line, w.reason, w.value]), [[2, 'invalid_choice', 'wide-open'], [5, 'duplicate_key', 'welcome'], [6, 'duplicate_key', 'nonsense']]);
});

test('keys: a snake_case key GitBills does not read is a warning; a prose label or an address is not a directive', () => {
  const p = parse('## GitBills', '- max_diff_line: 300', '- foo-bar: 1', 'Note: we review on Fridays.', 'Example: see below', '- Limits:',
    'See https://example.com/policy for more.', '- https://example.com', '- agents: welcome');
  assert.deepEqual(p.parse_warnings.map(w => [w.line, w.key, w.reason]), [[2, 'max_diff_line', 'unknown_key'], [3, 'foo_bar', 'unknown_key']]);
  assert.deepEqual([p.rules.agents, p.rules.max_diff_lines], ['welcome', null]);
});

test('indentation: a directive 4 or more columns in is code, ignored with a warning; up to 3 spaces and nested list items are read', () => {
  const p = parse('## GitBills', '    - agents: welcome', `${TAB}- max_diff_lines: 50`, '- Limits:', '  - max_open_prs_per_author: 4', '   require_disclosure: yes',
    '        - not_a_directive: 1');
  assert.deepEqual(p.parse_warnings.map(w => [w.line, w.key, w.reason]), [[2, 'agents', 'indented_too_deep'], [3, 'max_diff_lines', 'indented_too_deep']]);
  assert.deepEqual([p.rules.agents, p.rules.max_diff_lines, p.rules.max_open_prs_per_author, p.rules.require_disclosure], ['allowed_with_preflight', null, 4, true]);
});

test('warnings show values without hidden characters and at most 80 long, number lines from 1 across line endings, and stop at 50', () => {
  const p = parseAgentsMdPolicy(['## GitBills', `- agents: wel${ZWSP}come${RLO}`, `- scout_vouches: off${NUL}`].join(`${CR}\n`));
  assert.deepEqual(p.parse_warnings, [{key: 'agents', value: 'welcome', reason: 'invalid_choice', line: 2}, {key: 'scout_vouches', value: 'off', reason: 'invalid_choice', line: 3}]);
  assert.ok(Object.isFrozen(p.parse_warnings[0]));
  const many = parse('## GitBills', ...Array.from({length: 70}, (_, i) => `- max_diff_lines: x${i}`));
  assert.equal(many.parse_warnings.length, MAX_PARSE_WARNINGS);
  assert.deepEqual(many.parse_warnings.at(-1), {key: null, value: null, reason: 'too_many_warnings', line: null});
  assert.ok(many.parse_warnings.slice(0, -1).every((w, i) => w.reason === 'not_an_integer' && w.line === i + 2));
});

test('the byte cap: past 262,144 bytes of UTF-8 the rest is never read, and truncated says so', () => {
  const head = md('## GitBills', '- agents: vouch_required', '');
  const p = parseAgentsMdPolicy(`${head}${'a'.repeat(AGENTS_POLICY_MAX_BYTES)}\n- max_diff_lines: 400`);
  assert.deepEqual([p.truncated, p.rules.agents, p.rules.max_diff_lines], [true, 'vouch_required', null]);
  const exact = 'a'.repeat(AGENTS_POLICY_MAX_BYTES);
  assert.equal(parseAgentsMdPolicy(exact).truncated, false);
  assert.equal(parseAgentsMdPolicy(`${exact}a`).truncated, true);
  assert.equal(parseAgentsMdPolicy(`${'a'.repeat(AGENTS_POLICY_MAX_BYTES - 2)}${E_ACUTE}`).truncated, false);
  assert.equal(parseAgentsMdPolicy(`${'a'.repeat(AGENTS_POLICY_MAX_BYTES - 1)}${E_ACUTE}`).truncated, true);
  assert.equal(parseAgentsMdPolicy(`${'a'.repeat(AGENTS_POLICY_MAX_BYTES - 3)}${GRIN}`).truncated, true);
  assert.equal(parseAgentsMdPolicy(`${EURO.repeat(87_381)}x`).truncated, false);
  assert.equal(parseAgentsMdPolicy(`${EURO.repeat(87_382)}`).truncated, true);
  // A caller that cut the text itself says so.
  assert.equal(parseAgentsMdPolicy('## GitBills', {truncated: true}).truncated, true);
  assert.equal(parseAgentsMdPolicy('## GitBills', {truncated: 'yes'}).truncated, false);
});

test('prose hints: five rules recognized in prose, across hard-wrapped lines, never in code or comments, and never binding', () => {
  const cases = [
    ['single_open_pr', 'Please keep one PR at a time.'],
    ['single_open_pr', 'Only 1 open pull request at a time, please.'],
    ['link_issue', 'Open an issue first for anything large.'],
    ['link_issue', 'Every change should link an issue.'],
    ['link_issue', 'Discuss in an issue before you start.'],
    ['disclose_ai', 'Disclose AI help in the PR description.'],
    ['disclose_ai', 'AI-generated code is welcome if you disclose it.'],
    ['disclose_ai', 'AI assisted changes: please disclose the tool you used.'],
    ['run_tests', 'Run the tests before submitting.'],
    ['run_tests', 'Always run tests before opening a pull request.'],
    ['maintainers_only_prose', 'No AI-generated PRs.'],
    ['maintainers_only_prose', 'We take no agent-authored pull requests.'],
    ['maintainers_only_prose', 'no LLM-generated contributions'],
  ];
  for (const [hint, line] of cases) {
    const p = parse('# Contributing', line);
    assert.deepEqual([p.inferred_hints, p.source], [[hint], 'inferred_prose'], line);
    assert.deepEqual(p.rules, AGENTS_POLICY_DEFAULTS, line);
    assert.equal(p.policy_sha256, DEFAULT_SHA, line);
  }
  // Hard-wrapped prose is one paragraph; a blank line ends it.
  assert.deepEqual(parse('Please keep one PR', 'at a time.').inferred_hints, ['single_open_pr']);
  assert.deepEqual(parse('Please keep one PR', '', 'at a time.').inferred_hints, []);
  assert.deepEqual(parse('AI-generated code is fine.', '', 'Please disclose it.').inferred_hints, []);
  assert.deepEqual(parse('## One PR at a time').inferred_hints, ['single_open_pr']);
  for (const line of ['One PR fixes one thing.', 'Tests run in CI.', 'We use AI-generated fixtures.', 'Link to the docs.', 'No AI here.', 'Disclose your affiliation.']) {
    assert.deepEqual(parse(line).inferred_hints, [], line);
  }
  // All five, in their own order, beside a section that still decides the rules.
  const all = parse('No AI-generated PRs. Run the tests before submitting. Disclose AI use. Link an issue. One PR at a time.', '## GitBills', '- agents: welcome');
  assert.deepEqual([all.inferred_hints, all.source, all.rules.agents], [AGENTS_POLICY_HINTS, 'explicit_section', 'welcome']);
  assert.deepEqual(AGENTS_POLICY_HINTS, ['single_open_pr', 'link_issue', 'disclose_ai', 'run_tests', 'maintainers_only_prose']);
});

// ======================================================================================================================
// The evaluator
// ======================================================================================================================
test('the default policy passes an ordinary pull request; the result is frozen and names the policy it applied', () => {
  const r = evaluatePrAgainstAgentsPolicy(null, {authorIsBot: true, openPrsByAuthor: 7, diffLines: 5000, touchesCode: true});
  assert.deepEqual(r, {protocol: AGENTS_POLICY_PROTOCOL, compliant: true, status: 'pass', exempt: null, violations: [], inferred_hints: [], policy_sha256: DEFAULT_SHA});
  assert.deepEqual(Object.keys(r), ['protocol', 'compliant', 'status', 'exempt', 'violations', 'inferred_hints', 'policy_sha256']);
  assert.ok(Object.isFrozen(r) && Object.isFrozen(r.violations) && Object.isFrozen(r.inferred_hints));
  assert.deepEqual(evaluatePrAgainstAgentsPolicy(parseAgentsMdPolicy(null)), evaluatePrAgainstAgentsPolicy(undefined, {}));
  const hinted = parse('Open an issue first.');
  assert.deepEqual(evaluatePrAgainstAgentsPolicy(hinted, {}).inferred_hints, ['link_issue']);
});

test('maintainers are exempt: an owner, member or collaborator that is not a bot passes the strictest policy', () => {
  const pr = {openPrsByAuthor: 9, diffLines: 9000, touchesCode: true, isVendorPr: true, title: 'x', body: ''};
  for (const assoc of ['OWNER', 'MEMBER', 'COLLABORATOR', 'owner', ' Member ']) {
    const r = evaluatePrAgainstAgentsPolicy(STRICT, {...pr, authorAssociation: assoc});
    assert.deepEqual(r, {protocol: AGENTS_POLICY_PROTOCOL, compliant: true, status: 'pass', exempt: 'maintainer', violations: [], inferred_hints: [], policy_sha256: STRICT.policy_sha256});
  }
  for (const assoc of ['CONTRIBUTOR', 'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER', 'NONE', 'MANNEQUIN', '', 42, null]) {
    const r = evaluatePrAgainstAgentsPolicy(STRICT, {...pr, authorAssociation: assoc});
    assert.deepEqual([r.exempt, r.status], [null, 'blocked_policy'], String(assoc));
  }
  const bot = evaluatePrAgainstAgentsPolicy(STRICT, {...pr, authorAssociation: 'COLLABORATOR', authorIsBot: true});
  assert.deepEqual([bot.exempt, bot.status], [null, 'blocked_policy']);
});

test('agents: maintainers_only blocks without a maintainer vouch; vouch_required takes a scout vouch only where scout_vouches allows', () => {
  const mo = policyOf({agents: 'maintainers_only'});
  assert.deepEqual(evaluatePrAgainstAgentsPolicy(mo, {}).violations, [{code: 'agents_maintainers_only', rule: 'agents', severity: 'high', status: 'blocked_policy',
    message: AGENTS_POLICY_VIOLATIONS.agents_maintainers_only.message}]);
  assert.equal(evaluatePrAgainstAgentsPolicy(mo, {}).status, 'blocked_policy');
  assert.equal(evaluatePrAgainstAgentsPolicy(mo, {hasMaintainerVouch: true}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(mo, {hasScoutAval: true, hasReviewBond: true, hasPreflightReceipt: true}).status, 'blocked_policy');
  const vr = policyOf({agents: 'vouch_required'});
  assert.deepEqual(evaluatePrAgainstAgentsPolicy(vr, {}).violations.map(v => [v.code, v.rule, v.severity, v.status]), [['vouch_required_by_policy', 'agents', 'medium', 'needs_vouch']]);
  assert.equal(evaluatePrAgainstAgentsPolicy(vr, {}).status, 'needs_vouch');
  assert.equal(evaluatePrAgainstAgentsPolicy(vr, {hasMaintainerVouch: true}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(vr, {hasScoutAval: true}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(policyOf({agents: 'vouch_required', scout_vouches: 'disabled'}), {hasScoutAval: true}).status, 'needs_vouch');
  for (const agents of ['welcome', 'allowed_with_preflight']) assert.equal(evaluatePrAgainstAgentsPolicy(policyOf({agents}), {authorIsBot: true}).status, 'pass');
});

test('max_open_prs_per_author and max_diff_lines: over the limit is a violation unless a maintainer vouches; an unknown count is no count', () => {
  const open = policyOf({max_open_prs_per_author: 2});
  assert.equal(evaluatePrAgainstAgentsPolicy(open, {openPrsByAuthor: 2}).status, 'pass');
  assert.deepEqual(evaluatePrAgainstAgentsPolicy(open, {openPrsByAuthor: 3}).violations.map(v => [v.code, v.severity, v.status]), [['max_open_prs_exceeded', 'high', 'blocked_policy']]);
  assert.equal(evaluatePrAgainstAgentsPolicy(open, {openPrsByAuthor: 3, hasMaintainerVouch: true}).status, 'pass');
  const diff = policyOf({max_diff_lines: 400});
  assert.equal(evaluatePrAgainstAgentsPolicy(diff, {diffLines: 400}).status, 'pass');
  assert.deepEqual(evaluatePrAgainstAgentsPolicy(diff, {diffLines: 401}).violations.map(v => [v.code, v.severity, v.status]), [['max_diff_lines_exceeded', 'medium', 'needs_vouch']]);
  assert.equal(evaluatePrAgainstAgentsPolicy(diff, {diffLines: 401, hasMaintainerVouch: true}).status, 'pass');
  for (const unknown of [null, undefined, -1, 2.5, '9000', Infinity, NaN, 2 ** 60]) {
    assert.equal(evaluatePrAgainstAgentsPolicy(open, {openPrsByAuthor: unknown}).status, 'pass', String(unknown));
    assert.equal(evaluatePrAgainstAgentsPolicy(diff, {diffLines: unknown}).status, 'pass', String(unknown));
  }
});

test('require_linked_issue: #123, owner/repo#123, GH-123 or an issue address in the title or body; nothing that only looks like one', () => {
  const issue = policyOf({require_linked_issue: true});
  for (const [title, body] of [['Fix crash (#12)', ''], ['Fix crash', 'Fixes #12'], ['#7 tidy', ''], ['x', 'Closes octo/repo#99'], ['x', 'See GH-5.'],
    ['x', 'Details: https://github.com/octo/repo/issues/42'], ['x', 'Part of [#3](https://example.com).'], ['x', 'Refs:#8']]) {
    assert.equal(evaluatePrAgainstAgentsPolicy(issue, {title, body}).status, 'pass', `${title} | ${body}`);
  }
  for (const [title, body] of [['Fix crash', ''], ['x', 'Version C#10 support'], ['x', '&#123; is an entity'], ['x', 'https://example.com/page#1'],
    ['x', '#0 is not an issue'], ['x', 'https://github.com/octo/repo/pull/12'], ['x', 'issue #12abc'], ['x', 'issue#12']]) {
    const r = evaluatePrAgainstAgentsPolicy(issue, {title, body});
    assert.deepEqual(r.violations.map(v => [v.code, v.severity, v.status]), [['missing_linked_issue', 'high', 'blocked_policy']], `${title} | ${body}`);
  }
  assert.equal(evaluatePrAgainstAgentsPolicy(issue, {hasMaintainerVouch: true}).status, 'pass');
  // A title or body past its cap is not searched past it.
  assert.equal(evaluatePrAgainstAgentsPolicy(issue, {body: `${'x'.repeat(70_000)} #12`}).status, 'blocked_policy');
});

test('require_disclosure: a bot account says the work is agent work, in words, a trailer, a receipt or a preflight; a vouch does not stand in', () => {
  const disc = policyOf({require_disclosure: true});
  assert.deepEqual(evaluatePrAgainstAgentsPolicy(disc, {authorIsBot: true, title: 'Refactor', body: 'Cleanup.'}).violations.map(v => [v.code, v.severity, v.status]),
    [['missing_agent_disclosure', 'medium', 'needs_vouch']]);
  for (const body of ['This change is AI-assisted.', 'ai assisted', 'Agent-authored by a coding agent.', 'Co-authored-by: Claude <noreply@example.com>',
    'co-authored-by:someone', 'Receipt: https://gitbills.com/octo/repo/pull/12', 'Ran the preflight first.']) {
    assert.equal(evaluatePrAgainstAgentsPolicy(disc, {authorIsBot: true, body}).status, 'pass', body);
  }
  assert.equal(evaluatePrAgainstAgentsPolicy(disc, {authorIsBot: true, title: 'AI-assisted cleanup'}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(disc, {authorIsBot: true, hasPreflightReceipt: true}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(disc, {authorIsBot: false}).status, 'pass');
  assert.deepEqual(codes(evaluatePrAgainstAgentsPolicy(disc, {authorIsBot: true, hasMaintainerVouch: true})), ['missing_agent_disclosure']);
  for (const body of ['Written with care.', 'preflighted', 'gitbills.com/octo/repo', 'Co-authored by a friend']) {
    assert.equal(evaluatePrAgainstAgentsPolicy(disc, {authorIsBot: true, body}).status, 'needs_vouch', body);
  }
});

test('require_tests_for_code and commercial_vendor_prs: what each asks, and what clears it', () => {
  const tests = policyOf({require_tests_for_code: true});
  assert.deepEqual(evaluatePrAgainstAgentsPolicy(tests, {touchesCode: true}).violations.map(v => [v.code, v.severity, v.status]), [['missing_tests_for_code', 'medium', 'needs_vouch']]);
  assert.equal(evaluatePrAgainstAgentsPolicy(tests, {touchesCode: true, touchesTests: true}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(tests, {touchesCode: false, touchesTests: false}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(tests, {touchesCode: true, hasMaintainerVouch: true}).status, 'pass');
  const bond = policyOf({commercial_vendor_prs: 'require_bond'});
  assert.deepEqual(evaluatePrAgainstAgentsPolicy(bond, {isVendorPr: true}).violations.map(v => [v.code, v.severity, v.status]), [['vendor_pr_requires_bond', 'high', 'needs_bond']]);
  assert.equal(evaluatePrAgainstAgentsPolicy(bond, {isVendorPr: true}).status, 'needs_bond');
  assert.equal(evaluatePrAgainstAgentsPolicy(bond, {isVendorPr: true, hasReviewBond: true}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(bond, {isVendorPr: true, hasMaintainerVouch: true}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(bond, {isVendorPr: false}).status, 'pass');
  // The default is require_vouch: a vouch or a bond clears it.
  assert.deepEqual(evaluatePrAgainstAgentsPolicy(null, {isVendorPr: true}).violations.map(v => [v.code, v.severity, v.status]), [['vendor_pr_requires_vouch', 'medium', 'needs_vouch']]);
  assert.equal(evaluatePrAgainstAgentsPolicy(null, {isVendorPr: true, hasReviewBond: true}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(null, {isVendorPr: true, hasMaintainerVouch: true}).status, 'pass');
  assert.equal(evaluatePrAgainstAgentsPolicy(policyOf({commercial_vendor_prs: 'allow'}), {isVendorPr: true}).status, 'pass');
});

test('the status is the strongest of the violations: blocked_policy, then needs_bond, then needs_vouch; the table is the spec\'s', () => {
  const all = evaluatePrAgainstAgentsPolicy(STRICT, {authorIsBot: true, openPrsByAuthor: 5, diffLines: 500, touchesCode: true, isVendorPr: true});
  assert.deepEqual(codes(all), ['agents_maintainers_only', 'max_open_prs_exceeded', 'max_diff_lines_exceeded', 'missing_linked_issue', 'missing_agent_disclosure',
    'missing_tests_for_code', 'vendor_pr_requires_bond']);
  assert.deepEqual([all.status, all.compliant, all.exempt], ['blocked_policy', false, null]);
  assert.equal(evaluatePrAgainstAgentsPolicy(policyOf({max_diff_lines: 100, commercial_vendor_prs: 'require_bond'}), {diffLines: 500, isVendorPr: true}).status, 'needs_bond');
  assert.equal(evaluatePrAgainstAgentsPolicy(policyOf({max_diff_lines: 100}), {diffLines: 500}).status, 'needs_vouch');
  assert.deepEqual(AGENTS_POLICY_STATUSES, ['pass', 'needs_vouch', 'needs_bond', 'blocked_policy']);
  assert.deepEqual(Object.fromEntries(Object.entries(AGENTS_POLICY_VIOLATIONS).map(([c, v]) => [c, [v.rule, v.severity, v.status]])), {
    agents_maintainers_only: ['agents', 'high', 'blocked_policy'],
    vouch_required_by_policy: ['agents', 'medium', 'needs_vouch'],
    max_open_prs_exceeded: ['max_open_prs_per_author', 'high', 'blocked_policy'],
    max_diff_lines_exceeded: ['max_diff_lines', 'medium', 'needs_vouch'],
    missing_linked_issue: ['require_linked_issue', 'high', 'blocked_policy'],
    missing_agent_disclosure: ['require_disclosure', 'medium', 'needs_vouch'],
    missing_tests_for_code: ['require_tests_for_code', 'medium', 'needs_vouch'],
    vendor_pr_requires_bond: ['commercial_vendor_prs', 'high', 'needs_bond'],
    vendor_pr_requires_vouch: ['commercial_vendor_prs', 'medium', 'needs_vouch'],
  });
  for (const v of Object.values(AGENTS_POLICY_VIOLATIONS)) {
    assert.doesNotMatch(v.message, FORBIDDEN_GITBILLS_RE);
    assert.ok(plainAscii(v.message));
  }
});

test('the evaluator reads only own facts of the right type, and checks a hand-built policy again', () => {
  const mo = policyOf({agents: 'maintainers_only'});
  for (const vouch of ['true', 1, {}, [true]]) assert.equal(evaluatePrAgainstAgentsPolicy(mo, {hasMaintainerVouch: vouch}).status, 'blocked_policy', String(vouch));
  const inherited = Object.create({hasMaintainerVouch: true, authorAssociation: 'OWNER'});
  assert.equal(evaluatePrAgainstAgentsPolicy(mo, inherited).status, 'blocked_policy');
  Object.prototype.hasMaintainerVouch = true;
  try {
    assert.equal(evaluatePrAgainstAgentsPolicy(mo, {}).status, 'blocked_policy');
  } finally {
    delete Object.prototype.hasMaintainerVouch;
  }
  // A hand-built policy: a value a directive does not take is its default, and the hash is the one of the rules applied.
  const forged = {rules: {agents: 'nobody', max_open_prs_per_author: 99, max_diff_lines: '300', require_linked_issue: 'yes', commercial_vendor_prs: 'require-bond'},
    inferred_hints: ['link_issue', 'made_up', 7], policy_sha256: 'f'.repeat(64)};
  const r = evaluatePrAgainstAgentsPolicy(forged, {diffLines: 301, isVendorPr: true});
  assert.deepEqual(codes(r), ['max_diff_lines_exceeded', 'missing_linked_issue', 'vendor_pr_requires_bond']);
  assert.deepEqual(r.inferred_hints, ['link_issue']);
  assert.equal(r.policy_sha256, sha({...AGENTS_POLICY_DEFAULTS, max_diff_lines: 300, require_linked_issue: true, commercial_vendor_prs: 'require_bond'}));
  assert.equal(evaluatePrAgainstAgentsPolicy({}, {}).policy_sha256, DEFAULT_SHA);
  for (const bad of ['## GitBills', 42, [], true]) assert.throws(() => evaluatePrAgainstAgentsPolicy(bad, {}), TypeError, String(bad));
  for (const bad of ['pr', 42, [], true]) assert.throws(() => evaluatePrAgainstAgentsPolicy(null, bad), TypeError, String(bad));
});

// ======================================================================================================================
// The section to paste
// ======================================================================================================================
test('the snippet: six lines by default, and what it says is what the parser reads', () => {
  const text = renderAgentsMdSnippet();
  assert.equal(text, md(
    '## Pull requests from agents',
    '- agents: allowed_with_preflight',
    '- max_open_prs_per_author: 2',
    '- require_linked_issue: true',
    '- require_disclosure: true',
    '- commercial_vendor_prs: require_vouch'));
  assert.equal(text.split('\n').length, 6);
  assert.equal(text.split('\n')[0], AGENTS_POLICY_SNIPPET_HEADING);
  assert.equal(renderAgentsMdSnippet({}), text);
  const p = parseAgentsMdPolicy(text);
  assert.deepEqual([p.source, p.explicit_keys, p.parse_warnings], ['explicit_section', Object.keys(AGENTS_POLICY_SNIPPET_DEFAULTS), []]);
  assert.deepEqual(p.rules, {...AGENTS_POLICY_DEFAULTS, ...AGENTS_POLICY_SNIPPET_DEFAULTS});
  // Overrides change a line or add one, in the directives' order.
  assert.equal(renderAgentsMdSnippet({max_diff_lines: 400, agents: 'vouch_required', scout_vouches: 'disabled'}), md(
    '## Pull requests from agents',
    '- agents: vouch_required',
    '- max_open_prs_per_author: 2',
    '- max_diff_lines: 400',
    '- require_linked_issue: true',
    '- require_disclosure: true',
    '- commercial_vendor_prs: require_vouch',
    '- scout_vouches: disabled'));
  assert.deepEqual(renderAgentsMdSnippet({max_open_prs_per_author: null, require_linked_issue: 'no', agents: 'Maintainers-Only'}).split('\n').slice(1, 4),
    ['- agents: maintainers_only', '- max_open_prs_per_author: null', '- require_linked_issue: false']);
  for (const bad of [{agents: 'everyone'}, {max_diff_lines: 5}, {max_diff_lines: 4.5}, {require_disclosure: 1}, {unknown_directive: true}, {max_open_prs_per_author: '21'}]) {
    assert.throws(() => renderAgentsMdSnippet(bad), TypeError, JSON.stringify(bad));
  }
  for (const bad of [null, 'agents: welcome', [], 7]) assert.throws(() => renderAgentsMdSnippet(bad), TypeError, String(bad));
});

test('round trip: whatever directives the snippet renders parse back to exactly those rules', () => {
  let seed = 79;
  const next = n => {
    seed = (seed * 48271) % 2147483647;
    return seed % n;
  };
  const pick = key => {
    if (Object.hasOwn(AGENTS_POLICY_CHOICES, key)) return AGENTS_POLICY_CHOICES[key][next(AGENTS_POLICY_CHOICES[key].length)];
    if (Object.hasOwn(AGENTS_POLICY_RANGES, key)) {
      const [min, max] = AGENTS_POLICY_RANGES[key];
      return next(5) === 0 ? null : min + next(max - min + 1);
    }
    return next(2) === 0;
  };
  for (let i = 0; i < 300; i++) {
    const overrides = {};
    for (const key of AGENTS_POLICY_KEYS) if (next(2)) overrides[key] = pick(key);
    const text = renderAgentsMdSnippet(overrides);
    const p = parseAgentsMdPolicy(text);
    const expected = {...AGENTS_POLICY_DEFAULTS, ...AGENTS_POLICY_SNIPPET_DEFAULTS, ...overrides};
    assert.deepEqual(p.rules, expected, text);
    assert.equal(p.policy_sha256, sha(expected));
    assert.deepEqual(p.parse_warnings, []);
  }
});

test('the snippet from prose hints: each hint its line, maintainers_only_prose over run_tests', () => {
  assert.deepEqual(agentsPolicyOverridesFromHints([]), {});
  assert.deepEqual(agentsPolicyOverridesFromHints(['single_open_pr', 'link_issue', 'disclose_ai']), {max_open_prs_per_author: 1, require_linked_issue: true, require_disclosure: true});
  assert.deepEqual(agentsPolicyOverridesFromHints(['run_tests']), {agents: 'allowed_with_preflight'});
  assert.deepEqual(agentsPolicyOverridesFromHints(['maintainers_only_prose', 'run_tests']), {agents: 'maintainers_only'});
  assert.deepEqual(agentsPolicyOverridesFromHints('link_issue'), {});
  assert.deepEqual(agentsPolicyOverridesFromHints(['made_up']), {});
  const fromProse = parse('Keep one PR at a time, and no AI-generated PRs.');
  assert.equal(renderAgentsMdSnippet(agentsPolicyOverridesFromHints(fromProse.inferred_hints)).split('\n')[1], '- agents: maintainers_only');
});

test('the snippet, added in a new AGENTS.md or edited into one, passes the PR Gate\'s Layer 1 and the deep scan', () => {
  const title = 'docs: add a GitBills agent policy to AGENTS.md';
  for (const text of [renderAgentsMdSnippet(), renderAgentsMdSnippet({max_diff_lines: 800, scout_vouches: 'disabled'})]) {
    const diff = addFile('AGENTS.md', text);
    const gate = evaluatePrSlopGate({diff, title});
    assert.equal(gate.slop_detected, false, gate.reason_codes.join(', '));
    assert.equal(runDeepStaticSignals(diff).signal_count, 0);
  }
  const edit = ['diff --git a/AGENTS.md b/AGENTS.md', 'index 1111111..2222222 100644', '--- a/AGENTS.md', '+++ b/AGENTS.md', '@@ -1,1 +1,8 @@', ' # Contributing', '+',
    ...renderAgentsMdSnippet().split('\n').map(l => `+${l}`)].join('\n') + '\n';
  assert.equal(evaluatePrSlopGate({diff: edit, title}).slop_detected, false);
});

// ======================================================================================================================
// The reader
// ======================================================================================================================
test('the reader: AGENTS.md from the default branch on raw.githubusercontent.com only, redirects refused, no credential sent', async () => {
  const text = md('## GitBills', '- agents: welcome');
  const gh = rawGithub({'octo/repo': text});
  const credential = 'not-a-real-credential-value';
  const read = await fetchDefaultBranchAgentsMd('octo', 'repo', 'HEAD', {fetchImpl: gh.fetchImpl, githubCredential: credential});
  assert.deepEqual(read, {state: 'found', path: 'AGENTS.md', url: 'https://raw.githubusercontent.com/octo/repo/HEAD/AGENTS.md', text,
    bytes: Buffer.byteLength(text), truncated: false, requests: 1});
  assert.equal(gh.calls.length, 1);
  const {url, init} = gh.calls[0];
  assert.equal(url, 'https://raw.githubusercontent.com/octo/repo/HEAD/AGENTS.md');
  assert.deepEqual([init.method, init.redirect], ['GET', 'error']);
  assert.ok(init.signal instanceof AbortSignal);
  assert.deepEqual(Object.keys(init.headers).sort(), ['Accept', 'User-Agent']);
  assert.ok(!JSON.stringify(init).includes(credential) && !JSON.stringify(read).includes(credential));
  assert.doesNotMatch(JSON.stringify(init.headers), FORBIDDEN_RE);
  // .github/AGENTS.md when the root has none; absent when neither is there. The branch is the one named.
  const dot = rawGithub({'octo/dot': {file: '.github/AGENTS.md', text: 'x'}});
  const viaDot = await fetchDefaultBranchAgentsMd('octo', 'dot', 'main', {fetchImpl: dot.fetchImpl});
  assert.deepEqual([viaDot.state, viaDot.path, viaDot.requests], ['found', '.github/AGENTS.md', 2]);
  assert.deepEqual(dot.calls.map(c => c.url), ['https://raw.githubusercontent.com/octo/dot/main/AGENTS.md', 'https://raw.githubusercontent.com/octo/dot/main/.github/AGENTS.md']);
  assert.deepEqual(AGENTS_POLICY_FILE_PATHS, ['AGENTS.md', '.github/AGENTS.md']);
  const none = rawGithub({});
  assert.deepEqual(await fetchDefaultBranchAgentsMd('octo', 'none', undefined, {fetchImpl: none.fetchImpl}), {state: 'absent', path: null, url: null, status: 404, requests: 2});
  assert.ok(none.calls[0].url.includes('/octo/none/HEAD/'));
  // Names GitHub writes pass as they are: dots, dashes and underscores, a .github repository, the longest names.
  for (const [owner, repo] of [['octo-org', 'socket.io'], ['org', '.github'], ['a_b', 'r.e-p_o'], ['x'.repeat(39), 'y'.repeat(100)]]) {
    const ok = rawGithub({});
    await fetchDefaultBranchAgentsMd(owner, repo, 'release-1.2_x', {fetchImpl: ok.fetchImpl});
    assert.equal(ok.calls[0].url, `https://raw.githubusercontent.com/${owner}/${repo}/release-1.2_x/AGENTS.md`);
  }
});

test('the reader refuses an owner, repo or ref that could leave its path, before any read, and echoes none of it', async () => {
  let called = 0;
  const fetchImpl = async () => {
    called++;
    return new Response('x');
  };
  const isRefusal = e => e instanceof PilotError && e.code === 'invalid_repo' && e.status === 400;
  for (const owner of ['', '.', '..', 'a/b', 'a?b', 'a#b', 'a%2e', 'a b', `a${BACKSLASH}b`, 'x'.repeat(40), 'evil.com:443', '@evil', `a${ZWSP}`, null, 7, {}]) {
    await assert.rejects(fetchDefaultBranchAgentsMd(owner, 'repo', 'HEAD', {fetchImpl}), isRefusal, String(owner));
  }
  for (const repo of ['', '.', '..', 'r/x', 'r?x', 'r#x', '%2e%2e', 'r'.repeat(101), `r${cp(10)}x`, undefined]) {
    await assert.rejects(fetchDefaultBranchAgentsMd('octo', repo, 'HEAD', {fetchImpl}), isRefusal, String(repo));
  }
  for (const ref of ['', '..', '../main', 'a/b', 'feature/x', 'x?y', 'x#y', 'x%2fy', `x${BACKSLASH}y`, '.hidden', '-x', 'x.', 'x.lock', 'a..b', 'x y', '@', 'r'.repeat(101), null, 5]) {
    await assert.rejects(fetchDefaultBranchAgentsMd('octo', 'repo', ref, {fetchImpl}), isRefusal, String(ref));
  }
  assert.equal(called, 0);
  await assert.rejects(fetchDefaultBranchAgentsMd('<script>marker', 'repo'), e => isRefusal(e) && !e.message.includes('marker') && !e.message.includes('<'));
  await assert.rejects(fetchDefaultBranchAgentsMd('octo', 'repo', 'HEAD', {fetchImpl: 'fetch'}), TypeError);
});

test('the reader never throws for what GitHub does: a limit, a failure, a redirect, a timeout', async () => {
  const one = status => async () => new Response('', {status});
  assert.deepEqual(await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: one(429)}), {state: 'limited', status: 429, requests: 1});
  assert.deepEqual(await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: one(403)}), {state: 'limited', status: 403, requests: 1});
  for (const status of [500, 502, 503, 451, 400, 301]) {
    assert.deepEqual(await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: one(status)}), {state: 'unavailable', status, requests: 1}, String(status));
  }
  const throwing = async () => { throw new TypeError('fetch failed'); };
  assert.deepEqual(await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: throwing}), {state: 'unavailable', status: null, requests: 1});
  assert.deepEqual(await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: async () => null}), {state: 'unavailable', status: null, requests: 1});
  let n = 0;
  const thenFail = async () => (++n === 1 ? new Response('', {status: 404}) : new Response('', {status: 500}));
  assert.deepEqual(await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: thenFail}), {state: 'unavailable', status: 500, requests: 2});
  const hang = (url, init) => new Promise((resolve, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason)));
  const started = Date.now();
  assert.deepEqual(await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: hang, timeoutMs: 30}), {state: 'unavailable', status: null, requests: 1});
  assert.ok(Date.now() - started < 5000);
});

test('the reader reads at most 262,144 bytes, cancels the rest, and never splits a character', async () => {
  let pulls = 0;
  let cancelled = false;
  const endless = new ReadableStream({
    pull(controller) {
      pulls++;
      controller.enqueue(new Uint8Array(100_000).fill(97));
    },
    cancel() { cancelled = true; },
  });
  const read = await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: async () => new Response(endless, {status: 200})});
  assert.deepEqual([read.state, read.truncated, read.bytes, read.text.length], ['found', true, AGENTS_POLICY_MAX_BYTES, AGENTS_POLICY_MAX_BYTES]);
  assert.equal(cancelled, true);
  assert.ok(pulls <= 8, String(pulls));
  // A character the cap would cut is left out whole.
  const text = `${'a'.repeat(AGENTS_POLICY_MAX_BYTES - 1)}${EURO}tail`;
  const cut = await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: async () => new Response(text, {status: 200})});
  assert.deepEqual([cut.truncated, cut.text === 'a'.repeat(AGENTS_POLICY_MAX_BYTES - 1), cut.text.includes(REPLACEMENT)], [true, true, false]);
  // A response with text() only is bounded the same way; one with neither bytes nor text is unavailable.
  const textOnly = await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: async () => ({status: 200, text: async () => 'b'.repeat(300_000)})});
  assert.deepEqual([textOnly.state, textOnly.truncated, textOnly.text.length, textOnly.bytes], ['found', true, AGENTS_POLICY_MAX_BYTES, AGENTS_POLICY_MAX_BYTES]);
  assert.equal((await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: async () => ({status: 200})})).state, 'unavailable');
  const words = new ReadableStream({start(c) { c.enqueue('not bytes'); c.close(); }});
  assert.equal((await fetchDefaultBranchAgentsMd('o', 'r', 'HEAD', {fetchImpl: async () => ({status: 200, body: words})})).state, 'unavailable');
  // A file past the cap still parses: its page says only the first 256 KiB were read.
  const big = rawGithub({'o/big': `${md('## GitBills', '- agents: vouch_required', '')}${'z'.repeat(AGENTS_POLICY_MAX_BYTES)}`});
  const page = await respond({repoParam: 'o/big', cache: createAgentsPolicyCache({clock: clockAt().fn}), fetchImpl: big.fetchImpl});
  assert.equal(page.payload.policy.truncated, true);
  assert.equal(page.payload.policy.rules.agents, 'vouch_required');
  assert.ok(page.body.includes('only its first 256 KiB read'));
});

// ======================================================================================================================
// The cache and the budgets
// ======================================================================================================================
test('the cache: its options are checked; a fresh outcome answers at once, with no read and no budget spent', async () => {
  for (const bad of [{max: 0}, {ttlMs: -1}, {retryMs: 1.5}, {ipPerMinute: '10'}, {globalPerMinute: NaN}, {clock: 5}]) {
    assert.throws(() => createAgentsPolicyCache(bad), TypeError, JSON.stringify(bad));
  }
  const cache = createAgentsPolicyCache({clock: clockAt().fn, ipPerMinute: 1});
  assert.deepEqual([cache.max, cache.ttlMs, cache.retryMs, cache.globalPerMinute], [512, 300_000, 60_000, 30]);
  const gh = rawGithub({'octo/repo': md('## GitBills', '- agents: vouch_required')});
  const first = await respond({repoParam: 'octo/repo', cache, fetchImpl: gh.fetchImpl, format: 'json'});
  assert.deepEqual([first.status, first.payload.policy.rules.agents], [200, 'vouch_required']);
  // The same repository in another case, after the address's one read of the minute: from the cache.
  const again = await respond({repoParam: 'Octo/Repo', cache, fetchImpl: gh.fetchImpl, format: 'json'});
  assert.deepEqual([again.status, again.payload.repo, gh.calls.length], [200, 'Octo/Repo', 1]);
  // Another repository from that address is over its budget, and nothing is read.
  const other = await respond({repoParam: 'octo/other', cache, fetchImpl: gh.fetchImpl, format: 'json'});
  assert.deepEqual([other.status, gh.calls.length], [429, 1]);
});

test('the budgets: 10 reads a minute for one address and 30 for everyone; a refusal is 429 rate_limited with retry_after_ms', async () => {
  const clock = clockAt();
  const cache = createAgentsPolicyCache({clock: clock.fn});
  const gh = rawGithub({});
  const read = (repo, ip, format = 'json') => respond({repoParam: repo, cache, fetchImpl: gh.fetchImpl, clientIpKey: ip, format});
  for (let i = 0; i < 10; i++) assert.equal((await read(`org/r${i}`, 'ip-a')).status, 200);
  const refused = await read('org/r10', 'ip-a');
  assert.equal(refused.status, 429);
  assert.deepEqual([refused.headers['Retry-After'], refused.headers['Cache-Control'], refused.payload], ['60', 'no-store', null]);
  const body = JSON.parse(refused.body);
  assert.deepEqual(Object.keys(body), ['error', 'message', 'retry_after_ms']);
  assert.deepEqual([body.error, body.retry_after_ms, refused.error.code], ['rate_limited', 60_000, 'rate_limited']);
  assert.match(body.message, /at most 10 repositories a minute for one address and 30 for everyone/);
  const html = await read('org/r10', 'ip-a', 'html');
  assert.deepEqual([html.status, html.headers['Content-Type']], [429, 'text/html; charset=utf-8']);
  assert.match(html.body, /Too many policy reads right now/);
  assert.match(html.body, /Try again in 60 seconds\./);
  // Another address still reads; the first again once its window has passed.
  assert.equal((await read('org/r10', 'ip-b')).status, 200);
  clock.now += 59_999;
  const almost = await read('org/r11', 'ip-a');
  assert.deepEqual([almost.status, JSON.parse(almost.body).retry_after_ms], [429, 1000]);
  clock.now += 1;
  assert.equal((await read('org/r11', 'ip-a')).status, 200);
  // Everyone's budget: 30 reads a minute, whatever the addresses.
  const everyone = createAgentsPolicyCache({clock: clock.fn});
  for (let i = 0; i < 30; i++) assert.equal((await respond({repoParam: `org/g${i}`, cache: everyone, fetchImpl: gh.fetchImpl, clientIpKey: `ip-${i}`})).status, 200);
  assert.equal((await respond({repoParam: 'org/g30', cache: everyone, fetchImpl: gh.fetchImpl, clientIpKey: 'ip-new', format: 'json'})).status, 429);
  assert.deepEqual(everyone.admit('ip-other'), {admitted: false, retry_after_ms: 60_000, scope: 'global'});
  const two = createAgentsPolicyCache({clock: clock.fn, ipPerMinute: 2});
  assert.deepEqual([two.admit('x'), two.admit('x'), two.admit('x')], [{admitted: true}, {admitted: true}, {admitted: false, retry_after_ms: 60_000, scope: 'address'}]);
  // The reader page and a refused name spend nothing.
  const tight = createAgentsPolicyCache({clock: clock.fn, ipPerMinute: 1});
  await respond({cache: tight, fetchImpl: gh.fetchImpl});
  await respond({repoParam: '../x', cache: tight, fetchImpl: gh.fetchImpl});
  assert.equal((await respond({repoParam: 'org/first', cache: tight, fetchImpl: gh.fetchImpl})).status, 200);
});

test('the cache keeps a policy 5 minutes and GitHub\'s limit or failure 1 minute; no file is a policy too', async () => {
  const clock = clockAt();
  const cache = createAgentsPolicyCache({clock: clock.fn});
  const gh = rawGithub({'octo/kept': md('## GitBills', '- agents: welcome'), 'octo/limited': 429, 'octo/broken': 500});
  const read = repo => respond({repoParam: repo, cache, fetchImpl: gh.fetchImpl, format: 'json'});
  await read('octo/kept');
  clock.now += AGENTS_POLICY_CACHE_MS - 1;
  await read('octo/kept');
  assert.equal(gh.reads('octo/kept'), 1);
  clock.now += 1;
  await read('octo/kept');
  assert.equal(gh.reads('octo/kept'), 2);
  // GitHub's limit: 429 github_rate_limited, kept a minute, the time left counted down.
  clock.now = T0 + 3_600_000;
  const limited = await read('octo/limited');
  assert.equal(limited.status, 429);
  const limitedBody = JSON.parse(limited.body);
  assert.deepEqual([limitedBody.error, limitedBody.retry_after_ms, limited.headers['Retry-After'], limited.headers['Cache-Control']], ['github_rate_limited', 60_000, '60', 'no-store']);
  clock.now += 30_000;
  const still = await read('octo/limited');
  assert.deepEqual([JSON.parse(still.body).retry_after_ms, still.headers['Retry-After'], gh.reads('octo/limited')], [30_000, '30', 1]);
  clock.now += 30_000;
  await read('octo/limited');
  assert.equal(gh.reads('octo/limited'), 2);
  // A failure: 502 github_fetch_failed, never kept on the way, no Retry-After.
  const broken = await read('octo/broken');
  assert.deepEqual([broken.status, JSON.parse(broken.body).error, broken.headers['Cache-Control'], broken.headers['Retry-After']], [502, 'github_fetch_failed', 'no-store', undefined]);
  const brokenPage = await respond({repoParam: 'octo/broken', cache, fetchImpl: gh.fetchImpl});
  assert.match(brokenPage.body, /GitHub did not answer/);
  assert.ok(brokenPage.body.includes('<a class="btn primary" href="/policy/octo/broken">Try octo/broken again</a>'));
  // No AGENTS.md: the default policy, kept as long as any other.
  const absent = await read('octo/absent');
  assert.equal(absent.status, 200);
  assert.deepEqual([absent.payload.file, absent.payload.verdict.source, absent.payload.policy.policy_sha256, absent.payload.read.github_reads],
    [{present: false, path: null, url: null, truncated: false}, 'default', DEFAULT_SHA, 2]);
  clock.now += AGENTS_POLICY_CACHE_MS - 1;
  await read('octo/absent');
  assert.equal(gh.reads('octo/absent'), 2);
});

test('the cache holds at most max outcomes, least recently used first, and shares a read in flight', async () => {
  const clock = clockAt();
  const cache = createAgentsPolicyCache({clock: clock.fn, max: 2});
  const gh = rawGithub({'o/a': 'a', 'o/b': 'b', 'o/c': 'c'});
  const read = repo => respond({repoParam: repo, cache, fetchImpl: gh.fetchImpl});
  await read('o/a');
  await read('o/b');
  await read('o/a');
  await read('o/c');
  assert.equal(cache.size, 2);
  assert.deepEqual([gh.reads('o/a'), gh.reads('o/b'), gh.reads('o/c')], [1, 1, 1]);
  await read('o/a');
  assert.equal(gh.reads('o/a'), 1);
  await read('o/b');
  assert.equal(gh.reads('o/b'), 2);
  // Two requests at once for one repository: one read, both answered.
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  let count = 0;
  const slow = async () => {
    count++;
    await gate;
    return new Response(md('## GitBills', '- agents: welcome'), {status: 200});
  };
  const shared = createAgentsPolicyCache({clock: clock.fn});
  const p1 = respond({repoParam: 'o/slow', cache: shared, fetchImpl: slow});
  const p2 = respond({repoParam: 'o/slow', cache: shared, fetchImpl: slow, format: 'json'});
  await new Promise(resolve => setImmediate(resolve));
  release();
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.deepEqual([count, r1.status, r2.payload.policy.rules.agents], [1, 200, 'welcome']);
  // A read that throws leaves nothing behind.
  const boom = createAgentsPolicyCache({clock: clock.fn});
  const entry = boom.begin('k', () => { throw new Error('boom'); });
  await assert.rejects(entry.promise, /boom/);
  assert.equal(boom.peek('k'), null);
});

test('without a cache option the answers share one, so the budgets always hold; what is not a cache or a fetch is refused', async () => {
  const gh = rawGithub({});
  const repo = `shared-${process.pid}/r`;
  await createAgentsPolicyResponse({repoParam: repo, fetchImpl: gh.fetchImpl, clientIpKey: 'shared-test'});
  await createAgentsPolicyResponse({repoParam: repo, fetchImpl: gh.fetchImpl, clientIpKey: 'shared-test'});
  assert.equal(gh.calls.length, 2);
  await assert.rejects(createAgentsPolicyResponse({cache: {}}), TypeError);
  await assert.rejects(createAgentsPolicyResponse({fetchImpl: 'nope'}), TypeError);
});

// ======================================================================================================================
// The routes and the answers
// ======================================================================================================================
test('the routes: four prefixes, alone or with /owner/repo; nothing else matches', () => {
  const cases = [
    ['/policy', {repoParam: null, format: 'html'}],
    ['/policy/fastapi/fastapi', {repoParam: 'fastapi/fastapi', format: 'html'}],
    ['/gitbills/policy', {repoParam: null, format: 'html'}],
    ['/gitbills/policy/a/b', {repoParam: 'a/b', format: 'html'}],
    ['/api/v1/policy', {repoParam: null, format: 'json'}],
    ['/api/v1/policy/a/b', {repoParam: 'a/b', format: 'json'}],
    ['/pilot/v1/gitbills/policy', {repoParam: null, format: 'json'}],
    ['/pilot/v1/gitbills/policy/a/b', {repoParam: 'a/b', format: 'json'}],
    ['/policy/%2e%2e/x', {repoParam: '%2e%2e/x', format: 'html'}],
  ];
  for (const [p, want] of cases) assert.deepEqual(matchAgentsPolicyPath(p), want, p);
  for (const p of ['/policy/', '/policy/a', '/policy/a/', '/policy/a/b/', '/policy/a/b/c', '/policyx', '/policy//b', '/POLICY', '/api/v1/policy/a', '/', '',
    null, 42, `/policy/${'a'.repeat(400)}/b`]) {
    assert.equal(matchAgentsPolicyPath(p), null, String(p));
  }
});

test('the query: format and, on /policy, repo; link-tracking ignored; anything else a 400 that echoes nothing', async () => {
  const gh = rawGithub({'fast/api': md('## GitBills', '- agents: welcome')});
  const cache = createAgentsPolicyCache({clock: clockAt().fn});
  const ask = (query, extra = {}) => respond({query, cache, fetchImpl: gh.fetchImpl, ...extra});
  const JSON_TYPE = 'application/json; charset=utf-8';
  assert.equal((await ask('format=json')).headers['Content-Type'], JSON_TYPE);
  assert.equal((await ask('utm_source=x&fbclid=y&ref=z&format=json')).headers['Content-Type'], JSON_TYPE);
  assert.equal((await ask(new URLSearchParams('format=json'))).payload.repo, null);
  assert.equal((await ask({format: 'html'})).status, 200);
  assert.equal((await ask('format=json', {format: 'html'})).headers['Content-Type'], JSON_TYPE);
  assert.equal((await ask('format=html', {format: 'json'})).headers['Content-Type'], 'text/html; charset=utf-8');
  for (const q of ['foo=1', 'format=xml', 'format=json&format=html', 'repo=a/b&repo=c/d', `format=json${NUL}`, 'x'.repeat(600), {format: 5},
    {get format() { return 'json'; }}, 42, ['format', 'json']]) {
    const r = await ask(q);
    assert.deepEqual([r.status, r.error.code, r.headers['Cache-Control'], r.payload], [400, 'invalid_query', 'no-store', null], String(q));
  }
  assert.equal((await ask('foo=1&format=json')).headers['Content-Type'], JSON_TYPE);
  assert.equal((await ask('foo=1')).headers['Content-Type'], 'text/html; charset=utf-8');
  assert.equal((await ask('foo=1', {format: 'json'})).headers['Content-Type'], JSON_TYPE);
  // repo= on the reader names the repository to read, as owner/repo or its address.
  for (const value of ['fast/api', ' https://github.com/fast/api ', 'github.com/fast/api/', 'https://github.com/fast/api.git', 'https://gitbills.com/fast/api', 'http://www.github.com/fast/api']) {
    const r = await ask(`repo=${encodeURIComponent(value)}&format=json`);
    assert.deepEqual([r.status, r.payload.repo, r.payload.policy.rules.agents], [200, 'fast/api', 'welcome'], value);
  }
  assert.equal((await ask('repo=')).payload.repo, null);
  // repo= on a repository's own path is refused; a name the reader cannot take is invalid_repo, never echoed.
  assert.equal((await ask('repo=fast/api', {repoParam: 'fast/api'})).error.code, 'invalid_query');
  for (const value of ['../etc', 'a', 'a/b/c', 'https://github.com/fast/api/pull/1', 'https://evil.example/fast/api', '<script>MARKER/x', 'MARKER'.repeat(40)]) {
    for (const format of ['html', 'json']) {
      const r = await ask(`repo=${encodeURIComponent(value)}&format=${format}`);
      assert.deepEqual([r.status, r.error.code], [400, 'invalid_repo'], value);
      assert.ok(!r.body.includes('MARKER') && !r.body.includes('<script'), value);
    }
  }
  for (const repoParam of ['%2e%2e/x', '../x', 'a/..', './b', 'a', '', 'a/b/c', 7, {}]) {
    assert.equal((await respond({repoParam, cache, fetchImpl: gh.fetchImpl})).error.code, 'invalid_repo', String(repoParam));
  }
  assert.ok(gh.calls.length >= 1 && gh.calls.every(c => c.url.startsWith('https://raw.githubusercontent.com/fast/api/HEAD/')));
});

test('GET /policy: the reader, with its form, the section to paste and the directives, and no read of GitHub', async () => {
  const gh = rawGithub({});
  const cache = createAgentsPolicyCache({clock: clockAt().fn});
  const r = await respond({cache, fetchImpl: gh.fetchImpl});
  assert.equal(r.status, 200);
  assert.deepEqual(r.headers, AGENTS_POLICY_HEADERS);
  assert.equal(gh.calls.length, 0);
  assert.ok(r.body.includes(`<nav aria-label="Main">${gitBillsNav('/policy')}</nav>`));
  assert.ok(r.body.includes('<a class="brand" href="/">GitBills</a>'));
  assert.ok(r.body.includes('<form method="get" action="/policy" class="pr-form">'));
  assert.ok(r.body.includes('name="repo"'));
  assert.ok(r.body.includes(`<pre class="bill-cmd" aria-label="AGENTS.md section"><code>${renderAgentsMdSnippet()}</code></pre>`));
  const c2 = EMPIRICAL_STUDY_DATA.cohort2_live_queues;
  assert.ok(r.body.includes(`${c2.repo_files.agents_md} of the ${c2.repos_profiled} busy open-source queues`));
  for (const key of AGENTS_POLICY_KEYS) assert.ok(r.body.includes(`<th scope="row"><code>${key}</code></th>`), key);
  for (const status of AGENTS_POLICY_STATUSES.filter(s => s !== 'needs_bond')) assert.ok(r.body.includes(`<dt><code>${status}</code></dt>`), status);
  assert.equal(r.body.includes('needs_bond'), false, 'needs_bond hidden on gitbills.com');
  assert.ok(r.body.includes('<link rel="canonical" href="https://gitbills.com/policy">'));
  assert.ok(r.body.includes('<title>AGENTS.md policy: robots.txt for pull requests &middot; GitBills</title>'));
  const j = await respond({cache, fetchImpl: gh.fetchImpl, format: 'json'});
  assert.deepEqual(j.headers, AGENTS_POLICY_JSON_HEADERS);
  assert.ok(plainAscii(j.body));
  assert.deepEqual(JSON.parse(j.body), j.payload);
  assert.deepEqual([j.payload.protocol, j.payload.repo, j.payload.canonical_url, j.payload.persisted, j.payload.github_writes],
    [AGENTS_POLICY_PROTOCOL, null, 'https://gitbills.com/policy', false, 0]);
  assert.deepEqual(j.payload.headings, AGENTS_POLICY_HEADINGS);
  assert.deepEqual(j.payload.directives.map(d => [d.key, d.default]), Object.entries(AGENTS_POLICY_DEFAULTS));
  assert.deepEqual(j.payload.directives.find(d => d.key === 'max_diff_lines').range, {min: 10, max: 10000, nullable: true});
  assert.deepEqual(j.payload.snippet, {file: 'AGENTS.md', heading: AGENTS_POLICY_SNIPPET_HEADING, text: renderAgentsMdSnippet(), lines: 6});
  assert.deepEqual(j.payload.hints.map(h => h.name), AGENTS_POLICY_HINTS);
  assert.deepEqual([j.payload.study.agents_md, j.payload.study.repos_profiled], [c2.repo_files.agents_md, c2.repos_profiled]);
  assert.deepEqual(j.payload.endpoints, {page: 'https://gitbills.com/policy/{owner}/{repo}', json: 'https://gitbills.com/policy/{owner}/{repo}?format=json',
    api: 'https://gitbills.com/api/v1/policy/{owner}/{repo}', pilot: 'https://gitbills.com/pilot/v1/gitbills/policy/{owner}/{repo}'});
  assert.equal(gh.calls.length, 0);
});

test('GET /policy/<owner>/<repo>: the parsed policy, the drive-by check and the section to paste, as JSON and as the page', async () => {
  const file = md('# Contributing', 'Please open an issue first.', '', '## Pull requests from agents', '- agents: vouch_required', '- max_open_prs_per_author: 2', '- max_diff_lines: lots');
  const gh = rawGithub({'octo/repo': file});
  const cache = createAgentsPolicyCache({clock: clockAt().fn});
  const j = await respond({repoParam: 'octo/repo', cache, fetchImpl: gh.fetchImpl, format: 'json'});
  assert.equal(j.status, 200);
  assert.deepEqual(j.headers, {...AGENTS_POLICY_JSON_HEADERS, 'X-Robots-Tag': 'noindex'});
  const expected = parseAgentsMdPolicy(file, {path: 'AGENTS.md'});
  assert.deepEqual(j.payload.policy, expected);
  assert.deepEqual(JSON.parse(j.body), JSON.parse(JSON.stringify(j.payload)));
  assert.ok(plainAscii(j.body));
  assert.deepEqual(j.payload.file, {present: true, path: 'AGENTS.md', url: 'https://github.com/octo/repo/blob/HEAD/AGENTS.md', truncated: false});
  assert.deepEqual(j.payload.verdict, {source: 'explicit_section', label: 'EXECUTABLE POLICY',
    sentence: 'AGENTS.md has a section GitBills reads, with 2 of the 8 directives set; the others keep their defaults.'});
  assert.deepEqual(j.payload.sample_check.pr, {...AGENTS_POLICY_SAMPLE_PR});
  assert.deepEqual(j.payload.sample_check.result, evaluatePrAgainstAgentsPolicy(expected, AGENTS_POLICY_SAMPLE_PR));
  assert.deepEqual(codes(j.payload.sample_check.result), ['vouch_required_by_policy', 'max_open_prs_exceeded']);
  assert.equal(j.payload.snippet.text, md('## Pull requests from agents', '- agents: vouch_required', '- max_open_prs_per_author: 2', '- require_linked_issue: false',
    '- require_disclosure: false', '- commercial_vendor_prs: require_vouch'));
  assert.deepEqual(parseAgentsMdPolicy(j.payload.snippet.text).rules, expected.rules);
  assert.deepEqual([j.payload.read.at, j.payload.read.github_reads, j.payload.read.host, j.payload.persisted, j.payload.github_writes],
    [new Date(T0).toISOString(), 1, 'raw.githubusercontent.com', false, 0]);
  assert.deepEqual([j.payload.canonical_url, j.payload.api_url, j.payload.github_url], ['https://gitbills.com/policy/octo/repo', 'https://gitbills.com/api/v1/policy/octo/repo', 'https://github.com/octo/repo']);
  const page = await respond({repoParam: 'octo/repo', cache, fetchImpl: gh.fetchImpl});
  assert.equal(gh.calls.length, 1);
  assert.deepEqual(page.headers, {...AGENTS_POLICY_HEADERS, 'X-Robots-Tag': 'noindex'});
  assert.ok(page.body.includes('<p class="receipt-verdict ready" id="policy-verdict"><strong>EXECUTABLE POLICY</strong>'));
  assert.ok(page.body.includes('<meta name="robots" content="noindex">'));
  assert.ok(page.body.includes(`<code>${expected.policy_sha256}</code>`));
  assert.ok(page.body.includes('<tr><td class="num">7</td><td><code>max_diff_lines</code></td><td><code>lots</code></td><td>not a whole number</td></tr>'));
  assert.ok(page.body.includes('<th scope="row"><code>link_issue</code></th>'));
  assert.ok(page.body.includes('<p class="receipt-verdict attention"><strong>blocked_policy</strong>'));
  assert.ok(page.body.includes('<a href="https://github.com/octo/repo/blob/HEAD/AGENTS.md" rel="noopener noreferrer"><code>AGENTS.md</code></a> on the default branch'));
});

test('each reading has its verdict and its section to paste: an explicit section, prose rules only, no rules, no file', async () => {
  const gh = rawGithub({
    'o/explicit': md('## GitBills', '- agents: welcome'),
    'o/prose': md('Keep one PR at a time.', 'No AI-generated PRs.'),
    'o/plain': md('# Build', 'Run make.'),
    'o/dot': {file: '.github/AGENTS.md', text: md('## Agent pull requests', '- max_diff_lines: 500')},
  });
  const cache = createAgentsPolicyCache({clock: clockAt().fn});
  const see = async repoParam => [await respond({repoParam, cache, fetchImpl: gh.fetchImpl, format: 'json'}), await respond({repoParam, cache, fetchImpl: gh.fetchImpl})];
  const [prose, prosePage] = await see('o/prose');
  assert.deepEqual(prose.payload.verdict, {source: 'inferred_prose', label: 'PROSE RULES ONLY',
    sentence: 'AGENTS.md states 2 rules in prose but has no section GitBills can check. The section below turns them into lines.'});
  assert.equal(prose.payload.snippet.text, renderAgentsMdSnippet({agents: 'maintainers_only', max_open_prs_per_author: 1}));
  assert.ok(prosePage.body.includes('<p class="receipt-verdict awaiting" id="policy-verdict"><strong>PROSE RULES ONLY</strong>'));
  assert.ok(prosePage.body.includes('<code>max_open_prs_per_author: 1</code>'));
  const [plain, plainPage] = await see('o/plain');
  assert.deepEqual([plain.payload.verdict.label, plain.payload.snippet.text], ['NO PULL REQUEST RULES', renderAgentsMdSnippet()]);
  assert.ok(plainPage.body.includes('class="receipt-verdict awaiting"'));
  const [absent, absentPage] = await see('o/none');
  assert.deepEqual([absent.payload.verdict.label, absent.payload.verdict.sentence, absent.payload.snippet.text],
    ['NO AGENTS.MD', 'Neither AGENTS.md nor .github/AGENTS.md is on the default branch. The defaults apply.', renderAgentsMdSnippet()]);
  assert.ok(absentPage.body.includes('<p class="receipt-verdict attention" id="policy-verdict"><strong>NO AGENTS.MD</strong>'));
  assert.equal(absent.payload.sample_check.result.status, 'pass');
  const [dot, dotPage] = await see('o/dot');
  assert.deepEqual([dot.payload.file.path, dot.payload.file.url, dot.payload.policy.path, dot.payload.policy.rules.max_diff_lines, dot.payload.read.github_reads],
    ['.github/AGENTS.md', 'https://github.com/o/dot/blob/HEAD/.github/AGENTS.md', '.github/AGENTS.md', 500, 2]);
  assert.ok(dotPage.body.includes('.github/AGENTS.md has a section GitBills reads'));
  const [explicit] = await see('o/explicit');
  assert.equal(explicit.payload.snippet.text, renderAgentsMdSnippet({agents: 'welcome', max_open_prs_per_author: null, require_linked_issue: false, require_disclosure: false}));
});

test('valun.tech: the same page as Valun, with the product nav and its own origin; an origin that is not one is the host\'s own', async () => {
  const gh = rawGithub({'octo/repo': md('## GitBills', '- agents: welcome')});
  const cache = createAgentsPolicyCache({clock: clockAt().fn});
  const r = await createAgentsPolicyResponse({repoParam: 'octo/repo', origin: 'https://valun.tech', isGitBillsHost: false, cache, fetchImpl: gh.fetchImpl, clientIpKey: 'v'});
  assert.ok(r.body.includes(`<nav aria-label="Main">${productNav('/policy')}</nav>`));
  assert.ok(r.body.includes('<a class="brand" href="/">Valun</a>'));
  assert.ok(r.body.includes('<link rel="canonical" href="https://valun.tech/policy/octo/repo">'));
  assert.ok(!r.body.includes(gitBillsNav('/policy')));
  const odd = await createAgentsPolicyResponse({origin: 'javascript:alert(1)', isGitBillsHost: false, cache, fetchImpl: gh.fetchImpl, format: 'json'});
  assert.equal(odd.payload.origin, 'https://valun.tech');
  const odd2 = await createAgentsPolicyResponse({origin: 'https://evil.example/path', cache, fetchImpl: gh.fetchImpl, format: 'json'});
  assert.equal(odd2.payload.origin, 'https://gitbills.com');
  const local = await createAgentsPolicyResponse({origin: 'http://localhost:8080', cache, fetchImpl: gh.fetchImpl, format: 'json'});
  assert.equal(local.payload.canonical_url, 'http://localhost:8080/policy');
});

test('every page and JSON answer: no script, no inline style, no handler, only the site\'s stylesheets, plain ASCII, the gate\'s words', async () => {
  const file = md('## GitBills', '- agents: <script>alert(1)</script>', '- max_diff_lines: "><img src=x onerror=alert(1)>', "- scout_vouches: ' onmouseover='x",
    'No AI-generated PRs.', 'Open an issue first.');
  const gh = rawGithub({'o/x': file, 'o/plain': 'Hello.', 'o/lim': 429, 'o/err': 500});
  const clock = clockAt();
  const cache = createAgentsPolicyCache({clock: clock.fn});
  const answers = [];
  for (const isGitBillsHost of [true, false]) {
    const origin = isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech';
    for (const format of ['html', 'json']) {
      const ask = extra => createAgentsPolicyResponse({origin, isGitBillsHost, cache, fetchImpl: gh.fetchImpl, clientIpKey: `${isGitBillsHost}-${format}`, format, ...extra});
      answers.push([isGitBillsHost, format, await ask({})]);
      for (const repoParam of ['o/x', 'o/plain', 'o/none', 'o/lim', 'o/err', '../x']) answers.push([isGitBillsHost, format, await ask({repoParam})]);
      answers.push([isGitBillsHost, format, await ask({query: 'bogus=1'})]);
      // This server's own 429.
      const tight = createAgentsPolicyCache({clock: clock.fn, ipPerMinute: 1});
      await createAgentsPolicyResponse({repoParam: 'o/plain', origin, isGitBillsHost, cache: tight, fetchImpl: gh.fetchImpl, format});
      answers.push([isGitBillsHost, format, await createAgentsPolicyResponse({repoParam: 'o/x', origin, isGitBillsHost, cache: tight, fetchImpl: gh.fetchImpl, format})]);
    }
  }
  assert.deepEqual(answers.map(([, , r]) => r.status).slice(0, 9), [200, 200, 200, 200, 429, 502, 400, 400, 429]);
  for (const [gitBills, format, r] of answers) {
    const where = `${gitBills ? 'gitbills.com' : 'valun.tech'} ${format} ${r.status}`;
    const body = r.body;
    // The shared nav separates its links with a middle dot; everything else on a page, and all of every JSON answer, is
    // plain ASCII.
    const nav = gitBills ? gitBillsNav('/policy') : productNav('/policy');
    assert.equal(body.split(nav).length, format === 'html' ? 2 : 1, where);
    assert.ok(plainAscii(body.split(nav).join('')), where);
    assert.ok([...nav].every(c => plainAscii(c) || c === cp(0xb7)), where);
    assert.equal(privateHit(body), null, where);
    assert.doesNotMatch(body, FORBIDDEN_RE, where);
    assert.doesNotMatch(gitBills ? body : body.split(nav).join(''), FORBIDDEN_GITBILLS_RE, where);
    assert.equal(r.headers['Content-Security-Policy'], STUDY_CSP, where);
    assert.equal(r.headers['X-Content-Type-Options'], 'nosniff', where);
    if (format === 'html') {
      assert.equal(r.headers['Content-Type'], 'text/html; charset=utf-8', where);
      assert.doesNotMatch(body, /<script/i, where);
      assert.doesNotMatch(body, /<style/i, where);
      assert.doesNotMatch(body, /\sstyle\s*=/i, where);
      assert.doesNotMatch(body, /<[^>]*\son[a-z]+\s*=/i, where);
      assert.doesNotMatch(body, /<img\b|<iframe\b|<object\b|<embed\b|javascript:/i, where);
      const sheets = [...body.matchAll(/<link rel="stylesheet" href="([^"]+)">/g)].map(m => m[1]);
      assert.deepEqual(sheets, ['/site.css', '/bill.css'], where);
      assert.ok(sheets.every(s => ['/site.css', '/gitbills-home.css', '/bill.css'].includes(s)), where);
      assert.ok(body.includes(`<meta http-equiv="Content-Security-Policy" content="${AGENTS_POLICY_CSP.replace(/'/g, '&#39;')}">`), where);
      assert.match(AGENTS_POLICY_CSP, /script-src 'none'/);
      assert.match(AGENTS_POLICY_CSP, /style-src 'self'/);
    } else {
      assert.deepEqual([r.headers['Content-Type'], r.headers['Access-Control-Allow-Origin']], ['application/json; charset=utf-8', '*'], where);
      JSON.parse(body);
    }
  }
  // What the repository wrote is on the page escaped, as written.
  const x = unwrapped(answers.find(([gitBills, format, r]) => gitBills && format === 'html' && r.payload?.repo === 'o/x')[2].body);
  assert.ok(x.includes('<code>&lt;script&gt;alert(1)&lt;/script&gt;</code>'));
  assert.ok(x.includes('<code>&quot;&gt;&lt;img src=x onerror=alert(1)&gt;</code>'));
  assert.ok(x.includes('<code>&#39; onmouseover=&#39;x</code>'));
  const xJson = answers.find(([gitBills, format, r]) => gitBills && format === 'json' && r.payload?.repo === 'o/x')[2];
  assert.ok(xJson.body.includes(`${BACKSLASH}u003cscript${BACKSLASH}u003e`));
  assert.deepEqual(xJson.payload.policy.parse_warnings.map(w => w.reason), ['invalid_choice', 'not_an_integer', 'invalid_choice']);
});

// ======================================================================================================================
// Hygiene
// ======================================================================================================================
test('the module scans clean under the three engines it serves, and holds no private word and no character past plain ASCII', () => {
  const lines = MODULE_SOURCE.split('\n');
  if (lines.at(-1) === '') lines.pop();
  const diff = [`diff --git a/${MODULE_FILE} b/${MODULE_FILE}`, 'new file mode 100644', '--- /dev/null', `+++ b/${MODULE_FILE}`,
    `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`)].join('\n') + '\n';
  const deep = runDeepStaticSignals(diff);
  assert.equal(deep.signal_count, 0, JSON.stringify(deep.signals.map(s => [s.rule, lines[s.diff_line - 6]?.slice(0, 120)])));
  const audit = auditPrDiff(diff);
  assert.deepEqual([audit.secret_findings, audit.hunk_problems], [[], []]);
  const slop = evaluatePrSlopGate({diff, title: 'feat(policy): AGENTS.md as executable policy for pull requests from agents'});
  assert.equal(slop.slop_detected, false, slop.reason_codes.join(', '));
  assert.equal(privateHit(MODULE_SOURCE), null);
  assert.ok(plainAscii(MODULE_SOURCE));
  // Its one refusal of a budget names how long to wait, as every such refusal in lib/ must.
  for (const m of MODULE_SOURCE.matchAll(/['"]rate_limited['"]/g)) {
    const rest = MODULE_SOURCE.slice(m.index, m.index + 600);
    const end = rest.search(/;\s*(\/\/[^\n]*)?\n/);
    assert.match(end < 0 ? rest : rest.slice(0, end), /retry_after_ms/);
  }
});

test('this file holds no private word and no raw special character', () => {
  const own = fs.readFileSync(new URL(import.meta.url), 'utf8');
  assert.equal(privateHit(own), null);
  assert.ok(plainAscii(own));
});
