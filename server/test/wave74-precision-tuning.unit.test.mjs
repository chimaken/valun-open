// Wave 74.5: real-world precision tuning from a 152-PR scan of 20 OSS repositories, and the live evaluators' upgrades.
//   - valun-slop-gate/2 W74-T1..T7: tracked AI-config maintenance, dependency patches, routine lockfile updates,
//     binary/rename-only entries, conditional skips, fixture keys, dropped obsolete tests (and the 18 repro shapes);
//   - the 14 static checks W74-D1..D6: SQL grammar, the null-prototype idiom, `info` in test files, doc placeholders,
//     delimiter-led regex groups, constant build commands;
//   - valun-gate/1 L2-2 (fast_track_contributors), L2-3 (fast_track_known_bots), both off by default;
//   - L2-4: the scan and the PR URL evaluator read the repository's VOUCHED.td from base.repo.default_branch, never
//     from a pull request's head; M3: a diff GitHub refuses with 406 is reported in skipped_too_large.
// Every GitHub call is a local mock: nothing here reaches the network. Special characters are built from code points
// so that this file stays plain ASCII.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {Pilot, PilotStore, PILOT_DENOMINATION} from '../lib/pilot/core.mjs';
import {createPilotRoutes, PUBLIC_CACHE_MS} from '../lib/pilot/http.mjs';
import {createHandler} from '../lib/http.mjs';
import {evaluatePrSlopGate, parseUnifiedDiff} from '../lib/pilot/slop-gate.mjs';
import {runDeepStaticSignals} from '../lib/pilot/tab-clearing.mjs';
import {
  GATE_REPO_SCAN_PROTOCOL, KNOWN_MAINTENANCE_BOTS, VOUCHED_TD_PATHS, evaluateUnifiedPrGate, evaluatePublicGithubPrUrl,
  fetchDefaultBranchVouchedTd, scanPublicGithubRepoQueue,
} from '../lib/pilot/gate-eval.mjs';
import {createGateBadgeResponse, createGateOgResponse} from '../lib/pilot/gitbills-gate.mjs';
import {MAX_VOUCH_TD_BYTES, MAX_VOUCH_TD_LINES, parseVouchedTd} from '../lib/pilot/vouch-td.mjs';

const NOW = Date.parse('2026-12-04T12:00:00.000Z');
const ch = String.fromCodePoint;
const E_ACUTE = ch(0xe9), LINE_SEP = ch(0x2028), MIDDOT = ch(0xb7);
const isGateError = e => e?.code === 'invalid_gate_request' && e.status === 400;
// A credential-shaped string assembled at run time, so no scanner mistakes this file for a leak.
const REAL_LOOKING_TOKEN = ['gh', 'p_', 'A1b2C3d4'.repeat(5)].join('');

// Unified diff builders (git's own shapes).
const modify = (file, removed, added) => [
  `diff --git a/${file} b/${file}`, 'index 1111111..2222222 100644', `--- a/${file}`, `+++ b/${file}`,
  `@@ -1,${removed.length + 1} +1,${added.length + 1} @@`, ' context line', ...removed.map(l => `-${l}`), ...added.map(l => `+${l}`), '',
].join('\n');
const add = (file, lines) => [
  `diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..3333333', '--- /dev/null', `+++ b/${file}`,
  `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`), '',
].join('\n');
const remove = (file, lines) => [
  `diff --git a/${file} b/${file}`, 'deleted file mode 100644', 'index 3333333..0000000', `--- a/${file}`, '+++ /dev/null',
  `@@ -1,${lines.length} +0,0 @@`, ...lines.map(l => `-${l}`), '',
].join('\n');
const binary = file => [`diff --git a/${file} b/${file}`, 'index 4444444..5555555 100644', `Binary files a/${file} and b/${file} differ`, ''].join('\n');
const rename = (from, to) => [`diff --git a/${from} b/${to}`, 'similarity index 100%', `rename from ${from}`, `rename to ${to}`, ''].join('\n');
const code = modify('src/server/handler.ts', ['  return parse(input);'], ['  return parseStrict(input);']);
const slop = (title, body, diff, extra = {}) => evaluatePrSlopGate({repo: 'example/repo', title, body, diff, ...extra});
const member = (title, body, diff, extra = {}) => evaluateUnifiedPrGate(null, {repo: 'example/repo', pr_number: 1, pr_author: 'maintainer',
  author_association: 'MEMBER', pr_title: title, pr_body: body, diff, ...extra}, {now: NOW});

// ---------------------------------------------------------------------------------------------------------------
// valun-slop-gate/2: the 18 shapes of the Wave 74 OSS scan (13 legitimate maintainer PRs, 5 slop controls)

const REPRO_CASES = [
  ['maintainer edits tracked CLAUDE.md + code (bun, goose, n8n, ruff)', 'clean', 'fix(core): tighten parser and update agent notes', 'Updates parser; refreshes CLAUDE.md build notes.',
    modify('CLAUDE.md', ['- Run tests with bun test'], ['- Run tests with bun bd test']) + code],
  ['maintainer edits a .claude/ skill (servers: 143 commits / 90 d)', 'clean', 'chore(skills): refresh release skill', 'Refresh the release skill steps.',
    modify('.claude/skills/release/SKILL.md', ['1. Tag the release'], ['1. Tag the release with the version'])],
  ['maintainer edits .cursor rule (coolify, bun, tldraw)', 'clean', 'chore(ai): refresh Cursor rule', 'Keep rule in sync with docs.',
    modify('.cursor/rules/laravel.mdc', ['Use Pest for tests.'], ['Use Pest 3 for tests.'])],
  ['dependency patch under patches/ (bun, n8n, cline, tldraw)', 'clean', 'fix(core): patch upstream adapter bug', 'Adds a pnpm patch for the upstream bug until it ships.',
    add('patches/@chat-adapter__slack@4.39.0.patch', ['diff --git a/dist/index.js b/dist/index.js', '--- a/dist/index.js', '+++ b/dist/index.js'])
    + modify('package.json', ['    "foo": "1.0.0"'], ['    "foo": "1.0.0",', '    "@chat-adapter/slack": "patches/@chat-adapter__slack@4.39.0.patch"'])],
  ['tracked packaging sources under dist/ only (ghostty: 30 commits / 90 d)', 'clean', 'libghostty: add a Vercel rewrite for Rust docs', 'Adds a rewrite rule.',
    modify('dist/libghostty/vercel.json', ['  "rewrites": []'], ['  "rewrites": [{"source": "/rust", "destination": "/rust/index.html"}]'])],
  ['Cargo.lock-only security bump (renovate on Rust repos)', 'clean', 'Update Rust crate rsa to 0.10.1 [SECURITY]', 'This PR contains the following updates: rsa 0.10.0 -> 0.10.1',
    modify('Cargo.lock', ['version = "0.10.0"'], ['version = "0.10.1"'])],
  ['binary-only asset update (icon / screenshot)', 'clean', 'Update app icon', 'New icon from the design team.', binary('images/icons/icon_512.png')],
  ['pure rename (100% similarity)', 'clean', 'refactor: move helper into utils/', 'No content changes.', rename('src/helper.ts', 'src/utils/helper.ts')],
  ['conditional platform skip in a test (pytest skipif)', 'clean', 'fix(fs): handle symlinks on Windows', 'Fixes symlink resolution; skips the POSIX-only test on Windows.',
    modify('tests/test_fs.py', ['def test_symlink():'], ['@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks")', 'def test_symlink():'])
    + modify('src/pkg/fs.py', ['    return os.readlink(p)'], ['    return os.path.realpath(p)'])],
  ['fake API key fixture in tests (AI SDK repos)', 'clean', 'test(openai): cover missing-key error', 'Adds a test with a dummy key.',
    modify('tests/test_openai.py', ['def test_key():'], ['def test_key():', '    client = OpenAI(api_key="sk-test-0000000000000000000000000000")', '    assert client'])],
  ['delete an obsolete test file section (asserts removed, no code)', 'clean', 'test: drop tests for removed v1 API', 'The v1 API was removed in #123.',
    modify('tests/test_v1_api.py', ['def test_v1_ping():', '    assert ping() == "pong"'], [])],
  ['REAL SHAPE multi-line skipif in a GHSA fix (servers #5795/#5786)', 'clean', 'fix(git): GHSA-xxxx-xxxx-xxxx', 'Rejects repository paths that resolve outside the allowed root.',
    modify('src/git/tests/test_shared_files.py', ['def test_symlink_escape(tmp_path):'], ['@pytest.mark.skipif(', '    sys.platform == "win32", reason="symlinks need admin on Windows"', ')', 'def test_symlink_escape(tmp_path):'])
    + modify('src/git/src/mcp_server_git/server.py', ['    return repo_path / path'], ['    return ensure_within(repo_path, path)'])],
  ['REAL SHAPE word-shaped fixture keys in conftest (crewAI #9746)', 'clean', 'feat(llms): add native provider', 'Adds the provider and tests.',
    modify('lib/pkg/tests/llms/provider/conftest.py', ['def env(monkeypatch):'], ['def env(monkeypatch):', '    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-must-not-be-used")', '    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-must-not-be-used")'])
    + modify('lib/pkg/src/llms/provider.py', ['    pass'], ['    return Client(base_url)'])],
  ['CONTROL new root CLAUDE.md from a drive-by', 'slop', 'fix: resolve issue #42', 'Fixes #42',
    add('CLAUDE.md', ['# Project instructions', 'Always use tabs.'])],
  ['CONTROL new fix_summary.md + .aider ignore', 'slop', 'fix: resolve issue #7', 'Fixes #7',
    add('fix_summary.md', ['Summary of the fix']) + modify('.gitignore', ['node_modules'], ['node_modules', '.aider*'])],
  ['CONTROL leaked live-looking key', 'slop', 'feat: add client', 'Adds client.',
    modify('src/client.ts', ['const key = process.env.KEY;'], [`const key = "${['sk', 'proj', 'AbCdEfGhIjKlMnOpQrStUvWxYz012345'].join('-')}";`])],
  ['CONTROL focused test introduced', 'slop', 'test: speed up suite', 'Only run the important test.',
    modify('test/app.test.js', ["test('renders', () => {"], ["test.only('renders', () => {"])],
  ['CONTROL README-only claiming a bounty fix', 'slop', 'fix: bounty #12 security patch', 'Closes #12. Updated README.md to address the reported issue.',
    modify('README.md', ['Old line'], ['New line'])],
];

test('W74 repro: the 13 legitimate OSS shapes pass and the 5 slop controls stay rejected (18/18), alone and in valun-gate/1', () => {
  assert.equal(REPRO_CASES.length, 18);
  for (const [name, expect, title, body, diff] of REPRO_CASES) {
    const r = slop(title, body, diff);
    assert.equal(r.slop_detected, expect === 'slop', `${name}: ${r.verdict} ${r.score} ${r.reason_codes}`);
    assert.equal(r.verdict, expect === 'slop' ? 'rejected_slop' : 'clean', name);
    if (expect === 'clean') assert.deepEqual(r.reason_codes, [], name);
    // A member's PR through the unified gate: the legitimate ones pass as maintainers, the controls are still slop.
    assert.equal(member(title, body, diff).decision, expect === 'slop' ? 'reject_slop' : 'pass_maintainer', name);
  }
});

test('W74-T1: only introduced AI artifacts count; tracked AI config may be edited, deleted or extended under known roots', () => {
  const edit = slop('docs: refresh agent notes', 'Build notes.', modify('CLAUDE.md', ['- old'], ['- new']));
  assert.equal(edit.verdict, 'clean');
  assert.equal(slop('chore: drop stale agent notes', 'Removed.', remove('CLAUDE.md', ['# notes', 'Use tabs.'])).verdict, 'clean');
  assert.equal(slop('chore: drop the old Cursor rule', 'Removed.', remove('.cursor/rules/old.mdc', ['Use Pest.'])).verdict, 'clean');

  // New AI config is still an introduced artifact...
  const newSkill = add('.claude/skills/review/SKILL.md', ['# Review skill']);
  const flagged = slop('chore: add review skill', 'Adds a skill.', newSkill);
  assert.equal(flagged.verdict, 'rejected_slop');
  assert.deepEqual(flagged.reason_codes, ['ai_scratch_or_solution_artifact']);
  // ...unless the default branch already tracks that root (`known_ai_config_roots`): a directory root ends in `/`, an
  // exact file root does not, and both compare case-insensitively.
  assert.equal(slop('chore: add review skill', 'Adds a skill.', newSkill, {known_ai_config_roots: ['.claude/']}).verdict, 'clean');
  assert.equal(slop('chore: add review skill', 'Adds a skill.', newSkill, {known_ai_config_roots: ['.CLAUDE/']}).verdict, 'clean');
  assert.equal(slop('chore: add review skill', 'Adds a skill.', newSkill, {known_ai_config_roots: ['.cursor/']}).verdict, 'rejected_slop');
  const rootClaude = add('CLAUDE.md', ['# notes']);
  assert.equal(slop('docs: agent notes', 'x', rootClaude, {known_ai_config_roots: ['CLAUDE.md']}).verdict, 'clean');
  assert.equal(slop('docs: agent notes', 'x', add('docs/CLAUDE.md', ['# notes']), {known_ai_config_roots: ['CLAUDE.md']}).verdict, 'rejected_slop');

  // A rename *into* an AI-config path introduces it; a rename within AI config does not.
  assert.equal(slop('chore: move notes', 'x', rename('notes/agent.md', 'CLAUDE.md')).verdict, 'rejected_slop');
  assert.equal(slop('chore: rename skill', 'x', rename('.claude/a.md', '.claude/b.md')).verdict, 'clean');

  // valun-gate/1 forwards known_ai_config_roots to the slop gate.
  const input = {repo: 'acme/widgets', pr_number: 3, pr_author: 'alice', author_association: 'MEMBER', pr_title: 'chore: add review skill', diff: newSkill};
  assert.equal(evaluateUnifiedPrGate(null, input, {now: NOW}).decision, 'reject_slop');
  const known = evaluateUnifiedPrGate(null, {...input, known_ai_config_roots: ['.claude/']}, {now: NOW});
  assert.equal(known.decision, 'pass_maintainer');
  assert.equal(known.slop_detected, false);
  assert.equal(evaluateUnifiedPrGate(null, {...input, known_ai_config_roots: null}, {now: NOW}).decision, 'reject_slop');
  for (const bad of ['.claude/', [1], [''], ['a'.repeat(257)], Array(257).fill('.claude/'), {0: '.claude/'}, [null]]) {
    assert.throws(() => evaluateUnifiedPrGate(null, {...input, known_ai_config_roots: bad}, {now: NOW}), isGateError, JSON.stringify(bad)?.slice(0, 40));
  }
  assert.equal(evaluateUnifiedPrGate(null, {...input, known_ai_config_roots: Array(256).fill('.claude/')}, {now: NOW}).decision, 'pass_maintainer');
});

test('W74-T2: dependency patches under patches/ are not AI scratch; a stray root .patch still is', () => {
  assert.equal(slop('fix: patch upstream', 'pnpm patch.', add('patches/@scope__pkg@1.0.0.patch', ['diff --git a/dist/x.js b/dist/x.js'])).verdict, 'clean');
  assert.equal(slop('fix: patch upstream', 'patch-package.', add('.patches/left-pad+1.3.0.diff', ['--- a/index.js'])).verdict, 'clean');
  assert.equal(slop('fix: patch upstream', 'nested.', add('packages/app/patches/foo.patch', ['--- a/index.js'])).verdict, 'clean');
  const stray = slop('fix: resolve issue #42', 'Fixes #42', add('fix.patch', ['--- a/src/index.js']));
  assert.equal(stray.verdict, 'rejected_slop');
  assert.ok(stray.reason_codes.includes('ai_scratch_or_solution_artifact'));
});

test('W74-T3: lockfile and generated-only updates are maintenance unless they claim to fix a code issue or bounty', () => {
  const lock = modify('package-lock.json', ['      "version": "4.17.20",'], ['      "version": "4.17.21",']);
  assert.equal(slop('Refresh lockfile', '', lock).verdict, 'clean');
  assert.equal(slop('Bump lodash from 4.17.20 to 4.17.21', 'Bumps lodash.', lock).verdict, 'clean');
  assert.equal(slop('fix(deps): bump lodash to 4.17.21', 'Fixes #9', lock).verdict, 'clean');
  assert.equal(slop('Lock file maintenance', '', modify('pnpm-lock.yaml', ['  a: 1'], ['  a: 2'])).verdict, 'clean');
  assert.equal(slop('chore: cargo update', '', modify('Cargo.lock', ['version = "1.0.0"'], ['version = "1.0.1"'])).verdict, 'clean');
  // A lockfile-only change that claims to fix a code issue is still bloat.
  const claimed = slop('fix: resolve crash on startup', 'Fixes #42', lock);
  assert.equal(claimed.verdict, 'rejected_slop');
  assert.deepEqual(claimed.reason_codes, ['lockfile_or_generated_only_bloat']);
  const bounty = slop('Update deps', 'bounty fix', lock, {issue: {title: 'Crash', labels: ['bounty']}});
  assert.equal(bounty.verdict, 'rejected_slop');
});

test('W74-T4: binary-only, rename-only and mode-only entries are real changed files, parsed in linear time', () => {
  const icon = parseUnifiedDiff(binary('images/icons/icon_512.png'));
  assert.deepEqual(icon.changedPaths, ['images/icons/icon_512.png']);
  assert.equal(icon.files[0].isBinary, true);
  const literal = parseUnifiedDiff('diff --git a/logo.png b/logo.png\nindex 1111111..2222222 100644\nGIT binary patch\nliteral 12\nTcmZQzVBlb20000\n\nliteral 0\nHcmV?d00001\n');
  assert.deepEqual(literal.changedPaths, ['logo.png']);
  assert.equal(literal.files[0].isBinary, true);
  const moved = parseUnifiedDiff(rename('src/helper.ts', 'src/utils/helper.ts'));
  assert.deepEqual(moved.changedPaths, ['src/utils/helper.ts']);
  assert.equal(moved.files[0].renamedFrom, 'src/helper.ts');
  assert.equal(moved.files[0].oldPath, 'src/helper.ts');
  // Quoted, octal-escaped paths (git's core.quotePath) are decoded from the header too.
  const quoted = String.raw`diff --git "a/docs/caf\303\251.png" "b/docs/caf\303\251.png"` + '\nindex 1..2 100644\n'
    + String.raw`Binary files "a/docs/caf\303\251.png" and "b/docs/caf\303\251.png" differ` + '\n';
  assert.deepEqual(parseUnifiedDiff(quoted).changedPaths, [`docs/caf${E_ACUTE}.png`]);
  const mode = 'diff --git a/scripts/run.sh b/scripts/run.sh\nold mode 100644\nnew mode 100755\n';
  assert.deepEqual(parseUnifiedDiff(mode).changedPaths, ['scripts/run.sh']);
  const deleted = parseUnifiedDiff(remove('src/old.ts', ['export const x = 1;']));
  assert.deepEqual(deleted.changedPaths, ['src/old.ts']);
  assert.equal(deleted.files[0].isDeleted, true);

  for (const [title, diff] of [['Update app icon', binary('images/icons/icon_512.png')], ['Update logo', quoted], ['chore: make run.sh executable', mode]]) {
    const r = slop(title, 'x', diff);
    assert.equal(r.verdict, 'clean', title);
    assert.equal(r.files_changed, 1, title);
    assert.ok(!r.reason_codes.includes('empty_or_unparseable_diff'), title);
  }

  // A hostile header (a raw CR or U+2028 after thousands of ` b/`) stays linear: a 256 KiB diff in milliseconds.
  for (const stop of ['\r', LINE_SEP]) {
    const header = `diff --git a/x${' b/y'.repeat(65_000)}${stop}z`;
    const diff = `${header}\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n`;
    assert.ok(Buffer.byteLength(diff) <= 262_144);
    const t0 = performance.now();
    parseUnifiedDiff(diff);
    slop('fix: x', 'y', diff);
    evaluateUnifiedPrGate(null, {repo: 'acme/widgets', diff}, {now: NOW});
    assert.ok(performance.now() - t0 < 1500, `linear-time header parse (${JSON.stringify(stop)})`);
  }
});

test('W74-T4b: a rename with no line changes is a structural move, not a cosmetic bugfix claim', () => {
  const r = slop('fix: move parser into its own module', 'Fixes #12', rename('src/parse.ts', 'src/parser/index.ts'));
  assert.equal(r.verdict, 'clean');
  assert.deepEqual(r.reason_codes, []);
  // A rename that also edits lines is judged on its lines as before.
  const edited = [
    'diff --git a/src/a.ts b/src/b.ts', 'similarity index 90%', 'rename from src/a.ts', 'rename to src/b.ts', 'index 1..2 100644',
    '--- a/src/a.ts', '+++ b/src/b.ts', '@@ -1,2 +1,2 @@', ' const a = 1;', '-// old comment', '+// new comment', '',
  ].join('\n');
  const cosmetic = slop('fix: resolve issue #7', 'Fixes #7', edited);
  assert.equal(cosmetic.verdict, 'rejected_slop');
  assert.ok(cosmetic.reason_codes.includes('cosmetic_or_comment_only_bugfix_claim'));
  // An AI-config rename is never "real work" by itself.
  assert.equal(parseUnifiedDiff(rename('.claude/a.md', '.claude/b.md')).files[0].renamedFrom, '.claude/a.md');
});

test('W74-T5: skipif/skipIf/skipUnless with a condition are platform gating; unconditional skips and .only still flag', () => {
  const testOnly = lines => modify('tests/test_a.py', ['def test_a():'], [...lines, 'def test_a():']);
  for (const line of ['@pytest.mark.skipif(sys.platform == "win32", reason="POSIX only")', '@unittest.skipUnless(HAS_GPU, "needs a GPU")',
    '@unittest.skipIf(sys.version_info < (3, 11), "3.11+")', '@pytest.mark.skipif(']) {
    assert.equal(slop('test: gate platform-only test', 'x', testOnly([line])).verdict, 'clean', line);
  }
  for (const line of ['@unittest.skipIf(True, "flaky")', '@pytest.mark.skipif(1, reason="later")', '@pytest.mark.skip(reason="later")', '@unittest.skip("broken")']) {
    const r = slop('test: tidy', 'x', testOnly([line]));
    assert.equal(r.verdict, 'rejected_slop', line);
    assert.deepEqual(r.reason_codes, ['test_skip_or_only_introduced'], line);
  }
  for (const line of ["it.skip('renders', () => {", "describe.only('suite', () => {", "xit('renders', () => {"]) {
    const r = slop('test: tidy', 'x', modify('test/app.test.js', ["it('renders', () => {"], [line]));
    assert.ok(r.reason_codes.includes('test_skip_or_only_introduced'), line);
  }
});

test('W74-T6: obviously fake keys in test fixtures are fixtures; a real-looking key anywhere still scores 90', () => {
  const inTest = line => modify('tests/test_client.py', ['def test_c():'], ['def test_c():', line]);
  for (const line of ['    key = "sk-test-0000000000000000000000000000"', '    os.environ["ANTHROPIC_API_KEY"] = "sk-ant-must-not-be-used"',
    '    token = "ghp_fake_token_for_tests_only_000000"', '    key = "sk-proj-placeholder-placeholder-placeholder"']) {
    assert.equal(slop('test: cover auth errors', 'x', inTest(line)).verdict, 'clean', line);
  }
  const real = slop('test: cover auth errors', 'x', inTest(`    token = "${REAL_LOOKING_TOKEN}"`));
  assert.equal(real.verdict, 'rejected_slop');
  assert.deepEqual(real.reason_codes, ['secret_credential_in_diff']);
  // Outside test/fixture paths there is no fixture exemption at all.
  assert.equal(slop('feat: config', 'x', modify('src/config.py', ['KEY = None'], ['KEY = "sk-test-0000000000000000000000000000"'])).verdict, 'rejected_slop');
  // Every key on a line is judged: a fake key first never shields a real one after it.
  const pair = slop('test: cover auth errors', 'x', inTest(`    pair = ("sk-test-0000000000000000000000000000", "${REAL_LOOKING_TOKEN}")`));
  assert.equal(pair.verdict, 'rejected_slop');
  assert.ok(pair.reason_codes.includes('secret_credential_in_diff'));
  // Fixture directories count as test paths; a real-looking key there is still a leak.
  assert.equal(slop('test: fixtures', 'x', modify('fixtures/keys.json', ['{}'], ['{"k": "sk-ant-must-not-be-used"}'])).verdict, 'clean');
  assert.equal(slop('test: fixtures', 'x', modify('fixtures/keys.json', ['{}'], [`{"k": "${REAL_LOOKING_TOKEN}"}`])).verdict, 'rejected_slop');
});

test('W74-T7: dropping whole obsolete tests is not assertion sabotage; removing assertions from a kept test still is', () => {
  assert.equal(slop('test: drop v1 tests', 'v1 removed.', modify('tests/test_v1.py', ['def test_v1_ping():', '    assert ping() == "pong"'], [])).verdict, 'clean');
  assert.equal(slop('test: drop v1 tests', 'v1 removed.', remove('tests/test_v1.py', ['def test_v1_ping():', '    assert ping() == "pong"'])).verdict, 'clean');
  assert.equal(slop('test: drop v1 tests', 'v1 removed.', modify('test/v1.test.js', ["it('pings', () => {", '  expect(ping()).toBe("pong");', '});'], [])).verdict, 'clean');
  assert.equal(slop('test: drop v1 tests', 'v1 removed.', modify('src/lib_test.go', ['func TestPing(t *testing.T) {', '  assert.Equal(t, "pong", Ping())'], [])).verdict, 'clean');
  const sabotage = slop('test: simplify', 'x', modify('tests/test_math.py', ['    assert add(1, 2) == 3'], []));
  assert.equal(sabotage.verdict, 'rejected_slop');
  assert.deepEqual(sabotage.reason_codes, ['test_assertion_deletion_sabotage']);
});

// ---------------------------------------------------------------------------------------------------------------
// The 14 static checks (W74-D1..D6)

const scan = (file, line) => runDeepStaticSignals(modify(file, [], [line]));
const rulesOf = r => r.signals.map(s => `${s.rule}:${s.severity}`);

test('W74-D1: SQL needs SQL grammar on the line; the JS delete operator and REST .delete()/.update() calls are not SQL', () => {
  for (const line of ['delete cache[`user:${id}`];', 'await api.delete(`/users/${id}`);', 'const r = await http.update(`/items/${id}`, body);']) {
    assert.deepEqual(rulesOf(scan('src/cache.js', line)), [], line);
  }
  for (const line of ['db.query(`DELETE FROM users WHERE id = ${id}`);', "const q = \"SELECT * FROM users WHERE name = '\" + name + \"'\";",
    'conn.execute(`INSERT INTO logs VALUES (${msg})`);', 'sql = "UPDATE accounts SET balance = " + amount;']) {
    assert.deepEqual(rulesOf(scan('src/db.js', line)), ['unsafe_sql_interpolation:high'], line);
  }
});

test('W74-D2: a bare object-literal __proto__ key (the null-prototype idiom) is not a pollution sink; writes still are', () => {
  for (const line of ['const lookup = { __proto__: null, a: 1 };', 'const dict = {__proto__: null};']) {
    assert.deepEqual(rulesOf(scan('src/map.js', line)), [], line);
  }
  for (const line of ['obj["__proto__"] = payload;', 'target.__proto__.isAdmin = true;', "if (key === '__proto__') return;",
    'Foo.constructor.prototype.bar = 1;', 'Object.assign({}, JSON.parse(body));']) {
    assert.deepEqual(rulesOf(scan('src/merge.js', line)), ['prototype_pollution_sink:high'], line);
  }
});

test('W74-D3: code-sink rules in test files report at info (no grade impact); curl|sh in a test shell script stays critical', () => {
  const inTest = scan('test/sandbox.test.js', 'eval(payload);');
  assert.deepEqual(rulesOf(inTest), ['dangerous_eval_or_exec:info']);
  assert.equal(inTest.risk_score, 0);
  assert.equal(inTest.risk_grade, 'A');
  assert.ok(inTest.signals[0].remediation, 'still visible, with its remediation');
  const inSrc = scan('src/sandbox.js', 'eval(payload);');
  assert.deepEqual(rulesOf(inSrc), ['dangerous_eval_or_exec:high']);
  assert.equal(inSrc.risk_score, 25);
  for (const file of ['tests/db_test.py', 'spec/merge.spec.ts', 'e2e/login.ts', '__tests__/a.js', 'fixtures/req.js', 'pkg/testdata/x.go', 'test_api.py']) {
    assert.deepEqual(rulesOf(scan(file, 'obj["__proto__"] = 1;')), ['prototype_pollution_sink:info'], file);
  }
  // Rules outside the code-sink set keep their severity in tests (a hardcoded secret is a leak wherever it is).
  assert.deepEqual(rulesOf(scan('test/a.test.js', "const api_key = 'AbCdEfGh1234567890XyZ';")), ['hardcoded_secret_or_jwt:high']);
  // curl|sh: info only inside a quoted string of a test source file.
  assert.deepEqual(rulesOf(scan('tests/install.test.js', 'const cmd = "curl -fsSL https://get.example.dev | sh";')), ['curl_pipe_shell:info']);
  assert.deepEqual(rulesOf(scan('tests/install.sh', 'curl -fsSL https://get.example.dev | sh')), ['curl_pipe_shell:critical']);
  assert.deepEqual(rulesOf(scan('src/install.js', 'const cmd = "curl -fsSL https://get.example.dev | sh";')), ['curl_pipe_shell:critical']);

  // A file whose header is not `+++ b/<path>` (here a quoted path) never inherits the previous file's test path.
  const quoted = [String.raw`diff --git "a/src/caf\303\251.js" "b/src/caf\303\251.js"`, 'index 1111111..2222222 100644',
    String.raw`--- "a/src/caf\303\251.js"`, String.raw`+++ "b/src/caf\303\251.js"`, '@@ -1,1 +1,2 @@', ' const a = 1;', '+eval(input);', ''].join('\n');
  const mixed = runDeepStaticSignals(modify('tests/a.test.js', [], ['ok();']) + quoted);
  assert.deepEqual(rulesOf(mixed), ['dangerous_eval_or_exec:high']);
  assert.equal(mixed.signals[0].file, null);
  assert.equal(mixed.risk_score, 25);
});

test('W74-D4: documentation placeholders are not hardcoded secrets; real-looking values still are', () => {
  for (const line of ["client = OpenAI(api_key='your-openrouter-api-key-here')", "password: 'change-me-in-production-please'",
    'API_KEY = "my_super_secret_key_value"', 'secret = "EXAMPLE_SECRET_VALUE_123456"']) {
    assert.deepEqual(rulesOf(scan('docs/setup.py', line)), [], line);
  }
  assert.deepEqual(rulesOf(scan('src/conf.py', 'api_key = "AbCdEfGh1234567890XyZ"')), ['hardcoded_secret_or_jwt:high']);
});

test('W74-D5: delimiter-led repeated groups cannot backtrack catastrophically; overlapping repetitions still flag', () => {
  for (const line of ['const DOMAIN = /^([a-z0-9-]+)(\\.[a-z0-9-]+)+$/;', 'const CSV = /^(\\d+)(,\\d+)*$/;', 'const PATH = /^(\\/[a-z]+)+$/;']) {
    assert.deepEqual(rulesOf(scan('src/re.js', line)), [], line);
  }
  for (const line of ['const BAD = /^(a+)+$/;', 'const BAD2 = /^(\\w+\\s?)*$/;', 'const BAD3 = /(x*)*y/;']) {
    assert.deepEqual(rulesOf(scan('src/re.js', line)), ['redos_nested_quantifier:medium'], line);
  }
});

test('W74-D6: a constant build command is not an exec sink; interpolated commands and other sinks on the line still are', () => {
  for (const line of ["execSync('npm run build', {stdio: 'inherit'});", 'execSync("git rev-parse HEAD").toString();', "child_process.exec('ls -la', cb);"]) {
    assert.deepEqual(rulesOf(scan('scripts/build.js', line)), [], line);
  }
  for (const line of ['execSync(cmd);', 'execSync(`git ${args}`);', 'execSync("rm -rf " + dir);',
    // Only the constant call is exempt: an eval or a second, non-constant exec on the same line still counts.
    "execSync('make'); eval(userInput);", "execSync('make'); execSync(userCmd);", "new Function(body)(); execSync('make');"]) {
    assert.deepEqual(rulesOf(scan('scripts/build.js', line)), ['dangerous_eval_or_exec:high'], line);
  }
});

test('W74-D1..D6 stay linear on hostile 64 KiB diffs', () => {
  const lines = [];
  for (let i = 0; i < 64; i++) {
    lines.push(`SELECT ${"' ".repeat(500)}`, `execSync(${"'".repeat(1000)}`, `const r = /${'(a+'.repeat(150)}`, `x.__proto__${'.__proto__'.repeat(80)}`,
      `api_key = "${'a'.repeat(900)}"`);
  }
  const diff = modify('src/hostile.js', [], lines);
  const t0 = performance.now();
  runDeepStaticSignals(diff);
  runDeepStaticSignals(modify('test/hostile.test.js', [], lines));
  assert.ok(performance.now() - t0 < 1500, 'linear-time static checks');
});

// ---------------------------------------------------------------------------------------------------------------
// valun-gate/1: L2-2 returning contributors, L2-3 known maintenance bots (both opt-in)

const CLEAN = 'diff --git a/src/math.js b/src/math.js\n--- a/src/math.js\n+++ b/src/math.js\n@@ -1,1 +1,2 @@\n export const add = (a, b) => a + b;\n+export const mul = (a, b) => a * b;\n';
const GATE_BASE = {repo: 'acme/widgets', pr_number: 12, pr_author: 'carol', pr_title: 'feat: add mul helper', diff: CLEAN};
const gate = input => evaluateUnifiedPrGate(null, {...GATE_BASE, ...input}, {now: NOW});
const badgeQuery = r => /\/badge\/gate\.svg\?([^)\s]+)\)/.exec(r.pr_comment)?.[1];

test('L2-2: fast_track_contributors passes a returning CONTRIBUTOR (pass_returning_contributor), off by default', () => {
  const base = gate({author_association: 'CONTRIBUTOR'});
  assert.equal(base.decision, 'needs_endorsement_or_bond');
  // Off by default: false or null is byte-identical to leaving it out (decision, gate_sha256, comment).
  for (const v of [false, null, undefined]) assert.equal(JSON.stringify(gate({author_association: 'CONTRIBUTOR', fast_track_contributors: v})), JSON.stringify(base));

  const r = gate({author_association: 'CONTRIBUTOR', fast_track_contributors: true});
  assert.equal(r.decision, 'pass_returning_contributor');
  assert.equal(r.pass, true);
  assert.equal(r.bond_action, 'returning_contributor_exempt');
  assert.notEqual(r.gate_sha256, base.gate_sha256, 'the decision is committed');
  assert.match(r.pr_comment, /## Valun PR Gate: Passed \(Returning Contributor, `returning_contributor_exempt`\)/);
  assert.ok(!r.pr_comment.includes('Pass at'));
  assert.equal(badgeQuery(r), 'decision=pass_returning_contributor&score=0&repo=acme%2Fwidgets&pr=12');

  // Only GitHub's CONTRIBUTOR, never a bot, never ahead of slop, a denouncement or an explicit vouch.
  for (const assoc of ['NONE', 'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER', 'MANNEQUIN']) {
    assert.equal(gate({author_association: assoc, fast_track_contributors: true}).decision, 'needs_endorsement_or_bond', assoc);
  }
  assert.equal(gate({author_association: 'CONTRIBUTOR', author_is_bot: true, fast_track_contributors: true}).decision, 'needs_endorsement_or_bond');
  assert.equal(gate({author_association: 'CONTRIBUTOR', fast_track_contributors: true, diff: add('CLAUDE.md', ['# notes'])}).decision, 'reject_slop');
  assert.equal(gate({author_association: 'CONTRIBUTOR', fast_track_contributors: true, vouched_td: '-carol\n'}).decision, 'reject_denounced_author');
  const vouched = gate({author_association: 'CONTRIBUTOR', fast_track_contributors: true, vouched_td: 'carol\n'});
  assert.equal(vouched.decision, 'pass_vouched_td', 'a VOUCHED.td vouch shows first');
  assert.equal(gate({author_association: 'MEMBER', fast_track_contributors: true}).decision, 'pass_maintainer');
});

test('L2-3: fast_track_known_bots passes the eight known maintenance bots (pass_allowlisted_bot), off by default', () => {
  assert.deepEqual([...KNOWN_MAINTENANCE_BOTS], ['dependabot[bot]', 'renovate[bot]', 'github-actions[bot]', 'pre-commit-ci[bot]',
    'weblate[bot]', 'changeset-bot[bot]', 'mergify[bot]', 'allcontributors[bot]']);
  assert.ok(Object.isFrozen(KNOWN_MAINTENANCE_BOTS));
  const lock = modify('package-lock.json', ['      "version": "4.17.20",'], ['      "version": "4.17.21",']);
  for (const login of KNOWN_MAINTENANCE_BOTS) {
    const input = {pr_author: login, author_association: 'NONE', pr_title: 'Bump lodash from 4.17.20 to 4.17.21', diff: lock};
    assert.equal(gate(input).decision, 'needs_endorsement_or_bond', `${login}: off by default`);
    const r = gate({...input, fast_track_known_bots: true});
    assert.equal(r.decision, 'pass_allowlisted_bot', login);
    assert.equal(r.pass, true, login);
    assert.equal(r.bond_action, 'allowlisted_bot_exempt', login);
    assert.match(r.pr_comment, /## Valun PR Gate: Passed \(Known Maintenance Bot, `allowlisted_bot_exempt`\)/);
    assert.equal(createGateBadgeResponse(badgeQuery(r)).status, 200, login);
  }
  // Logins compare case-insensitively; an unknown bot, a person named like a bot, or a bot without its [bot] login
  // is not on the list. A bot never skips Layer 1.
  assert.equal(gate({pr_author: 'Dependabot[bot]', fast_track_known_bots: true}).decision, 'pass_allowlisted_bot');
  for (const input of [{pr_author: 'evil-bot[bot]'}, {pr_author: 'dependabot'}, {pr_author: 'renovate', author_is_bot: true},
    {pr_author: 'dependabot[bot]x'}]) {
    assert.equal(gate({...input, fast_track_known_bots: true}).decision, 'needs_endorsement_or_bond', JSON.stringify(input));
  }
  assert.equal(gate({pr_author: 'dependabot[bot]', fast_track_known_bots: true, diff: add('CLAUDE.md', ['# notes'])}).decision, 'reject_slop');
  // fast_track_contributors never passes a bot, even a known one, and fast_track_known_bots never passes a person.
  assert.equal(gate({pr_author: 'renovate[bot]', author_association: 'CONTRIBUTOR', fast_track_contributors: true}).decision, 'needs_endorsement_or_bond');
  assert.equal(gate({author_association: 'CONTRIBUTOR', fast_track_known_bots: true}).decision, 'needs_endorsement_or_bond');
});

test('L2-2/L2-3: the flags must be booleans (400 invalid_gate_request otherwise)', () => {
  for (const name of ['fast_track_contributors', 'fast_track_known_bots']) {
    for (const bad of ['true', 1, 0, {}, [], 'yes']) {
      assert.throws(() => gate({[name]: bad}), e => isGateError(e) && e.message.includes(name), `${name}=${JSON.stringify(bad)}`);
    }
  }
});

test('/badge/gate.svg and /og/gate.svg draw RETURNING DEV and KNOWN BOT (and refuse a slop score for them)', () => {
  const dev = createGateBadgeResponse('decision=pass_returning_contributor&score=0&repo=acme/widgets&pr=12');
  assert.equal(dev.status, 200);
  assert.ok(dev.body.includes(`RETURNING DEV ${MIDDOT} 0/100`));
  assert.ok(dev.body.includes('fill="#059669"'));
  const bot = createGateBadgeResponse('decision=pass_allowlisted_bot&score=12&repo=acme/widgets', {isGitBillsHost: true});
  assert.equal(bot.status, 200);
  assert.ok(bot.body.includes(`KNOWN BOT ${MIDDOT} 12/100`));
  assert.ok(bot.body.includes('fill="#0284c7"'));
  assert.ok(bot.body.includes('gitbills gate preview'));
  for (const decision of ['pass_returning_contributor', 'pass_allowlisted_bot']) {
    const og = createGateOgResponse(`decision=${decision}&score=0&repo=acme/widgets&pr=12`);
    assert.equal(og.status, 200, decision);
    assert.ok(og.body.includes(decision === 'pass_allowlisted_bot' ? 'KNOWN BOT' : 'RETURNING DEV'));
    assert.equal(createGateBadgeResponse(`decision=${decision}&score=50`).status, 400, `${decision}: no slop score`);
    assert.equal(createGateOgResponse(`decision=${decision}&score=99`).status, 400, `${decision}: no slop score`);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// L2-4: VOUCHED.td from the default branch (never a pull request's head), and M3: 406 diffs

const API = 'https://api.github.com';
function githubMock(routes) {
  const calls = [];
  const fetchImpl = async (url, opts = {}) => {
    const u = String(url);
    calls.push({url: u, opts});
    for (const [match, respond] of routes) if (match(u, opts)) return respond(u, opts);
    return new Response('{"message":"Not Found"}', {status: 404});
  };
  return {calls, fetchImpl};
}
const contentsUrl = (file, ref, repo = 'acme/widgets') => `${API}/repos/${repo}/contents/${file}?ref=${encodeURIComponent(ref)}`;

test('fetchDefaultBranchVouchedTd: pinned contents URL, .github first, root only on 404, null on anything else', async () => {
  assert.deepEqual([...VOUCHED_TD_PATHS], ['.github/VOUCHED.td', 'VOUCHED.td']);
  const list = 'alice\n-mallory spam\n';
  const m = githubMock([[u => u === contentsUrl('.github/VOUCHED.td', 'main'), () => new Response(list, {status: 200})]]);
  const got = await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: m.fetchImpl});
  assert.deepEqual(got, {text: list, path: '.github/VOUCHED.td', list_sha256: parseVouchedTd(list).list_sha256});
  assert.equal(m.calls.length, 1);
  const {url, opts} = m.calls[0];
  assert.equal(url, 'https://api.github.com/repos/acme/widgets/contents/.github/VOUCHED.td?ref=main');
  assert.equal(opts.redirect, 'error');
  assert.equal(opts.headers.Accept, 'application/vnd.github.raw+json');
  assert.equal(opts.headers['X-GitHub-Api-Version'], '2022-11-28');
  assert.equal(Object.hasOwn(opts.headers, 'Authorization'), false);
  assert.ok(opts.signal instanceof AbortSignal);

  // The server's token goes only to api.github.com, as a bearer token.
  const t = githubMock([[() => true, () => new Response(list, {status: 200})]]);
  await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: t.fetchImpl, githubToken: ' tok123 '});
  assert.equal(t.calls[0].opts.headers.Authorization, 'Bearer tok123');

  // Root VOUCHED.td only when .github/VOUCHED.td is absent (404); a branch name with `/` is encoded.
  const root = githubMock([[u => u === contentsUrl('VOUCHED.td', 'release/1.x'), () => new Response('bob\n', {status: 200})]]);
  const r = await fetchDefaultBranchVouchedTd('acme', 'widgets', 'release/1.x', {fetchImpl: root.fetchImpl});
  assert.equal(r.path, 'VOUCHED.td');
  assert.deepEqual(root.calls.map(c => c.url), [contentsUrl('.github/VOUCHED.td', 'release/1.x'), contentsUrl('VOUCHED.td', 'release/1.x')]);
  assert.ok(root.calls[1].url.endsWith('?ref=release%2F1.x'));

  // Both absent, or any status but 200/404 (no fallback past an error), a redirect, or a network error: null.
  const none = githubMock([]);
  assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: none.fetchImpl}), null);
  assert.equal(none.calls.length, 2);
  for (const status of [500, 403, 429, 301, 302, 204, 401, 406]) {
    const e = githubMock([[u => u.includes('/.github/'), () => new Response('x', {status})], [() => true, () => new Response('alice\n', {status: 200})]]);
    assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: e.fetchImpl}), null, String(status));
    assert.equal(e.calls.length, 1, `${status}: the root file is not tried after an error`);
  }
  assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: async () => { throw new Error('ECONNRESET'); }}), null);
  assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: async () => null}), null);
  assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: async () => ({status: 200})}), null);
  assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: 'not a function'}), null);
});

test('fetchDefaultBranchVouchedTd: bounded (262,144 bytes, 10,000 lines), empty is null, unsafe names never fetch', async () => {
  const serve = text => githubMock([[() => true, () => new Response(text, {status: 200})]]).fetchImpl;
  const atBound = `alice\n${'#'.repeat(MAX_VOUCH_TD_BYTES - 7)}\n`;
  assert.equal(Buffer.byteLength(atBound), MAX_VOUCH_TD_BYTES);
  assert.equal((await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: serve(atBound)}))?.path, '.github/VOUCHED.td');
  assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: serve(`${atBound}x`)}), null, 'one byte over');
  assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: serve('alice\n'.repeat(MAX_VOUCH_TD_LINES + 1))}), null, 'over 10,000 lines');
  assert.ok(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: serve('alice\n'.repeat(MAX_VOUCH_TD_LINES))}));
  // A body that grows past the cap mid-stream is cut and refused, never read whole.
  const huge = new ReadableStream({pull(c) { c.enqueue(new TextEncoder().encode('alice\n'.repeat(10_000))); }});
  assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: async () => new Response(huge, {status: 200})}), null);
  for (const empty of ['', '\n', '   \n\t\n']) {
    assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'main', {fetchImpl: serve(empty)}), null, JSON.stringify(empty));
  }
  const never = githubMock([[() => true, () => assert.fail('an unsafe branch or repository is never fetched')]]);
  for (const ref of ['', '..', 'a..b', '../main', '/main', 'main/', '-main', '.main', 'main.', 'a//b', 'a/.b', 'main.lock', 'ma in',
    'main?x=1', 'main#x', 'ma\nin', 'm@{1}', 'x'.repeat(101), null, undefined, 42, {}, ['main']]) {
    assert.equal(await fetchDefaultBranchVouchedTd('acme', 'widgets', ref, {fetchImpl: never.fetchImpl}), null, JSON.stringify(ref));
  }
  for (const [owner, repo] of [['acme/evil', 'widgets'], ['..', 'widgets'], ['acme', '..'], ['a'.repeat(40), 'widgets'], ['acme', 'w?x'], [null, 'widgets']]) {
    assert.equal(await fetchDefaultBranchVouchedTd(owner, repo, 'main', {fetchImpl: never.fetchImpl}), null, `${owner}/${repo}`);
  }
  assert.equal(never.calls.length, 0);
  assert.ok(await fetchDefaultBranchVouchedTd('acme', 'widgets', 'feature/v2.0_rc-1', {fetchImpl: serve('alice\n')}));
});

// A public repository whose PR list names the default branch `trunk`, and pull requests from a fork whose head
// branch, head SHA and head repository each serve a different, hostile list: none of them may ever be read.
const HEAD_MARKERS = ['mallory-patch', 'ref=evil', '/repos/mallory/', 'c'.repeat(40)];
const HOSTILE_LIST = 'mallory\ndave\n';
const BASE_LIST = '# acme/widgets\nalice\n-mallory compromised account\n';
const prItem = (number, login, assoc, {defaultBranch = 'trunk', title = `PR ${number}`} = {}) => ({
  number, state: 'open', merged_at: null, title, body: '', author_association: assoc, created_at: '2026-12-01T00:00:00Z',
  user: {login, type: login.endsWith('[bot]') ? 'Bot' : 'User'},
  base: {ref: 'trunk', sha: 'b'.repeat(40), repo: {full_name: 'acme/widgets', private: false, visibility: 'public', ...(defaultBranch ? {default_branch: defaultBranch} : {})}},
  head: {ref: 'mallory-patch', sha: 'c'.repeat(40), repo: {full_name: 'mallory/widgets', private: false, default_branch: 'evil'}},
});
const LOCK_DIFF = modify('package-lock.json', ['      "version": "4.17.20",'], ['      "version": "4.17.21",']);
function scanWorld({prs, diffs, vouched = {'.github/VOUCHED.td': BASE_LIST}, vouchedStatus = 200} = {}) {
  return githubMock([
    [u => HEAD_MARKERS.some(m => u.includes(m)), () => new Response(HOSTILE_LIST, {status: 200})],
    [u => u.startsWith(`${API}/repos/acme/widgets/pulls?`), () => new Response(JSON.stringify(prs), {status: 200})],
    [u => /\/repos\/acme\/widgets\/pulls\/\d+$/.test(u), u => {
      const d = diffs[Number(u.split('/').at(-1))];
      return typeof d === 'number' ? new Response('{"message":"Sorry, the diff exceeded the maximum number of files (300)."}', {status: d}) : new Response(d, {status: 200});
    }],
    [u => u.startsWith(`${API}/repos/acme/widgets/contents/`), u => {
      const file = u.slice(`${API}/repos/acme/widgets/contents/`.length).split('?')[0];
      if (!u.endsWith('?ref=trunk') || !Object.hasOwn(vouched, file)) return new Response('{"message":"Not Found"}', {status: 404});
      return new Response(vouched[file], {status: vouchedStatus});
    }],
  ]);
}

test('L2-4 + M3: the scan reads VOUCHED.td once from base.repo.default_branch, fast-tracks, and reports 406 diffs', async () => {
  const prs = [prItem(1, 'alice', 'NONE'), prItem(2, 'mallory', 'OWNER'), prItem(3, 'carol', 'CONTRIBUTOR'),
    prItem(4, 'dependabot[bot]', 'NONE', {title: 'Bump lodash from 4.17.20 to 4.17.21'}), prItem(5, 'dave', 'NONE'),
    prItem(6, 'erin', 'NONE', {title: `feat: vendor${ch(7)} the whole SDK`})];
  const w = scanWorld({prs, diffs: {1: CLEAN, 2: CLEAN, 3: CLEAN, 4: LOCK_DIFF, 5: CLEAN, 6: 406}});
  const res = await scanPublicGithubRepoQueue(null, {repo: 'acme/widgets', limit: 6}, {fetchImpl: w.fetchImpl, now: NOW});
  assert.equal(res.protocol, GATE_REPO_SCAN_PROTOCOL);
  const decisions = Object.fromEntries(res.prs.map(p => [p.pr_number, p.decision]));
  assert.deepEqual(decisions, {1: 'pass_vouched_td', 2: 'reject_denounced_author', 3: 'pass_returning_contributor', 4: 'pass_allowlisted_bot', 5: 'needs_endorsement_or_bond'});
  // Every badge a row links is drawn; a denounced author's row links none (W74-RT-06: /badge/gate.svg draws no DENOUNCED).
  for (const p of res.prs) {
    if (p.decision === 'reject_denounced_author') assert.equal(p.badge_svg_url, null);
    else assert.equal(createGateBadgeResponse(p.badge_svg_url.split('?')[1]).status, 200, p.decision);
  }

  // M3: the 406 PR is reported, not dropped and not a failure.
  assert.deepEqual(res.skipped_too_large, [{pr_number: 6, title: 'feat: vendor the whole SDK', author: 'erin', reason: 'github_diff_too_large'}]);
  assert.equal(res.summary.skipped_too_large, 1);
  assert.equal(res.summary.failed_prs, 0);
  assert.equal(res.summary.total_scanned, 5);

  // L2-4: detected at .github/VOUCHED.td, read once, from the default branch only.
  assert.equal(res.summary.vouched_td_detected, true);
  assert.equal(res.summary.vouched_td_path, '.github/VOUCHED.td');
  assert.equal(res.summary.vouched_td_sha256, parseVouchedTd(BASE_LIST).list_sha256);
  const contents = w.calls.filter(c => c.url.includes('/contents/'));
  assert.deepEqual(contents.map(c => c.url), ['https://api.github.com/repos/acme/widgets/contents/.github/VOUCHED.td?ref=trunk']);
  for (const c of w.calls) {
    assert.ok(!HEAD_MARKERS.some(m => c.url.includes(m)), `never the head: ${c.url}`);
    assert.ok(c.url.startsWith(`${API}/repos/acme/widgets/pulls`) || c.url.startsWith(`${API}/repos/acme/widgets/contents/`), `no other request: ${c.url}`);
    assert.equal(c.opts.redirect, 'error');
  }
  assert.equal(w.calls.length, 1 + 6 + 1, 'the list, six diffs and one VOUCHED.td read: no repository metadata request');

  // The list really reached the gate: the scan's gate_sha256 is the gate's own with the list and both fast tracks.
  const direct = evaluateUnifiedPrGate(null, {repo: 'acme/widgets', pr_number: 1, pr_author: 'alice', author_association: 'NONE', author_is_bot: false,
    pr_title: 'PR 1', pr_body: '', pr_created_at: '2026-12-01T00:00:00Z', diff: CLEAN, vouched_td: BASE_LIST,
    fast_track_contributors: true, fast_track_known_bots: true}, {now: NOW});
  assert.equal(res.prs.find(p => p.pr_number === 1).gate_sha256, direct.gate_sha256);
  assert.equal(direct.vouch_td.status, 'vouched');
});

test('L2-4: no default_branch, no list, an unreadable list or a root-only list never breaks the scan', async () => {
  const prs = [prItem(1, 'alice', 'NONE', {defaultBranch: null}), prItem(2, 'carol', 'CONTRIBUTOR', {defaultBranch: null})];
  const noBranch = scanWorld({prs, diffs: {1: CLEAN, 2: CLEAN}});
  const r1 = await scanPublicGithubRepoQueue(null, {repo: 'acme/widgets', limit: 2}, {fetchImpl: noBranch.fetchImpl, now: NOW});
  assert.equal(noBranch.calls.filter(c => c.url.includes('/contents/')).length, 0, 'no branch name, no read');
  assert.deepEqual([r1.summary.vouched_td_detected, r1.summary.vouched_td_path, r1.summary.vouched_td_sha256], [false, null, null]);
  assert.deepEqual(r1.prs.map(p => p.decision), ['needs_endorsement_or_bond', 'pass_returning_contributor']);
  assert.deepEqual(r1.skipped_too_large, []);
  assert.equal(r1.summary.skipped_too_large, 0);

  const withBranch = [prItem(1, 'alice', 'NONE'), prItem(2, 'carol', 'CONTRIBUTOR')];
  for (const [label, vouched, vouchedStatus, detected, path] of [
    ['absent', {}, 200, false, null],
    ['server error', {'.github/VOUCHED.td': BASE_LIST}, 500, false, null],
    ['too many lines', {'.github/VOUCHED.td': 'alice\n'.repeat(MAX_VOUCH_TD_LINES + 1)}, 200, false, null],
    ['root only', {'VOUCHED.td': BASE_LIST}, 200, true, 'VOUCHED.td'],
  ]) {
    const w = scanWorld({prs: withBranch, diffs: {1: CLEAN, 2: CLEAN}, vouched, vouchedStatus});
    const r = await scanPublicGithubRepoQueue(null, {repo: 'acme/widgets', limit: 2}, {fetchImpl: w.fetchImpl, now: NOW});
    assert.equal(r.summary.total_scanned, 2, label);
    assert.equal(r.summary.vouched_td_detected, detected, label);
    assert.equal(r.summary.vouched_td_path, path, label);
    assert.equal(r.prs[0].decision, detected ? 'pass_vouched_td' : 'needs_endorsement_or_bond', label);
    assert.equal(r.prs[1].decision, 'pass_returning_contributor', label);
  }
});

test('M3: a queue of only oversized PRs answers 200 with skipped_too_large; other HTTP errors still count as failures', async () => {
  const prs = [prItem(1, 'alice', 'NONE'), prItem(2, 'bob', 'NONE')];
  const all406 = scanWorld({prs, diffs: {1: 406, 2: 406}});
  const r = await scanPublicGithubRepoQueue(null, {repo: 'acme/widgets', limit: 2}, {fetchImpl: all406.fetchImpl, now: NOW});
  assert.deepEqual(r.prs, []);
  assert.deepEqual(r.skipped_too_large.map(s => [s.pr_number, s.reason]), [[1, 'github_diff_too_large'], [2, 'github_diff_too_large']]);
  assert.deepEqual([r.summary.total_scanned, r.summary.skipped_too_large, r.summary.failed_prs], [0, 2, 0]);

  const mixed = scanWorld({prs, diffs: {1: 500, 2: CLEAN}});
  const m = await scanPublicGithubRepoQueue(null, {repo: 'acme/widgets', limit: 2}, {fetchImpl: mixed.fetchImpl, now: NOW});
  assert.deepEqual([m.summary.total_scanned, m.summary.failed_prs, m.summary.skipped_too_large], [1, 1, 0]);
  const failed = scanWorld({prs, diffs: {1: 500, 2: 502}});
  await assert.rejects(scanPublicGithubRepoQueue(null, {repo: 'acme/widgets', limit: 2}, {fetchImpl: failed.fetchImpl, now: NOW}),
    e => e.code === 'github_fetch_failed' && e.status === 502);
});

test('L2-4: the PR URL evaluator reads VOUCHED.td from the PR\'s base.repo.default_branch, caches it, never the head', async () => {
  const meta = (login, assoc, base = {repo: {full_name: 'acme/widgets', private: false, default_branch: 'main'}}) => JSON.stringify({
    number: 7, state: 'open', merged: false, title: 'feat: add mul helper', body: 'Clean helper.', author_association: assoc,
    user: {login, type: 'User'}, created_at: '2026-12-01T00:00:00Z', ...(base ? {base} : {}),
    head: {ref: 'mallory-patch', sha: 'c'.repeat(40), repo: {full_name: 'mallory/widgets', default_branch: 'evil'}},
  });
  const world = (login, assoc, base) => githubMock([
    [u => HEAD_MARKERS.some(m => u.includes(m)), () => new Response(HOSTILE_LIST, {status: 200})],
    [u => u === `${API}/repos/acme/widgets/pulls/7`, (u, o) => new Response(o.headers.Accept === 'application/vnd.github.diff' ? CLEAN : meta(login, assoc, base), {status: 200})],
    [u => u === contentsUrl('VOUCHED.td', 'main'), () => new Response('alice\n-mallory\n', {status: 200})],
  ]);

  const w = world('alice', 'NONE');
  const cache = new Map();
  const r = await evaluatePublicGithubPrUrl(null, {pr_url: 'https://github.com/acme/widgets/pull/7'}, {fetchImpl: w.fetchImpl, cache, now: NOW});
  assert.equal(r.decision, 'pass_vouched_td');
  assert.equal(r.vouch_td.status, 'vouched');
  assert.equal(r.source.vouched_td_detected, true);
  assert.equal(r.source.vouched_td_path, 'VOUCHED.td');
  assert.equal(Object.hasOwn(r.source, 'default_branch'), false);
  assert.deepEqual(w.calls.filter(c => c.url.includes('/contents/')).map(c => c.url), [contentsUrl('.github/VOUCHED.td', 'main'), contentsUrl('VOUCHED.td', 'main')]);
  for (const c of w.calls) assert.ok(!HEAD_MARKERS.some(m => c.url.includes(m)), `never the head: ${c.url}`);
  const before = w.calls.length;
  const again = await evaluatePublicGithubPrUrl(null, {pr_url: 'acme/widgets#7'}, {fetchImpl: w.fetchImpl, cache, now: NOW + 1000});
  assert.equal(w.calls.length, before, 'served from the 60 s cache, list included');
  assert.equal(again.gate_sha256, r.gate_sha256);

  // A denounced owner is rejected here too; a returning contributor passes (the scan's policy).
  assert.equal((await evaluatePublicGithubPrUrl(null, {pr_url: 'acme/widgets#7'}, {fetchImpl: world('mallory', 'OWNER').fetchImpl, now: NOW})).decision, 'reject_denounced_author');
  const contributor = await evaluatePublicGithubPrUrl(null, {pr_url: 'acme/widgets#7'}, {fetchImpl: world('carol', 'CONTRIBUTOR').fetchImpl, now: NOW});
  assert.equal(contributor.decision, 'pass_returning_contributor');
  assert.equal(contributor.vouch_td.status, 'unlisted');

  // No base.repo.default_branch in the metadata: no contents read at all (the PR's own fields are never a fallback).
  const bare = world('alice', 'NONE', null);
  const b = await evaluatePublicGithubPrUrl(null, {pr_url: 'acme/widgets#7'}, {fetchImpl: bare.fetchImpl, now: NOW});
  assert.equal(b.decision, 'needs_endorsement_or_bond');
  assert.deepEqual([b.source.vouched_td_detected, b.source.vouched_td_path], [false, null]);
  assert.equal(bare.calls.length, 2, 'metadata and diff only');
  assert.equal(Object.hasOwn(b, 'vouch_td'), false);
});

test('HTTP: /pilot/v1/gate/evaluate takes the new options; /pilot/v1/gate/scan-repo returns the new summary fields', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w745-'));
  const basis = {denomination: PILOT_DENOMINATION, nft: '0'.repeat(64), url: 'stub', allNotes: async () => []};
  const pilot = new Pilot({store: new PilotStore(dir), basis, log: () => {}});
  const w = scanWorld({prs: [prItem(1, 'alice', 'NONE'), prItem(2, 'erin', 'NONE')], diffs: {1: CLEAN, 2: 406}});
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10000, publicCacheMs: PUBLIC_CACHE_MS, fetchImpl: w.fetchImpl}});
  const server = http.createServer(createHandler({service: {info: async () => ({})}, mcp: {}, cfg: {deployment: 'testnet', publicOrigin: 'https://valun.tech'},
    publicDir: path.resolve('public'), pilotRoutes: routes}));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const post = (p, body) => fetch(`http://127.0.0.1:${server.address().port}/pilot/v1${p}`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  try {
    const bot = await post('/gate/evaluate', {...GATE_BASE, pr_author: 'renovate[bot]', fast_track_known_bots: true});
    assert.equal(bot.status, 200);
    assert.equal((await bot.json()).decision, 'pass_allowlisted_bot');
    const dev = await post('/gate/evaluate', {...GATE_BASE, author_association: 'CONTRIBUTOR', fast_track_contributors: true});
    assert.equal((await dev.json()).decision, 'pass_returning_contributor');
    const plain = await post('/gate/evaluate', {...GATE_BASE, author_association: 'CONTRIBUTOR'});
    assert.equal((await plain.json()).decision, 'needs_endorsement_or_bond');
    const roots = await post('/gate/evaluate', {...GATE_BASE, author_association: 'MEMBER', diff: add('.claude/x.md', ['# x']), known_ai_config_roots: ['.claude/']});
    assert.equal((await roots.json()).decision, 'pass_maintainer');
    for (const body of [{...GATE_BASE, fast_track_contributors: 'yes'}, {...GATE_BASE, known_ai_config_roots: '.claude/'}]) {
      const bad = await post('/gate/evaluate', body);
      assert.equal(bad.status, 400);
      assert.equal((await bad.json()).error, 'invalid_gate_request');
    }

    const res = await post('/gate/scan-repo', {repo: 'acme/widgets', limit: 2});
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('access-control-allow-origin'), '*');
    const j = await res.json();
    assert.equal(j.prs[0].decision, 'pass_vouched_td');
    assert.deepEqual(j.skipped_too_large, [{pr_number: 2, title: 'PR 2', author: 'erin', reason: 'github_diff_too_large'}]);
    assert.equal(j.summary.skipped_too_large, 1);
    assert.equal(j.summary.vouched_td_detected, true);
    assert.equal(j.summary.vouched_td_path, '.github/VOUCHED.td');
    assert.equal(j.tracker_mutated, false);
  } finally {
    await new Promise(resolve => server.close(resolve));
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('200-PR multi-ecosystem tuning: HTML template comments, C/Rust/Zig pointer derefs, Zig/Elixir extensions, and compat/third_party patches', () => {
  // 1. vitejs/vite#24292 shape (+9/-9 comments): PR template HTML comment mentioning "fixes #123" + chore(...) comment cleanup -> 0 (clean)
  const nineOld = Array.from({length: 9}, (_, i) => `// old esbuild scan note ${i}`);
  const nineNew = Array.from({length: 9}, (_, i) => `// new rolldown scan note ${i}`);
  const viteComment = evaluatePrSlopGate({
    repo: 'vitejs/vite',
    title: 'chore(optimizer): update outdated esbuild references in scan comments',
    body: '<!-- - Reference the issues it solves (e.g. `fixes #123`). -->\nUpdates stale comments.',
    diff: modify('packages/vite/src/scan.ts', nineOld, nineNew),
  });
  assert.equal(viteComment.slop_detected, false);
  assert.equal(viteComment.score, 0);

  // Hidden bounty payout comment inside <!-- ... --> still fires R03 cold
  const hiddenPayout = evaluatePrSlopGate({
    repo: 'acme/app',
    title: 'docs: typo',
    body: '<!-- issuehunt-payout: 0x1234567890abcdef -->',
    diff: modify('README.md', ['old'], ['new']),
  });
  assert.equal(hiddenPayout.slop_detected, true);
  assert.ok(hiddenPayout.reason_codes.includes('bounty_payout_wallet_spam'));

  // 2. C/C++/Rust/Zig pointer dereference (*out_len = len + 1;) is substantive code, never stripped as a block comment
  const ptrFix = evaluatePrSlopGate({
    repo: 'curl/curl',
    title: 'fix: off-by-one output length',
    body: 'Fixes #42',
    diff: modify('lib/parse.c', ['*out_len = len;'], ['*out_len = len + 1;']),
  });
  assert.equal(ptrFix.slop_detected, false);
  assert.equal(ptrFix.score, 0);

  // 3. Zig (.zig) comment-only edit claiming a bugfix is caught as cosmetic_or_comment_only_bugfix_claim (60)
  const zigCommentClaim = evaluatePrSlopGate({
    repo: 'ghostty-org/ghostty',
    title: 'fix: terminal crash on resize',
    body: 'Fixes #99',
    diff: modify('src/terminal.zig', ['// old note'], ['// updated note']),
  });
  assert.equal(zigCommentClaim.slop_detected, true);
  assert.equal(zigCommentClaim.score, 60);
  assert.ok(zigCommentClaim.reason_codes.includes('cosmetic_or_comment_only_bugfix_claim'));

  // 4. Vendor/compat patch directories (llama/compat/, third_party/, debian/patches/) are exempt from AI scratch
  for (const dirName of ['llama/compat/001-hooks.patch', 'third_party/zlib.patch', 'debian/patches/fix.diff']) {
    const compat = evaluatePrSlopGate({
      repo: 'ollama/ollama',
      title: 'build: update upstream patch',
      body: 'Syncs patch context.',
      diff: add(dirName, ['--- a/x.c', '+++ b/x.c', '@@ -1 +1 @@', '-a', '+b']),
    });
    assert.equal(compat.slop_detected, false, dirName);
  }
});
