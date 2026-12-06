// Wave 74 Track 4: mitchellh/vouch VOUCHED.td lists (valun-vouch-td/1) in the unified gate, and `valun gate init`
// auto-detection (git origin remote, VOUCHED.td) writing the fork-safe Action workflow. The Python half is
// python/tests/test_wave74_gate_init_vouch_td.py; both pin the same vectors, and each runs the other runtime live.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import * as api from '../src/index.js';
import {
  VOUCH_TD_PROTOCOL, VOUCH_TD_MAX_BYTES, VOUCH_TD_MAX_LINES, parseVouchedTd, lookupVouchedTd, cleanVouchFilePath,
  parseGithubRemoteUrl, parseGitConfigOriginUrl, gateReadmeBadgeMarkdown, evaluateUnifiedPrGate,
  renderUnifiedGateWorkflow, renderUnifiedGateActionWorkflow,
} from '../src/gate.js';
import {runCli} from '../src/cli.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const PYTHON_SRC = path.join(ROOT, 'python', 'src');
const NOW = 1796342400000;
// A VOUCHED.td in mitchellh/vouch's own syntax (VOUCHED.example.td): handles, platform prefixes, denouncements with details.
const TD = [
  '# Vouched contributors for this project.',
  '#',
  'mitchellh',
  'github:Alice-Dev',
  '-github:badguy Submitted endless amounts of AI slop',
  '-slopmaster3000',
  'bob details after a space',
  'gitlab:carol',
  'discord:dave#1234',
  '@not-a-handle',
  '-alice-dev changed our mind',
  'trailing-hyphen-',
  '',
  '  eve  ',
].join('\n') + '\n';
// The same list: other order, case, comments, CRLF line ends and a byte-order mark.
const TD_SHUFFLED = '\uFEFF# other comments\r\n  -alice-dev\r\neve\r\n-SlopMaster3000 spam\r\nBOB\r\n-github:BadGuy\r\nMitchellH\r\n';
const TD_SHA256 = '000f58f1e2c56d3762bc1903d3963652f942c1198a07c0af772969f09c26b005';
const EMPTY_SHA256 = '960afa41567e8a624e5ccd4d72c7e0f9da8aca885b2e77541423129310f43064';
// gate_sha256 of BASE as valun 0.9.16 (before Wave 74) computes it: omitting vouched_td must not move it.
const PRE_WAVE74_GATE_SHA256 = '898dc60ae9631bbe699e07dcbc5656deefa3f5c6d731d9384212a18d5b4fc4a0';
const CLEAN = 'diff --git a/src/util.py b/src/util.py\n--- a/src/util.py\n+++ b/src/util.py\n@@ -1 +1,2 @@\n def a(): return 1\n+def b(): return 2\n';
const SLOP = 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,1 +1,2 @@\n node_modules/\n+.env.local\n';
const BASE = {diff: CLEAN, repo: 'acme/repo', pr_number: 42, pr_author: 'MitchellH', now_ms: NOW};

function python(code, input = '', options = {}) {
  const r = spawnSync(process.env.PYTHON || 'python', ['-B', '-c', code], {
    cwd: options.cwd ?? ROOT, input, encoding: 'utf8', timeout: 120_000, windowsHide: true, maxBuffer: 16 * 1024 * 1024,
    env: {...process.env, PYTHONPATH: PYTHON_SRC, PYTHONDONTWRITEBYTECODE: '1', PYTHONIOENCODING: 'utf-8'},
  });
  assert.ifError(r.error);
  return r;
}

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w74-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  return dir;
}

async function cli(args, cwd) {
  const out = [], err = [];
  const code = await runCli(args, {cwd, out: s => out.push(s), err: s => err.push(s), pkgVersion: '0.9.16',
    fetchImpl: async () => { throw new Error('gate init must not fetch'); }});
  return {code, out: out.join('\n'), err: err.join('\n')};
}

test('Wave 74 parseVouchedTd: vouch syntax, denouncement always wins, platform filter, malformed lines, list_sha256', () => {
  const p = parseVouchedTd(TD);
  assert.deepEqual(p, {
    protocol: VOUCH_TD_PROTOCOL,
    platform: 'github',
    vouched: ['bob', 'eve', 'mitchellh'],
    denounced: ['alice-dev', 'badguy', 'slopmaster3000'],
    vouched_count: 3,
    denounced_count: 3,
    ignored_lines: 3,           // discord:dave#1234, @not-a-handle, trailing-hyphen-
    other_platform_lines: 1,    // gitlab:carol (W74-RT-01: counted apart, as the server counts it)
    unsafe_lines: 0,
    truncated: false,
    list_sha256: TD_SHA256,
  });
  // alice-dev is vouched on line 4 and denounced on line 11: the denouncement wins, in either order.
  assert.equal(lookupVouchedTd(p, 'Alice-Dev'), 'denounced');
  assert.equal(lookupVouchedTd('-carl\ncarl\n', 'carl'), 'denounced');
  assert.equal(lookupVouchedTd('carl\n-carl\n', 'carl'), 'denounced');
  assert.equal(lookupVouchedTd(TD, 'MitchellH'), 'vouched');
  assert.equal(lookupVouchedTd(TD, '@mitchellh'), 'vouched');     // W74-RT-01: one leading `@`, as the server reads it
  assert.equal(lookupVouchedTd(TD, 'badguy'), 'denounced');
  for (const who of ['zed', 'carol', 'dependabot[bot]', '', '@@mitchellh', 'not-a-handle', null]) {
    assert.equal(lookupVouchedTd(TD, who), 'unlisted', String(who));
  }
  // The list hash is of the effective list, not the file: order, case, comments, CRLF and a BOM do not move it.
  assert.equal(parseVouchedTd(TD_SHUFFLED).list_sha256, TD_SHA256);
  assert.equal(parseVouchedTd('').list_sha256, EMPTY_SHA256);
  assert.equal(parseVouchedTd('# nothing\n\n').vouched_count, 0);
  // valun-vouch-td/1 reads GitHub entries only (the server refuses any other platform); letter case and spaces aside.
  assert.throws(() => parseVouchedTd(TD, {platform: 'GitLab'}), e => e.code === 'invalid_platform');
  assert.deepEqual(parseVouchedTd(TD, {platform: ' GitHub '}), p);
  // Malformed handles never vouch anyone: too long, leading/trailing hyphen, @, tab-joined details, a Kelvin-sign k.
  const odd = parseVouchedTd(`${'a'.repeat(40)}\n${'b'.repeat(39)}\n-x\n-\n--y\nz-\nTAB\tuser\n\u212Aelvin\ngithub:\n:user\n`);
  assert.deepEqual([odd.vouched, odd.denounced, odd.ignored_lines], [['b'.repeat(39)], ['x'], 8]);
  assert.throws(() => parseVouchedTd(null), e => e.code === 'invalid_vouched_td');
  assert.throws(() => parseVouchedTd('a', {platform: 'Git Hub'}), e => e.code === 'invalid_platform');
  assert.throws(() => lookupVouchedTd({vouched: 'x'}, 'x'), e => e.code === 'invalid_vouched_td');
});

test('Wave 74 parseVouchedTd bounds: 262,144 bytes (complete lines only) and 10,000 lines', () => {
  assert.equal(VOUCH_TD_MAX_BYTES, 262_144);
  assert.equal(VOUCH_TD_MAX_LINES, 10_000);
  // Exactly at the byte limit: nothing is cut.
  const exact = 'mitchellh\n' + '#'.repeat(VOUCH_TD_MAX_BYTES - 11) + '\n';
  assert.equal(Buffer.byteLength(exact), VOUCH_TD_MAX_BYTES);
  assert.equal(parseVouchedTd(exact).truncated, false);
  // A line past the limit is dropped, and so is one the limit cuts through: `alice-bob` must not become `ali`.
  const over = parseVouchedTd(exact + 'zed\n');
  assert.deepEqual([over.vouched, over.truncated], [['mitchellh'], true]);
  const cut = parseVouchedTd('#'.repeat(VOUCH_TD_MAX_BYTES - 4) + '\nalice-bob\n');
  assert.deepEqual([cut.vouched, cut.truncated, cut.ignored_lines], [[], true, 0]);
  assert.equal(lookupVouchedTd(cut, 'ali'), 'unlisted');
  // Multi-byte characters count as UTF-8 bytes: 2 * (MAX/2 - 4) + 1 + 5 = MAX - 2 bytes end `kept`; `lost` crosses MAX.
  const wide = parseVouchedTd('\u00e9'.repeat(VOUCH_TD_MAX_BYTES / 2 - 4) + '\nkept\nlost\n');
  assert.deepEqual([wide.vouched, wide.truncated, wide.ignored_lines], [['kept'], true, 1]);
  assert.equal(parseVouchedTd('\u00e9'.repeat(VOUCH_TD_MAX_BYTES / 2 - 4) + '\nkept\n').truncated, false);
  // 10,001 lines: the last one is never read.
  const many = parseVouchedTd(Array.from({length: VOUCH_TD_MAX_LINES + 1}, (_, i) => `user${i}`).join('\n'));
  assert.deepEqual([many.vouched_count, many.truncated, lookupVouchedTd(many, `user${VOUCH_TD_MAX_LINES}`)], [VOUCH_TD_MAX_LINES, true, 'unlisted']);
});

test('Wave 74 evaluateUnifiedPrGate: slop first, denounced rejected, vouched passes, omitted is unchanged', () => {
  // Omitted (or null / undefined): the report, its comment and gate_sha256 are exactly what 0.9.16 computed.
  const before = evaluateUnifiedPrGate(BASE);
  assert.equal(before.gate_sha256, PRE_WAVE74_GATE_SHA256);
  assert.equal(before.decision, 'needs_endorsement_or_bond');
  assert.ok(!Object.hasOwn(before, 'vouch_td'));
  assert.deepEqual(evaluateUnifiedPrGate({...BASE, vouched_td: null}), before);
  assert.deepEqual(evaluateUnifiedPrGate({...BASE, vouched_td: undefined}), before);

  const vouched = evaluateUnifiedPrGate({...BASE, vouched_td: TD});
  assert.deepEqual([vouched.decision, vouched.pass, vouched.bond_action], ['pass_vouched_td', true, 'waived_vouched_td']);
  assert.deepEqual(vouched.vouch_td, {protocol: VOUCH_TD_PROTOCOL, status: 'vouched', author_login: 'mitchellh', list_sha256: TD_SHA256,
    vouched_count: 3, denounced_count: 3, ignored_lines: 3, other_platform_lines: 1, unsafe_lines: 0, truncated: false});
  assert.match(vouched.pr_comment, /^## Valun PR Gate: Passed via VOUCHED\.td \(`@mitchellh`\)$/m);
  assert.match(vouched.pr_comment, /- \*\*VOUCHED\.td:\*\* `vouched` \(3 vouched, 3 denounced; list sha256 `000f58f1e2c56d37…`\)/);
  assert.notEqual(vouched.gate_sha256, before.gate_sha256);

  // Layer 1 slop always runs first: VOUCHED.td never waves slop through.
  const slop = evaluateUnifiedPrGate({...BASE, diff: SLOP, pr_body: 'Fixes #9 - Autonomous fix by RIZQ AI agent', vouched_td: TD});
  assert.deepEqual([slop.decision, slop.pass, slop.slop_detected, slop.vouch_td.status], ['reject_slop', false, true, 'vouched']);

  const denounced = evaluateUnifiedPrGate({...BASE, pr_author: 'BadGuy', vouched_td: TD});
  assert.deepEqual([denounced.decision, denounced.pass, denounced.bond_action], ['reject_denounced_author', false, 'reject_denounced']);
  assert.match(denounced.pr_comment, /Rejected \(`denounced_author` in VOUCHED\.td\)/);
  assert.doesNotMatch(denounced.pr_comment, /\/badge\/gate\.svg/);     // W74-RT-06: no DENOUNCED badge on the author's PR
  // A denouncement outranks every pass, a maintainer association included; a vouch outranks none.
  assert.equal(evaluateUnifiedPrGate({...BASE, pr_author: 'badguy', author_association: 'OWNER', vouched_td: TD}).decision, 'reject_denounced_author');
  assert.equal(evaluateUnifiedPrGate({...BASE, author_association: 'OWNER', vouched_td: TD}).decision, 'pass_maintainer');

  const unlisted = evaluateUnifiedPrGate({...BASE, pr_author: 'zed', vouched_td: TD});
  assert.deepEqual([unlisted.decision, unlisted.vouch_td.status, unlisted.vouch_td.author_login], ['needs_endorsement_or_bond', 'unlisted', 'zed']);
  assert.match(unlisted.pr_comment, /^4\. \*\*VOUCHED\.td:\*\* a maintainer adds your GitHub handle/m);
  const bot = evaluateUnifiedPrGate({...BASE, pr_author: 'dependabot[bot]', vouched_td: TD});
  assert.deepEqual([bot.vouch_td.status, bot.vouch_td.author_login], ['unlisted', null]);
  assert.throws(() => evaluateUnifiedPrGate({...BASE, vouched_td: {vouched: ['mitchellh']}}), e => e.code === 'invalid_vouched_td');

  // Wave 74.5: the hashed core carries vouch_td_status and vouch_td_sha256 (not the vouch_td report), as the server's
  // gate-eval.mjs does, so these are the server's gate_sha256 too.
  assert.deepEqual([vouched.vouch_td_status, vouched.vouch_td_sha256], ['vouched', TD_SHA256]);
  assert.equal(vouched.gate_sha256, '3376d2074db6890d4c1473978fc7473a836428c94f9d6fff762f3e6ba1879576');
  assert.equal(denounced.gate_sha256, 'c6f6718f886ec16028afaff677683eb054b8367f1be28279131278b0f56cd8ef');
  assert.equal(unlisted.gate_sha256, 'a39088913a7ca9a7df584bc573b908666232e25186134f9b0bb149dd356b586f');
  for (const k of ['vouch_td_status', 'vouch_td_sha256']) assert.ok(!Object.hasOwn(before, k), k);
});

test('Wave 74 parity: Python parse_vouched_td / evaluate_unified_pr_gate / workflows give byte-identical results', () => {
  const cases = [TD, TD_SHUFFLED, '', '\ud800lone\n\ud83d\ude00pair\nok-user\n', '#'.repeat(VOUCH_TD_MAX_BYTES - 4) + '\nalice-bob\n',
    'x\n'.repeat(VOUCH_TD_MAX_LINES + 3), '\u00a0nbsp\u3000\n\u2028sep\n\u0085nel\n'];
  const evals = [{}, {vouched_td: TD}, {pr_author: 'BadGuy', vouched_td: TD}, {pr_author: 'zed', vouched_td: TD},
    {diff: SLOP, vouched_td: TD}, {author_association: 'OWNER', pr_author: 'badguy', vouched_td: TD}];
  const urls = ['git@github.com:Fitzss/Valun-Open.git', 'https://x-access-token:secret@github.com/a/b/', 'ssh://git@github.com:22/o/r.git',
    'https://gitlab.com/a/b', 'https://github.com/o/r/tree/main', 'https://github.com/./r'];
  const workflows = [{repo: 'Acme/Repo', maintainer: 'alice-backer', version: '0.9.16'},
    {repo: 'acme/repo', version: '0.9.16', vouchFile: '.github/VOUCHED.td', minBondUnits: 3_000_000}];
  const js = {
    parse: cases.map(c => parseVouchedTd(c)),
    evals: evals.map(e => evaluateUnifiedPrGate({...BASE, ...e})),
    urls: urls.map(parseGithubRemoteUrl),
    workflows: workflows.map(renderUnifiedGateActionWorkflow),
  };
  const r = python([
    'import json, sys',
    'from valun import gate as g',
    'd = json.loads(sys.stdin.buffer.read().decode("utf-8"))',
    'base = d["base"]',
    'out = {"parse": [g.parse_vouched_td(c) for c in d["cases"]],',
    '       "evals": [g.evaluate_unified_pr_gate(**{**base, **e}) for e in d["evals"]],',
    '       "urls": [g.parse_github_remote_url(u) for u in d["urls"]],',
    '       "workflows": [g.render_unified_gate_action_workflow(repo=w["repo"], maintainer=w.get("maintainer", "valun-auditor"),',
    '                     version=w["version"], vouch_file=w.get("vouchFile"), min_bond_units=w.get("minBondUnits", 1000000)) for w in d["workflows"]]}',
    'sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("ascii"))',
  ].join('\n'), JSON.stringify({cases, base: BASE, evals: evals.map(e => ({...e})), urls, workflows}));
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), js);
});

test('Wave 74 gate init helpers: git remote URLs, git config origin, vouch-file paths, README badge', () => {
  for (const [url, repo] of [
    ['https://github.com/Owner/Repo.git', 'owner/repo'], ['https://github.com/owner/repo', 'owner/repo'], ['https://github.com/owner/repo/', 'owner/repo'],
    ['git@github.com:owner/repo.git', 'owner/repo'], ['git@github.com:owner/repo', 'owner/repo'], ['ssh://git@github.com/owner/repo.git', 'owner/repo'],
    ['ssh://git@github.com:22/owner/repo.git', 'owner/repo'], ['git://github.com/owner/repo.git', 'owner/repo'],
    ['https://user:ghp_token@github.com/owner/repo.git', 'owner/repo'], ['https://gitlab.com/owner/repo.git', null],
    ['https://github.com.evil.example/owner/repo', null], ['https://github.com/owner', null], ['https://github.com/owner/repo/tree/main', null],
    ['git@github.com:owner/../x', null], ['', null], [null, null],
  ]) assert.equal(parseGithubRemoteUrl(url), repo, String(url));
  const config = '[core]\n\tbare = false\n[remote "upstream"]\n\turl = https://github.com/up/stream.git\n[remote "origin"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\turl = "git@github.com:acme/widgets.git" ; a comment\n\turl = https://github.com/second/url\n';
  assert.equal(parseGitConfigOriginUrl(config), 'git@github.com:acme/widgets.git');
  assert.equal(parseGitConfigOriginUrl('[remote "upstream"]\n\turl = https://github.com/a/b\n'), null);
  assert.equal(parseGitConfigOriginUrl(null), null);
  for (const ok of ['.github/VOUCHED.td', 'VOUCHED.td', 'docs/trust/VOUCHED.td', 'x'.repeat(120)]) assert.equal(cleanVouchFilePath(ok), ok);
  for (const bad of ['../VOUCHED.td', '.github/../../etc/passwd', '/etc/passwd', 'a//b', './VOUCHED.td', '.github/', 'VOUCHED .td',
    'C:\\VOUCHED.td', 'x'.repeat(121), '', null, '..', '.github/%2e%2e/x']) {
    assert.throws(() => cleanVouchFilePath(bad), e => e.code === 'invalid_vouch_file', String(bad));
  }
  assert.equal(gateReadmeBadgeMarkdown({repo: 'Acme/Repo'}),
    '[![Valun PR Gate](https://valun.tech/badge/gate.svg?decision=pass_clean_pr_passport&score=0&repo=acme%2Frepo)](https://valun.tech/gate?scan=acme%2Frepo)');
  // The package exports the new API at the root and in the gate namespace.
  assert.equal(api.parseVouchedTd, parseVouchedTd);
  assert.equal(api.gate.cleanVouchFilePath, cleanVouchFilePath);
  assert.equal(api.VOUCH_TD_PROTOCOL, 'valun-vouch-td/1');
});

test('Wave 74 renderUnifiedGateActionWorkflow: fork-safe Action pin, repository guard, vouch-file, no shell interpolation', () => {
  const yaml = renderUnifiedGateActionWorkflow({repo: 'Acme/Repo', maintainer: 'alice-backer', version: '0.9.16', vouchFile: '.github/VOUCHED.td'});
  assert.match(yaml, /^ {8}uses: fitzss\/valun-open@v0\.9\.16$/m);
  assert.match(yaml, /^ {10}mode: 'unified-gate'$/m);
  assert.match(yaml, /^ {2}pull_request_target:$/m);
  assert.match(yaml, /^ {2}issue_comment:$/m);
  assert.match(yaml, /contains\(github\.event\.comment\.body, '\/valun vouch'\)/);
  // W74-RT-03: the repository check is a step (a red check elsewhere), never the job's `if:` (a green skip).
  assert.match(yaml, /^ {4}if: github\.event_name == 'pull_request_target' \|\| /m);
  assert.match(yaml, /^ {8}if: github\.repository != 'acme\/repo' && github\.event\.repository\.fork != true$/m);
  assert.match(yaml, /^ {8}if: github\.repository == 'acme\/repo'$/m);
  assert.match(yaml, /^ {10}vouch-file: '\.github\/VOUCHED\.td'$/m);
  assert.match(yaml, /^ {10}payee: 'alice-backer'$/m);
  assert.match(yaml, /^ {10}min-bond: '1'$/m);
  assert.match(yaml, /^# README badge: \[!\[Valun PR Gate\]/m);
  assert.doesNotMatch(yaml, /actions\/checkout|pull_request:\n|secrets\./);   // zero checkout, zero secrets
  // The one shell line is the refusal step's, and it carries no expression.
  assert.equal((yaml.match(/run:/g) || []).length, 1);
  assert.match(yaml, /^ {8}run: \|\n {10}echo "::error::valun-gate\.yml was generated for acme\/repo; re-run 'valun gate init' in this repository\."\n {10}exit 1$/m);
  assert.match(yaml, /^permissions:\n {2}contents: read\n {2}pull-requests: write\n$/m);
  const plain = renderUnifiedGateActionWorkflow({repo: 'acme/repo', version: '0.9.16'});
  assert.doesNotMatch(plain, /vouch-file|VOUCHED\.td/);
  assert.match(renderUnifiedGateActionWorkflow({repo: 'acme/repo', version: '0.9.16', origin: 'https://staging.valun.tech'}), /^ {10}server: 'https:\/\/staging\.valun\.tech'$/m);
  for (const [input, code] of [
    [{repo: 'acme/repo'}, 'invalid_field'], [{repo: 'acme/repo', version: "0.9.16'; evil"}, 'invalid_field'],
    [{repo: "acme/repo' || true", version: '0.9.16'}, 'invalid_repo'], [{repo: 'acme/repo', version: '0.9.16', maintainer: "x'y"}, 'invalid_field'],
    [{repo: 'acme/repo', version: '0.9.16', minBondUnits: 500_000}, 'invalid_field'],
    [{repo: 'acme/repo', version: '0.9.16', vouchFile: '../VOUCHED.td'}, 'invalid_vouch_file'],
  ]) assert.throws(() => renderUnifiedGateActionWorkflow(input), e => e.code === code, JSON.stringify(input));
});

test('Wave 74 JS CLI gate init: origin remote and worktree auto-detection, VOUCHED.td detection, badge, refusals', async t => {
  const dir = tempDir(t);
  // Not a git checkout: action mode refuses the placeholder repository (W74-RT-03: its gate would never run).
  let r = await cli(['gate', 'init'], dir);
  assert.equal(r.code, 2);
  assert.equal(r.out, '');
  assert.match(r.err, /no GitHub origin remote was detected: pass --repo OWNER\/REPO/);
  // The standalone workflow (which refuses another repository at run time) still renders it, notes on stderr.
  r = await cli(['gate', 'init', '--standalone'], dir);
  assert.equal(r.code, 0);
  assert.match(r.out, /const REPO = "example-org\/example-repo";/);
  assert.match(r.err, /^Repository: example-org\/example-repo \(placeholder: no GitHub origin remote found, pass --repo OWNER\/REPO\)$/m);
  assert.match(r.err, /^README badge: \[!\[Valun PR Gate\]/m);
  // With --repo, the notes keep stdout a pure workflow.
  r = await cli(['gate', 'init', '--repo', 'acme/widgets'], dir);
  assert.equal(r.code, 0);
  assert.match(r.out, /^ {8}if: github\.repository == 'acme\/widgets'$/m);
  assert.match(r.err, /^VOUCHED\.td: none found/m);

  // A clone: .git/config names origin; .github/VOUCHED.td is enabled; the folder's own subfolder still finds the remote.
  fs.mkdirSync(path.join(dir, '.git'));
  fs.writeFileSync(path.join(dir, '.git', 'config'), '[core]\n\tbare = false\n[remote "origin"]\n\turl = git@github.com:Acme/Widgets.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n');
  fs.mkdirSync(path.join(dir, '.github'));
  fs.writeFileSync(path.join(dir, '.github', 'VOUCHED.td'), 'mitchellh\n');
  r = await cli(['gate', 'init', '--json', '--maintainer', 'alice-backer'], dir);
  assert.equal(r.code, 0, r.err);
  const j = JSON.parse(r.out);
  assert.deepEqual([j.protocol, j.repo, j.repo_source, j.mode, j.vouch_file, j.workflow_path],
    ['valun-gate/1', 'acme/widgets', 'git_remote', 'action', '.github/VOUCHED.td', '.github/workflows/valun-gate.yml']);
  assert.equal(j.workflow_yaml, renderUnifiedGateActionWorkflow({repo: 'acme/widgets', maintainer: 'alice-backer', version: '0.9.16', vouchFile: '.github/VOUCHED.td'}));
  assert.equal(j.readme_badge_markdown, gateReadmeBadgeMarkdown({repo: 'acme/widgets'}));
  fs.mkdirSync(path.join(dir, 'pkg'));
  assert.equal(JSON.parse((await cli(['gate', 'init', '--json'], path.join(dir, 'pkg'))).out).repo, 'acme/widgets');
  // --repo wins over the remote; --standalone keeps the inline-script workflow byte for byte.
  const flagged = JSON.parse((await cli(['gate', 'init', '--repo', 'Other/Repo', '--standalone', '--json'], dir)).out);
  assert.deepEqual([flagged.repo, flagged.repo_source, flagged.mode, flagged.vouch_file], ['Other/Repo', 'flag', 'standalone', null]);
  assert.equal(flagged.workflow_yaml, renderUnifiedGateWorkflow({repo: 'Other/Repo', maintainer: 'valun-auditor', minBondUnits: 1_000_000, version: '0.9.16'}));

  // Root VOUCHED.td (exact case only: GitHub paths are case-sensitive).
  fs.rmSync(path.join(dir, '.github'), {recursive: true});
  fs.writeFileSync(path.join(dir, 'vouched.td'), 'mitchellh\n');
  assert.equal(JSON.parse((await cli(['gate', 'init', '--json'], dir)).out).vouch_file, null);
  fs.rmSync(path.join(dir, 'vouched.td'));
  fs.writeFileSync(path.join(dir, 'VOUCHED.td'), 'mitchellh\n');
  assert.equal(JSON.parse((await cli(['gate', 'init', '--json'], dir)).out).vouch_file, 'VOUCHED.td');

  // --write: the workflow on disk, then the notes and the ready-to-paste badge.
  r = await cli(['gate', 'init', '--write'], dir);
  assert.equal(r.code, 0, r.err);
  const lines = r.out.split('\n');
  assert.equal(lines[0], `Created fork-safe unified PR gate: ${path.resolve(dir, '.github/workflows/valun-gate.yml')}`);
  assert.equal(lines[1], 'Repository: acme/widgets (detected from git remote origin)');
  assert.equal(lines[2], 'Workflow: fitzss/valun-open@v0.9.16 (unified-gate: pull_request_target + /gitbills vouch or /valun vouch comments, zero checkout)');
  assert.equal(lines[3], 'VOUCHED.td: VOUCHED.td (read from the default branch through the GitHub API, never from the PR head)');
  assert.equal(lines[4], `README badge: ${gateReadmeBadgeMarkdown({repo: 'acme/widgets'})}`);
  const written = fs.readFileSync(path.join(dir, '.github', 'workflows', 'valun-gate.yml'), 'utf8');
  assert.match(written, /^ {10}vouch-file: 'VOUCHED\.td'$/m);
  // Re-running replaces the file (an upgrade), as before.
  assert.equal((await cli(['gate', 'init', '--write', '--repo', 'acme/widgets', '--min-bond', '2000000'], dir)).code, 0);
  assert.match(fs.readFileSync(path.join(dir, '.github', 'workflows', 'valun-gate.yml'), 'utf8'), /^ {10}min-bond: '2'$/m);

  for (const [args, message] of [
    [['--mode', 'bogus'], /--mode must be action or standalone/],
    [['--standalone', '--mode', 'action'], /--standalone conflicts with --mode action/],
    [['--vouch-file', '../VOUCHED.td'], /vouch-file must be a relative path/],
    [['--vouch-file', '/etc/passwd'], /vouch-file must be a relative path/],
    [['--standalone', '--vouch-file', 'VOUCHED.td'], /--vouch-file needs --mode action/],
    [['--min-bond', '500000'], /--min-bond must be whole Credits/],
    [['--repo', 'not a repo'], /Provide repo as owner\/repo/],
  ]) {
    const bad = await cli(['gate', 'init', ...args], dir);
    assert.equal(bad.code, 2, args.join(' '));
    assert.match(bad.err, message);
  }
});

test('Wave 74 JS CLI gate init: a git worktree (.git file, commondir) and a symlinked workflow folder', async t => {
  const dir = tempDir(t);
  const common = path.join(dir, 'main-checkout', '.git');
  fs.mkdirSync(path.join(common, 'worktrees', 'wt'), {recursive: true});
  fs.writeFileSync(path.join(common, 'config'), '[remote "origin"]\n\turl = https://github.com/Fitzss/Valun-Open.git\n');
  fs.writeFileSync(path.join(common, 'worktrees', 'wt', 'commondir'), '../..\n');
  const wt = path.join(dir, 'wt');
  fs.mkdirSync(wt);
  fs.writeFileSync(path.join(wt, '.git'), `gitdir: ${path.join(common, 'worktrees', 'wt')}\n`);
  const j = JSON.parse((await cli(['gate', 'init', '--json'], wt)).out);
  assert.deepEqual([j.repo, j.repo_source], ['fitzss/valun-open', 'git_remote']);

  // A checkout cannot redirect the write through a symbolic link (created only where this platform allows it).
  const elsewhere = path.join(dir, 'elsewhere');
  fs.mkdirSync(elsewhere);
  fs.mkdirSync(path.join(wt, '.github'));
  try {
    fs.symlinkSync(elsewhere, path.join(wt, '.github', 'workflows'), process.platform === 'win32' ? 'junction' : 'dir');
  } catch {
    return t.skip('symbolic links are not available here');
  }
  const r = await cli(['gate', 'init', '--write'], wt);
  assert.equal(r.code, 2);
  assert.match(r.err, /refusing symbolic link/);
  assert.deepEqual(fs.readdirSync(elsewhere), []);
});

test('Wave 74 parity: the Python CLI `valun gate init` prints what the JS CLI prints', async t => {
  const dir = tempDir(t);
  fs.mkdirSync(path.join(dir, '.git'));
  fs.writeFileSync(path.join(dir, '.git', 'config'), '[remote "origin"]\n\turl = https://github.com/Acme/Widgets.git\n');
  fs.mkdirSync(path.join(dir, '.github'));
  fs.writeFileSync(path.join(dir, '.github', 'VOUCHED.td'), 'mitchellh\n');
  const lf = s => s.replace(/\r\n/g, '\n').replace(/\n$/, '');
  for (const args of [['gate', 'init', '--json'], ['gate', 'init'], ['gate', 'init', '--write'],
    ['gate', 'init', '--standalone', '--json', '--maintainer', 'alice-backer'], ['gate', 'init', '--vouch-file', '../x']]) {
    // Both CLIs pin their own release (package.json and __version__, bumped together by scripts/release.py).
    const out = [], err = [];
    const code = await runCli(args, {cwd: dir, out: s => out.push(s), err: s => err.push(s)});
    const jsWritten = args.includes('--write') ? fs.readFileSync(path.join(dir, '.github', 'workflows', 'valun-gate.yml'), 'utf8') : null;
    const py = python('import json, sys\nfrom valun import cli\nsys.exit(cli.main(json.loads(sys.stdin.read())))', JSON.stringify(args), {cwd: dir});
    assert.equal(py.status, code, `${args.join(' ')}: ${py.stderr}`);
    if (code !== 0) continue;
    if (args.includes('--json')) assert.deepEqual(JSON.parse(py.stdout), JSON.parse(out.join('\n')));
    else if (args.includes('--write')) {
      // The first line names the absolute path each runtime resolved; the rest must match exactly.
      const [pyFirst, ...pyRest] = lf(py.stdout).split('\n'), [jsFirst, ...jsRest] = lf(out.join('\n')).split('\n');
      assert.match(pyFirst, /^Created fork-safe unified PR gate: .*valun-gate\.yml$/);
      assert.match(jsFirst, /^Created fork-safe unified PR gate: .*valun-gate\.yml$/);
      assert.deepEqual(pyRest, jsRest);
    } else assert.equal(lf(py.stdout), lf(out.join('\n')));
    if (!args.includes('--json')) assert.equal(lf(py.stderr), lf(err.join('\n')));
    if (jsWritten !== null) assert.equal(fs.readFileSync(path.join(dir, '.github', 'workflows', 'valun-gate.yml'), 'utf8'), jsWritten);
  }
});
