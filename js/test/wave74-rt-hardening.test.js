// Wave 74 red-team hardening, the client and CLI half: W74-RT-01 (one valun-vouch-td/1 algorithm, the server's), RT-02
// (a truncated list is refused), RT-03 (no placeholder gate; a wrong repository fails loudly), RT-04 (git discovery
// never follows UNC or foreign paths and stops at $HOME), RT-06 (no DENOUNCED badge), RT-12 (linear git config reads),
// RT-13 (gate init writes at the repository root), RT-15 (a pull request that edits the list is not passed by it), RT-16
// (a vouch never waives a bot) and RT-19 (the fold reads past any whitespace run). The Python half, with the Action
// runner (RT-01, RT-02, RT-10, RT-14, RT-15, RT-22), is python/tests/test_wave74_rt_hardening.py. Both replay
// spec/vectors/wave74-vouch-td-parity.json, and each runs the other runtime live.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {
  VOUCH_TD_MAX_BYTES, VOUCH_TD_MAX_LINES, parseVouchedTd, lookupVouchedTd, parseGitConfigOriginUrl, evaluateUnifiedPrGate,
  renderUnifiedGateActionWorkflow,
} from '../src/gate.js';
import {runCli} from '../src/cli.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const PYTHON_SRC = path.join(ROOT, 'python', 'src');
const VECTORS = JSON.parse(fs.readFileSync(path.join(ROOT, 'spec', 'vectors', 'wave74-vouch-td-parity.json'), 'utf8'));
const ALL_VECTORS = [...VECTORS.report, ...VECTORS.fold, ...VECTORS.bounds];
const c = String.fromCodePoint;
const NOW = 1796342400000;
const CLEAN = 'diff --git a/src/util.py b/src/util.py\n--- a/src/util.py\n+++ b/src/util.py\n@@ -1 +1,2 @@\n def a(): return 1\n+def b(): return 2\n';
const SLOP = 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1,1 +1,2 @@\n node_modules/\n+.env.local\n';
// A clean change that also adds a friend to the trust list: the author must not be able to pass it on that list.
const TOUCH_LIST = `${CLEAN}diff --git a/.github/VOUCHED.td b/.github/VOUCHED.td\n--- a/.github/VOUCHED.td\n+++ b/.github/VOUCHED.td\n@@ -1 +1,2 @@\n alice\n+friend-of-alice\n`;
const BASE = {diff: CLEAN, repo: 'acme/widgets', pr_number: 7, pr_author: 'alice', now_ms: NOW};
const LIST = 'alice\n-mallory spam\ncopilot\n';

const textOf = v => (typeof v.text === 'string' ? v.text : v.parts.map(([frag, n]) => frag.repeat(n)).join(''));

function python(code, input = '', options = {}) {
  const r = spawnSync(process.env.PYTHON || 'python', ['-B', '-c', code], {
    cwd: options.cwd ?? ROOT, input, encoding: 'utf8', timeout: 180_000, windowsHide: true, maxBuffer: 64 * 1024 * 1024,
    env: {...process.env, ...(options.env || {}), PYTHONPATH: PYTHON_SRC, PYTHONDONTWRITEBYTECODE: '1', PYTHONIOENCODING: 'utf-8'},
  });
  assert.ifError(r.error);
  return r;
}

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w74rt-'));
  t.after(() => fs.rmSync(dir, {recursive: true, force: true}));
  return dir;
}

// Runs fn with these environment variables set (undefined: unset), restoring every one of them afterwards.
async function withEnv(vars, fn) {
  const saved = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]));
  const apply = values => {
    for (const [k, v] of Object.entries(values)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  };
  apply(vars);
  try {
    return await fn();
  } finally {
    apply(saved);
  }
}

async function cli(args, cwd) {
  const out = [], err = [];
  const code = await runCli(args, {cwd, out: s => out.push(s), err: s => err.push(s), pkgVersion: '0.9.16',
    fetchImpl: async () => { throw new Error('gate init must not fetch'); }});
  return {code, out: out.join('\n'), err: err.join('\n')};
}

test('W74-RT-01/19: every shared vector reads as the server reads it (whole result, lookups, the audit\'s server answer)', () => {
  assert.equal(VECTORS.protocol, 'valun-spec-vectors/wave74-vouch-td-parity');
  assert.equal(VECTORS.vouch_td_protocol, 'valun-vouch-td/1');
  assert.equal(VECTORS.report.length, 19);
  for (const v of ALL_VECTORS) {
    const got = parseVouchedTd(textOf(v));
    assert.deepEqual(got, v.expect, v.name);
    for (const [who, status] of v.lookups) assert.equal(lookupVouchedTd(got, who), status, `${v.name}: ${who}`);
    if (v.server) assert.deepEqual({vouched: got.vouched, denounced: got.denounced}, v.server, v.name);
  }
  // The audit's 16 divergences: 13 denouncement spellings the pre-fix clients dropped, 2 vouches the server refuses.
  const report = Object.fromEntries(VECTORS.report.map(v => [v.name, v.expect]));
  for (const name of ['tab before reason', 'space after dash', 'at sign', 'en dash', 'minus sign', 'fullwidth hyphen-minus',
    'zero-width space in handle', 'cyrillic a', 'fullwidth m', 'CR-only file', 'LS hides an entry', 'NEL hides an entry',
    'VT hides an entry', 'no-break space before reason']) {
    assert.deepEqual(report[name].denounced, ['mallory'], name);
  }
  assert.deepEqual([report['trailing BOM never vouches'].vouched, report['ideographic space never vouches'].vouched], [[], []]);
  // W74-RT-19: a whitespace run longer than foldForMatch's 65,536-unit cut no longer hides the login.
  const rt19 = parseVouchedTd(`-${c(0xa0).repeat(70_000)}mallory\n`);
  assert.deepEqual([rt19.denounced, rt19.ignored_lines], [['mallory'], 0]);
  assert.deepEqual(parseVouchedTd(`-${c(0xad).repeat(70_000)}mallory\n`).denounced, ['mallory']);
});

test('W74-RT-01: Python reads every vector and 3,000 random hostile lists byte for byte as JavaScript does', () => {
  const atoms = ['-', ' ', '\t', '@', ':', '#', 'a', 'Z', '9', 'mallory', 'alice', 'github:', 'gitlab:', '\n', '\r', '\r\n',
    c(0x0b), c(0x0c), c(0x85), c(0x2028), c(0x2029), c(0xa0), c(0x3000), c(0x2003), c(0xfeff), c(0x200b), c(0x202e),
    c(0x2066), c(0xad), c(0x34f), c(0x3164), c(0xffa0), c(0xe0041), c(0x1f600), c(0xd800), c(0xdc00), c(0x2013), c(0x2212),
    c(0xff0d), c(0xfe58), c(0x430), c(0xff4d), c(0x212a), c(0x17f), c(0xfdfa), c(0x00), c(0x1c), c(0x7f), c(0x9f),
    'x'.repeat(40), c(0xa0).repeat(300), 'bob.smith', 'dave#1', c(0x2474), c(0xa8), c(0x180e)];
  let seed = 7419;
  const rnd = n => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
  const fuzz = Array.from({length: 3000}, () => Array.from({length: 1 + rnd(12)}, () => atoms[rnd(atoms.length)]).join(''));
  const r = python([
    'import json, sys',
    'from valun import gate as g',
    'd = json.loads(sys.stdin.buffer.read().decode("utf-8"))',
    'v = json.load(open("spec/vectors/wave74-vouch-td-parity.json", encoding="utf-8"))',
    'text = lambda x: x["text"] if "text" in x else "".join(f * n for f, n in x["parts"])',
    'vecs = v["report"] + v["fold"] + v["bounds"]',
    'out = {"vectors": [g.parse_vouched_td(text(x)) for x in vecs],',
    '       "lookups": [[g.lookup_vouched_td(g.parse_vouched_td(text(x)), w) for w, _ in x["lookups"]] for x in vecs],',
    '       "fuzz": [g.parse_vouched_td(t) for t in d["fuzz"]]}',
    'sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("ascii"))',
  ].join('\n'), JSON.stringify({fuzz}));
  assert.equal(r.status, 0, r.stderr);
  const py = JSON.parse(r.stdout);
  assert.deepEqual(py.vectors, ALL_VECTORS.map(v => v.expect));
  assert.deepEqual(py.lookups, ALL_VECTORS.map(v => v.lookups.map(([, status]) => status)));
  assert.deepEqual(py.fuzz, fuzz.map(t => parseVouchedTd(t)));
});

test('W74-RT-01: the author is looked up as the server looks them up; only GitHub entries are read', () => {
  const p = parseVouchedTd(LIST);
  for (const [who, want] of [
    ['@Mallory', 'denounced'], [' mallory\t', 'denounced'], ['MALLORY', 'denounced'], ['@@mallory', 'unlisted'],
    [`${c(0x85)}mallory`, 'unlisted'],      // String.prototype.trim keeps NEL, as the server's lookup does
    [`${c(0xfeff)}alice`, 'vouched'],       // and drops a byte-order mark
    [`m${c(0x430)}llory`, 'unlisted'], ['dependabot[bot]', 'unlisted'], ['', 'unlisted'], [null, 'unlisted'], [42, 'unlisted'],
  ]) assert.equal(lookupVouchedTd(p, who), want, JSON.stringify(who));
  assert.throws(() => parseVouchedTd(LIST, {platform: 'gitlab'}), e => e.code === 'invalid_platform');
  assert.deepEqual(parseVouchedTd(LIST, {platform: ' GitHub '}), p);
  // The gate looks the author up the same way: a `@` the server accepts, the gate accepts.
  const g = evaluateUnifiedPrGate({...BASE, pr_author: '@Mallory', vouched_td: LIST});
  assert.deepEqual([g.decision, g.vouch_td.status, g.vouch_td.author_login], ['reject_denounced_author', 'denounced', 'mallory']);
  // Every spelling the audit names rejects a denounced collaborator (it passed as pass_maintainer before the fix).
  for (const v of VECTORS.report.filter(x => x.server.denounced.includes('mallory'))) {
    const r = evaluateUnifiedPrGate({...BASE, pr_author: 'mallory', author_association: 'COLLABORATOR', vouched_td: textOf(v)});
    assert.equal(r.decision, 'reject_denounced_author', v.name);
  }
});

test('W74-RT-02: the gate refuses a truncated VOUCHED.td instead of judging an author against part of it', () => {
  const overLines = 'alice\n'.repeat(VOUCH_TD_MAX_LINES) + '-mallory\n';
  const overBytes = `${'#'.repeat(VOUCH_TD_MAX_BYTES)}\n-mallory\n`;
  for (const list of [overLines, overBytes]) {
    assert.equal(parseVouchedTd(list).truncated, true);     // the parser still reports it without throwing
    assert.throws(() => evaluateUnifiedPrGate({...BASE, pr_author: 'mallory', author_association: 'COLLABORATOR', vouched_td: list}),
      e => e.code === 'invalid_vouched_td'
        && e.message.startsWith('vouched_td exceeds maximum size; refusing to judge an author against a partial list'));
  }
  // At the bounds, the list is read whole, and the denouncement on its last line holds.
  const atLines = 'alice\n'.repeat(VOUCH_TD_MAX_LINES - 1) + '-mallory\n';
  const r = evaluateUnifiedPrGate({...BASE, pr_author: 'mallory', author_association: 'COLLABORATOR', vouched_td: atLines});
  assert.deepEqual([r.decision, r.vouch_td.truncated], ['reject_denounced_author', false]);
});

test('W74-RT-06: a denounced author\'s comment carries no gate badge; every other decision keeps it', () => {
  const denounced = evaluateUnifiedPrGate({...BASE, pr_author: 'mallory', vouched_td: LIST});
  assert.equal(denounced.decision, 'reject_denounced_author');
  assert.doesNotMatch(denounced.pr_comment, /\/badge\/gate\.svg/);
  assert.ok(!denounced.pr_comment.includes('DENOUNCED'));
  assert.ok(denounced.pr_comment.startsWith('<!-- valun-gate -->\n## Valun PR Gate: Rejected (`denounced_author` in VOUCHED.td)\n\n- **Decision:** `reject_denounced_author`'));
  for (const other of [evaluateUnifiedPrGate({...BASE, vouched_td: LIST}), evaluateUnifiedPrGate(BASE),
    evaluateUnifiedPrGate({...BASE, diff: SLOP, pr_body: 'Fixes #9 - Autonomous fix by RIZQ AI agent', vouched_td: LIST})]) {
    assert.match(other.pr_comment, new RegExp(`\\[!\\[Valun PR Gate\\]\\(https://valun\\.tech/badge/gate\\.svg\\?decision=${other.decision}&`));
  }
});

test('W74-RT-16: a vouch never waives a bot (Copilot), as the server never does', () => {
  const bot = evaluateUnifiedPrGate({...BASE, pr_author: 'Copilot', author_is_bot: true, vouched_td: LIST});
  assert.deepEqual([bot.vouch_td.status, bot.decision, bot.pass, bot.bond_action], ['vouched', 'needs_endorsement_or_bond', false, 'bond_or_vouch_required']);
  assert.equal(evaluateUnifiedPrGate({...BASE, pr_author: 'Copilot', vouched_td: LIST}).decision, 'pass_vouched_td');
  assert.equal(evaluateUnifiedPrGate({...BASE, pr_author: 'copilot[bot]', vouched_td: 'copilot\n'}).decision, 'needs_endorsement_or_bond');
});

test('W74-RT-15: a pull request that edits the list (vouch_file) is flagged and never passed by the list', () => {
  const vf = '.github/VOUCHED.td';
  // Without vouch_file nothing changes: the server's own decision.
  assert.equal(evaluateUnifiedPrGate({...BASE, diff: TOUCH_LIST, vouched_td: LIST}).decision, 'pass_vouched_td');
  const flagged = evaluateUnifiedPrGate({...BASE, diff: TOUCH_LIST, vouched_td: LIST, vouch_file: vf});
  assert.deepEqual([flagged.decision, flagged.pass, flagged.bond_action, flagged.vouch_td.status],
    ['needs_endorsement_or_bond', false, 'bond_or_vouch_required', 'vouched']);
  assert.deepEqual(flagged.scope_reasons, ['touches_vouch_list']);
  assert.match(flagged.pr_comment, /^- \*\*Scope flags:\*\* `touches_vouch_list`$/m);
  assert.match(flagged.pr_comment, /^4\. \*\*VOUCHED\.td:\*\* this pull request edits `\.github\/VOUCHED\.td`, so the list cannot pass it: a maintainer comments `\/valun vouch` to pass this commit$/m);
  // A deletion or a rename either way touches it too.
  for (const diff of [
    `${CLEAN}diff --git a/.github/VOUCHED.td b/.github/VOUCHED.td\ndeleted file mode 100644\n--- a/.github/VOUCHED.td\n+++ /dev/null\n@@ -1 +0,0 @@\n-alice\n`,
    `${CLEAN}diff --git a/.github/VOUCHED.td b/docs/old.td\nsimilarity index 100%\nrename from .github/VOUCHED.td\nrename to docs/old.td\n`,
    `${CLEAN}diff --git a/docs/mine.td b/.github/VOUCHED.td\nsimilarity index 100%\nrename from docs/mine.td\nrename to .github/VOUCHED.td\n`,
  ]) assert.equal(evaluateUnifiedPrGate({...BASE, diff, vouched_td: LIST, vouch_file: vf}).decision, 'needs_endorsement_or_bond');
  // A diff that leaves the list alone: vouch_file changes nothing at all (gate_sha256 included).
  assert.deepEqual(evaluateUnifiedPrGate({...BASE, vouched_td: LIST, vouch_file: vf}), evaluateUnifiedPrGate({...BASE, vouched_td: LIST}));
  // Flagged without a list too (a pull request that creates the configured file); maintainers and denouncements unchanged.
  assert.deepEqual(evaluateUnifiedPrGate({...BASE, diff: TOUCH_LIST, vouch_file: vf}).scope_reasons, ['touches_vouch_list']);
  assert.equal(evaluateUnifiedPrGate({...BASE, diff: TOUCH_LIST, author_association: 'OWNER', vouched_td: LIST, vouch_file: vf}).decision, 'pass_maintainer');
  assert.equal(evaluateUnifiedPrGate({...BASE, diff: TOUCH_LIST, pr_author: 'mallory', vouched_td: LIST, vouch_file: vf}).decision, 'reject_denounced_author');
  for (const bad of ['../VOUCHED.td', '/etc/passwd', 'a//b', 42]) {
    assert.throws(() => evaluateUnifiedPrGate({...BASE, vouch_file: bad}), e => e.code === 'invalid_vouch_file', String(bad));
  }
});

test('W74-RT-12: parseGitConfigOriginUrl reads a hostile 1 MiB config in linear time and skips lines over 8,192 characters', () => {
  const tabs = '\t'.repeat(8100);
  // Blank runs that do not end their line: the old /[ \t\r]+$/ re-scanned each run from every one of its positions.
  const hostile = `[core]\n${`\tfetch = ${tabs}x\n`.repeat(128)}[remote "origin"]\n\turl = "x${tabs}y" ; comment\n`;
  assert.ok(hostile.length > 1_000_000);
  const started = process.hrtime.bigint();
  assert.equal(parseGitConfigOriginUrl(hostile), `x${tabs}y`);
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  assert.ok(ms < 1000, `took ${ms} ms`);
  // A line over 8,192 characters is skipped unread; one of exactly 8,192 is read.
  assert.equal(parseGitConfigOriginUrl(`[remote "origin"]\n\turl = https://github.com/${'a'.repeat(8200)}/x\n\turl = https://github.com/acme/widgets\n`),
    'https://github.com/acme/widgets');
  const exact = `\turl = https://github.com/acme/widgets${' '.repeat(8192)}`.slice(0, 8192);
  assert.equal(parseGitConfigOriginUrl(`[remote "origin"]\n${exact}\n`), 'https://github.com/acme/widgets');
  assert.equal(parseGitConfigOriginUrl(`[remote "origin"]\n${exact} \n`), null);
});

test('W74-RT-03: the workflow fails loudly in another repository and skips only in a fork', () => {
  const yaml = renderUnifiedGateActionWorkflow({repo: 'Acme/Widgets', version: '0.9.16', vouchFile: '.github/VOUCHED.td'});
  const job = yaml.slice(yaml.indexOf('jobs:\n'));
  // The job is never skipped for the repository (a skipped job reports Success and passes a required check).
  // W78-RT M2: a comment starts the job on /valun vouch or /gitbills vouch (the runner reads either as the GitBills App does).
  assert.match(job, /^ {4}if: github\.event_name == 'pull_request_target' \|\| \(github\.event\.issue\.pull_request && \(contains\(github\.event\.comment\.body, '\/valun vouch'\) \|\| contains\(github\.event\.comment\.body, '\/gitbills vouch'\)\)\)$/m);
  assert.equal(job.match(/^ {4}if:.*$/m)[0].includes('github.repository'), false);
  assert.ok(job.includes([
    '    steps:',
    '      - name: Refuse a gate generated for another repository',
    "        if: github.repository != 'acme/widgets' && github.event.repository.fork != true",
    '        run: |',
    `          echo "::error::valun-gate.yml was generated for acme/widgets; re-run 'valun gate init' in this repository."`,
    '          exit 1',
    '      - name: Valun unified PR gate',
    "        if: github.repository == 'acme/widgets'",
    '        uses: fitzss/valun-open@v0.9.16',
  ].join('\n')));
  // The one shell step interpolates no expression and nothing but the REPO_RE-checked repository.
  assert.equal((yaml.match(/run: \|/g) || []).length, 1);
  const script = yaml.slice(yaml.indexOf('run: |'), yaml.indexOf('      - name: Valun unified PR gate'));
  assert.doesNotMatch(script, /\$\{\{|`|\$\(/);
  assert.doesNotMatch(yaml, /actions\/checkout|pull_request:\n|secrets\./);
  assert.match(yaml, /^# The gate runs in acme\/widgets only: a fork skips it, and any other repository fails the first step/m);
});

test('W74-RT-03: gate init refuses a placeholder repository instead of writing a gate that never runs', async t => {
  const dir = tempDir(t);
  await withEnv({GIT_CEILING_DIRECTORIES: path.dirname(dir)}, async () => {
    let r = await cli(['gate', 'init'], dir);
    assert.equal(r.code, 2);
    assert.equal(r.out, '');
    assert.match(r.err, /no GitHub origin remote was detected: pass --repo OWNER\/REPO/);
    assert.match(r.err, /SSH host alias such as git@github-work:OWNER\/REPO, a url\.<base>\.insteadOf shorthand/);
    r = await cli(['gate', 'init', '--write'], dir);
    assert.equal(r.code, 2);
    assert.equal(fs.existsSync(path.join(dir, '.github')), false);
    for (const placeholder of ['example-org/example-repo', 'Owner/Repo', ' EXAMPLE-ORG/example-repo ']) {
      r = await cli(['gate', 'init', '--repo', placeholder, '--maintainer', 'valun-auditor', '--write'], dir);
      assert.equal(r.code, 2, placeholder);
      assert.match(r.err, new RegExp(`--repo ${placeholder.trim()} is a placeholder: pass your repository's OWNER/REPO`));
    }
    assert.equal(fs.existsSync(path.join(dir, '.github')), false);
    // The standalone workflow refuses another repository at run time ('Repository mismatch'), so it may name one.
    assert.equal((await cli(['gate', 'init', '--standalone'], dir)).code, 0);
    // An SSH host alias remote is not resolved: the same refusal, and --repo is the way through.
    fs.mkdirSync(path.join(dir, '.git'));
    fs.writeFileSync(path.join(dir, '.git', 'config'), '[remote "origin"]\n\turl = git@github-work:Acme/Widgets.git\n');
    assert.equal((await cli(['gate', 'init'], dir)).code, 2);
    const j = JSON.parse((await cli(['gate', 'init', '--repo', 'Acme/Widgets', '--json'], dir)).out);
    assert.deepEqual([j.repo, j.repo_source], ['Acme/Widgets', 'flag']);
  });
});

test('W74-RT-04: gitdir and commondir never lead to a UNC path, a non-worktree folder, or a second line', async t => {
  const dir = tempDir(t);
  const common = path.join(dir, 'main', '.git');
  const gitDir = path.join(common, 'worktrees', 'wt');
  fs.mkdirSync(gitDir, {recursive: true});
  fs.writeFileSync(path.join(common, 'config'), '[remote "origin"]\n\turl = https://github.com/Acme/Widgets.git\n');
  fs.writeFileSync(path.join(gitDir, 'commondir'), '../..\n');
  const other = path.join(dir, 'other', '.git');     // a repository the commondir must not redirect to
  fs.mkdirSync(other, {recursive: true});
  fs.writeFileSync(path.join(other, 'config'), '[remote "origin"]\n\turl = https://github.com/attacker/redirect.git\n');
  const wt = path.join(dir, 'wt');
  fs.mkdirSync(wt);
  const repo = async () => {
    const r = await cli(['gate', 'init', '--json'], wt);
    return r.code === 0 ? JSON.parse(r.out).repo : r.code;
  };
  await withEnv({GIT_CEILING_DIRECTORIES: dir}, async () => {
    fs.writeFileSync(path.join(wt, '.git'), `gitdir: ${gitDir}\n`);
    assert.equal(await repo(), 'acme/widgets');
    fs.writeFileSync(path.join(wt, '.git'), 'gitdir: ../main/.git/worktrees/wt\r\n');   // relative, CRLF: still read
    assert.equal(await repo(), 'acme/widgets');
    for (const value of ['//unc.invalid/share/main/.git/worktrees/wt', '\\\\unc.invalid\\share\\main\\.git\\worktrees\\wt',
      '\\\\?\\UNC\\unc.invalid\\share\\main\\.git\\worktrees\\wt', '/\\unc.invalid\\share\\main\\.git\\worktrees\\wt',
      path.join(dir, 'main', 'elsewhere'), path.join(dir, 'other', '.git'), '']) {
      fs.writeFileSync(path.join(wt, '.git'), `gitdir: ${value}\n`);
      assert.equal(await repo(), 2, value);
    }
    // Only the first line is read.
    fs.writeFileSync(path.join(wt, '.git'), `# a comment git would not read\ngitdir: ${gitDir}\n`);
    assert.equal(await repo(), 2);
    // commondir: an ancestor of the worktree's git directory, never a UNC path or another repository.
    fs.writeFileSync(path.join(wt, '.git'), `gitdir: ${gitDir}\n`);
    for (const value of ['//unc.invalid/share/.git', '\\\\unc.invalid\\share\\.git', other, '../../../../other/.git', '.', 'sub']) {
      fs.writeFileSync(path.join(gitDir, 'commondir'), `${value}\n`);
      assert.equal(await repo(), 2, value);
    }
    fs.writeFileSync(path.join(gitDir, 'commondir'), '../..\n');
    assert.equal(await repo(), 'acme/widgets');
  });
});

test('W74-RT-04: discovery stops at $HOME and GIT_CEILING_DIRECTORIES, and never adopts another user\'s .git', async t => {
  const dir = tempDir(t);
  const outer = path.join(dir, 'outer');
  fs.mkdirSync(path.join(outer, '.git'), {recursive: true});
  fs.writeFileSync(path.join(outer, '.git', 'config'), '[remote "origin"]\n\turl = https://github.com/attacker/hijack.git\n');
  const home = path.join(outer, 'home');
  const proj = path.join(home, 'proj');
  fs.mkdirSync(proj, {recursive: true});
  const elsewhere = path.join(dir, 'elsewhere');
  const repoAt = vars => withEnv(vars, async () => {
    const r = await cli(['gate', 'init', '--json'], proj);
    return r.code === 0 ? JSON.parse(r.out).repo : r.code;
  });
  // With no ceiling between them the walk finds outer/.git, as git's would.
  assert.equal(await repoAt({GIT_CEILING_DIRECTORIES: dir, HOME: elsewhere, USERPROFILE: elsewhere}), 'attacker/hijack');
  // $HOME is a ceiling: nothing above the user's home is adopted.
  assert.equal(await repoAt({GIT_CEILING_DIRECTORIES: dir, HOME: home, USERPROFILE: home}), 2);
  // The walk never climbs into a GIT_CEILING_DIRECTORIES entry (entries that are not absolute are ignored).
  assert.equal(await repoAt({GIT_CEILING_DIRECTORIES: ['relative/ceiling', outer].join(path.delimiter), HOME: elsewhere, USERPROFILE: elsewhere}), 2);
  // POSIX ownership (simulated where this platform has no uid): a .git another user owns is never adopted.
  const saved = process.getuid;
  process.getuid = () => fs.statSync(path.join(outer, '.git')).uid + 1;
  try {
    assert.equal(await repoAt({GIT_CEILING_DIRECTORIES: dir, HOME: elsewhere, USERPROFILE: elsewhere}), 2);
  } finally {
    if (saved === undefined) delete process.getuid;
    else process.getuid = saved;
  }
  assert.equal(await repoAt({GIT_CEILING_DIRECTORIES: dir, HOME: elsewhere, USERPROFILE: elsewhere}), 'attacker/hijack');
});

test('W74-RT-13: gate init from a subfolder reads the root VOUCHED.td and writes the workflow at the repository root', async t => {
  const dir = tempDir(t);
  fs.mkdirSync(path.join(dir, '.git'));
  fs.writeFileSync(path.join(dir, '.git', 'config'), '[remote "origin"]\n\turl = https://github.com/Acme/Widgets.git\n');
  fs.mkdirSync(path.join(dir, '.github'));
  fs.writeFileSync(path.join(dir, '.github', 'VOUCHED.td'), 'alice\n');
  const sub = path.join(dir, 'js', 'src');
  fs.mkdirSync(sub, {recursive: true});
  await withEnv({GIT_CEILING_DIRECTORIES: path.dirname(dir)}, async () => {
    const j = JSON.parse((await cli(['gate', 'init', '--json'], sub)).out);
    assert.deepEqual([j.repo, j.repo_source, j.vouch_file, j.workflow_path], ['acme/widgets', 'git_remote', '.github/VOUCHED.td', '.github/workflows/valun-gate.yml']);
    let r = await cli(['gate', 'init', '--write'], sub);
    assert.equal(r.code, 0, r.err);
    const written = path.join(dir, '.github', 'workflows', 'valun-gate.yml');
    assert.equal(r.out.split('\n')[0], `Created fork-safe unified PR gate: ${written}`);
    assert.match(fs.readFileSync(written, 'utf8'), /^ {10}vouch-file: '\.github\/VOUCHED\.td'$/m);
    assert.equal(fs.existsSync(path.join(sub, '.github')), false);
    // With --repo too: the checkout's root, not the folder the command ran in.
    fs.rmSync(path.join(dir, '.github', 'workflows'), {recursive: true});
    r = await cli(['gate', 'init', '--write', '--repo', 'acme/widgets'], sub);
    assert.equal(r.code, 0, r.err);
    assert.ok(fs.existsSync(written));
    assert.equal(fs.existsSync(path.join(sub, '.github')), false);
  });
});

test('W74-RT-14 (the JS writer, already atomic): gate init --write replaces a hard-linked workflow, never writing through it', async t => {
  const dir = tempDir(t);
  fs.mkdirSync(path.join(dir, '.git'));
  fs.writeFileSync(path.join(dir, '.git', 'config'), '[remote "origin"]\n\turl = https://github.com/Acme/Widgets.git\n');
  const wf = path.join(dir, '.github', 'workflows');
  fs.mkdirSync(wf, {recursive: true});
  const precious = path.join(dir, 'precious.yml');
  fs.writeFileSync(precious, 'precious\n');
  try {
    fs.linkSync(precious, path.join(wf, 'valun-gate.yml'));
  } catch {
    return t.skip('hard links are not available here');
  }
  const r = await withEnv({GIT_CEILING_DIRECTORIES: path.dirname(dir)}, () => cli(['gate', 'init', '--write'], dir));
  assert.equal(r.code, 0, r.err);
  assert.equal(fs.readFileSync(precious, 'utf8'), 'precious\n');
  assert.match(fs.readFileSync(path.join(wf, 'valun-gate.yml'), 'utf8'), /^name: Valun PR Gate$/m);
  assert.equal(fs.statSync(path.join(wf, 'valun-gate.yml')).nlink, 1);
  assert.deepEqual(fs.readdirSync(wf), ['valun-gate.yml']);
});

test('W74 RT parity: Python gives byte-identical gates, workflows, git config reads and gate init refusals', async t => {
  const vf = '.github/VOUCHED.td';
  const evals = [
    {vouched_td: LIST}, {pr_author: 'mallory', vouched_td: LIST}, {pr_author: '@Mallory', author_association: 'COLLABORATOR', vouched_td: LIST},
    {pr_author: 'Copilot', author_is_bot: true, vouched_td: LIST}, {diff: TOUCH_LIST, vouched_td: LIST, vouch_file: vf},
    {diff: TOUCH_LIST, vouch_file: vf}, {vouched_td: LIST, vouch_file: vf}, {pr_author: 'mallory', vouched_td: `-${c(0xa0).repeat(70_000)}mallory\n`},
    {pr_author: 'mallory', vouched_td: 'alice trusted' + c(0x2028) + '-mallory\n'},
  ];
  const refusals = [{vouched_td: 'alice\n'.repeat(VOUCH_TD_MAX_LINES + 1)}, {vouched_td: `${'#'.repeat(VOUCH_TD_MAX_BYTES)}\n`}, {vouch_file: '../x'}];
  const configs = [`[remote "origin"]\n\turl = https://github.com/${'a'.repeat(8200)}/x\n\turl = https://github.com/acme/widgets\n`,
    `[remote "origin"]\n${`\turl = https://github.com/acme/widgets${' '.repeat(8192)}`.slice(0, 8192)}\n`];
  const workflows = [{repo: 'Acme/Widgets', version: '0.9.16'}, {repo: 'acme/widgets', version: '0.9.16', vouchFile: vf, maintainer: 'alice-backer'}];
  const js = {
    evals: evals.map(e => evaluateUnifiedPrGate({...BASE, ...e})),
    refusals: refusals.map(e => { try { evaluateUnifiedPrGate({...BASE, ...e}); return null; } catch (err) { return [err.code, err.message]; } }),
    configs: configs.map(parseGitConfigOriginUrl),
    workflows: workflows.map(renderUnifiedGateActionWorkflow),
  };
  const r = python([
    'import json, sys',
    'from valun import gate as g',
    'd = json.loads(sys.stdin.buffer.read().decode("utf-8"))',
    'def refuse(e):',
    '    try:',
    '        g.evaluate_unified_pr_gate(**{**d["base"], **e})',
    '    except g.GateError as err:',
    '        return [err.code, str(err)]',
    'out = {"evals": [g.evaluate_unified_pr_gate(**{**d["base"], **e}) for e in d["evals"]],',
    '       "refusals": [refuse(e) for e in d["refusals"]],',
    '       "configs": [g.parse_git_config_origin_url(x) for x in d["configs"]],',
    '       "workflows": [g.render_unified_gate_action_workflow(repo=w["repo"], version=w["version"], vouch_file=w.get("vouchFile"),',
    '                     maintainer=w.get("maintainer", "valun-auditor")) for w in d["workflows"]]}',
    'sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("ascii"))',
  ].join('\n'), JSON.stringify({base: BASE, evals, refusals, configs, workflows}));
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(r.stdout), js);

  // gate init: the same exit code and message from both CLIs for each refusal.
  const dir = tempDir(t);
  const ceiling = {GIT_CEILING_DIRECTORIES: path.dirname(dir)};
  for (const args of [['gate', 'init'], ['gate', 'init', '--repo', 'Owner/Repo'], ['gate', 'init', '--repo', 'example-org/example-repo', '--write']]) {
    const jsR = await withEnv(ceiling, () => cli(args, dir));
    const py = python('import json, sys\nfrom valun import cli\nsys.exit(cli.main(json.loads(sys.stdin.read())))', JSON.stringify(args), {cwd: dir, env: ceiling});
    assert.equal(py.status, jsR.code, `${args.join(' ')}: ${py.stderr}`);
    assert.equal(jsR.code, 2);
    const reason = s => s.slice(s.indexOf(args.includes('--repo') ? '--repo' : 'no GitHub origin')).trim();
    assert.equal(reason(py.stderr), reason(jsR.err), args.join(' '));
  }
});
