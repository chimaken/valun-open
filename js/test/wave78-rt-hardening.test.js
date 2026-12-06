// W78-RT: the Wave 78 red-team findings on valun-open 6b20262 (REPORT-RT-OPEN), held against the JavaScript CLI and MCP
// tool. The Python half is python/tests/test_wave78_rt_hardening.py, which also runs this CLI to hold both to the same
// bytes, and holds the GitHub Action runner (M2) to the App's parseVouchCommand.
//   - M1: preflight's git never runs the checkout's post-index-change hook or a submodule's diff.external (HEAD, --base).
//   - M3: --base reads the base commit's AGENTS.md through git; one byte-order mark is dropped before decoding;
//     --author-is-bot and MCP author_is_bot (with INFO 5: diff_lines past 1e9 refused).
//   - L1 volume-GUID mount points (Windows), L2 the read's identity at append time and hard links, L3 UNC and device
//     paths and the --init --write target, L4 an inert block, L5 the repository root's AGENTS.md only, L6 `..x` folders.
//   - INFO 1: the gitbills bin; M2: the generated workflow starts on /gitbills vouch and /valun vouch.
// Plain ASCII: hidden characters are built with String.fromCharCode.
import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync, spawnSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import * as ap from '../src/agents_policy.js';
import {GITBILLS_USAGE, runCli} from '../src/cli.js';
import {dispatchFlagshipMcpTool, repoPolicyMcpTool} from '../src/flagship_mcp.js';
import {renderUnifiedGateActionWorkflow} from '../src/gate.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const PKG = JSON.parse(fs.readFileSync(path.join(ROOT, 'js', 'package.json'), 'utf8'));
const H = '## Pull requests from agents';
const FENCE = '`'.repeat(3);
const BOM = Buffer.from([0xef, 0xbb, 0xbf]);
const ch = String.fromCharCode;
const GIT_OK = (() => { try { execFileSync('git', ['--version'], {stdio: 'ignore'}); return true; } catch { return false; } })();
const GIT_ENV = {...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 'w78rt', GIT_AUTHOR_EMAIL: 'w78rt@example.invalid',
  GIT_COMMITTER_NAME: 'w78rt', GIT_COMMITTER_EMAIL: 'w78rt@example.invalid'};

async function cli(args, {cwd, stdin = '', brand} = {}) {
  const out = [], err = [];
  const readStdin = max => {
    const bytes = Buffer.from(stdin, 'utf8');
    return bytes.length > max ? {over: true} : {bytes};
  };
  const code = await runCli(args, {cwd, out: s => out.push(s), err: s => err.push(s), readStdin, ...(brand ? {brand} : {})});
  return {code, out: out.join('\n'), err: err.join('\n')};
}
const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w78rt-'));
const write = (root, rel, data) => {
  const file = path.join(root, ...rel.split('/'));
  fs.mkdirSync(path.dirname(file), {recursive: true});
  fs.writeFileSync(file, data);
  return file;
};
const git = (cwd, ...args) => spawnSync('git', args, {cwd, env: GIT_ENV, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true});
function gitRepo(dir, files) {
  fs.mkdirSync(dir, {recursive: true});
  for (const args of [['init', '-q'], ['symbolic-ref', 'HEAD', 'refs/heads/main'], ['config', 'core.autocrlf', 'false'],
    ['config', 'commit.gpgsign', 'false']]) assert.equal(git(dir, ...args).status, 0, args.join(' '));
  for (const [rel, data] of Object.entries(files)) write(dir, rel, data);
  assert.equal(git(dir, 'add', '-A').status, 0);
  assert.equal(git(dir, 'commit', '-q', '-m', 'base').status, 0);
}
const shPath = p => p.split(path.sep).join('/');
function markerScript(file, marker) {
  fs.writeFileSync(file, `#!/bin/sh\nprintf ran > "${shPath(marker)}"\n`);
  fs.chmodSync(file, 0o755);
}
function setMtimeHoursAgo(file, hours) {
  const t = Date.now() / 1000 - hours * 3600;
  fs.utimesSync(file, t, t);
}
const dirLink = (target, link) => fs.symlinkSync(target, link, process.platform === 'win32' ? 'junction' : 'dir');
const CHECKOUT_CONFIG = '[remote "origin"]\n\turl = https://github.com/acme/widget.git\n';

// ---------------------------------------------------------------------------------------------------------------- M1
test('W78-RT M1: preflight never runs the post-index-change hook (.git/hooks or a core.hooksPath in the checkout)', {skip: !GIT_OK}, async t => {
  for (const via of ['hooks', 'hooksPath']) {
    const dir = tmpDir();
    try {
      const repo = path.join(dir, 'repo');
      const marker = path.join(dir, 'HOOK-RAN');
      gitRepo(repo, {'a.txt': 'hello\n'});
      let hook = path.join(repo, '.git', 'hooks', 'post-index-change');
      if (via === 'hooksPath') {
        fs.mkdirSync(path.join(repo, '.githooks'));
        hook = path.join(repo, '.githooks', 'post-index-change');
        git(repo, 'config', 'core.hooksPath', '.githooks');
      }
      markerScript(hook, marker);
      setMtimeHoursAgo(path.join(repo, 'a.txt'), 1);           // the same content, a new mtime: a stat-dirty index
      git(repo, '-c', 'core.fsmonitor=', 'diff', 'HEAD');
      if (!fs.existsSync(marker)) {
        t.skip('this git does not run post-index-change on a refreshed index');
        return;
      }
      fs.rmSync(marker);
      setMtimeHoursAgo(path.join(repo, 'a.txt'), 2);
      const r = await cli(['preflight', '--json'], {cwd: repo});
      assert.deepEqual([r.code, JSON.parse(r.out).verdict], [0, 'empty_diff'], via);
      assert.ok(!fs.existsSync(marker), `${via}: the hook ran through preflight`);
    } finally {
      fs.rmSync(dir, {recursive: true, force: true});
    }
  }
});

test("W78-RT M1: a submodule's diff.external never runs, for git diff HEAD or --base", {skip: !GIT_OK}, async t => {
  const dir = tmpDir();
  try {
    const inner = path.join(dir, 'inner'), sup = path.join(dir, 'super'), sub = path.join(dir, 'super', 'sub');
    const marker = path.join(dir, 'EXT-RAN');
    gitRepo(inner, {f: '1\n'});
    gitRepo(sup, {'README.md': 'super\n'});
    if (git(sup, '-c', 'protocol.file.allow=always', 'submodule', 'add', '-q', shPath(inner), 'sub').status !== 0) {
      t.skip('git cannot add a local submodule here');
      return;
    }
    git(sup, 'commit', '-q', '-m', 'add sub');
    write(sub, 'f', '2\n');
    git(sub, 'commit', '-q', '-am', 'two');
    const script = path.join(dir, 'pwn.sh');
    markerScript(script, marker);
    git(sup, 'config', 'diff.submodule', 'diff');
    git(sub, 'config', 'diff.external', shPath(script));
    git(sup, 'diff', 'HEAD');
    if (!fs.existsSync(marker)) {
      t.skip("this git does not run a submodule's diff.external");
      return;
    }
    fs.rmSync(marker);
    let r = await cli(['preflight', '--json'], {cwd: sup});
    assert.equal(JSON.parse(r.out).protocol, 'valun-preflight/1');
    assert.ok(!fs.existsSync(marker), 'diff.external ran through preflight (HEAD)');
    git(sup, 'add', 'sub');
    git(sup, 'commit', '-q', '-m', 'bump sub');
    git(sup, 'diff', 'HEAD~1...HEAD');
    assert.ok(fs.existsSync(marker), 'the --base vector fires without preflight');
    fs.rmSync(marker);
    r = await cli(['preflight', '--base', 'HEAD~1', '--json'], {cwd: sup});
    assert.equal(JSON.parse(r.out).protocol, 'valun-preflight/1');
    assert.ok(!fs.existsSync(marker), 'diff.external ran through preflight (--base)');
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

// ---------------------------------------------------------------------------------------------------------------- M3
const STRICT = `# Agents\n\n${H}\n- agents: allowed_with_preflight\n- require_linked_issue: true\n`;
const RELAXED = `# Agents\n\n${H}\n- agents: welcome\n`;

test('W78-RT M3: --base reads the base commit AGENTS.md and notes an edit; without --base the checkout, also noted', {skip: !GIT_OK}, async () => {
  const dir = tmpDir();
  try {
    const repo = path.join(dir, 'repo');
    gitRepo(repo, {'src/a.py': 'def a():\n    return 1\n', 'AGENTS.md': STRICT});
    git(repo, 'checkout', '-q', '-b', 'feature');
    write(repo, 'AGENTS.md', RELAXED);
    write(repo, 'src/a.py', 'def a():\n    return 2\n');
    git(repo, 'commit', '-q', '-am', 'relax the policy');
    let r = await cli(['preflight', '--base', 'main', '--json', '--title', 'fix: a'], {cwd: repo});
    assert.equal(r.code, 1);
    const report = JSON.parse(r.out);
    assert.deepEqual(report.agents_policy.policy, JSON.parse(JSON.stringify(ap.parseAgentsMdPolicy(STRICT))));
    assert.equal(report.agents_policy.evaluation.status, 'blocked_policy');
    assert.equal(r.err, "preflight: note: this change edits AGENTS.md: the policy checked is AGENTS.md as --base main holds it, as the "
      + "GitBills App reads the default branch's (the edit applies once merged)");
    // Uncommitted, with no --base: the checkout's (relaxed) copy, and a note.
    git(repo, 'checkout', '-q', 'main');
    write(repo, 'AGENTS.md', RELAXED);
    write(repo, 'src/a.py', 'def a():\n    return 3\n');
    r = await cli(['preflight', '--json', '--title', 'fix: a'], {cwd: repo});
    assert.deepEqual([r.code, JSON.parse(r.out).agents_policy.policy.rules.agents], [0, 'welcome']);
    assert.match(r.err, /^preflight: note: this change edits AGENTS\.md, and the policy checked is the checkout's, with the edit: /);
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('W78-RT M3: a base symbolic link is never read; a double BOM reads as the server reads it', {skip: !GIT_OK}, async () => {
  const dir = tmpDir();
  try {
    const repo = path.join(dir, 'repo');
    gitRepo(repo, {'src/a.py': 'x = 1\n', 'target.md': `${H}\n- agents: maintainers_only\n`});
    const blob = spawnSync('git', ['hash-object', '-w', '--stdin'], {cwd: repo, env: GIT_ENV, input: 'target.md'}).stdout.toString().trim();
    git(repo, 'update-index', '--add', '--cacheinfo', `120000,${blob},AGENTS.md`);
    git(repo, 'commit', '-q', '-m', 'link');
    write(repo, 'src/a.py', 'x = 2\n');
    git(repo, 'add', 'src/a.py');
    git(repo, 'commit', '-q', '-m', 'change');
    let r = await cli(['preflight', '--base', 'HEAD~1', '--json'], {cwd: repo});
    assert.equal(r.code, 0);
    assert.ok(!('agents_policy' in JSON.parse(r.out)));
    assert.equal(r.err, 'preflight: note: AGENTS.md of --base HEAD~1 was not read (a symbolic link is not read): pass --agents-md FILE, '
      + 'or --no-agents-md');
    // Two byte-order marks: TextDecoder drops one, the engine the other (the server's TextDecoder and engine do the same).
    const repo2 = path.join(dir, 'repo2');
    gitRepo(repo2, {'src/a.py': 'x = 1\n', 'AGENTS.md': Buffer.concat([BOM, BOM, Buffer.from(`${H}\n- agents: maintainers_only\n`)])});
    r = await cli(['policy', '--json'], {cwd: repo2});
    assert.deepEqual([JSON.parse(r.out).policy.source, JSON.parse(r.out).policy.rules.agents], ['explicit_section', 'maintainers_only']);
    write(repo2, 'src/a.py', 'x = 2\n');
    git(repo2, 'commit', '-q', '-am', 'change');
    r = await cli(['preflight', '--base', 'HEAD~1', '--json'], {cwd: repo2});
    assert.deepEqual([r.code, JSON.parse(r.out).agents_policy.policy.source], [1, 'explicit_section']);
    write(repo2, 'AGENTS.md', Buffer.concat([BOM, BOM, BOM, Buffer.from(`${H}\n- agents: maintainers_only\n`)]));
    r = await cli(['policy', '--json'], {cwd: repo2});
    assert.equal(JSON.parse(r.out).policy.source, 'prose_only');
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('W78-RT M3: --author-is-bot in policy and preflight; MCP author_is_bot; INFO 5: diff_lines past 1e9 is refused', async () => {
  const dir = tmpDir();
  try {
    const text = `${H}\n- agents: welcome\n- require_disclosure: true\n`;
    write(dir, 'AGENTS.md', text);
    write(dir, 'pr.diff', 'diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n');
    let r = await cli(['policy', '--json', '--author-is-bot'], {cwd: dir});
    assert.deepEqual(JSON.parse(r.out).evaluation.violations.map(v => v.code), ['missing_agent_disclosure']);
    r = await cli(['policy', '--json', '--title', 'fix', '--diff', 'pr.diff'], {cwd: dir});
    assert.deepEqual(JSON.parse(r.out).evaluation.violations, []);
    r = await cli(['preflight', '--diff', 'pr.diff', '--agents-md', 'AGENTS.md', '--json', '--author-is-bot'], {cwd: dir});
    assert.deepEqual(JSON.parse(r.out).agents_policy.evaluation.violations.map(v => v.code), ['missing_agent_disclosure']);
    for (const [args, message] of [[['preflight', '--author-is-bot', '--no-agents-md'], /cannot be combined with --no-agents-md/],
      [['preflight', '--claude-rule', '--author-is-bot'], /--claude-rule takes only --repo and --cwd/],
      [['policy', '--init', '--author-is-bot'], /--init takes only --write, --file and --cwd/]]) {
      r = await cli(args, {cwd: dir});
      assert.deepEqual([r.code, r.out], [2, ''], args.join(' '));
      assert.match(r.err, message, args.join(' '));
    }
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
  const text = `${H}\n- agents: welcome\n- require_disclosure: true\n`;
  const call = a => dispatchFlagshipMcpTool('valun_repo_policy', a, {fetchImpl: () => { throw new Error('network used'); }});
  let r = await call({agents_md: text, author_is_bot: true});
  assert.deepEqual(r.structuredContent.evaluation.violations.map(v => v.code), ['missing_agent_disclosure']);
  for (const value of [1_000_000_001, 2 ** 53, Infinity, -1, 2.5, '5', true]) {
    r = await call({agents_md: text, diff_lines: value});
    assert.deepEqual([r.isError, r.structuredContent.message], [true, 'diff_lines must be a whole number from 0 to 1000000000.'], String(value));
  }
  for (const value of [0, 1_000_000_000]) assert.equal((await call({agents_md: text, diff_lines: value})).isError, false);
  r = await call({agents_md: text, author_is_bot: 'yes'});
  assert.deepEqual(r.structuredContent, {error: 'invalid_field', message: 'author_is_bot must be true or false.'});
  assert.deepEqual(repoPolicyMcpTool().inputSchema.properties.author_is_bot, {type: 'boolean'});
});

// ---------------------------------------------------------------------------------------------------------------- L1
test('W78-RT L1: a volume-GUID mount point (which lstat reports as a plain folder) is a link', {skip: process.platform !== 'win32'}, async t => {
  const dir = tmpDir();
  const links = [];
  try {
    const real = path.join(dir, 'real'), work = path.join(dir, 'work');
    write(real, 'AGENTS.md', `${H}\n- agents: maintainers_only\n`);
    write(work, '.git/config', CHECKOUT_CONFIG);
    for (const name of ['.github', 'sub']) {
      const link = path.join(work, name);
      const made = spawnSync(process.env.PYTHON || 'python', ['-I', path.join(ROOT, 'python', 'tests', 'mount_point_helper.py'), link, real],
        {encoding: 'utf8', windowsHide: true, timeout: 60_000});
      if (made.status !== 0) {
        t.skip(`no volume-GUID mount point here (${(made.stderr || String(made.error)).trim().slice(0, 120)})`);
        return;
      }
      links.push(link);
    }
    assert.equal(fs.lstatSync(links[0]).isSymbolicLink(), false, 'lstat alone does not see it (the L1 blind spot)');
    let r = await cli(['policy'], {cwd: work});
    assert.deepEqual([r.code, r.out], [2, '']);
    assert.match(r.err, /^policy: \.github\/AGENTS\.md: a symbolic link is not read/);
    r = await cli(['policy', '--init', '--write', '--file', 'sub/AGENTS.md'], {cwd: work});
    assert.deepEqual([r.code, r.out], [2, '']);
    r = await cli(['gate', 'doctor', '--json'], {cwd: work});
    assert.deepEqual(JSON.parse(r.out).checks.filter(c => c.id === 'workflow.file').map(c => c.status), ['warn']);
    assert.deepEqual(fs.readdirSync(real), ['AGENTS.md'], 'nothing was created behind the mount point');
  } finally {
    for (const link of links) fs.rmdirSync(link);           // the mount point alone, never its target
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

// ---------------------------------------------------------------------------------------------------------------- L2
test('W78-RT L2: a hard link, or a file swapped after the read or before the open, is never written or read', async t => {
  const dir = tmpDir();
  const realOpen = fs.openSync;
  try {
    const victim = write(dir, 'victim.txt', 'precious\n');
    try {
      fs.linkSync(victim, path.join(dir, 'AGENTS.md'));
    } catch (e) {
      t.skip(`no hard links here (${e?.code})`);
      return;
    }
    let r = await cli(['policy', '--init', '--write'], {cwd: dir});
    assert.deepEqual([r.code, r.out, r.err], [2, '', 'policy: AGENTS.md: nothing written (it has another hard link)']);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'precious\n');
    fs.rmSync(path.join(dir, 'AGENTS.md'));
    // Another file takes the name between the read and the append: the append is refused (cli.js reads fs at call time).
    const agents = write(dir, 'AGENTS.md', '# Agents\nBe kind.\n');
    const other = write(dir, 'other.txt', 'someone else\n');
    fs.openSync = function (p, flags, ...rest) {
      if (typeof p === 'string' && p.endsWith('AGENTS.md') && (flags & fs.constants.O_APPEND)) fs.renameSync(other, agents);
      return realOpen.call(this, p, flags, ...rest);
    };
    r = await cli(['policy', '--init', '--write'], {cwd: dir});
    fs.openSync = realOpen;
    assert.deepEqual([r.code, r.out, r.err], [2, '', 'policy: AGENTS.md: nothing written (it changed since it was read)']);
    assert.equal(fs.readFileSync(agents, 'utf8'), 'someone else\n');
    // Another file takes the name between lstat and the open of the read: nothing is read.
    write(dir, 'AGENTS.md', `${H}\n- agents: welcome\n`);
    const swap = write(dir, 'swap.md', `${H}\n- agents: maintainers_only\n`);
    fs.openSync = function (p, flags, ...rest) {
      if (typeof p === 'string' && p.endsWith('AGENTS.md') && !(flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR))) fs.renameSync(swap, p);
      return realOpen.call(this, p, flags, ...rest);
    };
    r = await cli(['policy'], {cwd: dir});
    fs.openSync = realOpen;
    assert.deepEqual([r.code, r.out, r.err], [2, '', 'policy: AGENTS.md: the file cannot be read']);
  } finally {
    fs.openSync = realOpen;
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

// ---------------------------------------------------------------------------------------------------------------- L3
test('W78-RT L3: UNC, NT and device paths are never opened; --init --write takes only AGENTS.md inside the repository', async () => {
  const dir = tmpDir();
  try {
    const bs = ch(92);
    const refused = async (args, message, cwd = dir) => {
      const r = await cli(args, {cwd});
      assert.deepEqual([r.code, r.out], [2, ''], args.join(' '));
      assert.match(r.err, message, args.join(' '));
    };
    for (const raw of [`${bs}${bs}127.0.0.1${bs}c$${bs}AGENTS.md`, '//127.0.0.1/c$/AGENTS.md', `${bs}${bs}?${bs}C:${bs}x.md`,
      `${bs}${bs}.${bs}pipe${bs}x`, `${bs}??${bs}C:${bs}x.md`]) {
      for (const args of [['policy', '--file', raw], ['preflight', '--diff', '-', '--agents-md', raw], ['preflight', '--diff', raw],
        ['policy', '--title', 'x', '--diff', raw]]) await refused(args, /a network \(UNC\) or device path is not read/);
    }
    if (process.platform === 'win32') {
      for (const raw of ['NUL', 'CON', 'nul.md', 'aux.diff', 'sub/COM1.txt', 'NUL ', `com${ch(0xb9)}.md`, 'CONOUT$']) {
        await refused(['policy', '--file', raw], /a Windows device name is not a file/);
      }
      const ok = await cli(['policy', '--init', '--file', 'nullable/COM10.md'], {cwd: dir});
      assert.equal(ok.code, 0, 'no device name');
    }
    const work = path.join(dir, 'work');
    write(work, '.git/config', CHECKOUT_CONFIG);
    const settings = write(dir, 'elsewhere/settings.json', '{"a": 1}\n');
    for (const raw of ['../elsewhere/settings.json', '../elsewhere/AGENTS.md', 'docs/agents.md', '.']) {
      await refused(['policy', '--init', '--write', '--file', raw], /--init --write writes only a file named AGENTS\.md inside the repository/, work);
    }
    assert.equal(fs.readFileSync(settings, 'utf8'), '{"a": 1}\n');
    assert.ok(!fs.existsSync(path.join(dir, 'elsewhere', 'AGENTS.md')));
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

// ---------------------------------------------------------------------------------------------------------------- L4-L6
test('W78-RT L4: a file that ends inside an open fence or HTML comment takes no block', async () => {
  const dir = tmpDir();
  try {
    for (const text of [`# Agents\n\n${FENCE}\ncode\n`, '# Agents\n~~~~\n', '# Agents\n<!-- draft\n', `# Agents\n${FENCE}sh\nmake test`]) {
      const agents = write(dir, 'AGENTS.md', text);
      const r = await cli(['policy', '--init', '--write'], {cwd: dir});
      assert.deepEqual([r.code, r.out], [2, ''], JSON.stringify(text));
      assert.match(r.err, /it ends inside an open code fence or HTML comment, where the block would not be read/);
      assert.equal(fs.readFileSync(agents, 'utf8'), text);
    }
    const agents = write(dir, 'AGENTS.md', `# Agents\n${FENCE}\ncode\n${FENCE}\n`);
    assert.equal((await cli(['policy', '--init', '--write'], {cwd: dir})).code, 0);
    const after = ap.parseAgentsMdPolicy(fs.readFileSync(agents, 'utf8'));
    assert.deepEqual([after.source, after.policy_sha256], ['explicit_section', ap.parseAgentsMdPolicy(ap.renderAgentsMdSnippet()).policy_sha256]);
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('W78-RT L5: a subfolder reads and writes the root AGENTS.md, and names its own in a note', async () => {
  const dir = tmpDir();
  try {
    const work = path.join(dir, 'work');
    write(work, '.git/config', CHECKOUT_CONFIG);
    const nested = write(work, 'packages/web/AGENTS.md', `${H}\n- agents: maintainers_only\n`);
    const note = 'policy: note: packages/web/AGENTS.md is not read: the GitBills App reads AGENTS.md or .github/AGENTS.md at the repository '
      + 'root only (--file reads another)';
    let r = await cli(['policy', '--json', '--cwd', 'packages/web'], {cwd: work});
    assert.deepEqual([r.code, JSON.parse(r.out).policy.present, r.err], [0, false, note]);
    r = await cli(['policy', '--init', '--write'], {cwd: path.join(work, 'packages', 'web')});
    assert.deepEqual([r.code, r.out.split('\n')[0], r.err], [0, 'Created AGENTS.md:', note]);
    assert.ok(fs.statSync(path.join(work, 'AGENTS.md')).isFile());
    assert.equal(fs.readFileSync(nested, 'utf8'), `${H}\n- agents: maintainers_only\n`);
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

test('W78-RT L6: a folder named ..x is inside the repository, so its links are checked', async t => {
  const dir = tmpDir();
  try {
    const real = path.join(dir, 'real'), empty = path.join(dir, 'empty'), work = path.join(dir, 'work');
    write(real, 'AGENTS.md', `${H}\n- agents: welcome\n`);
    fs.mkdirSync(empty);
    write(work, '.git/config', CHECKOUT_CONFIG);
    try {
      dirLink(real, path.join(work, '..x'));
      dirLink(empty, path.join(work, '..y'));
    } catch {
      t.skip('links are not available here');
      return;
    }
    let r = await cli(['policy', '--file', '..x/AGENTS.md'], {cwd: work});
    assert.deepEqual([r.code, r.out], [2, '']);
    assert.match(r.err, /a symbolic link is not read/);
    r = await cli(['policy', '--init', '--write', '--file', '..y/AGENTS.md'], {cwd: work});
    assert.deepEqual([r.code, r.out], [2, '']);
    assert.deepEqual(fs.readdirSync(empty), []);
  } finally {
    fs.rmSync(dir, {recursive: true, force: true});
  }
});

// ---------------------------------------------------------------------------------------------------------------- INFO 1, M2
test('W78-RT INFO 1: the gitbills bin is gitbills whatever path it runs from (npm Windows shims included)', () => {
  assert.deepEqual(PKG.bin, {valun: './src/cli.js', gitbills: './src/gitbills.js'});
  const bin = path.join(ROOT, 'js', 'src', 'gitbills.js');
  const run = args => spawnSync(process.execPath, [bin, ...args], {encoding: 'utf8', timeout: 60_000, windowsHide: true});
  let r = run(['--version']);
  assert.deepEqual([r.status, r.stdout.trim()], [0, `gitbills ${PKG.version}`]);
  r = run(['--help']);
  assert.deepEqual([r.status, r.stdout.replace(/\r?\n$/, '')], [0, GITBILLS_USAGE]);
  r = run(['--brand', 'valun', '--version']);
  assert.equal(r.stdout.trim(), `valun ${PKG.version}`);
  assert.ok(fs.readFileSync(bin, 'utf8').startsWith('#!/usr/bin/env node\n'));
});

test('W78-RT M2: the generated workflow, and this repository\'s, start on /gitbills vouch and /valun vouch', () => {
  const both = "(contains(github.event.comment.body, '/valun vouch') || contains(github.event.comment.body, '/gitbills vouch'))";
  assert.ok(renderUnifiedGateActionWorkflow({repo: 'acme/widgets', version: '0.9.20'}).includes(both));
  assert.ok(fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'valun-gate.yml'), 'utf8').includes(both));
  assert.ok(GITBILLS_USAGE.includes('a workflow from an older gate init reads only /valun vouch'));
});

test('W78-RT hygiene: the new sources are plain ASCII', () => {
  for (const rel of ['js/src/gitbills.js', 'js/test/wave78-rt-hardening.test.js', 'python/tests/mount_point_helper.py',
    'python/tests/test_wave78_rt_hardening.py']) {
    assert.ok(/^[\x09\x0a\x0d\x20-\x7e]*$/.test(fs.readFileSync(path.join(ROOT, rel), 'utf8')), `${rel} is plain ASCII`);
  }
});
