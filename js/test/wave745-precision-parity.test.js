// Wave 74.5: 3-way parity of the W74-T1..T7 precision tuning (valun-slop-gate/2) and of valun-gate/1's VOUCHED.td core,
// opt-in fast tracks and known_ai_config_roots, held to spec/vectors/wave745-gate-tuning.json: every expectation there is
// the answer of the server (valun-app lib/pilot/slop-gate.mjs and gate-eval.mjs), this client and the Python client. The
// Python half is python/tests/test_wave745_precision_parity.py; both replay the vectors, and each runs the other live.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {performance} from 'node:perf_hooks';
import {fileURLToPath} from 'node:url';
import * as api from '../src/index.js';
import {canonical, sha256} from '../src/engine_common.js';
import {evaluatePrSlopGate, parseUnifiedDiff} from '../src/slop_gate.js';
import {KNOWN_MAINTENANCE_BOTS, VOUCH_TD_PROTOCOL, evaluateUnifiedPrGate, parseVouchedTd} from '../src/gate.js';
import {gradeMicrotaskSubmission} from '../src/microtask.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const PYTHON_SRC = path.join(ROOT, 'python', 'src');
const VECTORS = JSON.parse(fs.readFileSync(path.join(ROOT, 'spec', 'vectors', 'wave745-gate-tuning.json'), 'utf8'));
const ch = String.fromCodePoint;
const CR = ch(0x0d), LINE_SEP = ch(0x2028), PARA_SEP = ch(0x2029);
const GATE_KEYS = ['decision', 'pass', 'bond_action', 'slop_detected', 'slop_score', 'slop_gate_sha256', 'vouch_td_status', 'vouch_td_sha256', 'gate_sha256'];
const pick = r => Object.fromEntries(GATE_KEYS.filter(k => r[k] !== undefined).map(k => [k, r[k]]));
const NOW = 1796342400000;
const CLEAN = 'diff --git a/src/util.py b/src/util.py\n--- a/src/util.py\n+++ b/src/util.py\n@@ -1 +1,2 @@\n def a(): return 1\n+def b(): return 2\n';

function python(code, input) {
  const r = spawnSync(process.env.PYTHON || 'python', ['-B', '-c', code], {
    cwd: ROOT, input, encoding: 'utf8', timeout: 300_000, windowsHide: true, maxBuffer: 256 * 1024 * 1024,
    env: {...process.env, PYTHONPATH: PYTHON_SRC, PYTHONDONTWRITEBYTECODE: '1', PYTHONIOENCODING: 'utf-8'},
  });
  assert.ifError(r.error);
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}

test('Wave 74.5 vectors: valun-slop-gate/2 W74-T1..T7, the 18 repro shapes and JavaScript text handling, whole results', () => {
  assert.equal(VECTORS.protocol, 'valun-gate-vectors/1');
  const repro = VECTORS.slop_gate.filter(c => c.name.startsWith('repro: '));
  assert.equal(repro.length, 18);
  assert.deepEqual([repro.filter(c => c.label === 'clean').length, repro.filter(c => c.label === 'slop').length], [13, 5]);
  for (const c of VECTORS.slop_gate) {
    const r = evaluatePrSlopGate(c.args);
    assert.deepEqual(r, c.expect, c.name);
    if (c.label) assert.equal(r.verdict, c.label === 'slop' ? 'rejected_slop' : 'clean', c.name);
  }
  // A few of them spelled out.
  const byName = name => VECTORS.slop_gate.find(c => c.name === name).expect;
  assert.deepEqual(byName('T1: a new .claude/ skill is an introduced AI artifact').reason_codes, ['ai_scratch_or_solution_artifact']);
  assert.deepEqual(byName('T3: a lockfile-only change claiming a code fix is bloat').reason_codes, ['lockfile_or_generated_only_bloat']);
  assert.deepEqual(byName('T6: a fake key first never shields a real one after it').reason_codes, ['secret_credential_in_diff']);
  assert.deepEqual(byName('T7: removing assertions from a kept test is sabotage').reason_codes, ['test_assertion_deletion_sabotage']);
  assert.ok(byName('T4: a binary entry whose header holds U+2028 names no file').reason_codes.includes('empty_or_unparseable_diff'));
});

test('Wave 74.5 vectors: parseUnifiedDiff reads binary, rename, mode-only and deleted entries from the git header', () => {
  for (const c of VECTORS.parse) assert.deepEqual(parseUnifiedDiff(c.diff), c.expect, c.name);
  const icon = parseUnifiedDiff('diff --git a/i.png b/i.png\nindex 4..5 100644\nBinary files a/i.png and b/i.png differ\n');
  assert.deepEqual([icon.changedPaths, icon.files[0].isBinary], [['i.png'], true]);
  const moved = parseUnifiedDiff('diff --git a/src/a.ts b/lib/a.ts\nsimilarity index 100%\nrename from src/a.ts\nrename to lib/a.ts\n');
  assert.deepEqual([moved.changedPaths, moved.files[0].renamedFrom, moved.files[0].oldPath], [['lib/a.ts'], 'src/a.ts', 'src/a.ts']);
  // A header holding a raw line break (git quotes such paths) names no file, as on the server.
  for (const stop of [CR, LINE_SEP, PARA_SEP]) {
    assert.deepEqual(parseUnifiedDiff(`diff --git a/x${stop} b/x${stop}\nBinary files a/x and b/x differ\n`).changedPaths, []);
  }
});

test('Wave 74.5 vectors: valun-gate/1 hashes vouch_td_status and vouch_td_sha256 only; fast tracks; known_ai_config_roots', () => {
  for (const c of VECTORS.gate) {
    const r = evaluateUnifiedPrGate(c.args);
    assert.deepEqual(pick(r), c.expect, c.name);
    // The hashed core is the report without gate_sha256, pr_comment and the vouch_td report beside it.
    const {gate_sha256: digest, pr_comment: _comment, vouch_td: report, ...core} = r;
    assert.equal(sha256(canonical(core)), digest, c.name);
    const withList = typeof c.args.vouched_td === 'string';
    assert.equal(report !== undefined, withList, c.name);
    assert.equal(Object.hasOwn(core, 'vouch_td_status') && Object.hasOwn(core, 'vouch_td_sha256'), withList, c.name);
    if (withList) {
      assert.equal(core.vouch_td_sha256, parseVouchedTd(c.args.vouched_td).list_sha256, c.name);
      assert.equal(report.protocol, VOUCH_TD_PROTOCOL);
      assert.notEqual(sha256(canonical({...core, vouch_td: report})), digest, `${c.name}: the report is not hashed`);
    }
  }
  // Off by default: false or null is byte-identical to leaving a flag out.
  const base = {repo: 'acme/widgets', pr_number: 12, pr_author: 'carol', author_association: 'CONTRIBUTOR', diff: CLEAN, now_ms: NOW};
  const plain = JSON.stringify(evaluateUnifiedPrGate(base));
  for (const v of [false, null, undefined]) {
    assert.equal(JSON.stringify(evaluateUnifiedPrGate({...base, fast_track_contributors: v, fast_track_known_bots: v})), plain);
  }
  const r = evaluateUnifiedPrGate({...base, fast_track_contributors: true});
  assert.match(r.pr_comment, /^## Valun PR Gate: Passed \(Returning Contributor, `returning_contributor_exempt`\)$/m);
  assert.match(r.pr_comment, /badge\/gate\.svg\?decision=pass_returning_contributor&/);
  const bot = evaluateUnifiedPrGate({...base, pr_author: 'renovate[bot]', author_association: 'NONE', fast_track_known_bots: true});
  assert.match(bot.pr_comment, /^## Valun PR Gate: Passed \(Known Maintenance Bot, `allowlisted_bot_exempt`\)$/m);
  assert.deepEqual([...KNOWN_MAINTENANCE_BOTS], ['dependabot[bot]', 'renovate[bot]', 'github-actions[bot]', 'pre-commit-ci[bot]',
    'weblate[bot]', 'changeset-bot[bot]', 'mergify[bot]', 'allcontributors[bot]']);
  assert.ok(Object.isFrozen(KNOWN_MAINTENANCE_BOTS));
  assert.equal(api.gate.KNOWN_MAINTENANCE_BOTS, KNOWN_MAINTENANCE_BOTS);
});

test('Wave 74.5 refusals: non-boolean fast-track flags and out-of-bounds known_ai_config_roots (as the server refuses them)', () => {
  assert.ok(VECTORS.refusals.length >= 19);
  for (const c of VECTORS.refusals) {
    assert.throws(() => evaluateUnifiedPrGate(c.args), e => e.code === c.expect.code && e.message === c.expect.message, c.name);
  }
});

test('Wave 74.5 linear time: a hostile 256 KiB diff --git header (raw CR, U+2028, U+2029) through every parser', () => {
  // Before Wave 74.5 the shared header pattern re-scanned the line from every ` b/` (seconds per diff, as on the server).
  for (const stop of [CR, LINE_SEP, PARA_SEP]) {
    const diff = `diff --git a/x${' b/y'.repeat(65_000)}${stop}z\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n`;
    assert.ok(Buffer.byteLength(diff) <= 262_144);
    const t0 = performance.now();
    parseUnifiedDiff(diff);
    evaluatePrSlopGate({repo: 'acme/widgets', title: 'fix: x', body: 'y', diff});
    gradeMicrotaskSubmission({diff});
    evaluateUnifiedPrGate({repo: 'acme/widgets', diff, now_ms: NOW});
    assert.ok(performance.now() - t0 < 1500, `linear-time header parse (${stop.codePointAt(0).toString(16)})`);
  }
});

test('Wave 74.5 parity: Python gives byte-identical results on every vector and on a fast-track x VOUCHED.td matrix', () => {
  const TD = 'mitchellh\n-badguy spam\ncarol\n';
  const matrix = [];
  for (const author of ['MitchellH', 'BadGuy', 'carol', 'zed', 'dependabot[bot]', 'Renovate[bot]', 'evil-bot[bot]']) {
    for (const assoc of ['NONE', 'CONTRIBUTOR', 'OWNER']) {
      for (const bot of [false, true]) {
        for (const flags of [{}, {fast_track_contributors: true, fast_track_known_bots: true}]) {
          const base = {repo: 'acme/widgets', pr_number: 7, pr_author: author, author_association: assoc, author_is_bot: bot, diff: CLEAN, now_ms: NOW, ...flags};
          matrix.push(base, {...base, vouched_td: TD});
        }
      }
    }
  }
  const gateInputs = [...VECTORS.gate.map(c => c.args), ...matrix];
  const js = {
    slop: VECTORS.slop_gate.map(c => evaluatePrSlopGate(c.args)),
    parse: VECTORS.parse.map(c => parseUnifiedDiff(c.diff)),
    gate: gateInputs.map(a => evaluateUnifiedPrGate(a)),
  };
  const py = python([
    'import json, sys',
    'from valun import gate as g, slop_gate as sg',
    'd = json.loads(sys.stdin.buffer.read().decode("utf-8"))',
    'out = {"slop": [sg.evaluate_pr_slop_gate(a) for a in d["slop"]], "parse": [sg.parse_unified_diff(x) for x in d["parse"]],',
    '       "gate": [g.evaluate_unified_pr_gate(**a) for a in d["gate"]]}',
    'sys.stdout.buffer.write(json.dumps(out, ensure_ascii=True).encode("ascii"))',
  ].join('\n'), JSON.stringify({slop: VECTORS.slop_gate.map(c => c.args), parse: VECTORS.parse.map(c => c.diff), gate: gateInputs}));
  assert.deepEqual(py, js);
});

test('Wave 74.5: the repository gate workflow lets no PR comment cancel a gate run', () => {
  const wf = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'valun-gate.yml'), 'utf8');
  // Workflow-level concurrency would put every issue_comment (even one the job skips) in the group, cancelling the gate.
  assert.doesNotMatch(wf, /^concurrency:/m);
  assert.match(wf, /^ {4}if: github\.event_name != 'issue_comment' \|\| \(github\.event\.issue\.pull_request && \(contains\(github\.event\.comment\.body, '\/valun vouch'\) \|\| contains\(github\.event\.comment\.body, '\/gitbills vouch'\)\)\)$/m);
  assert.match(wf, /^ {4}concurrency:\n {6}group: valun-gate-\$\{\{ github\.event\.pull_request\.number \|\| github\.event\.issue\.number \}\}\n {6}cancel-in-progress: \$\{\{ github\.event_name == 'pull_request_target' && github\.event\.action == 'synchronize' \}\}$/m);
  assert.ok(!wf.includes('actions/checkout'));
});

test('Wave 74.5 200-PR multi-ecosystem parity: HTML template comments, pointer derefs, Zig/Elixir extensions, and compat patches match in JS and Python', () => {
  const viteOld = Array.from({length: 9}, (_, i) => `-// old esbuild note ${i}`).join('\n');
  const viteNew = Array.from({length: 9}, (_, i) => `+// new rolldown note ${i}`).join('\n');
  const cases = [
    {
      repo: 'vitejs/vite',
      title: 'chore(optimizer): update outdated esbuild references in scan comments',
      body: '<!-- - Reference the issues it solves (e.g. `fixes #123`). -->\nUpdates stale comments.',
      diff: `diff --git a/packages/vite/src/scan.ts b/packages/vite/src/scan.ts\n--- a/packages/vite/src/scan.ts\n+++ b/packages/vite/src/scan.ts\n@@ -1,9 +1,9 @@\n${viteOld}\n${viteNew}\n`,
    },
    {
      repo: 'curl/curl',
      title: 'fix: off-by-one output length',
      body: 'Fixes #42',
      diff: 'diff --git a/lib/parse.c b/lib/parse.c\n--- a/lib/parse.c\n+++ b/lib/parse.c\n@@ -1 +1 @@\n-*out_len = len;\n+*out_len = len + 1;\n',
    },
    {
      repo: 'ghostty-org/ghostty',
      title: 'fix: terminal crash on resize',
      body: 'Fixes #99',
      diff: 'diff --git a/src/terminal.zig b/src/terminal.zig\n--- a/src/terminal.zig\n+++ b/src/terminal.zig\n@@ -1 +1 @@\n-// old note\n+// updated note\n',
    },
    {
      repo: 'ollama/ollama',
      title: 'build: update upstream patch',
      body: 'Syncs patch context.',
      diff: 'diff --git a/llama/compat/001-hooks.patch b/llama/compat/001-hooks.patch\nnew file mode 100644\n--- /dev/null\n+++ b/llama/compat/001-hooks.patch\n@@ -0,0 +1 @@\n++x\n',
    },
  ];
  const jsOut = cases.map(c => evaluatePrSlopGate(c));
  assert.equal(jsOut[0].slop_detected, false);
  assert.equal(jsOut[1].slop_detected, false);
  assert.equal(jsOut[2].slop_detected, true);
  assert.equal(jsOut[3].slop_detected, false);
  const pyOut = python([
    'import json, sys',
    'from valun import slop_gate as sg',
    'cases = json.loads(sys.stdin.buffer.read().decode("utf-8"))',
    'sys.stdout.buffer.write(json.dumps([sg.evaluate_pr_slop_gate(c) for c in cases], ensure_ascii=True).encode("ascii"))',
  ].join('\n'), JSON.stringify(cases));
  assert.deepEqual(pyOut, jsOut);
});
