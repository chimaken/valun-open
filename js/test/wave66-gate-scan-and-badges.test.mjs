import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {evaluateUnifiedPrGate} from '../src/gate.js';
import {runCli} from '../src/cli.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '../..');

test('Wave 66 JS gate.js emits clickable /badge/gate.svg and /gate?pr= permalink in pr_comment', () => {
  const diff = 'diff --git a/.gitignore b/.gitignore\n--- a/.gitignore\n+++ b/.gitignore\n@@ -1 +1,2 @@\n node_modules/\n+.aider*\n';
  const res = evaluateUnifiedPrGate({
    repo: 'fitzss/valun-open',
    pr_number: 52,
    pr_title: 'Fixes #9',
    pr_body: 'Autonomous fix by RIZQ AI agent',
    diff,
  });
  assert.equal(res.decision, 'reject_slop');
  assert.match(res.pr_comment, /\[!\[Valun PR Gate\]\(https:\/\/valun\.tech\/badge\/gate\.svg\?decision=reject_slop&score=100&repo=fitzss%2Fvalun-open&pr=52\)\]\(https:\/\/valun\.tech\/gate\?pr=fitzss%2Fvalun-open%2352\)/);
  assert.match(res.pr_comment, /\[Live Scorecard\]\(https:\/\/valun\.tech\/gate\?pr=fitzss%2Fvalun-open%2352\)/);
});

test('Wave 66 JS CLI valun gate scan calls POST /pilot/v1/gate/scan-repo with no redirects', async () => {
  const outLines = [];
  const errLines = [];
  const mockFetch = async (url, opts) => {
    assert.equal(url, 'https://valun.tech/pilot/v1/gate/scan-repo');
    assert.equal(opts.method, 'POST');
    assert.equal(opts.redirect, 'error');
    const body = JSON.parse(opts.body);
    assert.deepEqual(body, {repo: 'continuedev/continue', limit: 5, state: 'open'});
    return {
      ok: true,
      status: 200,
      json: async () => ({
        protocol: 'valun-gate-repo-scan/1',
        repo: 'continuedev/continue',
        summary: {total_scanned: 2, slop_flagged: 1, clean_diffs: 1, external_prs: 2},
        prs: [
          {pr_number: 99, slop_detected: true, pass: false, slop_score: 75, author: 'spam-bot', title: 'Add CLAUDE.md', slop_reasons: ['ai_scratch_or_solution_artifact']},
          {pr_number: 100, slop_detected: false, pass: false, slop_score: 0, author: 'alice', title: 'Fix typo in parser', slop_reasons: []},
        ],
        shareable_url: 'https://valun.tech/gate?scan=continuedev%2Fcontinue',
      }),
    };
  };
  const rc = await runCli(['gate', 'scan', '--repo', 'continuedev/continue', '--limit', '5'], {
    out: s => outLines.push(s),
    err: s => errLines.push(s),
    fetchImpl: mockFetch,
  });
  assert.equal(rc, 0);
  assert.equal(errLines.length, 0);
  const joined = outLines.join('\n');
  assert.match(joined, /continuedev\/continue \(2 PRs: 1 slop flagged, 1 clean, 2 external\)/);
  assert.match(joined, /#99 \[SLOP 75\/100\] @spam-bot/);
  assert.match(joined, /Shareable report: https:\/\/valun\.tech\/gate\?scan=continuedev%2Fcontinue/);

  // Invalid repo exits 2 before making network call
  const rcBad = await runCli(['gate', 'scan', '--repo', '../bad'], {
    out: () => {},
    err: () => {},
    fetchImpl: async () => { throw new Error('must not fetch'); },
  });
  assert.equal(rcBad, 2);
});

test('Wave 66 Dogfooding: .github/workflows/valun-gate.yml runs fork-safe composite unified-gate Action', () => {
  const wf = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/valun-gate.yml'), 'utf8');
  assert.match(wf, /pull_request_target:/);
  assert.match(wf, /uses:\s*fitzss\/valun-open@v0\.9\.\d+/);
  assert.match(wf, /mode:\s*'unified-gate'/);
  assert.ok(!wf.includes('actions/checkout'), 'fork-safe unified-gate workflow must not checkout untrusted fork code');
});
