// Wave 73 (JS): the metered audit request commitment for `valun tab call --pr` (tabAuditRequestSha256), the Acceptance
// House observatory (`valun houses`, `valun endorse scorecard`), and the read-only MCP tool valun_houses_scorecard.
// python/tests/test_wave73_houses_and_pr_audit.py pins the same golden values and runs both clients side by side.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test, {after} from 'node:test';
import {runCli} from '../src/cli.js';
import {
  normalizePrRef, cleanTabAuditFocus, tabAuditRequestSha256, TAB_AUDIT_TIERS, createTabChallenge,
  decodeClaimHeader, decodeTabHeader, verifyClaimSpend, verifyTabVoucher,
} from '../src/tab.js';
import {
  HOUSES_DEFAULT_SERVER, SCORECARD_PROTOCOL, housesServerOrigin, housesScorecardUrl, underwriterBadgeMarkdown,
  formatScorecardSummary,
} from '../src/endorse.js';
import {
  GATE_TOOL_NAMES, gateMcpTools, housesScorecardMcpTool, dispatchFlagshipMcpTool, fetchHousesScorecard,
  HousesScorecardError, HOUSES_SCORECARD_MAX_BYTES,
} from '../src/flagship_mcp.js';
import {canonical, sha256} from '../src/engine_common.js';
import * as api from '../src/index.js';

const SECRET = '11'.repeat(32);
const DIFF = 'diff --git a/README.md b/README.md\n+hello\n';
const DIFF_SHA = '910207d3b7f8572e6ea3f689d1176fc062337c514fc3bae54b20a2be9e8065f6';
// Golden request commitments (identical in the Python test): sha256(canonical_ascii(...)).
const GOLDEN = {
  diff_fast: '30081b160b7f21301e83827259d163d1f358f2ee833763add009ff64140c6e9a',
  diff_deep_focus: 'f3872084826441cfc4b9b817fea634531c3f6008342c9f824d46e16b8355e28f',
  pr_fast: '67b164cfe605a539fc193b21b982806d62e441ae8308c9442a9063a8710925e2',
  pr_deep_focus: '336853e3698c8d5d674827d4bfcf3051a5baa1a9feae2fa6f21782b45b13c6b8',
};
const PR_REF_CASES = [
  ['owner/repo#12', 'owner/repo#12'],
  ['Owner/Repo#12', 'owner/repo#12'],
  ['https://github.com/Owner/Repo.js/pull/7', 'owner/repo.js#7'],
  ['https://github.com/fitzss/valun-open/pull/43/', 'fitzss/valun-open#43'],
  ['a/b#10000000', 'a/b#10000000'],
];
const PR_REF_REFUSED = [
  'owner/repo#0', 'owner/repo#01', 'owner/repo#10000001', 'owner/repo', 'owner#1', './repo#1', 'owner/..#1',
  ' owner/repo#1', 'owner/repo#1 ', 'http://github.com/o/r/pull/1', 'https://www.github.com/o/r/pull/1',
  'https://github.com/o/r/pull/1?x=1', 'https://github.com/o/r/pull/1#x', 'https://github.com/o/r/issues/1',
  'o/r/pull/1', 'own er/repo#1', 'o/r#1#2', 'x'.repeat(190) + '/r#1', '',
];
const FOCUS_CASES = [
  ['   check   commit ' + 'a'.repeat(64) + '   ', 'check commit [REDACTED]'],
  ['auth\n\tflow\x00\x7f!', 'auth flow !'],
  ['a\u{202e}b\u{00a0}\u{00a0}c', 'ab c'],
  ['\u{feff} lead \u{3000}', 'lead'],
  ['h' + 'A'.repeat(64) + ' ' + 'B'.repeat(64) + '.' + 'c'.repeat(64), 'h' + 'A'.repeat(64) + ' [REDACTED].[REDACTED]'],
  ['B'.repeat(64) + '_' + 'c'.repeat(64), 'B'.repeat(64) + '_' + 'c'.repeat(64)],
  ['x'.repeat(199) + ' yz', 'x'.repeat(199)],
  ['x'.repeat(199) + '\u{1f680}', 'x'.repeat(199)],
  ['x'.repeat(198) + '\u{1f680}', 'x'.repeat(198) + '\u{1f680}'],
  ['', ''],
];
const SCORECARD = {
  protocol: 'valun-underwriter-scorecard/1', canonical_url: 'https://gitbills.com/circulate', filter_handle: null,
  summary: {underwriter_count: 3, total_vouches: 37, total_resolved: 31, total_merged: 22, total_verified_slop_defaults: 6, total_post_merge_reverted: 1, suspended_underwriters: 1},
  independent: {underwriter_count: 1, underwriters: [{underwriter_handle: 'alice-house', evidence_group: 'independent', vouch_count: 6, merge_rate_pct: 100, verified_default_rate_pct: 0, realized_default_bps: 0, circuit_breaker_status: 'veteran', vouch_capacity_multiplier_bps: 15000, vouch_capacity_multiplier: 1.5, par_pricing: {qualified_transfer_count: 2, face_weighted_pct_of_face: 97.5, face_weighted_pct_display: '97.5%', par_status: 'discounted', implied_pct_of_face: 97.5}, advisory_underwriting_tier: 'high_standing'}]},
  operator_and_team: {underwriter_count: 1, underwriters: [{underwriter_handle: 'ops-house', evidence_group: 'operator_and_team', vouch_count: 4, merge_rate_pct: 66.67, verified_default_rate_pct: 33.33, realized_default_bps: 3333, circuit_breaker_status: 'caution_throttled', vouch_capacity_multiplier_bps: 5000, vouch_capacity_multiplier: 0.5, par_pricing: {qualified_transfer_count: 0, face_weighted_pct_of_face: null, face_weighted_pct_display: null, par_status: 'unpriced'}, advisory_underwriting_tier: 'watch'}]},
  unknown: {underwriter_count: 1, underwriters: [{underwriter_handle: 'slop-house', evidence_group: 'unknown', vouch_count: 27, merge_rate_pct: 72, verified_default_rate_pct: 28, realized_default_bps: 2800, circuit_breaker_status: 'suspended_circuit_breaker', vouch_capacity_multiplier_bps: 0, vouch_capacity_multiplier: 0, par_pricing: {qualified_transfer_count: 1, face_weighted_pct_of_face: 100, face_weighted_pct_display: '100%', par_status: 'at_par'}, advisory_underwriting_tier: 'restricted'}]},
  recent_outcomes: [], tracker_mutated: false,
};
const SCORECARD_TABLE = [
  'Acceptance Houses: 3 underwriters, 37 vouches, 22/31 merged, 6 verified slop defaults, 1 suspended',
  '  GROUP              HOUSE         VOUCHES  MERGE%  FAULT_BPS  BREAKER                    CAPACITY  PAR_250',
  '  independent        @alice-house        6    100%          0  veteran                        1.5x  97.5% of face (discounted)',
  '  operator_and_team  @ops-house          4  66.67%       3333  caution_throttled              0.5x  unpriced',
  '  unknown            @slop-house        27     72%       2800  suspended_circuit_breaker        0x  100% of face (at_par)',
].join('\n');

function aliceScorecard() {
  const alice = SCORECARD.independent.underwriters[0];
  return {
    ...SCORECARD, filter_handle: 'alice-house',
    summary: {underwriter_count: 1, total_vouches: 6, total_resolved: 6, total_merged: 6, total_verified_slop_defaults: 0, total_post_merge_reverted: 0, suspended_underwriters: 0},
    independent: {underwriter_count: 1, underwriters: [alice]},
    operator_and_team: {underwriter_count: 0, underwriters: []},
    unknown: {underwriter_count: 0, underwriters: []},
  };
}

// One local server: the scorecard (GET, with failure modes) and the metered audit tool (POST, 402 then pay), which
// recomputes deliverable_sha256 from the body it receives, as valun-app's tab-clearing does.
async function startMock() {
  const state = {mode: 'ok', requests: [], redirectHit: false};
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const url = new URL(req.url, 'http://127.0.0.1');
      state.requests.push({method: req.method, path: req.url, headers: req.headers, body: raw ? JSON.parse(raw) : null});
      const json = (status, obj, extra = {}) => {
        const b = Buffer.from(JSON.stringify(obj));
        res.writeHead(status, {'content-type': 'application/json', 'content-length': b.length, ...extra});
        res.end(b);
      };
      if (req.method === 'GET' && url.pathname === '/landing') { state.redirectHit = true; return json(200, SCORECARD); }
      if (req.method === 'GET' && url.pathname === '/pilot/v1/endorse/scorecard') {
        if (state.mode === 'redirect') { res.writeHead(302, {location: '/landing', 'content-length': 0}); return res.end(); }
        if (state.mode === 'error404') return json(404, {error: 'not_found'});
        if (state.mode === 'not_scorecard') return json(200, {protocol: 'something-else/1'});
        if (state.mode === 'bad_json') { res.writeHead(200, {'content-type': 'application/json'}); return res.end('{"protocol":'); }
        if (state.mode === 'array') return json(200, [SCORECARD]);
        if (state.mode === 'unsafe_number') { res.writeHead(200, {'content-type': 'application/json'}); return res.end('{"protocol":"valun-underwriter-scorecard/1","n":1e400}'); }
        if (state.mode === 'deep') { res.writeHead(200, {'content-type': 'application/json'}); return res.end('{"protocol":"valun-underwriter-scorecard/1","d":' + '['.repeat(70) + ']'.repeat(70) + '}'); }
        if (state.mode === 'huge') {
          res.writeHead(200, {'content-type': 'application/json'});
          return res.end('{"protocol":"valun-underwriter-scorecard/1","pad":"' + 'x'.repeat(HOUSES_SCORECARD_MAX_BYTES) + '"}');
        }
        return json(200, url.searchParams.get('handle') === 'alice-house' ? aliceScorecard() : SCORECARD);
      }
      if (req.method === 'POST' && url.pathname === '/pilot/v1/tabs/tools/audit') {
        const body = raw ? JSON.parse(raw) : {};
        const challenge = createTabChallenge({payee_handle: 'valun-auditor', unit_price: 50_000, mandate_cap: 5_000_000, tab_id: 'vtab_0123456789abcdef'});
        const claimHdr = req.headers['x-valun-claim'], tabHdr = req.headers['x-valun-tab'];
        if (!claimHdr && !tabHdr) return json(402, {challenge});
        if (state.mode === 'reject_paid') return json(409, {error: 'deliverable_mismatch'});
        const expected = tabAuditRequestSha256({
          tier: body.tier ?? 'fast', focus: body.focus ?? '',
          ...(body.pr_ref !== undefined ? {pr_ref: body.pr_ref} : {diff: body.diff}),
        });
        const paid = claimHdr ? decodeClaimHeader(claimHdr) : decodeTabHeader(tabHdr);
        const ok = claimHdr ? verifyClaimSpend(paid) : verifyTabVoucher(paid);
        if (!ok || paid.deliverable_sha256 !== expected) return json(409, {error: 'deliverable_mismatch'});
        if (body.tier === 'deep') {
          return json(202, {job: {job_id: 'vda_0123456789abcdef', status: 'queued', pre_audit: {security_signals: {risk_score: 7}}}});
        }
        const result = {audit: {verdict: 'clean', secret_findings: [], sensitive_paths: []}, pr_ref: body.pr_ref ?? null};
        return json(200, {result, receipt: {protocol: 'valun-deliverable/1', deliverable_sha256: sha256(canonical(result))}});
      }
      return json(404, {error: 'not_found'});
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  state.base = `http://127.0.0.1:${server.address().port}`;
  state.close = () => new Promise(resolve => server.close(resolve));
  return state;
}

async function cli(argv, fetchImpl = globalThis.fetch) {
  const out = [], err = [];
  const rc = await runCli(argv, {out: s => out.push(String(s)), err: s => err.push(String(s)), fetchImpl});
  return {rc, out: out.join('\n'), err: err.join('\n')};
}

// Public commands must not touch the developer's real profile: point VALUN_HOME at a folder that does not exist.
async function withEnv(vars, fn) {
  const saved = {};
  for (const k of Object.keys(vars)) { saved[k] = process.env[k]; if (vars[k] === undefined) delete process.env[k]; else process.env[k] = vars[k]; }
  try { return await fn(); } finally {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
}
const TEMP_DIRS = [];
const tempDir = prefix => { const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix)); TEMP_DIRS.push(dir); return dir; };
after(() => { for (const dir of TEMP_DIRS) fs.rmSync(dir, {recursive: true, force: true}); });
const freshHome = () => path.join(tempDir('valun-w73-'), 'home');

test('Wave 73: tabAuditRequestSha256 golden parity for diff and pr_ref modes', () => {
  assert.deepEqual([...TAB_AUDIT_TIERS], ['fast', 'deep']);
  assert.equal(sha256(DIFF), DIFF_SHA);
  // The spec's literal canonical ASCII bytes, independent of either helper.
  assert.equal(sha256('{"diff_sha256":"' + DIFF_SHA + '","focus":"","tier":"fast"}'), GOLDEN.diff_fast);
  assert.equal(sha256('{"focus":"","pr_ref":"owner/repo#12","tier":"fast"}'), GOLDEN.pr_fast);
  assert.equal(tabAuditRequestSha256({diff: DIFF}), GOLDEN.diff_fast);
  assert.equal(tabAuditRequestSha256({diff: DIFF, tier: 'fast', focus: ''}), GOLDEN.diff_fast);
  assert.equal(tabAuditRequestSha256({tier: 'deep', diff: DIFF, focus: 'check auth'}), GOLDEN.diff_deep_focus);
  assert.equal(tabAuditRequestSha256({tier: 'deep', diff_sha256: DIFF_SHA, focus: 'check auth'}), GOLDEN.diff_deep_focus);
  assert.equal(tabAuditRequestSha256({pr_ref: 'owner/repo#12'}), GOLDEN.pr_fast);
  assert.equal(tabAuditRequestSha256({pr_ref: 'https://github.com/Owner/Repo/pull/12', tier: null, focus: null}), GOLDEN.pr_fast);
  assert.equal(tabAuditRequestSha256({tier: 'deep', pr_ref: 'fitzss/valun-open#43', focus: 'check commit [REDACTED]'}), GOLDEN.pr_deep_focus);
  assert.equal(tabAuditRequestSha256({tier: 'deep', pr_ref: 'fitzss/valun-open#43', focus: 'check commit [REDACTED]'}),
    sha256(canonical({focus: 'check commit [REDACTED]', pr_ref: 'fitzss/valun-open#43', tier: 'deep'})));
  assert.notEqual(GOLDEN.pr_fast, GOLDEN.diff_fast);
  for (const bad of [
    {pr_ref: 'owner/repo#12', diff: DIFF}, {pr_ref: 'owner/repo#12', diff_sha256: DIFF_SHA}, {diff: DIFF, diff_sha256: DIFF_SHA},
    {}, {tier: 'slow', diff: DIFF}, {diff: DIFF, focus: 7}, {diff_sha256: DIFF_SHA.toUpperCase()}, {diff: 5},
    {pr_ref: 'owner/repo#0'}, {pr_ref: 'http://github.com/o/r/pull/1'},
  ]) assert.throws(() => tabAuditRequestSha256(bad), Error, JSON.stringify(bad));
  assert.throws(() => tabAuditRequestSha256(null));
  assert.throws(() => tabAuditRequestSha256([]));
});

test('Wave 73: normalizePrRef mirrors the server parsePrRef and cleanTabAuditFocus is pinned', () => {
  for (const [input, want] of PR_REF_CASES) assert.equal(normalizePrRef(input), want, input);
  for (const bad of PR_REF_REFUSED) assert.throws(() => normalizePrRef(bad), /invalid pr_ref/, JSON.stringify(bad));
  for (const bad of [null, undefined, 12, {}]) assert.throws(() => normalizePrRef(bad), /invalid pr_ref/);
  for (const [input, want] of FOCUS_CASES) {
    assert.equal(cleanTabAuditFocus(input), want, JSON.stringify(input));
    assert.equal(cleanTabAuditFocus(cleanTabAuditFocus(input)), want, 'idempotent');
  }
  assert.equal(cleanTabAuditFocus('a' + String.fromCharCode(0xd800) + 'b'), 'a\u{fffd}b');
  assert.equal(cleanTabAuditFocus(null), '');
  assert.equal(cleanTabAuditFocus(42), '');
});

test('Wave 73: underwriterBadgeMarkdown, housesServerOrigin and formatScorecardSummary', () => {
  assert.equal(HOUSES_DEFAULT_SERVER, 'https://gitbills.com');
  assert.equal(underwriterBadgeMarkdown('alice-house'),
    '[![GitBills Underwriter](https://gitbills.com/badge/underwriter/alice-house.svg)](https://gitbills.com/houses?handle=alice-house)');
  assert.equal(underwriterBadgeMarkdown('alice-house', {server: 'http://127.0.0.1:8787/'}),
    '[![GitBills Underwriter](http://127.0.0.1:8787/badge/underwriter/alice-house.svg)](http://127.0.0.1:8787/houses?handle=alice-house)');
  for (const bad of ['Alice', 'ab', 'a'.repeat(25), '9house', 'alice house', 'alice/../x', '']) {
    assert.throws(() => underwriterBadgeMarkdown(bad), /handle must be/, bad);
  }
  assert.throws(() => underwriterBadgeMarkdown('alice-house', {server: 'http://gitbills.com'}), /lowercase https/);
  for (const [input, want] of [
    ['https://gitbills.com', 'https://gitbills.com'], ['https://gitbills.com//', 'https://gitbills.com'],
    ['https://valun.tech:8443', 'https://valun.tech:8443'], ['http://localhost:3847', 'http://localhost:3847'],
    ['http://127.0.0.1:9/', 'http://127.0.0.1:9'], ['http://[::1]:7', 'http://[::1]:7'], ['https://176.9.15.237', 'https://176.9.15.237'],
  ]) assert.equal(housesServerOrigin(input), want);
  for (const bad of [
    'http://gitbills.com', 'http://10.0.0.5', 'http://127.0.0.2', 'http://localhost.', 'https://GitBills.com',
    'https://gitbills.com/pilot', 'https://gitbills.com?x=1', 'https://gitbills.com#x', 'https://user:pw@gitbills.com',
    'https://gitbills.com:0', 'https://gitbills.com:65536', 'https://0x7f.1', 'https://1.2.3', 'https://[::1]', 'ftp://gitbills.com',
    'https://gitbills.com\\@evil.com', ' https://gitbills.com', 'https://gitb\u{0131}lls.com', '', null, 42,
  ]) assert.throws(() => housesServerOrigin(bad), /lowercase https/, String(bad));
  assert.equal(housesScorecardUrl(), 'https://gitbills.com/pilot/v1/endorse/scorecard');
  assert.equal(housesScorecardUrl({server: 'http://localhost:1/', handle: 'alice-house'}), 'http://localhost:1/pilot/v1/endorse/scorecard?handle=alice-house');
  assert.throws(() => housesScorecardUrl({handle: 'Alice'}), /handle must be/);

  assert.equal(formatScorecardSummary(SCORECARD), SCORECARD_TABLE);
  assert.equal(formatScorecardSummary({}),
    'Acceptance Houses: 0 underwriters, 0 vouches, 0/0 merged, 0 verified slop defaults, 0 suspended\n  (no underwriters yet)');
  assert.equal(formatScorecardSummary(null), formatScorecardSummary({}));
  // Terminal escapes from the server never reach the screen; every line is printable ASCII.
  const evil = formatScorecardSummary({unknown: {underwriters: [{underwriter_handle: 'x\x1b]52;c;ZXZpbA==\x07\x1b[31m\u{1f680}', circuit_breaker_status: '\x9b2J', vouch_count: true}]}});
  assert.doesNotMatch(evil, /[\x1b\x07\x9b]/);
  assert.match(evil, /@x\?\]52;c;ZXZpbA==\?\?\[31m\? +\? /);
  for (const line of evil.split('\n')) assert.match(line, /^[\x20-\x7e]*$/);
  const many = {independent: {underwriters: Array.from({length: 53}, (_, i) => ({underwriter_handle: `house-${i}`, vouch_count: i}))}};
  const lines = formatScorecardSummary(many).split('\n');
  assert.equal(lines.length, 1 + 1 + 50 + 1);
  assert.equal(lines.at(-1), '  ... and 3 more (--json lists every house)');
  // Exported from the package entry too.
  for (const name of ['tabAuditRequestSha256', 'normalizePrRef', 'cleanTabAuditFocus', 'underwriterBadgeMarkdown',
    'formatScorecardSummary', 'housesServerOrigin', 'housesScorecardUrl', 'fetchHousesScorecard', 'housesScorecardMcpTool']) {
    assert.equal(typeof api[name], 'function', name);
  }
  assert.equal(api.tab.tabAuditRequestSha256, tabAuditRequestSha256);
  assert.equal(api.endorse.formatScorecardSummary, formatScorecardSummary);
});

test('Wave 73: endorse.js and tab.js stay browser-safe (no Node built-ins)', () => {
  for (const rel of ['../src/endorse.js', '../src/tab.js', '../src/flagship_mcp.js']) {
    const src = fs.readFileSync(new URL(rel, import.meta.url), 'utf8');
    assert.doesNotMatch(src, /['"]node:|\brequire\(|\bprocess\.|\bBuffer\b/, rel);
    assert.match(src, /^[\x00-\x7f]*$/, `${rel} is ASCII source`);
  }
});

test('Wave 73 CLI: valun houses --json, --handle --badge, endorse scorecard alias, and refusals (local server)', async () => {
  const mock = await startMock();
  try {
    await withEnv({VALUN_HOME: freshHome(), VALUN_SERVER: undefined, VALUN_PROFILE: undefined}, async () => {
      const r1 = await cli(['houses', '--json', '--server', mock.base]);
      assert.equal(r1.rc, 0, r1.err);
      assert.deepEqual(JSON.parse(r1.out), SCORECARD);
      const get1 = mock.requests.at(-1);
      assert.equal(get1.method, 'GET');
      assert.equal(get1.path, '/pilot/v1/endorse/scorecard');
      assert.equal(get1.headers.accept, 'application/json');
      assert.equal(get1.headers['user-agent'], 'valun-houses');
      assert.equal(get1.headers.authorization, undefined);

      const badge = `[![GitBills Underwriter](${mock.base}/badge/underwriter/alice-house.svg)](${mock.base}/houses?handle=alice-house)`;
      const r2 = await cli(['houses', '--handle', 'alice-house', '--badge', '--server', mock.base + '/']);
      assert.equal(r2.rc, 0, r2.err);
      assert.equal(mock.requests.at(-1).path, '/pilot/v1/endorse/scorecard?handle=alice-house');
      assert.equal(r2.out, `${formatScorecardSummary(aliceScorecard())}\nREADME badge (Markdown):\n${badge}`);
      assert.match(r2.out, /^ {2}independent {2}@alice-house {8}6 {4}100% {10}0 {2}veteran {6}1\.5x {2}97\.5% of face \(discounted\)$/m);

      const r3 = await cli(['endorse', 'scorecard', '--handle', 'alice-house', '--badge', '--json', '--server', mock.base]);
      assert.equal(r3.rc, 0, r3.err);
      assert.deepEqual(JSON.parse(r3.out), {...aliceScorecard(), badge_markdown: badge});
      const r4 = await cli(['endorse', 'scorecard', '--server', mock.base]);
      assert.equal(r4.rc, 0, r4.err);
      assert.equal(r4.out, SCORECARD_TABLE);

      const before = mock.requests.length;
      for (const [argv, pattern] of [
        [['houses', '--handle', 'Alice-House', '--server', mock.base], /--handle must be 3 to 24 lowercase/],
        [['houses', '--handle', 'al', '--server', mock.base], /--handle must be 3 to 24 lowercase/],
        [['houses', '--handle', 'alice-house&x=1', '--server', mock.base], /--handle must be 3 to 24 lowercase/],
        [['endorse', 'scorecard', '--handle', '../etc', '--server', mock.base], /--handle must be 3 to 24 lowercase/],
        [['houses', '--badge', '--server', mock.base], /--badge needs --handle/],
        [['houses', '--server', 'http://gitbills.com'], /--server must be a lowercase https:\/\/ origin/],
        [['houses', '--server', 'http://192.0.2.1:8080'], /--server must be a lowercase https:\/\/ origin/],
        [['houses', '--server', `${mock.base}/pilot`], /--server must be a lowercase https:\/\/ origin/],
      ]) {
        const r = await cli(argv);
        assert.equal(r.rc, 2, argv.join(' '));
        assert.match(r.err, pattern);
        assert.equal(r.out, '');
      }
      assert.equal(mock.requests.length, before, 'refusals send nothing');

      mock.mode = 'redirect';
      const r5 = await cli(['houses', '--server', mock.base]);
      assert.equal(r5.rc, 1);
      assert.match(r5.err, /Redirects are refused/);
      assert.equal(mock.redirectHit, false);
      mock.mode = 'error404';
      const r6 = await cli(['houses', '--server', mock.base]);
      assert.equal(r6.rc, 1);
      assert.match(r6.err, /scorecard request failed \(HTTP 404\)/);
      mock.mode = 'bad_json';
      const r7 = await cli(['houses', '--json', '--server', mock.base]);
      assert.equal(r7.rc, 1);
      assert.match(r7.err, /invalid JSON/);
      assert.equal(r7.out, '');
      mock.mode = 'ok';
    });
  } finally {
    await mock.close();
  }
});

test('Wave 73 CLI: houses server precedence (--server, profile, VALUN_SERVER, gitbills.com) never creates VALUN_HOME', async () => {
  const mock = await startMock();
  try {
    const home = freshHome();
    const seen = [];
    const capture = async url => { seen.push(url); return new Response(JSON.stringify(SCORECARD), {status: 200}); };
    await withEnv({VALUN_HOME: home, VALUN_SERVER: undefined, VALUN_PROFILE: undefined}, async () => {
      const r1 = await cli(['houses', '--json'], capture);
      assert.equal(r1.rc, 0, r1.err);
      assert.deepEqual(seen, ['https://gitbills.com/pilot/v1/endorse/scorecard']);
      assert.equal(fs.existsSync(home), false, 'valun houses never creates VALUN_HOME');

      await withEnv({VALUN_SERVER: mock.base}, async () => {
        const r2 = await cli(['houses', '--json']);
        assert.equal(r2.rc, 0, r2.err);
        assert.equal(mock.requests.at(-1).path, '/pilot/v1/endorse/scorecard');
      });

      fs.mkdirSync(path.join(home, 'profiles'), {recursive: true});
      fs.writeFileSync(path.join(home, 'profiles', 'default.json'), JSON.stringify({server: mock.base, secret: 'aa'.repeat(32), agent_token: 'vpa_TEST-ONLY'}));
      await withEnv({VALUN_SERVER: 'https://valun.tech'}, async () => {
        const count = mock.requests.length;
        const r3 = await cli(['houses', '--handle', 'alice-house', '--json']);
        assert.equal(r3.rc, 0, r3.err);
        assert.equal(mock.requests.length, count + 1, "this profile's own server wins over VALUN_SERVER");
        assert.doesNotMatch(r3.out + r3.err, /vpa_TEST-ONLY|aaaaaaaa/);
      });
      seen.length = 0;
      const r4 = await cli(['houses', '--json', '--server', 'https://valun.tech'], capture);
      assert.equal(r4.rc, 0, r4.err);
      assert.deepEqual(seen, ['https://valun.tech/pilot/v1/endorse/scorecard']);

      fs.writeFileSync(path.join(home, 'profiles', 'default.json'), JSON.stringify({server: 'http://evil.example'}));
      const r5 = await cli(['houses'], capture);
      assert.equal(r5.rc, 2);
      assert.match(r5.err, /this profile's server must be a lowercase https/);
    });
  } finally {
    await mock.close();
  }
});

test('Wave 73 CLI: valun tab call --pr pays for {pr_ref} with a claim or voucher bound to the pr_ref commitment', async () => {
  const mock = await startMock();
  try {
    await withEnv({VALUN_HOME: freshHome(), VALUN_SIGNING_SECRET: undefined}, async () => {
      const url = `${mock.base}/pilot/v1/tabs/tools/audit`;
      const r1 = await cli(['tab', 'call', url, '--pr', 'owner/repo#12', '--claim-id', 'vend_0123456789abcdef',
        '--issuer', 'issuer-a', '--handle', 'spender-b', '--secret-key', SECRET, '--max-price', '100000', '--json']);
      assert.equal(r1.rc, 0, r1.err);
      const [first, second] = mock.requests.slice(-2);
      assert.deepEqual(first.body, {pr_ref: 'owner/repo#12'});
      assert.deepEqual(second.body, {pr_ref: 'owner/repo#12'});
      assert.equal(first.headers['x-valun-claim'], undefined);
      const claim = decodeClaimHeader(second.headers['x-valun-claim']);
      assert.equal(verifyClaimSpend(claim), true);
      assert.equal(claim.deliverable_sha256, GOLDEN.pr_fast);
      assert.equal(claim.claim_id, 'vend_0123456789abcdef');
      assert.equal(claim.spender_handle, 'spender-b');
      const summary = JSON.parse(r1.out);
      assert.equal(summary.pr_ref, 'owner/repo#12');
      assert.equal(summary.receipt_verified, true);
      assert.equal(summary.verdict, 'clean');
      assert.doesNotMatch(r1.out + r1.err, new RegExp(SECRET));

      // Direct voucher, deep tier, URL form and focus: the same commitment the server recomputes.
      const r2 = await cli(['tab', 'call', url, '--pr', 'https://github.com/FitzSS/Valun-Open/pull/43', '--deep',
        '--focus', '  check   commit ' + 'b'.repeat(64) + ' ', '--secret-key', SECRET, '--max-price', '100000', '--json']);
      assert.equal(r2.rc, 0, r2.err);
      const paid = mock.requests.at(-1);
      assert.deepEqual(paid.body, {pr_ref: 'fitzss/valun-open#43', tier: 'deep', focus: 'check commit [REDACTED]'});
      const voucher = decodeTabHeader(paid.headers['x-valun-tab']);
      assert.equal(voucher.deliverable_sha256, GOLDEN.pr_deep_focus);
      const deep = JSON.parse(r2.out);
      assert.equal(deep.pr_ref, 'fitzss/valun-open#43');
      assert.equal(deep.job_id, 'vda_0123456789abcdef');

      // Diff mode keeps its commitment (and never sends pr_ref).
      const diffFile = path.join(tempDir('valun-w73-diff-'), 'change.diff');
      fs.writeFileSync(diffFile, DIFF);
      const r3 = await cli(['tab', 'call', url, '--diff-file', diffFile, '--secret-key', SECRET, '--max-price', '100000', '--json']);
      assert.equal(r3.rc, 0, r3.err);
      assert.deepEqual(mock.requests.at(-1).body, {diff: DIFF});
      assert.equal(decodeTabHeader(mock.requests.at(-1).headers['x-valun-tab']).deliverable_sha256, GOLDEN.diff_fast);
      assert.equal(JSON.parse(r3.out).pr_ref, undefined);

      const before = mock.requests.length;
      for (const [argv, pattern] of [
        [['tab', 'call', url, '--pr', 'owner/repo#12', '--diff-file', diffFile], /--pr cannot be combined with --diff-file or --demo-diff/],
        [['tab', 'call', url, '--pr', 'owner/repo#12', '--demo-diff'], /--pr cannot be combined/],
        [['tab', 'call', url, '--pr', 'owner/repo#0'], /--pr must be owner\/repo#N/],
        [['tab', 'call', url, '--pr', 'http://github.com/o/r/pull/1'], /--pr must be owner\/repo#N/],
        [['tab', 'call', url, '--pr', 'o/..#1'], /--pr must be owner\/repo#N/],
        [['tab', 'call', url], /requires --diff-file FILE, --demo-diff, or --pr OWNER\/REPO#N/],
        [['tab', 'call', 'http://192.0.2.1/pilot/v1/tabs/tools/audit', '--pr', 'owner/repo#12'], /HTTPS \(or loopback HTTP\)/],
      ]) {
        const r = await cli(argv);
        assert.equal(r.rc, 2, argv.join(' '));
        assert.match(r.err, pattern);
      }
      assert.equal(mock.requests.length, before, 'refusals send nothing');

      mock.mode = 'reject_paid';
      const r4 = await cli(['tab', 'call', url, '--pr', 'owner/repo#12', '--secret-key', SECRET, '--max-price', '100000']);
      assert.equal(r4.rc, 2);
      assert.match(r4.err, /metered tab call refused \(HTTP 409\)/);
      mock.mode = 'ok';
    });
  } finally {
    await mock.close();
  }
});

test('Wave 73 MCP: valun_houses_scorecard schema, gate toolset, and execution (local server)', async () => {
  // Wave 75: valun_triage_repo follows it as the sixth gate tool; Wave 77: valun_pr_preflight as the seventh; Wave 78:
  // valun_repo_policy as the eighth.
  assert.deepEqual([...GATE_TOOL_NAMES], ['valun_pr_gate_evaluate', 'valun_endorse_verify', 'valun_bond_check', 'gitbills_audit_pr', 'valun_houses_scorecard', 'valun_triage_repo', 'valun_pr_preflight', 'valun_repo_policy']);
  assert.deepEqual(gateMcpTools().map(t => t.name), [...GATE_TOOL_NAMES]);
  const tool = housesScorecardMcpTool();
  assert.deepEqual(gateMcpTools().find(t => t.name === 'valun_houses_scorecard'), tool);
  assert.equal(tool.name, 'valun_houses_scorecard');
  assert.deepEqual(tool.annotations, {readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true});
  assert.deepEqual(Object.keys(tool.inputSchema.properties), ['handle', 'server']);
  assert.deepEqual(tool.inputSchema.required, []);
  assert.equal(tool.inputSchema.additionalProperties, false);
  assert.equal(tool.inputSchema.properties.server.default, 'https://gitbills.com');
  const serverPattern = new RegExp(tool.inputSchema.properties.server.pattern);
  assert.ok(serverPattern.test('https://gitbills.com') && serverPattern.test('http://127.0.0.1:8080/'));
  assert.ok(!serverPattern.test('http://gitbills.com') && !serverPattern.test('https://gitbills.com/x'));
  assert.ok(new RegExp(tool.inputSchema.properties.handle.pattern).test('alice-house'));
  tool.inputSchema.properties.handle.pattern = 'mutated';
  assert.notEqual(housesScorecardMcpTool().inputSchema.properties.handle.pattern, 'mutated', 'fresh schema copies');

  const mock = await startMock();
  try {
    const all = await dispatchFlagshipMcpTool('valun_houses_scorecard', {server: mock.base}, {allowedServers: [mock.base]});
    assert.equal(all.isError, false);
    assert.deepEqual(all.structuredContent, SCORECARD);
    assert.deepEqual(JSON.parse(all.content[0].text), SCORECARD);
    assert.equal(mock.requests.at(-1).path, '/pilot/v1/endorse/scorecard');

    const one = await dispatchFlagshipMcpTool('valun_houses_scorecard', {server: mock.base + '/', handle: 'alice-house'}, {allowedServers: [mock.base]});
    assert.equal(one.isError, false);
    assert.deepEqual(one.structuredContent, {...aliceScorecard(),
      badge_markdown: `[![GitBills Underwriter](${mock.base}/badge/underwriter/alice-house.svg)](${mock.base}/houses?handle=alice-house)`});
    assert.equal(mock.requests.at(-1).path, '/pilot/v1/endorse/scorecard?handle=alice-house');

    // W73-08: Without operator allowlisting, arbitrary internal/unlisted servers are refused fail-closed before any request.
    for (const badSrv of [mock.base, 'https://internal.corp', 'https://169.254.169.254']) {
      const blocked = await dispatchFlagshipMcpTool('valun_houses_scorecard', {server: badSrv});
      assert.equal(blocked.isError, true, badSrv);
      assert.equal(blocked.structuredContent.error, 'bad_arguments');
      assert.match(blocked.structuredContent.message, /allowlist/);
    }

    const before = mock.requests.length;
    for (const [args, message] of [
      [{handle: 'Alice'}, /handle must be/],
      [{handle: 12, server: mock.base}, /handle must be/],
      [{server: 'http://gitbills.com'}, /lowercase https/],
      [{server: 'https://user@gitbills.com'}, /lowercase https/],
      [{server: `${mock.base}/pilot/v1`}, /lowercase https/],
      [{server: 42}, /lowercase https/],
      [{server: mock.base, extra: true}, /takes only handle and server/],
      [[1], /takes only handle and server/],
    ]) {
      const r = await dispatchFlagshipMcpTool('valun_houses_scorecard', args, {allowedServers: [mock.base]});
      assert.equal(r.isError, true, JSON.stringify(args));
      assert.equal(r.structuredContent.error, 'bad_arguments');
      assert.match(r.structuredContent.message, message);
    }
    assert.equal(mock.requests.length, before, 'refusals send nothing');

    for (const [mode, code] of [['redirect', 'redirect_refused'], ['error404', 'http_error'], ['not_scorecard', 'bad_response'],
      ['bad_json', 'bad_response'], ['array', 'bad_response'], ['unsafe_number', 'bad_response'], ['deep', 'bad_response'], ['huge', 'too_large']]) {
      mock.mode = mode;
      const r = await dispatchFlagshipMcpTool('valun_houses_scorecard', {server: mock.base}, {allowedServers: [mock.base]});
      assert.equal(r.isError, true, mode);
      assert.equal(r.structuredContent.error, code, mode);
    }
    assert.equal(mock.redirectHit, false);
    mock.mode = 'ok';

    // Defaults: null or {} arguments read https://gitbills.com (captured, no network here).
    const seen = [];
    const capture = async url => { seen.push(url); return new Response(JSON.stringify(SCORECARD), {status: 200}); };
    assert.equal((await dispatchFlagshipMcpTool('valun_houses_scorecard', {}, {fetchImpl: capture})).isError, false);
    assert.equal((await dispatchFlagshipMcpTool('valun_houses_scorecard', null, {fetchImpl: capture})).isError, false);
    assert.equal((await dispatchFlagshipMcpTool('valun_houses_scorecard', {handle: null, server: null}, {fetchImpl: capture})).isError, false);
    assert.deepEqual(seen, Array(3).fill('https://gitbills.com/pilot/v1/endorse/scorecard'));

    // The shared reader: typed errors, and a text()-only transport (test doubles) is read the same way.
    await assert.rejects(fetchHousesScorecard({server: 'http://evil.example'}), e => e instanceof HousesScorecardError && e.code === 'bad_arguments');
    await assert.rejects(fetchHousesScorecard({server: mock.base, fetchImpl: async () => { throw new Error('offline'); }}),
      e => e instanceof HousesScorecardError && e.code === 'network_error');
    assert.deepEqual(await fetchHousesScorecard({server: mock.base, fetchImpl: async () => ({status: 200, text: async () => JSON.stringify(SCORECARD)})}), SCORECARD);
    assert.equal(SCORECARD_PROTOCOL, 'valun-underwriter-scorecard/1');
  } finally {
    await mock.close();
  }
});
