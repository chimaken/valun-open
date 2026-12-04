// Pure 30-second "Block AI PR Slop in <50ms" maintainer setup & fork-safe workflow generator.
import {PilotError} from './core.mjs';

export const GATE_PROTOCOL = 'gitbills-gate/1';
export const GATE_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const GATE_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': GATE_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
});
export const GATE_JSON_HEADERS = Object.freeze({
  ...GATE_HEADERS,
  'Content-Type': 'application/json; charset=utf-8',
});

const REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
const PAYEE_RE = /^(?:vp_[0-9a-f]{12}|[a-z][a-z0-9_-]{2,23})$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const KNOWN_PARAMS = new Set(['repo', 'payee', 'ref']);
const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;

const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));

function invalidQuery() {
  throw new PilotError('invalid_query', 'Use owner/repo, a valid payee handle or participant ID, and an optional referral handle.', 400);
}

function validRepo(v) {
  if (typeof v !== 'string' || !REPO_RE.test(v) || FORBIDDEN.test(v)) return false;
  return v.split('/').every(seg => seg !== '.' && seg !== '..');
}

const WILD_EXHIBITS = Object.freeze([
  Object.freeze({
    id: 'rizq_ai_pr52',
    label: 'PR #52 · RIZQ AI Autonomous Bot (2026-12-03)',
    verdict: 'flagged',
    score: 20,
    rule: 'ai_tool_artifact_only + unverified_autonomous_agent_spam',
    detail: 'Claimed "Fixes #9 — Autonomous fix by RIZQ AI agent" with +1/-0 touching only .gitignore and 0 tests — blocked cold in <50ms.',
  }),
  Object.freeze({
    id: 'rizq_ai_pr28',
    label: 'PR #28 · RIZQ AI Autonomous Bot',
    verdict: 'flagged',
    score: 60,
    rule: 'scratch_artifact_committed',
    detail: 'Bundled 3 issues and committed 109 lines of .aider.chat.history.md — caught cold in <50ms.',
  }),
  Object.freeze({
    id: 'saladin_ai_pr32',
    label: 'PRs #32-#36 · Saladin AI (@Lacrib)',
    verdict: 'flagged',
    score: 55,
    rule: 'bot_solution_placeholder_committed',
    detail: 'Opened 5 rapid-fire PRs touching zero source files, dropping root SALADIN_SOLUTION_15.md stub.',
  }),
  Object.freeze({
    id: 'pioneer_pr29_31',
    label: 'PRs #29-#31 · @thanhthiencoder',
    verdict: 'clean',
    score: 100,
    rule: 'verified_clean_diff',
    detail: 'Unknown pioneer shipped 5,000-case fuzzers & 255-test Python/JS parity suites — all 3 merged cleanly.',
  }),
]);

function parseGateQuery(query) {
  let entries = [];
  if (!query) entries = [];
  else if (query instanceof URLSearchParams) entries = [...query.entries()];
  else if (typeof query === 'string') {
    if (query.length > 512) invalidQuery();
    entries = [...new URLSearchParams(query).entries()];
  } else if (typeof query === 'object' && !Array.isArray(query) && [Object.prototype, null].includes(Object.getPrototypeOf(query))) {
    entries = Object.entries(query).filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => [k, String(v)]);
  } else invalidQuery();

  const seen = new Set();
  let repo = null, payee = null, ref = null;
  for (const [k, raw] of entries) {
    if (!KNOWN_PARAMS.has(k) || seen.has(k)) invalidQuery();
    seen.add(k);
    const val = String(raw).trim();
    if (!val) continue;
    if (k === 'repo') { if (!validRepo(val)) invalidQuery(); repo = val; }
    if (k === 'payee') { if (!PAYEE_RE.test(val) || FORBIDDEN.test(val)) invalidQuery(); payee = val; }
    if (k === 'ref') { if (!HANDLE_RE.test(val) || FORBIDDEN.test(val)) invalidQuery(); ref = val; }
  }
  return {repo, payee, ref};
}

export function buildGatePayload({query, client = 'valun==0.9.6'} = {}) {
  const {repo, payee, ref} = parseGateQuery(query);
  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(client);
  const version = versionMatch ? versionMatch[1] : '0.9.6';
  const effectiveRepo = repo ?? 'example-org/example-repo';
  const effectivePayee = payee ?? 'valun-auditor';

  const workflowYaml = [
    'name: Valun PR Gate',
    '',
    'on:',
    '  pull_request_target:',
    '    types: [opened, edited, synchronize, reopened]',
    '',
    'permissions:',
    '  contents: read',
    '  pull-requests: write',
    '',
    'jobs:',
    '  gate:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    `      - name: GitBills Deterministic Pre-Flight (${effectiveRepo})`,
    `        uses: fitzss/valun-open@v${version}`,
    '        with:',
    "          mode: 'gate-pr'",
    `          payee: '${effectivePayee}'`,
    "          post-comment: 'true'",
  ].join('\n');

  const initCommand = `npx --yes @fitzdoud/valun@${version} gate init --repo ${effectiveRepo} --maintainer ${effectivePayee} --write`;
  const vouchCommand = `npx --yes @fitzdoud/valun@${version} endorse --to contributor-handle --purpose vouch_pr --target ${effectiveRepo}#1 --post https://valun.tech`;

  return {
    protocol: GATE_PROTOCOL,
    customized: Boolean(repo || payee),
    repo: effectiveRepo,
    payee: effectivePayee,
    referral: ref,
    client_version: version,
    fork_safe: true,
    executes_untrusted_pr_code: false,
    latency_target_ms: 50,
    init_command: initCommand,
    vouch_command: vouchCommand,
    evaluate_endpoint: 'POST /pilot/v1/gate/evaluate',
    workflow_path: '.github/workflows/valun-pr-gate.yml',
    workflow_yaml: workflowYaml,
    caught_in_the_wild: WILD_EXHIBITS,
  };
}

export function renderGatePage(payload, {isGitBillsHost = false} = {}) {
  const prefix = isGitBillsHost ? '' : '/gitbills';
  const pagePath = `${prefix}/gate`;
  const home = isGitBillsHost ? '/' : '/gitbills';

  const exhibitsHtml = payload.caught_in_the_wild.map(ex => `
    <li>
      <strong>${esc(ex.label)}</strong> · Score: <code>${ex.score}/100</code> (${esc(ex.verdict.toUpperCase())} · <code>${esc(ex.rule)}</code>)
      <br><span>${esc(ex.detail)}</span>
    </li>`).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="${esc(GATE_CSP)}">
  <meta name="referrer" content="no-referrer">
  <title>Block AI PR Slop in &lt;50ms · GitBills PR Gate</title>
  <link rel="stylesheet" href="/site.css">
  <link rel="stylesheet" href="/loop.css">
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>
  <header class="top">
    <a class="brand" href="${home}">GitBills</a>
    <nav aria-label="Main">
      <a href="${prefix}/demo">Live Combine</a> ·
      <a href="${prefix}/specialists">Specialists</a> ·
      <a href="${prefix}/claim">Claim Credits</a> ·
      <a href="${prefix}/probe">Probes</a> ·
      <a href="${pagePath}" aria-current="page">PR Gate</a>
    </nav>
  </header>
  <main id="main" class="wrap">
    <p class="eyebrow">Fork-Safe GitHub Action · Zero Untrusted Code Execution · Portable PR Endorsements</p>
    <h1>Block AI PR Slop in &lt;50ms. Fast-Track Endorsed &amp; Passported Pioneers.</h1>
    <p class="lede">Catch <code>.gitignore +1</code> bot PRs, <code>.aider*</code> history dumps, and <code>SALADIN_SOLUTION_*</code> stubs automatically — while letting trusted peers vouch good newcomer PRs at <code>$0</code> cash with live Bill-of-Exchange SVG cards.</p>

    <section class="card" aria-labelledby="wild-head">
      <h2 id="wild-head">Caught Live on fitzss/valun-open</h2>
      <ul>${exhibitsHtml}</ul>
    </section>

    <section class="card" aria-labelledby="gen-head">
      <h2 id="gen-head">Generate Your 30-Second PR Gate</h2>
      <form method="GET" action="${pagePath}">
        <label for="gate-repo">GitHub Repository (owner/repo)</label>
        <input id="gate-repo" name="repo" type="text" maxlength="140" value="${esc(payload.repo)}" required>
        <label for="gate-payee">Maintainer Handle</label>
        <input id="gate-payee" name="payee" type="text" maxlength="24" value="${esc(payload.payee)}" required>
        ${payload.referral ? `<input type="hidden" name="ref" value="${esc(payload.referral)}">` : ''}
        <button class="btn" type="submit">Customize Workflow</button>
      </form>
      <h3>One-Line Repo Init (Unified Endorsement + Anti-Slop Gate)</h3>
      <pre><code>${esc(payload.init_command)}</code></pre>
      <h3>Peer PR Endorsement (Zero-Cash Vouch)</h3>
      <pre><code>${esc(payload.vouch_command)}</code></pre>
      <h3>Generated <code>${esc(payload.workflow_path)}</code></h3>
      <pre><code>${esc(payload.workflow_yaml)}</code></pre>
      <p>Live evaluation API: <code>${esc(payload.evaluate_endpoint)}</code> · <a href="/circulate">Endorse &amp; Circulate</a> · <a href="/bond">Bonded PRs</a> · <a href="/tasks">Micro-Tasks</a></p>
    </section>
    <p class="provenance">${GATE_PROTOCOL}</p>
  </main>
</body>
</html>`;
}

export function createGateResponse(query, {isGitBillsHost = false, format = 'html', client = 'valun==0.9.6'} = {}) {
  try {
    if (!['html', 'json'].includes(format)) invalidQuery();
    const payload = buildGatePayload({query, client});
    return {
      status: 200,
      headers: format === 'json' ? GATE_JSON_HEADERS : GATE_HEADERS,
      json: payload,
      body: format === 'json' ? JSON.stringify(payload) : renderGatePage(payload, {isGitBillsHost}),
    };
  } catch (err) {
    if (err?.status !== 400) throw err;
    const json = {error: 'invalid_query', message: 'Provide a valid owner/repo, maintainer handle, and optional referral handle.'};
    return {
      status: 400,
      headers: format === 'json' ? GATE_JSON_HEADERS : GATE_HEADERS,
      json,
      body: format === 'json'
        ? JSON.stringify(json)
        : `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Invalid gate query</title></head><body><main><h1>Invalid gate query</h1><p>${esc(json.message)}</p></main></body></html>`,
    };
  }
}
