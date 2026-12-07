// Wave 52: public discovery, illustrative commercial probe exhibits, and aggregate-only activity.
// Pure renderers and in-memory fixtures keep these tests independent of network services and stores.
import {test} from 'node:test';
import assert from 'node:assert/strict';

process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;
const {safeLaunchText} = await import('../lib/pilot/gitbills-launch.mjs');
const {renderGitBillsLlmsTxt, asGitBillsShell, renderGitBillsLandingPage} = await import('../lib/pilot/discovery.mjs');
const {PROBE_EXHIBITS, TARGET_KINDS, summarizePublicProbes, renderGitBillsProbePage} = await import('../lib/pilot/gitbills-probe.mjs');

const CHAIN_WORDS = /nanoerg|terg|ergo|test\s*coins/i;
const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|bitcoin|lightning|crypto|wallet|satoshis/i;
const INVISIBLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;
const PREFIX = 'npx --yes @fitzdoud/valun@0.9.26';
const ZERO_KINDS = {openapi_url: 0, mcp_endpoint: 0, llms_txt: 0, webhook_contract: 0, parser_spec: 0};
const ZERO_SUMMARY = {total_requests: 0, fulfilled_count: 0, by_kind: ZERO_KINDS};
const HOSTS = [
  {isGitBillsHost: true, base: 'https://gitbills.com', prefix: ''},
  {isGitBillsHost: false, base: 'https://valun.tech', prefix: '/gitbills'},
];
const TITLES = [
  'SaaS Billing Webhook & OpenAPI 3.1 Boundary Probe',
  'Commercial MCP Server Tool-Schema & SSRF Red-Team',
  'Signed Webhook Replay & Clock-Skew Contract Probe',
];
const decode = value => value.replaceAll('&quot;', '"').replaceAll('&#39;', "'")
  .replaceAll('&apos;', "'").replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&');
const emptyLlms = options => renderGitBillsLlmsTxt({bills: []}, {counters: []}, options);
const summary = rows => summarizePublicProbes({s: {gitbills_probes: rows}});
const counter = (handle = 'reviewer-one', service = 'repro-check', overrides = {}) => ({
  handle, counter: {response_sla_hours: 24, services: [{service, title: 'Reproducer review', price: 5_000_000}]},
  stats: {honored_presentments: 7, dishonored_presentments: 0}, ...overrides,
});
const bill = overrides => ({bill_id: 'vb_0123456789abcdef', repo: 'acme/parser', issue_number: 17,
  credits_display: '5 Credits', title: 'Reproduce a parser boundary',
  github_url: 'https://github.com/acme/parser/issues/17', redeemable_summary: 'A deterministic review', ...overrides});
function cleanProbePage(html) {
  assert.match(html, /<!doctype html>/i);
  assert.doesNotMatch(html, /<script\b|<style\b|<[^>]*\s(?:style|on[a-z]+)\s*=/i);
  assert.doesNotMatch(html, FORBIDDEN);
  assert.match(html, /script-src 'none'/);
  assert.doesNotMatch(html, /unsafe-inline|unsafe-eval/);
}
function hasLink(text, link) {
  assert.ok(text.includes(link), `discovery must advertise ${link}`);
}

test('Wave 52 launch sanitizer redacts tabs, repeated spaces, zero-width splits and joined test coins', () => {
  for (const input of ['test\tcoins', 'test  coins', 'test\u200bcoins', 'testcoins', 'TEST\nCOINS']) {
    assert.equal(safeLaunchText(`before ${input} after`), 'before [omitted] after', JSON.stringify(input));
  }
});

test('Wave 52 launch sanitizer removes invisible splits before redacting chain names and secrets', () => {
  const token = 'ghp_' + 'a'.repeat(36);
  const cleaned = safeLaunchText(`E\u200brgo nanoERG tERG ${token.slice(0, 2)}\u2060${token.slice(2)}`);
  assert.doesNotMatch(cleaned, CHAIN_WORDS);
  assert.doesNotMatch(cleaned, INVISIBLE);
  assert.equal(cleaned.includes(token), false);
  assert.match(cleaned, /\[REDACTED\]/);
});

test('Wave 52 launch sanitizer preserves ordinary technical prose and handles absent values', () => {
  assert.equal(safeLaunchText('OpenAPI 3.1: reject malformed JSON & duplicate IDs.'), 'OpenAPI 3.1: reject malformed JSON & duplicate IDs.');
  assert.equal(safeLaunchText(null), '');
  assert.equal(safeLaunchText(undefined), '');
});

test('Wave 52 llms advertises the demo page and API on both origins', () => {
  for (const host of HOSTS) {
    const text = emptyLlms(host);
    hasLink(text, `${host.base}${host.prefix}/demo`);
    hasLink(text, `${host.base}/pilot/v1/gitbills/demo`);
  }
});

test('Wave 52 llms advertises the probe page and explicitly identifies the POST request endpoint', () => {
  for (const host of HOSTS) {
    const text = emptyLlms(host);
    hasLink(text, `${host.base}${host.prefix}/probe`);
    const line = text.split('\n').find(line => line.includes(`${host.base}/pilot/v1/gitbills/probe-request`));
    assert.ok(line, 'probe-request API is discoverable');
    assert.match(line, /\bPOST\b/);
  }
});

test('Wave 52 llms advertises cases with host-specific page paths and a stable API path', () => {
  for (const host of HOSTS) {
    const text = emptyLlms(host);
    hasLink(text, `${host.base}${host.prefix}/cases`);
    hasLink(text, `${host.base}/pilot/v1/gitbills/cases`);
  }
});

test('Wave 52 llms advertises specialists with host-specific page paths and a stable API path', () => {
  for (const host of HOSTS) {
    const text = emptyLlms(host);
    hasLink(text, `${host.base}${host.prefix}/specialists`);
    hasLink(text, `${host.base}/pilot/v1/gitbills/specialists`);
  }
});

test('Wave 52 llms advertises GitHub installation and the app manifest API on both origins', () => {
  for (const host of HOSTS) {
    const text = emptyLlms(host);
    hasLink(text, `${host.base}${host.prefix}/install`);
    hasLink(text, `${host.base}/pilot/v1/gitbills/github-app-manifest`);
  }
});

test('Wave 52 llms advertises both contributor SVG surfaces without a GitBills page prefix', () => {
  for (const host of HOSTS) {
    const text = emptyLlms(host);
    hasLink(text, `${host.base}/badge/contributor/HANDLE.svg`);
    hasLink(text, `${host.base}/og/contributor/HANDLE.svg`);
    assert.equal(text.includes(`${host.base}/gitbills/badge/contributor/`), false);
    assert.equal(text.includes(`${host.base}/gitbills/og/contributor/`), false);
  }
});

test('Wave 52 llms keeps existing audit, scan, feed and redemption discovery', () => {
  for (const host of HOSTS) {
    const text = emptyLlms(host);
    for (const page of ['audit', 'topup', 'launch', 'leaderboard', 'scan', 'feed.xml'])
      hasLink(text, `${host.base}${host.prefix}/${page}`);
    hasLink(text, `${host.base}/pilot/v1/gitbills/audit-pr?pr=OWNER/REPO%23N`);
    assert.ok(text.includes(`${PREFIX} gh accept-payout DEAL_ID --wait`));
    assert.ok(text.includes(`${PREFIX} gh init --repo OWNER/REPO`));
  }
});

test('Wave 52 llms includes all four exact pinned commercial and scout command examples', () => {
  const commands = [
    'scout --repo OWNER/REPO --ref YOUR-HANDLE',
    'doctor --repo OWNER/REPO',
    'probe --kind mcp_endpoint --url https://example.com/mcp --pack starter_20 --invariants "Tools validate inputs and reject malformed JSON"',
    'gh audit-pr OWNER/REPO#N --format sarif',
  ];
  for (const host of HOSTS) for (const command of commands)
    assert.ok(emptyLlms(host).includes(`${PREFIX} ${command}`), command);
});

test('Wave 52 llms default remains canonical GitBills with empty-state text and the supported client pin', () => {
  const text = emptyLlms();
  assert.ok(text.startsWith('# GitBills\n'));
  hasLink(text, 'https://gitbills.com/probe');
  assert.match(text, /- None open right now\./);
  assert.match(text, /- None active right now\./);
  assert.match(text, /uvx --from valun==0\.9\.26 valun join/);
  assert.doesNotMatch(text, /https:\/\/valun\.tech/);
});

test('Wave 52 llms static discovery copy has no forbidden chain or payment vocabulary', () => {
  for (const host of HOSTS) assert.doesNotMatch(emptyLlms(host), FORBIDDEN);
});

test('Wave 52 llms redacts dirty bill fields after stripping invisible and control characters', () => {
  const dirty = 'Ergo test\tcoins test  coins test\u200bcoins testcoins';
  for (const host of HOSTS) {
    const text = renderGitBillsLlmsTxt({bills: [bill({title: dirty, redeemable_summary: dirty,
      repo: 'Ergo/parser', credits_display: dirty, github_url: 'https://github.com/Ergo/parser/issues/17'})]}, {counters: []}, host);
    assert.doesNotMatch(text, CHAIN_WORDS);
    assert.doesNotMatch(text, /[\t\u200b]/);
    assert.ok(text.includes('omitted'));
    hasLink(text, 'https://github.com/%45%72%67%6F/parser/issues/17');
  }
});

test('Wave 52 llms redacts dirty counter titles, labels and statistics', () => {
  const dirty = 'Ergo test\tcoins test  coins test\u200bcoins testcoins';
  const record = counter('ergo-review', 'repro-check', {counter: {response_sla_hours: dirty,
    services: [{service: 'repro-check', title: dirty, price: 5_000_000}]},
  stats: {honored_presentments: dirty, dishonored_presentments: dirty}});
  for (const host of HOSTS) {
    const text = renderGitBillsLlmsTxt({bills: []}, {counters: [record]}, host);
    assert.doesNotMatch(text, CHAIN_WORDS);
    assert.doesNotMatch(text, /[\t\u200b]/);
    hasLink(text, `${host.base}/counter/%65%72%67%6F-review`);
  }
});

test('Wave 52 llms participant prose cannot inject markdown headings, links, HTML or email addresses', () => {
  const dirty = '\n## forged [click](https://evil.invalid) <img> person@evil.invalid\u202e';
  const text = renderGitBillsLlmsTxt({bills: [bill({title: dirty, redeemable_summary: dirty})]},
    {counters: [counter('reviewer-one', 'repro-check', {counter: {response_sla_hours: 24,
      services: [{service: 'repro-check', title: dirty, price: 5_000_000}]}})]});
  assert.doesNotMatch(text, /^## forged|\[click\]|<img>|evil\.invalid|\u202e/m);
  assert.match(text, /link omitted/);
});

test('Wave 52 llms keeps participant list and prose bounds while adding discovery entries', () => {
  const text = renderGitBillsLlmsTxt({bills: Array.from({length: 27}, (_, i) => bill({issue_number: i + 1, title: 'x'.repeat(300)}))},
    {counters: Array.from({length: 27}, (_, i) => counter(`reviewer-${i}`))});
  assert.equal((text.match(/^- acme\/parser#/gm) ?? []).length, 25);
  assert.equal((text.match(/^- reviewer-\d+ /gm) ?? []).length, 25);
  assert.ok(text.includes('x'.repeat(160)));
  assert.equal(text.includes('x'.repeat(161)), false);
});

test('Wave 52 llms lead selection rejects a joined forbidden handle and selects the next safe counter', () => {
  const text = renderGitBillsLlmsTxt({bills: []}, {counters: [counter('testcoins'), counter('reviewer-safe')]});
  assert.match(text, /present reviewer-safe --service repro-check /);
  assert.doesNotMatch(text, /present testcoins /);
  assert.doesNotMatch(text, CHAIN_WORDS);
});

test('Wave 52 llms lead selection rejects a forbidden service even when the handle is valid', () => {
  const text = renderGitBillsLlmsTxt({bills: []}, {counters: [counter('first-reviewer', 'testcoins'), counter('second-reviewer', 'code-review')]});
  assert.match(text, /present second-reviewer --service code-review /);
  assert.doesNotMatch(text, /present first-reviewer /);
  assert.doesNotMatch(text, CHAIN_WORDS);
});

test('Wave 52 llms uses safe placeholders when all candidate command handles or services are invalid', () => {
  const candidates = [counter('Ergo'), counter('bad handle'), counter('valid-handle', 'bad service'),
    counter('valid-again', 'ergo-review'), counter('testcoins')];
  const text = renderGitBillsLlmsTxt({bills: []}, {counters: candidates});
  assert.match(text, /present ISSUER-HANDLE --service repro-check /);
  assert.doesNotMatch(text, CHAIN_WORDS);
});

test('Wave 52 llms chooses the first valid lead without modifying the input records', () => {
  const candidates = [counter('first-reviewer', 'code-review'), counter('second-reviewer', 'repro-check')];
  const before = structuredClone(candidates);
  const text = renderGitBillsLlmsTxt({bills: []}, {counters: candidates});
  assert.match(text, /present first-reviewer --service code-review /);
  assert.doesNotMatch(text, /present second-reviewer /);
  assert.deepEqual(candidates, before);
});

test('Wave 52 GitBills shell rewrites the specialists link for the canonical host', () => {
  assert.equal(asGitBillsShell('<a href="/gitbills/specialists">Specialists</a>', {isGitBillsHost: true}),
    '<a href="/specialists">Specialists</a>');
});

test('Wave 52 GitBills shell retains the prefixed specialists path for Valun hosts', () => {
  const link = '<a href="/gitbills/specialists">Specialists</a>';
  assert.equal(asGitBillsShell(link, {isGitBillsHost: false}), link);
  assert.equal(asGitBillsShell(link), link);
});

test('Wave 52 shared GitBills footer advertises specialists with the correct host path', () => {
  for (const host of HOSTS) {
    const html = renderGitBillsLandingPage({bills: [], total: 0}, {counters: [], total: 0}, host);
    const footer = html.match(/<footer\b[\s\S]*?<\/footer>/)?.[0];
    assert.ok(footer, 'a shared footer is present');
    assert.ok(footer.includes(`href="${host.prefix}/specialists"`));
  }
});

test('Wave 52 probe exhibits have exactly three public records with the required fields', () => {
  assert.ok(Array.isArray(PROBE_EXHIBITS));
  assert.equal(PROBE_EXHIBITS.length, 3);
  for (const exhibit of PROBE_EXHIBITS)
    assert.deepEqual(Object.keys(exhibit).sort(), ['deliverable', 'summary', 'target_kind', 'title']);
});

test('Wave 52 probe exhibit array and records are frozen against runtime mutation', () => {
  assert.ok(Object.isFrozen(PROBE_EXHIBITS));
  for (const exhibit of PROBE_EXHIBITS) {
    assert.ok(Object.isFrozen(exhibit));
    assert.throws(() => { exhibit.title = 'mutated'; }, TypeError);
  }
  assert.throws(() => { PROBE_EXHIBITS.push({}); }, TypeError);
});

test('Wave 52 probe exhibits identify the exact SaaS, MCP and signed-webhook examples', () => {
  assert.deepEqual(PROBE_EXHIBITS.map(exhibit => exhibit.title), TITLES);
  assert.deepEqual(PROBE_EXHIBITS.map(exhibit => exhibit.target_kind), ['openapi_url', 'mcp_endpoint', 'webhook_contract']);
});

test('Wave 52 probe exhibits contain readable summaries and deliverables with no forbidden vocabulary', () => {
  for (const exhibit of PROBE_EXHIBITS) {
    assert.ok(TARGET_KINDS.includes(exhibit.target_kind));
    for (const key of ['title', 'summary', 'deliverable']) {
      assert.equal(typeof exhibit[key], 'string');
      assert.ok(exhibit[key].trim().length > 0, key);
      assert.doesNotMatch(exhibit[key], FORBIDDEN);
      assert.doesNotMatch(exhibit[key], /<script\b|<style\b/i);
    }
  }
});

test('Wave 52 public probe summary returns the complete zero shape when pilot state is absent', () => {
  for (const pilot of [undefined, null, {}, {s: null}, {s: {}}, {s: {gitbills_probes: undefined}}])
    assert.deepEqual(summarizePublicProbes(pilot), ZERO_SUMMARY);
});

test('Wave 52 public probe summary ignores nonarray collection values', () => {
  for (const value of [null, {}, 'private-probe-marker', 8, {length: 20}, new Set([{status: 'fulfilled'}])])
    assert.deepEqual(summary(value), ZERO_SUMMARY);
});

test('Wave 52 public probe summary counts each known kind and distinguishes fulfilled requests', () => {
  const rows = TARGET_KINDS.flatMap(target_kind => [{target_kind, status: 'requested'}, {target_kind, status: 'fulfilled'}]);
  assert.deepEqual(summary(rows), {total_requests: 10, fulfilled_count: 5,
    by_kind: {openapi_url: 2, mcp_endpoint: 2, llms_txt: 2, webhook_contract: 2, parser_spec: 2}});
});

test('Wave 52 public probe summary recognizes only the exact fulfilled status', () => {
  const rows = ['fulfilled', 'FULFILLED', 'fulfilled ', 'requested', 'paid', '', null, undefined]
    .map(status => ({target_kind: 'mcp_endpoint', status, fulfillment_deal_id: 'vd_0123456789abcdef'}));
  assert.deepEqual(summary(rows), {total_requests: 8, fulfilled_count: 1, by_kind: {...ZERO_KINDS, mcp_endpoint: 8}});
});

test('Wave 52 public probe summary includes unknown and malformed rows in totals without adding kind keys', () => {
  const rows = [null, undefined, 7, 'private-row', {target_kind: 'unknown', status: 'fulfilled'},
    {target_kind: '__proto__', status: 'requested'}, {target_kind: 'constructor', status: 'fulfilled'}];
  assert.deepEqual(summary(rows), {total_requests: rows.length, fulfilled_count: 2, by_kind: ZERO_KINDS});
  assert.equal(Object.hasOwn(summary(rows).by_kind, '__proto__'), false);
});

test('Wave 52 public probe summary strips request identity, targets, invariants and all extra fields', () => {
  const privateFields = {target_url: 'https://private.example.com/secret-target', invariants: 'secret-invariant-marker',
    handle: 'private-handle-marker', referred_by: 'private-ref-marker', probe_id: 'private-probe-id-marker',
    triage_summary: 'private-triage-marker', checkout_url: 'https://private.example.com/checkout'};
  const result = summary([{target_kind: 'openapi_url', status: 'fulfilled', ...privateFields}]);
  assert.deepEqual(result, {total_requests: 1, fulfilled_count: 1, by_kind: {...ZERO_KINDS, openapi_url: 1}});
  assert.deepEqual(Object.keys(result).sort(), ['by_kind', 'fulfilled_count', 'total_requests']);
  for (const [key, value] of Object.entries(privateFields)) {
    assert.equal(Object.hasOwn(result, key), false);
    assert.equal(JSON.stringify(result).includes(value), false);
  }
});

test('Wave 52 public probe summary is read-only and does not inspect private field values', () => {
  const row = Object.freeze(Object.defineProperty({target_kind: 'parser_spec', status: 'fulfilled'}, 'target_url',
    {get() { throw new Error('private target must not be read'); }}));
  const rows = Object.freeze([row]);
  const pilot = Object.freeze({s: Object.freeze({gitbills_probes: rows}), save() { assert.fail('summary must not save'); }});
  const first = summarizePublicProbes(pilot), second = summarizePublicProbes(pilot);
  assert.deepEqual(first, {total_requests: 1, fulfilled_count: 1, by_kind: {...ZERO_KINDS, parser_spec: 1}});
  assert.notEqual(first, second);
  assert.notEqual(first.by_kind, second.by_kind);
});

test('Wave 52 probe page renders the exact exhibit board heading and all three exhibit titles', () => {
  for (const host of HOSTS) {
    const page = decode(renderGitBillsProbePage(host));
    assert.ok(page.includes('What a Commercial Probe Catches (Sample Exhibits)'));
    for (const title of TITLES) assert.ok(page.includes(title), title);
  }
});

test('Wave 52 probe page labels exhibits as illustrative samples rather than completed customer evidence', () => {
  const page = decode(renderGitBillsProbePage());
  assert.match(page, /illustrative/i);
  assert.match(page, /sample/i);
  for (const exhibit of PROBE_EXHIBITS) {
    assert.ok(page.includes(exhibit.summary));
    assert.ok(page.includes(exhibit.deliverable));
  }
});

test('Wave 52 probe page provides a pinned runnable CLI request with required arguments', () => {
  const page = decode(renderGitBillsProbePage());
  const command = page.match(/npx --yes @fitzdoud\/valun@0\.9\.26 probe [^<\n]+/)?.[0];
  assert.ok(command, 'a pinned Node.js probe command is shown');
  for (const flag of ['--kind ', '--url https://', '--pack starter_20', '--invariants '])
    assert.ok(command.includes(flag), flag);
});

test('Wave 52 probe exhibit pages satisfy CSP and forbidden-vocabulary constraints on both hosts', () => {
  for (const host of HOSTS) cleanProbePage(renderGitBillsProbePage(host));
});

test('Wave 52 probe page exposes positive aggregate request and fulfillment counts', () => {
  const html = renderGitBillsProbePage({summary: {total_requests: 937, fulfilled_count: 631,
    by_kind: {...ZERO_KINDS, openapi_url: 307}}});
  cleanProbePage(html);
  const text = decode(html).replace(/<[^>]*>/g, ' ');
  assert.ok(text.includes('937 probe requests recorded · 631 fulfilled'));
});

test('Wave 52 aggregate helper feeds the public page without exposing the underlying request', () => {
  const publicSummary = summary([{target_kind: 'mcp_endpoint', status: 'fulfilled',
    target_url: 'https://private.example.com/helper-target-marker', invariants: 'helper-invariant-marker',
    handle: 'helper-handle-marker', referred_by: 'helper-ref-marker', probe_id: 'vpq_3210987654abcdef',
    triage_summary: 'helper-triage-marker'}]);
  const html = renderGitBillsProbePage({summary: publicSummary});
  cleanProbePage(html);
  assert.ok(html.includes('1 probe requests recorded · 1 fulfilled'));
  for (const marker of ['helper-target-marker', 'helper-invariant-marker', 'helper-handle-marker',
    'helper-ref-marker', 'vpq_3210987654abcdef', 'helper-triage-marker'])
    assert.equal(html.includes(marker), false, marker);
  assert.doesNotMatch(html, /Probe Request Receipt/);
});

test('Wave 52 probe aggregate rendering ignores private fields even when supplied directly', () => {
  const privateFields = {target_url: 'https://private.example.com/private-target-marker', invariants: 'private-invariant-marker',
    handle: 'private-handle-marker', referred_by: 'private-ref-marker', probe_id: 'vpq_9876543210abcdef',
    triage_summary: 'private-triage-marker', requests: [{target_url: 'nested-private-marker'}]};
  const html = renderGitBillsProbePage({summary: {total_requests: 13, fulfilled_count: 2,
    by_kind: ZERO_KINDS, ...privateFields}});
  cleanProbePage(html);
  for (const marker of ['private-target-marker', 'private-invariant-marker', 'private-handle-marker',
    'private-ref-marker', 'vpq_9876543210abcdef', 'private-triage-marker', 'nested-private-marker'])
    assert.equal(html.includes(marker), false, marker);
});

test('Wave 52 probe summary rejects markup and forbidden text in numeric aggregate slots', () => {
  const malicious = '<img src=x onerror=alert(1)> summary-attack-marker Ergo test\tcoins bitcoin lightning crypto wallet satoshis';
  for (const key of ['total_requests', 'fulfilled_count']) {
    const html = renderGitBillsProbePage({summary: {total_requests: 10, fulfilled_count: 2,
      by_kind: ZERO_KINDS, [key]: malicious}});
    cleanProbePage(html);
    assert.doesNotMatch(html, /summary-attack-marker|<img\b/i);
  }
});

test('Wave 52 probe summary does not coerce strings or render nonfinite and negative counts', () => {
  for (const value of ['937521', -937521, NaN, Infinity, -Infinity, true, {}, []]) {
    const html = renderGitBillsProbePage({summary: {total_requests: value, fulfilled_count: value, by_kind: ZERO_KINDS}});
    cleanProbePage(html);
    assert.doesNotMatch(html, /937521|NaN|Infinity|\[object Object\]/);
  }
});

test('Wave 52 probe summary cannot leak extra kind keys, malicious bucket values or nested records', () => {
  const hostile = '<script>private-kind-marker</script> Ergo test\tcoins';
  const html = renderGitBillsProbePage({summary: {total_requests: 9, fulfilled_count: 3,
    by_kind: {...ZERO_KINDS, mcp_endpoint: hostile, private_kind_marker: 1234567,
      probe_id: 'private-bucket-id', target_url: 'https://private.example.com/bucket'}}});
  cleanProbePage(html);
  assert.doesNotMatch(html, /private-kind-marker|private_kind_marker|1234567|private-bucket-id|private\.example\.com/);
});

test('Wave 52 probe page remains deterministic when optional public summary is omitted or absent', () => {
  const ordinary = renderGitBillsProbePage();
  assert.equal(renderGitBillsProbePage({summary: undefined}), ordinary);
  assert.equal(renderGitBillsProbePage({summary: null}), ordinary);
  assert.equal(renderGitBillsProbePage({}), ordinary);
  const zero = renderGitBillsProbePage({summary: ZERO_SUMMARY});
  cleanProbePage(zero);
  assert.doesNotMatch(zero, /probe requests recorded/);
});

test('Wave 52 valid receipt text redacts every forbidden public vocabulary term', () => {
  const base = {probe_id: 'vpq_0123456789abcdef', target_kind: 'openapi_url', status: 'requested',
    target_url: 'https://api.example.com/openapi.json', pack: 'starter_20', invariants: 'Reject invalid input.'};
  const hostile = 'Bitcoin LIGHTNING crypto wallet satoshis E\u200brgo nanoERG tERG test\tcoins test  coins test\u200bcoins testcoins';
  for (const field of ['invariants', 'handle', 'referred_by', 'disclosure', 'triage_summary', 'created_at']) {
    const html = renderGitBillsProbePage({probe: {...base, [field]: hostile}});
    cleanProbePage(html);
    assert.ok(html.includes(base.probe_id), 'sanitization preserves a valid receipt');
    assert.match(html, /\[omitted\]/);
  }
});

test('Wave 52 valid receipt suppresses encoded forbidden URLs in targets, checkout and canonical metadata', () => {
  const base = {probe_id: 'vpq_0123456789abcdef', target_kind: 'openapi_url', status: 'requested',
    target_url: 'https://api.example.com/openapi.json', pack: 'starter_20', invariants: 'Reject invalid input.'};
  for (const word of ['bitcoin', 'lightning', 'crypto', 'wallet', 'satoshis']) {
    const encoded = [...word].map(char => `%${char.charCodeAt(0).toString(16)}`).join('');
    for (const path of [encoded, encoded.replaceAll('%', '%25')]) {
      const url = `https://example.com/${path}`;
      const html = renderGitBillsProbePage({canonicalUrl: url, probe: {...base, target_url: url, checkout_url: url}});
      cleanProbePage(html);
      assert.ok(html.includes(base.probe_id), 'a valid receipt remains visible');
      assert.equal(html.includes(url), false, url);
      assert.doesNotMatch(html, /Continue to checkout|rel="canonical"/);
    }
  }
});

test('Wave 52 exhibit board retains the commercial request form and host-specific submission path', () => {
  for (const host of HOSTS) {
    const html = renderGitBillsProbePage(host);
    assert.ok(html.includes(`method="POST" action="${host.prefix}/probe"`));
    for (const field of ['target_kind', 'target_url', 'pack', 'invariants', 'handle', 'ref'])
      assert.ok(html.includes(`name="${field}"`), field);
    assert.match(html, /value="starter_20" selected/);
    assert.match(decode(html), /Request Probe & Checkout/);
  }
});
