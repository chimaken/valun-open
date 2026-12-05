// Wave 55: deterministic public previews, exact cover quotes, and safe agent setup.
// Fixtures are in memory; no network, checkout, store, or issuance is needed.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {PilotError} from '../lib/pilot/core.mjs';
import {
  PROBE_PREVIEW_PROTOCOL, PREVIEW_CSP, PREVIEW_HEADERS, MAX_SPEC_SNIPPET_CHARS,
  analyzeProbePreview, safePreviewText, parseProbePreviewFormBody,
  renderProbePreviewPage, createProbePreviewResponse,
} from '../lib/pilot/gitbills-probe-preview.mjs';
import {
  MCP_SNIPPETS_PROTOCOL, buildMcpInstallSnippets, renderMcpInstallSectionHtml,
} from '../lib/pilot/gitbills-mcp-snippets.mjs';
import {quotePortableCover, buildPortableCoverOverview, createPortableCoverResponse}
  from '../lib/pilot/gitbills-cover.mjs';

const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const INVISIBLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;
const KINDS = ['openapi_url', 'mcp_endpoint', 'llms_txt', 'webhook_contract', 'parser_spec'];
const FINDING_IDS = ['unbounded_string_or_array_input', 'float_or_unbounded_numeric_coercion',
  'open_object_additional_properties', 'ssrf_url_parameter_without_allowlist',
  'webhook_replay_or_idempotency_gap', 'untrusted_output_fence_missing',
  'query_string_secret_leakage', 'version_or_content_hash_pinning', 'redirect_and_host_boundary'];
const BASE = {target_kind: 'openapi_url', target_url: 'https://api.example.com/openapi.json'};
const HOSTS = [{isGitBillsHost: true, origin: 'https://gitbills.com', prefix: ''},
  {isGitBillsHost: false, origin: 'https://valun.tech', prefix: '/gitbills'}];
const SECRET_VALUES = ['AKIA' + 'A'.repeat(16), 'ghp_' + 'b'.repeat(36),
  'github_pat_' + 'c'.repeat(40), 'sk-ant-' + 'd'.repeat(30),
  'sk-proj-' + 'e'.repeat(30), 'sk_live_' + 'f'.repeat(24),
  '-----BEGIN PRIVATE KEY-----hidden-material-----END PRIVATE KEY-----'];
const DIRTY_WORDS = ['nanoERG', 'tERG', 'Ergo', 'test coins', 'blockchain', 'on-chain',
  'bitcoin', 'lightning', 'crypto', 'wallet', 'gas fees', 'token', 'tokens',
  'mainnet', 'testnet', 'satoshi', 'satoshis', 'sats'];
const TOOLS = ['gitbills_hunt', 'gitbills_audit_pr', 'gitbills_repo_scan',
  'gitbills_leaderboard', 'gitbills_scout', 'gitbills_combine',
  'gitbills_specialists', 'gitbills_probe_preview', 'gitbills_xray'];
const AGENTS = ['claude_code', 'cursor', 'windsurf', 'hermes', 'codex'];
const invalid = error => error instanceof PilotError && error.status === 400 && error.code === 'invalid_field';
const invalidQuote = error => error instanceof PilotError && error.status === 400 && error.code === 'invalid_query';
const preview = (input = {}) => analyzeProbePreview({...BASE, ...input});
const finding = (result, id) => result.preview_findings.find(item => item.id === id);
const header = (headers, name) => Object.entries(headers).find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1];
const decimal = value => Number.parseFloat(String(value));

function cleanText(value) {
  assert.equal(typeof value, 'string');
  assert.doesNotMatch(value, FORBIDDEN);
  for (const secret of SECRET_VALUES) assert.equal(value.includes(secret), false, 'public text excludes secret material');
}

function cleanHtml(html) {
  cleanText(html);
  assert.match(html, /<!doctype html>/i);
  assert.match(html.replaceAll('&#39;', "'"), /script-src 'none'/);
  assert.doesNotMatch(html, /<script\b|<style\b|<[^>]*\s(?:style|on[a-z]+)\s*=/i);
  assert.doesNotMatch(html, /unsafe-inline|unsafe-eval/);
}

function validPreview(result) {
  assert.equal(result.protocol, PROBE_PREVIEW_PROTOCOL);
  assert.equal(result.preview_findings.length, 3);
  assert.equal(new Set(result.preview_findings.map(item => item.id)).size, 3);
  assert.equal(result.locked_checks_count, 14);
  assert.equal(result.locked_checks.length, 14);
  assert.equal(new Set(result.locked_checks).size, 14);
  for (const item of result.preview_findings) {
    assert.ok(FINDING_IDS.includes(item.id));
    for (const key of ['severity', 'title', 'evidence', 'why_it_matters', 'deep_probe_check']) {
      assert.equal(typeof item[key], 'string', key);
      assert.ok(item[key].trim().length > 0, key);
    }
  }
  for (const check of result.locked_checks) assert.ok(typeof check === 'string' && check.trim());
  assert.match(result.probe_checkout_path, /^\/(?:gitbills\/)?probe(?:\?|$)/);
  cleanText(JSON.stringify(result));
}

test('Wave 55 preview exports a stable protocol and 8192-character cap', () => {
  assert.equal(PROBE_PREVIEW_PROTOCOL, 'gitbills-probe-preview/1');
  assert.equal(MAX_SPEC_SNIPPET_CHARS, 8192);
  assert.match(PREVIEW_CSP, /script-src 'none'/);
  assert.doesNotMatch(PREVIEW_CSP, /unsafe-inline|unsafe-eval/);
  assert.equal(header(PREVIEW_HEADERS, 'Content-Security-Policy'), PREVIEW_CSP);
});

for (const target_kind of KINDS) test(`Wave 55 URL-only ${target_kind} has three honest previews and fourteen locked checks`, () => {
  const result = preview({target_kind});
  validPreview(result);
  assert.equal(result.target_kind, target_kind);
  assert.equal(result.target_url, BASE.target_url);
  assert.match(JSON.stringify(result), /static|not fetched|not executed|no network|unverified|not verified/i);
});

test('Wave 55 preview canonicalizes a public HTTPS target without requesting it', () => {
  const saved = globalThis.fetch;
  globalThis.fetch = () => { throw new Error('unexpected network access'); };
  try {
    assert.equal(preview({target_url: 'https://API.EXAMPLE.COM:443/v1/../schema.json?version=2'}).target_url,
      'https://api.example.com/schema.json?version=2');
  } finally { globalThis.fetch = saved; }
});

test('Wave 55 preview is repeatable and leaves caller input unchanged', () => {
  const input = Object.freeze({...BASE, spec_snippet: '{"type":"string"}', ref: 'scout-55'});
  const before = JSON.stringify(input);
  assert.deepEqual(analyzeProbePreview(input), analyzeProbePreview({...input}));
  assert.equal(JSON.stringify(input), before);
});

test('Wave 55 preview returns independent results', () => {
  const first = preview();
  first.preview_findings[0].title = 'changed by caller';
  first.locked_checks[0] = 'changed by caller';
  const second = preview();
  assert.notEqual(second.preview_findings[0].title, 'changed by caller');
  assert.notEqual(second.locked_checks[0], 'changed by caller');
});

for (const target_url of ['http://example.com/spec', 'https://localhost/spec',
  'https://api.internal/spec', 'https://api.local/spec', 'https://127.0.0.1/spec',
  'https://192.168.1.1/spec', 'https://169.254.169.254/spec', 'https://2130706433/spec',
  'https://0x7f000001/spec', 'https://0177.0.0.1/spec', 'https://[::1]/spec',
  'https://[::ffff:127.0.0.1]/spec', 'https://user:pass@example.com/spec',
  'https://@example.com/spec', 'https://example.com/spec#part',
  'https://example.com/spec#', '//example.com/spec', 'https://example.com/spec\n']) {
  test(`Wave 55 preview refuses unsafe target ${JSON.stringify(target_url)}`, () => {
    assert.throws(() => preview({target_url}), invalid);
  });
}

test('Wave 55 preview requires a supported kind and URL', () => {
  for (const target_kind of [undefined, null, '', 'OPENAPI_URL', 'unknown', '__proto__'])
    assert.throws(() => analyzeProbePreview({...BASE, target_kind}), invalid);
  for (const target_url of [undefined, null, '', 4, {}, []])
    assert.throws(() => analyzeProbePreview({...BASE, target_url}), invalid);
  assert.throws(() => analyzeProbePreview(), invalid);
});

test('Wave 55 preview accepts the exact snippet cap and rejects excess input', () => {
  validPreview(preview({spec_snippet: 'x'.repeat(MAX_SPEC_SNIPPET_CHARS)}));
  assert.throws(() => preview({spec_snippet: 'x'.repeat(MAX_SPEC_SNIPPET_CHARS + 1)}), invalid);
  for (const spec_snippet of [null, 7, [], {}]) assert.throws(() => preview({spec_snippet}), invalid);
});

test('Wave 55 preview accepts valid referral boundary lengths and pre-fills checkout', () => {
  for (const ref of ['abc', 'a_b', 'a-b', 'a'.repeat(24)]) {
    const result = preview({ref});
    const path = new URL(result.probe_checkout_path, 'https://gitbills.com');
    assert.equal(path.searchParams.get('ref'), ref);
    assert.equal(path.searchParams.get('target_kind'), BASE.target_kind);
    assert.equal(path.searchParams.get('target_url'), BASE.target_url);
  }
});

test('Wave 55 preview rejects malformed referral values', () => {
  for (const ref of ['', 'ab', 'Aaa', '1aa', 'a'.repeat(25), ' abc', 'abc ', 'abc\n',
    'a;echo fail', 'abc&extra=1', 3, [], {}]) assert.throws(() => preview({ref}), invalid);
});

test('Wave 55 preview extracts unbounded string and array schemas from JSON', () => {
  const result = preview({spec_snippet: JSON.stringify({type: 'object', additionalProperties: false,
    properties: {name: {type: 'string'}, tags: {type: 'array', items: {type: 'string', maxLength: 20}}}})});
  assert.ok(finding(result, 'unbounded_string_or_array_input'));
  validPreview(result);
});

test('Wave 55 preview extracts floating numeric coercion from JSON', () => {
  const result = preview({spec_snippet: '{"type":"object","properties":{"quantity":{"type":"number"}}}'});
  assert.ok(finding(result, 'float_or_unbounded_numeric_coercion'));
});

test('Wave 55 preview extracts explicitly open object properties', () => {
  const result = preview({spec_snippet: '{"type":"object","additionalProperties":true}'});
  assert.ok(finding(result, 'open_object_additional_properties'));
});

test('Wave 55 preview extracts a URL input without an allowlist', () => {
  const result = preview({target_kind: 'mcp_endpoint', spec_snippet: JSON.stringify({tools: [{name: 'fetch_page',
    inputSchema: {type: 'object', additionalProperties: false, properties: {url: {type: 'string', format: 'uri', maxLength: 200}}}}]})});
  assert.ok(finding(result, 'ssrf_url_parameter_without_allowlist'));
});

test('Wave 55 preview examines a webhook contract for replay gaps', () => {
  const result = preview({target_kind: 'webhook_contract', spec_snippet: JSON.stringify({openapi: '3.1.0',
    paths: {'/event': {post: {requestBody: {content: {'application/json': {schema: {type: 'object'}}}}}}}})});
  assert.equal(result.preview_findings[0].id, 'webhook_replay_or_idempotency_gap');
});

test('Wave 55 preview examines tool output for an untrusted-text fence', () => {
  const result = preview({target_kind: 'mcp_endpoint', spec_snippet: JSON.stringify({tools: [{name: 'read_page',
    inputSchema: {type: 'object', additionalProperties: false}, outputSchema: {type: 'string'}}]})});
  assert.ok(finding(result, 'untrusted_output_fence_missing'));
});

test('Wave 55 preview extracts YAML scalar and numeric schemas', () => {
  const result = preview({spec_snippet: 'type: object\nproperties:\n  quantity:\n    type: number\n  name:\n    type: string\n'});
  assert.ok(finding(result, 'float_or_unbounded_numeric_coercion'));
  assert.ok(finding(result, 'unbounded_string_or_array_input'));
});

test('Wave 55 preview extracts a JSON schema inside a Markdown code fence', () => {
  const result = preview({spec_snippet: '# Contract\n\n```json\n{"type":"number"}\n```\n'});
  assert.ok(finding(result, 'float_or_unbounded_numeric_coercion'));
  validPreview(result);
});

test('Wave 55 preview extracts YAML inside a Markdown code fence', () => {
  const result = preview({spec_snippet: '# Contract\n\n```yaml\ntype: number\n```\n'});
  assert.ok(finding(result, 'float_or_unbounded_numeric_coercion'));
});

test('Wave 55 preview tolerates malformed or prose-only snippets without claiming execution', () => {
  for (const spec_snippet of ['{not-json', 'Accept text and return a documented error.', '```json\n{unfinished\n```', ''])
    validPreview(preview({spec_snippet}));
});

test('Wave 55 fully bounded JSON schemas leave only the three URL review checks', () => {
  const result = preview({spec_snippet: JSON.stringify({type: 'object', additionalProperties: false,
    properties: {name: {type: 'string', maxLength: 80}, tags: {type: 'array', maxItems: 4,
      items: {type: 'string', maxLength: 20}}, quantity: {type: 'integer', minimum: 0, maximum: 100}}})});
  assert.deepEqual(result.preview_findings.map(item => item.id),
    ['query_string_secret_leakage', 'version_or_content_hash_pinning', 'redirect_and_host_boundary']);
});

for (const [format, spec_snippet] of [
  ['JSON', JSON.stringify({type: 'object', additionalProperties: false,
    properties: {bounded: {type: 'string', maxLength: 20}, exposed: {type: 'string'}}})],
  ['YAML', 'type: object\nadditionalProperties: false\nproperties:\n  bounded:\n    type: string\n    maxLength: 20\n  exposed:\n    type: string'],
]) test(`Wave 55 ${format} string bounds apply only to their own schema node`, () => {
  const result = preview({spec_snippet});
  const risk = finding(result, 'unbounded_string_or_array_input');
  assert.ok(risk);
  assert.match(risk.evidence, /^1\b/);
  assert.equal(finding(result, 'open_object_additional_properties'), undefined);
});

for (const [format, spec_snippet] of [
  ['JSON', JSON.stringify({type: 'object', additionalProperties: false, properties: {
    closed: {type: 'object', additionalProperties: false}, exposed: {type: 'object'}}})],
  ['YAML', 'type: object\nadditionalProperties: false\nproperties:\n  closed:\n    type: object\n    additionalProperties: false\n  exposed:\n    type: object'],
]) test(`Wave 55 ${format} closing one object does not close its sibling`, () => {
  const result = preview({spec_snippet});
  const risk = finding(result, 'open_object_additional_properties');
  assert.ok(risk);
  assert.match(risk.evidence, /^1\b/);
});

test('Wave 55 minimum and maximum on one numeric field cannot bound another', () => {
  const result = preview({spec_snippet: JSON.stringify({type: 'object', additionalProperties: false,
    properties: {quantity: {type: 'integer', minimum: 0, maximum: 100}, price: {type: 'integer'}}})});
  const risk = finding(result, 'float_or_unbounded_numeric_coercion');
  assert.ok(risk);
  assert.match(risk.evidence, /^1\b/);
});

test('Wave 55 array item length limits cannot replace a collection limit', () => {
  const result = preview({spec_snippet: JSON.stringify({type: 'array', items: {type: 'string', maxLength: 10}})});
  const risk = finding(result, 'unbounded_string_or_array_input');
  assert.ok(risk);
  assert.match(risk.evidence, /^1\b/);
});

test('Wave 55 a URL allowlist protects only its declared field', () => {
  const result = preview({target_kind: 'parser_spec', spec_snippet: JSON.stringify({type: 'object',
    additionalProperties: false, properties: {
      safe_url: {type: 'string', maxLength: 200, allowedHosts: ['api.example.com'], scheme: 'https'},
      callback_url: {type: 'string', maxLength: 200, format: 'uri'},
    }})});
  const risk = finding(result, 'ssrf_url_parameter_without_allowlist');
  assert.ok(risk);
  assert.match(risk.evidence, /^1\b/);
});

test('Wave 55 an HTTPS URL enumeration satisfies the declared destination allowlist', () => {
  const result = preview({target_kind: 'parser_spec', spec_snippet: JSON.stringify({type: 'object',
    additionalProperties: false, properties: {callback_url: {type: 'string', enum: ['https://api.example.com/callback']}}})});
  assert.equal(finding(result, 'ssrf_url_parameter_without_allowlist'), undefined);
});

test('Wave 55 local addresses in a declared hostname list do not establish safe URL restrictions', () => {
  for (const allowedHosts of [['127.0.0.1'], ['api.internal'], ['localhost'], ['api.example.com', '127.0.0.1']]) {
    const result = preview({target_kind: 'parser_spec', spec_snippet: JSON.stringify({type: 'object',
      additionalProperties: false, properties: {url: {type: 'string', maxLength: 200, allowedHosts, scheme: 'https'}}})});
    assert.ok(finding(result, 'ssrf_url_parameter_without_allowlist'));
  }
});

test('Wave 55 a permissive URL pattern cannot disguise a second private destination', () => {
  const result = preview({target_kind: 'parser_spec', spec_snippet: JSON.stringify({type: 'object',
    additionalProperties: false, properties: {url: {type: 'string', maxLength: 200,
      pattern: '^https://example\\.com/|https://127.0.0.1/'}}})});
  assert.ok(finding(result, 'ssrf_url_parameter_without_allowlist'));
});

test('Wave 55 a URL field description does not substitute for a hostname restriction', () => {
  const result = preview({target_kind: 'parser_spec', spec_snippet: JSON.stringify({type: 'object',
    additionalProperties: false, properties: {url: {type: 'string', maxLength: 200,
      description: 'An HTTPS hostname allowlist is recommended.', format: 'uri'}}})});
  assert.ok(finding(result, 'ssrf_url_parameter_without_allowlist'));
});

test('Wave 55 a required replay header and positive skew window satisfy the supplied webhook contract', () => {
  const result = preview({target_kind: 'webhook_contract', spec_snippet: JSON.stringify({
    parameters: [{name: 'Idempotency-Key', in: 'header', required: true}], timestamp_skew_seconds: 30,
  })});
  assert.equal(finding(result, 'webhook_replay_or_idempotency_gap'), undefined);
});

test('Wave 55 an optional replay header does not establish required duplicate protection', () => {
  const result = preview({target_kind: 'webhook_contract', spec_snippet: JSON.stringify({
    parameters: [{name: 'Idempotency-Key', in: 'header', required: false}], timestamp_skew_seconds: 30,
  })});
  assert.ok(finding(result, 'webhook_replay_or_idempotency_gap'));
});

test('Wave 55 a named optional header declaration does not establish required replay protection', () => {
  for (const headerSchema of [{type: 'string', required: false}, {type: 'string'}]) {
    const result = preview({target_kind: 'webhook_contract', spec_snippet: JSON.stringify({
      headers: {'Idempotency-Key': headerSchema}, timestamp_skew_seconds: 300,
    })});
    assert.ok(finding(result, 'webhook_replay_or_idempotency_gap'));
  }
});

test('Wave 55 a zero replay window is not evidence of a valid bounded contract', () => {
  const result = preview({target_kind: 'webhook_contract', spec_snippet: JSON.stringify({
    parameters: [{name: 'Idempotency-Key', in: 'header', required: true}], timestamp_skew_seconds: 0,
  })});
  assert.ok(finding(result, 'webhook_replay_or_idempotency_gap'));
});

for (const [format, spec_snippet] of [
  ['JSON', JSON.stringify({description: 'Required Idempotency-Key and timestamp skew window 30 seconds.'})],
  ['YAML', 'description: Required Idempotency-Key and timestamp skew window 30 seconds.'],
]) test(`Wave 55 ${format} description text does not establish webhook protections`, () => {
  assert.ok(finding(preview({target_kind: 'webhook_contract', spec_snippet}), 'webhook_replay_or_idempotency_gap'));
});

test('Wave 55 describing prompt injection does not establish an untrusted-content fence', () => {
  const result = preview({target_kind: 'mcp_endpoint', spec_snippet: JSON.stringify({
    description: 'Protect against prompt injection in external output.',
  })});
  assert.ok(finding(result, 'untrusted_output_fence_missing'));
});

test('Wave 55 an explicit untrusted-content fence satisfies the supplied MCP contract', () => {
  const result = preview({target_kind: 'mcp_endpoint', spec_snippet: 'External content is enclosed in <untrusted_text> ... </untrusted_text>.'});
  assert.equal(finding(result, 'untrusted_output_fence_missing'), undefined);
});

for (const word of DIRTY_WORDS) test(`Wave 55 public sanitizer removes ${word}`, () => {
  const value = safePreviewText(`Before ${word} after`);
  cleanText(value);
  assert.match(value, /^Before .* after$/);
});

test('Wave 55 public sanitizer strips hidden characters before redaction', () => {
  const value = safePreviewText('E\u200brgo gh\u2060p_' + 'b'.repeat(36) + '\u0000\u202e\ud800\ufeff');
  cleanText(value);
  assert.doesNotMatch(value, INVISIBLE);
  assert.equal(safePreviewText(null), '');
  assert.equal(safePreviewText(undefined), '');
  cleanText(safePreviewText(42));
});

test('Wave 55 public sanitizer removes complete and incomplete private keys and common credentials', () => {
  for (const secret of [...SECRET_VALUES, '-----BEGIN RSA PRIVATE KEY-----unfinished']) {
    const value = safePreviewText(`start ${secret}`);
    assert.equal(value.includes(secret), false);
    assert.match(value, /\[REDACTED\]/);
  }
});

test('Wave 55 form parser accepts known fields and keeps specification line breaks', () => {
  const spec_snippet = 'type: object\nproperties:\n  name:\n    type: string';
  const result = parseProbePreviewFormBody(new URLSearchParams({...BASE, spec_snippet, ref: 'scout-55'}).toString());
  assert.deepEqual(result, {...BASE, spec_snippet, ref: 'scout-55'});
});

test('Wave 55 form parser rejects duplicate, encoded duplicate, and unknown fields', () => {
  for (const key of ['target_kind', 'target_url', 'spec_snippet', 'ref'])
    assert.throws(() => parseProbePreviewFormBody(`${key}=first&${key}=second`), invalid);
  assert.throws(() => parseProbePreviewFormBody('target_kind=first&%74arget_kind=second'), invalid);
  for (const body of ['ref=&ref=abc', 'ref=abc&ref=', 'ref=&%72ef=abc', 'ref=&ref='])
    assert.throws(() => parseProbePreviewFormBody(body), invalid);
  for (const key of ['extra', '__proto__', 'constructor', 'target_url[]', 'deal_id'])
    assert.throws(() => parseProbePreviewFormBody(`${key}=value`), invalid);
  for (const input of [undefined, null, 12, {}, []]) assert.throws(() => parseProbePreviewFormBody(input), invalid);
});

for (const host of HOSTS) test(`Wave 55 preview HTML is inert on ${host.origin}`, () => {
  const result = preview();
  const html = renderProbePreviewPage(result, host);
  cleanHtml(html);
  assert.match(html, /href=["']\/site\.css["']/);
  assert.match(html, /href=["']\/(?:bill|loop)\.css["']/);
  assert.ok(html.includes(`${host.prefix}/probe?`));
  assert.match(html, /14/);
});

for (const host of HOSTS) test(`Wave 55 preview response offers matching safe HTML and JSON on ${host.origin}`, () => {
  const response = createProbePreviewResponse({query: new URLSearchParams(BASE), ...host});
  assert.equal(response.status, 200);
  cleanHtml(response.body);
  validPreview(response.json);
  assert.match(header(response.headers, 'Content-Type'), /text\/html/i);
  assert.equal(header(response.headers, 'Content-Security-Policy'), PREVIEW_CSP);
  const jsonResponse = createProbePreviewResponse({body: BASE, format: 'json', ...host});
  assert.equal(jsonResponse.status, 200);
  assert.match(header(jsonResponse.headers, 'Content-Type'), /application\/json/i);
  assert.deepEqual(JSON.parse(jsonResponse.body), jsonResponse.json);
  cleanText(jsonResponse.body);
});

test('Wave 55 malformed preview responses use a safe 400 result', () => {
  for (const body of [{}, {...BASE, target_url: '<img src=x onerror=alert(1)>'},
    {...BASE, spec_snippet: 'x'.repeat(8193)}, {...BASE, ref: 'bad;command'}]) {
    const response = createProbePreviewResponse({body, format: 'json'});
    assert.equal(response.status, 400);
    assert.deepEqual(JSON.parse(response.body), response.json);
    cleanText(response.body);
    assert.doesNotMatch(response.body, /onerror|bad;command/);
  }
});

test('Wave 55 preview response rejects ambiguous query and body sources', () => {
  for (const options of [
    {query: 'target_kind=openapi_url&target_kind=parser_spec'},
    {query: new URLSearchParams({...BASE, spec_snippet: 'type: string'})},
    {query: new URLSearchParams({...BASE, extra: 'value'})},
    {query: new URLSearchParams(BASE), body: {target_kind: 'parser_spec'}},
    {body: {...BASE, extra: 'value'}},
    {body: {...BASE, [Symbol('extra')]: 'value'}},
    {body: Object.create(BASE)},
    {body: BASE, format: 'xml'},
  ]) {
    const result = createProbePreviewResponse(options);
    assert.equal(result.status, 400);
    cleanText(JSON.stringify(result.json));
  }
});

test('Wave 55 preview response combines non-overlapping public query and posted snippet fields', () => {
  const response = createProbePreviewResponse({query: new URLSearchParams(BASE),
    body: {spec_snippet: '{"type":"number"}'}, format: 'json'});
  assert.equal(response.status, 200);
  assert.ok(finding(response.json, 'float_or_unbounded_numeric_coercion'));
  assert.deepEqual(JSON.parse(response.body), response.json);
});

test('Wave 55 preview response accepts URL-encoded POST fields and ignores a blank optional referral', () => {
  const response = createProbePreviewResponse({body: new URLSearchParams({...BASE, ref: ''}).toString()});
  assert.equal(response.status, 200);
  validPreview(response.json);
  assert.equal(Object.hasOwn(response.json, 'ref'), false);
});

test('Wave 55 adversarial snippet content is absent from all preview output formats', () => {
  const spec_snippet = JSON.stringify({type: 'string', description: [...DIRTY_WORDS, ...SECRET_VALUES,
    '<script>alert(1)</script><img src=x onerror=alert(1)>'].join(' ')});
  for (const host of HOSTS) {
    const html = createProbePreviewResponse({body: {...BASE, spec_snippet}, ...host});
    assert.equal(html.status, 200);
    cleanHtml(html.body);
    cleanText(JSON.stringify(html.json));
    const json = createProbePreviewResponse({body: {...BASE, spec_snippet}, format: 'json', ...host});
    assert.equal(json.status, 200);
    cleanText(json.body);
    assert.doesNotMatch(json.body, /<script>|onerror=/);
  }
});

test('Wave 55 sensitive URLs cannot leak through public targets or checkout links', () => {
  for (const marker of ['wallet', 'tokens', SECRET_VALUES[1], '%77%61%6c%6c%65%74', '%2577%2561%256c%256c%2565%2574']) {
    const target_url = `https://api.example.com/spec?value=${marker}`;
    const result = preview({target_url});
    assert.equal(result.target_url, '[omitted]');
    assert.equal(new URL(result.probe_checkout_path, 'https://gitbills.com').searchParams.has('target_url'), false);
    cleanHtml(renderProbePreviewPage(result));
    cleanText(JSON.stringify(result));
  }
});

test('Wave 55 forbidden but syntactically valid referral handles are refused without reflection', () => {
  for (const ref of DIRTY_WORDS.map(word => word.toLowerCase()).filter(word => /^[a-z][a-z0-9_-]{2,23}$/.test(word))) {
    assert.throws(() => preview({ref}), invalid);
    const response = createProbePreviewResponse({body: {...BASE, ref}, format: 'json'});
    assert.equal(response.status, 400);
    cleanText(response.body);
  }
});

test('Wave 55 renderer escapes hostile finding fields', () => {
  const result = preview();
  const dirty = '<img src=x onerror=alert(1)> ' + DIRTY_WORDS.join(' ') + ' ' + SECRET_VALUES[1];
  for (const item of result.preview_findings)
    for (const key of ['title', 'evidence', 'why_it_matters', 'deep_probe_check']) item[key] = dirty;
  const html = renderProbePreviewPage(result);
  cleanHtml(html);
  assert.doesNotMatch(html, /<img\b|<script\b/i);
});

test('Wave 55 renderer refuses hostile canonical origins', () => {
  assert.throws(() => renderProbePreviewPage(preview(), {
    origin: 'https://example.com/\"><script>alert(1)</script>',
  }), invalid);
});

test('Wave 55 MCP catalog exposes all nine read-only tools and five supported agents', () => {
  const result = buildMcpInstallSnippets();
  assert.equal(MCP_SNIPPETS_PROTOCOL, 'gitbills-mcp-snippets/1');
  assert.equal(result.protocol, MCP_SNIPPETS_PROTOCOL);
  assert.equal(result.version, '0.9.18');
  assert.equal(result.read_only, true);
  assert.equal(result.zero_profile, true);
  assert.deepEqual(result.tools, TOOLS);
  assert.deepEqual(Object.keys(result.agents).sort(), [...AGENTS].sort());
  cleanText(JSON.stringify(result));
});

test('Wave 55 MCP commands use exact package pins and GitBills-only flags', () => {
  const result = buildMcpInstallSnippets();
  assert.equal(result.commands.npx, 'npx -y @fitzdoud/valun@0.9.18 --gitbills-mcp');
  assert.equal(result.commands.uvx, 'uvx --from valun==0.9.18 valun-mcp --gitbills-only');
  for (const agent of Object.values(result.agents)) {
    assert.ok(agent.label.length > 0);
    assert.ok(agent.format.length > 0);
    assert.ok(agent.snippet.length > 0);
    assert.ok(['npx', 'uvx'].includes(agent.command));
    assert.ok(Array.isArray(agent.args));
  }
});

for (const name of ['cursor', 'windsurf']) test(`Wave 55 ${name} setup is valid pinned JSON`, () => {
  const agent = buildMcpInstallSnippets().agents[name];
  assert.equal(agent.format, 'json');
  const config = JSON.parse(agent.snippet);
  assert.deepEqual(config.mcpServers.gitbills, {command: 'npx', args: ['-y', '@fitzdoud/valun@0.9.18', '--gitbills-mcp']});
});

test('Wave 55 Claude, Hermes, and Codex setup use their native configuration formats', () => {
  const {agents} = buildMcpInstallSnippets();
  assert.match(agents.claude_code.snippet, /claude mcp add --transport stdio gitbills -- npx -y @fitzdoud\/valun@0\.9\.18 --gitbills-mcp/);
  assert.match(agents.hermes.snippet, /mcp_servers:/);
  assert.match(agents.hermes.snippet, /valun==0\.9\.18/);
  assert.match(agents.hermes.snippet, /valun-mcp/);
  assert.match(agents.hermes.snippet, /--gitbills-only/);
  assert.match(agents.codex.snippet, /\[mcp_servers\.gitbills\]/);
  assert.match(agents.codex.snippet, /command\s*=\s*"npx"/);
  assert.match(agents.codex.snippet, /@fitzdoud\/valun@0\.9\.18/);
});

test('Wave 55 MCP referral affects discovery only, preserving safe command arguments', () => {
  const ordinary = buildMcpInstallSnippets();
  const referred = buildMcpInstallSnippets({ref: 'scout-55', origin: 'https://example.com/'});
  assert.equal(referred.discovery_url, 'https://example.com/llms.txt?ref=scout-55');
  assert.deepEqual(referred.commands, ordinary.commands);
  assert.deepEqual(referred.agents, ordinary.agents);
});

test('Wave 55 MCP allows an explicit numeric semantic version in all pinned commands', () => {
  const result = buildMcpInstallSnippets({version: '1.20.300'});
  assert.equal(result.version, '1.20.300');
  assert.match(result.commands.npx, /@1\.20\.300 /);
  assert.match(result.commands.uvx, /==1\.20\.300 /);
  assert.doesNotMatch(JSON.stringify(result.agents), /0\.9\.18/);
});

test('Wave 55 MCP refuses version and referral injection before emitting setup text', () => {
  for (const version of ['', 'latest', '0.8', 'v0.9.18', '0.9.18-beta', '0.9.18; echo fail',
    '0.9.18\ncommand', '0.9.18"', ' 0.9.18', 8, {}, null])
    assert.throws(() => buildMcpInstallSnippets({version}), invalid);
  for (const ref of ['', 'ab', 'Aaa', '1aa', 'a'.repeat(25), 'abc\n', 'abc;echo fail',
    'wallet', 'tokens', 'abc&extra=1', 8, {}]) assert.throws(() => buildMcpInstallSnippets({ref}), invalid);
});

test('Wave 55 MCP refuses unsafe or injectable origins', () => {
  for (const origin of ['http://example.com', 'https://localhost', 'https://api.internal',
    'https://127.0.0.1', 'https://2130706433', 'https://[::1]', 'https://user@example.com',
    'https://example.com/path', 'https://example.com?ref=abc', 'https://example.com#part',
    'https://example.com/\"><script>alert(1)</script>', 'https://wallet.example.com',
    'https://example.com\n', '', null, 7]) assert.throws(() => buildMcpInstallSnippets({origin}), invalid);
});

test('Wave 55 MCP section renders copyable native configurations without executable markup', () => {
  const html = renderMcpInstallSectionHtml();
  cleanText(html);
  assert.doesNotMatch(html, /<script\b|<style\b|<[^>]*\s(?:style|on[a-z]+)\s*=/i);
  assert.match(html, /<pre\b/);
  for (const label of ['Claude', 'Cursor', 'Windsurf', 'Hermes', 'Codex']) assert.ok(html.includes(label));
  assert.match(html, /--gitbills-mcp/);
  assert.match(html, /--gitbills-only/);
});

test('Wave 55 MCP generation is deterministic and independent between calls', () => {
  const first = buildMcpInstallSnippets();
  assert.deepEqual(first, buildMcpInstallSnippets());
  assert.throws(() => { first.tools[0] = 'changed'; }, TypeError);
  assert.throws(() => { first.agents.cursor.args[0] = 'changed'; }, TypeError);
  const next = buildMcpInstallSnippets();
  assert.deepEqual(next.tools, TOOLS);
  assert.equal(next.agents.cursor.args[0], '-y');
});

test('Wave 55 verified specialist quote gives exact 0.1 fee and 9.9 net on 10 Credits', () => {
  const quote = quotePortableCover({credits: 10, merged_prs: 3});
  assert.equal(quote.eligible, true);
  assert.equal(quote.tier_id, 'verified_specialist_100bps');
  assert.equal(quote.fee_bps, 100);
  assert.equal(decimal(quote.face_credits_display), 10);
  assert.equal(decimal(quote.cover_fee_credits_display), 0.1);
  assert.equal(decimal(quote.specialist_net_credits_display), 9.9);
  assert.equal(decimal(quote.buyer_par_redemption_display), 10);
  assert.equal(quote.fallback_sla_hours, 24);
});

test('Wave 55 emerging specialist quote gives exact 0.1 fee and 4.9 net on 5 Credits', () => {
  const quote = quotePortableCover({credits: '5', merged_prs: 1});
  assert.equal(quote.eligible, true);
  assert.equal(quote.tier_id, 'emerging_pioneer_200bps');
  assert.equal(quote.fee_bps, 200);
  assert.equal(decimal(quote.cover_fee_credits_display), 0.1);
  assert.equal(decimal(quote.specialist_net_credits_display), 4.9);
  assert.equal(decimal(quote.buyer_par_redemption_display), 5);
});

test('Wave 55 quote uses integer microCredit arithmetic and rounds fee up once', () => {
  const quote = quotePortableCover({credits: '1.000001', merged_prs: 3});
  assert.equal(decimal(quote.cover_fee_credits_display), 0.010001);
  assert.equal(decimal(quote.specialist_net_credits_display), 0.99);
  assert.equal(decimal(quote.buyer_par_redemption_display), 1.000001);
  const tiny = quotePortableCover({credits: '0.000001', merged_prs: 3});
  assert.equal(decimal(tiny.cover_fee_credits_display), 0.000001);
  assert.equal(decimal(tiny.specialist_net_credits_display), 0);
});

test('Wave 55 quote accepts equivalent decimal and count strings without floating drift', () => {
  assert.deepEqual(quotePortableCover({credits: '10.000000', merged_prs: '3', dishonored_presentments: '0'}),
    quotePortableCover({credits: 10, merged_prs: 3, dishonored_presentments: 0}));
});

test('Wave 55 any dishonor makes portable cover ineligible', () => {
  for (const dishonored_presentments of [1, 2, 100, '1']) {
    const quote = quotePortableCover({credits: 5, merged_prs: 3, dishonored_presentments});
    assert.equal(quote.eligible, false);
    assert.equal(quote.reason, 'dishonor_record_present');
  }
});

test('Wave 55 fewer than one merged change is ineligible even without dishonor', () => {
  for (const merged_prs of [0, -1, '0', '-1']) {
    const quote = quotePortableCover({credits: 5, merged_prs});
    assert.equal(quote.eligible, false);
    assert.equal(quote.reason, 'minimum_one_merged_pr_required');
  }
});

test('Wave 55 tier boundaries distinguish two merged changes from three', () => {
  assert.equal(quotePortableCover({credits: 5, merged_prs: 2}).fee_bps, 200);
  assert.equal(quotePortableCover({credits: 5, merged_prs: 3}).fee_bps, 100);
  assert.equal(quotePortableCover({credits: 5, merged_prs: 100}).fee_bps, 100);
});

test('Wave 55 tier credit limits include the exact boundary and reject the next microCredit', () => {
  for (const [merged_prs, limit] of [[1, 30], [3, 100]]) {
    assert.equal(quotePortableCover({credits: String(limit), merged_prs}).eligible, true);
    const denied = quotePortableCover({credits: `${limit}.000001`, merged_prs});
    assert.equal(denied.eligible, false);
    assert.equal(denied.reason, 'tier_credit_limit_exceeded');
  }
});

test('Wave 55 quote rejects malformed amounts and excess decimal precision', () => {
  for (const credits of [undefined, null, '', ' ', 0, -1, '0', '-0.1', '1.0000001', '1e1',
    'NaN', 'Infinity', NaN, Infinity, 1001, '1001', {}, [], true, '5;echo fail'])
    assert.throws(() => quotePortableCover({credits, merged_prs: 3}), invalidQuote);
});

test('Wave 55 quote rejects fractional, malformed, and unsafe work or dishonor counts', () => {
  for (const key of ['merged_prs', 'dishonored_presentments'])
    for (const value of [1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1.5', 'one', null, {}])
      assert.throws(() => quotePortableCover({credits: 5, merged_prs: 3, [key]: value}), invalidQuote);
  for (const dishonored_presentments of [-1, '-1'])
    assert.throws(() => quotePortableCover({credits: 5, merged_prs: 3, dishonored_presentments}), invalidQuote);
});

test('Wave 55 cover overview marks listed pioneers provisional and separate from live cover', () => {
  const overview = buildPortableCoverOverview({s: {}}, new URLSearchParams());
  assert.ok(Array.isArray(overview.eligible_pioneers));
  assert.equal(overview.eligible_pioneers.length, 4);
  for (const person of overview.eligible_pioneers) {
    assert.equal(person.status, 'provisional');
    assert.equal(person.live_cover_issued, false);
  }
  assert.ok(overview.live_underwriting && typeof overview.live_underwriting === 'object');
  assert.ok(overview.evidence_honesty_notice);
  cleanText(JSON.stringify(overview));
});

test('Wave 55 cover overview advertises both bounded tiers and a 24-hour fallback', () => {
  const overview = buildPortableCoverOverview({s: {}}, new URLSearchParams());
  assert.equal(overview.tiers.length, 2);
  for (const tier of overview.tiers) {
    assert.ok([100, 200].includes(tier.fee_bps));
    assert.ok([30, 100].includes(tier.max_cover_credits));
    assert.equal(tier.fallback_sla_hours, 24);
    assert.equal(tier.requires_zero_dishonor, true);
  }
});

test('Wave 55 live cover telemetry starts at zero independently of provisional pioneer eligibility', () => {
  const overview = buildPortableCoverOverview({s: {}}, new URLSearchParams());
  assert.equal(overview.live_underwriting.active_portable_guarantees_count, 0);
  assert.equal(overview.live_underwriting.honored_calls_count, 0);
  assert.equal(overview.live_underwriting.overdue_calls_count, 0);
  assert.equal(overview.eligible_pioneers.length, 4);
});

test('Wave 55 cover telemetry counts only portable scope and projects expiry without writing', () => {
  const now = Date.parse('2026-12-03T12:00:00Z');
  const records = [
    {state: 'active', terms: {scope: 'current_holder_of_deal', expires_at: '2026-12-04T12:00:00Z'}},
    {state: 'active', terms: {scope: 'current_holder_of_deal', expires_at: '2026-12-02T12:00:00Z'}},
    {state: 'expired', terms: {scope: 'current_holder_of_deal', expires_at: '2026-12-04T12:00:00Z'}},
    {state: 'active', terms: {scope: 'named_beneficiary', expires_at: '2026-12-04T12:00:00Z'}},
  ];
  const before = JSON.stringify(records);
  const pilot = {s: {}, now: () => now, guarantees: {list: () => records,
    sweep() { throw new Error('read-only telemetry must not sweep stored records'); }},
    save() { throw new Error('read-only telemetry must not save'); }};
  const overview = buildPortableCoverOverview(pilot);
  assert.equal(overview.live_underwriting.active_portable_guarantees_count, 1);
  assert.equal(JSON.stringify(records), before);
  assert.equal(overview.eligible_pioneers.every(person => person.live_cover_issued === false), true);
});

test('Wave 55 call telemetry excludes unknown backers, unaccepted cover, and nonportable guarantees', () => {
  const now = Date.parse('2026-12-03T12:00:00Z');
  const call = (state, honor_by = '2026-12-03T11:00:00Z') => ({state, honor_by});
  const record = overrides => ({state: 'active', backer: 'reviewer-one', acceptance: {accepted: true},
    terms: {scope: 'current_holder_of_deal', expires_at: '2026-12-04T12:00:00Z'},
    calls: [call('honored'), call('open'), call('failed'), call('open', '2026-12-03T13:00:00Z')], ...overrides});
  const records = [record({}), record({backer: 'unknown-reviewer'}), record({acceptance: null}),
    record({terms: {scope: 'named_beneficiary', expires_at: '2026-12-04T12:00:00Z'}})];
  const pilot = {s: {participants: {'reviewer-one': {}}}, now: () => now, guarantees: {list: () => records}};
  const live = buildPortableCoverOverview(pilot).live_underwriting;
  assert.equal(live.honored_calls_count, 1);
  assert.equal(live.overdue_calls_count, 2);
});

test('Wave 55 cover referrals propagate only valid public handles to both host layouts', () => {
  for (const host of HOSTS) {
    const result = buildPortableCoverOverview({s: {}}, new URLSearchParams({ref: 'scout-55'}), host);
    for (const page of ['specialists', 'probe', 'launch', 'cover'])
      assert.equal(result.referral_links[page], `${host.prefix}/${page}?ref=scout-55`);
  }
});

test('Wave 55 cover responses reject unknown, repeated, and unsafe query values without reflecting them', () => {
  for (const query of ['credits=5&credits=10', 'credits=5&%63redits=10', 'extra=value',
    'ref=wallet', 'ref=abc%3Bcommand', 'credits=%3Cscript%3E', 'merged_prs=1.5']) {
    const response = createPortableCoverResponse({query, format: 'json'});
    assert.equal(response.status, 400);
    cleanText(response.body);
    assert.doesNotMatch(response.body, /<script>|abc;command/);
    assert.deepEqual(JSON.parse(response.body), response.json);
  }
});

for (const host of HOSTS) test(`Wave 55 cover response has inert HTML and serialized JSON on ${host.origin}`, () => {
  const options = {pilot: {s: {}}, query: new URLSearchParams({credits: '10', merged_prs: '3'}), ...host};
  const response = createPortableCoverResponse(options);
  assert.equal(response.status, 200);
  cleanHtml(response.body);
  cleanText(JSON.stringify(response.json));
  const json = createPortableCoverResponse({...options, format: 'json'});
  assert.equal(json.status, 200);
  assert.match(header(json.headers, 'Content-Type'), /application\/json/i);
  assert.deepEqual(JSON.parse(json.body), json.json);
  cleanText(json.body);
});
