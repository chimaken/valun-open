// Bounded static analysis only: no target resolution, requests, execution or state writes.
import {PilotError} from './core.mjs';
import {TARGET_KINDS, validatePublicTargetUrl} from './gitbills-probe.mjs';

export const PROBE_PREVIEW_PROTOCOL = 'gitbills-probe-preview/1';
export const PREVIEW_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const PREVIEW_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': PREVIEW_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});
export const MAX_SPEC_SNIPPET_CHARS = 8192;

const REF_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/gi;
const KEYS = new Set(['target_kind', 'target_url', 'spec_snippet', 'ref']);
const MAX_FORM_CHARS = 100_000;
const invalid = () => { throw new PilotError('invalid_field', 'Use a supported target kind, a public HTTPS URL, a bounded snippet, and an optional referral handle.', 400); };
const plain = value => value && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const esc = value => safePreviewText(value).replace(/[&<>"']/g,
  char => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[char]));

export function safePreviewText(value) {
  if (typeof value !== 'string') return '';
  return value.normalize('NFKC').replace(/\r\n?/g, '\n')
    .replace(/[\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}\p{Zl}\p{Zp}]/gu, '')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '')
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi, '[REDACTED]')
    .replace(/AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9_]{16,}/gi, '[REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+\/-]+=*/gi, 'Bearer [REDACTED]')
    .replace(/((?:["']?)(?:api[_-]?key|access[_-]?key|secret|password|authorization|access_token|token)(?:["']?)\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s,;&}]+)/gi, '$1"[REDACTED]"')
    .replace(FORBIDDEN, '[omitted]');
}

// Inspect decoded spellings too. Never rewrite a destination to redact it: omit it.
function publicTarget(value) {
  let decoded = value;
  for (let i = 0; i <= value.length; i++) {
    if (safePreviewText(decoded) !== decoded || /[<>"'`\\\s]/.test(decoded)
        || /[?&](?:key|auth|signature|sig|credential|password|secret|api[_-]?key|access[_-]?key)=/i.test(decoded)) return null;
    let next;
    try { next = decodeURIComponent(decoded); } catch { return null; }
    if (next === decoded) return value;
    decoded = next;
  }
  return null;
}

const KIND_LABELS = Object.freeze({openapi_url: 'OpenAPI contract', mcp_endpoint: 'MCP tool contract',
  llms_txt: 'llms.txt instructions', webhook_contract: 'Webhook contract', parser_spec: 'Parser specification'});

function scalar(text) {
  const value = text.trim().replace(/\s+#.*$/, '');
  try { return JSON.parse(value); } catch { /* A small YAML scalar subset follows. */ }
  if (/^'.*'$/.test(value)) return value.slice(1, -1);
  if (value.startsWith('{') || value.startsWith('[')) {
    try {
      return JSON.parse(value.replace(/([{,]\s*)([\w.-]+)\s*:/g, '$1"$2":')
        .replace(/(:\s*|\[\s*|,\s*)(string|array|object|integer|number)(?=\s*[,}\]])/g, '$1"$2"'));
    } catch { /* Unsupported flow syntax stays a string; no YAML execution or aliases. */ }
  }
  return value;
}

function contractTree(snippet) {
  try { return JSON.parse(snippet); } catch { /* Markdown may wrap a JSON document. */ }
  const start = snippet.indexOf('{'), end = snippet.lastIndexOf('}');
  if (start >= 0 && end > start) {
    try { return JSON.parse(snippet.slice(start, end + 1)); } catch { /* Inspect indented YAML. */ }
  }
  const root = Object.create(null), stack = [{indent: -1, node: root}];
  let sequence = 0;
  for (const line of snippet.split('\n')) {
    const match = /^( *)(-\s+)?(["']?)([\w.$/-]+)\3\s*:\s*(.*)$/.exec(line);
    if (!match) continue;
    const indent = match[1].length;
    while (stack.length > 1 && stack.at(-1).indent >= indent) stack.pop();
    let parent = stack.at(-1).node;
    if (match[2]) {
      const item = Object.create(null);
      parent[`item_${sequence++}`] = item;
      stack.push({indent, node: item});
      parent = item;
    }
    const key = match[4], text = match[5];
    if (!text || text === '|' || text === '>') {
      const node = Object.create(null);
      parent[key] = node;
      stack.push({indent: indent + (match[2] ? 2 : 0), node});
    } else {
      Object.defineProperty(parent, key, {value: scalar(text), enumerable: true, configurable: true, writable: true});
    }
  }
  return root;
}

function boundedUrlSchema(schema) {
  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return schema.enum.every(value => { try { validatePublicTargetUrl(value); return true; } catch { return false; } });
  }
  const hosts = schema.allowedHosts ?? schema.allowed_hosts ?? schema.hostname_allowlist;
  if (Array.isArray(hosts) && hosts.length && hosts.every(host => {
    if (typeof host !== 'string' || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(host)) return false;
    try { validatePublicTargetUrl(`https://${host}`); return true; } catch { return false; }
  })
      && (schema.scheme === 'https' || schema.protocol === 'https' || schema.protocol === 'https:')) return true;
  // A fixed authority in an anchored pattern is useful evidence. A generic uri format is not.
  const pattern = typeof schema.pattern === 'string' ? schema.pattern.replaceAll('\\/', '/') : '';
  const authority = /^\^https:\/\/([a-z0-9-]+(?:\\\.[a-z0-9-]+)+)(?:\/|\$)/i.exec(pattern)?.[1];
  if (!authority || pattern.includes('|') || !pattern.endsWith('$')) return false;
  try { validatePublicTargetUrl(`https://${authority.replaceAll('\\.', '.')}`); return true; } catch { return false; }
}

function inspectContract(snippet, kind, target) {
  const counts = {unbounded: 0, numeric: 0, open: 0, url: 0};
  const tree = contractTree(snippet), stack = [[tree, '']];
  let idempotency = false, skew = false;
  while (stack.length) {
    const [node, key] = stack.pop();
    if (!node || typeof node !== 'object') continue;
    const types = Array.isArray(node.type) ? node.type : [node.type];
    const hasEnum = Array.isArray(node.enum) && node.enum.length > 0;
    const maxLength = Number.isSafeInteger(node.maxLength) && node.maxLength >= 0;
    const maxItems = Number.isSafeInteger(node.maxItems) && node.maxItems >= 0;
    if ((types.includes('string') && !maxLength && !hasEnum && !(typeof node.pattern === 'string' && node.pattern.length))
        || (types.includes('array') && !maxItems && !hasEnum)) counts.unbounded++;
    const money = /(?:price|quantity|amount)/i.test(key) && ('type' in node || 'format' in node);
    if (types.includes('number') || (money && (!types.includes('integer')
        || !Number.isSafeInteger(node.minimum) || !Number.isSafeInteger(node.maximum)
        || node.minimum < 0 || node.minimum > node.maximum))) counts.numeric++;
    if ((types.includes('object') || key === 'inputSchema') && node.additionalProperties !== false) counts.open++;
    if (/(?:url|uri|callback|webhook)/i.test(key) && (types.includes('string') || node.format === 'uri' || node.format === 'url')
        && !boundedUrlSchema(node)) counts.url++;
    if (node.name === 'Idempotency-Key' && node.in === 'header' && node.required === true) idempotency = true;
    if (Object.hasOwn(node, 'Idempotency-Key') && node['Idempotency-Key']?.required === true) idempotency = true;
    for (const [childKey, child] of Object.entries(node)) {
      if (/(?:timestamp.*(?:skew|window)|(?:skew|window|tolerance).*seconds)/i.test(childKey)
          && typeof child === 'number' && Number.isFinite(child) && child > 0) skew = true;
      if (child && typeof child === 'object') stack.push([child, childKey]);
    }
  }
  // Only prose-only Markdown uses prose declarations; YAML descriptions are not guarantees.
  const markdown = tree && typeof tree === 'object' && Object.keys(tree).length === 0;
  if (markdown && /(?:require[ds]?|must (?:send|include))[^\n]{0,60}Idempotency-Key/i.test(snippet)) idempotency = true;
  if (markdown && /(?:timestamp|clock)[^\n]{0,40}(?:skew|window|tolerance)[^\n]{0,25}\b[1-9][0-9]*\s*(?:s\b|seconds?|minutes?)/i.test(snippet)) skew = true;
  const webhook = kind === 'webhook_contract' || /(?:webhook|payment)/i.test(target) || /(?:webhook|payment)/i.test(snippet);
  const external = kind === 'mcp_endpoint' || kind === 'llms_txt' || /"(?:tools|inputSchema)"/.test(snippet);
  const fence = /<untrusted[_-](?:text|content)>|BEGIN[ _-]UNTRUSTED|```untrusted|untrusted[_-](?:text|content)\s*[:=]/i.test(snippet);
  return {...counts, replay: webhook && (!idempotency || !skew), fence: external && !fence};
}

const finding = (id, severity, title, evidence, why_it_matters, deep_probe_check) =>
  ({id, severity, title, evidence, why_it_matters, deep_probe_check});

const LOCKED_CHECKS = Object.freeze([
  '50,000-case deterministic boundary fuzzing', 'Redirect-chain SSRF simulation', 'Multi-model blind review',
  'SHA-256 valun-deliverable/1 regression bundle', 'Negative and fractional numeric rejection',
  'Exponent and non-finite numeric coercion', 'Oversized string and collection limits', 'Extra-field and prototype isolation',
  'HTTPS scheme and hostname allowlists', 'Duplicate header and host-header rejection',
  'Replay and timestamp-skew boundaries', 'Idempotency under duplicate delivery',
  'External-content instruction isolation', 'Version and content-hash regression pinning',
]);

export function analyzeProbePreview({target_kind, target_url, spec_snippet = '', ref} = {}) {
  if (!TARGET_KINDS.includes(target_kind)) invalid();
  const target = validatePublicTargetUrl(target_url);
  if (typeof spec_snippet !== 'string' || spec_snippet.length > MAX_SPEC_SNIPPET_CHARS) invalid();
  if (ref !== undefined && (typeof ref !== 'string' || !REF_RE.test(ref) || safePreviewText(ref) !== ref)) invalid();
  const snippet = safePreviewText(spec_snippet), candidates = [];
  const kindLabel = KIND_LABELS[target_kind];
  if (snippet.trim()) {
    const checks = inspectContract(snippet, target_kind, target);
    if (checks.unbounded) candidates.push(finding('unbounded_string_or_array_input', 'high', 'Bound string and array inputs',
      `${checks.unbounded} supplied schema definitions lack an explicit length, collection limit, enumeration or string pattern.`,
      'Oversized input can exhaust parsing time or memory.', 'Send values just below, at and above each declared limit.'));
    if (checks.numeric) candidates.push(finding('float_or_unbounded_numeric_coercion', 'high', 'Specify safe integer and numeric bounds',
      `${checks.numeric} supplied numeric definitions allow fractions or omit safe integer minimum and maximum bounds.`,
      'Values such as -1, 1.5, 1e-06 and NaN can change quantities or bypass price checks.', 'Exercise negative, fractional, exponent, non-finite and unsafe integer inputs.'));
    if (checks.open) candidates.push(finding('open_object_additional_properties', 'medium', 'Close object input schemas',
      `${checks.open} object or inputSchema definitions do not set additionalProperties to false.`,
      'Unexpected fields can cross validation boundaries or reach prototype-sensitive code.', 'Try extra properties, constructor names and nested prototype keys.'));
    if (checks.url) candidates.push(finding('ssrf_url_parameter_without_allowlist', 'high', 'Constrain URL inputs to approved hosts',
      `${checks.url} URL-like fields lack an explicit HTTPS and hostname restriction.`,
      'A public entry point can pass attacker-controlled destinations to an internal service.', 'Simulate redirect chains, alternate address spellings and hostname confusion in isolation.'));
    if (checks.replay) candidates.push(finding('webhook_replay_or_idempotency_gap', 'high', 'Declare replay and duplicate-delivery limits',
      'The supplied contract does not establish both a required Idempotency-Key and a bounded timestamp-skew window.',
      'A repeated or stale event can repeat a payment or fulfillment action.', 'Replay the same event, omit the required header and test both timestamp-window edges.'));
    if (checks.fence) candidates.push(finding('untrusted_output_fence_missing', 'high', 'Fence external content as untrusted text',
      'The supplied MCP or llms.txt contract has no explicit untrusted-content fence marker.',
      'Instructions embedded in external content can be mistaken for trusted tool guidance.', 'Return adversarial external instructions inside and outside the documented fence.'));
  }
  const priorities = target_kind === 'mcp_endpoint' || target_kind === 'llms_txt'
    ? ['unbounded_string_or_array_input', 'untrusted_output_fence_missing', 'ssrf_url_parameter_without_allowlist', 'open_object_additional_properties', 'float_or_unbounded_numeric_coercion']
    : target_kind === 'webhook_contract'
      ? ['webhook_replay_or_idempotency_gap', 'ssrf_url_parameter_without_allowlist', 'float_or_unbounded_numeric_coercion', 'open_object_additional_properties']
      : ['float_or_unbounded_numeric_coercion', 'open_object_additional_properties', 'unbounded_string_or_array_input', 'ssrf_url_parameter_without_allowlist', 'webhook_replay_or_idempotency_gap'];
  const rank = id => { const index = priorities.indexOf(id); return index < 0 ? priorities.length : index; };
  candidates.sort((a, b) => rank(a.id) - rank(b.id));
  const parsed = new URL(target);
  candidates.push(
    finding('query_string_secret_leakage', parsed.search ? 'medium' : 'info', 'Keep secrets out of shared URLs',
      parsed.search ? 'The submitted URL includes a query string; its values are not displayed in this check.' : 'The submitted URL has no query string; check subsequent request examples before sharing.',
      `${kindLabel} URLs may appear in logs, browser history or shared previews.`, 'Verify credentials are excluded from URLs, examples and diagnostic receipts.'),
    finding('version_or_content_hash_pinning', 'info', 'Pin the contract version or content hash',
      `${kindLabel} is identified by a ${parsed.pathname === '/' ? 'root' : 'path-based'} URL; this preview has not retrieved or hashed its content.`,
      'A changed contract can invalidate earlier findings and reproducibility.', 'Record the exact contract revision and SHA-256 digest with every regression fixture.'),
    finding('redirect_and_host_boundary', 'info', 'Check redirects and host-header boundaries',
      'The submitted URL passes static public HTTPS syntax checks. Address resolution and redirect behavior remain untested.',
      `${kindLabel} access may cross a trust boundary after a redirect or hostname change.`, 'Simulate redirects and host-header changes, rejecting private destinations at every hop.'),
  );
  const visibleTarget = publicTarget(target);
  const query = new URLSearchParams({target_kind});
  if (visibleTarget) query.set('target_url', visibleTarget);
  if (ref !== undefined) query.set('ref', ref);
  return {protocol: PROBE_PREVIEW_PROTOCOL, target_kind, target_url: visibleTarget ?? '[omitted]',
    ...(ref !== undefined ? {ref} : {}), analysis_mode: 'static_only', snippet_supplied: Boolean(snippet.trim()),
    preview_findings: candidates.slice(0, 3), locked_checks_count: 14, locked_checks: [...LOCKED_CHECKS],
    probe_checkout_path: `/probe?${query}`, target_requires_reentry: !visibleTarget,
    disclosure: 'Static checks of the supplied contract and URL only. No endpoint was contacted. Findings are review leads, not confirmed runtime failures. The deep suite requires a paid probe and is not executed by this preview.'};
}

function checkedFields(value, allowSnippet) {
  if (!plain(value) || Reflect.ownKeys(value).some(key => !KEYS.has(key) || (!allowSnippet && key === 'spec_snippet'))) invalid();
  const fields = {};
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry !== 'string') invalid();
    fields[key] = entry;
  }
  return fields;
}

export function parseProbePreviewFormBody(rawText) {
  if (typeof rawText !== 'string' || rawText.length > MAX_FORM_CHARS) invalid();
  const fields = {}, seen = new Set();
  for (const [key, value] of new URLSearchParams(rawText)) {
    if (!KEYS.has(key) || seen.has(key)) invalid();
    seen.add(key);
    if (key === 'ref' && value === '') continue;
    fields[key] = value;
  }
  if (fields.spec_snippet?.length > MAX_SPEC_SNIPPET_CHARS) invalid();
  return fields;
}

function queryFields(query) {
  if (query == null) return {};
  if (plain(query)) return checkedFields(query, false);
  if (typeof query !== 'string' && !(query instanceof URLSearchParams)) invalid();
  const text = typeof query === 'string' ? query : query.toString();
  if (text.length > 4096) invalid();
  return checkedFields(parseProbePreviewFormBody(text), false);
}

function validateOrigin(origin) {
  if (origin === undefined) return;
  const url = validatePublicTargetUrl(origin);
  if (new URL(url).origin + '/' !== url || !publicTarget(url)) invalid();
}

export function renderProbePreviewPage(result, {isGitBillsHost = false, origin} = {}) {
  validateOrigin(origin);
  // Rebuild the sole link from validated fields, never from a caller-supplied href.
  const target = result.target_requires_reentry ? null : publicTarget(validatePublicTargetUrl(result.target_url));
  if (!TARGET_KINDS.includes(result.target_kind)) invalid();
  if (result.ref !== undefined && (typeof result.ref !== 'string' || !REF_RE.test(result.ref) || safePreviewText(result.ref) !== result.ref)) invalid();
  const query = new URLSearchParams({target_kind: result.target_kind});
  if (target) query.set('target_url', target);
  if (result.ref !== undefined) query.set('ref', result.ref);
  const base = isGitBillsHost ? '' : '/gitbills';
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${esc(PREVIEW_CSP)}"><meta name="referrer" content="no-referrer"><meta name="robots" content="noindex, nofollow">
<title>Three Diagnostic Checks · GitBills</title><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/loop.css">
</head><body><a class="skip" href="#main">Skip to content</a><header class="top"><a class="brand" href="${base || '/'}">GitBills</a></header>
<main id="main" class="wrap"><h1>Three Diagnostic Checks</h1><p class="lede">${esc(KIND_LABELS[result.target_kind])} preview</p>
<p>${esc(result.disclosure)}</p><p>Public target: <code>${esc(target ?? '[omitted]')}</code></p>
${result.preview_findings.slice(0, 3).map(item => `<section class="card"><p class="eyebrow">${esc(item.severity)}</p><h2>${esc(item.title)}</h2><p><strong>Evidence:</strong> ${esc(item.evidence)}</p><p><strong>Why it matters:</strong> ${esc(item.why_it_matters)}</p><p><strong>Deep probe check:</strong> ${esc(item.deep_probe_check)}</p></section>`).join('\n')}
<section class="card"><h2>Locked Deep Adversarial Suite</h2><p>14 checks unlock with $10 Starter / $25 Maintainer on ${base}/probe.</p>
<ul>${LOCKED_CHECKS.map(check => `<li>${esc(check)}</li>`).join('')}</ul>
${!target ? '<p>The target was omitted from this shared preview. Enter a public URL without sensitive content at checkout.</p>' : ''}
<a class="btn" href="${esc(`${base}/probe?${query}`)}">Unlock with $10 Starter / $25 Maintainer</a></section>
<section class="card"><h2>Refine this preview</h2><form method="post" action="${base}/probe/preview">
<label>Target kind <select name="target_kind">${TARGET_KINDS.map(kind => `<option value="${kind}"${kind === result.target_kind ? ' selected' : ''}>${KIND_LABELS[kind]}</option>`).join('')}</select></label>
<label>Public HTTPS URL <input type="url" name="target_url" maxlength="256" required value="${esc(target ?? '')}"></label>
<label>Optional contract snippet <textarea name="spec_snippet" maxlength="8192" rows="8"></textarea></label>
${result.ref ? `<input type="hidden" name="ref" value="${esc(result.ref)}">` : ''}<button class="btn" type="submit">Run static preview</button></form></section>
</main></body></html>`;
}

export function createProbePreviewResponse({query, body, isGitBillsHost = false, origin, format = 'html'} = {}) {
  const jsonHeaders = Object.freeze({...PREVIEW_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});
  try {
    if (!['html', 'json'].includes(format)) invalid();
    validateOrigin(origin);
    const fields = queryFields(query);
    const posted = body == null ? {} : typeof body === 'string' ? parseProbePreviewFormBody(body) : checkedFields(body, true);
    if (Object.keys(posted).some(key => Object.hasOwn(fields, key))) invalid();
    const json = analyzeProbePreview({...fields, ...posted});
    if (!isGitBillsHost) json.probe_checkout_path = `/gitbills${json.probe_checkout_path}`;
    const html = renderProbePreviewPage(json, {isGitBillsHost, origin});
    return {status: 200, headers: format === 'json' ? jsonHeaders : PREVIEW_HEADERS, jsonHeaders, json,
      body: format === 'json' ? JSON.stringify(json) : html};
  } catch (error) {
    if (error.status !== 400) throw error;
    const json = {error: 'invalid_field', message: 'Check the public HTTPS target, supported kind, snippet length and referral handle.'};
    return {status: 400, headers: format === 'json' ? jsonHeaders : PREVIEW_HEADERS, jsonHeaders, json,
      body: format === 'json' ? JSON.stringify(json) : `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Invalid preview</title></head><body><main><h1>Invalid preview</h1><p>${json.message}</p></main></body></html>`};
  }
}
