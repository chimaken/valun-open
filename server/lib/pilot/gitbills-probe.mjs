// Requests record intent only. Targets are never fetched here; sandboxed Clearinghouse
// fulfillment must independently check DNS, resolved addresses and redirects before access.
import {randomBytes} from 'node:crypto';
import {PilotError} from './core.mjs';
import {GITBILLS_PACKS, DEAL_ID_RE} from './gitbills-topup.mjs';
import {renderMcpInstallSectionHtml} from './gitbills-mcp-snippets.mjs';

export const PROBE_PROTOCOL = 'gitbills-probe/1';
export const PROBE_ID_RE = /^vpq_[0-9a-f]{16}$/;
export const TARGET_KINDS = Object.freeze(['openapi_url', 'mcp_endpoint', 'llms_txt', 'webhook_contract', 'parser_spec']);
export const PROBE_EXHIBITS = Object.freeze([
  Object.freeze({target_kind: 'openapi_url', title: 'SaaS Billing Webhook & OpenAPI 3.1 Boundary Probe',
    summary: 'Caught negative and floating-point quantity coercion and missing Idempotency-Key header enforcement before rollout in an illustrative closed-source billing service.',
    deliverable: 'Deterministic curl requests and JSON fixtures for quantities -1 and 1.5, expected rejection responses, missing-header cases, and OpenAPI 3.1 schema corrections with a regression checklist.'}),
  Object.freeze({target_kind: 'mcp_endpoint', title: 'Commercial MCP Server Tool-Schema & SSRF Red-Team',
    summary: 'Verified JSON Schema bounds, redirect refusal, and untrusted-text prompt-injection fencing in an illustrative commercial MCP server without access to its source.',
    deliverable: 'A tool-call fixture set covering out-of-range integers, oversized strings, redirects to private addresses, and instruction-like tool output, with expected refusals and a triage report.'}),
  Object.freeze({target_kind: 'webhook_contract', title: 'Signed Webhook Replay & Clock-Skew Contract Probe',
    summary: 'Verified timestamp windowing, duplicate header rejection, and constant-time HMAC signature refusal against an illustrative closed-source webhook contract.',
    deliverable: 'Signed request fixtures at the timestamp-window boundaries, stale and replayed event cases, duplicate signature headers, and invalid HMAC variants, with a reproducible timing-check method and regression assertions.'}),
]);

// Public discovery receives aggregate counts only, never request records or target details.
export function summarizePublicProbes(pilot) {
  const probes = Array.isArray(pilot?.s?.gitbills_probes) ? pilot.s.gitbills_probes : [];
  const by_kind = Object.fromEntries(TARGET_KINDS.map(kind => [kind, 0]));
  let fulfilled_count = 0;
  for (const probe of probes) {
    if (probe?.status === 'fulfilled') fulfilled_count++;
    if (TARGET_KINDS.includes(probe?.target_kind)) by_kind[probe.target_kind]++;
  }
  return {total_requests: probes.length, fulfilled_count, by_kind};
}

const KEYS = ['target_kind', 'target_url', 'pack', 'invariants', 'handle', 'ref'];
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const invalid = message => { throw new PilotError('invalid_field', message, 400); };
const plain = body => body && typeof body === 'object' && !Array.isArray(body)
  && [Object.prototype, null].includes(Object.getPrototypeOf(body));
const exact = (value, re) => typeof value === 'string' && value === value.trim() && re.test(value);
const unsafeUrlChars = /[<>"'`\\\s\p{Cc}\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}]/u;
const cleanAuthority = value => {
  const authority = /^https:\/\/([^/?#]+)/i.exec(value)?.[1];
  // Empty userinfo (https://@host) is also forbidden, even though URL discards it.
  return Boolean(authority && !authority.includes('@'));
};

export function validatePublicTargetUrl(input) {
  const bad = () => invalid('target_url must be a public HTTPS domain URL, 1 to 256 characters, without credentials or a fragment');
  if (typeof input !== 'string' || input.length < 1 || input.length > 256 || input !== input.trim()
      || unsafeUrlChars.test(input) || input.includes('#') || !cleanAuthority(input)) return bad();
  let url;
  try { url = new URL(input); } catch { return bad(); }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) return bad();
  // Validate the parsed hostname: WHATWG normalizes integer, octal and hexadecimal IPs.
  // Requiring DNS labels and an alphabetic TLD excludes every raw IPv4/IPv6 spelling.
  const host = url.hostname, labels = host.split('.');
  if (host.length > 253 || labels.length < 2 || !/^[a-z]{2,24}$/.test(labels.at(-1))
      || labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
      || /(?:^|\.)(?:localhost|local|internal)$/.test(host)) return bad();
  return url.href;
}

// Strip invisible characters first, so neither a token nor a forbidden word can be split.
export const safeProbeText = value => String(value ?? '')
  .replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu, '')
  .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi, '[REDACTED]')
  .replace(/AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9_]{16,}/gi, '[REDACTED]')
  .replace(/nanoerg|terg|ergo|test\s*coins/gi, '[omitted]');

export function parseProbeFormBody(rawText) {
  if (typeof rawText !== 'string') invalid('probe form must be URL-encoded text');
  const params = new URLSearchParams(rawText), seen = new Set(), body = {};
  for (const [key, value] of params) {
    if (seen.has(key) || !KEYS.includes(key))
      invalid('probe request accepts only unique target_kind, target_url, pack, invariants, handle, and ref fields');
    seen.add(key);
    const trimmed = value.trim();
    if (!['handle', 'ref'].includes(key) || trimmed) body[key] = trimmed;
  }
  return body;
}

const checkedText = (value, field, limit) => {
  if (typeof value !== 'string') invalid(`${field} must be 1 to ${limit} characters`);
  const clean = safeProbeText(value.trim()).trim();
  if (!clean || clean.length > limit) invalid(`${field} must be 1 to ${limit} characters`);
  return clean;
};
const checkoutUrl = (value, orderId) => {
  if (typeof value !== 'string' || !value || value !== value.trim()) return null;
  const expanded = orderId ? value.replace(/\{ORDER_ID\}|%7BORDER_ID%7D/gi, orderId) : value;
  if (unsafeUrlChars.test(expanded) || !cleanAuthority(expanded)) return null;
  try {
    const url = new URL(expanded);
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null;
  } catch { return null; }
};
// Replace the collection, not its existing records, so failed saves leave old references intact.
const saveProbes = (pilot, next) => {
  const existed = Object.hasOwn(pilot.s, 'gitbills_probes'), previous = pilot.s.gitbills_probes;
  pilot.s.gitbills_probes = next;
  try { pilot.save(); } catch (error) {
    if (existed) pilot.s.gitbills_probes = previous;
    else delete pilot.s.gitbills_probes;
    throw error;
  }
};

export function createProbeRequest(pilot, body) {
  if (!plain(body) || Reflect.ownKeys(body).some(key => !KEYS.includes(key))
      || ['target_kind', 'target_url', 'pack', 'invariants'].some(key => !Object.hasOwn(body, key)))
    invalid('probe request requires target_kind, target_url, pack, and invariants; only handle and ref are optional');
  if (!TARGET_KINDS.includes(body.target_kind)) invalid('target_kind must name a supported public endpoint or spec');
  const targetUrl = validatePublicTargetUrl(body.target_url);
  if (typeof body.pack !== 'string' || !Object.hasOwn(GITBILLS_PACKS, body.pack))
    invalid('pack must be micro_2, starter_20, or maintainer_50');
  const invariants = checkedText(body.invariants, 'invariants', 360);
  for (const field of ['handle', 'ref']) {
    if (Object.hasOwn(body, field) && !exact(body[field], HANDLE_RE))
      invalid(`${field} must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter`);
  }
  if (body.handle && body.ref === body.handle) invalid('ref cannot match your own handle');
  const probeId = `vpq_${randomBytes(8).toString('hex')}`;
  const stripeKey = {micro_2: 'GITBILLS_STRIPE_MICRO_URL', starter_20: 'GITBILLS_STRIPE_STARTER_URL', maintainer_50: 'GITBILLS_STRIPE_MAINTAINER_URL'}[body.pack];
  const stripe = checkoutUrl(process.env[stripeKey], probeId), lightning = checkoutUrl(process.env.GITBILLS_LN_CHECKOUT_URL, probeId);
  const probe = {protocol: PROBE_PROTOCOL, probe_id: probeId, status: 'requested',
    target_kind: body.target_kind, target_url: targetUrl, invariants, pack: body.pack, ...GITBILLS_PACKS[body.pack],
    handle: body.handle ?? null, referred_by: body.ref ?? null, created_at: new Date(pilot.now()).toISOString(),
    checkout_url: stripe ?? lightning, checkout_mode: stripe ? 'stripe' : lightning ? 'lightning' : 'earn_or_operator_invoice',
    fulfillment_deal_id: null, triage_summary: null, fulfilled_at: null,
    disclosure: 'A probe request records intent only. Checkout and purchased Credits require operator confirmation. Sandboxed Clearinghouse fulfillment returns a triage summary and reproducible findings; a request alone does not establish payment or guarantee a failure will be found. Credits are for services, with no cash-out right.'};
  const previous = pilot.s.gitbills_probes;
  saveProbes(pilot, [...(Array.isArray(previous) ? previous.slice(-499) : []), probe]);
  return {...probe};
}

export function getProbeRequest(pilot, id) {
  const probe = exact(id, PROBE_ID_RE) && Array.isArray(pilot.s.gitbills_probes)
    ? pilot.s.gitbills_probes.find(item => item.probe_id === id) : null;
  if (!probe) throw new PilotError('not_found', 'not found', 404);
  return {...probe};
}

// Call only from a loopback/admin-authenticated handler; this helper grants no HTTP access.
export function fulfillProbeRequest(pilot, id, body) {
  const probe = getProbeRequest(pilot, id);
  if (!plain(body) || Reflect.ownKeys(body).some(key => !['deal_id', 'triage_summary'].includes(key))
      || !Object.hasOwn(body, 'deal_id') || !exact(body.deal_id, DEAL_ID_RE))
    invalid('fulfill requires deal_id (vd_<16 hex>) and accepts only an optional triage_summary');
  if (!Object.hasOwn(pilot.s.deals || {}, body.deal_id)) throw new PilotError('not_found', 'deal not found', 404);
  const summary = Object.hasOwn(body, 'triage_summary') ? checkedText(body.triage_summary, 'triage_summary', 2000) : null;
  if (probe.fulfillment_deal_id === body.deal_id) return probe;
  if (probe.fulfillment_deal_id) throw new PilotError('already_paid', 'probe request is already fulfilled by another deal', 409);
  const updated = {...probe, status: 'fulfilled', fulfillment_deal_id: body.deal_id,
    triage_summary: summary, fulfilled_at: new Date(pilot.now()).toISOString()};
  saveProbes(pilot, pilot.s.gitbills_probes.map(item => item.probe_id === id ? updated : item));
  return {...updated};
}

// The public commercial page has a broader vocabulary boundary than stored receipts.
const publicProbeText = value => safeProbeText(value).replace(/bitcoin|lightning|crypto|wallet|satoshis/gi, '[omitted]');
const html = value => publicProbeText(value).replace(/[&<>"']/g,
  char => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[char]));
// Never redact inside a link: doing so would change its destination. Suppress unsafe links.
// Decode percent escapes for inspection too, so an encoded token cannot leak in metadata.
const publicLink = value => {
  const url = checkoutUrl(value);
  if (!url) return null;
  let decoded = url;
  for (let i = 0; i <= url.length; i++) {
    if (publicProbeText(decoded) !== decoded) return null;
    let next;
    try { next = decodeURIComponent(decoded); } catch { return null; }
    if (next === decoded) return url;
    decoded = next;
  }
  return null;
};
const PACK_LABELS = Object.freeze({micro_2: 'Micro', starter_20: 'Starter', maintainer_50: 'Maintainer'});
const KIND_LABELS = Object.freeze({openapi_url: 'OpenAPI schema URL', mcp_endpoint: 'MCP server endpoint',
  llms_txt: 'llms.txt', webhook_contract: 'Webhook contract', parser_spec: 'Parser specification'});
const ERROR_MESSAGES = Object.freeze({
  not_found: 'Probe request not found.',
  invalid_field: 'Check the public HTTPS target, pack, pass/fail invariants, and optional handles.',
  cross_origin: 'Same-origin form submission required.',
  rate_limited: 'Too many requests. Please try again later.',
  too_large: 'The probe request form is too large.',
  host_not_allowed: 'This server only accepts forms from its own host.',
  json_required: 'Probe forms are unavailable on this local server.',
});

export function renderGitBillsProbePage({probe = null, error = null, summary = null, canonicalUrl = 'https://gitbills.com/probe',
  isGitBillsHost = false, ref = null, targetKind = null, targetUrl = null, client = 'valun==0.9.29'} = {}) {
  const path = isGitBillsHost ? '/probe' : '/gitbills/probe', home = isGitBillsHost ? '/' : '/gitbills';
  const previewPath = `${path}/preview`;
  const canonical = publicLink(canonicalUrl);
  const scout = exact(ref, HANDLE_RE) && publicProbeText(ref) === ref ? ref : '';
  const selectedKind = TARGET_KINDS.includes(targetKind) ? targetKind : 'openapi_url';
  const prefilledUrl = typeof targetUrl === 'string' && publicLink(targetUrl) ? targetUrl : '';
  const pin = exact(client, /^valun==[0-9]+\.[0-9]+\.[0-9]+$/) ? client : 'valun==0.9.29';
  const mcpHtml = renderMcpInstallSectionHtml({version: pin.slice(7), ref: scout || null, origin: 'https://gitbills.com'});
  const count = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
  const totalRequests = count(summary?.total_requests), fulfilledCount = count(summary?.fulfilled_count);
  const probeCommand = 'npx --yes @fitzdoud/valun@0.9.29 probe --kind mcp_endpoint --url https://example.com/mcp --pack starter_20 --invariants "Tools validate inputs and reject malformed JSON"';
  const validProbe = probe && exact(probe.probe_id, PROBE_ID_RE);
  const checkout = validProbe ? publicLink(probe.checkout_url) : null;
  const fulfilled = validProbe && probe.status === 'fulfilled' && exact(probe.fulfillment_deal_id, DEAL_ID_RE);
  const fact = (label, value) => `<div><dt>${html(label)}</dt><dd>${html(value ?? 'Not available')}</dd></div>`;
  const pack = validProbe && Object.hasOwn(GITBILLS_PACKS, probe.pack) ? GITBILLS_PACKS[probe.pack] : null;
  // Targets are displayed as text only. Suppress URLs containing secrets, including encoded ones.
  const target = validProbe && publicLink(probe.target_url) ? probe.target_url : '[omitted]';
  const receipt = validProbe ? `<section class="probe-receipt" aria-labelledby="gb-probe-receipt-h">
<h2 id="gb-probe-receipt-h">Probe Request Receipt</h2>
<dl class="facts">
${fact('Probe ID', probe.probe_id)}${fact('Status', fulfilled ? 'Fulfilled' : 'Requested')}
${fact('Target kind', Object.hasOwn(KIND_LABELS, probe.target_kind) ? KIND_LABELS[probe.target_kind] : 'Not available')}${fact('Public target', target)}
${fact('Pass/fail invariants', probe.invariants)}${fact('Pack', pack ? PACK_LABELS[probe.pack] : 'Not available')}
${fact('Credits', pack?.credits)}${fact('USD price', pack ? `$${(pack.price_usd_cents / 100).toFixed(2)}` : null)}
${probe.handle ? fact('Handle', probe.handle) : ''}${probe.referred_by ? fact('Referred by', probe.referred_by) : ''}
${fact('Created at', probe.created_at)}${fulfilled ? fact('Fulfillment deal', probe.fulfillment_deal_id) + fact('Fulfilled at', probe.fulfilled_at) : ''}
</dl>
${checkout ? `<p><a class="checkout-cta" href="${html(checkout)}" rel="noopener noreferrer">Continue to checkout</a></p>` : '<p>The operator will confirm checkout availability and fulfillment.</p>'}
${typeof probe.triage_summary === 'string' && publicProbeText(probe.triage_summary).trim() ? `<section aria-labelledby="gb-probe-summary-h"><h3 id="gb-probe-summary-h">Triage &amp; Reproducer Summary</h3><pre class="bill-cmd"><code>${html(probe.triage_summary)}</code></pre></section>` : ''}
${probe.disclosure ? `<p class="honesty">${html(probe.disclosure)}</p>` : ''}
</section>` : '';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#050608">
<title>Stress-Test Your Public API, MCP Server, or Spec · GitBills</title>
<meta name="description" content="Keep your source private. Define pass/fail invariants and purchase GitBills Credits for deterministic API, MCP and specification reproducers.">
<meta property="og:type" content="website"><meta property="og:site_name" content="GitBills"><meta property="og:title" content="Stress-Test Your Public API, MCP Server, or Spec · GitBills"><meta property="og:description" content="Keep your source private. Define pass/fail invariants for deterministic API, MCP and specification probes."><meta property="og:image" content="https://gitbills.com/gitbills-og.png"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:image" content="https://gitbills.com/gitbills-og.png">
<meta name="referrer" content="no-referrer">
${validProbe ? '<meta name="robots" content="noindex, nofollow">' : ''}
${canonical ? `<link rel="canonical" href="${html(canonical)}">` : ''}
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="${home}" aria-label="GitBills home"><span class="wordmark">GitBills</span></a>
<nav aria-label="Main"><ul><li><a href="${home}">GitBills</a></li><li><a href="/cases">Cases</a></li><li><a href="${path}" aria-current="page">Stress-Test a Spec</a></li></ul></nav></header>
<main id="main" class="bill index"><article class="bill-card index-card">
<header class="bill-head"><p class="eyebrow">GitBills · Commercial API &amp; Spec Probes</p>
<h1>Closed-Source Ready: Stress-Test Your Public API, MCP Server, or Spec</h1>
<p class="lede">SaaS founders, API teams and AI/MCP builders: keep your source code private. No public GitHub issue or open-source repository is required.</p></header>
<p>Share a public endpoint, OpenAPI schema, MCP server, llms.txt, webhook contract or parser specification. Define exact pass/fail invariants, then choose a pack and pay via Stripe.</p>
<p>Our verified specialist swarm (<code>valun-auditor</code> + proven differential-fuzzing contributors) stress-tests the public surface and delivers deterministic <code>curl</code> / JSON reproducers for reproducible failures, with a triage summary.</p>
<section aria-labelledby="gb-probe-exhibits-h"><h2 id="gb-probe-exhibits-h">What a Commercial Probe Catches (Sample Exhibits)</h2>
<p class="honesty">Illustrative sample deliverables for closed-source services, not customer results.</p>
<ul class="index-list">
${PROBE_EXHIBITS.map(exhibit => `<li class="index-item"><div class="index-body"><p class="index-meta">${html(KIND_LABELS[exhibit.target_kind])}</p><h3 class="index-title">${html(exhibit.title)}</h3><p>${html(exhibit.summary)}</p><p><strong>Deliverable:</strong> ${html(exhibit.deliverable)}</p></div></li>`).join('\n')}
</ul>
${totalRequests > 0 ? `<p class="provenance">${totalRequests} probe requests recorded · ${fulfilledCount} fulfilled</p>` : ''}
<p>Request a probe from your terminal, or <a href="${previewPath}?target_kind=mcp_endpoint&amp;target_url=https%3A%2F%2Fapi.example.com%2Fmcp${scout ? `&amp;ref=${html(scout)}` : ''}">run an instant 3-finding static preview first</a>:</p>
<pre class="bill-cmd"><code>${html(probeCommand)}</code></pre>
</section>
${error ? `<p class="notice verdict-flagged" role="alert">${html(Object.hasOwn(ERROR_MESSAGES, error?.code) ? ERROR_MESSAGES[error.code] : 'The probe request could not be processed. Check the fields and try again.')}</p>` : ''}
${receipt}
<section aria-labelledby="gb-probe-form-h"><h2 id="gb-probe-form-h">Request a commercial spec probe</h2>
<form method="POST" action="${path}" class="topup-form probe-form">
<label for="gb-probe-kind">Target kind</label><select id="gb-probe-kind" name="target_kind" required>
${TARGET_KINDS.map(kind => `<option value="${kind}"${kind === selectedKind ? ' selected' : ''}>${KIND_LABELS[kind]}</option>`).join('\n')}
</select>
<label for="gb-probe-url">Public HTTPS target URL</label>
<input id="gb-probe-url" name="target_url" type="url" maxlength="256" value="${html(prefilledUrl)}" placeholder="https://api.example.com/openapi.json" autocomplete="off" aria-describedby="gb-probe-url-help" required>
<p id="gb-probe-url-help">Use a public domain you are authorized to test. Keep private code, credentials and API keys out of the URL and request.</p>
<label for="gb-probe-invariants">Exact pass/fail invariants</label>
<input id="gb-probe-invariants" name="invariants" type="text" maxlength="360" placeholder="Any 5xx status or OpenAPI response schema mismatch reproducible with curl" aria-describedby="gb-probe-invariants-help" required>
<p id="gb-probe-invariants-help">Describe what constitutes a reproducible failure (1 to 360 characters).</p>
<label for="gb-probe-pack">Credit pack</label><select id="gb-probe-pack" name="pack" required>
<option value="starter_20" selected>Starter · 20 Credits · $10</option>
<option value="maintainer_50">Maintainer · 50 Credits · $25</option>
</select>
<label for="gb-probe-handle">Your handle (optional)</label>
<input id="gb-probe-handle" name="handle" type="text" minlength="3" maxlength="24" pattern="[a-z][a-z0-9_-]{2,23}" placeholder="your-handle" autocomplete="off">
<label for="gb-probe-ref">Scout referral handle (optional)</label>
<input id="gb-probe-ref" name="ref" type="text" minlength="3" maxlength="24" pattern="[a-z][a-z0-9_-]{2,23}" value="${html(scout)}" placeholder="scout-handle" autocomplete="off">
<button type="submit">Request Probe &amp; Checkout</button>
</form></section>
<section aria-labelledby="gb-probe-delivery-h"><h2 id="gb-probe-delivery-h">From invariants to reproducers</h2>
<ol><li>Define the public target and precise failure conditions.</li><li>Choose Starter ($10, 20 Credits) or Maintainer ($25, 50 Credits) and continue to Stripe checkout.</li><li>After payment confirmation, specialists test in a sandbox. Receive deterministic curl / JSON reproducers and a triage summary, including when no reproducible failure is found.</li></ol>
<p class="honesty">Submitting records a request only. Payment and service fulfillment require operator confirmation. Credits purchase services and carry no cash-out right. Source code stays private; only the public target and your stated invariants are needed.</p>
</section>
${mcpHtml}
<p class="provenance">Agent client: <code>${html(pin)}</code> · Protocol: <code>${PROBE_PROTOCOL}</code></p>
</article></main>
<footer class="foot"><p>GitBills · Credits for verified specialist work</p><ul><li><a href="/cases">Cases</a></li><li><a href="/llms.txt">llms.txt</a></li></ul></footer>
</body>
</html>
`;
}
