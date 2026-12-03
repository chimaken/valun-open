/** Deterministic, zero-network 3-finding public API/MCP/spec preview analyzer.
 *
 * Byte-for-byte parity with `python/src/valun/probe_preview.py`. Never makes
 * outbound HTTP/DNS calls, enforces strict SSRF-safe public HTTPS domain URLs,
 * scrubs secrets and chain jargon, and builds pre-filled `/probe` links.
 */

export const PROBE_PREVIEW_PROTOCOL = 'gitbills-probe-preview/1';
export const TARGET_KINDS = Object.freeze(['openapi_url', 'mcp_endpoint', 'llms_txt', 'webhook_contract', 'parser_spec']);
export const MAX_SPEC_SNIPPET_CHARS = 8192;
export const DEFAULT_PROBE_ORIGIN = 'https://gitbills.com';

const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const ORIGIN_RE = /^https:\/\/[A-Za-z0-9.-]+(?::[1-9][0-9]{0,4})?\/?$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^[a-z]{2,24}$/;
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;
const SECRET_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9_]{16,}/gi;
const CHAIN_RE = /nanoerg|terg|ergo|test\s*coins/gi;

export class ProbePreviewError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ProbePreviewError';
    this.code = code;
    this.message = message;
  }
}

function isUnsafeCodePoint(cp, ch) {
  if (cp <= 0x20 || (cp >= 0x7f && cp <= 0x9f)) return true;
  if ('<>"\'`\\#'.includes(ch)) return true;
  if ([0x00ad, 0x034f, 0x061c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180e, 0x2028, 0x2029, 0x3164, 0xfeff, 0xffa0].includes(cp)) return true;
  if ((cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x206f) || (cp >= 0xfe00 && cp <= 0xfe0f)) return true;
  if ((cp >= 0xfff0 && cp <= 0xfff8) || (cp >= 0xe0000 && cp <= 0xe0fff)) return true;
  return false;
}

export function safePreviewText(value, limit = 240) {
  const raw = value == null ? '' : String(value).replace(LONE_SURROGATE_RE, '');
  let out = '';
  for (const ch of raw) {
    const cp = ch.codePointAt(0);
    if (cp < 0x20 && ch !== '\n' && ch !== '\t') continue;
    if ((cp >= 0x7f && cp <= 0x9f) || cp === 0x2028 || cp === 0x2029 || cp === 0xfeff) continue;
    if ((cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x206f)) continue;
    out += ch;
  }
  out = out.replace(SECRET_RE, '[REDACTED]').replace(CHAIN_RE, '[omitted]');
  return Array.from(out).slice(0, limit).join('');
}

export function validatePreviewTargetUrl(targetUrl) {
  const bad = msg => { throw new ProbePreviewError('bad_arguments', msg); };
  if (typeof targetUrl !== 'string' || targetUrl !== targetUrl.trim()
      || targetUrl.length < 1 || targetUrl.length > 256 || LONE_SURROGATE_RE.test(targetUrl)) {
    bad('target_url must be a public HTTPS domain URL (1..256 chars) without credentials or fragment');
  }
  for (const ch of targetUrl) {
    if (isUnsafeCodePoint(ch.codePointAt(0), ch)) {
      bad('target_url must be a public HTTPS domain URL (1..256 chars) without credentials or fragment');
    }
  }
  if (targetUrl.slice(0, 8).toLowerCase() !== 'https://') bad('target_url must use https://');
  const rest = targetUrl.slice(8);
  const authority = rest.split(/[/?]/, 1)[0];
  if (!authority || authority.includes('@')) bad('target_url authority must not contain credentials');
  let url;
  try { url = new URL(targetUrl); } catch { bad('target_url host is invalid'); }
  const host = url.hostname.toLowerCase();
  if (!host || host.length > 253 || url.username || url.password || url.hash) bad('target_url host is invalid');
  if (host.includes(':') || host.startsWith('[')) bad('IP literals are refused');
  const port = url.port ? Number(url.port) : null;
  if (port !== null && (!Number.isSafeInteger(port) || port < 1 || port > 65535)) bad('target_url port is invalid');
  const labels = host.split('.');
  if (labels.length < 2 || !TLD_RE.test(labels.at(-1))
      || labels.some(lbl => !LABEL_RE.test(lbl))
      || host === 'localhost' || /(?:^|\.)(?:localhost|local|internal)$/.test(host)) {
    bad('target_url must name a public DNS domain');
  }
  // Match Python urllib.parse.urlsplit path preservation (no automatic dot-segment collapsing discrepancy on raw path).
  const portPart = port === null || port === 443 ? '' : `:${port}`;
  return `https://${host}${portPart}${url.pathname || '/'}${url.search || ''}`;
}

function pyUrlEncode(pairs) {
  const pyQuote = str => Array.from(new TextEncoder().encode(str), b => {
    const ch = String.fromCharCode(b);
    if (b === 0x20) return '+';
    if (/^[A-Za-z0-9._~-]$/.test(ch)) return ch;
    return '%' + b.toString(16).toUpperCase().padStart(2, '0');
  }).join('');
  return pairs.map(([k, v]) => `${pyQuote(k)}=${pyQuote(v)}`).join('&');
}

export function previewProbe({
  target_kind = 'openapi_url',
  target_url = null,
  spec_snippet = '',
  ref = null,
  base_url = DEFAULT_PROBE_ORIGIN,
} = {}) {
  if (typeof target_kind !== 'string' || !TARGET_KINDS.includes(target_kind)) {
    throw new ProbePreviewError('bad_arguments', 'target_kind must be one of ' + TARGET_KINDS.join(', '));
  }
  const normalizedUrl = validatePreviewTargetUrl(target_url);
  const rawSnippet = spec_snippet == null ? '' : spec_snippet;
  if (typeof rawSnippet !== 'string' || LONE_SURROGATE_RE.test(rawSnippet) || rawSnippet.length > MAX_SPEC_SNIPPET_CHARS) {
    throw new ProbePreviewError('bad_arguments', `spec_snippet must be UTF-8 text up to ${MAX_SPEC_SNIPPET_CHARS} characters`);
  }
  if (ref !== null && ref !== undefined && (typeof ref !== 'string' || !HANDLE_RE.test(ref))) {
    throw new ProbePreviewError('bad_arguments', 'ref must match [a-z][a-z0-9_-]{2,23}');
  }
  if (typeof base_url !== 'string' || !ORIGIN_RE.test(base_url)) {
    throw new ProbePreviewError('bad_arguments', 'base_url must be an https:// origin');
  }
  const origin = base_url.replace(/\/+$/, '');
  const cleanSnip = safePreviewText(rawSnippet, MAX_SPEC_SNIPPET_CHARS).trim();
  const lower = cleanSnip.toLowerCase();
  const noSpace = lower.replaceAll(' ', '');
  const findings = [];

  if (cleanSnip) {
    const hasStrOrArr = noSpace.includes('"type":"string"') || noSpace.includes('"type":"array"')
      || lower.includes('type: string') || lower.includes('type: array');
    const hasBounds = ['maxlength', 'maxitems', '"enum"', '"pattern"'].some(k => lower.includes(k));
    if (hasStrOrArr && !hasBounds) {
      findings.push({
        id: 'unbounded_string_or_array_input',
        severity: 'high',
        title: 'Unbounded string or array input schema',
        evidence: 'Schema declares string/array inputs without maxLength, maxItems, enum, or pattern caps.',
        why_it_matters: 'Permits multi-megabyte payload amplification, parser backtracking, and context-window exhaustion.',
        deep_probe_check: '50,000-case boundary length, UTF-8 surrogate, and nested-array stress suite.',
      });
    }

    const hasNum = noSpace.includes('"type":"number"') || lower.includes('type: number')
      || ['"amount"', '"price"', '"quantity"', '"fee"'].some(k => lower.includes(k));
    const hasNumBounds = ['"minimum"', '"maximum"', 'multipleof', 'safeinteger'].some(k => lower.includes(k));
    if (hasNum && !hasNumBounds) {
      findings.push({
        id: 'float_or_unbounded_numeric_coercion',
        severity: 'high',
        title: 'Floating-point or unbounded numeric field coercion risk',
        evidence: 'Numeric or monetary field lacks explicit integer/minimum/maximum bounds.',
        why_it_matters: 'Inputs like -1, 1.5, 1e-06, or 9007199254740992 trigger rounding drift and negative-quantity bugs.',
        deep_probe_check: 'IEEE-754 boundary vectors (-0, 1e-07, MAX_SAFE_INTEGER+1, NaN-string) against live contract.',
      });
    }

    const hasObj = noSpace.includes('"type":"object"') || lower.includes('inputschema') || lower.includes('type: object');
    const hasClosedProps = noSpace.includes('additionalproperties":false') || lower.includes('additionalproperties: false');
    if (hasObj && !hasClosedProps) {
      findings.push({
        id: 'open_object_additional_properties',
        severity: 'medium',
        title: 'Object schema permits undeclared additionalProperties',
        evidence: 'Object/inputSchema block does not set additionalProperties: false.',
        why_it_matters: 'Allows silent parameter-typo acceptance, Mass Assignment fields, and __proto__ key smuggling.',
        deep_probe_check: 'Adversarial extra-key, duplicate-key, and prototype-property injection matrix.',
      });
    }

    const hasUrlParam = ['target_url', 'callback_url', 'webhook_url', 'redirect_uri', '"uri"', 'url"'].some(k => lower.includes(k));
    const hasUrlAllowlist = ['^https://', 'allowlist', 'redirect: "manual"', "redirect: 'manual'"].some(k => lower.includes(k));
    if (hasUrlParam && !hasUrlAllowlist) {
      findings.push({
        id: 'ssrf_url_parameter_without_allowlist',
        severity: 'high',
        title: 'URL/URI parameter lacks explicit HTTPS & IP-literal guard',
        evidence: 'Contract accepts a URL-like field without a strict https:// hostname pattern or redirect refusal.',
        why_it_matters: 'Decimal/octal IPv4 (2130706433), IPv6 loopback, and 302 redirects reach internal metadata services.',
        deep_probe_check: 'Non-destructive SSRF grammar & redirect-refusal boundary verification.',
      });
    }

    if ((target_kind === 'webhook_contract' || lower.includes('webhook'))
        && !['idempotency-key', 'timestamp', 'replay'].some(k => lower.includes(k))) {
      findings.push({
        id: 'webhook_replay_or_idempotency_gap',
        severity: 'medium',
        title: 'Webhook/mutation contract omits replay window or Idempotency-Key',
        evidence: 'No explicit timestamp tolerance window or Idempotency-Key requirement detected in snippet.',
        why_it_matters: 'Stale or retried webhook deliveries can double-credit orders without bounded replay rejection.',
        deep_probe_check: 'Clock-skew boundary, duplicate-header, and invalid-HMAC fixture verification.',
      });
    }

    if ((target_kind === 'mcp_endpoint' || target_kind === 'llms_txt')
        && !['untrusted', 'readonlyhint', 'treat external'].some(k => lower.includes(k))) {
      findings.push({
        id: 'untrusted_output_fence_missing',
        severity: 'medium',
        title: 'Agent tool/skill surface omits untrusted-data fencing guidance',
        evidence: 'MCP/skill definition does not mark external text as untrusted data or set readOnlyHint.',
        why_it_matters: 'Hostile upstream strings (PR titles, webhook payloads) can hijack calling agent tool loops.',
        deep_probe_check: 'Indirect prompt-injection & control-character escape red-team across tool outputs.',
      });
    }
  }

  const codepointLen = Array.from(cleanSnip).length;
  const fallbacks = [
    {
      id: 'transport_redirect_and_host_pinning',
      severity: 'info',
      title: 'Redirect refusal & strict TLS host-header boundary check queued',
      evidence: `Target ${normalizedUrl} (${target_kind}) requires active HTTP 301/302/307/308 refusal verification.`,
      why_it_matters: 'Clients and tool runners that follow cross-origin redirects leak Authorization headers and bypass host pins.',
      deep_probe_check: 'Clean-room redirect, Content-Length cap, and Content-Type nosniff conformance probe.',
    },
    {
      id: 'query_secret_and_header_hygiene',
      severity: 'info',
      title: 'Query-string credential refusal & error-echo sanitization check queued',
      evidence: normalizedUrl.includes('?')
        ? 'Target URL includes query parameters that must never echo raw into logs or errors.'
        : 'Public endpoint error responses must refuse credentials in query strings and scrub reflected inputs.',
      why_it_matters: 'Reflected invalid inputs and query parameters frequently leak secrets into logs or trigger parser differentials.',
      deep_probe_check: 'Unicode control/surrogate, oversized header, and malformed JSON error-contract verification.',
    },
    {
      id: 'deterministic_schema_hash_pinning',
      severity: 'info',
      title: 'Cross-runtime JSON number & canonical schema drift check queued',
      evidence: !cleanSnip
        ? `No inline spec snippet supplied for ${target_kind}; static preview inspected URL boundary only.`
        : `Analyzed ${codepointLen} chars of inline ${target_kind} contract text.`,
      why_it_matters: 'Python, Node.js, Go, and Rust JSON parsers diverge on duplicate keys, -0, 1e-06, and >53-bit integers.',
      deep_probe_check: '50,000-case cross-runtime parser & schema conformance run with SHA-256-bound deliverable.',
    },
  ];

  const seenIds = new Set(findings.map(f => f.id));
  for (const fb of fallbacks) {
    if (findings.length >= 3) break;
    if (!seenIds.has(fb.id)) {
      findings.push(fb);
      seenIds.add(fb.id);
    }
  }

  const pairs = [['target_kind', target_kind], ['target_url', normalizedUrl]];
  if (ref !== null && ref !== undefined) pairs.push(['ref', ref]);
  const checkoutUrl = `${origin}/probe?${pyUrlEncode(pairs)}`;

  return {
    protocol: PROBE_PREVIEW_PROTOCOL,
    mode: cleanSnip ? 'snippet_and_url' : 'url_surface_only',
    network_calls_made: 0,
    target_kind,
    target_url: normalizedUrl,
    snippet_chars_analyzed: cleanSnip.length,
    preview_findings: findings.slice(0, 3),
    locked_deep_checks_count: 14,
    probe_checkout_url: checkoutUrl,
    packs: [
      {pack: 'starter_20', price_usd: 10, credits: 10, sla_hours: 24},
      {pack: 'maintainer_50', price_usd: 25, credits: 30, sla_hours: 24},
    ],
  };
}
