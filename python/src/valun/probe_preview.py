"""Deterministic, zero-network 3-finding public API/MCP/spec preview analyzer.

Produces identical structured results in Python and JavaScript (`probe_preview.js`)
with zero outbound HTTP/DNS calls, strict SSRF-safe public HTTPS URL validation,
secret/chain-jargon redaction, and pre-filled `/probe` commercial checkout links.
"""
import re
import urllib.parse

PROBE_PREVIEW_PROTOCOL = 'gitbills-probe-preview/1'
TARGET_KINDS = ('openapi_url', 'mcp_endpoint', 'llms_txt', 'webhook_contract', 'parser_spec')
MAX_SPEC_SNIPPET_CHARS = 8192
DEFAULT_PROBE_ORIGIN = 'https://gitbills.com'

_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}$')
_ORIGIN_RE = re.compile(r'^https://[A-Za-z0-9.-]+(?::[1-9][0-9]{0,4})?/?$')
_LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
_TLD_RE = re.compile(r'^[a-z]{2,24}$')
_SECRET_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)'
    r'|AKIA[0-9A-Z]{16}'
    r'|gh[pousr]_[A-Za-z0-9_]{20,}'
    r'|github_pat_[A-Za-z0-9_]{20,}'
    r'|sk-ant-[A-Za-z0-9_-]{20,}'
    r'|sk-(?:proj-)?[A-Za-z0-9_-]{20,}'
    r'|sk_live_[A-Za-z0-9_]{16,}',
    re.IGNORECASE,
)
_CHAIN_RE = re.compile(r'nanoerg|terg|ergo|test\s*coins', re.IGNORECASE)


class ProbePreviewError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _utf16_len(text):
    return sum(2 if ord(ch) > 0xFFFF else 1 for ch in text)


def _has_surrogate(text):
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _is_unsafe_char(ch):
    cp = ord(ch)
    if cp <= 0x20 or 0x7F <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF:
        return True
    if ch in '<>"\'`\\#':
        return True
    if cp in (0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x2028, 0x2029, 0x3164, 0xFEFF, 0xFFA0):
        return True
    if 0x200B <= cp <= 0x200F or 0x202A <= cp <= 0x202E or 0x2060 <= cp <= 0x206F or 0xFE00 <= cp <= 0xFE0F:
        return True
    if 0xFFF0 <= cp <= 0xFFF8 or 0xE0000 <= cp <= 0xE0FFF:
        return True
    return False


def safe_preview_text(value, limit=240):
    raw = '' if value is None else str(value)
    cleaned = []
    for ch in raw:
        cp = ord(ch)
        if cp < 0x20 and ch not in ('\n', '\t'):
            continue
        if 0x7F <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF or cp in (0x2028, 0x2029, 0xFEFF):
            continue
        if 0x200B <= cp <= 0x200F or 0x202A <= cp <= 0x202E or 0x2060 <= cp <= 0x206F:
            continue
        cleaned.append(ch)
    text = ''.join(cleaned)
    text = _SECRET_RE.sub('[REDACTED]', text)
    text = _CHAIN_RE.sub('[omitted]', text)
    return text[:limit]


def validate_preview_target_url(target_url):
    if (not isinstance(target_url, str) or target_url != target_url.strip()
            or not 1 <= _utf16_len(target_url) <= 256
            or any(_is_unsafe_char(ch) for ch in target_url)):
        raise ProbePreviewError('bad_arguments', 'target_url must be a public HTTPS domain URL (1..256 chars) without credentials or fragment')
    if not target_url[:8].lower() == 'https://':
        raise ProbePreviewError('bad_arguments', 'target_url must use https://')
    rest = target_url[8:]
    authority = re.split(r'[/?]', rest, maxsplit=1)[0]
    if not authority or '@' in authority:
        raise ProbePreviewError('bad_arguments', 'target_url authority must not contain credentials')
    parsed = urllib.parse.urlsplit(target_url)
    host = (parsed.hostname or '').lower()
    if not host or len(host) > 253 or parsed.username or parsed.password or parsed.fragment:
        raise ProbePreviewError('bad_arguments', 'target_url host is invalid')
    if ':' in host or host.startswith('['):
        raise ProbePreviewError('bad_arguments', 'IP literals are refused')
    try:
        port = parsed.port
    except ValueError:
        raise ProbePreviewError('bad_arguments', 'target_url port is invalid') from None
    if port is not None and not 1 <= port <= 65535:
        raise ProbePreviewError('bad_arguments', 'target_url port is invalid')
    labels = host.split('.')
    if (len(labels) < 2
            or not _TLD_RE.fullmatch(labels[-1])
            or any(not _LABEL_RE.fullmatch(lbl) for lbl in labels)
            or host == 'localhost'
            or host.endswith(('.localhost', '.local', '.internal'))):
        raise ProbePreviewError('bad_arguments', 'target_url must name a public DNS domain')
    path = parsed.path if parsed.path else '/'
    port_part = '' if port in (None, 443) else f':{port}'
    query_part = f'?{parsed.query}' if parsed.query else ''
    return f'https://{host}{port_part}{path}{query_part}'


def preview_probe(target_kind='openapi_url', target_url=None, *, spec_snippet='', ref=None, base_url=DEFAULT_PROBE_ORIGIN):
    if not isinstance(target_kind, str) or target_kind not in TARGET_KINDS:
        raise ProbePreviewError('bad_arguments', 'target_kind must be one of ' + ', '.join(TARGET_KINDS))
    normalized_url = validate_preview_target_url(target_url)
    if spec_snippet is None:
        spec_snippet = ''
    if not isinstance(spec_snippet, str) or _has_surrogate(spec_snippet) or _utf16_len(spec_snippet) > MAX_SPEC_SNIPPET_CHARS:
        raise ProbePreviewError('bad_arguments', f'spec_snippet must be UTF-8 text up to {MAX_SPEC_SNIPPET_CHARS} characters')
    if ref is not None and (not isinstance(ref, str) or _HANDLE_RE.fullmatch(ref) is None):
        raise ProbePreviewError('bad_arguments', 'ref must match [a-z][a-z0-9_-]{2,23}')
    if not isinstance(base_url, str) or _ORIGIN_RE.fullmatch(base_url) is None:
        raise ProbePreviewError('bad_arguments', 'base_url must be an https:// origin')
    origin = base_url.rstrip('/')

    clean_snip = safe_preview_text(spec_snippet, MAX_SPEC_SNIPPET_CHARS).strip()
    lower = clean_snip.lower()
    findings = []

    if clean_snip:
        has_str_or_arr = ('"type":"string"' in lower.replace(' ', '')
                          or '"type":"array"' in lower.replace(' ', '')
                          or 'type: string' in lower
                          or 'type: array' in lower)
        has_bounds = any(k in lower for k in ('maxlength', 'maxitems', '"enum"', '"pattern"'))
        if has_str_or_arr and not has_bounds:
            findings.append({
                'id': 'unbounded_string_or_array_input',
                'severity': 'high',
                'title': 'Unbounded string or array input schema',
                'evidence': 'Schema declares string/array inputs without maxLength, maxItems, enum, or pattern caps.',
                'why_it_matters': 'Permits multi-megabyte payload amplification, parser backtracking, and context-window exhaustion.',
                'deep_probe_check': '50,000-case boundary length, UTF-8 surrogate, and nested-array stress suite.',
            })

        has_num = ('"type":"number"' in lower.replace(' ', '')
                   or 'type: number' in lower
                   or any(k in lower for k in ('"amount"', '"price"', '"quantity"', '"fee"')))
        has_num_bounds = any(k in lower for k in ('"minimum"', '"maximum"', 'multipleof', 'safeinteger'))
        if has_num and not has_num_bounds:
            findings.append({
                'id': 'float_or_unbounded_numeric_coercion',
                'severity': 'high',
                'title': 'Floating-point or unbounded numeric field coercion risk',
                'evidence': 'Numeric or monetary field lacks explicit integer/minimum/maximum bounds.',
                'why_it_matters': 'Inputs like -1, 1.5, 1e-06, or 9007199254740992 trigger rounding drift and negative-quantity bugs.',
                'deep_probe_check': 'IEEE-754 boundary vectors (-0, 1e-07, MAX_SAFE_INTEGER+1, NaN-string) against live contract.',
            })

        has_obj = ('"type":"object"' in lower.replace(' ', '')
                   or 'inputschema' in lower
                   or 'type: object' in lower)
        has_closed_props = 'additionalproperties":false' in lower.replace(' ', '') or 'additionalproperties: false' in lower
        if has_obj and not has_closed_props:
            findings.append({
                'id': 'open_object_additional_properties',
                'severity': 'medium',
                'title': 'Object schema permits undeclared additionalProperties',
                'evidence': 'Object/inputSchema block does not set additionalProperties: false.',
                'why_it_matters': 'Allows silent parameter-typo acceptance, Mass Assignment fields, and __proto__ key smuggling.',
                'deep_probe_check': 'Adversarial extra-key, duplicate-key, and prototype-property injection matrix.',
            })

        has_url_param = any(k in lower for k in ('target_url', 'callback_url', 'webhook_url', 'redirect_uri', '"uri"', 'url"'))
        has_url_allowlist = any(k in lower for k in ('^https://', 'allowlist', 'redirect: "manual"', "redirect: 'manual'"))
        if has_url_param and not has_url_allowlist:
            findings.append({
                'id': 'ssrf_url_parameter_without_allowlist',
                'severity': 'high',
                'title': 'URL/URI parameter lacks explicit HTTPS & IP-literal guard',
                'evidence': 'Contract accepts a URL-like field without a strict https:// hostname pattern or redirect refusal.',
                'why_it_matters': 'Decimal/octal IPv4 (2130706433), IPv6 loopback, and 302 redirects reach internal metadata services.',
                'deep_probe_check': 'Non-destructive SSRF grammar & redirect-refusal boundary verification.',
            })

        if (target_kind == 'webhook_contract' or 'webhook' in lower) and not any(k in lower for k in ('idempotency-key', 'timestamp', 'replay')):
            findings.append({
                'id': 'webhook_replay_or_idempotency_gap',
                'severity': 'medium',
                'title': 'Webhook/mutation contract omits replay window or Idempotency-Key',
                'evidence': 'No explicit timestamp tolerance window or Idempotency-Key requirement detected in snippet.',
                'why_it_matters': 'Stale or retried webhook deliveries can double-credit orders without bounded replay rejection.',
                'deep_probe_check': 'Clock-skew boundary, duplicate-header, and invalid-HMAC fixture verification.',
            })

        if target_kind in ('mcp_endpoint', 'llms_txt') and not any(k in lower for k in ('untrusted', 'readonlyhint', 'treat external')):
            findings.append({
                'id': 'untrusted_output_fence_missing',
                'severity': 'medium',
                'title': 'Agent tool/skill surface omits untrusted-data fencing guidance',
                'evidence': 'MCP/skill definition does not mark external text as untrusted data or set readOnlyHint.',
                'why_it_matters': 'Hostile upstream strings (PR titles, webhook payloads) can hijack calling agent tool loops.',
                'deep_probe_check': 'Indirect prompt-injection & control-character escape red-team across tool outputs.',
            })

    fallbacks = [
        {
            'id': 'transport_redirect_and_host_pinning',
            'severity': 'info',
            'title': 'Redirect refusal & strict TLS host-header boundary check queued',
            'evidence': f'Target {normalized_url} ({target_kind}) requires active HTTP 301/302/307/308 refusal verification.',
            'why_it_matters': 'Clients and tool runners that follow cross-origin redirects leak Authorization headers and bypass host pins.',
            'deep_probe_check': 'Clean-room redirect, Content-Length cap, and Content-Type nosniff conformance probe.',
        },
        {
            'id': 'query_secret_and_header_hygiene',
            'severity': 'info',
            'title': 'Query-string credential refusal & error-echo sanitization check queued',
            'evidence': '?' in normalized_url and 'Target URL includes query parameters that must never echo raw into logs or errors.'
                        or 'Public endpoint error responses must refuse credentials in query strings and scrub reflected inputs.',
            'why_it_matters': 'Reflected invalid inputs and query parameters frequently leak secrets into logs or trigger parser differentials.',
            'deep_probe_check': 'Unicode control/surrogate, oversized header, and malformed JSON error-contract verification.',
        },
        {
            'id': 'deterministic_schema_hash_pinning',
            'severity': 'info',
            'title': 'Cross-runtime JSON number & canonical schema drift check queued',
            'evidence': f'No inline spec snippet supplied for {target_kind}; static preview inspected URL boundary only.' if not clean_snip
                        else f'Analyzed {len(clean_snip)} chars of inline {target_kind} contract text.',
            'why_it_matters': 'Python, Node.js, Go, and Rust JSON parsers diverge on duplicate keys, -0, 1e-06, and >53-bit integers.',
            'deep_probe_check': '50,000-case cross-runtime parser & schema conformance run with SHA-256-bound deliverable.',
        },
    ]

    seen_ids = {f['id'] for f in findings}
    for fb in fallbacks:
        if len(findings) >= 3:
            break
        if fb['id'] not in seen_ids:
            findings.append(fb)
            seen_ids.add(fb['id'])

    top_three = findings[:3]
    q = [('target_kind', target_kind), ('target_url', normalized_url)]
    if ref is not None:
        q.append(('ref', ref))
    checkout_url = origin + '/probe?' + urllib.parse.urlencode(q)

    return {
        'protocol': PROBE_PREVIEW_PROTOCOL,
        'mode': 'snippet_and_url' if bool(clean_snip) else 'url_surface_only',
        'network_calls_made': 0,
        'target_kind': target_kind,
        'target_url': normalized_url,
        'snippet_chars_analyzed': _utf16_len(clean_snip),
        'preview_findings': top_three,
        'locked_deep_checks_count': 14,
        'probe_checkout_url': checkout_url,
        'packs': [
            {'pack': 'starter_20', 'price_usd': 10, 'credits': 10, 'sla_hours': 24},
            {'pack': 'maintainer_50', 'price_usd': 25, 'credits': 30, 'sla_hours': 24},
        ],
    }
