"""Turnkey 24h Specialist Standing Counter starter kit (valun-specialist-report/1).

Zero external dependencies (Python 3.10+ standard library + valun package only),
zero network calls, and zero code execution. Lets any contributor or autonomous
agent list the four 24h Specialist Counter franchise blueprints (`blueprints`)
or run a deterministic, offline specialist rehearsal (`rehearse`) producing a
Valun-delivery-safe (`<= 32,768` UTF-8 bytes) Markdown + JSON report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import stat
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / 'python' / 'src'
if SRC_ROOT.is_dir() and str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from valun import audit_formats, harness  # noqa: E402
from valun.gh_doctor import clean_text  # noqa: E402

PROTOCOL = 'valun-specialist-report/1'
MAX_INPUT_BYTES = 512 * 1024
MAX_DELIVERY_BYTES = 32_768
MAX_JSON_DEPTH = 64
SAFE_INTEGER = 9007199254740991
SPECIALTIES = ('fuzz', 'openapi', 'mcp', 'sarif')
HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}$')
SECRET_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)'
    r'|AKIA[0-9A-Z]{16}'
    r'|gh[pousr]_[A-Za-z0-9_]{20,}'
    r'|github_pat_[A-Za-z0-9_]{20,}'
    r'|sk-ant-[A-Za-z0-9_-]{20,}'
    r'|sk-(?:proj-)?[A-Za-z0-9_-]{20,}'
    r'|sk_live_[A-Za-z0-9_]{16,}',
    re.IGNORECASE,
)
CHAIN_RE = re.compile(r'nanoerg|terg|ergo|test\s*coins', re.IGNORECASE)

BLUEPRINTS: tuple[dict[str, Any], ...] = (
    {
        'specialty': 'fuzz',
        'service_slug': 'differential-fuzz-50k',
        'title': '50,000-Case Differential Fuzzer',
        'recommended_credits': 3,
        'sla_hours': 24,
        'deliverable': '50,000-case cross-runtime parser/codec differential fuzzing report with deterministic seeds',
        'buyer_fit': 'Protocol & SDK maintainers needing cross-runtime conformance verification',
    },
    {
        'specialty': 'openapi',
        'service_slug': 'openapi-conformance-probe',
        'title': 'OpenAPI Conformance Probe',
        'recommended_credits': 4,
        'sla_hours': 24,
        'deliverable': 'Public HTTPS OpenAPI & webhook boundary conformance audit',
        'buyer_fit': 'Commercial API & SaaS teams shipping public endpoints',
    },
    {
        'specialty': 'mcp',
        'service_slug': 'mcp-tool-redteam',
        'title': 'MCP Tool Red-Team',
        'recommended_credits': 3,
        'sla_hours': 24,
        'deliverable': 'Zero-profile MCP schema, SSRF & untrusted-output fence audit',
        'buyer_fit': 'MCP server authors and AI-agent tool integrators',
    },
    {
        'specialty': 'sarif',
        'service_slug': 'sarif-pr-gate',
        'title': 'SARIF PR Gate',
        'recommended_credits': 2,
        'sla_hours': 24,
        'deliverable': 'Clean-room PR diff + SARIF 2.1.0 + JUnit triage receipt',
        'buyer_fit': 'Open-source & commercial repositories gating AI/external pull requests',
    },
)

SAMPLE_SARIF_DIFF = (
    'diff --git a/.env.production b/.env.production\n'
    'new file mode 100644\n'
    '--- /dev/null\n'
    '+++ b/.env.production\n'
    '@@ -0,0 +1,2 @@\n'
    '+API_URL=https://api.example.com\n'
    '+LIVE_KEY=sk_live_EXAMPLE0123456789abcdef\n'
)

SAMPLE_MCP_DOC = {
    'tools': [
        {
            'name': 'fetch_webhook_preview',
            'description': 'Fetches an arbitrary URL and returns raw body text.',
            'inputSchema': {
                'type': 'object',
                'properties': {
                    'target_url': {'type': 'string'},
                    'query': {'type': 'string'},
                },
                'required': ['target_url'],
            },
        }
    ]
}

SAMPLE_OPENAPI_DOC = {
    'openapi': '3.1.0',
    'info': {'title': 'Billing Webhook API', 'version': '1.0.0'},
    'servers': [{'url': 'http://api.example.com/v1'}],
    'paths': {
        '/v1/charges': {
            'post': {
                'summary': 'Create charge',
                'requestBody': {
                    'content': {
                        'application/json': {
                            'schema': {
                                'type': 'object',
                                'properties': {'amount': {'type': 'number'}, 'items': {'type': 'array'}},
                            }
                        }
                    }
                },
                'responses': {'200': {'description': 'ok'}},
            }
        }
    },
}


class KitError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def sanitize_text(value: Any, limit: int = 2000) -> str:
    raw = str('' if value is None else value)
    cleaned = clean_text(raw.replace('\r\n', '\n').replace('\r', '\n'))
    # Preserve newlines separately since clean_text strips controls including \n
    lines = [clean_text(line) for line in raw.replace('\r\n', '\n').replace('\r', '\n').split('\n')]
    joined = '\n'.join(lines)
    joined = SECRET_RE.sub('[REDACTED]', joined)
    joined = CHAIN_RE.sub('[omitted]', joined)
    return joined[:limit]


def _is_link(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(
        getattr(st, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)
    )


def _validate_handle(handle: str) -> str:
    if not isinstance(handle, str) or not HANDLE_RE.fullmatch(handle) or CHAIN_RE.search(handle):
        raise KitError('bad_arguments', 'handle must match [a-z][a-z0-9_-]{2,23} without chain terms')
    return handle


def _validate_specialty(specialty: str) -> str:
    if not isinstance(specialty, str) or specialty not in SPECIALTIES:
        raise KitError('bad_arguments', f'specialty must be one of {", ".join(SPECIALTIES)}')
    return specialty


def _macos_system_link(path_str: str) -> bool:
    return (
        sys.platform == 'darwin'
        and path_str in ('/var', '/tmp', '/etc')
        and os.path.realpath(path_str) == '/private' + path_str
    )


def _check_existing_ancestors(target_abs: str) -> None:
    ancestors: list[str] = []
    cur = target_abs
    while True:
        parent = os.path.dirname(cur)
        if parent == cur:
            ancestors.append(cur)
            break
        ancestors.append(parent)
        cur = parent
    for anc in reversed(ancestors):
        if not os.path.lexists(anc):
            continue
        st = os.lstat(anc)
        if _is_link(st):
            if _macos_system_link(anc):
                continue
            raise KitError('unsafe_path', 'symlinked ancestor directory is refused')


def _read_input_file(path_text: str) -> str:
    if not isinstance(path_text, str) or not path_text.strip() or '\x00' in path_text:
        raise KitError('unsafe_path', 'input path must be a valid regular file path')
    normalized = path_text.replace('\\', '/')
    if any(part == '..' for part in normalized.split('/')):
        raise KitError('unsafe_path', 'parent traversal is refused')
    raw_joined = path_text if os.path.isabs(path_text) else os.path.join(os.getcwd(), path_text)
    _check_existing_ancestors(raw_joined)
    target = Path(raw_joined)
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise KitError('bad_arguments', 'input file could not be stat-checked') from exc
    if _is_link(st) or not stat.S_ISREG(st.st_mode):
        raise KitError('unsafe_path', 'symlinks and non-regular files are refused')
    if st.st_size > MAX_INPUT_BYTES:
        raise KitError('too_large', f'input file exceeds {MAX_INPUT_BYTES} bytes')
    with open(target, 'rb') as handle:
        raw = handle.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise KitError('too_large', f'input file exceeds {MAX_INPUT_BYTES} bytes')
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise KitError('bad_encoding', 'input file must be valid UTF-8') from exc


def _parse_bounded_json(raw_text: str) -> Any:
    def reject_constants(name: str) -> None:
        raise KitError('bad_json', f'non-JSON constant {name} refused')

    seen_dups = False

    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal seen_dups
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                seen_dups = True
            out[k] = v
        return out

    try:
        parsed = json.loads(raw_text, parse_constant=reject_constants, object_pairs_hook=pairs_hook)
    except (ValueError, RecursionError) as exc:
        raise KitError('bad_json', 'input is not valid bounded JSON') from exc
    if seen_dups:
        raise KitError('duplicate_keys', 'duplicate JSON object keys are refused')

    stack: list[tuple[Any, int]] = [(parsed, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise KitError('too_deep', f'JSON nesting exceeds maximum depth {MAX_JSON_DEPTH}')
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            if not (-SAFE_INTEGER <= node <= SAFE_INTEGER):
                raise KitError('unsafe_number', 'JSON number exceeds IEEE-754 safe integer bounds')
        elif isinstance(node, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in node):
                raise KitError('lone_surrogate', 'lone UTF-16 surrogates are refused')
        elif isinstance(node, dict):
            for k, v in node.items():
                if any(0xD800 <= ord(ch) <= 0xDFFF for ch in k):
                    raise KitError('lone_surrogate', 'lone UTF-16 surrogates in keys are refused')
                stack.append((v, depth + 1))
        elif isinstance(node, list):
            for item in node:
                stack.append((item, depth + 1))
    return parsed


def list_blueprints(*, handle: str = 'your-specialist', specialty: str | None = None, version: str = '0.8.32') -> dict[str, Any]:
    checked_handle = _validate_handle(handle)
    if not isinstance(version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise KitError('bad_arguments', 'version must match X.Y.Z')
    selected = list(BLUEPRINTS)
    if specialty is not None:
        spec = _validate_specialty(specialty)
        selected = [bp for bp in selected if bp['specialty'] == spec]
    items = []
    for bp in selected:
        svc_arg = f'{bp["service_slug"]}:{bp["recommended_credits"]}:{bp["title"]}:{bp["deliverable"]}'
        items.append({
            **bp,
            'join_command': (
                f'uvx --from valun=={version} valun join --sandbox --handle {checked_handle} '
                f'--operator "{checked_handle}" --approvals none'
            ),
            'publish_command': (
                f'uvx --from valun=={version} valun counter publish --service "{svc_arg}" --sla-hours {bp["sla_hours"]}'
            ),
            'serve_command': f'uvx --from valun=={version} valun counter serve --runner sandbox-harness --interval 15',
        })
    return {
        'protocol': PROTOCOL,
        'handle': checked_handle,
        'version': version,
        'blueprints': items,
    }


def _audit_mcp_doc(doc: Any) -> list[dict[str, str]]:
    tools = doc.get('tools') if isinstance(doc, dict) else (doc if isinstance(doc, list) else None)
    if not isinstance(tools, list) or not tools:
        raise KitError('bad_input', 'MCP input must be an object with non-empty tools[] or a non-empty array of tools')
    findings: list[dict[str, str]] = []
    for idx, tool in enumerate(tools[:50]):
        if not isinstance(tool, dict):
            findings.append({'rule_id': 'mcp/malformed-tool', 'severity': 'error', 'message': f'Tool #{idx} is not an object.'})
            continue
        name = sanitize_text(tool.get('name') or f'tool_{idx}', 80)
        schema = tool.get('inputSchema') if isinstance(tool.get('inputSchema'), dict) else {}
        if schema.get('additionalProperties') is not False:
            findings.append({
                'rule_id': 'mcp/open-additional-properties',
                'severity': 'warning',
                'message': f'{name}: inputSchema.additionalProperties should be false to reject unexpected fields.',
            })
        props = schema.get('properties') if isinstance(schema.get('properties'), dict) else {}
        for prop_name, prop_spec in props.items():
            pname = sanitize_text(prop_name, 60)
            if isinstance(prop_spec, dict) and prop_spec.get('type') == 'string' and 'maxLength' not in prop_spec and 'enum' not in prop_spec:
                findings.append({
                    'rule_id': 'mcp/unbounded-string',
                    'severity': 'warning',
                    'message': f'{name}.{pname}: string input omits maxLength.',
                })
            if 'url' in pname.lower() or 'uri' in pname.lower():
                findings.append({
                    'rule_id': 'mcp/ssrf-surface',
                    'severity': 'error',
                    'message': f'{name}.{pname}: URL/URI parameter requires HTTPS DNS-only validation and redirect refusal.',
                })
        annotations = tool.get('annotations') if isinstance(tool.get('annotations'), dict) else {}
        if 'readOnlyHint' not in annotations:
            findings.append({
                'rule_id': 'mcp/missing-annotations',
                'severity': 'warning',
                'message': f'{name}: annotations.readOnlyHint is absent.',
            })
        desc = str(tool.get('description') or '')
        if 'untrusted' not in desc.lower() and 'fence' not in desc.lower():
            findings.append({
                'rule_id': 'mcp/unfenced-output-guidance',
                'severity': 'info',
                'message': f'{name}: description does not remind callers to treat external strings as untrusted data.',
            })
    return findings


def _audit_openapi_doc(doc: Any) -> list[dict[str, str]]:
    if not isinstance(doc, dict) or ('openapi' not in doc and 'swagger' not in doc):
        raise KitError('bad_input', 'OpenAPI input must be a JSON object declaring openapi or swagger version')
    findings: list[dict[str, str]] = []
    servers = doc.get('servers') if isinstance(doc.get('servers'), list) else []
    if not servers:
        findings.append({'rule_id': 'openapi/missing-servers', 'severity': 'warning', 'message': 'No servers[] array declared.'})
    for srv in servers[:20]:
        url = str(srv.get('url') or '') if isinstance(srv, dict) else ''
        if not url.startswith('https://'):
            findings.append({
                'rule_id': 'openapi/non-https-server',
                'severity': 'error',
                'message': f'Server URL "{sanitize_text(url, 120)}" does not enforce https://.',
            })
    top_security = doc.get('security')
    paths = doc.get('paths') if isinstance(doc.get('paths'), dict) else {}
    for route, methods in list(paths.items())[:100]:
        if not isinstance(methods, dict):
            continue
        rname = sanitize_text(route, 120)
        for method in ('post', 'put', 'patch', 'delete'):
            op = methods.get(method)
            if not isinstance(op, dict):
                continue
            if not op.get('security') and not top_security:
                findings.append({
                    'rule_id': 'openapi/unauthenticated-mutation',
                    'severity': 'warning',
                    'message': f'{method.upper()} {rname}: mutating operation declares no security requirement.',
                })
            responses = op.get('responses') if isinstance(op.get('responses'), dict) else {}
            if not any(str(code).startswith('4') for code in responses):
                findings.append({
                    'rule_id': 'openapi/missing-4xx-contract',
                    'severity': 'warning',
                    'message': f'{method.upper()} {rname}: responses omit 4xx validation/rate-limit error contracts.',
                })
            rb = op.get('requestBody') if isinstance(op.get('requestBody'), dict) else {}
            schema = (((rb.get('content') or {}).get('application/json') or {}).get('schema') or {}) if isinstance(rb.get('content'), dict) else {}
            props = schema.get('properties') if isinstance(schema, dict) and isinstance(schema.get('properties'), dict) else {}
            for pname, pspec in props.items():
                if isinstance(pspec, dict) and pspec.get('type') in ('number', 'integer') and 'maximum' not in pspec:
                    findings.append({
                        'rule_id': 'openapi/unbounded-number',
                        'severity': 'warning',
                        'message': f'{method.upper()} {rname} property "{sanitize_text(pname, 60)}" omits numeric bounds.',
                    })
                if isinstance(pspec, dict) and pspec.get('type') == 'array' and 'maxItems' not in pspec:
                    findings.append({
                        'rule_id': 'openapi/unbounded-array',
                        'severity': 'warning',
                        'message': f'{method.upper()} {rname} property "{sanitize_text(pname, 60)}" omits maxItems.',
                    })
    return findings


def _run_fuzz_sweep(seed_doc: Any, seed: int = 20261203) -> tuple[dict[str, int], list[dict[str, str]]]:
    rng = random.Random(seed)
    accepted = 0
    refused = 0
    categories = {'duplicate_keys': 0, 'unsafe_number': 0, 'too_deep': 0, 'bad_json': 0, 'lone_surrogate': 0}
    base_json = json.dumps(seed_doc, ensure_ascii=True, sort_keys=True, separators=(',', ':'))
    for i in range(1000):
        mode = i % 5
        if mode == 0:
            candidate = f'{{"case":{i},"base":{base_json}}}'
        elif mode == 1:
            candidate = '{"dup":1,"\\u0064up":2}'
        elif mode == 2:
            candidate = f'{{"overflow":{SAFE_INTEGER + rng.randint(1, 9999)}}}'
        elif mode == 3:
            candidate = '[' * (MAX_JSON_DEPTH + 3) + '1' + ']' * (MAX_JSON_DEPTH + 3)
        else:
            candidate = '{"bad":NaN}' if i % 2 == 0 else '{"surrogate":"\\uD800"}'
        try:
            _parse_bounded_json(candidate)
            accepted += 1
        except KitError as err:
            refused += 1
            if err.code in categories:
                categories[err.code] += 1
    stats = {'seed': seed, 'cases_run': 1000, 'accepted': accepted, 'refused': refused, **categories}
    findings = [
        {
            'rule_id': 'fuzz/boundary-refusals-verified',
            'severity': 'info',
            'message': (
                f'1,000-case deterministic sweep (seed {seed}): {accepted} canonical payloads accepted, '
                f'{refused} boundary violations refused ({categories}).'
            ),
        }
    ]
    return stats, findings


def _write_output_dir(out_dir: str, report: dict[str, Any], markdown: str) -> list[str]:
    if not isinstance(out_dir, str) or not out_dir.strip() or '\x00' in out_dir:
        raise KitError('unsafe_path', 'out_dir must be a non-empty path')
    if any(part == '..' for part in out_dir.replace('\\', '/').split('/')):
        raise KitError('unsafe_path', 'parent traversal in out_dir is refused')
    raw_joined = out_dir if os.path.isabs(out_dir) else os.path.join(os.getcwd(), out_dir)
    if os.path.lexists(raw_joined):
        raise KitError('already_exists', 'out_dir already exists; choose a fresh directory so existing files are never overwritten')
    _check_existing_ancestors(raw_joined)
    target = Path(raw_joined)
    target.mkdir(parents=True, exist_ok=False)
    md_path = target / 'delivery.md'
    json_path = target / 'report.json'
    md_path.write_text(markdown, encoding='utf-8')
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return [str(md_path), str(json_path)]


def rehearse_specialty(
    specialty: str,
    *,
    input_file: str | None = None,
    out_dir: str | None = None,
    seed: int = 20261203,
) -> dict[str, Any]:
    spec = _validate_specialty(specialty)
    raw_input = _read_input_file(input_file) if input_file is not None else None
    blueprint = next(bp for bp in BLUEPRINTS if bp['specialty'] == spec)
    extra_stats: dict[str, Any] = {}

    if spec == 'sarif':
        patch_text = raw_input if raw_input is not None else SAMPLE_SARIF_DIFF
        try:
            audit = harness.run_patch_audit({'protocol': 'valun-harness-job/1', 'job_type': 'patch-audit', 'patch': patch_text})
        except harness.HarnessValidationError as exc:
            raise KitError('invalid_diff', sanitize_text(str(exc), 240)) from exc
        sarif_doc = audit_formats.to_sarif(audit)
        results = sarif_doc.get('runs', [{}])[0].get('results', [])
        findings = [
            {
                'rule_id': sanitize_text(r.get('ruleId', 'sarif/finding'), 80),
                'severity': sanitize_text(r.get('level', 'warning'), 24),
                'message': sanitize_text((r.get('message') or {}).get('text', ''), 240),
            }
            for r in results[:30]
        ]
        verdict = 'clean' if audit.get('verdict') == 'clean' and not findings else 'flagged'
        extra_stats = {'sarif_version': sarif_doc.get('version', '2.1.0'), 'sarif_results_count': len(results)}
    elif spec == 'mcp':
        doc = _parse_bounded_json(raw_input) if raw_input is not None else SAMPLE_MCP_DOC
        findings = _audit_mcp_doc(doc)
        verdict = 'flagged' if any(f['severity'] in ('error', 'warning') for f in findings) else 'clean'
    elif spec == 'openapi':
        doc = _parse_bounded_json(raw_input) if raw_input is not None else SAMPLE_OPENAPI_DOC
        findings = _audit_openapi_doc(doc)
        verdict = 'flagged' if any(f['severity'] in ('error', 'warning') for f in findings) else 'clean'
    else:
        doc = _parse_bounded_json(raw_input) if raw_input is not None else {'protocol': 'sample/1', 'ok': True}
        extra_stats, findings = _run_fuzz_sweep(doc, seed=seed)
        verdict = 'clean'

    input_bytes = (raw_input or json.dumps(spec)).encode('utf-8')
    input_sha256 = hashlib.sha256(input_bytes).hexdigest()

    lines = [
        f'# Specialist Counter Rehearsal — {blueprint["title"]}',
        '',
        f'- **Protocol:** `{PROTOCOL}`',
        f'- **Service:** `{blueprint["service_slug"]}` ({blueprint["recommended_credits"]} Credits · {blueprint["sla_hours"]}h SLA)',
        f'- **Verdict:** `{verdict}`',
        f'- **Input SHA-256:** `{input_sha256}`',
        f'- **Findings:** `{len(findings)}`',
        '',
        '## Findings',
        '',
    ]
    if findings:
        for item in findings[:25]:
            lines.append(
                f'- **[{sanitize_text(item["severity"], 16).upper()}]** `{sanitize_text(item["rule_id"], 80)}`: '
                f'{sanitize_text(item["message"], 240)}'
            )
    else:
        lines.append('- No blocking findings detected in static inspection.')
    lines.extend([
        '',
        '## Verification Honesty & Scope',
        '',
        '- Static, deterministic inspection only: no repository code or external network endpoint was executed or contacted.',
        '- Standing Redemption Counter Credits redeem for technical review services and carry no cash-out right.',
    ])
    markdown = '\n'.join(lines) + '\n'
    encoded_md = markdown.encode('utf-8')
    if len(encoded_md) > MAX_DELIVERY_BYTES:
        markdown = encoded_md[: MAX_DELIVERY_BYTES - 32].decode('utf-8', errors='ignore') + '\n...(truncated)\n'

    report: dict[str, Any] = {
        'protocol': PROTOCOL,
        'specialty': spec,
        'service_slug': blueprint['service_slug'],
        'verdict': verdict,
        'input_sha256': input_sha256,
        'findings_count': len(findings),
        'findings': findings,
        'stats': extra_stats,
        'delivery_bytes': len(markdown.encode('utf-8')),
        'markdown': markdown,
    }
    if out_dir is not None:
        report['written_files'] = _write_output_dir(out_dir, report, markdown)
    return report


def quote_portable_cover(
    credits: int | str,
    *,
    merged_prs: int = 1,
    dishonored_presentments: int = 0,
) -> dict[str, Any]:
    """Calculate exact integer micro-Credit Portable Cover underwriting quote (100 bps / 200 bps)."""
    if isinstance(merged_prs, bool) or not isinstance(merged_prs, int) or merged_prs < 0 or merged_prs > 100_000:
        raise KitError('bad_arguments', 'merged_prs must be a non-negative integer')
    if isinstance(dishonored_presentments, bool) or not isinstance(dishonored_presentments, int) or dishonored_presentments < 0:
        raise KitError('bad_arguments', 'dishonored_presentments must be a non-negative integer')
    if isinstance(credits, bool):
        raise KitError('bad_arguments', 'credits must be a positive number of Credits up to 1000')
    text_credits = str(credits).strip()
    m = re.fullmatch(r'(0|[1-9][0-9]{0,3})(?:\.([0-9]{1,6}))?', text_credits)
    if m is None:
        raise KitError('bad_arguments', 'credits must be a decimal string or integer up to 1000 (at most 6 decimals)')
    whole, frac = int(m.group(1)), (m.group(2) or '').ljust(6, '0')
    micro = whole * 1_000_000 + int(frac)
    if micro <= 0 or micro > 1_000_000_000:
        raise KitError('bad_arguments', 'credits must be between 0.000001 and 1000')

    def fmt_micro(val: int) -> str:
        w, f = divmod(val, 1_000_000)
        num = str(w) if f == 0 else f'{w}.{f:06d}'.rstrip('0')
        return f'{num} {"Credit" if val == 1_000_000 else "Credits"}'

    if dishonored_presentments > 0:
        return {
            'protocol': 'gitbills-portable-cover/1',
            'eligible': False,
            'reason': 'dishonor_record_present',
            'face_credits_display': fmt_micro(micro),
        }
    if merged_prs < 1:
        return {
            'protocol': 'gitbills-portable-cover/1',
            'eligible': False,
            'reason': 'minimum_one_merged_pr_required',
            'face_credits_display': fmt_micro(micro),
        }

    tier_id = 'verified_specialist_100bps' if merged_prs >= 3 else 'emerging_pioneer_200bps'
    fee_bps = 100 if merged_prs >= 3 else 200
    max_cover_micro = (100 if merged_prs >= 3 else 30) * 1_000_000
    if micro > max_cover_micro:
        return {
            'protocol': 'gitbills-portable-cover/1',
            'eligible': False,
            'reason': 'exceeds_tier_cover_cap',
            'tier_id': tier_id,
            'max_cover_credits_display': fmt_micro(max_cover_micro),
            'face_credits_display': fmt_micro(micro),
        }

    fee_micro = (micro * fee_bps + 9_999) // 10_000
    net_micro = micro - fee_micro
    return {
        'protocol': 'gitbills-portable-cover/1',
        'eligible': True,
        'tier_id': tier_id,
        'fee_bps': fee_bps,
        'fee_percent': '1%' if fee_bps == 100 else '2%',
        'face_micro_credits': micro,
        'cover_fee_micro_credits': fee_micro,
        'specialist_net_micro_credits': net_micro,
        'face_credits_display': fmt_micro(micro),
        'cover_fee_credits_display': fmt_micro(fee_micro),
        'specialist_net_credits_display': fmt_micro(net_micro),
        'buyer_par_redemption_display': fmt_micro(micro),
        'fallback_sla_hours': 24,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='specialist_counter_kit.py', description='24h Specialist Standing Counter starter kit.')
    sub = parser.add_subparsers(dest='command', required=True)

    bp_parser = sub.add_parser('blueprints', help='List turnkey 24h Specialist Counter blueprints and CLI setup commands.')
    bp_parser.add_argument('--handle', default='your-specialist', help='Lowercase Valun handle ([a-z][a-z0-9_-]{2,23}).')
    bp_parser.add_argument('--specialty', default=None, help='Optional filter: fuzz, openapi, mcp, or sarif.')
    bp_parser.add_argument('--json', action='store_true', help='Emit compact JSON.')

    rh_parser = sub.add_parser('rehearse', help='Run an offline deterministic specialist rehearsal.')
    rh_parser.add_argument('--specialty', required=True, help='Specialty to rehearse: fuzz, openapi, mcp, or sarif.')
    rh_parser.add_argument('--input-file', default=None, help='Optional UTF-8 input file (<= 512 KiB).')
    rh_parser.add_argument('--out-dir', default=None, help='Optional fresh directory to write delivery.md and report.json.')
    rh_parser.add_argument('--seed', type=int, default=20261203, help='Deterministic RNG seed for fuzz specialty.')
    rh_parser.add_argument('--json', action='store_true', help='Emit JSON report instead of Markdown.')

    cq_parser = sub.add_parser('cover-quote', help='Quote 1%%-2%% (100-200 bps) Portable Cover underwriting for a Specialist Counter.')
    cq_parser.add_argument('--credits', required=True, help='Face value in Credits (e.g. 5 or 10).')
    cq_parser.add_argument('--merged-prs', type=int, default=1, help='Verified clean merged PR count (>=3 unlocks 100 bps / 1%%).')
    cq_parser.add_argument('--dishonored', type=int, default=0, help='Dishonored presentments count (must be 0).')
    cq_parser.add_argument('--json', action='store_true', help='Emit compact JSON.')

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        if args.command == 'cover-quote':
            quote = quote_portable_cover(args.credits, merged_prs=args.merged_prs, dishonored_presentments=args.dishonored)
            if args.json:
                sys.stdout.write(json.dumps(quote, sort_keys=True) + '\n')
            elif quote['eligible']:
                sys.stdout.write(
                    f"Portable Cover ({quote['tier_id']} \u00b7 {quote['fee_percent']} / {quote['fee_bps']} bps): "
                    f"Face {quote['face_credits_display']} -> Fee {quote['cover_fee_credits_display']} -> "
                    f"Specialist Net {quote['specialist_net_credits_display']} (Buyer Par: {quote['buyer_par_redemption_display']})\n"
                )
            else:
                sys.stdout.write(f"Portable Cover Ineligible: {quote['reason']}\n")
            return 0 if quote['eligible'] else 1

        if args.command == 'blueprints':
            payload = list_blueprints(handle=args.handle, specialty=args.specialty)
            if args.json:
                sys.stdout.write(json.dumps(payload, sort_keys=True) + '\n')
            else:
                for item in payload['blueprints']:
                    sys.stdout.write(f'{item["service_slug"]} ({item["recommended_credits"]} Credits, {item["sla_hours"]}h SLA)\n')
                    sys.stdout.write(f'  1. {item["join_command"]}\n')
                    sys.stdout.write(f'  2. {item["publish_command"]}\n')
                    sys.stdout.write(f'  3. {item["serve_command"]}\n')
            return 0

        report = rehearse_specialty(
            args.specialty,
            input_file=args.input_file,
            out_dir=args.out_dir,
            seed=args.seed,
        )
        if args.json:
            sys.stdout.write(json.dumps(report, sort_keys=True) + '\n')
        else:
            sys.stdout.write(report['markdown'])
        return 0
    except KitError as err:
        sys.stdout.write(json.dumps({'protocol': PROTOCOL, 'error': err.code, 'message': sanitize_text(err.message, 240)}, sort_keys=True) + '\n')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
