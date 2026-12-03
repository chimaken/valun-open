"""Deterministic, zero-execution Stack & Agent-Boundary X-Ray (`gitbills-xray/1`).

Produces byte-for-byte identical structured results in Python and JavaScript
(`js/src/stack_xray.js`) across `package.json`, `pyproject.toml`,
`requirements.txt`, `Cargo.toml`, and MCP config manifests (`mcpServers` /
`server.json`). Maps direct dependencies into 5 critical boundary seam
categories (`mcp_and_agent`, `parser_and_schema`, `http_and_transport`,
`auth_and_signing`, `core_and_runtime`), computes a deterministic 0..100
boundary readiness score, and emits shareable `1 -> N` X-Ray Markdown briefs,
README shield snippets, and `?ref=<handle>` Scout referral URLs.
"""
import json
import re
import urllib.parse

STACK_XRAY_PROTOCOL = 'gitbills-xray/1'
MANIFEST_KINDS = ('package_json', 'pyproject_toml', 'requirements_txt', 'cargo_toml', 'mcp_config')
SEAM_CATEGORIES = ('mcp_and_agent', 'parser_and_schema', 'http_and_transport', 'auth_and_signing', 'core_and_runtime')
MAX_MANIFEST_CHARS = 32768
MAX_DEPENDENCIES = 60
MAX_RETURNED_SEAMS = 25
DEFAULT_XRAY_ORIGIN = 'https://valun.tech'

_REPO_RE = re.compile(r'^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}$')
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}$')
_ORIGIN_RE = re.compile(r'^https://[A-Za-z0-9.-]+(?::[1-9][0-9]{0,4})?/?$')
_PKG_NAME_RE = re.compile(r'^(@[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,80}|[A-Za-z0-9][A-Za-z0-9_.-]{0,99})$')
_SECRET_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)'
    r'|AKIA[0-9A-Z]{16}'
    r'|gh[pousr]_[A-Za-z0-9_]{20,}'
    r'|github_pat_[A-Za-z0-9_]{20,}'
    r'|sk-ant-[A-Za-z0-9_-]{20,}'
    r'|sk-(?:proj-)?[A-Za-z0-9_-]{20,}'
    r'|sk_live_[A-Za-z0-9_]{16,}'
    r'|\bvpa_[A-Za-z0-9_-]{12,}'
    r'|\bvpo_[A-Za-z0-9_-]{12,}'
    r'|\bvpe_[A-Za-z0-9_-]{12,}',
    re.IGNORECASE,
)
_FORBIDDEN_RE = re.compile(
    r'nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b',
    re.IGNORECASE,
)

_MCP_KEYWORDS = (
    'modelcontextprotocol', 'fastmcp', 'mcp', 'langchain', 'langgraph', 'llamaindex',
    'openai', 'anthropic', 'autogen', 'crewai', 'smolagents', 'pydantic-ai', 'ai-sdk',
)
_PARSER_KEYWORDS = (
    'zod', 'ajv', 'valibot', 'yup', 'joi', 'pydantic', 'marshmallow', 'jsonschema',
    'yaml', 'pyyaml', 'ruamel', 'toml', 'tomli', 'xml', 'lxml', 'defusedxml',
    'marked', 'markdown', 'cheerio', 'beautifulsoup', 'bs4', 'html5lib',
    'openapi', 'swagger', 'serde', 'nom', 'pest', 'protobuf', 'msgpack', 'cbor', 'sarif',
)
_HTTP_KEYWORDS = (
    'axios', 'node-fetch', 'undici', 'got', 'ky', 'superagent', 'httpx', 'requests',
    'aiohttp', 'urllib3', 'reqwest', 'hyper', 'axum', 'actix', 'express', 'fastify',
    'hono', 'koa', 'fastapi', 'starlette', 'flask', 'django', 'ws', 'websockets', 'socket.io',
)
_AUTH_KEYWORDS = (
    'jose', 'jwt', 'jsonwebtoken', 'pyjwt', 'oauth', 'authlib', 'passport', 'next-auth',
    'better-auth', 'clerk', 'secp256k1', 'ed25519', 'noble', 'nacl', 'libsodium',
    'ring', 'rustls', 'openssl', 'stripe', 'svix', 'hmac', 'argon2', 'bcrypt',
)

_CATEGORY_INFO = {
    'mcp_and_agent': (
        'high',
        'mcp',
        'mcp_endpoint',
        'Untrusted tool inputs and external responses cross prompt and execution boundaries without fencing.',
    ),
    'parser_and_schema': (
        'high',
        'fuzz',
        'parser_spec',
        'Cross-runtime number precision, duplicate keys, deep nesting, and malformed UTF-8 trigger parser drift.',
    ),
    'http_and_transport': (
        'medium',
        'openapi',
        'openapi_url',
        'Cross-origin HTTP redirects, host-header ambiguity, and unbounded response streams expose SSRF seams.',
    ),
    'auth_and_signing': (
        'high',
        'sarif',
        'webhook_contract',
        'Canonicalization mismatches, replay windows, and signature verification edge cases risk auth bypass.',
    ),
    'core_and_runtime': (
        'standard',
        'sarif',
        'openapi_url',
        'Shared runtime dependency; pin deterministic versions and gate untrusted pull-request diffs.',
    ),
}

_PRIORITY_RANK = {'high': 0, 'medium': 1, 'standard': 2}
_CATEGORY_RANK = {name: idx for idx, name in enumerate(SEAM_CATEGORIES)}


class StackXrayError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _utf16_len(text):
    return sum(2 if ord(ch) > 0xFFFF else 1 for ch in text)


def _has_surrogate(text):
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def safe_xray_text(value, limit=240):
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
    out = ''.join(cleaned)
    out = _SECRET_RE.sub('[REDACTED]', out)
    out = _FORBIDDEN_RE.sub('[omitted]', out)
    return out[:limit]


def _validate_repo(repo):
    if repo is None:
        return None
    if (not isinstance(repo, str) or _has_surrogate(repo) or repo != repo.strip()
            or not _REPO_RE.fullmatch(repo)
            or any(part in ('.', '..') for part in repo.split('/'))
            or _FORBIDDEN_RE.search(repo) is not None):
        raise StackXrayError('bad_arguments', 'repo must match owner/repo without forbidden terms')
    return repo.lower()


def _validate_ref(ref):
    if ref is None:
        return None
    if (not isinstance(ref, str) or _has_surrogate(ref)
            or not _HANDLE_RE.fullmatch(ref)
            or _FORBIDDEN_RE.search(ref) is not None):
        raise StackXrayError('bad_arguments', 'ref must match [a-z][a-z0-9_-]{2,23}')
    return ref


def _classify_package(raw_name, ecosystem):
    lower = raw_name.lower()
    if ecosystem == 'mcp' or any(k in lower for k in _MCP_KEYWORDS):
        return 'mcp_and_agent'
    if any(k in lower for k in _AUTH_KEYWORDS):
        return 'auth_and_signing'
    if any(k in lower for k in _PARSER_KEYWORDS):
        return 'parser_and_schema'
    if any(k in lower for k in _HTTP_KEYWORDS):
        return 'http_and_transport'
    return 'core_and_runtime'


def _clean_pkg_token(raw):
    token = raw.strip().strip('"').strip("'")
    if not token or len(token) > 160:
        return None
    # Strip PEP 508 extras/version specifiers such as pkg[extra]>=1.2; python_version>'3.10'
    base = token.split(';', 1)[0].strip()
    for sep in ('===', '~=', '==', '!=', '<=', '>=', '<', '>', '@', ' '):
        if sep == '@' and base.startswith('@'):
            slash = base.find('/')
            if slash != -1 and '@' in base[slash + 1:]:
                base = base[:slash + 1 + base[slash + 1:].find('@')]
            continue
        if sep in base:
            base = base.split(sep, 1)[0].strip()
    if '[' in base:
        base = base.split('[', 1)[0].strip()
    if not _PKG_NAME_RE.fullmatch(base):
        return None
    return base


def _parse_package_json(text):
    try:
        doc = json.loads(text)
    except Exception:
        raise StackXrayError('invalid_manifest', 'package_json must be valid JSON object text') from None
    if not isinstance(doc, dict):
        raise StackXrayError('invalid_manifest', 'package_json root must be a JSON object')
    deps = []
    seen = set()
    for section in ('dependencies', 'peerDependencies', 'optionalDependencies', 'devDependencies'):
        block = doc.get(section)
        if isinstance(block, dict):
            for name in sorted(block.keys()):
                cleaned = _clean_pkg_token(str(name))
                if cleaned and cleaned.lower() not in seen:
                    seen.add(cleaned.lower())
                    deps.append((cleaned, 'npm'))
                    if len(deps) >= MAX_DEPENDENCIES:
                        return deps
    return deps


def _parse_mcp_config(text):
    try:
        doc = json.loads(text)
    except Exception:
        raise StackXrayError('invalid_manifest', 'mcp_config must be valid JSON object text') from None
    if not isinstance(doc, dict):
        raise StackXrayError('invalid_manifest', 'mcp_config root must be a JSON object')
    servers = doc.get('mcpServers')
    if not isinstance(servers, dict):
        servers = doc.get('servers') if isinstance(doc.get('servers'), dict) else {}
    deps = []
    seen = set()
    for name in sorted(servers.keys()):
        entry = servers.get(name)
        cleaned = _clean_pkg_token(str(name))
        if cleaned and cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            deps.append((cleaned, 'mcp'))
        if isinstance(entry, dict) and isinstance(entry.get('args'), list):
            for arg in entry['args'][:12]:
                if isinstance(arg, str) and not arg.startswith('-'):
                    pkg = _clean_pkg_token(arg)
                    if pkg and pkg not in ('y', 'npx', 'uvx', 'python', 'node') and pkg.lower() not in seen:
                        seen.add(pkg.lower())
                        deps.append((pkg, 'mcp'))
        if len(deps) >= MAX_DEPENDENCIES:
            break
    return deps[:MAX_DEPENDENCIES]


def _parse_requirements_txt(text):
    deps = []
    seen = set()
    for raw_line in text.splitlines()[:400]:
        line = raw_line.split('#', 1)[0].strip()
        if not line or line.startswith('-'):
            continue
        cleaned = _clean_pkg_token(line)
        if cleaned and cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            deps.append((cleaned, 'pypi'))
            if len(deps) >= MAX_DEPENDENCIES:
                break
    return deps


def _parse_pyproject_toml(text):
    deps = []
    seen = set()
    in_array = False
    in_poetry_deps = False
    for raw_line in text.splitlines()[:600]:
        line = raw_line.split('#', 1)[0].strip()
        if not line:
            continue
        if line.startswith('[') and line.endswith(']'):
            in_array = False
            header = line[1:-1].strip().lower()
            in_poetry_deps = header in ('tool.poetry.dependencies', 'project.dependencies')
            continue
        if not in_array and '=' in line:
            key, rhs = [p.strip() for p in line.split('=', 1)]
            key_clean = key.strip('"').strip("'").lower()
            if in_poetry_deps and key_clean != 'python':
                pkg = _clean_pkg_token(key_clean)
                if pkg and pkg.lower() not in seen:
                    seen.add(pkg.lower())
                    deps.append((pkg, 'pypi'))
            elif '[' in rhs:
                after = rhs.split('[', 1)[1]
                if ']' in after:
                    items_part = after.split(']', 1)[0]
                    for item in items_part.split(','):
                        pkg = _clean_pkg_token(item)
                        if pkg and pkg.lower() not in seen:
                            seen.add(pkg.lower())
                            deps.append((pkg, 'pypi'))
                else:
                    in_array = True
                    for item in after.split(','):
                        pkg = _clean_pkg_token(item)
                        if pkg and pkg.lower() not in seen:
                            seen.add(pkg.lower())
                            deps.append((pkg, 'pypi'))
        elif in_array:
            if ']' in line:
                in_array = False
                line = line.split(']', 1)[0]
            for item in line.split(','):
                pkg = _clean_pkg_token(item)
                if pkg and pkg.lower() not in seen:
                    seen.add(pkg.lower())
                    deps.append((pkg, 'pypi'))
        if len(deps) >= MAX_DEPENDENCIES:
            break
    return deps[:MAX_DEPENDENCIES]


def _parse_cargo_toml(text):
    deps = []
    seen = set()
    in_deps = False
    for raw_line in text.splitlines()[:600]:
        line = raw_line.split('#', 1)[0].strip()
        if not line:
            continue
        if line.startswith('[') and line.endswith(']'):
            header = line[1:-1].strip().lower()
            in_deps = header in ('dependencies', 'dev-dependencies', 'build-dependencies') or header.endswith('.dependencies')
            continue
        if in_deps and '=' in line:
            key = line.split('=', 1)[0].strip().strip('"').strip("'")
            pkg = _clean_pkg_token(key)
            if pkg and pkg.lower() not in seen:
                seen.add(pkg.lower())
                deps.append((pkg, 'cargo'))
                if len(deps) >= MAX_DEPENDENCIES:
                    break
    return deps


def detect_manifest_kind(filename):
    lower = (filename or '').strip().lower().rsplit('/', 1)[-1]
    if lower == 'package.json':
        return 'package_json'
    if lower == 'pyproject.toml':
        return 'pyproject_toml'
    if lower in ('requirements.txt', 'requirements-dev.txt'):
        return 'requirements_txt'
    if lower == 'cargo.toml':
        return 'cargo_toml'
    if lower in ('mcp.json', '.mcp.json', 'server.json', 'claude_desktop_config.json'):
        return 'mcp_config'
    return None


def _py_urlencode(pairs):
    return urllib.parse.urlencode(pairs)


def analyze_stack_xray(
    manifest_kind='package_json',
    manifest_text='',
    *,
    repo=None,
    ref=None,
    has_pr_gate=False,
    has_workflows=False,
    base_url=DEFAULT_XRAY_ORIGIN,
):
    if not isinstance(manifest_kind, str) or manifest_kind not in MANIFEST_KINDS:
        raise StackXrayError('bad_arguments', 'manifest_kind must be one of ' + ', '.join(MANIFEST_KINDS))
    if (not isinstance(manifest_text, str) or _has_surrogate(manifest_text)
            or len(manifest_text.strip()) == 0 or _utf16_len(manifest_text) > MAX_MANIFEST_CHARS):
        raise StackXrayError('bad_arguments', f'manifest_text must be nonempty UTF-8 text up to {MAX_MANIFEST_CHARS} characters')
    norm_repo = _validate_repo(repo)
    norm_ref = _validate_ref(ref)
    if not isinstance(base_url, str) or not _ORIGIN_RE.fullmatch(base_url) or _FORBIDDEN_RE.search(base_url) is not None:
        raise StackXrayError('bad_arguments', 'base_url must be a clean https:// origin')
    origin = base_url.rstrip('/')

    parsers = {
        'package_json': _parse_package_json,
        'pyproject_toml': _parse_pyproject_toml,
        'requirements_txt': _parse_requirements_txt,
        'cargo_toml': _parse_cargo_toml,
        'mcp_config': _parse_mcp_config,
    }
    extracted = parsers[manifest_kind](manifest_text)
    seam_counts = {cat: 0 for cat in SEAM_CATEGORIES}
    raw_seams = []
    for raw_pkg, ecosystem in extracted:
        category = _classify_package(raw_pkg, ecosystem)
        seam_counts[category] += 1
        priority, specialty, probe_kind, hazard = _CATEGORY_INFO[category]
        safe_pkg = safe_xray_text(raw_pkg, 100)
        preview_pairs = [('target_kind', probe_kind), ('target_url', 'https://api.example.com/v1')]
        if norm_ref:
            preview_pairs.append(('ref', norm_ref))
        launch_pairs = [('ref', norm_ref)] if norm_ref else []
        raw_seams.append({
            'package_name': safe_pkg,
            'ecosystem': ecosystem,
            'category': category,
            'priority': priority,
            'recommended_specialty': specialty,
            'boundary_hazard': hazard,
            'probe_preview_url': f"{origin}/gitbills/probe/preview?{_py_urlencode(preview_pairs)}",
            'launch_bounty_url': f"{origin}/gitbills/launch" + (f"?{_py_urlencode(launch_pairs)}" if launch_pairs else ''),
            '_sort_key': (_PRIORITY_RANK[priority], _CATEGORY_RANK[category], safe_pkg.lower(), safe_pkg),
        })

    raw_seams.sort(key=lambda item: item['_sort_key'])
    seams = []
    for item in raw_seams[:MAX_RETURNED_SEAMS]:
        row = dict(item)
        row.pop('_sort_key', None)
        seams.append(row)

    high_count = sum(1 for item in raw_seams if item['priority'] == 'high')
    medium_count = sum(1 for item in raw_seams if item['priority'] == 'medium')
    critical_seams_count = high_count + medium_count

    # Deterministic 0..100 boundary readiness score: rewards fork-safe PR gating and penalizes uncovered high/medium boundary seams.
    score = 88 - min(48, high_count * 9 + medium_count * 4)
    if bool(has_pr_gate):
        score += 10
    elif bool(has_workflows):
        score -= 6
    score = max(12, min(99, score))
    grade = 'A' if score >= 85 else 'B' if score >= 70 else 'C' if score >= 50 else 'D'

    share_pairs = []
    if norm_repo:
        share_pairs.append(('repo', norm_repo))
    else:
        share_pairs.append(('kind', manifest_kind))
    if norm_ref:
        share_pairs.append(('ref', norm_ref))
    share_url = f"{origin}/gitbills/xray?{_py_urlencode(share_pairs)}"
    network_url = f"{origin}/gitbills/network" + (f"?ref={norm_ref}" if norm_ref else '')
    gate_pairs = []
    if norm_repo:
        gate_pairs.append(('repo', norm_repo))
    gate_url = f"{origin}/gitbills/gate" + (f"?{_py_urlencode(gate_pairs)}" if gate_pairs else '')

    badge_svg_url = f"{origin}/badge/xray/{norm_repo}.svg" if norm_repo else None
    og_svg_url = f"{origin}/og/xray/{norm_repo}.svg" if norm_repo else None
    badge_markdown = (
        f"[![GitBills Stack X-Ray]({badge_svg_url})]({share_url})"
        if badge_svg_url else f"[GitBills Stack X-Ray (Grade {grade} · {score}/100)]({share_url})"
    )

    target_label = norm_repo if norm_repo else f"inline:{manifest_kind}"
    md_lines = [
        f"### GitBills Stack X-Ray — `{target_label}` (Grade {grade} · {score}/100)",
        "",
        f"- **Dependencies Analyzed:** {len(extracted)} (`{critical_seams_count}` critical boundary seams across `{manifest_kind}`)",
        f"- **Fork-Safe PR Gate:** {'Installed' if has_pr_gate else 'Missing — add via ' + gate_url}",
        "",
        "| Package | Boundary Seam | Priority | Recommended Audit |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for item in seams[:8]:
        md_lines.append(
            f"| `{item['package_name']}` | `{item['category']}` | **{item['priority'].upper()}** | `{item['recommended_specialty']}` |"
        )
    if not seams:
        md_lines.append("| *(no external packages)* | `core_and_runtime` | **STANDARD** | `sarif` |")
    md_lines.extend([
        "",
        f"Run live X-Ray or sponsor a 24h boundary probe: {share_url}",
    ])

    return {
        'protocol': STACK_XRAY_PROTOCOL,
        'network_calls_made': 0,
        'repo': norm_repo,
        'manifest_kind': manifest_kind,
        'ref': norm_ref,
        'readiness_score': score,
        'grade': grade,
        'has_pr_gate': bool(has_pr_gate),
        'total_dependencies': len(extracted),
        'critical_seams_count': critical_seams_count,
        'seam_counts': seam_counts,
        'seams': seams,
        'share_url': share_url,
        'network_atlas_url': network_url,
        'gate_url': gate_url,
        'badge_svg_url': badge_svg_url,
        'og_svg_url': og_svg_url,
        'badge_markdown': badge_markdown,
        'markdown_report': '\n'.join(md_lines),
    }
