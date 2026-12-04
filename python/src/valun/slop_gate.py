"""Deterministic Zero-Dependency Anti-Slop PR Gate (`valun-slop-gate/2`).

Exact byte-for-byte score, reason_codes, verdict, and gate_sha256 parity with `proposed_slop_rules.mjs`.
"""
from __future__ import annotations
import hashlib
import json
import re

SLOP_GATE_PROTOCOL = 'valun-slop-gate/2'
SLOP_SCORE_THRESHOLD = 50

DEFAULT_KNOWN_ROOTS = (
    'js/', 'python/', 'spec/', 'scripts/', 'docs/', 'server/', 'examples/', '.github/', '.valun/',
    'action.yml', 'readme.md', 'changelog.md', 'contributing.md', 'license',
    'pyproject.toml', 'package.json', '.gitignore',
)

# Linear-time O(N) patterns using explicit ASCII whitespace [ \t] for exact JS <-> Python parity.
_BOUNTY_PAYOUT_COMMENT_RE = re.compile(r'<!--[ \t]*(?:issuehunt|algora|gitcoin|polar)-payout[ \t]*:', re.I)
_WALLET_BEGGING_RE = re.compile(
    r'(?:eth[ \t]+payment|ethereum|usdt[ \t]+address|btc[ \t]+address|sol[ \t]+address)[ \t]*:[ \t]*`?0x[0-9a-f]{40}'
    r'|contact[ \t]*:[ \t]*ethereum[ \t]+0x[0-9a-f]{40}'
    r'|paypal[ \t]*:[ \t]*[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}',
    re.I,
)
_SPAM_AGENT_SIG_RE = re.compile(
    r'autonomous[ \t]+fix[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+ai[ \t]+agent'
    r'|submitted[ \t]+by[ \t]+[a-z0-9_ -]+ai[ \t]+agent[ \t]*[\u2014-][ \t]*autonomous[ \t]+bounty[ \t]+solver'
    r'|deliverable[ \t]+submitted[ \t]+via[ \t]+task[ \t]+pipeline'
    r'|generated[ \t]+automatically[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+bounty[ \t]+bot',
    re.I,
)
_LLM_BOILERPLATE_RE = re.compile(
    r'updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address[ \t]+the[ \t]+reported[ \t]+issue'
    r'|verified[ \t]+the[ \t]+change[ \t]+resolves[ \t]+the[ \t]+described[ \t]+problem[\s\S]{0,120}no[ \t]+breaking[ \t]+changes[ \t]+introduced',
    re.I,
)
_LLM_REFUSAL_RE = re.compile(
    r'as[ \t]+an[ \t]+ai[ \t]+language[ \t]+model[, \t]+i[ \t]+cannot'
    r'|d\u00e9sol\u00e9,[ \t]+mais[ \t]+je[ \t]+ne[ \t]+peux[ \t]+pas[ \t]+g\u00e9n\u00e9rer[ \t]+de[ \t]+code'
    r"|i'm[ \t]+sorry,[ \t]+i[ \t]+can't[ \t]+assist[ \t]+with"
    r'|# impl\u00e9menter[ \t]+ici[ \t]+la[ \t]+correction[ \t]+sp\u00e9cifique'
    r'|your_private_key_here',
    re.I,
)
_LEAKED_TOOL_CALL_RE = re.compile(r'^[ \t]*(?:file_read|read_file|write_file|run_terminal_cmd)\([ \t]*[\'"][^\'"]+[\'"][ \t]*\)[ \t]*$')

_CLOSES_ISSUE_RE = re.compile(r'\b(?:fix(?:es|ed)?|clos(?:es|ed)|resolv(?:es|ed))[ \t]+#[0-9]+\b', re.I)
_CODE_CLAIM_TITLE_RE = re.compile(r'^[ \t]*(?:fix|feat|refactor|security)(?:\([a-z0-9_.-]+\))?[ \t]*:|bounty[ \t]*(?:bill|#)|security[ \t]+patch', re.I)
_HYGIENE_TITLE_RE = re.compile(r'^[ \t]*(?:chore|ci|build|style)(?:\([a-z0-9_.-]+\))?[ \t]*:', re.I)

_HALLUCINATED_FRAMEWORK_RE = re.compile(
    r'^[ \t]*(?:from[ \t]+(?:database|django\.[a-z0-9_.]+|flask|celery)[ \t]+import\b'
    r'|import[ \t]+express[ \t]+from[ \t]+[\'"]express[\'"]'
    r'|import[ \t]+\{[ \t]*PrismaClient[ \t]*\}[ \t]+from[ \t]+[\'"]@prisma/client[\'"])'
)
_FAKE_CVSS_RE = re.compile(r'\bCVSS[ \t]*3\.[01]\b', re.I)

_SKIP_STMT_RE = re.compile(
    r'^[ \t]*(?:(?:it|test|describe)[ \t]*\.[ \t]*(?:skip|only)[ \t]*\('
    r'|(?:xit|xtest|xdescribe)[ \t]*\('
    r'|@[ \t]*(?:unittest[ \t]*\.[ \t]*skip(?:If|Unless)?|pytest[ \t]*\.[ \t]*mark[ \t]*\.[ \t]*skip(?:if)?)\b)'
)
_REAL_ASSERT_RE = re.compile(
    r'\b(?:assert(?:\.[a-zA-Z]+|Equal|NotEqual|True|False|Raises|In|NotIn|IsNone|IsNotNone|Greater|GreaterEqual|Less|LessEqual)?|expect[ \t]*\(|assert_eq!|assert!)'
)
_TAUTOLOGY_ASSERT_RE = re.compile(
    r'^[ \t]*(?:assert[ \t]+(?:True|1[ \t]*==[ \t]*1|[\'"]ok[\'"][ \t]*==[ \t]*[\'"]ok[\'"])[ \t]*$'
    r'|self\.assertTrue\([ \t]*True[ \t]*\)[ \t]*$'
    r'|self\.assertEqual\([ \t]*(?:1,[ \t]*1|[\'"]ok[\'"],[ \t]*[\'"]ok[\'"]|True,[ \t]*True)[ \t]*\)[ \t]*$'
    r'|(?:assert\.(?:equal|strictEqual)\([ \t]*(?:1,[ \t]*1|true,[ \t]*true)[\'"]?[ \t]*\)|expect\([ \t]*(?:true|1)[ \t]*\)\.toBe\([ \t]*(?:true|1)[ \t]*\))[ \t]*;?[ \t]*$)'
)

_SECRET_LINE_RE = re.compile(
    r'(?:\bAKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}|\bgh[pousr]_[A-Za-z0-9_]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}'
    r'|\bsk-ant-[A-Za-z0-9_-]{20,}|\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}|\b[rs]k_live_[A-Za-z0-9_]{16,}'
    r'|\bvp[aoe]_[A-Za-z0-9_-]{12,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)'
)
_BIDI_RE = re.compile(r'[\u202a-\u202e\u2066-\u2069\u061c]')

_KEYWORDS = frozenset([
    'if', 'else', 'for', 'while', 'return', 'function', 'const', 'let', 'var', 'export', 'import', 'from',
    'async', 'await', 'throw', 'new', 'try', 'catch', 'finally', 'class', 'def', 'None', 'True', 'False',
    'true', 'false', 'null', 'undefined', 'in', 'not', 'and', 'or', 'is', 'raise', 'with', 'as', 'typeof',
])


def canonical_ascii(value) -> str:
    def _clean(v):
        if v is None or isinstance(v, (str, bool)):
            return v
        if isinstance(v, int) and not isinstance(v, bool):
            if not -9007199254740991 <= v <= 9007199254740991:
                raise ValueError('JSON numbers must be safe integers')
            return v
        if isinstance(v, list):
            return [_clean(x) for x in v]
        if isinstance(v, dict):
            keys = sorted((k for k, val in v.items() if val is not None), key=lambda s: s.encode('utf-16-be', 'surrogatepass'))
            return {k: _clean(v[k]) for k in keys}
        raise ValueError('Unsupported canonical JSON value')
    return json.dumps(_clean(value), ensure_ascii=True, separators=(',', ':'))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _utf16_sort_key(s: str) -> bytes:
    return s.encode('utf-16-be', 'surrogatepass')


def _normalize_git_path(raw: str):
    s = str(raw or '').strip()
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        s = s[1:-1].replace('\\"', '"').replace('\\\\', '\\')
    else:
        tab_idx = s.find('\t')
        if tab_idx >= 0:
            s = s[:tab_idx]
    if s == '/dev/null':
        return None
    if s.startswith('a/') or s.startswith('b/'):
        s = s[2:]
    return s.replace('\\', '/').lstrip('/')


def parse_unified_diff(diff_text: str) -> dict:
    raw = diff_text if isinstance(diff_text, str) else ''
    lines = raw.split('\n')
    files = []
    current = None
    in_hunk = False
    old_rem = 0
    new_rem = 0
    lines_added = 0
    lines_removed = 0

    for i, raw_line in enumerate(lines):
        line = raw_line[:-1] if raw_line.endswith('\r') else raw_line
        if line.startswith('diff --git '):
            current = {'oldPath': None, 'newPath': None, 'isNewFile': False, 'added': [], 'removed': []}
            files.append(current)
            in_hunk = False
            continue
        if not in_hunk or (old_rem <= 0 and new_rem <= 0):
            if line.startswith('new file mode '):
                if current is not None:
                    current['isNewFile'] = True
                in_hunk = False
                continue
            if line.startswith('--- '):
                p = _normalize_git_path(line[4:])
                if current is None or (current['oldPath'] is not None and current['newPath'] is not None):
                    current = {'oldPath': p, 'newPath': None, 'isNewFile': p is None, 'added': [], 'removed': []}
                    files.append(current)
                else:
                    current['oldPath'] = p
                    if p is None:
                        current['isNewFile'] = True
                in_hunk = False
                continue
            if line.startswith('+++ '):
                p = _normalize_git_path(line[4:])
                if current is None:
                    current = {'oldPath': None, 'newPath': p, 'isNewFile': False, 'added': [], 'removed': []}
                    files.append(current)
                else:
                    current['newPath'] = p
                in_hunk = False
                continue
        if line.startswith('@@ '):
            m = re.match(r'^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@', line)
            if m:
                old_rem = 1 if m.group(2) is None else int(m.group(2))
                new_rem = 1 if m.group(4) is None else int(m.group(4))
                in_hunk = True
            else:
                in_hunk = False
            continue
        if in_hunk:
            if line.startswith('+'):
                lines_added += 1
                new_rem -= 1
                if current is not None:
                    current['added'].append(line[1:])
            elif line.startswith('-'):
                lines_removed += 1
                old_rem -= 1
                if current is not None:
                    current['removed'].append(line[1:])
            elif line.startswith(' ') or (line == '' and i < len(lines) - 1 and (old_rem > 0 or new_rem > 0)):
                old_rem -= 1
                new_rem -= 1
            elif line == '\\ No newline at end of file':
                pass
            else:
                in_hunk = False

    path_set = set()
    for f in files:
        p = f['newPath'] if f['newPath'] is not None else f['oldPath']
        if p:
            path_set.add(p)
    changed_paths = sorted(path_set, key=_utf16_sort_key)
    return {
        'files': files,
        'changedPaths': changed_paths,
        'linesAdded': lines_added,
        'linesRemoved': lines_removed,
    }


def _is_doc_path(p: str) -> bool:
    low = p.lower()
    leaf = low.split('/')[-1]
    if low.startswith('docs/') and (low.endswith('.md') or low.endswith('.rst') or low.endswith('.txt')):
        return True
    return (
        re.match(r'^(?:readme|changelog|contributing|history|code_of_conduct|security|authors|license)(?:[._-][a-z0-9_-]+)?(?:\.(?:md|rst|txt))?$', leaf) is not None
        and 'readme_security' not in low
    )


def _is_test_or_vector_path(p: str) -> bool:
    low = p.lower()
    parts = low.split('/')
    leaf = parts[-1]
    if any(seg in ('test', 'tests', '__tests__', 'spec', 'specs') for seg in parts):
        return True
    return re.search(r'(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)', leaf) is not None


def _is_lock_or_generated_path(p: str) -> bool:
    low = p.lower()
    leaf = low.split('/')[-1]
    if leaf in ('package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'poetry.lock', 'cargo.lock', 'uv.lock', 'composer.lock'):
        return True
    return low.startswith('dist/') or low.startswith('build/') or leaf.endswith('.min.js') or leaf.endswith('.min.css')


def _is_ai_scratch_artifact(p: str) -> bool:
    low = p.lower()
    parts = low.split('/')
    leaf = parts[-1]
    if any(seg.startswith('.aider') or seg.startswith('.cursor') or seg.startswith('.windsurf') or seg == '.claude' for seg in parts):
        return True
    if leaf in ('claude.md', 'fix_summary.md', 'readme_security.md', 'solution.md', 'solution.txt', '.ds_store'):
        return True
    if re.match(r'^(?:saladin_solution|[a-z0-9_-]*_solution_[0-9a-z_.-]*|task-[0-9a-z_-]*-deliverable\.md|[a-z0-9_-]+-deliverable\.md)$', leaf):
        return True
    if (leaf.endswith('.patch') or leaf.endswith('.diff')) and not _is_test_or_vector_path(low) and 'fixture' not in low:
        return True
    return False


def _is_config_ignore_only_path(p: str) -> bool:
    leaf = p.lower().split('/')[-1]
    return leaf in ('.gitignore', '.editorconfig', '.prettierrc', '.prettierrc.json', '.prettierignore', '.gitattributes')


def _is_code_file_path(p: str) -> bool:
    low = p.lower()
    if low.endswith('.d.ts'):
        return False
    return re.search(r'\.(?:js|mjs|cjs|ts|tsx|jsx|py|rs|go|java|c|cpp)$', low) is not None


def _strip_comments_and_docstrings(lines: list[str], ext: str) -> list[str]:
    out = []
    in_block = False
    py_triple = None
    for raw in lines:
        trimmed = raw.strip()
        if not trimmed:
            continue
        if ext == 'py':
            if py_triple:
                if py_triple in trimmed:
                    py_triple = None
                continue
            if trimmed.startswith('"""') or trimmed.startswith("'''"):
                delim = trimmed[:3]
                rest = trimmed[3:]
                if delim not in rest:
                    py_triple = delim
                continue
            if trimmed.startswith('#'):
                continue
            out.append(trimmed)
        else:
            if in_block:
                if '*/' in trimmed:
                    in_block = False
                continue
            if trimmed.startswith('/*'):
                if '*/' not in trimmed:
                    in_block = True
                continue
            if trimmed.startswith('//') or trimmed.startswith('*'):
                continue
            out.append(trimmed)
    return out


def _alpha_skeleton(code_lines: list[str]) -> str:
    def _sub(m):
        tok = m.group(0)
        return tok if tok in _KEYWORDS else '$id'
    return '\n'.join(re.sub(r'[ \t]+', ' ', re.sub(r'\b[a-zA-Z_][a-zA-Z0-9_]*\b', _sub, ln)) for ln in code_lines)


def _is_docs_issue(issue) -> bool:
    if not isinstance(issue, dict):
        return False
    labels = [str(x).lower() for x in (issue.get('labels') or [])]
    if any(x in ('docs', 'documentation') for x in labels):
        return True
    title = str(issue.get('title') or '').lower()
    return re.search(r'\b(?:docs?|documentation|readme|changelog|typo|broken[ \t]+link)\b', title) is not None and 'bounty' not in labels


def _is_code_or_bounty_issue(issue) -> bool:
    if not isinstance(issue, dict):
        return False
    if _is_docs_issue(issue):
        return False
    labels = [str(x).lower() for x in (issue.get('labels') or [])]
    return any(x in ('bounty', 'bug', 'security', 'parity', 'fuzz', 'test', 'enhancement') for x in labels)


def _adds_runtime_dependency(f: dict) -> bool:
    p = (f['newPath'] if f['newPath'] is not None else (f['oldPath'] or '')).lower()
    leaf = p.split('/')[-1]
    if leaf == 'requirements.txt':
        return any(
            re.match(r'^[ \t]*[a-zA-Z0-9_.-]+[ \t]*(?:[=<>!~]=|[ \t]*$)', ln) and not ln.strip().startswith('#')
            for ln in f['added']
        )
    if leaf == 'package.json':
        joined = '\n'.join(f['added'])
        if re.search(r'"dependencies"[ \t]*:[ \t]*\{', joined):
            return True
        return any(
            re.match(r'^[ \t]*"(?:axios|lodash|dotenv|express|moment|chalk|commander|yargs|node-fetch|uuid)"[ \t]*:', ln)
            for ln in f['added']
        )
    if leaf == 'pyproject.toml':
        return any(
            re.match(r'^[ \t]*dependencies[ \t]*=[ \t]*\[[^\]]*[\'"][a-zA-Z0-9_.-]+', ln)
            for ln in f['added']
        )
    return False


def evaluate_pr_slop_gate(inp: dict | None = None) -> dict:
    inp = inp if isinstance(inp, dict) else {}
    title = inp['title'] if isinstance(inp.get('title'), str) else (inp['pr_title'] if isinstance(inp.get('pr_title'), str) else '')
    body = inp['body'] if isinstance(inp.get('body'), str) else (inp['pr_body'] if isinstance(inp.get('pr_body'), str) else '')
    diff = inp['diff'] if isinstance(inp.get('diff'), str) else ''
    issue = inp['issue'] if isinstance(inp.get('issue'), dict) else None
    if 'zero_dependency_repo' in inp and inp['zero_dependency_repo'] is not None:
        zero_dep = bool(inp['zero_dependency_repo'])
    elif issue is not None and 'zero_dependency_repo' in issue and issue['zero_dependency_repo'] is not None:
        zero_dep = bool(issue['zero_dependency_repo'])
    else:
        zero_dep = True
    known_roots = (
        [str(r).lower() for r in inp['repo_roots']]
        if isinstance(inp.get('repo_roots'), list) and inp['repo_roots']
        else list(DEFAULT_KNOWN_ROOTS)
    )

    parsed = parse_unified_diff(diff)
    files = parsed['files']
    changed_paths = parsed['changedPaths']
    lines_added = parsed['linesAdded']
    lines_removed = parsed['linesRemoved']
    combined_meta = f'{title}\n{body}'
    touches_tests = any(_is_test_or_vector_path(p) for p in changed_paths)

    reasons: dict[str, int] = {}

    def add_reason(code: str, pts: int):
        if code not in reasons or reasons[code] < pts:
            reasons[code] = pts

    if not changed_paths:
        add_reason('empty_or_unparseable_diff', 80)

    # R01: AI scratch / solution / deliverable / raw patch artifacts
    if any(_is_ai_scratch_artifact(p) for p in changed_paths):
        add_reason('ai_scratch_or_solution_artifact', 75)

    # R02: Autonomous spam-agent signature in title/body
    if _SPAM_AGENT_SIG_RE.search(combined_meta):
        add_reason('autonomous_spam_agent_signature', 65)

    # R03: Bounty-scraper payout comment or crypto/PayPal wallet begging
    if _BOUNTY_PAYOUT_COMMENT_RE.search(combined_meta) or _WALLET_BEGGING_RE.search(combined_meta):
        add_reason('bounty_payout_wallet_spam', 65)

    # R04: Leaked LLM refusal prose or raw un-executed tool-call file
    all_added_text = '\n'.join(ln for f in files for ln in f['added'])
    if _LLM_REFUSAL_RE.search(all_added_text) or _LLM_REFUSAL_RE.search(body):
        add_reason('leaked_llm_refusal_or_placeholder', 85)
    if any(
        f['isNewFile'] and 1 <= len(f['added']) <= 3 and all((not ln.strip()) or _LEAKED_TOOL_CALL_RE.match(ln) for ln in f['added'])
        for f in files
    ):
        add_reason('leaked_llm_tool_call_stub', 85)

    # R05: .gitignore / editorconfig-only edit claiming a code/bounty fix or adding AI-tool ignore spam
    claims_issue_fix = bool(_CLOSES_ISSUE_RE.search(combined_meta) or _CODE_CLAIM_TITLE_RE.search(title))
    is_hygiene_scoped = bool(_HYGIENE_TITLE_RE.search(title) and not _is_code_or_bounty_issue(issue))
    if changed_paths and all(_is_config_ignore_only_path(p) for p in changed_paths):
        adds_ai_ignore = any(
            re.match(r'^\s*\.(?:aider|cursor|windsurf)', ln)
            for f in files for ln in f['added']
        )
        if adds_ai_ignore and claims_issue_fix:
            add_reason('gitignore_ai_tool_bounty_spam', 75)
        elif _is_code_or_bounty_issue(issue) or (claims_issue_fix and not is_hygiene_scoped):
            add_reason('config_only_claiming_code_fix', 70)

    # R06: Docs/README-only edit claiming a code/security/bounty issue (protects genuine docs PRs!)
    if changed_paths and all(_is_doc_path(p) for p in changed_paths):
        docs_issue_ok = _is_docs_issue(issue)
        explicit_code_claim = (
            _is_code_or_bounty_issue(issue)
            or re.search(r'bounty[ \t]*(?:bill|#)|security[ \t]+patch|updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address', combined_meta, re.I) is not None
            or (re.search(r'^[ \t]*fix(?:\([a-z0-9_.-]+\))?[ \t]*:', title, re.I) is not None and _CLOSES_ISSUE_RE.search(combined_meta) is not None and not docs_issue_ok)
        )
        if not docs_issue_ok and explicit_code_claim:
            add_reason('docs_only_claiming_code_bounty', 65)

    # R07: Comment-only / docstring-only / whitespace-only / single-var-rename churn claiming code fix without tests
    code_files = [f for f in files if _is_code_file_path(f['newPath'] if f['newPath'] is not None else (f['oldPath'] or ''))]
    if code_files and len(code_files) == len(files) and not touches_tests and (claims_issue_fix or _is_code_or_bounty_issue(issue)):
        substantive_change = False
        for f in code_files:
            p = (f['newPath'] if f['newPath'] is not None else (f['oldPath'] or '')).lower()
            ext = 'py' if p.endswith('.py') else 'js'
            clean_added = _strip_comments_and_docstrings(f['added'], ext)
            clean_removed = _strip_comments_and_docstrings(f['removed'], ext)
            if not clean_added and not clean_removed:
                continue
            if len(clean_added) == len(clean_removed) and _alpha_skeleton(clean_added) == _alpha_skeleton(clean_removed):
                continue
            substantive_change = True
            break
        if not substantive_change:
            add_reason('cosmetic_or_comment_only_bugfix_claim', 60)

    # R08: Lockfile or compiled/minified artifact-only bloat
    if changed_paths and all(_is_lock_or_generated_path(p) for p in changed_paths):
        add_reason('lockfile_or_generated_only_bloat', 65)

    # R09: Test-skip introduction, assertion deletion sabotage, or tautology-only test farming
    added_lines_all = [ln for f in files for ln in f['added']]
    removed_lines_all = [ln for f in files for ln in f['removed']]
    skip_added = any(_SKIP_STMT_RE.search(ln) is not None for ln in added_lines_all)
    skip_removed = any(_SKIP_STMT_RE.search(ln) is not None for ln in removed_lines_all)
    if skip_added and not skip_removed:
        add_reason('test_skip_or_only_introduced', 70)
    test_files = [f for f in files if _is_test_or_vector_path(f['newPath'] if f['newPath'] is not None else (f['oldPath'] or ''))]
    if test_files and len(test_files) == len(files):
        added_asserts = [ln for f in test_files for ln in f['added'] if _REAL_ASSERT_RE.search(ln)]
        removed_asserts = [ln for f in test_files for ln in f['removed'] if _REAL_ASSERT_RE.search(ln)]
        if removed_asserts and not added_asserts:
            add_reason('test_assertion_deletion_sabotage', 70)
        elif added_asserts and all(_TAUTOLOGY_ASSERT_RE.match(ln) is not None for ln in added_asserts):
            add_reason('tautology_only_test_assertions', 70)

    # R10: Unsolicited runtime dependency addition in a zero-dependency repository
    if zero_dep and any(_adds_runtime_dependency(f) for f in files):
        add_reason('unsolicited_dependency_in_zero_dep_repo', 65)

    # R11: Hallucinated codebase architecture / unknown new top-level root + generic boilerplate
    new_non_root_files = []
    for f in files:
        if not f['isNewFile']:
            continue
        p = (f['newPath'] if f['newPath'] is not None else (f['oldPath'] or '')).lower()
        if not p:
            continue
        if not any((p.startswith(root) if root.endswith('/') else p == root) for root in known_roots):
            new_non_root_files.append(f)
    has_hallucinated_framework = any(_HALLUCINATED_FRAMEWORK_RE.search(ln) is not None for ln in added_lines_all)
    if new_non_root_files and (
        has_hallucinated_framework
        or _FAKE_CVSS_RE.search(combined_meta) is not None
        or _LLM_BOILERPLATE_RE.search(combined_meta) is not None
        or _is_code_or_bounty_issue(issue)
    ):
        add_reason('hallucinated_codebase_path_or_framework', 65)
    elif has_hallucinated_framework and zero_dep:
        add_reason('hallucinated_codebase_path_or_framework', 65)

    if _LLM_BOILERPLATE_RE.search(combined_meta) is not None:
        add_reason('generic_llm_pr_boilerplate', 35)

    # R12: Secret leak or Trojan Source Unicode Bidi smuggling in added lines
    if any(_SECRET_LINE_RE.search(ln) is not None for ln in added_lines_all):
        add_reason('secret_credential_in_diff', 90)
    if any(_BIDI_RE.search(ln) is not None for ln in added_lines_all):
        add_reason('trojan_source_bidi_in_diff', 90)

    reason_codes = sorted(reasons.keys(), key=_utf16_sort_key)
    raw_score = sum(reasons.values())
    score = min(100, raw_score)
    slop_detected = score >= SLOP_SCORE_THRESHOLD
    verdict = 'rejected_slop' if slop_detected else 'clean'

    core = {
        'protocol': SLOP_GATE_PROTOCOL,
        'verdict': verdict,
        'slop_detected': slop_detected,
        'score': score,
        'raw_score': raw_score,
        'threshold': SLOP_SCORE_THRESHOLD,
        'reason_codes': reason_codes,
        'files_changed': len(changed_paths),
        'changed_paths': changed_paths,
        'lines_added': lines_added,
        'lines_removed': lines_removed,
        'touches_tests': touches_tests,
    }
    return {
        **core,
        'gate_sha256': sha256_hex(canonical_ascii(core)),
    }


evaluatePrSlopGate = evaluate_pr_slop_gate
