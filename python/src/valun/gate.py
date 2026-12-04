"""Unified Fork-Safe GitHub PR Endorsement, Anti-Slop Passport, & Review-Bond Gate (`valun-gate/1`). Standard library only."""
import json
import re
import time
import urllib.parse
from ._engine_common import canonical, sha256
from .bond import evaluate_bond_gate
from .endorse import verify_endorsement_hop
from .microtask import CURATED_VALUN_MICROTASKS, detect_microtask_id, grade_microtask_submission
from .slop_gate import SLOP_GATE_PROTOCOL, evaluate_pr_slop_gate, safe_markdown_inline, clean_gate_origin

GATE_PROTOCOL = 'valun-gate/1'
_REPO_RE = re.compile(r'^[a-z0-9_.-]{1,39}/[a-z0-9_.-]{1,100}$', re.I)
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}$')
_MAINTAINER_ASSOC = frozenset({'OWNER', 'MEMBER', 'COLLABORATOR'})
_CLAIM_FIX_RE = re.compile(r'\b(?:fixes|closes|resolves|bounty)\s*#?\d+\b', re.I)
_DOC_ONLY_RE = re.compile(r'\.(?:md|markdown|txt|rst)$', re.I)
_AI_ARTIFACT_LEAF = frozenset({'.gitignore', '.ds_store'})
_AI_DIR_RE = re.compile(r'^\.(?:aider|cursor|windsurf|claude)')
_SOLUTION_RE = re.compile(r'^(?:saladin_solution|[a-z0-9_-]*_solution_(?:\d+(?:\.md|\.txt)?)?$|solution(?:\.md|\.txt)?$)')


class GateError(ValueError):
    """Typed gate validation error matching JS err.code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _md_safe(value) -> str:
    return re.sub(r'[\r\n\x00-\x1f\x7f]+', ' ', str(value if value is not None else '')).replace('`', '\\`').replace('**', '\\*\\*')


def _is_ai_artifact_path(path: str) -> bool:
    parts = str(path or '').replace('\\', '/').lower().split('/')
    leaf = parts[-1] if parts else ''
    return (
        leaf in _AI_ARTIFACT_LEAF
        or any(_AI_DIR_RE.match(seg) for seg in parts)
        or (len(parts) == 1 and bool(_SOLUTION_RE.match(leaf)))
    )


def evaluate_pr_gate(
    *,
    diff: str,
    repo: str = 'fitzss/valun-open',
    pr_number=None,
    pr_author: str = '',
    author_association: str = 'NONE',
    author_is_bot: bool = False,
    valun_handle=None,
    maintainer_handle: str = 'valun-auditor',
    min_bond_units: int = 1_000_000,
    pr_title: str = '',
    pr_body: str = '',
    issue=None,
    zero_dependency_repo=None,
    repo_roots=None,
    task_id=None,
    tests_passed=None,
    passport=None,
    endorsement_hop=None,
    bond=None,
    origin: str = 'https://valun.tech',
    now_ms=None,
) -> dict:
    if not isinstance(diff, str) or not diff.strip():
        raise GateError('invalid_diff', 'Provide a non-empty unified diff string.')
    raw_repo = str(repo or '').strip()
    if not _REPO_RE.fullmatch(raw_repo) or any(s in ('.', '..') for s in raw_repo.split('/')):
        raise GateError('invalid_repo', 'Provide repo as owner/repo.')
    clean_repo = raw_repo.lower()
    clean_pr = pr_number if (not isinstance(pr_number, bool) and isinstance(pr_number, int) and pr_number >= 1) else None
    clean_author = re.sub(r'[^a-z0-9_-]', '', pr_author, flags=re.I)[:39] if isinstance(pr_author, str) else ''
    assoc = author_association.strip().upper() if isinstance(author_association, str) else 'NONE'
    is_bot = (author_is_bot is True) or bool(re.search(r'\[bot\]$', str(pr_author or ''), re.I))
    clean_valun_handle = valun_handle.strip() if isinstance(valun_handle, str) and _HANDLE_RE.fullmatch(valun_handle.strip()) else None
    clean_origin = clean_gate_origin(origin)
    now_val = int(time.time() * 1000) if now_ms is None else now_ms
    combined_text = f'{pr_title if isinstance(pr_title, str) else ""}\n{pr_body if isinstance(pr_body, str) else ""}'

    detected_task_id = task_id.strip().lower() if isinstance(task_id, str) and task_id.strip() else detect_microtask_id(combined_text, CURATED_VALUN_MICROTASKS)
    resolved_task = next((t for t in CURATED_VALUN_MICROTASKS if t['task_id'] == detected_task_id), None) if detected_task_id else None

    grade = grade_microtask_submission(
        diff=diff,
        task_id=None if resolved_task is not None else (task_id or None),
        task=resolved_task,
        pr_body=combined_text,
        tests_passed=tests_passed,
    )

    slop_gate = evaluate_pr_slop_gate({
        'repo': clean_repo,
        'title': pr_title if isinstance(pr_title, str) else '',
        'body': pr_body if isinstance(pr_body, str) else '',
        'diff': diff,
        'issue': issue if isinstance(issue, dict) else None,
        'zero_dependency_repo': zero_dependency_repo,
        'repo_roots': repo_roots if isinstance(repo_roots, list) else None,
    })
    integrity_re = re.compile(r'^(?:unsafe_path:|patch_integrity:|change_outside_hunk)')
    slop_reasons = list(grade['slop_reasons']) if resolved_task is not None else [r for r in grade['slop_reasons'] if integrity_re.match(r)]
    scope_reasons = [
        'binary_diff' if norm == 'binary_patch' else norm
        for norm in (re.sub(r' at line \d+$', '', str(p)) for p in grade['scope_reasons'])
    ]
    paths = list(grade['changed_paths'])
    if slop_gate['slop_detected']:
        for rc in slop_gate['reason_codes']:
            if rc not in slop_reasons:
                slop_reasons.append(rc)
        if any(rc in ('gitignore_ai_tool_bounty_spam', 'config_only_claiming_code_fix', 'ai_scratch_or_solution_artifact') for rc in slop_gate['reason_codes']) and 'ai_tool_artifact_only' not in slop_reasons:
            slop_reasons.append('ai_tool_artifact_only')
        if 'autonomous_spam_agent_signature' in slop_gate['reason_codes'] and 'unverified_autonomous_agent_spam' not in slop_reasons:
            slop_reasons.append('unverified_autonomous_agent_spam')
        if 'docs_only_claiming_code_bounty' in slop_gate['reason_codes'] and 'readme_only_claim_spam' not in slop_reasons:
            slop_reasons.append('readme_only_claim_spam')
    slop_reasons.sort()
    slop_detected = bool(slop_gate['slop_detected']) or len(slop_reasons) > 0

    verified_endorsement = None
    if isinstance(endorsement_hop, dict):
        target_exact = f'{clean_repo}#{clean_pr}' if clean_pr else None
        hop_target = str(endorsement_hop.get('target_ref') or '').lower()
        purpose_ok = endorsement_hop.get('purpose') in ('vouch_pr', 'relay_bounty')
        target_ok = bool(
            (target_exact and hop_target == target_exact)
            or (endorsement_hop.get('purpose') == 'vouch_pr' and hop_target == clean_repo
                and clean_valun_handle and endorsement_hop.get('endorsee_handle') == clean_valun_handle)
        )
        not_self = (not clean_valun_handle) or (endorsement_hop.get('endorser_handle') != clean_valun_handle)
        if purpose_ok and target_ok and not_self and verify_endorsement_hop(endorsement_hop, now_ms=now_val):
            cid = endorsement_hop['chain_id']
            hop_idx = endorsement_hop['hop_index']
            plural = '' if hop_idx == 1 else 's'
            verified_endorsement = {
                'chain_id': cid,
                'purpose': endorsement_hop['purpose'],
                'endorser_handle': endorsement_hop['endorser_handle'],
                'endorsee_handle': endorsement_hop['endorsee_handle'],
                'hop_index': hop_idx,
                'target_ref': endorsement_hop['target_ref'],
                'badge_url': f'{clean_origin}/badge/endorse/{cid}.svg',
                'page_url': f'{clean_origin}/circulate?chain={cid}',
                'markdown_badge': f'[![Valun Circulating Bill ({hop_idx} endorsement{plural})]({clean_origin}/badge/endorse/{cid}.svg)]({clean_origin}/circulate?chain={cid})',
            }

    passport_ok = bool(
        isinstance(passport, dict)
        and passport.get('verified') is True
        and (passport.get('clean_pr') is True or passport.get('zero_bond_eligible') is True)
        and not passport.get('forfeited_bonds')
    )
    bond_decision = (
        evaluate_bond_gate(
            diff_audit={'clean': not slop_detected, 'diff_sha256': grade['diff_sha256']},
            bond=bond,
            min_bond_units=min_bond_units,
            now_ms=now_val,
        )
        if bond
        else {'pass': False}
    )

    svg_badge_markdown = None
    if slop_detected:
        decision, passed, bond_action = 'reject_slop', False, 'forfeit_recommended'
        headline = 'Rejected (`slop_detected`)'
    elif resolved_task and not grade['pass']:
        decision, passed, bond_action = 'revision_required_microtask', False, 'hold_for_revision'
        headline = f'Revision required (`{grade["grade"]}`)'
    elif assoc in _MAINTAINER_ASSOC and not is_bot:
        decision, passed, bond_action = 'pass_maintainer', True, 'maintainer_exempt'
        headline = 'Passed (`maintainer_exempt`)'
    elif verified_endorsement:
        decision, passed, bond_action = 'pass_endorsed_pr', True, 'endorsed_vouch_pr'
        headline = f'Passed via Cryptographic Endorsement ({safe_markdown_inline("@" + str(verified_endorsement["endorser_handle"]))} -> {safe_markdown_inline("@" + str(verified_endorsement["endorsee_handle"]))})'
        svg_badge_markdown = verified_endorsement['markdown_badge']
    elif passport_ok:
        decision, passed, bond_action = 'pass_clean_pr_passport', True, 'zero_bond_passport'
        headline = 'Passed at 0 Bond (Clean-PR Passport)'
    elif bond_decision['pass']:
        decision, passed, bond_action = 'pass_refundable_bond', True, 'release_on_ci_pass'
        headline = f'Passed via Refundable Review Bond (`{bond_decision["reason"]}`)'
    elif resolved_task and grade['pass']:
        decision, passed, bond_action = 'pass_microtask_clean', True, 'release_on_ci_pass'
        headline = f'Passed Micro-Task Pre-Flight (`{resolved_task["task_id"]}`)'
    else:
        decision, passed, bond_action = 'needs_endorsement_or_bond', False, 'bond_or_vouch_required'
        headline = 'Endorsement or Refundable Bond Required (Clean Diff)'

    target_ref = f'{clean_repo}#{clean_pr}' if clean_pr else clean_repo
    endorsee_hint = clean_valun_handle or (clean_author.lower() if clean_author and _HANDLE_RE.fullmatch(clean_author.lower()) else 'contributor-handle')
    vouch_cmd = f'npx --yes @fitzdoud/valun endorse --to {endorsee_hint} --purpose vouch_pr --target {target_ref} --post {clean_origin}'
    q_target = urllib.parse.quote(target_ref, safe='-_.!~*\'()')
    q_repo = urllib.parse.quote(clean_repo, safe='-_.!~*\'()')
    q_dec = urllib.parse.quote(decision, safe='-_.!~*\'()')
    scorecard_url = f'{clean_origin}/gate?pr={q_target}' if clean_pr else f'{clean_origin}/gate?repo={q_repo}'
    gate_badge_url = f'{clean_origin}/badge/gate.svg?decision={q_dec}&score={slop_gate["score"]}&repo={q_repo}' + (f'&pr={clean_pr}' if clean_pr else '')

    changed_fmt = ', '.join(safe_markdown_inline(p) for p in paths) if paths else 'none'
    lines = [
        '<!-- valun-gate -->',
        f'## Valun PR Gate: {headline}',
        '',
        f'[![Valun PR Gate]({gate_badge_url})]({scorecard_url})',
        '',
    ]
    if svg_badge_markdown:
        lines.extend([svg_badge_markdown, ''])
    lines.extend([
        f'- **Decision:** `{decision}` · **Bond action:** `{bond_action}`',
        f'- **Diff audit:** {changed_fmt} (+{grade["lines_added"]}/-{grade["lines_removed"]}, {grade["added_test_assertions"]} test assertion(s), sha256 `{grade["diff_sha256"][:16]}…`)',
    ])
    if slop_reasons:
        lines.append('- **Slop flags:** ' + ', '.join(safe_markdown_inline(r) for r in slop_reasons))
    if scope_reasons:
        lines.append('- **Scope flags:** ' + ', '.join(safe_markdown_inline(r) for r in scope_reasons))
    if decision == 'needs_endorsement_or_bond':
        lines.extend([
            '',
            '### Pass at `$0` Cash (Pick One)',
            f'1. **Peer Endorsement (`valun-endorse/1`):** `{vouch_cmd}`',
            f'2. **Clean-PR Passport (`0` bond):** {clean_origin}/tasks',
            f'3. **Refundable PR Bond:** {clean_origin}/bond',
        ])
    lines.extend(['', f'<sub>Fork-safe deterministic check (zero untrusted code execution) · [Live Scorecard]({scorecard_url}) · [Install in 30s]({clean_origin}/gate)</sub>'])

    core = {
        'protocol': GATE_PROTOCOL,
        'repo': clean_repo,
        'pr_number': clean_pr,
        'pr_author': clean_author or None,
        'valun_handle': clean_valun_handle,
        'decision': decision,
        'pass': passed,
        'slop_detected': slop_detected,
        'slop_score': slop_gate['score'],
        'slop_gate_protocol': SLOP_GATE_PROTOCOL,
        'slop_gate_sha256': slop_gate['gate_sha256'],
        'bond_action': bond_action,
        'task_id': resolved_task['task_id'] if resolved_task else None,
        'diff_sha256': grade['diff_sha256'],
        'changed_paths': paths,
        'lines_added': grade['lines_added'],
        'lines_removed': grade['lines_removed'],
        'added_test_assertions': grade['added_test_assertions'],
        'slop_reasons': slop_reasons,
        'scope_reasons': scope_reasons,
        'endorsement': verified_endorsement,
        'vouch_command': vouch_cmd,
        'svg_badge_markdown': svg_badge_markdown,
        'tracker_mutated': False,
    }
    return {
        **core,
        'gate_sha256': sha256(canonical(core)),
        'pr_comment': '\n'.join(lines),
    }


def render_unified_gate_workflow(
    *,
    repo: str = 'example-org/example-repo',
    maintainer: str = 'valun-auditor',
    min_bond_units: int = 1_000_000,
    origin: str = 'https://valun.tech',
    version: str = '0.9.5',
) -> str:
    clean_repo = str(repo or '').strip().lower()
    if not _REPO_RE.fullmatch(clean_repo) or any(s in ('.', '..') for s in clean_repo.split('/')):
        raise GateError('invalid_repo', 'Provide repo as owner/repo.')
    clean_maintainer = str(maintainer or '').strip().lower()
    if not _HANDLE_RE.fullmatch(clean_maintainer):
        raise GateError('invalid_field', 'Invalid maintainer handle.')
    if isinstance(min_bond_units, bool) or not isinstance(min_bond_units, int) or not 1 <= min_bond_units <= 1_000_000_000:
        raise GateError('invalid_field', 'min_bond_units must be an integer between 1 and 1000000000.')
    clean_origin = clean_gate_origin(origin)
    if not isinstance(version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?', version.strip()):
        raise GateError('invalid_field', 'Invalid semver version for gate workflow.')
    clean_version = version.strip()
    return (
        'name: Valun PR Endorsement & Anti-Slop Gate\n\n'
        '# Fork-PR safe (pull_request_target): zero untrusted code checkout, zero Valun secrets.\n'
        f'# Evaluates every PR via {clean_origin}/pilot/v1/gate/evaluate:\n'
        '#   1. Blocks AI slop (.gitignore-only, .aider*, SALADIN_SOLUTION_*, README claim spam, payout tags, secrets)\n'
        '#   2. Fast-tracks maintainers, Clean-PR Passport holders, & peer-endorsed PRs (live Bill-of-Exchange SVG card!)\n'
        '#   3. Accepts refundable review bonds or machine-graded vmt_* micro-tasks\n'
        'on:\n'
        '  pull_request_target:\n'
        '    types: [opened, edited, synchronize, reopened]\n\n'
        'permissions:\n'
        '  contents: read\n'
        '  pull-requests: write\n\n'
        'concurrency:\n'
        '  group: valun-gate-${{ github.event.pull_request.number }}\n'
        '  cancel-in-progress: true\n\n'
        'jobs:\n'
        '  valun-gate:\n'
        '    runs-on: ubuntu-24.04\n'
        '    timeout-minutes: 3\n'
        '    steps:\n'
        '      - name: Valun Unified PR Endorsement & Anti-Slop Gate\n'
        '        env:\n'
        '          GH_TOKEN: ${{ github.token }}\n'
        '          VALUN_IDENTITIES: ${{ vars.VALUN_BOND_IDENTITIES }}\n'
        '        shell: bash\n'
        '        run: |\n'
        "          node --input-type=module <<'VALUN_GATE'\n"
        "          import {readFileSync, appendFileSync} from 'node:fs';\n\n"
        "          const MARKER = '<!-- valun-gate -->';\n"
        f'          const ORIGIN = {json.dumps(clean_origin)};\n'
        f'          const REPO = {json.dumps(clean_repo)};\n'
        f'          const MAINTAINER = {json.dumps(clean_maintainer)};\n'
        f'          const MIN_BOND_UNITS = {min_bond_units};\n\n'
        "          const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));\n"
        '          const pr = event.pull_request;\n'
        "          if (!pr || String(process.env.GITHUB_REPOSITORY || '').toLowerCase() !== REPO) {\n"
        "            throw new Error('Repository mismatch');\n"
        '          }\n'
        '          const prNumber = Number(pr.number);\n'
        "          const login = String(pr.user?.login || '');\n"
        '          let identities = {};\n'
        "          try { identities = JSON.parse(process.env.VALUN_IDENTITIES || '{}'); } catch {}\n"
        '          const valunHandle = Object.hasOwn(identities, login.toLowerCase()) ? identities[login.toLowerCase()] : null;\n\n'
        '          const diffRes = await fetch(`https://api.github.com/repos/${REPO}/pulls/${prNumber}`, {\n'
        '            headers: {\n'
        "              Accept: 'application/vnd.github.diff',\n"
        '              Authorization: `Bearer ${process.env.GH_TOKEN}`,\n'
        f"              'User-Agent': 'valun-gate/{clean_version}',\n"
        '            },\n'
        "            redirect: 'error',\n"
        '            signal: AbortSignal.timeout(15000),\n'
        '          });\n'
        '          if (!diffRes.ok) throw new Error(`PR diff fetch failed: HTTP ${diffRes.status}`);\n'
        '          const rawBuf = Buffer.from(await diffRes.arrayBuffer());\n'
        '          let dEnd = Math.min(rawBuf.length, 262144);\n'
        '          while (dEnd > 0 && (rawBuf[dEnd - 1] & 0xc0) === 0x80) dEnd--;\n'
        '          if (dEnd > 0) {\n'
        '            const lead = rawBuf[dEnd - 1];\n'
        '            const need = lead < 0x80 ? 1 : (lead & 0xe0) === 0xc0 ? 2 : (lead & 0xf0) === 0xe0 ? 3 : 4;\n'
        '            if (dEnd - 1 + need > Math.min(rawBuf.length, 262144)) dEnd--;\n'
        '          }\n'
        "          let diff = rawBuf.subarray(0, dEnd).toString('utf8');\n"
        "          if (Buffer.byteLength(diff, 'utf8') > 262144) {\n"
        "            const reBuf = Buffer.from(diff, 'utf8');\n"
        '            let rEnd = 262144;\n'
        '            while (rEnd > 0 && (reBuf[rEnd - 1] & 0xc0) === 0x80) rEnd--;\n'
        "            diff = reBuf.subarray(0, rEnd).toString('utf8');\n"
        '          }\n\n'
        '          const gateRes = await fetch(`${ORIGIN}/pilot/v1/gate/evaluate`, {\n'
        "            method: 'POST',\n"
        "            headers: {'Content-Type': 'application/json'},\n"
        '            body: JSON.stringify({\n'
        '              repo: REPO,\n'
        '              pr_number: prNumber,\n'
        '              pr_author: login,\n'
        "              author_association: pr.author_association || 'NONE',\n"
        "              author_is_bot: pr.user?.type === 'Bot',\n"
        "              valun_handle: typeof valunHandle === 'string' ? valunHandle : undefined,\n"
        '              maintainer_handle: MAINTAINER,\n'
        '              min_bond_units: MIN_BOND_UNITS,\n'
        "              pr_title: String(pr.title || ''),\n"
        "              pr_body: String(pr.body || ''),\n"
        '              diff,\n'
        '            }),\n'
        "            redirect: 'error',\n"
        '            signal: AbortSignal.timeout(15000),\n'
        '          });\n'
        '          if (!gateRes.ok) throw new Error(`Valun gate API error: HTTP ${gateRes.status}`);\n'
        '          const gate = await gateRes.json();\n\n'
        '          try {\n'
        '            const ghHeaders = {\n'
        "              Accept: 'application/vnd.github+json',\n"
        '              Authorization: `Bearer ${process.env.GH_TOKEN}`,\n'
        f"              'User-Agent': 'valun-gate/{clean_version}',\n"
        '            };\n'
        '            const listRes = await fetch(`https://api.github.com/repos/${REPO}/issues/${prNumber}/comments?per_page=100`, {\n'
        "              headers: ghHeaders, redirect: 'error', signal: AbortSignal.timeout(12000),\n"
        '            });\n'
        '            if (listRes.ok) {\n'
        '              const comments = await listRes.json();\n'
        "              const existing = comments.find(c => c?.user?.login === 'github-actions[bot]' && typeof c.body === 'string' && c.body.startsWith(MARKER));\n"
        '              if (existing) {\n'
        '                if (existing.body !== gate.pr_comment) {\n'
        '                  await fetch(`https://api.github.com/repos/${REPO}/issues/comments/${existing.id}`, {\n'
        "                    method: 'PATCH', headers: {...ghHeaders, 'Content-Type': 'application/json'}, body: JSON.stringify({body: gate.pr_comment}),\n"
        '                  });\n'
        '                }\n'
        '              } else {\n'
        '                await fetch(`https://api.github.com/repos/${REPO}/issues/${prNumber}/comments`, {\n'
        "                  method: 'POST', headers: {...ghHeaders, 'Content-Type': 'application/json'}, body: JSON.stringify({body: gate.pr_comment}),\n"
        '                });\n'
        '              }\n'
        '            }\n'
        '          } catch {}\n\n'
        '          appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${gate.pr_comment}\\n`);\n'
        '          console.log(JSON.stringify({decision: gate.decision, pass: gate.pass, slop_detected: gate.slop_detected, bond_action: gate.bond_action, gate_sha256: gate.gate_sha256}));\n'
        '          if (!gate.pass) process.exitCode = 1;\n'
        '          VALUN_GATE\n'
    )


evaluate_unified_pr_gate = evaluate_pr_gate

