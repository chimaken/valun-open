"""Offline signed PR review bonds (`valun-bond/1`). A signature is a promise, not escrow."""
import re
from ._engine_common import text, integer, hex_value, expiry, statement, signed, verified, sha256

BOND_PROTOCOL = 'valun-bond/1'
AGENT_HARNESSES = ('human', 'claude-code', 'codex', 'hermes', 'cursor', 'devin', 'openhands', 'custom')
FORFEIT_REASONS = ('scratch_artifact_committed', 'bot_solution_placeholder_committed', 'untested_spam_diff', 'duplicate_farm_pr', 'secret_leak_attempt')
RELEASE_OUTCOMES = ('merged', 'good_faith_closed')


def bond_create_statement(b):
    expiry(b['expires_at'])
    contributor = text(b['contributor_handle'], 'contributor_handle')
    maintainer = text(b['maintainer_handle'], 'maintainer_handle')
    if contributor == maintainer:
        raise ValueError('contributor_handle cannot equal maintainer_handle')
    backer = text(b.get('backer_handle') or 'self', 'backer_handle')
    if backer != 'self' and backer in (contributor, maintainer):
        raise ValueError('backer_handle cannot equal contributor_handle or maintainer_handle')
    harness = text(b.get('agent_harness') or 'human', 'agent_harness')
    if harness not in AGENT_HARNESSES:
        raise ValueError('invalid agent_harness')
    return statement(BOND_PROTOCOL, [
        text(b['network']), text(b['repo']).lower(), integer(b['pr_number'], 'pr_number', 1),
        hex_value(b['diff_sha256']), contributor, maintainer,
        integer(b['amount'], 'amount', 1), backer, harness, b['expires_at'],
    ])


def bond_vouch_statement(b):
    expiry(b['expires_at'])
    return statement('valun-bond/vouch/1', [
        text(b['network']), hex_value(b['bond_digest']), text(b['backer_handle']),
        integer(b['cap_amount'], 'cap_amount', 1), b['expires_at'],
    ])


def bond_release_statement(b):
    return statement('valun-bond/release/1', [text(b['network']), text(b['bond_id']), text(b['outcome'])])


def bond_forfeit_statement(b):
    return statement('valun-bond/forfeit/1', [text(b['network']), text(b['bond_id']), text(b['reason_code']), hex_value(b['audit_sha256'])])


def sign_pr_bond(b, secret):
    return signed(b, secret, bond_create_statement, key_field='contributor_pubkey', sig_field='contributor_signature')


def verify_pr_bond(b, **options):
    return verified(b, bond_create_statement, key_field='contributor_pubkey', sig_field='contributor_signature', **options)


def sign_bond_vouch(b, secret):
    return signed(b, secret, bond_vouch_statement, key_field='backer_pubkey', sig_field='backer_signature')


def verify_bond_vouch(b, **options):
    return verified(b, bond_vouch_statement, key_field='backer_pubkey', sig_field='backer_signature', **options)


def sign_bond_release(b, secret):
    return signed(b, secret, bond_release_statement, key_field='maintainer_pubkey', sig_field='maintainer_signature')


def sign_bond_forfeit(b, secret):
    return signed(b, secret, bond_forfeit_statement, key_field='maintainer_pubkey', sig_field='maintainer_signature')


def evaluate_bond_gate(options=None, *, passport=None, diff_audit=None, bond=None, min_bond_units=1, now_ms=None, trusted_backers=None):
    """passport.verified and diff_audit must be trusted verifier outputs, not PR-supplied claims."""
    if options is not None:
        passport = options.get('passport', passport)
        diff_audit = options.get('diffAudit', diff_audit)
        bond = options.get('bond', bond)
        min_bond_units = options.get('minBondUnits', min_bond_units)
        now_ms = options.get('nowMs', now_ms)
        trusted_backers = options.get('trustedBackers', trusted_backers)
    integer(min_bond_units, 'minBondUnits', 1)

    def answer(passed, reason, required):
        return dict(protocol='valun-bond-gate/1', **{'pass': passed}, reason=reason, required_bond_units=required)

    if not diff_audit or diff_audit.get('slop') is True or diff_audit.get('pass') is False or diff_audit.get('clean') is not True:
        return answer(False, 'diff_audit_required_or_slop', min_bond_units)
    if passport and passport.get('verified') is True and (passport.get('clean_pr') is True or passport.get('zero_bond_eligible') is True):
        return answer(True, 'clean_pr_passport', 0)
    raw_sha = diff_audit.get('diff_sha256') if isinstance(diff_audit, dict) else None
    audit_sha = raw_sha if isinstance(raw_sha, str) and re.fullmatch(r'[0-9a-f]{64}', raw_sha) else None
    bond_active = isinstance(bond, dict) and bond.get('state') in (None, 'active')
    if bond_active and audit_sha and bond.get('diff_sha256') == audit_sha and verify_pr_bond(bond, now_ms=now_ms):
        if bond['amount'] >= min_bond_units:
            return answer(True, 'refundable_bond', min_bond_units)
        v = bond.get('vouch')
        backer = bond.get('backer_handle') or 'self'
        distinct_backer = (
            backer != 'self'
            and backer != bond.get('contributor_handle')
            and backer != bond.get('maintainer_handle')
            and isinstance(v, dict)
            and v.get('backer_pubkey') != bond.get('contributor_pubkey')
            and (not bond.get('maintainer_pubkey') or v.get('backer_pubkey') != bond.get('maintainer_pubkey'))
        )
        backer_trusted = trusted_backers is None or backer in trusted_backers
        if (v and distinct_backer and backer_trusted and verify_bond_vouch(v, now_ms=now_ms)
                and v['network'] == bond['network'] and v['backer_handle'] == backer
                and v['bond_digest'] == sha256(bond_create_statement(bond))
                and v['cap_amount'] >= min_bond_units):
            return answer(True, 'backer_vouch', min_bond_units)
    return answer(False, 'bond_or_vouch_required', min_bond_units)


def render_bond_workflow_yaml(*, repo='example-org/example-repo', maintainer='valun-auditor', min_bond_units=1_000_000):
    text(repo, 'repo')
    text(maintainer, 'maintainer')
    integer(min_bond_units, 'minBondUnits', 1)
    clean_repo = repo.lower()
    if not re.fullmatch(r'[a-z0-9_.-]{1,39}/[a-z0-9_.-]{1,100}', clean_repo) or any(s in ('.', '..') for s in clean_repo.split('/')):
        raise ValueError('invalid repo')
    if not re.fullmatch(r'[a-z][a-z0-9_-]{2,23}', maintainer):
        raise ValueError('invalid maintainer')
    return '\n'.join([
        'name: Valun Bond Gate',
        '# Fork-safe pull_request_target gate: never checks out or executes untrusted PR code.',
        '# Set repository variable VALUN_BOND_IDENTITIES to {"github-login":"valun-handle"}.',
        'on:',
        '  pull_request_target:',
        '    types: [opened, edited, synchronize, reopened]',
        'permissions:',
        '  contents: read',
        '  pull-requests: read',
        'jobs:',
        '  bond:',
        '    runs-on: ubuntu-24.04',
        '    timeout-minutes: 3',
        '    steps:',
        '      - name: Check review bond or Clean-PR Passport',
        '        env:',
        '          GH_TOKEN: ${{ github.token }}',
        '          VALUN_IDENTITIES: ${{ vars.VALUN_BOND_IDENTITIES }}',
        '        shell: bash',
        '        run: |',
        "          node --input-type=module <<'VALUN_BOND_GATE'",
        "          import {readFileSync, appendFileSync} from 'node:fs';",
        "          import {createHash} from 'node:crypto';",
        "          const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));",
        "          const pr = event.pull_request;",
        f"          const repo = '{clean_repo}', maintainer = '{maintainer}', minimum = {min_bond_units};",
        "          if (!pr || process.env.GITHUB_REPOSITORY.toLowerCase() !== repo) throw new Error('Repository mismatch');",
        "          let verdict = 'Review Bond', accepted = false;",
        "          if (['OWNER', 'MEMBER', 'COLLABORATOR'].includes(pr.author_association) && pr.user.type !== 'Bot') {",
        "            verdict = 'Known Contributor'; accepted = true;",
        "          } else {",
        "            const identities = JSON.parse(process.env.VALUN_IDENTITIES || '{}');",
        "            const handle = Object.hasOwn(identities, pr.user.login.toLowerCase()) ? identities[pr.user.login.toLowerCase()] : null;",
        "            if (typeof handle === 'string' && /^[a-z][a-z0-9_-]{2,23}$/.test(handle)) {",
        "              const url = new URL('https://valun.tech/bond');",
        "              url.search = new URLSearchParams({format: 'json', repo, handle}).toString();",
        "              const r = await fetch(url, {redirect: 'error', signal: AbortSignal.timeout(15000)});",
        "              if (!r.ok) throw new Error('Bond service unavailable');",
        "              const data = await r.json();",
        "              const bonds = (data.bonds || []).filter(b => b.repo === repo && b.contributor_handle === handle && b.maintainer_handle === maintainer && b.identity_verified === true);",
        "              if (data.passport?.zero_bond_eligible === true && data.passport?.clean_prs >= 1 && data.passport?.forfeited_bonds === 0 && bonds.some(b => b.state === 'released' && b.outcome === 'merged')) {",
        "                verdict = 'Clean Passport'; accepted = true;",
        "              } else {",
        "                const diff = await fetch(`https://api.github.com/repos/${repo}/pulls/${pr.number}`, {headers: {Accept: 'application/vnd.github.diff', Authorization: `Bearer ${process.env.GH_TOKEN}`}, redirect: 'error', signal: AbortSignal.timeout(15000)});",
        "                if (!diff.ok) throw new Error('PR diff unavailable');",
        "                const digest = createHash('sha256').update(new Uint8Array(await diff.arrayBuffer())).digest('hex');",
        "                accepted = bonds.some(b => b.state === 'active' && b.pr_number === pr.number && b.diff_sha256 === digest && b.amount >= minimum && Date.parse(b.expires_at) > Date.now());",
        "                if (accepted) verdict = 'Bond Recorded';",
        "              }",
        "            }",
        "          }",
        "          appendFileSync(process.env.GITHUB_STEP_SUMMARY, (accepted ? verdict + ': passed.' : 'Review Bond required: see https://valun.tech/bond') + '\\n');",
        "          if (!accepted) process.exitCode = 1;",
        "          VALUN_BOND_GATE",
        '',
    ])
