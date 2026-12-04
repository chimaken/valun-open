"""Offline sleeping-capacity discovery (`valun-coop/1`). Matches are proposals, never settlements."""
import re
from ._engine_common import text, integer, hex_value, statement, signed, verified

COOP_PROTOCOL = 'valun-coop/1'
COOP_CAPABILITIES = (
    'claude-blind-audit', 'codex-blind-audit', 'diff-fuzz-50k',
    'cross-os-test', 'mcp-boundary-check', 'local-gpu-eval',
)
OFF_PEAK_WINDOWS = ('00-08', '08-16', '16-24', 'any')
_MIN_CREDIT_LIMIT = 1_000_000
_MAX_CREDIT_LIMIT = 500_000_000
_MIN_SLA_HOURS = 1
_MAX_SLA_HOURS = 72
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}$')


def _capabilities(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 64:
        raise ValueError('invalid capabilities')
    for v in values:
        text(v)
        if v not in COOP_CAPABILITIES:
            raise ValueError('invalid capability: ' + v)
    return sorted(set(values))


def coop_register_statement(b):
    if b.get('off_peak_utc') not in OFF_PEAK_WINDOWS:
        raise ValueError('invalid off_peak_utc')
    handle = text(b['handle'], 'handle')
    if not _HANDLE_RE.fullmatch(handle):
        raise ValueError('invalid handle')
    credit_limit = integer(b['credit_limit'], 'credit_limit', _MIN_CREDIT_LIMIT)
    if credit_limit > _MAX_CREDIT_LIMIT:
        raise ValueError('invalid credit_limit')
    sla_hours = integer(b['sla_hours'], 'sla_hours', _MIN_SLA_HOURS)
    if sla_hours > _MAX_SLA_HOURS:
        raise ValueError('invalid sla_hours')
    return statement('valun-coop/register/1', [
        text(b['network']), handle, ','.join(_capabilities(b['offers'])),
        ','.join(_capabilities(b['wants'])), credit_limit,
        b['off_peak_utc'], sla_hours,
    ])


def sign_coop_registration(b, secret):
    return signed(b, secret, coop_register_statement)


def verify_coop_registration(b, **options):
    return verified(b, coop_register_statement, **options)


def coop_canary_statement(b):
    return statement('valun-canary/1', [
        text(b['network']), text(b['worker_handle']), text(b['challenge_id']),
        hex_value(b['expected_sha256']), hex_value(b['actual_sha256']), text(b['checked_at']),
    ])


def canary_passed(b):
    return isinstance(b, dict) and isinstance(b.get('expected_sha256'), str) and b.get('expected_sha256') == b.get('actual_sha256')


def verify_canary_result(b, **options):
    return isinstance(b, dict) and verified(b, coop_canary_statement, key_field='verifier_pubkey', sig_field='signature', **options)


def match_coop_cycles(members, options=None, *, offer=None, want=None, handle=None):
    if options is not None:
        offer, want, handle = options.get('offer', offer), options.get('want', want), options.get('handle', handle)
    if not isinstance(members, list) or len(members) > 100:
        raise ValueError('members must contain at most 100 entries')
    if offer is not None and offer not in COOP_CAPABILITIES:
        raise ValueError('invalid offer')
    if want is not None and want not in COOP_CAPABILITIES:
        raise ValueError('invalid want')
    if handle is not None:
        text(handle, 'handle')
    all_rows = []
    for m in members:
        if not isinstance(m, dict):
            raise ValueError('invalid member')
        is_quarantined = m.get('quarantined') is True or m.get('status') == 'quarantined'
        is_active = (not is_quarantined) and (m.get('active') is not False) and (m.get('status') in (None, '', 'active'))
        all_rows.append(dict(handle=text(m['handle']), offers=_capabilities(m['offers']), wants=_capabilities(m['wants']), active=is_active))
    all_rows.sort(key=lambda m: m['handle'])
    if len({m['handle'] for m in all_rows}) != len(all_rows):
        raise ValueError('duplicate handle')
    rows = [m for m in all_rows if m['active']]

    def edge(a, b):
        return [v for v in a['offers'] if v in b['wants']]

    cycles = []

    def add(ring):
        if handle is not None and not any(m['handle'] == handle for m in ring):
            return
        focus = ring if handle is None else [m for m in ring if m['handle'] == handle]
        if offer is not None and not any(offer in edge(m, ring[(ring.index(m) + 1) % len(ring)]) for m in focus):
            return
        if want is not None and not any(want in edge(ring[(ring.index(m) - 1) % len(ring)], m) for m in focus):
            return
        cycles.append(dict(
            type='two_way' if len(ring) == 2 else 'three_way',
            handles=[m['handle'] for m in ring],
            legs=[
                dict(**{'from': m['handle']}, to=ring[(i + 1) % len(ring)]['handle'],
                     capabilities=edge(m, ring[(i + 1) % len(ring)]),
                     supplies=edge(m, ring[(i + 1) % len(ring)]))
                for i, m in enumerate(ring)
            ],
        ))

    for i, a in enumerate(rows):
        for b in rows[i + 1:]:
            if edge(a, b) and edge(b, a):
                add([a, b])
    for i, a in enumerate(rows):
        for b in rows[i + 1:]:
            for c in rows[i + 1:]:
                if b != c and edge(a, b) and edge(b, c) and edge(c, a):
                    add([a, b, c])
    return dict(protocol='valun-coop-match/1', cycles=cycles)
