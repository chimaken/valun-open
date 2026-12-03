"""Offline sleeping-capacity discovery (`valun-coop/1`). Matches are proposals, never settlements."""
from ._engine_common import text, integer, hex_value, statement, signed, verified

COOP_PROTOCOL = 'valun-coop/1'
COOP_CAPABILITIES = (
    'claude-blind-audit', 'codex-blind-audit', 'diff-fuzz-50k',
    'cross-os-test', 'mcp-boundary-check', 'local-gpu-eval',
)
OFF_PEAK_WINDOWS = ('00-08', '08-16', '16-24', 'any')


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
    return statement('valun-coop/register/1', [
        text(b['network']), text(b['handle']), ','.join(_capabilities(b['offers'])),
        ','.join(_capabilities(b['wants'])), integer(b['credit_limit'], 'credit_limit', 1),
        b['off_peak_utc'], integer(b['sla_hours'], 'sla_hours', 1),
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


def verify_canary_result(b, **options):
    return (isinstance(b, dict) and b.get('expected_sha256') == b.get('actual_sha256')
            and verified(b, coop_canary_statement, key_field='verifier_pubkey', sig_field='signature', **options))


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
    rows = sorted([dict(handle=text(m['handle']), offers=_capabilities(m['offers']), wants=_capabilities(m['wants']))
                   for m in members], key=lambda m: m['handle'])
    if len({m['handle'] for m in rows}) != len(rows):
        raise ValueError('duplicate handle')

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
            legs=[dict(**{'from': m['handle']}, to=ring[(i + 1) % len(ring)]['handle'], capabilities=edge(m, ring[(i + 1) % len(ring)]))
                  for i, m in enumerate(ring)],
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
