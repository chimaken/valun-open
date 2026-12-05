"""Constitutional Endorsement & Circulation Engine (`valun-endorse/1`).

Offline secp256k1 Basis Schnorr Bill-of-Exchange endorsement chains with exact
byte parity against `js/src/endorse.js` and `valun-app/lib/pilot/endorse.mjs`.
"""
import datetime
import math
import re
import secrets
import time
from . import basis
from ._engine_common import text, integer, hex_value, expiry, statement, signed, verified, sha256

ENDORSE_PROTOCOL = 'valun-endorse/1'
PR_OUTCOME_PROTOCOL = 'valun-pr-outcome/1'
ENDORSE_PURPOSES = ('relay_bounty', 'vouch_pr', 'pay_peer', 'redeem_compute')
PR_OUTCOMES = ('merged', 'closed_unmerged', 'slop_rejected', 'post_merge_reverted')
ENDORSE_ID_RE = re.compile(r'^vend_[0-9a-f]{16}$')
_OUTCOME_FIELDS = frozenset({
    'protocol', 'network', 'chain_id', 'hop_index', 'target_ref', 'outcome',
    'attester_handle', 'attester_pubkey', 'evidence_sha256', 'attested_at', 'signature',
})
_MAX_OUTCOME_FUTURE_SKEW_MS = 300_000

_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}$')
_REF_RE = re.compile(r'^[A-Za-z0-9_./#:-]{2,120}$')
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}$')
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}$')
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$')
_ZERO_HASH = '0' * 64
_MAX_LIFETIME_MS = 90 * 86400_000


def _default_expiry():
    dt = datetime.datetime.fromtimestamp(time.time() + 30 * 86400, tz=datetime.timezone.utc)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{dt.microsecond // 1000:03d}Z'


def _round_velocity(gross: int, face: int) -> float:
    return ((gross * 100 + face // 2) // face) / 100 if face > 0 else 0.0


def _round_velocity_bps(gross: int, face: int) -> int:
    return (gross * 10000 + face // 2) // face if face > 0 else 0


def create_endorse_chain_id():
    return 'vend_' + secrets.token_hex(8)


def endorse_statement(hop):
    if not isinstance(hop, dict):
        raise ValueError('invalid hop')
    text(hop['network'], 'network')
    if not isinstance(hop.get('chain_id'), str) or not ENDORSE_ID_RE.fullmatch(hop['chain_id']):
        raise ValueError('invalid chain_id')
    integer(hop['hop_index'], 'hop_index', 1)
    if hop['hop_index'] > 32:
        raise ValueError('invalid hop_index')
    hex_value(hop['prev_hop_sha256'], 32)
    if hop['hop_index'] == 1 and hop['prev_hop_sha256'] != _ZERO_HASH:
        raise ValueError('hop 1 prev_hop_sha256 must be zeros')
    if hop['hop_index'] > 1 and hop['prev_hop_sha256'] == _ZERO_HASH:
        raise ValueError('hop >=2 requires prev_hop_sha256')
    if not isinstance(hop.get('origin_ref'), str) or not _REF_RE.fullmatch(hop['origin_ref']):
        raise ValueError('invalid origin_ref')
    if not isinstance(hop.get('endorser_handle'), str) or not _HANDLE_RE.fullmatch(hop['endorser_handle']):
        raise ValueError('invalid endorser_handle')
    if not isinstance(hop.get('endorser_pubkey'), str) or not _PUBKEY_RE.fullmatch(hop['endorser_pubkey']):
        raise ValueError('invalid endorser_pubkey')
    if (not isinstance(hop.get('endorsee_handle'), str) or not _HANDLE_RE.fullmatch(hop['endorsee_handle'])
            or hop['endorsee_handle'] == hop['endorser_handle']):
        raise ValueError('invalid endorsee_handle')
    integer(hop['amount_micro_credits'], 'amount_micro_credits', 1)
    if hop['amount_micro_credits'] > 1_000_000_000_000:
        raise ValueError('invalid amount_micro_credits')
    if hop.get('purpose') not in ENDORSE_PURPOSES:
        raise ValueError('invalid purpose')
    if not isinstance(hop.get('target_ref'), str) or not _REF_RE.fullmatch(hop['target_ref']):
        raise ValueError('invalid target_ref')
    if not isinstance(hop.get('expires_at'), str) or not _ISO_UTC_RE.fullmatch(hop['expires_at']):
        raise ValueError('invalid expires_at')
    expiry(hop['expires_at'])
    return statement(ENDORSE_PROTOCOL, [
        hop['network'],
        hop['chain_id'],
        hop['hop_index'],
        hop['prev_hop_sha256'],
        hop['origin_ref'],
        hop['endorser_handle'],
        hop['endorser_pubkey'].lower(),
        hop['endorsee_handle'],
        hop['amount_micro_credits'],
        hop['purpose'],
        hop['target_ref'],
        hop['expires_at'],
    ])


def sign_endorsement_hop(fields, secret_key):
    key = bytes.fromhex(hex_value(secret_key)) if isinstance(secret_key, str) else secret_key
    endorser_pubkey = basis.public_key(key).hex()
    hop = {
        'network': fields.get('network', 'valun-testnet-1'),
        'chain_id': fields.get('chain_id') or create_endorse_chain_id(),
        'hop_index': fields.get('hop_index', 1),
        'prev_hop_sha256': fields.get('prev_hop_sha256', _ZERO_HASH),
        'origin_ref': fields['origin_ref'],
        'endorser_handle': fields['endorser_handle'],
        'endorser_pubkey': endorser_pubkey,
        'endorsee_handle': fields['endorsee_handle'],
        'amount_micro_credits': fields.get('amount_micro_credits', 100_000),
        'purpose': fields.get('purpose', 'relay_bounty'),
        'target_ref': fields['target_ref'],
        'expires_at': fields.get('expires_at') or _default_expiry(),
    }
    return signed(hop, key, endorse_statement, key_field='endorser_pubkey', sig_field='signature')


def verify_endorsement_hop(hop, *, public_key=None, now_ms=None):
    if not isinstance(hop, dict):
        return False
    exp_raw = hop.get('expires_at')
    if not isinstance(exp_raw, str) or not _ISO_UTC_RE.fullmatch(exp_raw):
        return False
    try:
        exp_ms = expiry(exp_raw)
    except (ValueError, TypeError, OverflowError, OSError):
        return False
    now = int(time.time() * 1000) if now_ms is None else now_ms
    if exp_ms <= now or exp_ms > now + _MAX_LIFETIME_MS:
        return False
    return verified(hop, endorse_statement, public_key=public_key, now_ms=now,
                    key_field='endorser_pubkey', sig_field='signature')


def endorse_hop_digest(hop):
    stmt = endorse_statement(hop)
    sig = hop.get('signature')
    if not isinstance(sig, str) or not _SIG_RE.fullmatch(sig):
        raise ValueError('invalid signature')
    return sha256(f'{stmt}\n{sig.lower()}')


def verify_endorsement_chain(hops, *, now_ms=None):
    if not isinstance(hops, list) or not hops:
        return {'ok': False, 'reason': 'empty_chain', 'hop_count': 0, 'velocity_multiplier': 0, 'velocity_bps': 0, 'loop_closed': False}
    first = hops[0]
    if not isinstance(first, dict):
        return {'ok': False, 'reason': 'invalid_hop', 'hop_index': 1}
    parties = []
    handle_keys = {}
    signer_keys = set()
    prev_hash = _ZERO_HASH
    prev_amount = None
    prev_endorsee = None
    network = first.get('network')
    origin_ref = first.get('origin_ref')
    chain_id = first.get('chain_id')
    total_volume = 0

    for i, h in enumerate(hops):
        if not isinstance(h, dict):
            return {'ok': False, 'reason': 'invalid_hop', 'hop_index': i + 1}
        if h.get('network') != network:
            return {'ok': False, 'reason': 'network_mismatch', 'hop_index': i + 1}
        if h.get('chain_id') != chain_id:
            return {'ok': False, 'reason': 'chain_id_mismatch', 'hop_index': i + 1}
        if h.get('hop_index') != i + 1:
            return {'ok': False, 'reason': 'non_sequential_hop', 'hop_index': i + 1}
        if h.get('prev_hop_sha256') != prev_hash:
            return {'ok': False, 'reason': 'broken_prev_hash', 'hop_index': i + 1}
        if h.get('origin_ref') != origin_ref:
            return {'ok': False, 'reason': 'origin_mismatch', 'hop_index': i + 1}
        if prev_endorsee is not None and h.get('endorser_handle') != prev_endorsee:
            return {'ok': False, 'reason': 'wrong_holder', 'hop_index': i + 1}
        if prev_amount is not None and h.get('amount_micro_credits', 0) > prev_amount:
            return {'ok': False, 'reason': 'amount_inflation', 'hop_index': i + 1}
        if not verify_endorsement_hop(h, now_ms=now_ms):
            return {'ok': False, 'reason': 'invalid_signature_or_expired', 'hop_index': i + 1}
        eh, epk = h['endorser_handle'], h['endorser_pubkey']
        if eh in handle_keys and handle_keys[eh] != epk:
            return {'ok': False, 'reason': 'key_mismatch', 'hop_index': i + 1}
        handle_keys[eh] = epk
        signer_keys.add(epk)
        if i == 0:
            parties.append(eh)
        parties.append(h['endorsee_handle'])
        prev_hash = endorse_hop_digest(h)
        prev_amount = h['amount_micro_credits']
        prev_endorsee = h['endorsee_handle']
        total_volume += h['amount_micro_credits']

    face = first['amount_micro_credits']
    capped_total = min(total_volume, 9007199254740991)
    return {
        'ok': True,
        'protocol': ENDORSE_PROTOCOL,
        'chain_id': chain_id,
        'origin_ref': origin_ref,
        'hop_count': len(hops),
        'parties': parties,
        'current_holder': prev_endorsee,
        'face_micro_credits': face,
        'current_micro_credits': prev_amount,
        'total_endorsed_micro_credits': capped_total,
        'total_endorsed_micro_credits_str': str(total_volume),
        'velocity_multiplier': _round_velocity(total_volume, face),
        'velocity_bps': _round_velocity_bps(total_volume, face),
        'distinct_holders_velocity': len(signer_keys),
        'loop_closed': len(set(parties)) < len(parties),
        'chain_sha256': prev_hash,
    }


def _now_iso():
    dt = datetime.datetime.fromtimestamp(time.time(), tz=datetime.timezone.utc)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{dt.microsecond // 1000:03d}Z'


def pr_outcome_statement(o):
    if not isinstance(o, dict):
        raise ValueError('invalid pr outcome')
    if o.get('protocol') != PR_OUTCOME_PROTOCOL:
        raise ValueError('invalid protocol')
    text(o['network'], 'network')
    if not isinstance(o.get('chain_id'), str) or not ENDORSE_ID_RE.fullmatch(o['chain_id']):
        raise ValueError('invalid chain_id')
    integer(o['hop_index'], 'hop_index', 1)
    if o['hop_index'] > 32:
        raise ValueError('invalid hop_index')
    if not isinstance(o.get('target_ref'), str) or not _REF_RE.fullmatch(o['target_ref']):
        raise ValueError('invalid target_ref')
    if o.get('outcome') not in PR_OUTCOMES:
        raise ValueError('invalid outcome')
    if not isinstance(o.get('attester_handle'), str) or not _HANDLE_RE.fullmatch(o['attester_handle']):
        raise ValueError('invalid attester_handle')
    if not isinstance(o.get('attester_pubkey'), str) or not _PUBKEY_RE.fullmatch(o['attester_pubkey']):
        raise ValueError('invalid attester_pubkey')
    hex_value(o['evidence_sha256'], 32)
    if not isinstance(o.get('attested_at'), str) or not _ISO_UTC_RE.fullmatch(o['attested_at']):
        raise ValueError('invalid attested_at')
    expiry(o['attested_at'])
    return statement(PR_OUTCOME_PROTOCOL, [
        o['network'],
        o['chain_id'],
        o['hop_index'],
        o['target_ref'],
        o['outcome'],
        o['attester_handle'],
        o['attester_pubkey'].lower(),
        o['evidence_sha256'].lower(),
        o['attested_at'],
    ])


def sign_pr_outcome(fields, secret_key):
    key = bytes.fromhex(hex_value(secret_key)) if isinstance(secret_key, str) else secret_key
    attester_pubkey = basis.public_key(key).hex()
    o = {
        'protocol': PR_OUTCOME_PROTOCOL,
        'network': fields.get('network', 'valun-testnet-1'),
        'chain_id': fields['chain_id'],
        'hop_index': fields.get('hop_index', 1),
        'target_ref': fields['target_ref'],
        'outcome': fields['outcome'],
        'attester_handle': fields['attester_handle'],
        'attester_pubkey': attester_pubkey,
        'evidence_sha256': str(fields.get('evidence_sha256') or _ZERO_HASH).lower(),
        'attested_at': fields.get('attested_at') or _now_iso(),
    }
    return signed(o, key, pr_outcome_statement, key_field='attester_pubkey', sig_field='signature')


def verify_pr_outcome(o, *, public_key=None, now_ms=None):
    if not isinstance(o, dict):
        return False
    if set(o.keys()) != _OUTCOME_FIELDS:
        return False
    att_raw = o.get('attested_at')
    if not isinstance(att_raw, str) or not _ISO_UTC_RE.fullmatch(att_raw):
        return False
    try:
        att_ms = expiry(att_raw)
    except (ValueError, TypeError, OverflowError, OSError):
        return False
    now = int(time.time() * 1000) if now_ms is None else now_ms
    if att_ms > now + _MAX_OUTCOME_FUTURE_SKEW_MS or att_ms < now - _MAX_LIFETIME_MS:
        return False
    return verified(o, pr_outcome_statement, public_key=public_key, now_ms=0,
                    key_field='attester_pubkey', sig_field='signature')


def pr_outcome_digest(o):
    stmt = pr_outcome_statement(o)
    sig = o.get('signature')
    if not isinstance(sig, str) or not _SIG_RE.fullmatch(sig):
        raise ValueError('invalid signature')
    return sha256(f'{stmt}\n{sig.lower()}')


# Wave 73: the Acceptance House observatory (`valun houses`, MCP valun_houses_scorecard). Pure URL and formatting
# helpers; the network read lives in flagship_mcp.py. JavaScript twin: js/src/endorse.js.
HOUSES_DEFAULT_SERVER = 'https://gitbills.com'
SCORECARD_PROTOCOL = 'valun-underwriter-scorecard/1'
SCORECARD_GROUPS = ('independent', 'operator_and_team', 'unknown')
_SCORECARD_ROW_LIMIT = 50
_HOST_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
_HOUSES_ORIGIN_RE = re.compile(r'(?:https://(' + _HOST_LABEL + r'(?:\.' + _HOST_LABEL + r')*)'
                               r'|http://(localhost|127\.0\.0\.1|\[::1\]))(?::([1-9][0-9]{0,4}))?')
_IPV4_RE = re.compile(r'(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])')
_PRINTABLE_RE = re.compile(r'[\x21-\x7e]+')
_NOT_PRINTABLE_RE = re.compile(r'[^\x20-\x7e]')
_HOUSES_SERVER_ERROR = ('server must be a lowercase https:// origin (http:// only for localhost, 127.0.0.1 or [::1]) '
                        'without credentials, path, query or fragment')
_HOUSES_HANDLE_ERROR = 'handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter'


def houses_server_origin(server=HOUSES_DEFAULT_SERVER):
    """The scorecard server's origin, trailing slashes removed. https:// for any host (a dotted-quad IPv4 when the last
    label starts with a digit); http:// only for localhost, 127.0.0.1 and [::1]; nothing but scheme, host and port."""
    if not isinstance(server, str) or len(server) > 300 or not _PRINTABLE_RE.fullmatch(server):
        raise ValueError(_HOUSES_SERVER_ERROR)
    s = server.rstrip('/')
    m = _HOUSES_ORIGIN_RE.fullmatch(s)
    if not m:
        raise ValueError(_HOUSES_SERVER_ERROR)
    host = m.group(1)
    if host is not None:
        last = host[host.rfind('.') + 1:]
        if len(host) > 253 or (last[:1].isdigit() and not _IPV4_RE.fullmatch(host)):
            raise ValueError(_HOUSES_SERVER_ERROR)
    if m.group(3) is not None and int(m.group(3)) > 65535:
        raise ValueError(_HOUSES_SERVER_ERROR)
    return s


def _underwriter_handle(handle):
    if not isinstance(handle, str) or not _HANDLE_RE.fullmatch(handle):
        raise ValueError(_HOUSES_HANDLE_ERROR)
    return handle


def houses_scorecard_url(*, server=HOUSES_DEFAULT_SERVER, handle=None):
    """GET URL of the live scorecard: {origin}/pilot/v1/endorse/scorecard, with ?handle= for one underwriter."""
    origin = houses_server_origin(server)
    if handle is None:
        return f'{origin}/pilot/v1/endorse/scorecard'
    return f'{origin}/pilot/v1/endorse/scorecard?handle={_underwriter_handle(handle)}'


def underwriter_badge_markdown(handle, *, server=HOUSES_DEFAULT_SERVER):
    """Ready-to-paste README badge Markdown for one underwriter (Acceptance House)."""
    h = _underwriter_handle(handle)
    origin = houses_server_origin(server)
    return f'[![GitBills Underwriter]({origin}/badge/underwriter/{h}.svg)]({origin}/houses?handle={h})'


def _finite_number(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    try:
        return math.isfinite(float(v))
    except OverflowError:
        return False


def _js_number(v):
    from .protocol import _number   # ECMAScript Number#toString spelling, so both CLIs print the same digits
    return _number(v)


def _cell_text(v, limit):
    # Server text is shown as printable ASCII only (any other code point becomes '?'), so no escape sequence reaches a
    # terminal.
    return _NOT_PRINTABLE_RE.sub('?', v)[:limit] if isinstance(v, str) and v else '?'


def _number_text(v, missing):
    if v is None:
        return missing
    return _js_number(v) if _finite_number(v) else '?'


def format_scorecard_summary(scorecard):
    """The concise Acceptance House table `valun houses` prints for a valun-underwriter-scorecard/1 body: group, house,
    vouches, merge %, realized fault bps, circuit breaker, vouch capacity multiplier and #250 par (% of face)."""
    sc = scorecard if isinstance(scorecard, dict) else {}
    s = sc.get('summary') if isinstance(sc.get('summary'), dict) else {}
    fh = sc.get('filter_handle')
    filt = f' for @{_cell_text(fh, 24)}' if isinstance(fh, str) and fh else ''
    lines = [f"Acceptance Houses{filt}: {_number_text(s.get('underwriter_count'), '0')} underwriters, "
             f"{_number_text(s.get('total_vouches'), '0')} vouches, {_number_text(s.get('total_merged'), '0')}/"
             f"{_number_text(s.get('total_resolved'), '0')} merged, "
             f"{_number_text(s.get('total_verified_slop_defaults'), '0')} verified slop defaults, "
             f"{_number_text(s.get('suspended_underwriters'), '0')} suspended"]
    rows = []
    for group in SCORECARD_GROUPS:
        bucket = sc.get(group) if isinstance(sc.get(group), dict) else {}
        underwriters = bucket.get('underwriters') if isinstance(bucket.get('underwriters'), list) else []
        for u in underwriters:
            if not isinstance(u, dict):
                continue
            mr = u.get('merge_rate_pct')
            merge_pct = 'unrated' if mr is None else (f'{_js_number(mr)}%' if _finite_number(mr) else '?')
            cb = u.get('circuit_breaker_status')
            breaker = 'active' if cb is None else _cell_text(cb, 25)
            pp = u.get('par_pricing') if isinstance(u.get('par_pricing'), dict) else {}
            if _finite_number(pp.get('implied_pct_of_face')):
                pct = pp['implied_pct_of_face']
            elif _finite_number(pp.get('face_weighted_pct_of_face')):
                pct = pp['face_weighted_pct_of_face']
            else:
                pct = None
            status = 'priced' if pp.get('par_status') is None else _cell_text(pp['par_status'], 16)
            rows.append([
                group, '@' + _cell_text(u.get('underwriter_handle'), 24), _number_text(u.get('vouch_count'), '0'),
                merge_pct, _number_text(u.get('realized_default_bps'), '0'), breaker,
                _number_text(u.get('vouch_capacity_multiplier'), '1') + 'x',
                'unpriced' if pct is None else f'{_js_number(pct)}% of face ({status})',
            ])
    if not rows:
        lines.append('  (no underwriters yet)')
        return '\n'.join(lines)
    shown = rows[:_SCORECARD_ROW_LIMIT]
    table = [['GROUP', 'HOUSE', 'VOUCHES', 'MERGE%', 'FAULT_BPS', 'BREAKER', 'CAPACITY', 'PAR_250']] + shown
    right = (False, False, True, True, True, False, True, False)
    widths = [max(len(r[i]) for r in table) for i in range(len(table[0]))]
    for r in table:
        lines.append('  ' + '  '.join(c if i == len(r) - 1 else (c.rjust(widths[i]) if right[i] else c.ljust(widths[i]))
                                      for i, c in enumerate(r)))
    if len(rows) > len(shown):
        lines.append(f'  ... and {len(rows) - len(shown)} more (--json lists every house)')
    return '\n'.join(lines)
