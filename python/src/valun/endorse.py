"""Constitutional Endorsement & Circulation Engine (`valun-endorse/1`).

Offline secp256k1 Basis Schnorr Bill-of-Exchange endorsement chains with exact
byte parity against `js/src/endorse.js` and `valun-app/lib/pilot/endorse.mjs`.
"""
import datetime
import re
import secrets
import time
from ._engine_common import text, integer, hex_value, expiry, statement, signed, verified, sha256

ENDORSE_PROTOCOL = 'valun-endorse/1'
ENDORSE_PURPOSES = ('relay_bounty', 'vouch_pr', 'pay_peer', 'redeem_compute')
ENDORSE_ID_RE = re.compile(r'^vend_[0-9a-f]{16}$')

_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}$')
_REF_RE = re.compile(r'^[A-Za-z0-9_./#:-]{2,120}$')
_ZERO_HASH = '0' * 64


def _default_expiry():
    dt = datetime.datetime.fromtimestamp(time.time() + 30 * 86400, tz=datetime.timezone.utc)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{dt.microsecond // 1000:03d}Z'


def create_endorse_chain_id():
    return 'vend_' + secrets.token_hex(8)


def endorse_statement(hop):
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
    expiry(hop['expires_at'])
    return statement(ENDORSE_PROTOCOL, [
        hop['network'],
        hop['chain_id'],
        hop['hop_index'],
        hop['prev_hop_sha256'],
        hop['origin_ref'],
        hop['endorser_handle'],
        hop['endorsee_handle'],
        hop['amount_micro_credits'],
        hop['purpose'],
        hop['target_ref'],
        hop['expires_at'],
    ])


def sign_endorsement_hop(fields, secret_key):
    hop = {
        'network': fields.get('network', 'valun-testnet-1'),
        'chain_id': fields.get('chain_id') or create_endorse_chain_id(),
        'hop_index': fields.get('hop_index', 1),
        'prev_hop_sha256': fields.get('prev_hop_sha256', _ZERO_HASH),
        'origin_ref': fields['origin_ref'],
        'endorser_handle': fields['endorser_handle'],
        'endorsee_handle': fields['endorsee_handle'],
        'amount_micro_credits': fields.get('amount_micro_credits', 100_000),
        'purpose': fields.get('purpose', 'relay_bounty'),
        'target_ref': fields['target_ref'],
        'expires_at': fields.get('expires_at') or _default_expiry(),
    }
    return signed(hop, secret_key, endorse_statement, key_field='endorser_pubkey', sig_field='signature')


def verify_endorsement_hop(hop, *, public_key=None, now_ms=None):
    return verified(hop, endorse_statement, public_key=public_key, now_ms=now_ms,
                    key_field='endorser_pubkey', sig_field='signature')


def endorse_hop_digest(hop):
    return sha256(endorse_statement(hop))


def verify_endorsement_chain(hops, *, now_ms=None):
    if not isinstance(hops, list) or not hops:
        return {'ok': False, 'reason': 'empty_chain', 'hop_count': 0, 'velocity_multiplier': 0, 'loop_closed': False}
    parties = []
    prev_hash = _ZERO_HASH
    prev_amount = None
    prev_endorsee = None
    origin_ref = hops[0].get('origin_ref')
    chain_id = hops[0].get('chain_id')
    total_volume = 0

    for i, h in enumerate(hops):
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
        if i == 0:
            parties.append(h['endorser_handle'])
        parties.append(h['endorsee_handle'])
        prev_hash = endorse_hop_digest(h)
        prev_amount = h['amount_micro_credits']
        prev_endorsee = h['endorsee_handle']
        total_volume += h['amount_micro_credits']

    face = hops[0]['amount_micro_credits']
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
        'total_endorsed_micro_credits': total_volume,
        'velocity_multiplier': round(total_volume / face, 2),
        'loop_closed': len(set(parties)) < len(parties),
        'chain_sha256': prev_hash,
    }
