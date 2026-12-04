"""Zcash shielded net-residual settlement (ZIP-321 + 512-byte Orchard memo + Phase Z3 signed chain-witness verifier). Standard library only."""
import base64
import hashlib
import re
import time
import urllib.parse
from . import basis
from ._engine_common import canonical, sha256

ZCASH_PROTOCOL = 'valun-zcash-settlement/1'
ZCASH_VERIFY_PROTOCOL = 'valun-zcash-verify/2'
ZCASH_VERIFY_PROTOCOL_V3 = 'valun-zcash-verify/3'
CHAIN_WITNESS_PROTOCOL = 'valun-zcash-chain-witness/1'
ZCASH_MEMO_PROTOCOL = 'valun-zcash-memo/1'
ZCASH_RAIL_MAINNET = 'zcash-shielded'
ZCASH_RAIL_TESTNET = 'zcash-testnet'
ZCASH_MEMO_MAX_BYTES = 512
ZATOSHI_PER_ZEC = 100_000_000
MAX_ZATOSHI = 2_100_000_000_000_000
ZCASH_KINDS = (
    'tab_settlement',
    'bounty_redemption',
    'counter_redemption',
    'bond_settlement',
    'loop_residual',
)

_BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_HASH_RE = re.compile(r'^[0-9a-f]{64}$')
_REF_RE = re.compile(r'^[a-z0-9][a-z0-9_.:-]{2,63}$', re.I)
_NETWORK_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}$')
_TRANSPARENT_RE = re.compile(r'^(?:t1|t3|tm|t2)[1-9A-HJ-NP-Za-km-z]{25,40}$')
_ZEC_RE = re.compile(r'^(?:0|[1-9][0-9]{0,7})(?:\.[0-9]{1,8})?$')
_B64U_RE = re.compile(r'^[A-Za-z0-9_-]+$')


class ZcashError(ValueError):
    """Typed Zcash validation / protocol error matching JS err.code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _polymod(values):
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= _GEN[i]
    return chk & 0xFFFFFFFF


def _hrp_expand(hrp: str):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def encode_bech32_address(hrp: str, data5, encoding: str = 'bech32m') -> str:
    constant = _BECH32_CONST if encoding == 'bech32' else _BECH32M_CONST
    values = _hrp_expand(hrp) + list(data5) + [0, 0, 0, 0, 0, 0]
    mod = _polymod(values) ^ constant
    checksum = [(mod >> (5 * (5 - i))) & 31 for i in range(6)]
    return f'{hrp}1' + ''.join(_BECH32_CHARSET[d] for d in (list(data5) + checksum))


def decode_bech32_address(addr: str):
    if not isinstance(addr, str) or len(addr) < 14 or len(addr) > 512:
        return None
    if addr != addr.lower() and addr != addr.upper():
        return None
    lower = addr.lower()
    pos = lower.rfind('1')
    if pos < 1 or pos + 7 > len(lower):
        return None
    hrp, data_part = lower[:pos], lower[pos + 1:]
    data = []
    for ch in data_part:
        idx = _BECH32_CHARSET.find(ch)
        if idx < 0:
            return None
        data.append(idx)
    check = _polymod(_hrp_expand(hrp) + data)
    encoding = 'bech32m' if check == _BECH32M_CONST else ('bech32' if check == _BECH32_CONST else None)
    if encoding is None:
        return None
    return {'hrp': hrp, 'encoding': encoding, 'data5': data[:-6]}


ILLUSTRATIVE_TESTNET_UIVK = encode_bech32_address('uivktest', [0] * 80, 'bech32m')

_VIEWING_KEY_SPECS = {
    'uview': ('unified', 'ufvk', 'mainnet', 'bech32m', 77, 600),
    'uviewtest': ('unified', 'ufvk', 'testnet', 'bech32m', 77, 600),
    'uivk': ('unified', 'uivk', 'mainnet', 'bech32m', 77, 600),
    'uivktest': ('unified', 'uivk', 'testnet', 'bech32m', 77, 600),
    'zxviews': ('sapling', 'sapling_fvk', 'mainnet', 'bech32', 50, 400),
    'zxviewtestsapling': ('sapling', 'sapling_fvk', 'testnet', 'bech32', 50, 400),
    'zivks': ('sapling', 'sapling_ivk', 'mainnet', 'bech32', 50, 200),
    'zivktestsapling': ('sapling', 'sapling_ivk', 'testnet', 'bech32', 50, 200),
}
_TRANSPARENT_KEY_RE = re.compile(r'^(?:t1|t3|tm|t2|xpub|ypub|zpub|tpub)[1-9A-HJ-NP-Za-km-z]{20,130}$')
_SPENDING_KEY_RE = re.compile(
    r'^(?:secret-extended-key-(?:main|test|regtest)1[qpzry9x8gf2tvdw0s3jn54khce6mua7l0-9]*|'
    r'usk(?:test|regtest)?1[qpzry9x8gf2tvdw0s3jn54khce6mua7l0-9]*|'
    r'zxpriv[a-z0-9]*|zpriv[a-z0-9]*|'
    r'(?:xprv|tprv|yprv|zprv)[1-9A-HJ-NP-Za-km-z]{20,130}|'
    r'[5KLc][1-9A-HJ-NP-Za-km-z]{50,51})$',
    re.I,
)
_MNEMONIC_WORD_RE = re.compile(r'^[a-z]{3,12}$')
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}$')
_SIG_RE = re.compile(r'^[0-9a-f]{130}$')
_SOURCE_RE = re.compile(r'^[a-z0-9][a-z0-9_.:/-]{1,79}$', re.I)
_FINALITY_STATES = frozenset({'unconfirmed', 'provisional', 'finalized', 'reorged_out'})
_MAX_WITNESS_TTL_SECONDS = 7 * 86_400
_ZPD_RE = re.compile(r'^zpd:[A-Za-z0-9+/_=-]{32,4096}$')

CHAIN_WITNESS_UNSIGNED_FIELDS = (
    'protocol', 'rail', 'valun_network', 'txid', 'address', 'receiver_fp_sha256',
    'pool', 'action_idx', 'note_cmx', 'observed_zatoshi', 'observed_memo_sha256',
    'decrypted_memo_base64url', 'ref_id', 'kind', 'commitment_sha256',
    'confirmations', 'min_confirmations', 'block_height', 'block_hash',
    'observed_at', 'expires_at', 'witness_source', 'source', 'verified_by_node',
    'finality_state', 'witness_pubkey',
)
CHAIN_WITNESS_ALL_FIELDS = (*CHAIN_WITNESS_UNSIGNED_FIELDS, 'witness_sig', 'envelope_sha256')


def _looks_like_mnemonic(text: str) -> bool:
    words = text.strip().split()
    return len(words) in (12, 15, 18, 21, 24) and all(_MNEMONIC_WORD_RE.fullmatch(w) for w in words)


def validate_zcash_viewing_key(key: str, *, allow_testnet: bool = True, allow_ufvk: bool = True) -> dict:
    if not isinstance(key, str):
        raise ZcashError('invalid_viewing_key', 'Zcash viewing key must be a string.')
    trimmed = key.strip()
    if _looks_like_mnemonic(trimmed) or _SPENDING_KEY_RE.match(trimmed):
        raise ZcashError('spending_key_refused', 'Spending keys and seed phrases are refused by ADR-005; supply an Incoming Viewing Key (uivk1.../zivks1...).')
    if not trimmed or trimmed != key or re.search(r'[\s\x00-\x1f\x7f]', trimmed):
        raise ZcashError('invalid_viewing_key', 'Zcash viewing key cannot contain whitespace or control characters.')
    if _TRANSPARENT_KEY_RE.match(trimmed):
        raise ZcashError('transparent_key_refused', 'Transparent or extended public keys are refused; supply a shielded Unified (uivk1.../uview1...) or Sapling viewing key.')
    decoded = decode_bech32_address(trimmed)
    if not decoded:
        raise ZcashError('invalid_viewing_key', 'Invalid Bech32/Bech32m checksum on Zcash viewing key.')
    spec = _VIEWING_KEY_SPECS.get(decoded['hrp'])
    if not spec or decoded['encoding'] != spec[3]:
        raise ZcashError('invalid_viewing_key', 'Unsupported Zcash viewing key prefix or Bech32 variant.')
    pool, key_kind, network_kind, encoding, min_len, max_len = spec
    if key_kind in ('ufvk', 'sapling_fvk') and not allow_ufvk:
        raise ZcashError('ufvk_refused_use_uivk', 'Full Viewing Keys expose outgoing payments and spend timing; supply an Incoming Viewing Key (uivk1.../zivks1...) or set allow_ufvk explicitly.')
    if network_kind == 'testnet' and not allow_testnet:
        raise ZcashError('testnet_key_refused', 'Testnet viewing key refused in mainnet-only mode.')
    if len(decoded['data5']) < min_len or len(decoded['data5']) > max_len:
        raise ZcashError('invalid_viewing_key', 'Zcash viewing key payload length out of ZIP-316/ZIP-32 bounds.')
    return {
        'pool': pool,
        'key_kind': key_kind,
        'network_kind': network_kind,
        'hrp': decoded['hrp'],
        'encoding': encoding,
        'key_sha256': sha256(trimmed.lower()),
    }


def _exact_int(value, lo, hi, code='invalid_amount', message='Invalid integer.'):
    if isinstance(value, bool) or not isinstance(value, int) or value < lo or value > hi:
        raise ZcashError(code, message)
    return value


def _convertbits(data, frombits: int, tobits: int, pad: bool = False):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return bytes(ret)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _f4_h(round_idx: int, right: bytes, left_len: int) -> bytes:
    return hashlib.blake2b(
        right,
        digest_size=left_len,
        person=b'UA_F4Jumble_H' + bytes([round_idx, 0, 0]),
    ).digest()


def _f4_g(round_idx: int, left: bytes, right_len: int) -> bytes:
    out = bytearray()
    blocks = (right_len + 63) // 64
    for j in range(blocks):
        out.extend(
            hashlib.blake2b(
                left,
                digest_size=64,
                person=b'UA_F4Jumble_G' + bytes([round_idx]) + j.to_bytes(2, 'little'),
            ).digest()
        )
    return bytes(out[:right_len])


def _f4jumble_fwd(plain_bytes: bytes):
    if not (48 <= len(plain_bytes) <= 4_194_368):
        return None
    left_len = min(64, len(plain_bytes) // 2)
    right_len = len(plain_bytes) - left_len
    left, right = plain_bytes[:left_len], plain_bytes[left_len:]
    right = _xor_bytes(right, _f4_g(0, left, right_len))
    left = _xor_bytes(left, _f4_h(0, right, left_len))
    right = _xor_bytes(right, _f4_g(1, left, right_len))
    left = _xor_bytes(left, _f4_h(1, right, left_len))
    return left + right


def _write_compact_size(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b'\xfd' + n.to_bytes(2, 'little')
    return b'\xfe' + n.to_bytes(4, 'little')


def encode_zip316_unified_address(hrp: str, receivers=None) -> str:
    if receivers is None:
        receivers = [(0x03, b'\x00' * 43)]
    hrp_bytes = hrp.encode('ascii')
    if not (1 <= len(hrp_bytes) <= 16):
        raise ZcashError('invalid_zcash_address', 'Invalid ZIP-316 HRP length.')
    parts = bytearray()
    for tc, raw in receivers:
        raw_b = bytes(raw)
        parts.extend(_write_compact_size(tc))
        parts.extend(_write_compact_size(len(raw_b)))
        parts.extend(raw_b)
    trailer = hrp_bytes + b'\x00' * (16 - len(hrp_bytes))
    jumbled = _f4jumble_fwd(bytes(parts) + trailer)
    if jumbled is None:
        raise ZcashError('invalid_zcash_address', 'ZIP-316 Unified Address payload out of bounds.')
    data5 = _convertbits(jumbled, 8, 5, pad=True)
    return encode_bech32_address(hrp, list(data5), 'bech32m')


ILLUSTRATIVE_TESTNET_UA = encode_zip316_unified_address('utest', [(0x03, b'\x00' * 43)])


def _f4jumble_inv(jumbled: bytes):
    if not (48 <= len(jumbled) <= 4_194_368):
        return None
    left_len = min(64, len(jumbled) // 2)
    right_len = len(jumbled) - left_len
    left, right = jumbled[:left_len], jumbled[left_len:]
    left = _xor_bytes(left, _f4_h(1, right, left_len))
    right = _xor_bytes(right, _f4_g(1, left, right_len))
    left = _xor_bytes(left, _f4_h(0, right, left_len))
    right = _xor_bytes(right, _f4_g(0, left, right_len))
    return left + right


def _read_compact_size(buf: bytes, offset: int):
    if offset >= len(buf):
        return None
    first = buf[offset]
    if first < 253:
        return first, offset + 1
    if first == 253:
        if offset + 3 > len(buf):
            return None
        val = int.from_bytes(buf[offset + 1:offset + 3], 'little')
        return (val, offset + 3) if val >= 253 else None
    if first == 254:
        if offset + 5 > len(buf):
            return None
        val = int.from_bytes(buf[offset + 1:offset + 5], 'little')
        return (val, offset + 5) if val > 0xFFFF else None
    return None


def _try_parse_zip316_receivers(hrp: str, data5):
    raw = _convertbits(data5, 5, 8, pad=False)
    if raw is None or len(raw) < 48:
        return None
    unjumbled = _f4jumble_inv(raw)
    if unjumbled is None:
        return None
    expected_trailer = hrp.encode('ascii') + b'\x00' * (16 - len(hrp))
    if unjumbled[-16:] != expected_trailer:
        return None
    body = unjumbled[:-16]
    offset = 0
    prev_tc = -1
    receivers = []
    while offset < len(body):
        tc_res = _read_compact_size(body, offset)
        if tc_res is None:
            return None
        tc, offset = tc_res
        ln_res = _read_compact_size(body, offset)
        if ln_res is None:
            return None
        ln, offset = ln_res
        if offset + ln > len(body) or tc <= prev_tc:
            return None
        prev_tc = tc
        receivers.append((tc, body[offset:offset + ln]))
        offset += ln
    return receivers if receivers else None


def validate_zcash_shielded_address(address: str, *, allow_testnet: bool = True) -> dict:
    if not isinstance(address, str):
        raise ZcashError('invalid_zcash_address', 'Zcash shielded address must be a string.')
    trimmed = address.strip()
    if not trimmed or trimmed != address or re.search(r'[\s\x00-\x1f\x7f]', trimmed):
        raise ZcashError('invalid_zcash_address', 'Zcash address cannot contain whitespace or control characters.')
    if _TRANSPARENT_RE.match(trimmed):
        raise ZcashError(
            'transparent_address_refused',
            'The zcash-shielded rail requires a shielded Unified (u1...) or Sapling (zs1...) address; transparent addresses expose the payment graph.',
        )
    decoded = decode_bech32_address(trimmed)
    if not decoded:
        raise ZcashError('invalid_zcash_address', 'Invalid Bech32/Bech32m Zcash shielded address checksum.')
    hrp, encoding, data5 = decoded['hrp'], decoded['encoding'], decoded['data5']
    if hrp in ('u', 'utest') and encoding == 'bech32m':
        if hrp == 'utest' and not allow_testnet:
            raise ZcashError('testnet_address_refused', 'Testnet Zcash address refused in mainnet-only mode.')
        if len(data5) < 77 or len(data5) > 420:
            raise ZcashError('invalid_zcash_address', 'Unified Address payload length out of ZIP-316 bounds.')
        receivers = _try_parse_zip316_receivers(hrp, data5)
        if receivers is None:
            raise ZcashError('invalid_zcash_address', 'Malformed ZIP-316 Unified Address F4Jumble or TLV structure.')
        for tc, raw_rcvr in receivers:
            if tc in (0x00, 0x01):
                raise ZcashError(
                    'ua_contains_transparent_receiver',
                    'Unified Addresses containing transparent P2PKH/P2SH receivers (TLV 0x00/0x01) are refused per ADR-032.',
                )
            if tc in (0x02, 0x03) and len(raw_rcvr) != 43:
                raise ZcashError('invalid_zcash_address', 'Shielded receiver inside Unified Address must be 43 bytes.')
        if not any(tc in (0x02, 0x03) for tc, _ in receivers):
            raise ZcashError('invalid_zcash_address', 'Unified Address contains no Orchard or Sapling shielded receiver.')
        return {
            'address': trimmed.lower(),
            'pool': 'unified',
            'network_kind': 'mainnet' if hrp == 'u' else 'testnet',
            'hrp': hrp,
            'encoding': encoding,
        }
    if hrp in ('zs', 'ztestsapling') and encoding == 'bech32':
        if hrp == 'ztestsapling' and not allow_testnet:
            raise ZcashError('testnet_address_refused', 'Testnet Zcash address refused in mainnet-only mode.')
        if len(data5) != 69:
            raise ZcashError('invalid_zcash_address', 'Sapling shielded address must decode to 43 bytes.')
        return {
            'address': trimmed.lower(),
            'pool': 'sapling',
            'network_kind': 'mainnet' if hrp == 'zs' else 'testnet',
            'hrp': hrp,
            'encoding': encoding,
        }
    raise ZcashError('invalid_zcash_address', 'Unsupported Zcash address prefix or Bech32 variant.')


def evaluate_rpc_view_transaction_fixture(*, rail: str = ZCASH_RAIL_TESTNET, fixture=None, observe=None) -> dict:
    if not isinstance(fixture, dict) or not isinstance(observe, dict):
        raise ZcashError('invalid_fixture', 'Fixture and observe inputs must be dicts.')
    allow_testnet = rail == ZCASH_RAIL_TESTNET
    if observe.get('address') is not None:
        validate_zcash_shielded_address(observe['address'], allow_testnet=allow_testnet)
    raw_tx = fixture.get('rawtransaction')
    if not isinstance(raw_tx, dict):
        raise ZcashError('invalid_fixture', 'Fixture is missing rawtransaction.')
    vout = raw_tx.get('vout')
    if isinstance(vout, list) and len(vout) > 0:
        raise ZcashError(
            'transparent_output_refused',
            'Transactions with transparent vout outputs are refused on the zcash-shielded rail per ADR-032.',
        )
    view_tx = fixture.get('viewtransaction')
    if not isinstance(view_tx, dict) or not isinstance(view_tx.get('outputs'), list):
        raise ZcashError('invalid_fixture', 'Fixture is missing viewtransaction.outputs.')
    incoming = [o for o in view_tx['outputs'] if isinstance(o, dict) and o.get('outgoing') is False and o.get('pool') in ('orchard', 'sapling')]
    if not incoming:
        raise ZcashError('no_shielded_output', 'No incoming shielded Orchard or Sapling output observed.')
    return {
        'ok': True,
        'rail': rail,
        'txid': raw_tx.get('txid') or observe.get('txid'),
        'transparent_vout_count': 0,
        'incoming_shielded_outputs': len(incoming),
    }


def format_zatoshi_to_zec(zatoshi: int) -> str:
    z = _exact_int(zatoshi, 1, MAX_ZATOSHI, 'invalid_amount', 'amount_zatoshi must be an exact integer between 1 and 2100000000000000.')
    whole, frac = divmod(z, ZATOSHI_PER_ZEC)
    if frac == 0:
        return str(whole)
    return f'{whole}.{frac:08d}'.rstrip('0')


def parse_zec_to_zatoshi(zec_str: str) -> int:
    if not isinstance(zec_str, str) or not _ZEC_RE.match(zec_str):
        raise ZcashError('invalid_amount', 'ZIP-321 ZEC amount must be an unsigned decimal with at most 8 fractional digits.')
    parts = zec_str.split('.', 1)
    w = int(parts[0])
    f = int(parts[1].ljust(8, '0')) if len(parts) == 2 else 0
    return _exact_int(w * ZATOSHI_PER_ZEC + f, 1, MAX_ZATOSHI, 'invalid_amount', 'ZIP-321 ZEC amount out of range.')


def _to_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def _from_b64url(text: str) -> bytes:
    if not isinstance(text, str) or not text or not _B64U_RE.match(text) or len(text) > 700 or len(text) % 4 == 1:
        raise ZcashError('invalid_memo', 'ZIP-321 memo must be unpadded base64url text.')
    padded = text + '=' * ((4 - (len(text) % 4)) % 4)
    raw = base64.urlsafe_b64decode(padded.encode('ascii'))
    if _to_b64url(raw) != text:
        raise ZcashError('invalid_memo', 'Non-canonical base64url memo encoding.')
    return raw


def encode_valun_zcash_memo(
    *,
    ref_id: str,
    amount_zatoshi: int,
    commitment_sha256: str,
    network: str = 'valun-testnet-1',
    kind: str = 'tab_settlement',
) -> dict:
    if not isinstance(network, str) or not _NETWORK_RE.match(network):
        raise ZcashError('invalid_field', 'Invalid Valun network identifier.')
    if kind not in ZCASH_KINDS:
        raise ZcashError('invalid_field', f'kind must be one of: {", ".join(ZCASH_KINDS)}.')
    if not isinstance(ref_id, str) or not _REF_RE.match(ref_id):
        raise ZcashError('invalid_field', 'Invalid ref_id.')
    format_zatoshi_to_zec(amount_zatoshi)
    if not isinstance(commitment_sha256, str) or not _HASH_RE.match(commitment_sha256):
        raise ZcashError('invalid_field', 'commitment_sha256 must be 64 lowercase hex characters.')
    text = '\n'.join([ZCASH_MEMO_PROTOCOL, network, kind, ref_id, str(amount_zatoshi), commitment_sha256])
    raw = text.encode('utf-8')
    if len(raw) > ZCASH_MEMO_MAX_BYTES:
        raise ZcashError('memo_too_large', f'Encrypted Zcash memo exceeds {ZCASH_MEMO_MAX_BYTES} bytes.')
    return {
        'protocol': ZCASH_MEMO_PROTOCOL,
        'text': text,
        'byte_length': len(raw),
        'max_bytes': ZCASH_MEMO_MAX_BYTES,
        'memo_base64url': _to_b64url(raw),
        'memo_sha256': sha256(text),
    }


def decode_valun_zcash_memo(memo_base64url: str) -> dict:
    raw = _from_b64url(memo_base64url)
    if len(raw) > ZCASH_MEMO_MAX_BYTES:
        raise ZcashError('memo_too_large', f'Encrypted Zcash memo exceeds {ZCASH_MEMO_MAX_BYTES} bytes.')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ZcashError('invalid_memo', 'Memo is not valid UTF-8.') from exc
    parts = text.split('\n')
    if len(parts) != 6 or parts[0] != ZCASH_MEMO_PROTOCOL:
        raise ZcashError('invalid_memo', 'Memo does not match valun-zcash-memo/1.')
    _, network, kind, ref_id, amount_str, commitment_sha256 = parts
    if not re.match(r'^[1-9][0-9]{0,15}$', amount_str):
        raise ZcashError('invalid_memo', 'Invalid memo amount_zatoshi.')
    amount_zatoshi = int(amount_str)
    reencoded = encode_valun_zcash_memo(
        network=network,
        kind=kind,
        ref_id=ref_id,
        amount_zatoshi=amount_zatoshi,
        commitment_sha256=commitment_sha256,
    )
    if reencoded['text'] != text:
        raise ZcashError('invalid_memo', 'Non-canonical valun-zcash-memo/1 encoding.')
    return {
        'protocol': ZCASH_MEMO_PROTOCOL,
        'network': network,
        'kind': kind,
        'ref_id': ref_id,
        'amount_zatoshi': amount_zatoshi,
        'commitment_sha256': commitment_sha256,
        'byte_length': len(raw),
        'memo_base64url': reencoded['memo_base64url'],
        'memo_sha256': reencoded['memo_sha256'],
    }


def build_zcash_zip321_uri(
    *,
    address: str,
    amount_zatoshi: int,
    ref_id: str,
    commitment_sha256: str,
    network: str = 'valun-testnet-1',
    kind: str = 'tab_settlement',
    label: str = '',
    allow_testnet: bool = True,
) -> dict:
    addr_info = validate_zcash_shielded_address(address, allow_testnet=allow_testnet)
    amount_zec = format_zatoshi_to_zec(amount_zatoshi)
    memo = encode_valun_zcash_memo(
        network=network,
        kind=kind,
        ref_id=ref_id,
        amount_zatoshi=amount_zatoshi,
        commitment_sha256=commitment_sha256,
    )
    if isinstance(label, str) and any(0xD800 <= ord(c) <= 0xDFFF for c in label):
        raise ZcashError('invalid_field', 'ZIP-321 label cannot contain lone surrogates.')
    clean_label = re.sub(r'[\x00-\x1f\x7f]', '', label).strip()[:80] if isinstance(label, str) else ''
    params = [f'amount={amount_zec}', f'memo={memo["memo_base64url"]}']
    if clean_label:
        safe_chars = "-_.!~*'()"
        params.append('label=' + urllib.parse.quote(clean_label, safe=safe_chars))
    return {
        'protocol': ZCASH_PROTOCOL,
        'rail': ZCASH_RAIL_MAINNET if addr_info['network_kind'] == 'mainnet' else ZCASH_RAIL_TESTNET,
        'status': 'zip321_request_ready',
        'settlement_verified': False,
        'tracker_mutated': False,
        'address': addr_info['address'],
        'pool': addr_info['pool'],
        'network_kind': addr_info['network_kind'],
        'amount_zatoshi': amount_zatoshi,
        'amount_zec': amount_zec,
        'memo': memo,
        'zip321_uri': f'zcash:{addr_info["address"]}?' + '&'.join(params),
        'evidence_notice': 'A ZIP-321 payment request URI is an unsigned instruction for a non-custodial Zcash wallet (Zashi, Zingo, YWallet). Generating it never moves funds or proves settlement.',
    }


def parse_zcash_zip321_uri(uri: str, *, allow_testnet: bool = True) -> dict:
    if not isinstance(uri, str) or not uri.startswith('zcash:') or len(uri) > 2048:
        raise ZcashError('invalid_zip321_uri', 'URI must start with zcash: and be <= 2048 chars.')
    rest = uri[6:]
    q_idx = rest.find('?')
    if q_idx < 1:
        raise ZcashError('invalid_zip321_uri', 'ZIP-321 URI must include amount and memo query parameters.')
    addr_info = validate_zcash_shielded_address(rest[:q_idx], allow_testnet=allow_testnet)
    fields = {}
    for part in rest[q_idx + 1:].split('&'):
        if not part:
            continue
        eq = part.find('=')
        if eq < 1:
            raise ZcashError('invalid_zip321_uri', 'Malformed query parameter in ZIP-321 URI.')
        k, v = part[:eq], part[eq + 1:]
        if k in fields:
            raise ZcashError('invalid_zip321_uri', f'Duplicate ZIP-321 parameter: {k}.')
        fields[k] = v
    if 'amount' not in fields or 'memo' not in fields:
        raise ZcashError('invalid_zip321_uri', 'ZIP-321 URI must contain amount and memo.')
    amount_zatoshi = parse_zec_to_zatoshi(fields['amount'])
    memo = decode_valun_zcash_memo(fields['memo'])
    if memo['amount_zatoshi'] != amount_zatoshi:
        raise ZcashError('amount_mismatch', 'ZIP-321 amount does not match amount_zatoshi committed inside encrypted memo.')
    label = ''
    if 'label' in fields:
        raw_label = fields['label']
        if re.search(r'%(?![0-9A-Fa-f]{2})', raw_label):
            raise ZcashError('invalid_zip321_uri', 'Malformed percent-encoding in ZIP-321 label.')
        try:
            label = urllib.parse.unquote(raw_label, errors='strict')
        except UnicodeDecodeError as exc:
            raise ZcashError('invalid_zip321_uri', 'Invalid UTF-8 percent-encoding in ZIP-321 label.') from exc
    return {
        'protocol': ZCASH_PROTOCOL,
        'rail': ZCASH_RAIL_MAINNET if addr_info['network_kind'] == 'mainnet' else ZCASH_RAIL_TESTNET,
        'address': addr_info['address'],
        'pool': addr_info['pool'],
        'network_kind': addr_info['network_kind'],
        'amount_zatoshi': amount_zatoshi,
        'amount_zec': format_zatoshi_to_zec(amount_zatoshi),
        'memo': memo,
        'label': label,
    }


def evaluate_zcash_settlement_receipt(receipt: dict) -> dict:
    if not isinstance(receipt, dict):
        raise ZcashError('invalid_receipt', 'Zcash settlement receipt must be an object.')
    addr_info = validate_zcash_shielded_address(receipt.get('address'), allow_testnet=True)
    req_zatoshi = _exact_int(receipt.get('required_zatoshi'), 1, MAX_ZATOSHI, 'invalid_amount', 'Invalid required_zatoshi.')
    exp_memo = receipt.get('expected_memo_sha256')
    if not isinstance(exp_memo, str) or not _HASH_RE.match(exp_memo):
        raise ZcashError('invalid_receipt', 'expected_memo_sha256 must be 64 lowercase hex characters.')
    txid = receipt.get('txid')
    if txid is not None and (not isinstance(txid, str) or not _HASH_RE.match(txid)):
        raise ZcashError('invalid_receipt', 'txid must be 64 lowercase hex characters when supplied.')
    if not txid:
        return {
            'protocol': ZCASH_PROTOCOL,
            'status': 'zip321_request_ready',
            'settlement_verified': False,
            'tracker_mutated': False,
            'address': addr_info['address'],
            'reason': 'No shielded txid recorded yet.',
        }
    att = receipt.get('viewing_key_attestation')
    verified = (
        isinstance(att, dict)
        and att.get('verifier_mode') == 'viewing_key_or_zip311'
        and att.get('txid') == txid
        and isinstance(att.get('address'), str) and att['address'].lower() == addr_info['address']
        and not isinstance(att.get('observed_zatoshi'), bool) and isinstance(att.get('observed_zatoshi'), int) and att['observed_zatoshi'] >= req_zatoshi
        and att.get('observed_memo_sha256') == exp_memo
        and not isinstance(att.get('confirmations'), bool) and isinstance(att.get('confirmations'), int) and att['confirmations'] >= 1
    )
    return {
        'protocol': ZCASH_PROTOCOL,
        'status': 'verified_by_viewing_key' if verified else 'txid_declared_unverified',
        'settlement_verified': verified,
        'tracker_mutated': False,
        'txid': txid,
        'address': addr_info['address'],
        'reason': (
            'Independent viewing-key / ZIP-311 payment disclosure confirmed amount, recipient, memo commitment, and >=1 confirmation.'
            if verified
            else 'A declared txid without independent viewing-key or ZIP-311 disclosure verification is unverified.'
        ),
    }


def chain_witness_signing_statement(unsigned_body: dict) -> str:
    clean_body = {k: v for k, v in unsigned_body.items() if k not in ('witness_sig', 'envelope_sha256')}
    body_digest = sha256(canonical(clean_body))
    lines = [
        CHAIN_WITNESS_PROTOCOL,
        str(unsigned_body['rail']),
        str(unsigned_body['valun_network']),
        str(unsigned_body['witness_source']),
        str(unsigned_body['txid']),
        str(unsigned_body['address']),
        str(unsigned_body['receiver_fp_sha256']),
        str(unsigned_body['pool']),
        str(unsigned_body['action_idx']),
        str(unsigned_body['note_cmx']),
        str(unsigned_body['observed_zatoshi']),
        str(unsigned_body['observed_memo_sha256']),
        str(unsigned_body['decrypted_memo_base64url']),
        str(unsigned_body['ref_id']),
        str(unsigned_body['kind']),
        str(unsigned_body['commitment_sha256']),
        str(unsigned_body['confirmations']),
        str(unsigned_body['min_confirmations']),
        str(unsigned_body['block_height']),
        str(unsigned_body['block_hash'] or ''),
        str(unsigned_body['observed_at']),
        str(unsigned_body['expires_at']),
        'true' if unsigned_body['verified_by_node'] else 'false',
        str(unsigned_body['finality_state']),
        str(unsigned_body['witness_pubkey']),
        body_digest,
    ]
    return '\n'.join(lines)


def _normalize_trusted_pubkeys(pubkeys) -> set:
    if pubkeys is None:
        return set()
    if isinstance(pubkeys, (str, bytes)) or not isinstance(pubkeys, (list, tuple, set, frozenset)):
        raise ZcashError('invalid_trusted_pubkeys', 'trusted_witness_pubkeys must be a list of compressed secp256k1 hex pubkeys.')
    out = set()
    for pk in pubkeys:
        if not isinstance(pk, str) or not _PUBKEY_RE.fullmatch(pk):
            raise ZcashError('invalid_trusted_pubkeys', f'Invalid trusted witness pubkey: {pk!r}.')
        out.add(pk)
    return out


def sign_zcash_chain_witness_envelope(fields: dict, witness_secret) -> dict:
    secret_bytes = bytes.fromhex(witness_secret) if isinstance(witness_secret, str) else witness_secret
    if not isinstance(secret_bytes, (bytes, bytearray)) or len(secret_bytes) != 32:
        raise ZcashError('invalid_secret', 'witness_secret must be 32 bytes or 64 lowercase hex characters.')
    secret_bytes = bytes(secret_bytes)
    pubkey_hex = basis.public_key(secret_bytes).hex()
    addr_info = validate_zcash_shielded_address(fields['address'], allow_testnet=True)
    decoded_memo = decode_valun_zcash_memo(fields['decrypted_memo_base64url'])
    rail = fields.get('rail') or (ZCASH_RAIL_MAINNET if addr_info['network_kind'] == 'mainnet' else ZCASH_RAIL_TESTNET)
    min_conf = fields.get('min_confirmations')
    if min_conf is None:
        min_conf = 10 if rail == ZCASH_RAIL_MAINNET else 3
    conf = fields['confirmations']
    block_height = fields.get('block_height', 0)
    block_hash = fields.get('block_hash')
    finality_state = fields.get('finality_state')
    if finality_state is None:
        if conf < 0:
            finality_state = 'reorged_out'
        elif conf == 0:
            finality_state = 'unconfirmed'
        elif conf < min_conf:
            finality_state = 'provisional'
        else:
            finality_state = 'finalized'
    verified_by_node = fields.get('verified_by_node')
    if verified_by_node is None:
        verified_by_node = finality_state == 'finalized' and conf >= min_conf and block_height >= 1 and block_hash is not None
    observed_at = fields.get('observed_at') if fields.get('observed_at') is not None else int(time.time())
    ttl_seconds = fields.get('ttl_seconds', 86_400)
    witness_source = fields.get('witness_source', 'rpc_viewtransaction')
    unsigned_body = {
        'protocol': CHAIN_WITNESS_PROTOCOL,
        'rail': rail,
        'valun_network': decoded_memo['network'],
        'txid': fields['txid'],
        'address': addr_info['address'],
        'receiver_fp_sha256': fields.get('receiver_fp_sha256') or sha256(addr_info['address']),
        'pool': fields.get('pool') or ('sapling' if addr_info['pool'] == 'sapling' else 'orchard'),
        'action_idx': fields.get('action_idx', 0),
        'note_cmx': fields['note_cmx'],
        'observed_zatoshi': fields['observed_zatoshi'],
        'observed_memo_sha256': decoded_memo['memo_sha256'],
        'decrypted_memo_base64url': decoded_memo['memo_base64url'],
        'ref_id': decoded_memo['ref_id'],
        'kind': decoded_memo['kind'],
        'commitment_sha256': decoded_memo['commitment_sha256'],
        'confirmations': conf,
        'min_confirmations': min_conf,
        'block_height': block_height,
        'block_hash': block_hash,
        'observed_at': observed_at,
        'expires_at': fields.get('expires_at') if fields.get('expires_at') is not None else (observed_at + ttl_seconds),
        'witness_source': witness_source,
        'source': witness_source,
        'verified_by_node': bool(verified_by_node),
        'finality_state': finality_state,
        'witness_pubkey': pubkey_hex,
    }
    sig_hex = basis.sign(chain_witness_signing_statement(unsigned_body).encode('utf-8'), secret_bytes).hex()
    signed_without_hash = {**unsigned_body, 'witness_sig': sig_hex}
    return {**signed_without_hash, 'envelope_sha256': sha256(canonical(signed_without_hash))}


def verify_zcash_chain_witness_envelope(envelope, *, trusted_witness_pubkeys=(), now=None) -> dict:
    pinned_set = _normalize_trusted_pubkeys(trusted_witness_pubkeys)
    if not isinstance(envelope, dict):
        return {'ok': False, 'status': 'verification_failed', 'settlement_verified': False, 'valid_signature': False, 'pinned': False, 'witness_pubkey': None, 'finality_state': None, 'decoded_memo': None, 'failures': ['invalid_chain_witness']}
    if envelope.get('protocol') != CHAIN_WITNESS_PROTOCOL or 'witness_sig' not in envelope:
        return {'ok': False, 'status': 'verification_failed', 'settlement_verified': False, 'valid_signature': False, 'pinned': False, 'witness_pubkey': None, 'finality_state': None, 'decoded_memo': None, 'failures': ['unsigned_legacy_chain_witness_refused']}
    if set(envelope.keys()) != set(CHAIN_WITNESS_ALL_FIELDS):
        return {'ok': False, 'status': 'verification_failed', 'settlement_verified': False, 'valid_signature': False, 'pinned': False, 'witness_pubkey': None, 'finality_state': None, 'decoded_memo': None, 'failures': ['invalid_chain_witness_shape']}
    failures = []
    if not isinstance(envelope.get('envelope_sha256'), str) or not _HASH_RE.fullmatch(envelope['envelope_sha256']):
        failures.append('invalid_envelope_sha256')
    if not isinstance(envelope.get('witness_sig'), str) or not _SIG_RE.fullmatch(envelope['witness_sig']):
        failures.append('invalid_witness_signature')
    if not isinstance(envelope.get('witness_pubkey'), str) or not _PUBKEY_RE.fullmatch(envelope['witness_pubkey']):
        failures.append('invalid_witness_pubkey')

    without_hash = {k: envelope[k] for k in CHAIN_WITNESS_UNSIGNED_FIELDS}
    without_hash['witness_sig'] = envelope['witness_sig']
    try:
        if sha256(canonical(without_hash)) != envelope['envelope_sha256']:
            failures.append('envelope_sha256_mismatch')
    except Exception:
        failures.append('envelope_sha256_mismatch')

    decoded_memo = None
    addr_info = None
    try:
        addr_info = validate_zcash_shielded_address(envelope.get('address'), allow_testnet=True)
        expected_rail = ZCASH_RAIL_MAINNET if addr_info['network_kind'] == 'mainnet' else ZCASH_RAIL_TESTNET
        if addr_info['address'] != envelope.get('address'):
            failures.append('witness_address_mismatch')
        if envelope.get('rail') != expected_rail:
            failures.append('witness_rail_mismatch')
    except ZcashError as exc:
        failures.append(exc.code)
    if not isinstance(envelope.get('valun_network'), str) or not _NETWORK_RE.fullmatch(envelope['valun_network']):
        failures.append('witness_valun_network_mismatch')
    for f in ('txid', 'receiver_fp_sha256', 'note_cmx', 'observed_memo_sha256', 'commitment_sha256'):
        if not isinstance(envelope.get(f), str) or not _HASH_RE.fullmatch(envelope[f]):
            failures.append('invalid_witness_hex')
    if envelope.get('pool') not in ('orchard', 'sapling'):
        failures.append('invalid_witness_pool')
    elif addr_info and addr_info['pool'] == 'sapling' and envelope.get('pool') != 'sapling':
        failures.append('invalid_witness_pool')
    aidx = envelope.get('action_idx')
    if isinstance(aidx, bool) or not isinstance(aidx, int) or aidx < 0 or aidx > 4095:
        failures.append('invalid_witness_action_idx')
    obs_z = envelope.get('observed_zatoshi')
    if isinstance(obs_z, bool) or not isinstance(obs_z, int) or obs_z < 1 or obs_z > MAX_ZATOSHI:
        failures.append('invalid_amount')
    try:
        decoded_memo = decode_valun_zcash_memo(envelope.get('decrypted_memo_base64url'))
        if decoded_memo['memo_sha256'] != envelope.get('observed_memo_sha256'):
            failures.append('witness_memo_sha256_mismatch')
        if decoded_memo['ref_id'] != envelope.get('ref_id') or decoded_memo['kind'] != envelope.get('kind'):
            failures.append('witness_ref_or_kind_mismatch')
        if decoded_memo['commitment_sha256'] != envelope.get('commitment_sha256'):
            failures.append('memo_commitment_mismatch')
        if decoded_memo['network'] != envelope.get('valun_network'):
            failures.append('witness_valun_network_mismatch')
        if not isinstance(obs_z, bool) and isinstance(obs_z, int) and obs_z < decoded_memo['amount_zatoshi']:
            failures.append('witness_amount_insufficient')
    except ZcashError as exc:
        failures.append(exc.code)
    conf = envelope.get('confirmations')
    min_conf = envelope.get('min_confirmations')
    bheight = envelope.get('block_height')
    bhash = envelope.get('block_hash')
    if isinstance(conf, bool) or not isinstance(conf, int) or conf < -1 or conf > 100_000_000:
        failures.append('invalid_confirmations')
    if isinstance(min_conf, bool) or not isinstance(min_conf, int) or min_conf < 1 or min_conf > 1000:
        failures.append('invalid_field')
    if isinstance(bheight, bool) or not isinstance(bheight, int) or bheight < 0 or bheight > 100_000_000:
        failures.append('invalid_block_height')
    if bhash is not None and (not isinstance(bhash, str) or not _HASH_RE.fullmatch(bhash)):
        failures.append('invalid_witness_hex')
    fstate = envelope.get('finality_state')
    if fstate not in _FINALITY_STATES:
        failures.append('invalid_finality_state')
    vnode = envelope.get('verified_by_node')
    if not isinstance(vnode, bool):
        failures.append('invalid_chain_witness')
    if fstate in ('provisional', 'finalized') and (not isinstance(conf, int) or isinstance(conf, bool) or conf < 1 or not isinstance(bheight, int) or isinstance(bheight, bool) or bheight < 1 or bhash is None):
        failures.append('invalid_finality_state')
    if fstate == 'finalized' and isinstance(conf, int) and isinstance(min_conf, int) and conf < min_conf:
        failures.append('witness_confirmations_below_min')
    if vnode is True and fstate != 'finalized':
        failures.append('invalid_finality_state')
    obs_at = envelope.get('observed_at')
    exp_at = envelope.get('expires_at')
    if isinstance(obs_at, bool) or not isinstance(obs_at, int) or obs_at < 1:
        failures.append('invalid_timestamp')
    if isinstance(exp_at, bool) or not isinstance(exp_at, int) or (isinstance(obs_at, int) and (exp_at <= obs_at or exp_at > obs_at + _MAX_WITNESS_TTL_SECONDS)):
        failures.append('invalid_timestamp')
    ws = envelope.get('witness_source')
    if not isinstance(ws, str) or not _SOURCE_RE.fullmatch(ws) or envelope.get('source') != ws:
        failures.append('invalid_witness_source')

    unsigned_body = {k: envelope[k] for k in CHAIN_WITNESS_UNSIGNED_FIELDS}
    valid_sig = False
    if not failures:
        try:
            stmt_bytes = chain_witness_signing_statement(unsigned_body).encode('utf-8')
            valid_sig = bool(basis.verify(bytes.fromhex(envelope['witness_sig']), stmt_bytes, bytes.fromhex(envelope['witness_pubkey'])))
        except Exception:
            valid_sig = False
        if not valid_sig:
            failures.append('invalid_witness_signature')
    if now is not None:
        if isinstance(now, bool) or not isinstance(now, int) or now < 1:
            raise ZcashError('invalid_clock', 'now must be a positive Unix epoch integer.')
        if isinstance(exp_at, int) and not isinstance(exp_at, bool) and now >= exp_at:
            failures.append('witness_envelope_expired')

    pubkey = envelope['witness_pubkey'] if isinstance(envelope.get('witness_pubkey'), str) and _PUBKEY_RE.fullmatch(envelope['witness_pubkey']) else None
    pinned = bool(pubkey and pubkey in pinned_set)
    if failures:
        return {'ok': False, 'status': 'verification_failed', 'settlement_verified': False, 'valid_signature': valid_sig, 'pinned': pinned, 'witness_pubkey': pubkey, 'finality_state': fstate, 'decoded_memo': decoded_memo, 'failures': failures}
    if not pinned:
        return {'ok': False, 'status': 'witness_signed_unpinned', 'settlement_verified': False, 'valid_signature': True, 'pinned': False, 'witness_pubkey': pubkey, 'finality_state': fstate, 'decoded_memo': decoded_memo, 'failures': ['witness_signed_unpinned']}
    if fstate == 'reorged_out':
        return {'ok': False, 'status': 'reorged_out', 'settlement_verified': False, 'valid_signature': True, 'pinned': True, 'witness_pubkey': pubkey, 'finality_state': 'reorged_out', 'decoded_memo': decoded_memo, 'failures': ['witness_reorged_out']}
    if fstate != 'finalized' or vnode is not True or conf < min_conf:
        return {'ok': False, 'status': 'confirming_below_finality', 'settlement_verified': False, 'valid_signature': True, 'pinned': True, 'witness_pubkey': pubkey, 'finality_state': fstate, 'decoded_memo': decoded_memo, 'failures': [f'witness_confirmations_below_min:{conf}<{min_conf}']}
    return {'ok': True, 'status': 'verified_by_viewing_key', 'settlement_verified': True, 'valid_signature': True, 'pinned': True, 'witness_pubkey': pubkey, 'finality_state': 'finalized', 'decoded_memo': decoded_memo, 'failures': []}


def verify_zcash_shielded_settlement(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise ZcashError('invalid_verification_request', 'Verification input must be a JSON object.')
    addr_info = validate_zcash_shielded_address(payload.get('address'), allow_testnet=True)
    txid = payload.get('txid')
    if not isinstance(txid, str) or not _HASH_RE.match(txid):
        raise ZcashError('invalid_txid', 'txid must be 64 lowercase hex characters.')
    expected_zatoshi = _exact_int(payload.get('expected_zatoshi'), 1, MAX_ZATOSHI, 'invalid_amount', 'Invalid expected_zatoshi.')
    expected_ref_id = payload.get('expected_ref_id')
    if not isinstance(expected_ref_id, str) or not _REF_RE.match(expected_ref_id):
        raise ZcashError('invalid_field', 'expected_ref_id must be a valid Valun reference ID.')
    expected_commitment_sha256 = payload.get('expected_commitment_sha256')
    if not isinstance(expected_commitment_sha256, str) or not _HASH_RE.match(expected_commitment_sha256):
        raise ZcashError('invalid_field', 'expected_commitment_sha256 must be 64 lowercase hex characters.')
    expected_network = payload.get('expected_network') if payload.get('expected_network') is not None else 'valun-testnet-1'
    if not isinstance(expected_network, str) or not _NETWORK_RE.match(expected_network):
        raise ZcashError('invalid_field', 'expected_network must be a valid Valun network ID.')
    expected_kind = payload.get('expected_kind') if payload.get('expected_kind') is not None else 'tab_settlement'
    if expected_kind not in ZCASH_KINDS:
        raise ZcashError('invalid_field', f'expected_kind must be one of: {", ".join(ZCASH_KINDS)}.')
    min_confirmations = payload.get('min_confirmations') if payload.get('min_confirmations') is not None else 1
    _exact_int(min_confirmations, 1, 1000, 'invalid_field', 'min_confirmations must be an integer between 1 and 1000.')
    allow_ufvk = payload.get('allow_ufvk') is not False
    require_signed_witness = payload.get('require_signed_witness') is True
    trusted_pubkeys = list(_normalize_trusted_pubkeys(payload.get('trusted_witness_pubkeys'))) if payload.get('trusted_witness_pubkeys') is not None else []
    now_sec = payload.get('now')

    expected_memo = encode_valun_zcash_memo(
        network=expected_network,
        kind=expected_kind,
        ref_id=expected_ref_id,
        amount_zatoshi=expected_zatoshi,
        commitment_sha256=expected_commitment_sha256,
    )

    failures = []
    viewing_key_info = None
    raw_vk = payload.get('viewing_key')
    if raw_vk is not None and raw_vk != '':
        viewing_key_info = validate_zcash_viewing_key(raw_vk, allow_testnet=True, allow_ufvk=allow_ufvk)
        if viewing_key_info['network_kind'] != addr_info['network_kind']:
            failures.append(f'viewing_key_network_mismatch:{viewing_key_info["network_kind"]}!={addr_info["network_kind"]}')

    disclosure_present = False
    raw_pd = payload.get('payment_disclosure')
    if raw_pd is not None and raw_pd != '':
        if isinstance(raw_pd, str) and _ZPD_RE.match(raw_pd.strip()):
            disclosure_present = True
        else:
            failures.append('invalid_zip311_payment_disclosure')

    def _decode_memo_input(raw: str) -> dict:
        b64 = _to_b64url(raw.encode('utf-8')) if raw.startswith(f'{ZCASH_MEMO_PROTOCOL}\n') else raw
        return decode_valun_zcash_memo(b64)

    decoded_memo = None
    w = payload.get('chain_witness')
    raw_memo = payload.get('decrypted_memo')
    if raw_memo is None and isinstance(w, dict):
        raw_memo = w.get('decrypted_memo_base64url') or w.get('decrypted_memo')
    if isinstance(raw_memo, str) and raw_memo:
        try:
            decoded_memo = _decode_memo_input(raw_memo)
            if decoded_memo['network'] != expected_network:
                failures.append('memo_network_mismatch')
            if decoded_memo['kind'] != expected_kind:
                failures.append('memo_kind_mismatch')
            if decoded_memo['ref_id'] != expected_ref_id:
                failures.append('memo_ref_id_mismatch')
            if decoded_memo['commitment_sha256'] != expected_commitment_sha256:
                failures.append('memo_commitment_mismatch')
            if decoded_memo['amount_zatoshi'] < expected_zatoshi:
                failures.append('memo_amount_below_expected')
            elif decoded_memo['amount_zatoshi'] != expected_zatoshi:
                failures.append('memo_amount_mismatch')
        except ZcashError as exc:
            failures.append(f'memo_decode_failed:{exc.code}')

    is_z3 = require_signed_witness or len(trusted_pubkeys) > 0 or (isinstance(w, dict) and w.get('protocol') == CHAIN_WITNESS_PROTOCOL)
    witness_confirmed = False
    witness_source = None
    observed_confirmations = 0
    observed_zatoshi = None
    z3_check = None
    if w is not None:
        if not isinstance(w, dict):
            failures.append('invalid_chain_witness')
        elif is_z3:
            z3_check = verify_zcash_chain_witness_envelope(w, trusted_witness_pubkeys=trusted_pubkeys, now=now_sec)
            ws = w.get('witness_source') or w.get('source')
            witness_source = ws.strip()[:80] if isinstance(ws, str) and ws.strip() else 'unspecified'
            obs_c = w.get('confirmations')
            obs_z = w.get('observed_zatoshi')
            observed_confirmations = obs_c if (not isinstance(obs_c, bool) and isinstance(obs_c, int) and obs_c >= 0) else 0
            observed_zatoshi = obs_z if (not isinstance(obs_z, bool) and isinstance(obs_z, int)) else None
            for f in z3_check['failures']:
                if f not in failures:
                    failures.append(f)
            if w.get('protocol') == CHAIN_WITNESS_PROTOCOL:
                if w.get('txid') != txid and 'witness_txid_mismatch' not in failures:
                    failures.append('witness_txid_mismatch')
                if (not isinstance(w.get('address'), str) or w['address'].lower() != addr_info['address']) and 'witness_address_mismatch' not in failures:
                    failures.append('witness_address_mismatch')
                if (isinstance(obs_z, bool) or not isinstance(obs_z, int) or obs_z < expected_zatoshi) and 'witness_amount_insufficient' not in failures:
                    failures.append('witness_amount_insufficient')
                if (isinstance(obs_c, bool) or not isinstance(obs_c, int) or obs_c < min_confirmations) and not any(f.startswith('witness_confirmations_below_min') for f in failures):
                    failures.append(f'witness_confirmations_below_min:{observed_confirmations}<{min_confirmations}')
                if w.get('observed_memo_sha256') != expected_memo['memo_sha256'] and 'witness_memo_sha256_mismatch' not in failures:
                    failures.append('witness_memo_sha256_mismatch')
                if w.get('valun_network') != expected_network and 'memo_network_mismatch' not in failures:
                    failures.append('memo_network_mismatch')
            witness_confirmed = z3_check['ok'] is True and len(failures) == 0
        else:
            ws = w.get('source')
            witness_source = ws.strip()[:80] if isinstance(ws, str) and ws.strip() else 'unspecified'
            w_txid_ok = w.get('txid') == txid
            w_addr_ok = isinstance(w.get('address'), str) and w['address'].lower() == addr_info['address']
            obs_z = w.get('observed_zatoshi')
            w_amt_ok = not isinstance(obs_z, bool) and isinstance(obs_z, int) and obs_z >= expected_zatoshi
            obs_c = w.get('confirmations')
            w_conf_ok = not isinstance(obs_c, bool) and isinstance(obs_c, int) and obs_c >= min_confirmations
            w_decoded_memo = None
            w_raw_memo = w.get('decrypted_memo_base64url') or w.get('decrypted_memo')
            if isinstance(w_raw_memo, str) and w_raw_memo:
                try:
                    w_decoded_memo = _decode_memo_input(w_raw_memo)
                except ZcashError:
                    w_decoded_memo = None
            w_obs_sha = w.get('observed_memo_sha256')
            w_has_obs_sha = isinstance(w_obs_sha, str) and len(w_obs_sha) > 0
            w_memo_sha = w_obs_sha if w_has_obs_sha else (w_decoded_memo['memo_sha256'] if w_decoded_memo else None)
            w_memo_consistent = (
                (not w_has_obs_sha or not decoded_memo or w_obs_sha == decoded_memo['memo_sha256'])
                and (not w_has_obs_sha or not w_decoded_memo or w_obs_sha == w_decoded_memo['memo_sha256'])
            )
            w_memo_ok = w_memo_sha == expected_memo['memo_sha256'] and w_memo_consistent
            w_node_ok = w.get('verified_by_node') is True
            observed_confirmations = obs_c if (not isinstance(obs_c, bool) and isinstance(obs_c, int) and obs_c >= 0) else 0
            observed_zatoshi = obs_z if (not isinstance(obs_z, bool) and isinstance(obs_z, int)) else None
            if not w_txid_ok:
                failures.append('witness_txid_mismatch')
            if not w_addr_ok:
                failures.append('witness_address_mismatch')
            if not w_amt_ok:
                failures.append('witness_amount_insufficient')
            if not w_conf_ok:
                failures.append(f'witness_confirmations_below_min:{observed_confirmations}<{min_confirmations}')
            if not w_memo_ok:
                failures.append('witness_memo_sha256_mismatch')
            if not w_node_ok:
                failures.append('witness_not_node_verified')
            witness_confirmed = w_txid_ok and w_addr_ok and w_amt_ok and w_conf_ok and w_memo_ok and w_node_ok

    memo_matches = bool(decoded_memo and decoded_memo['memo_sha256'] == expected_memo['memo_sha256'])
    disclosure_valid = len(failures) == 0 and (not decoded_memo or memo_matches) and bool(viewing_key_info or disclosure_present or memo_matches)
    settlement_verified = len(failures) == 0 and witness_confirmed
    if is_z3 and z3_check and z3_check['status'] == 'reorged_out' and z3_check['valid_signature'] and z3_check['pinned']:
        status = 'reorged_out'
    elif is_z3 and z3_check and z3_check['status'] == 'witness_signed_unpinned' and failures == ['witness_signed_unpinned']:
        status = 'witness_signed_unpinned'
    elif failures:
        status = 'verification_failed'
    else:
        status = 'verified_by_viewing_key' if settlement_verified else 'awaiting_chain_witness'

    core = {
        'protocol': ZCASH_VERIFY_PROTOCOL_V3 if is_z3 else ZCASH_VERIFY_PROTOCOL,
        'rail': ZCASH_RAIL_MAINNET if addr_info['network_kind'] == 'mainnet' else ZCASH_RAIL_TESTNET,
        'status': status,
        'settlement_verified': settlement_verified,
        'disclosure_valid': disclosure_valid,
        'memo_matches': memo_matches,
        'txid': txid,
        'address': addr_info['address'],
        'pool': addr_info['pool'],
        'network_kind': addr_info['network_kind'],
        'expected_zatoshi': expected_zatoshi,
        'expected_memo_sha256': expected_memo['memo_sha256'],
        'viewing_key': (
            {
                'pool': viewing_key_info['pool'],
                'key_kind': viewing_key_info['key_kind'],
                'network_kind': viewing_key_info['network_kind'],
                'key_sha256': viewing_key_info['key_sha256'],
            }
            if viewing_key_info
            else None
        ),
        'zip311_disclosure_present': disclosure_present,
        'witness_source': witness_source,
        'observed_zatoshi': observed_zatoshi,
        'observed_confirmations': observed_confirmations,
        'min_confirmations': min_confirmations,
        'failures': failures,
        'tracker_mutated': False,
    }
    if is_z3:
        core['witness_signed'] = bool(z3_check['valid_signature']) if z3_check else False
        core['witness_pinned'] = bool(z3_check['pinned']) if z3_check else False
        core['witness_pubkey'] = z3_check['witness_pubkey'] if z3_check else None
        core['finality_state'] = z3_check['finality_state'] if z3_check else None
    return {
        **core,
        'verification_sha256': sha256(canonical(core)),
        'evidence_notice': (
            (
                'Pinned Basis-Schnorr Zcash chain witness verified shielded recipient, zatoshi amount, encrypted 512-byte Valun memo commitment, and finalized confirmations.'
                if is_z3
                else 'Independent node viewing-key witness verified shielded recipient, zatoshi amount, encrypted 512-byte Valun memo commitment, and minimum confirmations.'
            )
            if settlement_verified
            else 'Offline viewing-key/memo checks prove cryptographic structure only. Supply a live zcashd z_viewtransaction or pinned signed valun-zcash-chain-witness/1 sidecar envelope to verify chain settlement.'
        ),
    }
