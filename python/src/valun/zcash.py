"""Zcash shielded net-residual settlement (ZIP-321 + 512-byte Orchard memo). Standard library only."""
import base64
import re
import urllib.parse
from ._engine_common import canonical, sha256

ZCASH_PROTOCOL = 'valun-zcash-settlement/1'
ZCASH_VERIFY_PROTOCOL = 'valun-zcash-verify/2'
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


ILLUSTRATIVE_TESTNET_UA = encode_bech32_address('utest', [0] * 80, 'bech32m')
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
_TRANSPARENT_KEY_RE = re.compile(r'^(?:t1|t3|tm|t2|xpub|ypub|zpub|tpub|xprv|tprv)[1-9A-HJ-NP-Za-km-z]{20,120}$')
_ZPD_RE = re.compile(r'^zpd:[A-Za-z0-9+/_=-]{32,4096}$')


def validate_zcash_viewing_key(key: str, *, allow_testnet: bool = True) -> dict:
    if not isinstance(key, str):
        raise ZcashError('invalid_viewing_key', 'Zcash viewing key must be a string.')
    trimmed = key.strip()
    if not trimmed or trimmed != key or re.search(r'[\s\x00-\x1f\x7f]', trimmed):
        raise ZcashError('invalid_viewing_key', 'Zcash viewing key cannot contain whitespace or control characters.')
    if _TRANSPARENT_KEY_RE.match(trimmed):
        raise ZcashError('transparent_key_refused', 'Transparent or extended spending/public keys are refused; supply a shielded Unified (uview1.../uivk1...) or Sapling viewing key.')
    decoded = decode_bech32_address(trimmed)
    if not decoded:
        raise ZcashError('invalid_viewing_key', 'Invalid Bech32/Bech32m checksum on Zcash viewing key.')
    spec = _VIEWING_KEY_SPECS.get(decoded['hrp'])
    if not spec or decoded['encoding'] != spec[3]:
        raise ZcashError('invalid_viewing_key', 'Unsupported Zcash viewing key prefix or Bech32 variant.')
    pool, key_kind, network_kind, encoding, min_len, max_len = spec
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
        viewing_key_info = validate_zcash_viewing_key(raw_vk, allow_testnet=True)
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

    witness_confirmed = False
    witness_source = None
    observed_confirmations = 0
    observed_zatoshi = None
    if w is not None:
        if not isinstance(w, dict):
            failures.append('invalid_chain_witness')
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
    status = 'verification_failed' if failures else ('verified_by_viewing_key' if settlement_verified else 'awaiting_chain_witness')

    core = {
        'protocol': ZCASH_VERIFY_PROTOCOL,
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
    return {
        **core,
        'verification_sha256': sha256(canonical(core)),
        'evidence_notice': (
            'Independent node viewing-key witness verified shielded recipient, zatoshi amount, encrypted 512-byte Valun memo commitment, and minimum confirmations.'
            if settlement_verified
            else 'Offline viewing-key/memo checks prove cryptographic structure only. Supply a live zcashd z_viewtransaction or lightwalletd witness (--rpc-url) to verify chain settlement.'
        ),
    }
