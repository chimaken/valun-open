"""Zero-card offline vouchers (`valun-tab-voucher/1`) for sync/async tools and HTTP handlers."""
import base64
import datetime
import inspect
import json
import re
import secrets
import threading
import time
from ._engine_common import text, integer, hex_value, expiry, statement, signed, verified, canonical, sha256

_STATE_LOCK = threading.RLock()
_DEFAULT_STORES = {}
_EMPTY_HASH = '0' * 64
_TAB_ID_RE = re.compile(r'^vtab_[0-9a-f]{16}$')
CLAIM_SPEND_PROTOCOL = 'valun-claim-spend/1'
CLAIM_KINDS = ('endorsement_chain', 'backed_deal_transfer')
CLAIM_NONCE_RE = re.compile(r'^vcls_[0-9a-f]{16}$')
_ENDORSE_CHAIN_ID_RE = re.compile(r'^vend_[0-9a-f]{16}$')
_BASIS_TRANSFER_ID_RE = re.compile(r'^[A-Za-z0-9_-]{4,64}$')
_HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}$')
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$')
_MAX_CLAIM_LIFETIME_MS = 30 * 86400_000
_CLAIM_SPEND_FIELDS = frozenset({
    'protocol', 'network', 'claim_kind', 'claim_id', 'issuer_handle', 'spender_handle',
    'spender_pubkey', 'payee_handle', 'backer_handle', 'amount_micro_credits',
    'consideration_micro_credits', 'deliverable_sha256', 'nonce', 'expires_at', 'signature',
})
_VOUCHER_FIELDS = frozenset({
    'network', 'tab_id', 'payer_handle', 'payee_handle', 'payer_pubkey',
    'call_seq', 'cumulative_amount', 'unit_price', 'mandate_cap',
    'deliverable_sha256', 'backer_handle', 'expires_at', 'signature',
})


def _default_expiry():
    dt = datetime.datetime.fromtimestamp(time.time() + 3600, tz=datetime.timezone.utc)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{dt.microsecond // 1000:03d}Z'


def create_tab_challenge(options=None, **kwargs):
    o = dict(options or {}, **kwargs)
    c = dict(
        protocol='valun-tab-challenge/1',
        network=o.get('network', 'valun-testnet-1'),
        tab_id=o.get('tab_id', 'vtab_' + secrets.token_hex(8)),
        payee_handle=o.get('payee_handle'),
        unit_price=o.get('unit_price', 1),
        mandate_cap=o.get('mandate_cap', 3),
        expires_at=o.get('expires_at', _default_expiry()),
    )
    text(c['network'])
    if not isinstance(c['tab_id'], str) or not _TAB_ID_RE.fullmatch(c['tab_id']):
        raise ValueError('invalid tab_id')
    text(c['payee_handle'])
    integer(c['unit_price'], 'unit_price', 1)
    integer(c['mandate_cap'], 'mandate_cap', c['unit_price'])
    expiry(c['expires_at'])
    return c


def tab_voucher_statement(v):
    expiry(v['expires_at'])
    if not isinstance(v.get('tab_id'), str) or not _TAB_ID_RE.fullmatch(v['tab_id']):
        raise ValueError('invalid tab_id')
    integer(v['call_seq'], 'call_seq', 1)
    integer(v['unit_price'], 'unit_price', 1)
    integer(v['mandate_cap'], 'mandate_cap', v['unit_price'])
    integer(v['cumulative_amount'], 'cumulative_amount', v['unit_price'])
    if v['cumulative_amount'] > v['mandate_cap']:
        raise ValueError('mandate cap exceeded')
    return statement('valun-tab-voucher/1', [
        text(v['network']), v['tab_id'], text(v['payer_handle']), text(v['payee_handle']),
        v['call_seq'], v['cumulative_amount'], v['unit_price'], v['mandate_cap'],
        hex_value(v['deliverable_sha256']), text(v.get('backer_handle') or 'none'), v['expires_at'],
    ])


def sign_tab_voucher(v, secret):
    clean = dict(
        network=v.get('network', 'valun-testnet-1'),
        tab_id=v['tab_id'],
        payer_handle=v['payer_handle'],
        payee_handle=v['payee_handle'],
        call_seq=v['call_seq'],
        cumulative_amount=v['cumulative_amount'],
        unit_price=v['unit_price'],
        mandate_cap=v['mandate_cap'],
        deliverable_sha256=v.get('deliverable_sha256', _EMPTY_HASH),
        backer_handle=v.get('backer_handle') or 'none',
        expires_at=v['expires_at'],
    )
    return signed(clean, secret, tab_voucher_statement, key_field='payer_pubkey', sig_field='signature')


def verify_tab_voucher(v, **options):
    if not isinstance(v, dict):
        return False
    if any(not isinstance(k, str) or k not in _VOUCHER_FIELDS for k in v):
        return False
    if v.get('payer_handle') == v.get('payee_handle'):
        return False
    return verified(v, tab_voucher_statement, key_field='payer_pubkey', sig_field='signature', **options)


def encode_tab_header(v):
    return base64.urlsafe_b64encode(canonical(v).encode()).decode().rstrip('=')


def decode_tab_header(header):
    if not isinstance(header, str) or len(header) > 16384 or not re.fullmatch('[A-Za-z0-9_-]+', header):
        raise ValueError('invalid tab header')
    try:
        value = json.loads(base64.urlsafe_b64decode(header + '=' * (-len(header) % 4)).decode('utf-8'))
        if not isinstance(value, dict) or encode_tab_header(value) != header:
            raise ValueError('noncanonical tab header')
        return value
    except (ValueError, UnicodeError) as e:
        raise ValueError('invalid tab header') from e


def create_claim_nonce():
    return 'vcls_' + secrets.token_hex(8)


def claim_spend_statement(c):
    if not isinstance(c, dict):
        raise ValueError('invalid claim spend')
    if c.get('protocol') != CLAIM_SPEND_PROTOCOL:
        raise ValueError('invalid protocol')
    text(c['network'], 'network')
    if c.get('claim_kind') not in CLAIM_KINDS:
        raise ValueError('invalid claim_kind')
    id_re = _ENDORSE_CHAIN_ID_RE if c['claim_kind'] == 'endorsement_chain' else _BASIS_TRANSFER_ID_RE
    if not isinstance(c.get('claim_id'), str) or not id_re.fullmatch(c['claim_id']):
        raise ValueError('invalid claim_id')
    for hf in ('issuer_handle', 'spender_handle', 'payee_handle'):
        if not isinstance(c.get(hf), str) or not _HANDLE_RE.fullmatch(c[hf]):
            raise ValueError(f'invalid {hf}')
    if len({c['issuer_handle'], c['spender_handle'], c['payee_handle']}) != 3:
        raise ValueError('circular claim parties')
    # RT70-06: Strict backer_handle & ISO-8601 UTC expires_at parity with valun-app (reject "", None, False, int, issuer==backer).
    backer = 'none'
    if 'backer_handle' in c:
        raw_b = c['backer_handle']
        if not isinstance(raw_b, str) or not raw_b:
            raise ValueError('invalid backer_handle')
        backer = raw_b
    if backer != 'none' and (not _HANDLE_RE.fullmatch(backer) or backer == c['spender_handle'] or backer == c['issuer_handle']):
        raise ValueError('invalid backer_handle')
    integer(c['amount_micro_credits'], 'amount_micro_credits', 1)
    if c['amount_micro_credits'] > 1_000_000_000_000:
        raise ValueError('amount_micro_credits out of range')
    integer(c['consideration_micro_credits'], 'consideration_micro_credits', 1)
    if c['consideration_micro_credits'] > c['amount_micro_credits']:
        raise ValueError('consideration exceeds amount')
    hex_value(c['deliverable_sha256'], 32)
    if not isinstance(c.get('nonce'), str) or not CLAIM_NONCE_RE.fullmatch(c['nonce']):
        raise ValueError('invalid nonce')
    if not isinstance(c.get('expires_at'), str) or not _ISO_UTC_RE.fullmatch(c['expires_at']):
        raise ValueError('invalid expires_at')
    expiry(c['expires_at'])
    return statement(CLAIM_SPEND_PROTOCOL, [
        c['network'],
        c['claim_kind'],
        c['claim_id'],
        c['issuer_handle'],
        c['spender_handle'],
        c['payee_handle'],
        backer,
        c['amount_micro_credits'],
        c['consideration_micro_credits'],
        c['deliverable_sha256'].lower(),
        c['nonce'],
        c['expires_at'],
    ])


def sign_claim_spend(c, secret):
    amount = c['amount_micro_credits']
    clean = dict(
        protocol=CLAIM_SPEND_PROTOCOL,
        network=c.get('network', 'valun-testnet-1'),
        claim_kind=c.get('claim_kind', 'endorsement_chain'),
        claim_id=c['claim_id'],
        issuer_handle=c['issuer_handle'],
        spender_handle=c['spender_handle'],
        payee_handle=c['payee_handle'],
        backer_handle=c.get('backer_handle') or 'none',
        amount_micro_credits=amount,
        consideration_micro_credits=c.get('consideration_micro_credits', amount),
        deliverable_sha256=str(c.get('deliverable_sha256', _EMPTY_HASH)).lower(),
        nonce=c.get('nonce') or create_claim_nonce(),
        expires_at=c.get('expires_at') or _default_expiry(),
    )
    return signed(clean, secret, claim_spend_statement, key_field='spender_pubkey', sig_field='signature')


def verify_claim_spend(c, **options):
    if not isinstance(c, dict):
        return False
    if any(not isinstance(k, str) or k not in _CLAIM_SPEND_FIELDS for k in c):
        return False
    if any(k != 'backer_handle' and k not in c for k in _CLAIM_SPEND_FIELDS):
        return False
    if not isinstance(c.get('expires_at'), str) or not _ISO_UTC_RE.fullmatch(c['expires_at']):
        return False
    try:
        exp_ms = expiry(c['expires_at'])
    except (ValueError, KeyError, TypeError, OverflowError, OSError):
        return False
    now_ms = int(time.time() * 1000) if options.get('now_ms') is None else options['now_ms']
    if exp_ms <= now_ms or exp_ms > now_ms + _MAX_CLAIM_LIFETIME_MS:
        return False
    opts = dict(options, now_ms=now_ms)
    return verified(c, claim_spend_statement, key_field='spender_pubkey', sig_field='signature', **opts)


encode_claim_header = encode_tab_header
decode_claim_header = decode_tab_header

# Wave 73: request commitments for the metered audit tool (POST /pilot/v1/tabs/tools/audit). A voucher's or claim's
# deliverable_sha256 binds the payment to exactly one request, as the server recomputes it:
#   diff mode:   sha256(canonical_ascii({diff_sha256, focus, tier}))
#   pr_ref mode: sha256(canonical_ascii({focus, pr_ref, tier}))
# JavaScript twin: js/src/tab.js (normalizePrRef, cleanTabAuditFocus, tabAuditRequestSha256).
TAB_AUDIT_TIERS = ('fast', 'deep')
TAB_AUDIT_FOCUS_MAX = 200
_PR_REF_MAX = 200
_PR_NUMBER_MAX = 10_000_000
_PR_URL_RE = re.compile(r'https://github\.com/([A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100})/pull/([1-9][0-9]{0,7})/?')
_PR_SHORT_RE = re.compile(r'([A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100})#([1-9][0-9]{0,7})')
# JavaScript's \s and String.prototype.trim set, spelled out (Python's \s differs: U+0085 in, U+FEFF out).
_FOCUS_SPACE = ('\t\n\x0b\x0c\r \xa0\U00001680\U00002000-\U0000200a\U00002028\U00002029\U0000202f\U0000205f'
                '\U00003000\U0000feff')
_FOCUS_SPACE_RUN_RE = re.compile('[' + _FOCUS_SPACE + ']+')
_FOCUS_TRIM_RE = re.compile('^[' + _FOCUS_SPACE + ']+|[' + _FOCUS_SPACE + r']+\Z')
_FOCUS_LONE_SURROGATE_RE = re.compile('[\U0000d800-\U0000dfff]')
_FOCUS_BIDI_RE = re.compile('[\U0000202a-\U0000202e\U00002066-\U00002069\U0000061c]')
_FOCUS_CONTROL_RUN_RE = re.compile('[\x00-\x1f\x7f]+')
_FOCUS_HEX64_RE = re.compile(r'(?<![A-Za-z0-9_])[0-9A-Fa-f]{64}(?![A-Za-z0-9_])')


def normalize_pr_ref(ref):
    """'owner/repo#N' (repo lowercased) from 'owner/repo#N' or 'https://github.com/owner/repo/pull/N'; the server's
    parsePrRef rules: at most 200 characters, no '.'/'..' segment, 1 <= N <= 10000000. ValueError on anything else."""
    if not isinstance(ref, str) or len(ref) > _PR_REF_MAX:
        raise ValueError('invalid pr_ref: use owner/repo#N or https://github.com/owner/repo/pull/N')
    m = _PR_URL_RE.fullmatch(ref) or _PR_SHORT_RE.fullmatch(ref)
    if not m or any(s in ('.', '..') for s in m.group(1).split('/')):
        raise ValueError('invalid pr_ref: use owner/repo#N or https://github.com/owner/repo/pull/N')
    n = int(m.group(2))
    if not 1 <= n <= _PR_NUMBER_MAX:
        raise ValueError('invalid pr_ref: use owner/repo#N or https://github.com/owner/repo/pull/N')
    return f'{m.group(1).lower()}#{n}'


def clean_tab_audit_focus(focus):
    """The audit focus exactly as the CLIs send (and commit to) it: lone surrogates as U+FFFD, bidi controls removed,
    control characters and whitespace runs as one space, trimmed, 64-hex runs redacted, cut to 200 UTF-16 units without
    splitting a character, trimmed again. Idempotent; '' for anything that is not a non-empty string."""
    if not isinstance(focus, str) or not focus:
        return ''
    s = _FOCUS_LONE_SURROGATE_RE.sub('\U0000fffd', focus)
    s = _FOCUS_BIDI_RE.sub('', s)
    s = _FOCUS_CONTROL_RUN_RE.sub(' ', s)
    s = _FOCUS_SPACE_RUN_RE.sub(' ', s)
    s = _FOCUS_TRIM_RE.sub('', s)
    s = _FOCUS_HEX64_RE.sub('[REDACTED]', s)
    out, units = [], 0
    for ch in s:
        width = 2 if ord(ch) > 0xFFFF else 1
        if units + width > TAB_AUDIT_FOCUS_MAX:
            break
        out.append(ch)
        units += width
    return _FOCUS_TRIM_RE.sub('', ''.join(out))


def tab_audit_request_sha256(request=None, **kwargs):
    """The deliverable_sha256 a voucher or claim spend must carry for one audit request: tier ('fast' default), focus
    ('' default: the exact string sent), and one of diff (text), diff_sha256 (64 lowercase hex) or pr_ref. Takes a
    dict like the JavaScript twin's object, keyword arguments, or both."""
    if request is not None and not isinstance(request, dict):
        raise ValueError('invalid tab audit request')
    r = dict(request or {}, **kwargs)

    def has(key):
        return r.get(key) is not None

    tier = r['tier'] if has('tier') else 'fast'
    if not isinstance(tier, str) or tier not in TAB_AUDIT_TIERS:
        raise ValueError('invalid tier')
    focus = r['focus'] if has('focus') else ''
    if not isinstance(focus, str):
        raise ValueError('invalid focus')
    if has('pr_ref'):
        if has('diff') or has('diff_sha256'):
            raise ValueError('pr_ref cannot be combined with diff or diff_sha256')
        return sha256(canonical({'focus': focus, 'pr_ref': normalize_pr_ref(r['pr_ref']), 'tier': tier}))
    if has('diff') and has('diff_sha256'):
        raise ValueError('pass diff or diff_sha256, not both')
    if has('diff'):
        if not isinstance(r['diff'], str):
            raise ValueError('invalid diff')
        diff_sha = sha256(r['diff'])
    elif has('diff_sha256'):
        diff_sha = hex_value(r['diff_sha256'], 32)
    else:
        raise ValueError('tab audit request needs diff, diff_sha256, or pr_ref')
    return sha256(canonical({'diff_sha256': diff_sha, 'focus': focus, 'tier': tier}))


def _receipt(v, digest):
    return dict(protocol='valun-deliverable/1', network=v['network'], tab_id=v['tab_id'], call_seq=v['call_seq'],
                cumulative_amount=v['cumulative_amount'], deliverable_sha256=digest)


def _pk_of(v):
    return v.get('payer_pubkey', v.get('pubkey'))


def _default_store(network, payee_handle):
    key = f'{network}:{payee_handle}'
    with _STATE_LOCK:
        if key not in _DEFAULT_STORES:
            _DEFAULT_STORES[key] = {}
        return _DEFAULT_STORES[key]


def with_valun_tab(handler, *, store=None, payer_public_key=None, resolve_payer=None, resolve_spender=None,
                   accepted_backers=None, accepted_issuers=None, accept_transferable_claims=False,
                   verify_claim=None, compute_request_digest=None, expected_deliverable_sha=None,
                   mode='tool', now_ms=None, **options):
    challenge = create_tab_challenge(options)
    store = _default_store(challenge['network'], challenge['payee_handle']) if store is None else store
    if not isinstance(payer_public_key, str) and not callable(resolve_payer) and not callable(resolve_spender):
        raise ValueError('payer_public_key, resolve_payer, or resolve_spender is required')
    if accept_transferable_claims and not callable(verify_claim):
        raise ValueError('verify_claim is required when accept_transferable_claims is True')
    if mode not in ('tool', 'http'):
        raise ValueError('invalid mode')

    def put(key, value):
        if hasattr(store, 'set'):
            store.set(key, value)
        else:
            store[key] = value

    def remove(key):
        if hasattr(store, 'delete'):
            store.delete(key)
        elif hasattr(store, 'pop'):
            store.pop(key, None)
        elif key in store:
            del store[key]

    def lock(key):
        return store.with_lock(key) if hasattr(store, 'with_lock') else _STATE_LOCK

    def _parse_claim_decision(decision, claim):
        if decision is True:
            return claim['amount_micro_credits']
        if isinstance(decision, dict) and decision.get('ok') is True:
            cap = decision.get('max_amount_micro_credits')
            if isinstance(cap, int) and not isinstance(cap, bool) and cap >= claim['amount_micro_credits']:
                return cap
        raise ValueError('claim policy refused')

    def _begin_claim_validate(ctx_map):
        raw_headers = ctx_map.get('headers')
        headers = raw_headers if isinstance(raw_headers, dict) else {}
        claim_header = headers.get('x-valun-claim') or headers.get('X-Valun-Claim')
        if claim_header is not None:
            if not isinstance(claim_header, str):
                raise ValueError('invalid claim header')
            c = decode_claim_header(claim_header) if claim_header else None
        else:
            c = ctx_map.get('claim')
        if c is None:
            return None
        if not isinstance(c, dict):
            raise ValueError('invalid claim')
        resolver = resolve_spender or resolve_payer
        key = resolver(c['spender_handle']) if resolver else payer_public_key
        now_val = now_ms() if callable(now_ms) else now_ms
        if not key or not verify_claim_spend(c, public_key=key, now_ms=now_val):
            raise ValueError('invalid claim')
        if c['network'] != challenge['network'] or c['payee_handle'] != challenge['payee_handle']:
            raise ValueError('challenge mismatch')
        if challenge.get('expires_at') and expiry(c['expires_at']) > expiry(challenge['expires_at']):
            raise ValueError('claim expires after challenge')
        if c['consideration_micro_credits'] < challenge['unit_price']:
            raise ValueError('underpriced claim')
        if callable(compute_request_digest):
            expected_digest = compute_request_digest(ctx_map)
            if not isinstance(expected_digest, str) or c['deliverable_sha256'] != expected_digest.lower():
                raise ValueError('request digest mismatch')
        elif isinstance(expected_deliverable_sha, str) and c['deliverable_sha256'] != expected_deliverable_sha.lower():
            raise ValueError('request digest mismatch')
        if accepted_backers is not None and (c.get('backer_handle') or 'none') not in accepted_backers:
            raise ValueError('backer refused')
        if accepted_issuers is not None and c['issuer_handle'] not in accepted_issuers:
            raise ValueError('issuer refused')
        return c

    def _commit_claim_lock(c, claim_cap):
        store_key = f"claim:{c['nonce']}"
        spent_key = f"claim_spent:{c['claim_kind']}:{c['claim_id']}"
        with lock(spent_key):
            if store.get(store_key) is not None:
                return None, None, dict(status=402, challenge=challenge, error='replay_nonce')
            prior_spent = store.get(spent_key) or 0
            if not isinstance(prior_spent, int) or isinstance(prior_spent, bool) or prior_spent < 0 or prior_spent + c['amount_micro_credits'] > claim_cap:
                return None, None, dict(status=402, challenge=challenge, error='insufficient_claim_balance')
            put(store_key, dict(c, _pending=True))
            put(spent_key, prior_spent + c['amount_micro_credits'])
        return dict(c, _is_claim=True, _store_key=store_key, _spent_key=spent_key, _prior_spent=prior_spent), None, None

    def begin(ctx):
        ctx_map = ctx if isinstance(ctx, dict) else {}
        raw_headers = ctx_map.get('headers')
        headers = raw_headers if isinstance(raw_headers, dict) else {}
        header = headers.get('x-valun-tab') or headers.get('X-Valun-Tab')
        claim_header = headers.get('x-valun-claim') or headers.get('X-Valun-Claim')
        has_tab = (isinstance(header, str) and len(header) > 0) or (ctx_map.get('voucher') is not None)
        has_claim = (isinstance(claim_header, str) and len(claim_header) > 0) or (ctx_map.get('claim') is not None)
        if has_tab and has_claim:
            return None, None, dict(status=402, challenge=challenge, error='ambiguous_payment_header')
        if has_claim and accept_transferable_claims:
            try:
                c = _begin_claim_validate(ctx_map)
                if c is None:
                    return None, None, dict(status=402, challenge=challenge)
                decision = verify_claim(c)
                if inspect.isawaitable(decision):
                    if hasattr(decision, 'close'):
                        decision.close()
                    raise ValueError('async verify_claim requires async handler')
                claim_cap = _parse_claim_decision(decision, c)
            except (ValueError, KeyError, TypeError, AttributeError):
                return None, None, dict(status=402, challenge=challenge, error='invalid_claim_spend')
            return _commit_claim_lock(c, claim_cap)
        try:
            if header is not None:
                if not isinstance(header, str):
                    raise ValueError('invalid tab header')
                v = decode_tab_header(header) if header else None
            else:
                v = ctx_map.get('voucher')
            if v is None:
                return None, None, dict(status=402, challenge=challenge)
            if not isinstance(v, dict):
                raise ValueError('invalid voucher')
            key = resolve_payer(v['payer_handle']) if resolve_payer else payer_public_key
            if not key or not verify_tab_voucher(v, public_key=key, now_ms=now_ms() if callable(now_ms) else now_ms):
                raise ValueError('invalid voucher')
            if any(v[k] != challenge[k] for k in ('network', 'payee_handle', 'unit_price', 'mandate_cap', 'expires_at')):
                raise ValueError('challenge mismatch')
            if accepted_backers is not None and (v.get('backer_handle') or 'none') not in accepted_backers:
                raise ValueError('backer refused')
        except (ValueError, KeyError, TypeError, AttributeError):
            return None, None, dict(status=402, challenge=challenge, error='invalid_voucher')
        with lock(v['tab_id']):
            prev = store.get(v['tab_id'])
            bad = (prev and (prev.get('_pending') or _pk_of(v) != _pk_of(prev) or v['payer_handle'] != prev['payer_handle']
                   or v['call_seq'] <= prev['call_seq'] or v['cumulative_amount'] < prev['cumulative_amount'] + v['unit_price']
                   or v['deliverable_sha256'] != prev['deliverable_sha256']))
            bad = bad or (not prev and (v['call_seq'] != 1 or v['cumulative_amount'] != v['unit_price'] or v['deliverable_sha256'] != _EMPTY_HASH))
            if bad:
                return None, None, dict(status=402, challenge=challenge, error='replay_or_rollback')
            put(v['tab_id'], dict(v, _pending=True))
        return v, prev, None

    def rollback(v, prev):
        if v.get('_is_claim'):
            with lock(v['_spent_key']):
                remove(v['_store_key'])
                if v.get('_prior_spent', 0) == 0:
                    remove(v['_spent_key'])
                else:
                    put(v['_spent_key'], v['_prior_spent'])
            return
        with lock(v['tab_id']):
            if prev is None:
                remove(v['tab_id'])
            else:
                put(v['tab_id'], prev)

    def finish(v, result, digest=None):
        digest = sha256(canonical(result)) if digest is None else digest
        if v.get('_is_claim'):
            clean = {k: val for k, val in v.items() if not k.startswith('_')}
            r = dict(protocol='valun-deliverable/1', network=clean['network'], tab_id=clean['nonce'],
                     call_seq=1, cumulative_amount=clean['consideration_micro_credits'], deliverable_sha256=digest)
            # RT70-04: Preserve the signed claim untouched so verify_claim_spend(stored) stays True; store receipt separately.
            with lock(v['_spent_key']):
                put(v['_store_key'], clean)
                put(f"claim_receipt:{clean['nonce']}", r)
            return dict(status=200, payment_mode='transferable_claim', result=result, receipt=r)
        with lock(v['tab_id']):
            put(v['tab_id'], dict(v, deliverable_sha256=digest))
        return dict(status=200, result=result, receipt=_receipt(v, digest))

    if inspect.iscoroutinefunction(handler):
        if mode != 'tool':
            raise ValueError('async HTTP adapter unsupported; use tool mode')

        async def async_wrapped(value, ctx=None):
            ctx = ctx if isinstance(ctx, dict) else {}
            raw_headers = ctx.get('headers')
            headers = raw_headers if isinstance(raw_headers, dict) else {}
            header = headers.get('x-valun-tab') or headers.get('X-Valun-Tab')
            claim_header = headers.get('x-valun-claim') or headers.get('X-Valun-Claim')
            has_tab = (isinstance(header, str) and len(header) > 0) or (ctx.get('voucher') is not None)
            has_claim = (isinstance(claim_header, str) and len(claim_header) > 0) or (ctx.get('claim') is not None)
            if has_tab and has_claim:
                return dict(status=402, challenge=challenge, error='ambiguous_payment_header')
            if has_claim and accept_transferable_claims:
                try:
                    c = _begin_claim_validate(ctx)
                    if c is None:
                        return dict(status=402, challenge=challenge)
                    decision = verify_claim(c)
                    if inspect.isawaitable(decision):
                        decision = await decision
                    claim_cap = _parse_claim_decision(decision, c)
                except (ValueError, KeyError, TypeError, AttributeError):
                    return dict(status=402, challenge=challenge, error='invalid_claim_spend')
                v, prev, error = _commit_claim_lock(c, claim_cap)
            else:
                v, prev, error = begin(ctx)
            if error:
                return error
            try:
                res = await handler(value, ctx)
            except Exception:
                rollback(v, prev)
                raise
            return finish(v, res)
        return async_wrapped

    def wrapped(value, ctx=None):
        if mode == 'http':
            v, prev, error = begin({'headers': dict(value.headers) if hasattr(value, 'headers') and value.headers is not None else {}})
            if error:
                answer = error
            else:
                try:
                    answer = finish(v, handler(value))
                except Exception:
                    rollback(v, prev)
                    raise
            body = canonical(answer['result'] if not error else answer).encode()
            value.send_response(answer['status'])
            value.send_header('Content-Type', 'application/json')
            value.send_header('Content-Length', str(len(body)))
            if error:
                value.send_header('WWW-Authenticate', 'ValunTab realm="valun-tab-challenge/1"')
            else:
                value.send_header('X-Valun-Deliverable', encode_tab_header(answer['receipt']))
            value.end_headers()
            value.wfile.write(body)
            return None
        ctx = ctx if isinstance(ctx, dict) else {}
        v, prev, error = begin(ctx)
        if error:
            return error
        try:
            res = handler(value, ctx)
        except Exception:
            rollback(v, prev)
            raise
        return finish(v, res)
    return wrapped


class TabClient:
    def __init__(self, *, secret, challenge, payer_handle, mandate_cap=None, backer_handle='none', schema_check=None):
        self.secret, self.challenge, self.payer_handle = secret, create_tab_challenge(challenge), text(payer_handle)
        self.mandate_cap = integer(self.challenge['mandate_cap'] if mandate_cap is None else mandate_cap, 'mandate_cap', 1)
        self.backer_handle, self.schema_check = backer_handle, schema_check
        self.tab_id = self.challenge['tab_id']
        self.call_seq = self.cumulative_amount = 0
        self.deliverable_sha256 = _EMPTY_HASH
        self.last_voucher = None
        self._lock = threading.Lock()

    def _next(self):
        amount = self.cumulative_amount + self.challenge['unit_price']
        if amount > min(self.mandate_cap, self.challenge['mandate_cap']):
            raise ValueError('mandate cap exceeded')
        return sign_tab_voucher(dict(
            self.challenge, payer_handle=self.payer_handle, backer_handle=self.backer_handle,
            call_seq=self.call_seq + 1, cumulative_amount=amount, deliverable_sha256=self.deliverable_sha256,
        ), self.secret)

    def _accept(self, response, voucher):
        if response['status'] != 200:
            raise ValueError(response.get('error', 'tab payment refused'))
        r = response.get('receipt')
        if r != _receipt(voucher, sha256(canonical(response['result']))):
            raise ValueError('invalid deliverable receipt')
        self.call_seq, self.cumulative_amount = voucher['call_seq'], voucher['cumulative_amount']
        self.deliverable_sha256 = r['deliverable_sha256']
        self.last_voucher = voucher
        return response

    def call(self, transport, value=None, ctx=None):
        if not self._lock.acquire(blocking=False):
            raise ValueError('tab call already in progress')
        try:
            v = self._next()
            context = dict(ctx or {}, voucher=v, headers=dict((ctx or {}).get('headers', {}), **{'X-Valun-Tab': encode_tab_header(v)}))
            response = transport(value, context)
            if self.schema_check and not self.schema_check(response.get('result')):
                raise ValueError('schema check failed')
            return self._accept(response, v)
        finally:
            self._lock.release()

    async def acall(self, transport, value=None, ctx=None):
        if not self._lock.acquire(blocking=False):
            raise ValueError('tab call already in progress')
        try:
            v = self._next()
            context = dict(ctx or {}, voucher=v, headers=dict((ctx or {}).get('headers', {}), **{'X-Valun-Tab': encode_tab_header(v)}))
            response = await transport(value, context)
            if self.schema_check:
                check = self.schema_check(response.get('result'))
                if inspect.isawaitable(check):
                    check = await check
                if not check:
                    raise ValueError('schema check failed')
            return self._accept(response, v)
        finally:
            self._lock.release()
