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


def with_valun_tab(handler, *, store=None, payer_public_key=None, resolve_payer=None, accepted_backers=None,
                   mode='tool', now_ms=None, **options):
    challenge = create_tab_challenge(options)
    store = _default_store(challenge['network'], challenge['payee_handle']) if store is None else store
    if not isinstance(payer_public_key, str) and not callable(resolve_payer):
        raise ValueError('payer_public_key or resolve_payer is required')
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

    def begin(ctx):
        try:
            ctx_map = ctx if isinstance(ctx, dict) else {}
            raw_headers = ctx_map.get('headers')
            headers = raw_headers if isinstance(raw_headers, dict) else {}
            header = headers.get('x-valun-tab') or headers.get('X-Valun-Tab')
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
        with lock(v['tab_id']):
            if prev is None:
                remove(v['tab_id'])
            else:
                put(v['tab_id'], prev)

    def finish(v, result, digest=None):
        digest = sha256(canonical(result)) if digest is None else digest
        with lock(v['tab_id']):
            put(v['tab_id'], dict(v, deliverable_sha256=digest))
        return dict(status=200, result=result, receipt=_receipt(v, digest))

    if inspect.iscoroutinefunction(handler):
        if mode != 'tool':
            raise ValueError('async HTTP adapter unsupported; use tool mode')

        async def async_wrapped(value, ctx=None):
            ctx = ctx if isinstance(ctx, dict) else {}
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
