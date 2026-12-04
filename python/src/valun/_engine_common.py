"""Shared Wave 57 wire rules; mirrored by js/src/engine_common.js."""
import datetime
import hashlib
import json
import re
import time
from . import basis


def text(value, name='field'):
    if not isinstance(value, str) or not re.fullmatch(r'[\x21-\x7e]{1,256}', value):
        raise ValueError('invalid ' + name)
    return value


def integer(value, name='amount', minimum=0):
    if type(value) is not int or not minimum <= value <= 9007199254740991:
        raise ValueError('invalid ' + name)
    return value


def hex_value(value, size=32):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{%d}' % (size * 2), value):
        raise ValueError('invalid hex')
    return value


_MAX_EPOCH_SECONDS = 8_640_000_000_000
_EPOCH_UTC = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def expiry(value):
    if type(value) is int:
        secs = integer(value, 'expires_at', 1)
        if secs > _MAX_EPOCH_SECONDS:
            raise ValueError('invalid expires_at')
        return secs * 1000
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z', value):
        raise ValueError('invalid expires_at')
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
    dt = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    delta = dt - _EPOCH_UTC
    return (delta.days * 86400 + delta.seconds) * 1000 + (delta.microseconds // 1000)


def statement(protocol, fields):
    return '\n'.join([protocol] + [str(v) for v in fields])


def canonical(value):
    def clean(v):
        if v is None or isinstance(v, (str, bool)):
            return v
        if isinstance(v, (int, float)):
            if not -9007199254740991 <= v <= 9007199254740991 or int(v) != v:
                raise ValueError('JSON numbers must be safe integers')
            return int(v)
        if isinstance(v, list):
            return [clean(x) for x in v]
        if isinstance(v, dict) and all(isinstance(k, str) for k in v):
            return {k: clean(v[k]) for k in sorted(v, key=lambda s: s.encode('utf-16-be', 'surrogatepass'))}
        raise ValueError('invalid JSON value')
    return json.dumps(clean(value), ensure_ascii=True, separators=(',', ':'))


def sha256(value):
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


def signed(body, secret, make_statement, *, key_field='pubkey', sig_field='signature'):
    key = bytes.fromhex(hex_value(secret)) if isinstance(secret, str) else secret
    message = make_statement(body).encode()
    out = dict(body)
    out[key_field] = basis.public_key(key).hex()
    out[sig_field] = basis.sign(message, key).hex()
    return out


def verified(body, make_statement, *, public_key=None, now_ms=None, key_field='pubkey', sig_field='signature'):
    try:
        pk = body.get(key_field, body.get('pubkey'))
        sig = body.get(sig_field, body.get('signature'))
        if public_key is not None and pk != public_key:
            return False
        now = time.time() * 1000 if now_ms is None else now_ms
        if 'expires_at' in body and expiry(body['expires_at']) <= now:
            return False
        return basis.verify(bytes.fromhex(hex_value(sig, 65)), make_statement(body).encode(),
                            bytes.fromhex(hex_value(pk, 33)))
    except (ValueError, TypeError, KeyError, OverflowError, OSError):
        return False
