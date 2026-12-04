/** Shared Wave 57 wire rules: browser-safe, zero Node built-ins, ASCII statement fields, safe integers. */
import {publicKey, sign, verify} from './basis.js';
import {sha256 as sha256Bytes} from './sha256.js';
import {bytesToHex, hexToBytes, utf8} from './bytes.js';

export function text(value, name = 'field') {
  if (typeof value !== 'string' || !/^[\x21-\x7e]{1,256}$/.test(value)) throw new Error(`invalid ${name}`);
  return value;
}
export function integer(value, name = 'amount', min = 0) {
  if (!Number.isSafeInteger(value) || value < min) throw new Error(`invalid ${name}`);
  return value;
}
export function hex(value, bytes = 32) {
  if (typeof value !== 'string' || !new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value)) throw new Error('invalid hex');
  return value;
}
const MAX_EPOCH_SECONDS = 8_640_000_000_000;
export function expiry(value) {
  if (typeof value === 'number') {
    const secs = integer(value, 'expires_at', 1);
    if (secs > MAX_EPOCH_SECONDS) throw new Error('invalid expires_at');
    return secs * 1000;
  }
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value)) throw new Error('invalid expires_at');
  const n = Date.parse(value);
  if (!Number.isFinite(n)) throw new Error('invalid expires_at');
  const iso = new Date(n).toISOString();
  if (iso !== value && iso.replace('.000Z', 'Z') !== value) throw new Error('invalid expires_at');
  return n;
}
export function statement(protocol, fields) { return [protocol, ...fields].join('\n'); }
const ascii = s => JSON.stringify(s).replace(/[\u007f-\uffff]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
export function canonical(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') return ascii(value);
  if (typeof value === 'number') { if (!Number.isSafeInteger(value)) throw new Error('JSON numbers must be safe integers'); return String(value); }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && Object.getPrototypeOf(value) === Object.prototype) return '{' + Object.keys(value).sort().map(k => ascii(k) + ':' + canonical(value[k])).join(',') + '}';
  throw new Error('invalid JSON value');
}
export const sha256 = value => bytesToHex(sha256Bytes(typeof value === 'string' ? utf8(value) : value));
export function signed(body, secret, makeStatement, {keyField = 'pubkey', sigField = 'signature'} = {}) {
  const key = typeof secret === 'string' ? hexToBytes(hex(secret)) : secret;
  const message = utf8(makeStatement(body));
  return {
    ...body,
    [keyField]: bytesToHex(publicKey(key)),
    [sigField]: bytesToHex(sign(message, key)),
  };
}
export function verified(body, makeStatement, {publicKey: expected, nowMs = Date.now(), keyField = 'pubkey', sigField = 'signature'} = {}) {
  try {
    const pk = body[keyField] ?? body.pubkey;
    const sig = body[sigField] ?? body.signature;
    if (expected !== undefined && pk !== expected) return false;
    if (body.expires_at !== undefined && expiry(body.expires_at) <= nowMs) return false;
    return verify(hexToBytes(hex(sig, 65)), utf8(makeStatement(body)), hexToBytes(hex(pk, 33)));
  } catch { return false; }
}
