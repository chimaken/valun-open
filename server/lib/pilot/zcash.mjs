// Zcash shielded net-residual settlement helpers (ZIP-321 payment requests,
// 512-byte Orchard/Sapling encrypted memo commitments, and evidence-honest
// viewing-key receipt evaluation). Zero external dependencies, zero custody,
// zero tracker mutation.
import {schnorrVerify, fromHex, utf8} from '../../public/verify.js';
import {PilotError, sha256, canonical, NETWORK} from './core.mjs';
import {safePioneerText} from './gitbills-pioneer.mjs';
import {productNav} from './product-nav.mjs';

export const ZCASH_PROTOCOL = 'valun-zcash-settlement/1';
export const ZCASH_VERIFY_PROTOCOL = 'valun-zcash-verify/2';
export const ZCASH_VERIFY_PROTOCOL_V3 = 'valun-zcash-verify/3';
export const CHAIN_WITNESS_PROTOCOL = 'valun-zcash-chain-witness/1';
export const ZCASH_MEMO_PROTOCOL = 'valun-zcash-memo/1';
export const ZCASH_RAIL_MAINNET = 'zcash-shielded';
export const ZCASH_RAIL_TESTNET = 'zcash-testnet';
export const ZCASH_MEMO_MAX_BYTES = 512;
export const ZATOSHI_PER_ZEC = 100_000_000;
export const MAX_ZATOSHI = 2_100_000_000_000_000; // 21,000,000 ZEC
export const ZCASH_KINDS = Object.freeze([
  'tab_settlement',
  'bounty_redemption',
  'counter_redemption',
  'bond_settlement',
  'loop_residual',
]);
export const ZCASH_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const ZCASH_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': ZCASH_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});
export const ZCASH_JSON_HEADERS = Object.freeze({...ZCASH_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const HASH_RE = /^[0-9a-f]{64}$/;
const REF_RE = /^[a-z0-9][a-z0-9_.:-]{2,63}$/i;
const NETWORK_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const QUERY_KEYS = new Set(['address', 'amount_zatoshi', 'kind', 'ref_id', 'commitment_sha256', 'label', 'format']);

const fail = (code, message, status = 400) => { throw new PilotError(code, message, status); };
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const plain = v => v !== null && typeof v === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const publicText = v => safePioneerText(v).replace(/\b[0-9a-f]{64}\b/gi, '[REDACTED]');
const LONE_SURROGATE_RE = /(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]|[\uD800-\uDBFF](?:[^\uDC00-\uDFFF]|$)/;
const clipCodePoints = (str, max) => Array.from(str).slice(0, max).join('');
const canonicalAscii = v => canonical(v).replace(/[\x7f-\uffff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

export function encodeBech32Address(hrp, data5, encoding = 'bech32m') {
  const constant = encoding === 'bech32' ? BECH32_CONST : BECH32M_CONST;
  const values = [...hrpExpand(hrp), ...data5, 0, 0, 0, 0, 0, 0];
  const mod = (polymod(values) ^ constant) >>> 0;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data5, ...checksum].map(d => BECH32_CHARSET[d]).join('')}`;
}

export function decodeBech32Address(addr) {
  if (typeof addr !== 'string' || addr.length < 14 || addr.length > 512) return null;
  if (addr !== addr.toLowerCase() && addr !== addr.toUpperCase()) return null;
  const lower = addr.toLowerCase();
  const pos = lower.lastIndexOf('1');
  if (pos < 1 || pos + 7 > lower.length) return null;
  const hrp = lower.slice(0, pos), dataPart = lower.slice(pos + 1);
  const data = [];
  for (const ch of dataPart) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx < 0) return null;
    data.push(idx);
  }
  const check = polymod([...hrpExpand(hrp), ...data]);
  const encoding = check === BECH32M_CONST ? 'bech32m' : check === BECH32_CONST ? 'bech32' : null;
  if (!encoding) return null;
  return {hrp, encoding, data5: data.slice(0, -6)};
}

export const ILLUSTRATIVE_TESTNET_UIVK = encodeBech32Address('uivktest', new Array(80).fill(0), 'bech32m');

const VIEWING_KEY_SPECS = Object.freeze({
  uview: {pool: 'unified', key_kind: 'ufvk', network_kind: 'mainnet', encoding: 'bech32m', minLen: 77, maxLen: 600},
  uviewtest: {pool: 'unified', key_kind: 'ufvk', network_kind: 'testnet', encoding: 'bech32m', minLen: 77, maxLen: 600},
  uivk: {pool: 'unified', key_kind: 'uivk', network_kind: 'mainnet', encoding: 'bech32m', minLen: 77, maxLen: 600},
  uivktest: {pool: 'unified', key_kind: 'uivk', network_kind: 'testnet', encoding: 'bech32m', minLen: 77, maxLen: 600},
  zxviews: {pool: 'sapling', key_kind: 'sapling_fvk', network_kind: 'mainnet', encoding: 'bech32', minLen: 50, maxLen: 400},
  zxviewtestsapling: {pool: 'sapling', key_kind: 'sapling_fvk', network_kind: 'testnet', encoding: 'bech32', minLen: 50, maxLen: 400},
  zivks: {pool: 'sapling', key_kind: 'sapling_ivk', network_kind: 'mainnet', encoding: 'bech32', minLen: 50, maxLen: 200},
  zivktestsapling: {pool: 'sapling', key_kind: 'sapling_ivk', network_kind: 'testnet', encoding: 'bech32', minLen: 50, maxLen: 200},
});

const SPENDING_KEY_RE = /^(?:secret-extended-key-(?:main|test|regtest)1[qpzry9x8gf2tvdw0s3jn54khce6mua7l0-9]*|usk(?:test|regtest)?1[qpzry9x8gf2tvdw0s3jn54khce6mua7l0-9]*|zxpriv[a-z0-9]*|zpriv[a-z0-9]*|(?:xprv|tprv|yprv|zprv)[1-9A-HJ-NP-Za-km-z]{20,130}|[5KLc][1-9A-HJ-NP-Za-km-z]{50,51})$/i;
const MNEMONIC_WORD_RE = /^[a-z]{3,12}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIG_RE = /^[0-9a-f]{130}$/;
const SOURCE_RE = /^[a-z0-9][a-z0-9_.:/-]{1,79}$/i;
const FINALITY_STATES = new Set(['unconfirmed', 'provisional', 'finalized', 'reorged_out']);
const MAX_WITNESS_TTL_SECONDS = 7 * 86_400;

export const CHAIN_WITNESS_UNSIGNED_FIELDS = Object.freeze([
  'protocol', 'rail', 'valun_network', 'txid', 'address', 'receiver_fp_sha256',
  'pool', 'action_idx', 'note_cmx', 'observed_zatoshi', 'observed_memo_sha256',
  'decrypted_memo_base64url', 'ref_id', 'kind', 'commitment_sha256',
  'confirmations', 'min_confirmations', 'block_height', 'block_hash',
  'observed_at', 'expires_at', 'witness_source', 'source', 'verified_by_node',
  'finality_state', 'witness_pubkey',
]);
export const CHAIN_WITNESS_ALL_FIELDS = Object.freeze([...CHAIN_WITNESS_UNSIGNED_FIELDS, 'witness_sig', 'envelope_sha256']);

function looksLikeMnemonic(text) {
  const words = text.trim().split(/\s+/);
  return [12, 15, 18, 21, 24].includes(words.length) && words.every(w => MNEMONIC_WORD_RE.test(w));
}

export function validateZcashViewingKey(key, {allowTestnet = true, allowUfvk = true} = {}) {
  if (typeof key !== 'string') fail('invalid_viewing_key', 'Zcash viewing key must be a string.');
  const trimmed = key.trim();
  if (looksLikeMnemonic(trimmed) || SPENDING_KEY_RE.test(trimmed)) {
    fail('spending_key_refused', 'Spending keys and seed phrases are refused by ADR-005; supply an Incoming Viewing Key (uivk1.../zivks1...).');
  }
  if (!trimmed || trimmed !== key || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    fail('invalid_viewing_key', 'Zcash viewing key cannot contain whitespace or control characters.');
  }
  if (/^(?:t1|t3|tm|t2|xpub|ypub|zpub|tpub)[1-9A-HJ-NP-Za-km-z]{20,130}$/.test(trimmed)) {
    fail('transparent_key_refused', 'Transparent or extended public keys are refused; supply a shielded Unified (uivk1.../uview1...) or Sapling viewing key.');
  }
  const decoded = decodeBech32Address(trimmed);
  if (!decoded) fail('invalid_viewing_key', 'Invalid Bech32/Bech32m checksum on Zcash viewing key.');
  const spec = VIEWING_KEY_SPECS[decoded.hrp];
  if (!spec || decoded.encoding !== spec.encoding) {
    fail('invalid_viewing_key', 'Unsupported Zcash viewing key prefix or Bech32 variant.');
  }
  if ((spec.key_kind === 'ufvk' || spec.key_kind === 'sapling_fvk') && !allowUfvk) {
    fail('ufvk_refused_use_uivk', 'Full Viewing Keys expose outgoing payments and spend timing; supply an Incoming Viewing Key (uivk1.../zivks1...) or set allow_ufvk explicitly.');
  }
  if (spec.network_kind === 'testnet' && !allowTestnet) {
    fail('testnet_key_refused', 'Testnet viewing key refused in mainnet-only mode.');
  }
  if (decoded.data5.length < spec.minLen || decoded.data5.length > spec.maxLen) {
    fail('invalid_viewing_key', 'Zcash viewing key payload length out of ZIP-316/ZIP-32 bounds.');
  }
  return {
    pool: spec.pool,
    key_kind: spec.key_kind,
    network_kind: spec.network_kind,
    hrp: decoded.hrp,
    encoding: decoded.encoding,
    key_sha256: sha256(trimmed.toLowerCase()),
  };
}

// Pure zero-dependency RFC 7693 BLAKE2b (with 16-byte personalization) + ZIP-316 F4Jumble inverse (RT65-03).
const B2B_MASK64 = 0xffffffffffffffffn;
const B2B_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const B2B_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

function rotr64(x, n) {
  return ((x >> BigInt(n)) | (x << BigInt(64 - n))) & B2B_MASK64;
}

function readU64LE(bytes, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[off + i]);
  return v;
}

function blake2bPersonal(input, outLen, person16) {
  const h = B2B_IV.slice();
  h[0] ^= 0x01010000n | BigInt(outLen);
  if (person16 && person16.length === 16) {
    h[6] ^= readU64LE(person16, 0);
    h[7] ^= readU64LE(person16, 8);
  }
  const m = new Array(16);
  const v = new Array(16);
  const g = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) & B2B_MASK64;
    v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = (v[c] + v[d]) & B2B_MASK64;
    v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = (v[a] + v[b] + y) & B2B_MASK64;
    v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = (v[c] + v[d]) & B2B_MASK64;
    v[b] = rotr64(v[b] ^ v[c], 63);
  };
  const compress = (block, t, last) => {
    for (let i = 0; i < 16; i++) m[i] = readU64LE(block, i * 8);
    for (let i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = B2B_IV[i]; }
    v[12] ^= BigInt(t) & B2B_MASK64;
    if (last) v[14] ^= B2B_MASK64;
    for (let r = 0; r < 12; r++) {
      const s = B2B_SIGMA[r % 10];
      g(0, 4, 8, 12, m[s[0]], m[s[1]]);
      g(1, 5, 9, 13, m[s[2]], m[s[3]]);
      g(2, 6, 10, 14, m[s[4]], m[s[5]]);
      g(3, 7, 11, 15, m[s[6]], m[s[7]]);
      g(0, 5, 10, 15, m[s[8]], m[s[9]]);
      g(1, 6, 11, 12, m[s[10]], m[s[11]]);
      g(2, 7, 8, 13, m[s[12]], m[s[13]]);
      g(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  };
  const total = input.length;
  let off = 0;
  while (total - off > 128) {
    compress(input.subarray(off, off + 128), off + 128, false);
    off += 128;
  }
  const lastBlock = new Uint8Array(128);
  lastBlock.set(input.subarray(off));
  compress(lastBlock, total, true);
  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    out[i] = Number((h[i >> 3] >> BigInt((i & 7) * 8)) & 0xffn);
  }
  return out;
}

function convertBits(data, fromBits, toBits, pad = false) {
  let acc = 0, bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  const maxAcc = (1 << (fromBits + toBits - 1)) - 1;
  for (const val of data) {
    if (val < 0 || (val >> fromBits)) return null;
    acc = ((acc << fromBits) | val) & maxAcc;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv)) {
    return null;
  }
  return new Uint8Array(ret);
}

function xorInto(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function f4H(round, right, leftLen) {
  const p = new Uint8Array(16);
  p.set(utf8('UA_F4Jumble_H'), 0);
  p[13] = round & 0xff;
  return blake2bPersonal(right, leftLen, p);
}

function f4G(round, left, rightLen) {
  const blocks = Math.ceil(rightLen / 64);
  const out = new Uint8Array(blocks * 64);
  for (let j = 0; j < blocks; j++) {
    const p = new Uint8Array(16);
    p.set(utf8('UA_F4Jumble_G'), 0);
    p[13] = round & 0xff;
    p[14] = j & 0xff;
    p[15] = (j >> 8) & 0xff;
    out.set(blake2bPersonal(left, 64, p), j * 64);
  }
  return out.subarray(0, rightLen);
}

function f4JumbleFwd(plainBytes) {
  if (plainBytes.length < 48 || plainBytes.length > 4_194_368) return null;
  const leftLen = Math.min(64, Math.floor(plainBytes.length / 2));
  const rightLen = plainBytes.length - leftLen;
  let left = plainBytes.subarray(0, leftLen);
  let right = plainBytes.subarray(leftLen);
  right = xorInto(right, f4G(0, left, rightLen));
  left = xorInto(left, f4H(0, right, leftLen));
  right = xorInto(right, f4G(1, left, rightLen));
  left = xorInto(left, f4H(1, right, leftLen));
  const res = new Uint8Array(plainBytes.length);
  res.set(left, 0);
  res.set(right, leftLen);
  return res;
}

function writeCompactSize(n) {
  if (n < 253) return [n];
  if (n <= 0xffff) return [253, n & 0xff, (n >> 8) & 0xff];
  return [254, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff];
}

export function encodeZip316UnifiedAddress(hrp, receivers = [{typecode: 0x03, bytes: new Uint8Array(43)}]) {
  const hrpBytes = utf8(hrp);
  if (hrpBytes.length < 1 || hrpBytes.length > 16) fail('invalid_zcash_address', 'Invalid ZIP-316 HRP length.');
  const parts = [];
  for (const r of receivers) {
    const raw = r.bytes instanceof Uint8Array ? r.bytes : Uint8Array.from(r.bytes || []);
    parts.push(...writeCompactSize(r.typecode), ...writeCompactSize(raw.length), ...raw);
  }
  const trailer = new Uint8Array(16);
  trailer.set(hrpBytes, 0);
  const plainBytes = new Uint8Array(parts.length + 16);
  plainBytes.set(parts, 0);
  plainBytes.set(trailer, parts.length);
  const jumbled = f4JumbleFwd(plainBytes);
  if (!jumbled) fail('invalid_zcash_address', 'ZIP-316 Unified Address payload out of bounds.');
  const data5 = convertBits(jumbled, 8, 5, true);
  return encodeBech32Address(hrp, [...data5], 'bech32m');
}

// Deterministic ZIP-316 F4Jumbled illustrative testnet Unified Address (all-zero
// Orchard receiver placeholder; never spendable, used solely for /zcash page previews).
export const ILLUSTRATIVE_TESTNET_UA = encodeZip316UnifiedAddress('utest', [{typecode: 0x03, bytes: new Uint8Array(43)}]);

function f4JumbleInv(jumbled) {
  if (jumbled.length < 48 || jumbled.length > 4_194_368) return null;
  const leftLen = Math.min(64, Math.floor(jumbled.length / 2));
  const rightLen = jumbled.length - leftLen;
  let left = jumbled.subarray(0, leftLen);
  let right = jumbled.subarray(leftLen);
  left = xorInto(left, f4H(1, right, leftLen));
  right = xorInto(right, f4G(1, left, rightLen));
  left = xorInto(left, f4H(0, right, leftLen));
  right = xorInto(right, f4G(0, left, rightLen));
  const res = new Uint8Array(jumbled.length);
  res.set(left, 0);
  res.set(right, leftLen);
  return res;
}

function readCompactSize(buf, off) {
  if (off >= buf.length) return null;
  const first = buf[off];
  if (first < 253) return [first, off + 1];
  if (first === 253) {
    if (off + 3 > buf.length) return null;
    const val = buf[off + 1] | (buf[off + 2] << 8);
    return val >= 253 ? [val, off + 3] : null;
  }
  if (first === 254) {
    if (off + 5 > buf.length) return null;
    const val = (buf[off + 1] | (buf[off + 2] << 8) | (buf[off + 3] << 16) | (buf[off + 4] << 24)) >>> 0;
    return val > 0xffff ? [val, off + 5] : null;
  }
  return null;
}

function tryParseZip316Receivers(hrp, data5) {
  const raw = convertBits(data5, 5, 8, false);
  if (!raw || raw.length < 48) return null;
  const unjumbled = f4JumbleInv(raw);
  if (!unjumbled) return null;
  const hrpBytes = utf8(hrp);
  if (hrpBytes.length > 16) return null;
  const trailerOff = unjumbled.length - 16;
  for (let i = 0; i < 16; i++) {
    const expected = i < hrpBytes.length ? hrpBytes[i] : 0;
    if (unjumbled[trailerOff + i] !== expected) return null;
  }
  const body = unjumbled.subarray(0, trailerOff);
  let off = 0;
  let prevTc = -1;
  const receivers = [];
  while (off < body.length) {
    const tcRes = readCompactSize(body, off);
    if (!tcRes) return null;
    const [tc, nextOff1] = tcRes;
    const lnRes = readCompactSize(body, nextOff1);
    if (!lnRes) return null;
    const [ln, nextOff2] = lnRes;
    if (nextOff2 + ln > body.length || tc <= prevTc) return null;
    prevTc = tc;
    receivers.push({typecode: tc, bytes: body.subarray(nextOff2, nextOff2 + ln)});
    off = nextOff2 + ln;
  }
  return receivers.length ? receivers : null;
}

export function validateZcashShieldedAddress(address, {allowTestnet = true} = {}) {
  if (typeof address !== 'string') fail('invalid_zcash_address', 'Zcash shielded address must be a string.');
  const trimmed = address.trim();
  if (!trimmed || trimmed !== address || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    fail('invalid_zcash_address', 'Zcash address cannot contain whitespace or control characters.');
  }
  if (/^(?:t1|t3|tm|t2)[1-9A-HJ-NP-Za-km-z]{25,40}$/.test(trimmed)) {
    fail('transparent_address_refused', 'The zcash-shielded rail requires a shielded Unified (u1...) or Sapling (zs1...) address; transparent addresses expose the payment graph.');
  }
  const decoded = decodeBech32Address(trimmed);
  if (!decoded) fail('invalid_zcash_address', 'Invalid Bech32/Bech32m Zcash shielded address checksum.');
  const {hrp, encoding, data5} = decoded;
  if ((hrp === 'u' || hrp === 'utest') && encoding === 'bech32m') {
    if (hrp === 'utest' && !allowTestnet) fail('testnet_address_refused', 'Testnet Zcash address refused in mainnet-only mode.');
    // ZIP-316 Unified Address: >= 48 bytes -> >= 77 5-bit groups.
    if (data5.length < 77 || data5.length > 420) fail('invalid_zcash_address', 'Unified Address payload length out of ZIP-316 bounds.');
    const receivers = tryParseZip316Receivers(hrp, data5);
    if (receivers === null) {
      fail('invalid_zcash_address', 'Malformed ZIP-316 Unified Address F4Jumble or TLV structure.');
    }
    for (const r of receivers) {
      if (r.typecode === 0x00 || r.typecode === 0x01) {
        fail('ua_contains_transparent_receiver', 'Unified Addresses containing transparent P2PKH/P2SH receivers (TLV 0x00/0x01) are refused per ADR-032.');
      }
      if ((r.typecode === 0x02 || r.typecode === 0x03) && r.bytes.length !== 43) {
        fail('invalid_zcash_address', 'Shielded receiver inside Unified Address must be 43 bytes.');
      }
    }
    if (!receivers.some(r => r.typecode === 0x02 || r.typecode === 0x03)) {
      fail('invalid_zcash_address', 'Unified Address contains no Orchard or Sapling shielded receiver.');
    }
    return {address: trimmed.toLowerCase(), pool: 'unified', network_kind: hrp === 'u' ? 'mainnet' : 'testnet', hrp, encoding};
  }
  if ((hrp === 'zs' || hrp === 'ztestsapling') && encoding === 'bech32') {
    if (hrp === 'ztestsapling' && !allowTestnet) fail('testnet_address_refused', 'Testnet Zcash address refused in mainnet-only mode.');
    // ZIP-32 Sapling payment address: 43 bytes -> 69 5-bit groups.
    if (data5.length !== 69) fail('invalid_zcash_address', 'Sapling shielded address must decode to 43 bytes.');
    return {address: trimmed.toLowerCase(), pool: 'sapling', network_kind: hrp === 'zs' ? 'mainnet' : 'testnet', hrp, encoding};
  }
  fail('invalid_zcash_address', 'Unsupported Zcash address prefix or Bech32 variant; use Unified (u1.../utest1...) or Sapling (zs1.../ztestsapling1...).');
}

export function evaluateRpcViewTransactionFixture({rail = ZCASH_RAIL_TESTNET, fixture = {}, observe = {}} = {}) {
  if (!plain(fixture) || !plain(observe)) fail('invalid_fixture', 'Fixture and observe inputs must be JSON objects.');
  const allowTestnet = rail === ZCASH_RAIL_TESTNET;
  if (observe.address !== undefined) validateZcashShieldedAddress(observe.address, {allowTestnet});
  const rawTx = fixture.rawtransaction;
  if (!plain(rawTx)) fail('invalid_fixture', 'Fixture is missing rawtransaction.');
  if (Array.isArray(rawTx.vout) && rawTx.vout.length > 0) {
    fail('transparent_output_refused', 'Transactions with transparent vout outputs are refused on the zcash-shielded rail per ADR-032.');
  }
  const viewTx = fixture.viewtransaction;
  if (!plain(viewTx) || !Array.isArray(viewTx.outputs)) fail('invalid_fixture', 'Fixture is missing viewtransaction.outputs.');
  const incoming = viewTx.outputs.filter(o => plain(o) && o.outgoing === false && (o.pool === 'orchard' || o.pool === 'sapling'));
  if (!incoming.length) fail('no_shielded_output', 'No incoming shielded Orchard or Sapling output observed.');
  return {
    ok: true,
    rail,
    txid: rawTx.txid || observe.txid || null,
    transparent_vout_count: 0,
    incoming_shielded_outputs: incoming.length,
  };
}

export function formatZatoshiToZec(zatoshi) {
  if (!Number.isSafeInteger(zatoshi) || zatoshi < 1 || zatoshi > MAX_ZATOSHI) {
    fail('invalid_amount', 'amount_zatoshi must be an exact integer between 1 and 2100000000000000.');
  }
  const whole = Math.floor(zatoshi / ZATOSHI_PER_ZEC);
  const frac = zatoshi % ZATOSHI_PER_ZEC;
  if (frac === 0) return String(whole);
  const fracStr = String(frac).padStart(8, '0').replace(/0+$/, '');
  return `${whole}.${fracStr}`;
}

export function parseZecToZatoshi(zecStr) {
  if (typeof zecStr !== 'string' || !/^(?:0|[1-9][0-9]{0,7})(?:\.[0-9]{1,8})?$/.test(zecStr)) {
    fail('invalid_amount', 'ZIP-321 ZEC amount must be an unsigned decimal with at most 8 fractional digits.');
  }
  const [w, f = ''] = zecStr.split('.');
  const zatoshi = Number(w) * ZATOSHI_PER_ZEC + Number(f.padEnd(8, '0'));
  if (!Number.isSafeInteger(zatoshi) || zatoshi < 1 || zatoshi > MAX_ZATOSHI) {
    fail('invalid_amount', 'ZIP-321 ZEC amount out of range.');
  }
  return zatoshi;
}

function toBase64Url(bytes) {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(str) {
  if (typeof str !== 'string' || !str || !/^[A-Za-z0-9_-]+$/.test(str) || str.length > 700) {
    fail('invalid_memo', 'ZIP-321 memo must be unpadded base64url text.');
  }
  const padded = str + '='.repeat((4 - (str.length % 4)) % 4);
  const bytes = Buffer.from(padded.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  if (toBase64Url(bytes) !== str) fail('invalid_memo', 'Non-canonical base64url memo encoding.');
  return bytes;
}

export function encodeValunZcashMemo({
  network = NETWORK,
  kind = 'tab_settlement',
  ref_id,
  amount_zatoshi,
  commitment_sha256,
} = {}) {
  if (typeof network !== 'string' || !NETWORK_RE.test(network)) fail('invalid_field', 'Invalid Valun network identifier.');
  if (!ZCASH_KINDS.includes(kind)) fail('invalid_field', `kind must be one of: ${ZCASH_KINDS.join(', ')}.`);
  if (typeof ref_id !== 'string' || !REF_RE.test(ref_id)) fail('invalid_field', 'Invalid ref_id.');
  formatZatoshiToZec(amount_zatoshi);
  if (typeof commitment_sha256 !== 'string' || !HASH_RE.test(commitment_sha256)) {
    fail('invalid_field', 'commitment_sha256 must be 64 lowercase hex characters.');
  }
  const text = [ZCASH_MEMO_PROTOCOL, network, kind, ref_id, String(amount_zatoshi), commitment_sha256].join('\n');
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.length > ZCASH_MEMO_MAX_BYTES) {
    fail('memo_too_large', `Encrypted Zcash memo exceeds ${ZCASH_MEMO_MAX_BYTES} bytes.`);
  }
  return {
    protocol: ZCASH_MEMO_PROTOCOL,
    text,
    byte_length: bytes.length,
    max_bytes: ZCASH_MEMO_MAX_BYTES,
    memo_base64url: toBase64Url(bytes),
    memo_sha256: sha256(text),
  };
}

export function decodeValunZcashMemo(memoBase64Url) {
  const bytes = fromBase64Url(memoBase64Url);
  if (bytes.length > ZCASH_MEMO_MAX_BYTES) fail('memo_too_large', `Encrypted Zcash memo exceeds ${ZCASH_MEMO_MAX_BYTES} bytes.`);
  let text;
  try {
    text = new TextDecoder('utf-8', {fatal: true}).decode(bytes);
  } catch {
    fail('invalid_memo', 'Memo is not valid UTF-8.');
  }
  const parts = text.split('\n');
  if (parts.length !== 6 || parts[0] !== ZCASH_MEMO_PROTOCOL) {
    fail('invalid_memo', 'Memo does not match valun-zcash-memo/1.');
  }
  const [, network, kind, ref_id, amountStr, commitment_sha256] = parts;
  if (!/^[1-9][0-9]{0,15}$/.test(amountStr)) fail('invalid_memo', 'Invalid memo amount_zatoshi.');
  const amount_zatoshi = Number(amountStr);
  let reencoded;
  try {
    reencoded = encodeValunZcashMemo({network, kind, ref_id, amount_zatoshi, commitment_sha256});
  } catch (err) {
    if (err?.code === 'memo_too_large') throw err;
    fail('invalid_memo', err?.message || 'Invalid valun-zcash-memo/1 field.');
  }
  if (reencoded.text !== text) fail('invalid_memo', 'Non-canonical valun-zcash-memo/1 encoding.');
  return {
    protocol: ZCASH_MEMO_PROTOCOL,
    network,
    kind,
    ref_id,
    amount_zatoshi,
    commitment_sha256,
    byte_length: bytes.length,
    memo_base64url: reencoded.memo_base64url,
    memo_sha256: reencoded.memo_sha256,
  };
}

export function buildZcashZip321Uri({
  address,
  amount_zatoshi,
  network = NETWORK,
  kind = 'tab_settlement',
  ref_id,
  commitment_sha256,
  label = '',
  allowTestnet = true,
} = {}) {
  const addrInfo = validateZcashShieldedAddress(address, {allowTestnet});
  const amount_zec = formatZatoshiToZec(amount_zatoshi);
  const memo = encodeValunZcashMemo({network, kind, ref_id, amount_zatoshi, commitment_sha256});
  if (typeof label === 'string' && LONE_SURROGATE_RE.test(label)) {
    fail('invalid_field', 'ZIP-321 label cannot contain lone UTF-16 surrogates.');
  }
  const cleanLabel = typeof label === 'string' ? clipCodePoints(label.replace(/[\x00-\x1f\x7f]/g, '').trim(), 80) : '';
  const params = [`amount=${amount_zec}`, `memo=${memo.memo_base64url}`];
  if (cleanLabel) params.push(`label=${encodeURIComponent(cleanLabel)}`);
  const uri = `zcash:${addrInfo.address}?${params.join('&')}`;
  return {
    protocol: ZCASH_PROTOCOL,
    rail: addrInfo.network_kind === 'mainnet' ? ZCASH_RAIL_MAINNET : ZCASH_RAIL_TESTNET,
    status: 'zip321_request_ready',
    settlement_verified: false,
    tracker_mutated: false,
    address: addrInfo.address,
    pool: addrInfo.pool,
    network_kind: addrInfo.network_kind,
    amount_zatoshi,
    amount_zec,
    memo,
    zip321_uri: uri,
    evidence_notice: 'A ZIP-321 payment request URI is an unsigned instruction for a non-custodial Zcash wallet (Zashi, Zingo, YWallet). Generating it never moves funds or proves settlement.',
  };
}

export function parseZcashZip321Uri(uri, {allowTestnet = true} = {}) {
  if (typeof uri !== 'string' || !uri.startsWith('zcash:') || uri.length > 2048) {
    fail('invalid_zip321_uri', 'URI must start with zcash: and be <= 2048 chars.');
  }
  const rest = uri.slice(6);
  const qIdx = rest.indexOf('?');
  if (qIdx < 1) fail('invalid_zip321_uri', 'ZIP-321 URI must include amount and memo query parameters.');
  const rawAddr = rest.slice(0, qIdx), query = rest.slice(qIdx + 1);
  const addrInfo = validateZcashShieldedAddress(rawAddr, {allowTestnet});
  const seen = new Set(), fields = {};
  for (const part of query.split('&')) {
    if (!part) continue;
    const eq = part.indexOf('=');
    if (eq < 1) fail('invalid_zip321_uri', 'Malformed query parameter in ZIP-321 URI.');
    const k = part.slice(0, eq), v = part.slice(eq + 1);
    if (seen.has(k)) fail('invalid_zip321_uri', `Duplicate ZIP-321 parameter: ${k}.`);
    seen.add(k);
    fields[k] = v;
  }
  if (!fields.amount || !fields.memo) fail('invalid_zip321_uri', 'ZIP-321 URI must contain amount and memo.');
  const amount_zatoshi = parseZecToZatoshi(fields.amount);
  const memo = decodeValunZcashMemo(fields.memo);
  if (memo.amount_zatoshi !== amount_zatoshi) {
    fail('amount_mismatch', 'ZIP-321 amount does not match amount_zatoshi committed inside encrypted memo.');
  }
  let label = '';
  if (fields.label) {
    try {
      label = decodeURIComponent(fields.label);
    } catch {
      fail('invalid_zip321_uri', 'Malformed percent-encoding in ZIP-321 label.');
    }
  }
  return {
    protocol: ZCASH_PROTOCOL,
    rail: addrInfo.network_kind === 'mainnet' ? ZCASH_RAIL_MAINNET : ZCASH_RAIL_TESTNET,
    address: addrInfo.address,
    pool: addrInfo.pool,
    network_kind: addrInfo.network_kind,
    amount_zatoshi,
    amount_zec: formatZatoshiToZec(amount_zatoshi),
    memo,
    label,
  };
}

export function evaluateZcashSettlementReceipt(receipt) {
  if (!plain(receipt)) fail('invalid_receipt', 'Zcash settlement receipt must be an object.');
  const addrInfo = validateZcashShieldedAddress(receipt.address, {allowTestnet: true});
  const required_zatoshi = receipt.required_zatoshi;
  formatZatoshiToZec(required_zatoshi);
  if (typeof receipt.expected_memo_sha256 !== 'string' || !HASH_RE.test(receipt.expected_memo_sha256)) {
    fail('invalid_receipt', 'expected_memo_sha256 must be 64 lowercase hex characters.');
  }
  const txid = receipt.txid ?? null;
  if (txid !== null && (typeof txid !== 'string' || !HASH_RE.test(txid))) {
    fail('invalid_receipt', 'txid must be 64 lowercase hex characters when supplied.');
  }
  if (!txid) {
    return {
      protocol: ZCASH_PROTOCOL,
      status: 'zip321_request_ready',
      settlement_verified: false,
      tracker_mutated: false,
      address: addrInfo.address,
      reason: 'No shielded txid recorded yet.',
    };
  }
  const att = receipt.viewing_key_attestation;
  const verified = plain(att)
    && att.verifier_mode === 'viewing_key_or_zip311'
    && att.txid === txid
    && typeof att.address === 'string' && att.address.toLowerCase() === addrInfo.address
    && Number.isSafeInteger(att.observed_zatoshi) && att.observed_zatoshi >= required_zatoshi
    && att.observed_memo_sha256 === receipt.expected_memo_sha256
    && Number.isSafeInteger(att.confirmations) && att.confirmations >= 1;
  return {
    protocol: ZCASH_PROTOCOL,
    status: verified ? 'verified_by_viewing_key' : 'txid_declared_unverified',
    settlement_verified: verified,
    tracker_mutated: false,
    txid,
    address: addrInfo.address,
    reason: verified
      ? 'Independent viewing-key / ZIP-311 payment disclosure confirmed amount, recipient, memo commitment, and >=1 confirmation.'
      : 'A declared txid without independent viewing-key or ZIP-311 disclosure verification is unverified.',
  };
}

export function chainWitnessSigningStatement(unsignedBody) {
  const cleanBody = {...unsignedBody};
  delete cleanBody.witness_sig;
  delete cleanBody.envelope_sha256;
  const bodyDigest = sha256(canonicalAscii(cleanBody));
  return [
    CHAIN_WITNESS_PROTOCOL,
    String(unsignedBody.rail),
    String(unsignedBody.valun_network),
    String(unsignedBody.witness_source),
    String(unsignedBody.txid),
    String(unsignedBody.address),
    String(unsignedBody.receiver_fp_sha256),
    String(unsignedBody.pool),
    String(unsignedBody.action_idx),
    String(unsignedBody.note_cmx),
    String(unsignedBody.observed_zatoshi),
    String(unsignedBody.observed_memo_sha256),
    String(unsignedBody.decrypted_memo_base64url),
    String(unsignedBody.ref_id),
    String(unsignedBody.kind),
    String(unsignedBody.commitment_sha256),
    String(unsignedBody.confirmations),
    String(unsignedBody.min_confirmations),
    String(unsignedBody.block_height),
    String(unsignedBody.block_hash || ''),
    String(unsignedBody.observed_at),
    String(unsignedBody.expires_at),
    unsignedBody.verified_by_node ? 'true' : 'false',
    String(unsignedBody.finality_state),
    String(unsignedBody.witness_pubkey),
    bodyDigest,
  ].join('\n');
}

function normalizeTrustedPubkeys(list) {
  if (list === undefined || list === null) return new Set();
  if (!Array.isArray(list)) fail('invalid_trusted_pubkeys', 'trusted_witness_pubkeys must be an array of compressed secp256k1 hex pubkeys.');
  const set = new Set();
  for (const pk of list) {
    if (typeof pk !== 'string' || !PUBKEY_RE.test(pk)) {
      fail('invalid_trusted_pubkeys', `Invalid trusted witness pubkey: ${String(pk)}.`);
    }
    set.add(pk);
  }
  return set;
}

export function verifyZcashChainWitnessEnvelope(envelope, {trustedWitnessPubkeys = [], now = null} = {}) {
  const pinnedSet = normalizeTrustedPubkeys(trustedWitnessPubkeys);
  if (!plain(envelope)) {
    return {ok: false, status: 'verification_failed', settlement_verified: false, valid_signature: false, pinned: false, witness_pubkey: null, finality_state: null, decoded_memo: null, failures: ['invalid_chain_witness']};
  }
  if (envelope.protocol !== CHAIN_WITNESS_PROTOCOL || !Object.hasOwn(envelope, 'witness_sig')) {
    return {ok: false, status: 'verification_failed', settlement_verified: false, valid_signature: false, pinned: false, witness_pubkey: null, finality_state: null, decoded_memo: null, failures: ['unsigned_legacy_chain_witness_refused']};
  }
  const keys = Object.keys(envelope);
  if (keys.length !== CHAIN_WITNESS_ALL_FIELDS.length || CHAIN_WITNESS_ALL_FIELDS.some(k => !Object.hasOwn(envelope, k))) {
    return {ok: false, status: 'verification_failed', settlement_verified: false, valid_signature: false, pinned: false, witness_pubkey: null, finality_state: null, decoded_memo: null, failures: ['invalid_chain_witness_shape']};
  }
  const failures = [];
  if (typeof envelope.envelope_sha256 !== 'string' || !HASH_RE.test(envelope.envelope_sha256)) failures.push('invalid_envelope_sha256');
  if (typeof envelope.witness_sig !== 'string' || !SIG_RE.test(envelope.witness_sig)) failures.push('invalid_witness_signature');
  if (typeof envelope.witness_pubkey !== 'string' || !PUBKEY_RE.test(envelope.witness_pubkey)) failures.push('invalid_witness_pubkey');

  const withoutHash = {};
  for (const k of CHAIN_WITNESS_UNSIGNED_FIELDS) withoutHash[k] = envelope[k];
  withoutHash.witness_sig = envelope.witness_sig;
  try {
    if (sha256(canonicalAscii(withoutHash)) !== envelope.envelope_sha256) failures.push('envelope_sha256_mismatch');
  } catch {
    failures.push('envelope_sha256_mismatch');
  }

  let decodedMemo = null;
  let addrInfo = null;
  try {
    addrInfo = validateZcashShieldedAddress(envelope.address, {allowTestnet: true});
    const expectedRail = addrInfo.network_kind === 'mainnet' ? ZCASH_RAIL_MAINNET : ZCASH_RAIL_TESTNET;
    if (addrInfo.address !== envelope.address) failures.push('witness_address_mismatch');
    if (envelope.rail !== expectedRail) failures.push('witness_rail_mismatch');
  } catch (err) {
    failures.push(err?.code || 'invalid_zcash_address');
  }
  if (typeof envelope.valun_network !== 'string' || !NETWORK_RE.test(envelope.valun_network)) failures.push('witness_valun_network_mismatch');
  for (const f of ['txid', 'receiver_fp_sha256', 'note_cmx', 'observed_memo_sha256', 'commitment_sha256']) {
    if (typeof envelope[f] !== 'string' || !HASH_RE.test(envelope[f])) failures.push('invalid_witness_hex');
  }
  if (envelope.pool !== 'orchard' && envelope.pool !== 'sapling') failures.push('invalid_witness_pool');
  else if (addrInfo && addrInfo.pool === 'sapling' && envelope.pool !== 'sapling') failures.push('invalid_witness_pool');
  if (!Number.isSafeInteger(envelope.action_idx) || envelope.action_idx < 0 || envelope.action_idx > 4095) failures.push('invalid_witness_action_idx');
  if (!Number.isSafeInteger(envelope.observed_zatoshi) || envelope.observed_zatoshi < 1 || envelope.observed_zatoshi > MAX_ZATOSHI) failures.push('invalid_amount');
  try {
    decodedMemo = decodeValunZcashMemo(envelope.decrypted_memo_base64url);
    if (decodedMemo.memo_sha256 !== envelope.observed_memo_sha256) failures.push('witness_memo_sha256_mismatch');
    if (decodedMemo.ref_id !== envelope.ref_id || decodedMemo.kind !== envelope.kind) failures.push('witness_ref_or_kind_mismatch');
    if (decodedMemo.commitment_sha256 !== envelope.commitment_sha256) failures.push('memo_commitment_mismatch');
    if (decodedMemo.network !== envelope.valun_network) failures.push('witness_valun_network_mismatch');
    if (Number.isSafeInteger(envelope.observed_zatoshi) && envelope.observed_zatoshi < decodedMemo.amount_zatoshi) failures.push('witness_amount_insufficient');
  } catch (err) {
    failures.push(err?.code || 'invalid_memo');
  }
  if (!Number.isSafeInteger(envelope.confirmations) || envelope.confirmations < -1 || envelope.confirmations > 100_000_000) failures.push('invalid_confirmations');
  if (!Number.isSafeInteger(envelope.min_confirmations) || envelope.min_confirmations < 1 || envelope.min_confirmations > 1000) failures.push('invalid_field');
  if (!Number.isSafeInteger(envelope.block_height) || envelope.block_height < 0 || envelope.block_height > 100_000_000) failures.push('invalid_block_height');
  if (envelope.block_hash !== null && (typeof envelope.block_hash !== 'string' || !HASH_RE.test(envelope.block_hash))) failures.push('invalid_witness_hex');
  if (!FINALITY_STATES.has(envelope.finality_state)) failures.push('invalid_finality_state');
  if (typeof envelope.verified_by_node !== 'boolean') failures.push('invalid_chain_witness');
  if ((envelope.finality_state === 'provisional' || envelope.finality_state === 'finalized')
    && (envelope.confirmations < 1 || envelope.block_height < 1 || envelope.block_hash === null)) {
    failures.push('invalid_finality_state');
  }
  if (envelope.finality_state === 'finalized' && envelope.confirmations < envelope.min_confirmations) failures.push('witness_confirmations_below_min');
  if (envelope.verified_by_node && envelope.finality_state !== 'finalized') failures.push('invalid_finality_state');
  if (!Number.isSafeInteger(envelope.observed_at) || envelope.observed_at < 1) failures.push('invalid_timestamp');
  if (!Number.isSafeInteger(envelope.expires_at) || envelope.expires_at <= envelope.observed_at || envelope.expires_at > envelope.observed_at + MAX_WITNESS_TTL_SECONDS) failures.push('invalid_timestamp');
  if (typeof envelope.witness_source !== 'string' || !SOURCE_RE.test(envelope.witness_source) || envelope.source !== envelope.witness_source) failures.push('invalid_witness_source');

  const unsignedBody = {};
  for (const k of CHAIN_WITNESS_UNSIGNED_FIELDS) unsignedBody[k] = envelope[k];
  let validSig = false;
  if (failures.length === 0) {
    try {
      const stmtBytes = utf8(chainWitnessSigningStatement(unsignedBody));
      validSig = Boolean(schnorrVerify(fromHex(envelope.witness_sig), stmtBytes, fromHex(envelope.witness_pubkey)));
    } catch {
      validSig = false;
    }
    if (!validSig) failures.push('invalid_witness_signature');
  }
  if (now !== null && now !== undefined) {
    if (!Number.isSafeInteger(now) || now < 1) fail('invalid_clock', 'now must be a positive Unix epoch integer.');
    if (Number.isSafeInteger(envelope.expires_at) && now >= envelope.expires_at) failures.push('witness_envelope_expired');
  }

  const pubkey = typeof envelope.witness_pubkey === 'string' && PUBKEY_RE.test(envelope.witness_pubkey) ? envelope.witness_pubkey : null;
  const pinned = Boolean(pubkey && pinnedSet.has(pubkey));
  if (failures.length > 0) {
    return {ok: false, status: 'verification_failed', settlement_verified: false, valid_signature: validSig, pinned, witness_pubkey: pubkey, finality_state: envelope.finality_state ?? null, decoded_memo: decodedMemo, failures};
  }
  if (!pinned) {
    return {ok: false, status: 'witness_signed_unpinned', settlement_verified: false, valid_signature: true, pinned: false, witness_pubkey: pubkey, finality_state: envelope.finality_state, decoded_memo: decodedMemo, failures: ['witness_signed_unpinned']};
  }
  if (envelope.finality_state === 'reorged_out') {
    return {ok: false, status: 'reorged_out', settlement_verified: false, valid_signature: true, pinned: true, witness_pubkey: pubkey, finality_state: 'reorged_out', decoded_memo: decodedMemo, failures: ['witness_reorged_out']};
  }
  if (envelope.finality_state !== 'finalized' || envelope.verified_by_node !== true || envelope.confirmations < envelope.min_confirmations) {
    return {ok: false, status: 'confirming_below_finality', settlement_verified: false, valid_signature: true, pinned: true, witness_pubkey: pubkey, finality_state: envelope.finality_state, decoded_memo: decodedMemo, failures: [`witness_confirmations_below_min:${envelope.confirmations}<${envelope.min_confirmations}`]};
  }
  return {ok: true, status: 'verified_by_viewing_key', settlement_verified: true, valid_signature: true, pinned: true, witness_pubkey: pubkey, finality_state: 'finalized', decoded_memo: decodedMemo, failures: []};
}

// Phase Z2 & Z3: Evidence-honest Zcash Viewing-Key, ZIP-311, & Signed Chain-Witness Verifier.
export function verifyZcashShieldedSettlement(input = {}) {
  if (!plain(input)) fail('invalid_verification_request', 'Verification input must be a JSON object.');
  const addrInfo = validateZcashShieldedAddress(input.address, {allowTestnet: true});
  const txid = input.txid;
  if (typeof txid !== 'string' || !HASH_RE.test(txid)) {
    fail('invalid_txid', 'txid must be 64 lowercase hex characters.');
  }
  const expected_zatoshi = input.expected_zatoshi;
  formatZatoshiToZec(expected_zatoshi);
  const expected_ref_id = input.expected_ref_id;
  if (typeof expected_ref_id !== 'string' || !REF_RE.test(expected_ref_id)) {
    fail('invalid_field', 'expected_ref_id must be a valid Valun reference ID.');
  }
  const expected_commitment_sha256 = input.expected_commitment_sha256;
  if (typeof expected_commitment_sha256 !== 'string' || !HASH_RE.test(expected_commitment_sha256)) {
    fail('invalid_field', 'expected_commitment_sha256 must be 64 lowercase hex characters.');
  }
  const expected_network = input.expected_network ?? NETWORK;
  if (typeof expected_network !== 'string' || !NETWORK_RE.test(expected_network)) {
    fail('invalid_field', 'expected_network must be a valid Valun network ID.');
  }
  const expected_kind = input.expected_kind ?? 'tab_settlement';
  if (!ZCASH_KINDS.includes(expected_kind)) {
    fail('invalid_field', `expected_kind must be one of: ${ZCASH_KINDS.join(', ')}.`);
  }
  const min_confirmations = input.min_confirmations ?? 1;
  if (!Number.isSafeInteger(min_confirmations) || min_confirmations < 1 || min_confirmations > 1000) {
    fail('invalid_field', 'min_confirmations must be an integer between 1 and 1000.');
  }
  const allowUfvk = input.allow_ufvk !== false;
  const requireSignedWitness = input.require_signed_witness === true;
  const trustedPubkeys = input.trusted_witness_pubkeys !== undefined ? [...normalizeTrustedPubkeys(input.trusted_witness_pubkeys)] : [];
  const nowSec = input.now ?? null;

  const expectedMemo = encodeValunZcashMemo({
    network: expected_network,
    kind: expected_kind,
    ref_id: expected_ref_id,
    amount_zatoshi: expected_zatoshi,
    commitment_sha256: expected_commitment_sha256,
  });

  const failures = [];
  let viewing_key_info = null;
  if (input.viewing_key !== undefined && input.viewing_key !== null && input.viewing_key !== '') {
    viewing_key_info = validateZcashViewingKey(input.viewing_key, {allowTestnet: true, allowUfvk});
    if (viewing_key_info.network_kind !== addrInfo.network_kind) {
      failures.push(`viewing_key_network_mismatch:${viewing_key_info.network_kind}!=${addrInfo.network_kind}`);
    }
  }

  let disclosure_present = false;
  if (input.payment_disclosure !== undefined && input.payment_disclosure !== null && input.payment_disclosure !== '') {
    if (typeof input.payment_disclosure === 'string') {
      const pd = input.payment_disclosure.trim();
      if (!/^zpd:[A-Za-z0-9+/_=-]{32,4096}$/.test(pd)) {
        failures.push('invalid_zip311_payment_disclosure');
      } else {
        disclosure_present = true;
      }
    } else {
      failures.push('invalid_zip311_payment_disclosure');
    }
  }

  const decodeMemoInput = raw => {
    const b64 = raw.startsWith(`${ZCASH_MEMO_PROTOCOL}\n`)
      ? toBase64Url(Buffer.from(raw, 'utf8'))
      : raw;
    return decodeValunZcashMemo(b64);
  };

  let decodedMemo = null;
  const rawMemo = input.decrypted_memo ?? input.chain_witness?.decrypted_memo_base64url ?? input.chain_witness?.decrypted_memo ?? null;
  if (typeof rawMemo === 'string' && rawMemo.length > 0) {
    try {
      decodedMemo = decodeMemoInput(rawMemo);
      if (decodedMemo.network !== expected_network) failures.push('memo_network_mismatch');
      if (decodedMemo.kind !== expected_kind) failures.push('memo_kind_mismatch');
      if (decodedMemo.ref_id !== expected_ref_id) failures.push('memo_ref_id_mismatch');
      if (decodedMemo.commitment_sha256 !== expected_commitment_sha256) failures.push('memo_commitment_mismatch');
      if (decodedMemo.amount_zatoshi < expected_zatoshi) failures.push('memo_amount_below_expected');
      else if (decodedMemo.amount_zatoshi !== expected_zatoshi) failures.push('memo_amount_mismatch');
    } catch (err) {
      failures.push(`memo_decode_failed:${err.code || 'invalid_memo'}`);
    }
  }

  const w = input.chain_witness;
  const isZ3 = requireSignedWitness || trustedPubkeys.length > 0 || (plain(w) && w.protocol === CHAIN_WITNESS_PROTOCOL);
  let witness_confirmed = false;
  let witness_source = null;
  let observed_confirmations = 0;
  let observed_zatoshi = null;
  let z3Check = null;
  if (w !== undefined && w !== null) {
    if (!plain(w)) {
      failures.push('invalid_chain_witness');
    } else if (isZ3) {
      z3Check = verifyZcashChainWitnessEnvelope(w, {trustedWitnessPubkeys: trustedPubkeys, now: nowSec});
      const ws = w.witness_source ?? w.source;
      witness_source = typeof ws === 'string' && ws.trim() ? clipCodePoints(ws.trim(), 80) : 'unspecified';
      observed_confirmations = Number.isSafeInteger(w.confirmations) && w.confirmations >= 0 ? w.confirmations : 0;
      observed_zatoshi = Number.isSafeInteger(w.observed_zatoshi) ? w.observed_zatoshi : null;
      for (const f of z3Check.failures) {
        if (!failures.includes(f)) failures.push(f);
      }
      if (w.protocol === CHAIN_WITNESS_PROTOCOL) {
        if (w.txid !== txid && !failures.includes('witness_txid_mismatch')) failures.push('witness_txid_mismatch');
        if ((typeof w.address !== 'string' || w.address.toLowerCase() !== addrInfo.address) && !failures.includes('witness_address_mismatch')) failures.push('witness_address_mismatch');
        if ((!Number.isSafeInteger(w.observed_zatoshi) || w.observed_zatoshi < expected_zatoshi) && !failures.includes('witness_amount_insufficient')) failures.push('witness_amount_insufficient');
        if ((!Number.isSafeInteger(w.confirmations) || w.confirmations < min_confirmations) && !failures.some(f => f.startsWith('witness_confirmations_below_min'))) failures.push(`witness_confirmations_below_min:${observed_confirmations}<${min_confirmations}`);
        if (w.observed_memo_sha256 !== expectedMemo.memo_sha256 && !failures.includes('witness_memo_sha256_mismatch')) failures.push('witness_memo_sha256_mismatch');
        if (w.valun_network !== expected_network && !failures.includes('memo_network_mismatch')) failures.push('memo_network_mismatch');
      }
      witness_confirmed = z3Check.ok === true && failures.length === 0;
    } else {
      witness_source = typeof w.source === 'string' && w.source.trim() ? clipCodePoints(w.source.trim(), 80) : 'unspecified';
      const wTxidOk = w.txid === txid;
      const wAddrOk = typeof w.address === 'string' && w.address.toLowerCase() === addrInfo.address;
      const wAmtOk = Number.isSafeInteger(w.observed_zatoshi) && w.observed_zatoshi >= expected_zatoshi;
      const wConfOk = Number.isSafeInteger(w.confirmations) && w.confirmations >= min_confirmations;
      let wDecodedMemo = null;
      const wRawMemo = w.decrypted_memo_base64url ?? w.decrypted_memo ?? null;
      if (typeof wRawMemo === 'string' && wRawMemo.length > 0) {
        try { wDecodedMemo = decodeMemoInput(wRawMemo); } catch { wDecodedMemo = null; }
      }
      const wHasObsSha = typeof w.observed_memo_sha256 === 'string' && w.observed_memo_sha256.length > 0;
      const wMemoSha = wHasObsSha ? w.observed_memo_sha256 : (wDecodedMemo ? wDecodedMemo.memo_sha256 : null);
      const wMemoConsistent = (!wHasObsSha || !decodedMemo || w.observed_memo_sha256 === decodedMemo.memo_sha256)
        && (!wHasObsSha || !wDecodedMemo || w.observed_memo_sha256 === wDecodedMemo.memo_sha256);
      const wMemoOk = wMemoSha === expectedMemo.memo_sha256 && wMemoConsistent;
      const wNodeOk = w.verified_by_node === true;
      observed_confirmations = Number.isSafeInteger(w.confirmations) && w.confirmations >= 0 ? w.confirmations : 0;
      observed_zatoshi = Number.isSafeInteger(w.observed_zatoshi) ? w.observed_zatoshi : null;
      if (!wTxidOk) failures.push('witness_txid_mismatch');
      if (!wAddrOk) failures.push('witness_address_mismatch');
      if (!wAmtOk) failures.push('witness_amount_insufficient');
      if (!wConfOk) failures.push(`witness_confirmations_below_min:${observed_confirmations}<${min_confirmations}`);
      if (!wMemoOk) failures.push('witness_memo_sha256_mismatch');
      if (!wNodeOk) failures.push('witness_not_node_verified');
      witness_confirmed = wTxidOk && wAddrOk && wAmtOk && wConfOk && wMemoOk && wNodeOk;
    }
  }

  const memo_matches = Boolean(decodedMemo && decodedMemo.memo_sha256 === expectedMemo.memo_sha256);
  const disclosure_valid = failures.length === 0 && (!decodedMemo || memo_matches) && Boolean(viewing_key_info || disclosure_present || memo_matches);
  const settlement_verified = failures.length === 0 && witness_confirmed;
  let status;
  if (isZ3 && z3Check && z3Check.status === 'reorged_out' && z3Check.valid_signature && z3Check.pinned) {
    status = 'reorged_out';
  } else if (isZ3 && z3Check && z3Check.status === 'witness_signed_unpinned' && failures.length === 1 && failures[0] === 'witness_signed_unpinned') {
    status = 'witness_signed_unpinned';
  } else if (failures.length > 0) {
    status = 'verification_failed';
  } else {
    status = settlement_verified ? 'verified_by_viewing_key' : 'awaiting_chain_witness';
  }

  const core = {
    protocol: isZ3 ? ZCASH_VERIFY_PROTOCOL_V3 : ZCASH_VERIFY_PROTOCOL,
    rail: addrInfo.network_kind === 'mainnet' ? ZCASH_RAIL_MAINNET : ZCASH_RAIL_TESTNET,
    status,
    settlement_verified,
    disclosure_valid,
    memo_matches,
    txid,
    address: addrInfo.address,
    pool: addrInfo.pool,
    network_kind: addrInfo.network_kind,
    expected_zatoshi,
    expected_memo_sha256: expectedMemo.memo_sha256,
    viewing_key: viewing_key_info ? {pool: viewing_key_info.pool, key_kind: viewing_key_info.key_kind, network_kind: viewing_key_info.network_kind, key_sha256: viewing_key_info.key_sha256} : null,
    zip311_disclosure_present: disclosure_present,
    witness_source,
    observed_zatoshi,
    observed_confirmations,
    min_confirmations,
    failures,
    tracker_mutated: false,
    ...(isZ3 ? {
      witness_signed: Boolean(z3Check?.valid_signature),
      witness_pinned: Boolean(z3Check?.pinned),
      witness_pubkey: z3Check?.witness_pubkey ?? null,
      finality_state: z3Check?.finality_state ?? null,
    } : {}),
  };
  return {
    ...core,
    verification_sha256: sha256(canonicalAscii(core)),
    evidence_notice: settlement_verified
      ? (isZ3
        ? 'Pinned Basis-Schnorr Zcash chain witness verified shielded recipient, zatoshi amount, encrypted 512-byte Valun memo commitment, and finalized confirmations.'
        : 'Independent node viewing-key witness verified shielded recipient, zatoshi amount, encrypted 512-byte Valun memo commitment, and minimum confirmations.')
      : 'Offline viewing-key/memo checks prove cryptographic structure only. Supply a live zcashd z_viewtransaction or pinned signed valun-zcash-chain-witness/1 sidecar envelope to verify chain settlement.',
  };
}

function parseQuoteQuery(query) {
  const entries = query == null ? []
    : (typeof query === 'string' || query instanceof URLSearchParams) ? [...new URLSearchParams(query)]
      : plain(query) ? Object.entries(query)
        : fail('invalid_query', 'Invalid query.');
  const raw = {};
  for (const [k, v] of entries) {
    if (!QUERY_KEYS.has(k)) fail('invalid_query', `Unknown query parameter: ${k}.`);
    if (Object.hasOwn(raw, k)) fail('invalid_query', `Duplicate query parameter: ${k}.`);
    raw[k] = String(v);
  }
  const address = raw.address || ILLUSTRATIVE_TESTNET_UA;
  const amountStr = raw.amount_zatoshi || '5000000'; // 0.05 ZEC illustrative default
  if (!/^[1-9][0-9]{0,15}$/.test(amountStr)) fail('invalid_amount', 'amount_zatoshi must be a positive integer.');
  const amount_zatoshi = Number(amountStr);
  const kind = raw.kind || 'tab_settlement';
  const ref_id = raw.ref_id || 'vtab_0000000000000001';
  const commitment_sha256 = raw.commitment_sha256 || sha256(`${NETWORK}:${kind}:${ref_id}:${amount_zatoshi}`);
  const label = raw.label || 'Valun shielded net settlement';
  const format = raw.format || 'html';
  if (!['html', 'json'].includes(format)) fail('invalid_query', 'format must be html or json.');
  return {address, amount_zatoshi, kind, ref_id, commitment_sha256, label, format, illustrative: !raw.address};
}

export function renderZcashPage(quote, {origin = 'https://valun.tech', isGitBillsHost = false, illustrative = true} = {}) {
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const js = "import { buildZcashZip321Uri } from '@fitzdoud/valun/zcash';\nconst req = buildZcashZip321Uri({\n  address: 'u1...',\n  amount_zatoshi: 5000000,\n  kind: 'tab_settlement',\n  ref_id: 'vtab_0123456789abcdef',\n  commitment_sha256: tabDigest,\n});";
  const py = "from valun.zcash import build_zcash_zip321_uri\nreq = build_zcash_zip321_uri(\n    address='u1...',\n    amount_zatoshi=5_000_000,\n    kind='tab_settlement',\n    ref_id='vtab_0123456789abcdef',\n    commitment_sha256=tab_digest,\n)";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><title>Zcash Shielded Settlement · ${brand}</title><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css"></head><body><a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${productNav('/zcash')}</nav></header>
<main id="main" class="wrap bill index"><article class="bill-card index-card"><div class="bill-head"><p class="eyebrow">${ZCASH_PROTOCOL} · ZIP-321 · Orchard 512B Memo</p><h1>Sub-millisecond agent tabs. Shielded Zcash net settlement.</h1><p>Agents meter thousands of tool calls offline inside signed Schnorr credit tabs, clear reciprocal loops at zero cash cost, and settle only the net residual in one shielded Zcash Orchard transaction—without leaking your supplier graph on a public chain.</p></div>
<section><h2>Why Valun + Zcash Orchard</h2><div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Dimension</th><th scope="col">Public Chain USDC / L1</th><th scope="col">Valun Tabs + Zcash Shielded</th></tr></thead><tbody>
<tr><td>Per-tool-call latency</td><td>Block wait + gas per call</td><td>&lt;1ms offline Schnorr voucher (<code>valun-tab-voucher/1</code>)</td></tr>
<tr><td>Commercial graph privacy</td><td>Every vendor &amp; spend public forever</td><td>Shielded Orchard tx + encrypted 512-byte receipt memo</td></tr>
<tr><td>Loop netting</td><td>100% gross cash up front</td><td>Reciprocal &amp; 3-way loop set-off; settle net residual only</td></tr>
<tr><td>Dispute &amp; audit proof</td><td>Doxx whole wallet or trust blind</td><td>Selective single-tx Viewing Key / ZIP-311 disclosure</td></tr>
</tbody></table></div></section>
<section><h2>ZIP-321 Shielded Settlement Builder</h2><form method="get" action="/zcash"><label for="address">Shielded Unified (<code>u1...</code> / <code>utest1...</code>) or Sapling (<code>zs1...</code>) address</label><input id="address" name="address" type="text" value="${esc(quote.address)}" required><label for="amount_zatoshi">Net residual (zatoshi, 1 ZEC = 100,000,000)</label><input id="amount_zatoshi" name="amount_zatoshi" type="number" min="1" max="${MAX_ZATOSHI}" step="1" value="${quote.amount_zatoshi}" required><label for="kind">Settlement kind</label><select id="kind" name="kind">${ZCASH_KINDS.map(k => `<option value="${k}"${k === quote.memo.kind ? ' selected' : ''}>${k}</option>`).join('')}</select><label for="ref_id">Valun reference ID (tab / bond / deal)</label><input id="ref_id" name="ref_id" type="text" value="${esc(quote.memo.ref_id)}" required><label for="commitment_sha256">Commitment SHA-256</label><input id="commitment_sha256" name="commitment_sha256" type="text" value="${esc(quote.memo.commitment_sha256)}" required><button type="submit">Build ZIP-321 URI</button></form>
<h3>Generated ZIP-321 Request (${esc(quote.amount_zec)} ZEC · ${esc(quote.pool)} · ${esc(quote.network_kind)})</h3>
<pre class="bill-cmd"><code>${esc(quote.zip321_uri)}</code></pre>
<h3>Encrypted 512-Byte Orchard Memo Commitment (${quote.memo.byte_length} / ${quote.memo.max_bytes} bytes · sha256 <code>${esc(quote.memo.memo_sha256)}</code>)</h3>
<pre class="bill-cmd"><code>${esc(quote.memo.text)}</code></pre>
<p class="honesty">${illustrative ? 'Preview uses a non-spendable illustrative utest1 address until you enter your own shielded address. ' : ''}${esc(quote.evidence_notice)}</p></section>
<section><h2>Viewing-Key, ZIP-311 &amp; Signed Chain-Witness Verifier (<code>valun-zcash-verify/2</code> · <code>valun-zcash-verify/3</code>)</h2><p>Never trust a bare txid. Verify a shielded settlement selectively with an Incoming Viewing Key (<code>uivk1...</code> / <code>uview1...</code>) or ZIP-311 payment disclosure against your own <code>zcashd</code> / <code>lightwalletd</code> node:</p><pre class="bill-cmd"><code># Offline structural + memo verification (returns status: awaiting_chain_witness)
npx --yes @fitzdoud/valun@0.9.17 verify-settlement --rail zcash-shielded \
  --address ${esc(quote.address)} --txid &lt;64-hex-txid&gt; \
  --ref-id ${esc(quote.memo.ref_id)} --commitment ${esc(quote.memo.commitment_sha256)} \
  --zatoshi ${quote.amount_zatoshi} --viewing-key &lt;uivk1...&gt; --memo ${esc(quote.memo.memo_base64url)}

# Live node witness verification (promotes to verified_by_viewing_key on &gt;=1 conf)
npx --yes @fitzdoud/valun@0.9.17 verify-settlement --rail zcash-shielded ... --rpc-url http://127.0.0.1:8232</code></pre><p>HTTP endpoint: <code>POST /pilot/v1/zcash/verify</code> (zero custody, zero tracker mutation, never fakes chain confirmations).</p><p>Phase Z3 (<code>valun-zcash-verify/3</code>, valun 0.9.7+): a witness that read the chain signs a <code>valun-zcash-chain-witness/1</code> envelope. The verifier (<code>verifyZcashChainWitnessEnvelope</code> / <code>verify_zcash_chain_witness_envelope</code>, or the endpoint above with a <code>chain_witness</code> and <code>trusted_witness_pubkeys</code>) accepts it only when the witness key is one you pinned, the transaction is finalized with at least your minimum confirmations, and the memo commitment matches; a reorganized block reads <code>reorged_out</code>. Spending keys and seed phrases are refused; set <code>allow_ufvk</code> to <code>false</code> to refuse full viewing keys too. All 16 golden vectors (V01–V16, <code>spec/vectors/zcash_phase_z3_vectors.json</code>) pass on the server, browser JS and Python.</p><p class="honesty">No Zcash payment is recorded in the operator's proof registry (<a href="/pilot/v1/mainnet-proofs">/pilot/v1/mainnet-proofs</a>) as of December 4, 2026: on Valun, Zcash is request building and verification so far.</p></section>
<section><h2>Zero-Dependency SDK Parity (Browser-Safe JS &amp; Python)</h2><h3>JavaScript</h3><pre class="bill-cmd"><code>${esc(js)}</code></pre><h3>Python</h3><pre class="bill-cmd"><code>${esc(py)}</code></pre><p>Transparent <code>t1</code>/<code>t3</code> addresses are refused on the <code>zcash-shielded</code> rail by construction. Settlement is recorded as verified only when an independent Viewing Key or ZIP-311 payment disclosure confirms recipient, zatoshi, memo SHA-256, and confirmations &gt;= 1.</p></section>
</article></main><footer class="foot"><p>${ZCASH_PROTOCOL} · ${esc(publicText(origin))}/zcash</p></footer></body></html>`;
}

export function createZcashResponse(query, {origin = 'https://valun.tech', isGitBillsHost = false, format} = {}) {
  const q = parseQuoteQuery(query);
  const outFormat = format || q.format;
  const quote = buildZcashZip321Uri({
    address: q.address,
    amount_zatoshi: q.amount_zatoshi,
    network: NETWORK,
    kind: q.kind,
    ref_id: q.ref_id,
    commitment_sha256: q.commitment_sha256,
    label: q.label,
    allowTestnet: true,
  });
  const payload = {...quote, illustrative_address: q.illustrative, canonical_url: `${origin}/zcash`};
  const body = outFormat === 'json'
    ? JSON.stringify(payload).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
    : renderZcashPage(quote, {origin, isGitBillsHost, illustrative: q.illustrative});
  return {status: 200, headers: outFormat === 'json' ? ZCASH_JSON_HEADERS : ZCASH_HEADERS, body, payload};
}
