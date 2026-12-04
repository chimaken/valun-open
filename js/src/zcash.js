/** Zcash shielded net-residual settlement (ZIP-321 + 512B Orchard memo). Browser-safe; zero Node built-ins. */
import {utf8} from './bytes.js';
import {canonical, sha256} from './engine_common.js';

export const ZCASH_PROTOCOL = 'valun-zcash-settlement/1';
export const ZCASH_VERIFY_PROTOCOL = 'valun-zcash-verify/2';
export const ZCASH_MEMO_PROTOCOL = 'valun-zcash-memo/1';
export const ZCASH_RAIL_MAINNET = 'zcash-shielded';
export const ZCASH_RAIL_TESTNET = 'zcash-testnet';
export const ZCASH_MEMO_MAX_BYTES = 512;
export const ZATOSHI_PER_ZEC = 100_000_000;
export const MAX_ZATOSHI = 2_100_000_000_000_000;
export const ZCASH_KINDS = Object.freeze([
  'tab_settlement',
  'bounty_redemption',
  'counter_redemption',
  'bond_settlement',
  'loop_residual',
]);

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const HASH_RE = /^[0-9a-f]{64}$/;
const REF_RE = /^[a-z0-9][a-z0-9_.:-]{2,63}$/i;
const NETWORK_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_ALPHABET.length; i++) B64_LOOKUP[B64_ALPHABET.charCodeAt(i)] = i;

const LONE_SURROGATE_RE = /(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]|[\uD800-\uDBFF](?:[^\uDC00-\uDFFF]|$)/;
const clipCodePoints = (str, max) => Array.from(str).slice(0, max).join('');

function fail(code, message) {
  const err = new Error(message);
  err.code = code;
  throw err;
}

function toBase64Url(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], b = i + 1 < bytes.length ? bytes[i + 1] : 0, c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (a << 16) | (b << 8) | c;
    out += B64_ALPHABET[(n >> 18) & 63] + B64_ALPHABET[(n >> 12) & 63];
    if (i + 1 < bytes.length) out += B64_ALPHABET[(n >> 6) & 63];
    if (i + 2 < bytes.length) out += B64_ALPHABET[n & 63];
  }
  return out;
}

function fromBase64Url(str) {
  if (typeof str !== 'string' || !str || !/^[A-Za-z0-9_-]+$/.test(str) || str.length > 700 || str.length % 4 === 1) {
    fail('invalid_memo', 'ZIP-321 memo must be unpadded base64url text.');
  }
  const out = new Uint8Array(Math.floor((str.length * 3) / 4));
  let o = 0;
  for (let i = 0; i < str.length; i += 4) {
    const v0 = B64_LOOKUP[str.charCodeAt(i)];
    const v1 = B64_LOOKUP[str.charCodeAt(i + 1)];
    const v2 = i + 2 < str.length ? B64_LOOKUP[str.charCodeAt(i + 2)] : 0;
    const v3 = i + 3 < str.length ? B64_LOOKUP[str.charCodeAt(i + 3)] : 0;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) fail('invalid_memo', 'Invalid base64url memo character.');
    const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[o++] = (n >> 16) & 0xff;
    if (i + 2 < str.length) out[o++] = (n >> 8) & 0xff;
    if (i + 3 < str.length) out[o++] = n & 0xff;
  }
  if (toBase64Url(out) !== str) fail('invalid_memo', 'Non-canonical base64url memo encoding.');
  return out;
}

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

export const ILLUSTRATIVE_TESTNET_UA = encodeBech32Address('utest', new Array(80).fill(0), 'bech32m');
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

export function validateZcashViewingKey(key, {allowTestnet = true} = {}) {
  if (typeof key !== 'string') fail('invalid_viewing_key', 'Zcash viewing key must be a string.');
  const trimmed = key.trim();
  if (!trimmed || trimmed !== key || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    fail('invalid_viewing_key', 'Zcash viewing key cannot contain whitespace or control characters.');
  }
  if (/^(?:t1|t3|tm|t2|xpub|ypub|zpub|tpub|xprv|tprv)[1-9A-HJ-NP-Za-km-z]{20,120}$/.test(trimmed)) {
    fail('transparent_key_refused', 'Transparent or extended spending/public keys are refused; supply a shielded Unified (uview1.../uivk1...) or Sapling viewing key.');
  }
  const decoded = decodeBech32Address(trimmed);
  if (!decoded) fail('invalid_viewing_key', 'Invalid Bech32/Bech32m checksum on Zcash viewing key.');
  const spec = VIEWING_KEY_SPECS[decoded.hrp];
  if (!spec || decoded.encoding !== spec.encoding) {
    fail('invalid_viewing_key', 'Unsupported Zcash viewing key prefix or Bech32 variant.');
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
    if (data5.length < 77 || data5.length > 420) fail('invalid_zcash_address', 'Unified Address payload length out of ZIP-316 bounds.');
    return {address: trimmed.toLowerCase(), pool: 'unified', network_kind: hrp === 'u' ? 'mainnet' : 'testnet', hrp, encoding};
  }
  if ((hrp === 'zs' || hrp === 'ztestsapling') && encoding === 'bech32') {
    if (hrp === 'ztestsapling' && !allowTestnet) fail('testnet_address_refused', 'Testnet Zcash address refused in mainnet-only mode.');
    if (data5.length !== 69) fail('invalid_zcash_address', 'Sapling shielded address must decode to 43 bytes.');
    return {address: trimmed.toLowerCase(), pool: 'sapling', network_kind: hrp === 'zs' ? 'mainnet' : 'testnet', hrp, encoding};
  }
  fail('invalid_zcash_address', 'Unsupported Zcash address prefix or Bech32 variant.');
}

export function formatZatoshiToZec(zatoshi) {
  if (!Number.isSafeInteger(zatoshi) || zatoshi < 1 || zatoshi > MAX_ZATOSHI) {
    fail('invalid_amount', 'amount_zatoshi must be an exact integer between 1 and 2100000000000000.');
  }
  const whole = Math.floor(zatoshi / ZATOSHI_PER_ZEC);
  const frac = zatoshi % ZATOSHI_PER_ZEC;
  if (frac === 0) return String(whole);
  return `${whole}.${String(frac).padStart(8, '0').replace(/0+$/, '')}`;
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

export function encodeValunZcashMemo({
  network = 'valun-testnet-1',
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
  const bytes = utf8(text);
  if (bytes.length > ZCASH_MEMO_MAX_BYTES) fail('memo_too_large', `Encrypted Zcash memo exceeds ${ZCASH_MEMO_MAX_BYTES} bytes.`);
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
  if (parts.length !== 6 || parts[0] !== ZCASH_MEMO_PROTOCOL) fail('invalid_memo', 'Memo does not match valun-zcash-memo/1.');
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
  network = 'valun-testnet-1',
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
    zip321_uri: `zcash:${addrInfo.address}?${params.join('&')}`,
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
  const addrInfo = validateZcashShieldedAddress(rest.slice(0, qIdx), {allowTestnet});
  const seen = new Set(), fields = {};
  for (const part of rest.slice(qIdx + 1).split('&')) {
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
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    fail('invalid_receipt', 'Zcash settlement receipt must be an object.');
  }
  const addrInfo = validateZcashShieldedAddress(receipt.address, {allowTestnet: true});
  formatZatoshiToZec(receipt.required_zatoshi);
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
  const verified = Boolean(
    att && typeof att === 'object' && !Array.isArray(att)
    && att.verifier_mode === 'viewing_key_or_zip311'
    && att.txid === txid
    && typeof att.address === 'string' && att.address.toLowerCase() === addrInfo.address
    && Number.isSafeInteger(att.observed_zatoshi) && att.observed_zatoshi >= receipt.required_zatoshi
    && att.observed_memo_sha256 === receipt.expected_memo_sha256
    && Number.isSafeInteger(att.confirmations) && att.confirmations >= 1
  );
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

export function verifyZcashShieldedSettlement(input = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    fail('invalid_verification_request', 'Verification input must be a JSON object.');
  }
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
  const expected_network = input.expected_network ?? 'valun-testnet-1';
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
    viewing_key_info = validateZcashViewingKey(input.viewing_key, {allowTestnet: true});
    if (viewing_key_info.network_kind !== addrInfo.network_kind) {
      failures.push(`viewing_key_network_mismatch:${viewing_key_info.network_kind}!=${addrInfo.network_kind}`);
    }
  }

  let disclosure_present = false;
  if (input.payment_disclosure !== undefined && input.payment_disclosure !== null && input.payment_disclosure !== '') {
    if (typeof input.payment_disclosure === 'string' && /^zpd:[A-Za-z0-9+/_=-]{32,4096}$/.test(input.payment_disclosure.trim())) {
      disclosure_present = true;
    } else {
      failures.push('invalid_zip311_payment_disclosure');
    }
  }

  const decodeMemoInput = raw => {
    const b64 = raw.startsWith(`${ZCASH_MEMO_PROTOCOL}\n`) ? toBase64Url(utf8(raw)) : raw;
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
  let witness_confirmed = false;
  let witness_source = null;
  let observed_confirmations = 0;
  let observed_zatoshi = null;
  if (w !== undefined && w !== null) {
    if (typeof w !== 'object' || Array.isArray(w)) {
      failures.push('invalid_chain_witness');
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
  const status = failures.length > 0
    ? 'verification_failed'
    : (settlement_verified ? 'verified_by_viewing_key' : 'awaiting_chain_witness');

  const core = {
    protocol: ZCASH_VERIFY_PROTOCOL,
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
  };
  return {
    ...core,
    verification_sha256: sha256(canonical(core)),
    evidence_notice: settlement_verified
      ? 'Independent node viewing-key witness verified shielded recipient, zatoshi amount, encrypted 512-byte Valun memo commitment, and minimum confirmations.'
      : 'Offline viewing-key/memo checks prove cryptographic structure only. Supply a live zcashd z_viewtransaction or lightwalletd witness (--rpc-url) to verify chain settlement.',
  };
}
