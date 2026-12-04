// Zcash shielded net-residual settlement helpers (ZIP-321 payment requests,
// 512-byte Orchard/Sapling encrypted memo commitments, and evidence-honest
// viewing-key receipt evaluation). Zero external dependencies, zero custody,
// zero tracker mutation.
import {PilotError, sha256, canonical, NETWORK} from './core.mjs';
import {safePioneerText} from './gitbills-pioneer.mjs';

export const ZCASH_PROTOCOL = 'valun-zcash-settlement/1';
export const ZCASH_VERIFY_PROTOCOL = 'valun-zcash-verify/2';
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

// Deterministic checksum-valid illustrative testnet Unified Address (all-zero
// placeholder payload; never spendable, used solely for /zcash page previews).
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
    // ZIP-316 Unified Address: >= 48 bytes -> >= 77 5-bit groups.
    if (data5.length < 77 || data5.length > 420) fail('invalid_zcash_address', 'Unified Address payload length out of ZIP-316 bounds.');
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

// Phase Z2: Evidence-honest Zcash Viewing-Key & ZIP-311 Settlement Receipt Verifier.
// Never fakes chain finality: offline memo/disclosure structural verification yields
// `status: "awaiting_chain_witness"` and `settlement_verified: false`. Only an independent
// chain witness (zcashd z_viewtransaction / lightwalletd sidecar) confirming txid, address,
// decrypted memo commitment, amount_zatoshi >= expected_zatoshi, and confirmations >= min_confirmations
// promotes the receipt to `status: "verified_by_viewing_key"`, `settlement_verified: true`.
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
  let witness_confirmed = false;
  let witness_source = null;
  let observed_confirmations = 0;
  let observed_zatoshi = null;
  if (w !== undefined && w !== null) {
    if (!plain(w)) {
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
    verification_sha256: sha256(canonicalAscii(core)),
    evidence_notice: settlement_verified
      ? 'Independent node viewing-key witness verified shielded recipient, zatoshi amount, encrypted 512-byte Valun memo commitment, and minimum confirmations.'
      : 'Offline viewing-key/memo checks prove cryptographic structure only. Supply a live zcashd z_viewtransaction or lightwalletd witness (--rpc-url) to verify chain settlement.',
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
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main"><a href="/">Home</a> · <a href="/bond">Bonded PRs</a> · <a href="/tab">Agent Tabs</a> · <a href="/coop">Compute Co-op</a> · <a href="/zcash" aria-current="page">Zcash</a> · <a href="/tasks">Micro-Tasks</a> · <a href="/network">Network</a> · <a href="/start">Start</a></nav></header>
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
<section><h2>Phase Z2: Viewing-Key &amp; ZIP-311 Settlement Verifier (<code>valun-zcash-verify/2</code>)</h2><p>Never trust a bare txid. Verify a shielded settlement selectively with an Incoming Viewing Key (<code>uivk1...</code> / <code>uview1...</code>) or ZIP-311 payment disclosure against your own <code>zcashd</code> / <code>lightwalletd</code> node:</p><pre class="bill-cmd"><code># Offline structural + memo verification (returns status: awaiting_chain_witness)
npx --yes @fitzdoud/valun@0.9.5 verify-settlement --rail zcash-shielded \
  --address ${esc(quote.address)} --txid &lt;64-hex-txid&gt; \
  --ref-id ${esc(quote.memo.ref_id)} --commitment ${esc(quote.memo.commitment_sha256)} \
  --zatoshi ${quote.amount_zatoshi} --viewing-key &lt;uivk1...&gt; --memo ${esc(quote.memo.memo_base64url)}

# Live node witness verification (promotes to verified_by_viewing_key on &gt;=1 conf)
npx --yes @fitzdoud/valun@0.9.5 verify-settlement --rail zcash-shielded ... --rpc-url http://127.0.0.1:8232</code></pre><p>HTTP endpoint: <code>POST /pilot/v1/zcash/verify</code> (zero custody, zero tracker mutation, never fakes chain confirmations).</p></section>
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
