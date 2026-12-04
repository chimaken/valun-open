/** Constitutional Endorsement & Circulation Engine (`valun-endorse/1`). Browser-safe; zero Node built-ins. */
import {publicKey} from './basis.js';
import {randomBytes} from './random.js';
import {bytesToHex, hexToBytes} from './bytes.js';
import {text, integer, hex, expiry, statement, signed, verified, sha256} from './engine_common.js';

export const ENDORSE_PROTOCOL = 'valun-endorse/1';
export const ENDORSE_PURPOSES = Object.freeze(['relay_bounty', 'vouch_pr', 'pay_peer', 'redeem_compute']);
export const ENDORSE_ID_RE = /^vend_[0-9a-f]{16}$/;

const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const REF_RE = /^[A-Za-z0-9_./#:-]{2,120}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIG_RE = /^0[23][0-9a-f]{128}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
const ZERO_HASH = '0'.repeat(64);
const MAX_LIFETIME_MS = 90 * 86400_000;

function defaultExpiry() {
  return new Date(Date.now() + 30 * 86400_000).toISOString();
}

function roundVelocity(grossBig, faceBig) {
  return faceBig > 0n ? Number((grossBig * 100n + faceBig / 2n) / faceBig) / 100 : 0;
}

function roundVelocityBps(grossBig, faceBig) {
  return faceBig > 0n ? Number((grossBig * 10000n + faceBig / 2n) / faceBig) : 0;
}

export function createEndorseChainId() {
  return 'vend_' + bytesToHex(randomBytes(8));
}

export function endorseStatement(hop) {
  if (!hop || typeof hop !== 'object') throw new Error('invalid hop');
  text(hop.network, 'network');
  if (typeof hop.chain_id !== 'string' || !ENDORSE_ID_RE.test(hop.chain_id)) throw new Error('invalid chain_id');
  integer(hop.hop_index, 'hop_index', 1);
  if (hop.hop_index > 32) throw new Error('invalid hop_index');
  hex(hop.prev_hop_sha256, 32);
  if (hop.hop_index === 1 && hop.prev_hop_sha256 !== ZERO_HASH) throw new Error('hop 1 prev_hop_sha256 must be zeros');
  if (hop.hop_index > 1 && hop.prev_hop_sha256 === ZERO_HASH) throw new Error('hop >=2 requires prev_hop_sha256');
  if (typeof hop.origin_ref !== 'string' || !REF_RE.test(hop.origin_ref)) throw new Error('invalid origin_ref');
  if (typeof hop.endorser_handle !== 'string' || !HANDLE_RE.test(hop.endorser_handle)) throw new Error('invalid endorser_handle');
  if (typeof hop.endorser_pubkey !== 'string' || !PUBKEY_RE.test(hop.endorser_pubkey)) throw new Error('invalid endorser_pubkey');
  if (typeof hop.endorsee_handle !== 'string' || !HANDLE_RE.test(hop.endorsee_handle) || hop.endorsee_handle === hop.endorser_handle) {
    throw new Error('invalid endorsee_handle');
  }
  integer(hop.amount_micro_credits, 'amount_micro_credits', 1);
  if (hop.amount_micro_credits > 1_000_000_000_000) throw new Error('invalid amount_micro_credits');
  if (!ENDORSE_PURPOSES.includes(hop.purpose)) throw new Error('invalid purpose');
  if (typeof hop.target_ref !== 'string' || !REF_RE.test(hop.target_ref)) throw new Error('invalid target_ref');
  if (typeof hop.expires_at !== 'string' || !ISO_UTC_RE.test(hop.expires_at)) throw new Error('invalid expires_at');
  expiry(hop.expires_at);
  return statement(ENDORSE_PROTOCOL, [
    hop.network,
    hop.chain_id,
    hop.hop_index,
    hop.prev_hop_sha256,
    hop.origin_ref,
    hop.endorser_handle,
    hop.endorser_pubkey.toLowerCase(),
    hop.endorsee_handle,
    hop.amount_micro_credits,
    hop.purpose,
    hop.target_ref,
    hop.expires_at,
  ]);
}

export function signEndorsementHop(fields, secretKey) {
  const key = typeof secretKey === 'string' ? hexToBytes(hex(secretKey)) : secretKey;
  const endorserPubkey = bytesToHex(publicKey(key));
  const hop = {
    network: fields.network ?? 'valun-testnet-1',
    chain_id: fields.chain_id ?? createEndorseChainId(),
    hop_index: fields.hop_index ?? 1,
    prev_hop_sha256: fields.prev_hop_sha256 ?? ZERO_HASH,
    origin_ref: fields.origin_ref,
    endorser_handle: fields.endorser_handle,
    endorser_pubkey: endorserPubkey,
    endorsee_handle: fields.endorsee_handle,
    amount_micro_credits: fields.amount_micro_credits ?? 100_000,
    purpose: fields.purpose ?? 'relay_bounty',
    target_ref: fields.target_ref,
    expires_at: fields.expires_at ?? defaultExpiry(),
  };
  return signed(hop, key, endorseStatement, {keyField: 'endorser_pubkey', sigField: 'signature'});
}

export function verifyEndorsementHop(hop, {publicKey: expectedKey, nowMs = Date.now()} = {}) {
  if (!hop || typeof hop !== 'object') return false;
  if (typeof hop.expires_at !== 'string' || !ISO_UTC_RE.test(hop.expires_at)) return false;
  let expMs;
  try { expMs = expiry(hop.expires_at); } catch { return false; }
  if (!Number.isFinite(nowMs) || expMs <= nowMs || expMs > nowMs + MAX_LIFETIME_MS) return false;
  return verified(hop, endorseStatement, {publicKey: expectedKey, nowMs, keyField: 'endorser_pubkey', sigField: 'signature'});
}

export function endorseHopDigest(hop) {
  const stmt = endorseStatement(hop);
  if (typeof hop.signature !== 'string' || !SIG_RE.test(hop.signature)) throw new Error('invalid signature');
  return sha256(`${stmt}\n${hop.signature.toLowerCase()}`);
}

export function verifyEndorsementChain(hops, {nowMs = Date.now()} = {}) {
  if (!Array.isArray(hops) || hops.length === 0) {
    return {ok: false, reason: 'empty_chain', hop_count: 0, velocity_multiplier: 0, velocity_bps: 0, loop_closed: false};
  }
  const first = hops[0];
  if (!first || typeof first !== 'object' || Array.isArray(first)) {
    return {ok: false, reason: 'invalid_hop', hop_index: 1};
  }
  const parties = [];
  const handleKeys = new Map();
  const signerKeys = new Set();
  let prevHash = ZERO_HASH;
  let prevAmount = null;
  let prevEndorsee = null;
  const network = first.network;
  const originRef = first.origin_ref;
  const chainId = first.chain_id;
  let totalVolumeBig = 0n;

  for (let i = 0; i < hops.length; i++) {
    const h = hops[i];
    if (!h || typeof h !== 'object' || Array.isArray(h)) {
      return {ok: false, reason: 'invalid_hop', hop_index: i + 1};
    }
    if (h.network !== network) return {ok: false, reason: 'network_mismatch', hop_index: i + 1};
    if (h.chain_id !== chainId) return {ok: false, reason: 'chain_id_mismatch', hop_index: i + 1};
    if (h.hop_index !== i + 1) return {ok: false, reason: 'non_sequential_hop', hop_index: i + 1};
    if (h.prev_hop_sha256 !== prevHash) return {ok: false, reason: 'broken_prev_hash', hop_index: i + 1};
    if (h.origin_ref !== originRef) return {ok: false, reason: 'origin_mismatch', hop_index: i + 1};
    if (prevEndorsee !== null && h.endorser_handle !== prevEndorsee) {
      return {ok: false, reason: 'wrong_holder', hop_index: i + 1};
    }
    if (prevAmount !== null && h.amount_micro_credits > prevAmount) {
      return {ok: false, reason: 'amount_inflation', hop_index: i + 1};
    }
    if (!verifyEndorsementHop(h, {nowMs})) {
      return {ok: false, reason: 'invalid_signature_or_expired', hop_index: i + 1};
    }
    if (handleKeys.has(h.endorser_handle) && handleKeys.get(h.endorser_handle) !== h.endorser_pubkey) {
      return {ok: false, reason: 'key_mismatch', hop_index: i + 1};
    }
    handleKeys.set(h.endorser_handle, h.endorser_pubkey);
    signerKeys.add(h.endorser_pubkey);
    if (i === 0) parties.push(h.endorser_handle);
    parties.push(h.endorsee_handle);
    prevHash = endorseHopDigest(h);
    prevAmount = h.amount_micro_credits;
    prevEndorsee = h.endorsee_handle;
    totalVolumeBig += BigInt(h.amount_micro_credits);
  }
  const face = first.amount_micro_credits;
  const faceBig = BigInt(face);
  const loop_closed = new Set(parties).size < parties.length;
  const totalVolume = totalVolumeBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(totalVolumeBig) : Number.MAX_SAFE_INTEGER;
  return {
    ok: true,
    protocol: ENDORSE_PROTOCOL,
    chain_id: chainId,
    origin_ref: originRef,
    hop_count: hops.length,
    parties,
    current_holder: prevEndorsee,
    face_micro_credits: face,
    current_micro_credits: prevAmount,
    total_endorsed_micro_credits: totalVolume,
    total_endorsed_micro_credits_str: totalVolumeBig.toString(),
    velocity_multiplier: roundVelocity(totalVolumeBig, faceBig),
    velocity_bps: roundVelocityBps(totalVolumeBig, faceBig),
    distinct_holders_velocity: signerKeys.size,
    loop_closed,
    chain_sha256: prevHash,
  };
}
