/** Constitutional Endorsement & Circulation Engine (`valun-endorse/1`). Browser-safe; zero Node built-ins. */
import {randomBytes} from './random.js';
import {bytesToHex} from './bytes.js';
import {text, integer, hex, expiry, statement, signed, verified, sha256} from './engine_common.js';

export const ENDORSE_PROTOCOL = 'valun-endorse/1';
export const ENDORSE_PURPOSES = Object.freeze(['relay_bounty', 'vouch_pr', 'pay_peer', 'redeem_compute']);
export const ENDORSE_ID_RE = /^vend_[0-9a-f]{16}$/;

const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const REF_RE = /^[A-Za-z0-9_./#:-]{2,120}$/;
const ZERO_HASH = '0'.repeat(64);

function defaultExpiry() {
  return new Date(Date.now() + 30 * 86400_000).toISOString();
}

export function createEndorseChainId() {
  return 'vend_' + bytesToHex(randomBytes(8));
}

export function endorseStatement(hop) {
  text(hop.network, 'network');
  if (typeof hop.chain_id !== 'string' || !ENDORSE_ID_RE.test(hop.chain_id)) throw new Error('invalid chain_id');
  integer(hop.hop_index, 'hop_index', 1);
  if (hop.hop_index > 32) throw new Error('invalid hop_index');
  hex(hop.prev_hop_sha256, 32);
  if (hop.hop_index === 1 && hop.prev_hop_sha256 !== ZERO_HASH) throw new Error('hop 1 prev_hop_sha256 must be zeros');
  if (hop.hop_index > 1 && hop.prev_hop_sha256 === ZERO_HASH) throw new Error('hop >=2 requires prev_hop_sha256');
  if (typeof hop.origin_ref !== 'string' || !REF_RE.test(hop.origin_ref)) throw new Error('invalid origin_ref');
  if (typeof hop.endorser_handle !== 'string' || !HANDLE_RE.test(hop.endorser_handle)) throw new Error('invalid endorser_handle');
  if (typeof hop.endorsee_handle !== 'string' || !HANDLE_RE.test(hop.endorsee_handle) || hop.endorsee_handle === hop.endorser_handle) {
    throw new Error('invalid endorsee_handle');
  }
  integer(hop.amount_micro_credits, 'amount_micro_credits', 1);
  if (hop.amount_micro_credits > 1_000_000_000_000) throw new Error('invalid amount_micro_credits');
  if (!ENDORSE_PURPOSES.includes(hop.purpose)) throw new Error('invalid purpose');
  if (typeof hop.target_ref !== 'string' || !REF_RE.test(hop.target_ref)) throw new Error('invalid target_ref');
  expiry(hop.expires_at);
  return statement(ENDORSE_PROTOCOL, [
    hop.network,
    hop.chain_id,
    hop.hop_index,
    hop.prev_hop_sha256,
    hop.origin_ref,
    hop.endorser_handle,
    hop.endorsee_handle,
    hop.amount_micro_credits,
    hop.purpose,
    hop.target_ref,
    hop.expires_at,
  ]);
}

export function signEndorsementHop(fields, secretKey) {
  const hop = {
    network: fields.network ?? 'valun-testnet-1',
    chain_id: fields.chain_id ?? createEndorseChainId(),
    hop_index: fields.hop_index ?? 1,
    prev_hop_sha256: fields.prev_hop_sha256 ?? ZERO_HASH,
    origin_ref: fields.origin_ref,
    endorser_handle: fields.endorser_handle,
    endorsee_handle: fields.endorsee_handle,
    amount_micro_credits: fields.amount_micro_credits ?? 100_000,
    purpose: fields.purpose ?? 'relay_bounty',
    target_ref: fields.target_ref,
    expires_at: fields.expires_at ?? defaultExpiry(),
  };
  return signed(hop, secretKey, endorseStatement, {keyField: 'endorser_pubkey', sigField: 'signature'});
}

export function verifyEndorsementHop(hop, {publicKey, nowMs = Date.now()} = {}) {
  return verified(hop, endorseStatement, {publicKey, nowMs, keyField: 'endorser_pubkey', sigField: 'signature'});
}

export function endorseHopDigest(hop) {
  return sha256(endorseStatement(hop));
}

export function verifyEndorsementChain(hops, {nowMs = Date.now()} = {}) {
  if (!Array.isArray(hops) || hops.length === 0) {
    return {ok: false, reason: 'empty_chain', hop_count: 0, velocity_multiplier: 0, loop_closed: false};
  }
  const parties = [];
  let prevHash = ZERO_HASH;
  let prevAmount = null;
  let prevEndorsee = null;
  const originRef = hops[0].origin_ref;
  const chainId = hops[0].chain_id;
  let totalVolume = 0;

  for (let i = 0; i < hops.length; i++) {
    const h = hops[i];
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
    if (i === 0) parties.push(h.endorser_handle);
    parties.push(h.endorsee_handle);
    prevHash = endorseHopDigest(h);
    prevAmount = h.amount_micro_credits;
    prevEndorsee = h.endorsee_handle;
    totalVolume += h.amount_micro_credits;
  }
  const face = hops[0].amount_micro_credits;
  const loop_closed = new Set(parties).size < parties.length;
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
    velocity_multiplier: Number((totalVolume / face).toFixed(2)),
    loop_closed,
    chain_sha256: prevHash,
  };
}
