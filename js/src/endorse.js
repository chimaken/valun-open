/** Constitutional Endorsement & Circulation Engine (`valun-endorse/1`). Browser-safe; zero Node built-ins. */
import {publicKey} from './basis.js';
import {randomBytes} from './random.js';
import {bytesToHex, hexToBytes} from './bytes.js';
import {text, integer, hex, expiry, statement, signed, verified, sha256} from './engine_common.js';

export const ENDORSE_PROTOCOL = 'valun-endorse/1';
export const PR_OUTCOME_PROTOCOL = 'valun-pr-outcome/1';
export const ENDORSE_PURPOSES = Object.freeze(['relay_bounty', 'vouch_pr', 'pay_peer', 'redeem_compute']);
export const PR_OUTCOMES = Object.freeze(['merged', 'closed_unmerged', 'slop_rejected', 'post_merge_reverted']);
export const ENDORSE_ID_RE = /^vend_[0-9a-f]{16}$/;
const OUTCOME_FIELDS = new Set([
  'protocol', 'network', 'chain_id', 'hop_index', 'target_ref', 'outcome',
  'attester_handle', 'attester_pubkey', 'evidence_sha256', 'attested_at', 'signature',
]);
const MAX_OUTCOME_FUTURE_SKEW_MS = 300_000;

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

export function prOutcomeStatement(o) {
  if (!o || typeof o !== 'object') throw new Error('invalid pr outcome');
  if (o.protocol !== PR_OUTCOME_PROTOCOL) throw new Error('invalid protocol');
  text(o.network, 'network');
  if (typeof o.chain_id !== 'string' || !ENDORSE_ID_RE.test(o.chain_id)) throw new Error('invalid chain_id');
  integer(o.hop_index, 'hop_index', 1);
  if (o.hop_index > 32) throw new Error('invalid hop_index');
  if (typeof o.target_ref !== 'string' || !REF_RE.test(o.target_ref)) throw new Error('invalid target_ref');
  if (!PR_OUTCOMES.includes(o.outcome)) throw new Error('invalid outcome');
  if (typeof o.attester_handle !== 'string' || !HANDLE_RE.test(o.attester_handle)) throw new Error('invalid attester_handle');
  if (typeof o.attester_pubkey !== 'string' || !PUBKEY_RE.test(o.attester_pubkey)) throw new Error('invalid attester_pubkey');
  hex(o.evidence_sha256, 32);
  if (typeof o.attested_at !== 'string' || !ISO_UTC_RE.test(o.attested_at)) throw new Error('invalid attested_at');
  expiry(o.attested_at);
  return statement(PR_OUTCOME_PROTOCOL, [
    o.network,
    o.chain_id,
    o.hop_index,
    o.target_ref,
    o.outcome,
    o.attester_handle,
    o.attester_pubkey.toLowerCase(),
    o.evidence_sha256.toLowerCase(),
    o.attested_at,
  ]);
}

export function signPrOutcome(fields, secretKey) {
  const key = typeof secretKey === 'string' ? hexToBytes(hex(secretKey)) : secretKey;
  const attesterPubkey = bytesToHex(publicKey(key));
  const o = {
    protocol: PR_OUTCOME_PROTOCOL,
    network: fields.network ?? 'valun-testnet-1',
    chain_id: fields.chain_id,
    hop_index: fields.hop_index ?? 1,
    target_ref: fields.target_ref,
    outcome: fields.outcome,
    attester_handle: fields.attester_handle,
    attester_pubkey: attesterPubkey,
    evidence_sha256: String(fields.evidence_sha256 ?? ZERO_HASH).toLowerCase(),
    attested_at: fields.attested_at ?? new Date().toISOString(),
  };
  return signed(o, key, prOutcomeStatement, {keyField: 'attester_pubkey', sigField: 'signature'});
}

export function verifyPrOutcome(o, {publicKey: expectedKey, nowMs = Date.now()} = {}) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return false;
  if (![Object.prototype, null].includes(Object.getPrototypeOf(o))) return false;
  for (const k of Reflect.ownKeys(o)) {
    if (typeof k !== 'string' || !OUTCOME_FIELDS.has(k)) return false;
  }
  for (const k of OUTCOME_FIELDS) {
    if (!Object.hasOwn(o, k)) return false;
  }
  if (typeof o.attested_at !== 'string' || !ISO_UTC_RE.test(o.attested_at)) return false;
  let attestedMs;
  try { attestedMs = expiry(o.attested_at); } catch { return false; }
  if (!Number.isFinite(nowMs) || attestedMs > nowMs + MAX_OUTCOME_FUTURE_SKEW_MS || attestedMs < nowMs - MAX_LIFETIME_MS) return false;
  return verified(o, prOutcomeStatement, {publicKey: expectedKey, nowMs: 0, keyField: 'attester_pubkey', sigField: 'signature'});
}

export function prOutcomeDigest(o) {
  const stmt = prOutcomeStatement(o);
  if (typeof o.signature !== 'string' || !SIG_RE.test(o.signature)) throw new Error('invalid signature');
  return sha256(`${stmt}\n${o.signature.toLowerCase()}`);
}

// Wave 73: the Acceptance House observatory (`valun houses`, MCP valun_houses_scorecard). Pure URL and formatting
// helpers; the network read lives in flagship_mcp.js. Python twin: python/src/valun/endorse.py.
export const HOUSES_DEFAULT_SERVER = 'https://gitbills.com';
export const SCORECARD_PROTOCOL = 'valun-underwriter-scorecard/1';
export const SCORECARD_GROUPS = Object.freeze(['independent', 'operator_and_team', 'unknown']);
const SCORECARD_ROW_LIMIT = 50;
const HOST_LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const HOUSES_ORIGIN_RE = new RegExp(`^(?:https://(${HOST_LABEL}(?:\\.${HOST_LABEL})*)|http://(localhost|127\\.0\\.0\\.1|\\[::1\\]))(?::([1-9][0-9]{0,4}))?$`);
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$/;
const HOUSES_SERVER_ERROR = 'server must be a lowercase https:// origin (http:// only for localhost, 127.0.0.1 or [::1]) without credentials, path, query or fragment';
const HOUSES_HANDLE_ERROR = 'handle must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter';

/** The scorecard server's origin, trailing slashes removed. https:// for any host (a dotted-quad IPv4 when the last
 * label starts with a digit); http:// only for localhost, 127.0.0.1 and [::1]; nothing but scheme, host and port. */
export function housesServerOrigin(server = HOUSES_DEFAULT_SERVER) {
  const bad = () => { throw new Error(HOUSES_SERVER_ERROR); };
  if (typeof server !== 'string' || server.length > 300 || !/^[\x21-\x7e]+$/.test(server)) bad();
  const s = server.replace(/\/+$/, '');
  const m = HOUSES_ORIGIN_RE.exec(s);
  if (!m) bad();
  if (m[1] !== undefined) {
    const last = m[1].slice(m[1].lastIndexOf('.') + 1);
    if (m[1].length > 253 || (/^[0-9]/.test(last) && !IPV4_RE.test(m[1]))) bad();
  }
  if (m[3] !== undefined && Number(m[3]) > 65535) bad();
  return s;
}

function underwriterHandle(handle) {
  if (typeof handle !== 'string' || !HANDLE_RE.test(handle)) throw new Error(HOUSES_HANDLE_ERROR);
  return handle;
}

/** GET URL of the live scorecard: {origin}/pilot/v1/endorse/scorecard, with ?handle= for one underwriter. */
export function housesScorecardUrl({server = HOUSES_DEFAULT_SERVER, handle = null} = {}) {
  const origin = housesServerOrigin(server);
  return handle === null || handle === undefined
    ? `${origin}/pilot/v1/endorse/scorecard`
    : `${origin}/pilot/v1/endorse/scorecard?handle=${underwriterHandle(handle)}`;
}

/** Ready-to-paste README badge Markdown for one underwriter (Acceptance House). */
export function underwriterBadgeMarkdown(handle, {server = HOUSES_DEFAULT_SERVER} = {}) {
  const h = underwriterHandle(handle);
  const origin = housesServerOrigin(server);
  return `[![GitBills Underwriter](${origin}/badge/underwriter/${h}.svg)](${origin}/houses?handle=${h})`;
}

const plainObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const finiteNumber = v => typeof v === 'number' && Number.isFinite(v);
// Server text is shown as printable ASCII only (any other code point becomes '?'), so no escape sequence reaches a terminal.
const cellText = (v, max) => (typeof v === 'string' && v ? v.replace(/[^\x20-\x7e]/gu, '?').slice(0, max) : '?');
const numberText = (v, missing) => (v === undefined || v === null ? missing : finiteNumber(v) ? String(v) : '?');

/** The concise Acceptance House table `valun houses` prints for a valun-underwriter-scorecard/1 body: group, house,
 * vouches, merge %, realized fault bps, circuit breaker, vouch capacity multiplier and #250 par (% of face). */
export function formatScorecardSummary(scorecard) {
  const sc = plainObject(scorecard) ? scorecard : {};
  const s = plainObject(sc.summary) ? sc.summary : {};
  const filter = typeof sc.filter_handle === 'string' && sc.filter_handle ? ` for @${cellText(sc.filter_handle, 24)}` : '';
  const lines = [`Acceptance Houses${filter}: ${numberText(s.underwriter_count, '0')} underwriters, `
    + `${numberText(s.total_vouches, '0')} vouches, ${numberText(s.total_merged, '0')}/${numberText(s.total_resolved, '0')} merged, `
    + `${numberText(s.total_verified_slop_defaults, '0')} verified slop defaults, ${numberText(s.suspended_underwriters, '0')} suspended`];
  const rows = [];
  for (const group of SCORECARD_GROUPS) {
    const bucket = plainObject(sc[group]) ? sc[group] : {};
    for (const u of Array.isArray(bucket.underwriters) ? bucket.underwriters : []) {
      if (!plainObject(u)) continue;
      const mergePct = u.merge_rate_pct === undefined || u.merge_rate_pct === null ? 'unrated'
        : finiteNumber(u.merge_rate_pct) ? `${String(u.merge_rate_pct)}%` : '?';
      const breaker = u.circuit_breaker_status === undefined || u.circuit_breaker_status === null ? 'active'
        : cellText(u.circuit_breaker_status, 25);
      const pp = plainObject(u.par_pricing) ? u.par_pricing : {};
      const pct = finiteNumber(pp.implied_pct_of_face) ? pp.implied_pct_of_face
        : finiteNumber(pp.face_weighted_pct_of_face) ? pp.face_weighted_pct_of_face : null;
      const status = pp.par_status === undefined || pp.par_status === null ? 'priced' : cellText(pp.par_status, 16);
      rows.push([
        group, `@${cellText(u.underwriter_handle, 24)}`, numberText(u.vouch_count, '0'), mergePct,
        numberText(u.realized_default_bps, '0'), breaker, `${numberText(u.vouch_capacity_multiplier, '1')}x`,
        pct === null ? 'unpriced' : `${String(pct)}% of face (${status})`,
      ]);
    }
  }
  if (!rows.length) {
    lines.push('  (no underwriters yet)');
    return lines.join('\n');
  }
  const shown = rows.slice(0, SCORECARD_ROW_LIMIT);
  const table = [['GROUP', 'HOUSE', 'VOUCHES', 'MERGE%', 'FAULT_BPS', 'BREAKER', 'CAPACITY', 'PAR_250'], ...shown];
  const right = [false, false, true, true, true, false, true, false];
  const widths = table[0].map((_, i) => Math.max(...table.map(r => r[i].length)));
  for (const r of table) {
    lines.push('  ' + r.map((c, i) => (i === r.length - 1 ? c : right[i] ? c.padStart(widths[i]) : c.padEnd(widths[i]))).join('  '));
  }
  if (rows.length > shown.length) lines.push(`  ... and ${rows.length - shown.length} more (--json lists every house)`);
  return lines.join('\n');
}
