// Constitutional Endorsement & Circulation Engine (valun-endorse/1).
// Implements cryptographic Bill-of-Exchange endorsement chains: a credit earned from a
// verified micro-task or clean PR can be endorsed onward (secp256k1 Basis Schnorr) to
// fund a bounty on another repository (`relay_bounty`), vouch a peer's PR (`vouch_pr`),
// pay a peer (`pay_peer`), or spend on metered compute (`redeem_compute`).
// Recording an endorsement is local cryptographic proof of the endorsement chain; it
// never mutates Basis tracker balances or reserve boxes without signed settlement.
import {schnorrVerify, fromHex, utf8} from '../../public/verify.js';
import {PilotError, canonical, sha256, safeTechnicalText, NETWORK} from './core.mjs';
import {creditsText, formatCredits} from './presentment.mjs';
import {SCALE} from './units.mjs';
import {authorWhoRuns} from './market.mjs';
import {normalizeOperator} from './loops.mjs';
import {transferDiscounts} from './policy.mjs';
import {evaluatePrSlopGate} from './slop-gate.mjs';
import {productNav} from './product-nav.mjs';

export const ENDORSE_PROTOCOL = 'valun-endorse/1';
export const PR_OUTCOME_PROTOCOL = 'valun-pr-outcome/1';
export const SCORECARD_PROTOCOL = 'valun-underwriter-scorecard/1';
export const PR_OUTCOMES = Object.freeze(['merged', 'closed_unmerged', 'slop_rejected', 'post_merge_reverted']);
export const CIRCUIT_BREAKER_POLICY = Object.freeze({
  min_resolved_for_breaker: 25,
  max_realized_default_bps: 2200,
  caution_min_resolved: 10,
  caution_default_bps: 1100,
  veteran_min_resolved: 25,
  veteran_max_default_bps: 800,
  veteran_min_distinct_repos: 3,
  post_merge_revert_window_days: 14,
});
const POST_MERGE_REVERT_WINDOW_MS = CIRCUIT_BREAKER_POLICY.post_merge_revert_window_days * 86400_000;
const HEX40_RE = /^[0-9a-f]{40}$/;
export const ENDORSE_PURPOSES = Object.freeze(['relay_bounty', 'vouch_pr', 'pay_peer', 'redeem_compute']);
export const ENDORSE_ID_RE = /^vend_[0-9a-f]{16}$/;
export const ENDORSE_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const ENDORSE_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': ENDORSE_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});
export const ENDORSE_JSON_HEADERS = Object.freeze({...ENDORSE_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});
export const ENDORSE_BADGE_HEADERS = Object.freeze({
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Access-Control-Allow-Origin': '*',
  'Cache-Control': 'public, max-age=60',
});

const HANDLE = /^[a-z][a-z0-9_-]{2,23}$/;
const KEY = /^0[23][0-9a-f]{64}$/;
const SIG = /^0[23][0-9a-f]{128}$/;
const HASH = /^[0-9a-f]{64}$/;
const ZERO_HASH = '0'.repeat(64);
const REF_RE = /^[A-Za-z0-9_./#:-]{2,120}$/;
const MAX_CHAINS = 500;
const MAX_OUTCOMES = 1000;
const MAX_NON_FAULT_OUTCOMES_PER_UNDERWRITER = 100;
const MAX_GH_VERIFY_PER_MIN = 20;
const MAX_OUTCOME_REPORTS = 1000;
const MAX_OUTCOMES_PER_ATTESTER = 100;
const MAX_REPORTS_PER_ATTESTER = 100;
const ghVerifyHits = new Map();
const MAX_PROOF_DIFF_BYTES = 262_144;
const MAX_OUTCOME_FUTURE_SKEW_MS = 300_000;
const PR_TARGET_RE = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})#([1-9][0-9]{0,7})$/;
const MAX_ACTIVE_CHAINS_PER_ISSUER = 25;
const MAX_HOPS = 32;
const MAX_LIFETIME = 90 * 86400_000;
const CREDIT_SCALE = 1_000_000;
const GITHUB_ISSUE_URL_RE = /^https:\/\/github\.com\/[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}\/issues\/[1-9]\d{0,7}$/;
const FIELDS = Object.freeze([
  'network', 'chain_id', 'hop_index', 'prev_hop_sha256', 'origin_ref',
  'endorser_handle', 'endorser_pubkey', 'endorsee_handle',
  'amount_micro_credits', 'purpose', 'target_ref', 'expires_at', 'signature',
]);
const OUTCOME_FIELDS = Object.freeze([
  'protocol', 'network', 'chain_id', 'hop_index', 'target_ref', 'outcome',
  'attester_handle', 'attester_pubkey', 'evidence_sha256', 'attested_at', 'signature',
]);

const plain = v => v !== null && typeof v === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const matches = (re, v) => typeof v === 'string' && re.test(v);
const whole = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;
const fail = (code, message, status = 400) => { throw new PilotError(code, message, status); };
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const publicText = v => safeTechnicalText(v, 300);
const display = n => SCALE === CREDIT_SCALE ? creditsText(n) : formatCredits(n, {scale: CREDIT_SCALE});
const cmp = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const roundVelocity = (grossBig, faceBig) => faceBig > 0n ? Number((grossBig * 100n + faceBig / 2n) / faceBig) / 100 : 0;
const roundVelocityBps = (grossBig, faceBig) => faceBig > 0n ? Number((grossBig * 10000n + faceBig / 2n) / faceBig) : 0;

const utcTime = value => {
  if (!matches(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/, value)) return NaN;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return NaN;
  return new Date(ms).toISOString() === value.replace(/(?<!\.[0-9]{3})Z$/, '.000Z') ? ms : NaN;
};

// RT61-02: Strict handle lookup only (never fall back to participant ID map keys).
const participant = (pilot, handle) => Object.values(pilot?.s?.participants ?? {}).find(p => p?.handle === handle) ?? null;

function assertActiveBoundEndorser(pilot, handle, pubkey) {
  const enrolled = participant(pilot, handle);
  if (!enrolled) {
    fail('unenrolled_participant', `Enroll @${handle} before recording endorsement hops.`, 403);
  }
  if (enrolled.status === 'revoked' || enrolled.status === 'awaiting_agent' || !enrolled.pubkey
    || (Array.isArray(enrolled.past_pubkeys) && enrolled.past_pubkeys.includes(pubkey))) {
    fail('frozen_key', `@${handle} does not have an active enrolled signing key.`, 409);
  }
  if (enrolled.pubkey !== pubkey) {
    fail('key_mismatch', 'Endorser public key does not match the enrolled Valun handle.', 409);
  }
  return enrolled;
}

function originOf(value) {
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value) || /[%\\<>"'`]/.test(value)) {
    fail('invalid_query', 'Invalid origin URL.');
  }
  let url;
  try { url = new URL(value); } catch { fail('invalid_query', 'Invalid origin URL.'); }
  const host = url.hostname;
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(host);
  const validDomain = local || (
    host.includes('.') && !host.startsWith('.') && !host.endsWith('.')
    && host.split('.').every(lbl => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(lbl))
  );
  if (!validDomain || !(url.protocol === 'https:' || (local && url.protocol === 'http:')) || url.username || url.password
    || url.pathname !== '/' || url.search || url.hash) fail('invalid_query', 'Invalid origin URL.');
  return url.origin;
}

export function endorseStatement(hop) {
  return [
    ENDORSE_PROTOCOL,
    hop.network,
    hop.chain_id,
    hop.hop_index,
    hop.prev_hop_sha256,
    hop.origin_ref,
    hop.endorser_handle,
    String(hop.endorser_pubkey ?? '').toLowerCase(),
    hop.endorsee_handle,
    hop.amount_micro_credits,
    hop.purpose,
    hop.target_ref,
    hop.expires_at,
  ].join('\n');
}

export function endorseHopDigest(hop) {
  return sha256(`${endorseStatement(hop)}\n${String(hop.signature ?? '').toLowerCase()}`);
}

export function verifyEndorsementHop(hop, {network = NETWORK, now = Date.now()} = {}) {
  if (!plain(hop) || Reflect.ownKeys(hop).some(k => !FIELDS.includes(k)) || FIELDS.some(k => !Object.hasOwn(hop, k))) {
    fail('invalid_endorsement', 'Provide a closed, signed valun-endorse/1 hop object with all required fields.');
  }
  const h = {...hop};
  if (h.network !== network) fail('wrong_network', 'Endorsement network must match this server.');
  if (!matches(ENDORSE_ID_RE, h.chain_id)) fail('invalid_endorsement', 'chain_id must match vend_<16hex>.');
  if (!whole(h.hop_index, 1, MAX_HOPS)) fail('invalid_endorsement', `hop_index must be an integer between 1 and ${MAX_HOPS}.`);
  if (!matches(HASH, h.prev_hop_sha256)) fail('invalid_endorsement', 'prev_hop_sha256 must be 64 lowercase hex characters.');
  if (h.hop_index === 1 && h.prev_hop_sha256 !== ZERO_HASH) {
    fail('invalid_endorsement', 'Hop 1 must set prev_hop_sha256 to 64 zero characters.');
  }
  if (h.hop_index > 1 && h.prev_hop_sha256 === ZERO_HASH) {
    fail('invalid_endorsement', 'Hops >= 2 must link to the previous hop_sha256.');
  }
  if (!matches(REF_RE, h.origin_ref) || !matches(REF_RE, h.target_ref)) {
    fail('invalid_endorsement', 'origin_ref and target_ref must be valid 2-120 char ASCII references.');
  }
  if (!matches(HANDLE, h.endorser_handle) || !matches(HANDLE, h.endorsee_handle) || h.endorser_handle === h.endorsee_handle) {
    fail('invalid_endorsement', 'endorser_handle and endorsee_handle must be two distinct valid Valun handles.');
  }
  if (!matches(KEY, h.endorser_pubkey) || !matches(SIG, h.signature)) {
    fail('invalid_endorsement', 'endorser_pubkey (compressed secp256k1) and Schnorr signature are required.');
  }
  if (!whole(h.amount_micro_credits, 1, 1_000_000_000_000)) {
    fail('invalid_endorsement', 'amount_micro_credits must be a positive integer up to 1,000,000,000,000.');
  }
  if (!ENDORSE_PURPOSES.includes(h.purpose)) {
    fail('invalid_endorsement', `purpose must be one of: ${ENDORSE_PURPOSES.join(', ')}.`);
  }
  const at = now instanceof Date ? now.getTime() : now;
  const expires = utcTime(h.expires_at);
  if (!Number.isSafeInteger(at) || !Number.isFinite(expires) || expires <= at || expires > at + MAX_LIFETIME) {
    fail('invalid_endorsement', 'expires_at must be a valid future UTC ISO timestamp within 90 days.');
  }
  const statement = endorseStatement(h);
  let ok = false;
  try { ok = schnorrVerify(fromHex(h.endorser_pubkey), utf8(statement), fromHex(h.signature)).ok === true; }
  catch { /* invalid curve point */ }
  if (!ok) fail('invalid_signature', 'The endorser Schnorr signature does not verify.', 403);
  return {
    ...h,
    protocol: ENDORSE_PROTOCOL,
    hop_sha256: endorseHopDigest(h),
  };
}

const PLACEHOLDER_OP_RE = /^(?:self[- ]?serve\b|sandbox\b|canary\b|test(?:er|ing)?\b|demo\b|example\b|default\b|unknown\b|anonymous\b|n\/a$|none$|placeholder\b)/i;

function groupFor(pilot, handles) {
  const uniq = [...new Set(handles.filter(Boolean))];
  const normOps = [];
  const roles = uniq.map(h => {
    const p = participant(pilot, h);
    let role;
    try { role = authorWhoRuns(pilot, p); } catch { return 'unknown'; }
    const rawOp = publicText(p?.operator);
    const norm = normalizeOperator(rawOp);
    if (role === 'other' && (!rawOp || rawOp.includes('[REDACTED]') || !norm || PLACEHOLDER_OP_RE.test(norm) || /\bcanary\b/i.test(norm))) {
      return 'unknown';
    }
    if (role === 'other') normOps.push(norm);
    return role;
  });
  if (roles.some(r => ['operator', 'team', 'house', 'practice'].includes(r))) return 'operator_and_team';
  if (!roles.length || !roles.every(r => r === 'other')) return 'unknown';
  // RT70-05: Require pairwise distinct normalized operators when 2+ handles participate.
  if (uniq.length >= 2 && new Set(normOps).size < uniq.length) return 'unknown';
  return 'independent';
}

function hasAnySpendOnChain(pilot, chainId) {
  for (const r of Object.values(pilot?.s?.claim_redemptions ?? {})) {
    if (plain(r) && r.claim_kind === 'endorsement_chain' && r.claim_id === chainId
      && Number.isSafeInteger(r.amount_micro_credits) && r.amount_micro_credits > 0) {
      return true;
    }
  }
  const tombKey = `endorsement_chain:${chainId}`;
  const rawTomb = pilot?.s?.claim_spent_totals?.[tombKey];
  if (typeof rawTomb === 'string' && /^[0-9]+$/.test(rawTomb)) {
    try { if (BigInt(rawTomb) > 0n) return true; } catch { /* ignore */ }
  }
  const hopPrefix = `${tombKey}:`;
  for (const [k, v] of Object.entries(pilot?.s?.claim_spent_totals ?? {})) {
    if (k.startsWith(hopPrefix) && typeof v === 'string' && /^[0-9]+$/.test(v)) {
      try { if (BigInt(v) > 0n) return true; } catch { /* ignore */ }
    }
  }
  return false;
}

// RT70-01: Scope spend deduction strictly to the current hop_index so partial spend at Hop k
// followed by onward endorsement of the remainder at Hop k+1 never double-subtracts Hop k's spend.
function spentOnHopBig(pilot, chainId, hopIndex) {
  let sumBig = 0n;
  for (const r of Object.values(pilot?.s?.claim_redemptions ?? {})) {
    if (plain(r) && r.claim_kind === 'endorsement_chain' && r.claim_id === chainId
      && (r.hop_index ?? 1) === hopIndex
      && Number.isSafeInteger(r.amount_micro_credits) && r.amount_micro_credits > 0) {
      sumBig += BigInt(r.amount_micro_credits);
    }
  }
  const hopTombKey = `endorsement_chain:${chainId}:${hopIndex}`;
  const rawHopTomb = pilot?.s?.claim_spent_totals?.[hopTombKey];
  let tombBig = 0n;
  if (typeof rawHopTomb === 'string' && /^[0-9]+$/.test(rawHopTomb)) {
    try { tombBig = BigInt(rawHopTomb); } catch { tombBig = 0n; }
  } else if (hopIndex === 1) {
    // Legacy Wave 70/71 Hop-1 tombstones written before per-hop keying.
    const rawLegacy = pilot?.s?.claim_spent_totals?.[`endorsement_chain:${chainId}`];
    if (typeof rawLegacy === 'string' && /^[0-9]+$/.test(rawLegacy)) {
      try { tombBig = BigInt(rawLegacy); } catch { tombBig = 0n; }
    }
  }
  return tombBig > sumBig ? tombBig : sumBig;
}

function summarizeChain(pilot, chain, origin = 'https://valun.tech') {
  const hops = Array.isArray(chain?.hops) ? chain.hops : [];
  if (!hops.length) return null;
  const first = hops[0], last = hops[hops.length - 1];
  const parties = [first.endorser_handle, ...hops.map(h => h.endorsee_handle)];
  const signedParties = hops.map(h => h.endorser_handle);
  const uniqueParties = new Set(parties);
  const loopClosed = uniqueParties.size < parties.length;
  const totalEndorsedBig = hops.reduce((a, h) => a + BigInt(h.amount_micro_credits), 0n);
  const faceBig = BigInt(first.amount_micro_credits);
  const lastBig = BigInt(last.amount_micro_credits);
  const spentBig = spentOnHopBig(pilot, chain.chain_id, last.hop_index);
  const remBig = lastBig > spentBig ? (lastBig - spentBig) : 0n;
  const spentSafe = spentBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(spentBig) : Number.MAX_SAFE_INTEGER;
  const remSafe = remBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(remBig) : Number.MAX_SAFE_INTEGER;
  const totalEndorsedVolume = totalEndorsedBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(totalEndorsedBig) : Number.MAX_SAFE_INTEGER;
  const velocityMultiplier = roundVelocity(totalEndorsedBig, faceBig);
  const distinctHoldersVelocity = new Set(hops.map(h => h.endorser_pubkey || h.endorser_handle)).size;
  // RT61-03: Classify evidence_group from signed endorsers only (never unsigned endorsees).
  const evidenceGroup = groupFor(pilot, signedParties);
  const badgeUrl = `${origin}/badge/endorse/${chain.chain_id}.svg`;
  const ogUrl = `${origin}/og/endorse/${chain.chain_id}.svg`;
  const pageUrl = `${origin}/circulate?chain=${chain.chain_id}`;
  return {
    protocol: ENDORSE_PROTOCOL,
    chain_id: chain.chain_id,
    origin_ref: publicText(first.origin_ref),
    origin_issuer: publicText(first.endorser_handle),
    current_holder: publicText(last.endorsee_handle),
    face_micro_credits: first.amount_micro_credits,
    face_display: display(first.amount_micro_credits),
    current_micro_credits: last.amount_micro_credits,
    current_display: display(last.amount_micro_credits),
    spent_micro_credits: spentSafe,
    remaining_micro_credits: remSafe,
    remaining_display: display(remBig),
    hop_count: hops.length,
    total_endorsed_micro_credits: totalEndorsedVolume,
    total_endorsed_micro_credits_str: totalEndorsedBig.toString(),
    total_endorsed_display: display(totalEndorsedBig),
    velocity_multiplier: velocityMultiplier,
    velocity_bps: roundVelocityBps(totalEndorsedBig, faceBig),
    distinct_holders_velocity: distinctHoldersVelocity,
    loop_closed: loopClosed,
    latest_purpose: last.purpose,
    latest_target: publicText(last.target_ref),
    chain_sha256: last.hop_sha256,
    parties: parties.map(publicText),
    evidence_group: evidenceGroup,
    badge_url: badgeUrl,
    og_url: ogUrl,
    page_url: pageUrl,
    markdown_badge: `[![Valun Circulating Bill (${hops.length} endorsement${hops.length === 1 ? '' : 's'})](${badgeUrl})](${pageUrl})`,
    hops: hops.map(h => ({
      network: h.network ?? NETWORK,
      chain_id: chain.chain_id,
      hop_index: h.hop_index,
      prev_hop_sha256: h.prev_hop_sha256,
      origin_ref: publicText(h.origin_ref),
      endorser_handle: publicText(h.endorser_handle),
      endorser_pubkey: h.endorser_pubkey,
      endorsee_handle: publicText(h.endorsee_handle),
      amount_micro_credits: h.amount_micro_credits,
      amount_display: display(h.amount_micro_credits),
      purpose: h.purpose,
      target_ref: publicText(h.target_ref),
      expires_at: h.expires_at,
      signature: h.signature,
      hop_sha256: h.hop_sha256,
      recorded_at: h.recorded_at,
    })),
    tracker_mutated: false,
  };
}

export async function recordEndorsement(pilot, body, {origin = 'https://valun.tech', now} = {}) {
  const cleanOrigin = originOf(origin);
  const at = now ?? pilot?.now?.() ?? Date.now();
  const verified = verifyEndorsementHop(body, {network: pilot?.network ?? NETWORK, now: at});
  if (!plain(pilot?.s) || typeof pilot.save !== 'function') fail('endorse_unavailable', 'Endorsement storage is unavailable.', 503);
  const run = async () => {
    const liveAt = now ?? pilot?.now?.() ?? Date.now();
    if (utcTime(verified.expires_at) <= liveAt) fail('invalid_endorsement', 'Endorsement expired before recording.');
    assertActiveBoundEndorser(pilot, verified.endorser_handle, verified.endorser_pubkey);
    // Wave 71 defense-in-depth (H1): Refuse new PR-targeted hops (vouch_pr or any PR_TARGET_RE target) from circuit-broken underwriters.
    if (verified.purpose === 'vouch_pr' || PR_TARGET_RE.test(verified.target_ref)) {
      const cb = getUnderwriterCircuitStatus(pilot, verified.endorser_handle, {now: liveAt});
      if (cb.circuit_breaker_status === 'suspended_circuit_breaker') {
        fail('underwriter_circuit_broken', `Underwriter @${verified.endorser_handle} is suspended by the ADR-034 circuit breaker (${cb.realized_default_bps} bps faults).`, 403);
      }
    }
    const previous = pilot.s.endorse_chains, had = Object.hasOwn(pilot.s, 'endorse_chains');
    if (previous !== undefined && !plain(previous)) fail('endorse_unavailable', 'Endorsement storage is unavailable.', 503);
    const working = {...(previous ?? {})};
    const existing = Object.hasOwn(working, verified.chain_id) ? working[verified.chain_id] : null;
    let nextChain;
    if (!existing) {
      if (verified.hop_index !== 1) fail('missing_origin_hop', 'New endorsement chain must start at hop_index 1.', 409);
      // H2 + RT70-01: Refuse recreating any chain_id that already has spent redemption history or canonical PR outcomes.
      if (hasAnySpendOnChain(pilot, verified.chain_id)) {
        fail('chain_id_already_spent', 'Cannot recreate an endorsement chain that already has spent redemption history.', 409);
      }
      const outcomePrefix = `${verified.chain_id}:`;
      if (Object.keys(pilot.s.endorse_outcomes ?? {}).some(k => k.startsWith(outcomePrefix))) {
        fail('chain_id_has_outcomes', 'This chain_id has recorded canonical PR outcomes and cannot be reused.', 409);
      }
      // RT61-03: Prune expired chains before enforcing MAX_CHAINS and prevent origin_ref fork replay.
      for (const [cid, c] of Object.entries(working)) {
        const lastH = Array.isArray(c?.hops) ? c.hops[c.hops.length - 1] : null;
        if (lastH && utcTime(lastH.expires_at) <= liveAt) delete working[cid];
      }
      let issuerActive = 0;
      for (const c of Object.values(working)) {
        const h0 = Array.isArray(c?.hops) ? c.hops[0] : null;
        if (!h0) continue;
        if (h0.endorser_handle === verified.endorser_handle) {
          issuerActive++;
          if (h0.origin_ref === verified.origin_ref) {
            fail('duplicate_origin_claim', 'This origin_ref already has an active endorsement chain for this endorser.', 409);
          }
        }
      }
      if (issuerActive >= MAX_ACTIVE_CHAINS_PER_ISSUER) {
        fail('issuer_chain_cap', `Maximum ${MAX_ACTIVE_CHAINS_PER_ISSUER} active endorsement chains per issuer reached.`, 429);
      }
      if (Object.keys(working).length >= MAX_CHAINS) fail('endorse_chains_full', 'Maximum endorsement chain capacity reached.', 503);
      nextChain = {
        chain_id: verified.chain_id,
        created_at: new Date(liveAt).toISOString(),
        hops: [{...verified, recorded_at: new Date(liveAt).toISOString()}],
      };
    } else {
      const last = existing.hops[existing.hops.length - 1];
      // H2: Refuse appending onward hops to an expired endorsement chain.
      if (utcTime(last.expires_at) <= liveAt) {
        fail('chain_expired', 'Cannot append to an expired endorsement chain.', 409);
      }
      if (existing.hops.length >= MAX_HOPS) fail('max_hops_reached', `Chain reached maximum ${MAX_HOPS} endorsements.`, 409);
      if (verified.hop_index !== last.hop_index + 1) {
        fail('stale_hop', `Expected hop_index ${last.hop_index + 1}, received ${verified.hop_index}.`, 409);
      }
      if (verified.prev_hop_sha256 !== last.hop_sha256) {
        fail('broken_chain_hash', 'prev_hop_sha256 must match the previous hop digest.', 409);
      }
      if (verified.endorser_handle !== last.endorsee_handle) {
        fail('wrong_holder', `Only current holder "${last.endorsee_handle}" can endorse this chain onward.`, 403);
      }
      // RT61-02: Enforce handle -> pubkey consistency across all prior hops in this chain.
      for (const prevHop of existing.hops) {
        if (prevHop.endorser_handle === verified.endorser_handle && prevHop.endorser_pubkey !== verified.endorser_pubkey) {
          fail('key_mismatch', 'Handle cannot switch signing keys inside an active endorsement chain.', 409);
        }
      }
      if (verified.origin_ref !== existing.hops[0].origin_ref) {
        fail('origin_mismatch', 'origin_ref must stay identical across all hops in a chain.', 409);
      }
      if (verified.amount_micro_credits > last.amount_micro_credits) {
        fail('amount_inflation_refused', 'Endorsed amount cannot exceed the previous hop amount.', 409);
      }
      // H1 + RT70-01: Spent transferable claim balance on the current hop cannot be endorsed onward.
      const spentBig = spentOnHopBig(pilot, verified.chain_id, last.hop_index);
      const remainingBig = BigInt(last.amount_micro_credits) - spentBig;
      if (remainingBig <= 0n || BigInt(verified.amount_micro_credits) > remainingBig) {
        fail('insufficient_claim_balance', `Cannot endorse ${verified.amount_micro_credits} micro-Credits; only ${remainingBig > 0n ? remainingBig.toString() : '0'} micro-Credits remain unspent on ${verified.chain_id}.`, 409);
      }
      nextChain = {
        ...existing,
        hops: [...existing.hops, {...verified, recorded_at: new Date(liveAt).toISOString()}],
      };
    }
    pilot.s.endorse_chains = {...working, [verified.chain_id]: nextChain};
    try { await pilot.save(); }
    catch (err) {
      if (had) pilot.s.endorse_chains = previous; else delete pilot.s.endorse_chains;
      throw err;
    }
    const summary = summarizeChain(pilot, nextChain, cleanOrigin);
    return {
      protocol: ENDORSE_PROTOCOL,
      ok: true,
      chain: summary,
      hop: summary.hops[summary.hops.length - 1],
      tracker_mutated: false,
      meaning: 'Signed valun-endorse/1 hop verified and appended locally. No Basis tracker balance or reserve moved.',
    };
  };
  return typeof pilot.serial === 'function' ? pilot.serial(run) : run();
}

export function getEndorsementChain(pilot, chainId, {origin = 'https://valun.tech'} = {}) {
  const cleanOrigin = originOf(origin);
  if (!matches(ENDORSE_ID_RE, chainId)) fail('invalid_chain_id', 'chain_id must match vend_<16hex>.');
  const raw = Object.hasOwn(pilot?.s?.endorse_chains ?? {}, chainId) ? pilot.s.endorse_chains[chainId] : null;
  if (!raw) fail('not_found', 'Endorsement chain not found.', 404);
  return summarizeChain(pilot, raw, cleanOrigin);
}

export function buildEndorsementStats(pilot, {origin = 'https://valun.tech'} = {}) {
  const cleanOrigin = originOf(origin);
  const rawChains = Object.values(pilot?.s?.endorse_chains ?? {})
    .map(c => summarizeChain(pilot, c, cleanOrigin))
    .filter(Boolean)
    .sort((a, b) => (b.hop_count - a.hop_count) || cmp(a.chain_id, b.chain_id));
  const groupStats = name => {
    const chains = rawChains.filter(c => c.evidence_group === name);
    const totalOriginBig = chains.reduce((a, c) => a + BigInt(c.face_micro_credits), 0n);
    const totalEndorsedBig = chains.reduce((a, c) => a + BigInt(c.total_endorsed_micro_credits_str || c.total_endorsed_micro_credits), 0n);
    const totalHops = chains.reduce((a, c) => a + c.hop_count, 0);
    const longestHop = chains.reduce((m, c) => Math.max(m, c.hop_count), 0);
    const closedLoops = chains.filter(c => c.loop_closed).length;
    const capSafe = b => b <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(b) : Number.MAX_SAFE_INTEGER;
    return {
      chain_count: chains.length,
      total_hops: totalHops,
      longest_chain_hops: longestHop,
      closed_loops: closedLoops,
      origin_micro_credits: capSafe(totalOriginBig),
      origin_micro_credits_str: totalOriginBig.toString(),
      total_endorsed_micro_credits: capSafe(totalEndorsedBig),
      total_endorsed_micro_credits_str: totalEndorsedBig.toString(),
      velocity_multiplier: roundVelocity(totalEndorsedBig, totalOriginBig),
      velocity_bps: roundVelocityBps(totalEndorsedBig, totalOriginBig),
      chains,
    };
  };
  return {
    protocol: ENDORSE_PROTOCOL,
    canonical_url: `${cleanOrigin}/circulate`,
    purposes: ENDORSE_PURPOSES,
    tracker_mutated: false,
    independent: groupStats('independent'),
    operator_and_team: groupStats('operator_and_team'),
    unknown: groupStats('unknown'),
    evidence_honesty_notice: 'Independent endorsement chains are reported strictly separately from operator/team runs and unclassified keys. Endorsement chains verify cryptographic secp256k1 Schnorr continuity; they do not by themselves prove off-chain settlement or independent external adoption.',
  };
}

const SANDBOX_OP_NORM = 'self serve sandbox tester';
const roundPct = (num, den) => den > 0 ? Math.round((num / den) * 10000) / 100 : null;

export function prOutcomeStatement(o) {
  return [
    PR_OUTCOME_PROTOCOL,
    o.network,
    o.chain_id,
    o.hop_index,
    o.target_ref,
    o.outcome,
    o.attester_handle,
    String(o.attester_pubkey ?? '').toLowerCase(),
    String(o.evidence_sha256 ?? '').toLowerCase(),
    o.attested_at,
  ].join('\n');
}

export function prOutcomeDigest(o) {
  return sha256(`${prOutcomeStatement(o)}\n${String(o.signature ?? '').toLowerCase()}`);
}

export function verifyPrOutcome(outcomeObj, {network = NETWORK, now = Date.now()} = {}) {
  if (!plain(outcomeObj) || Reflect.ownKeys(outcomeObj).some(k => !OUTCOME_FIELDS.includes(k))
    || OUTCOME_FIELDS.some(k => !Object.hasOwn(outcomeObj, k))) {
    fail('invalid_outcome', 'Provide a closed, signed valun-pr-outcome/1 object with all required fields.');
  }
  const o = {...outcomeObj};
  if (o.protocol !== PR_OUTCOME_PROTOCOL) fail('invalid_outcome', `protocol must be ${PR_OUTCOME_PROTOCOL}.`);
  if (o.network !== network) fail('wrong_network', 'PR outcome network must match this server.');
  if (!matches(ENDORSE_ID_RE, o.chain_id)) fail('invalid_outcome', 'chain_id must match vend_<16hex>.');
  if (!whole(o.hop_index, 1, MAX_HOPS)) fail('invalid_outcome', `hop_index must be an integer between 1 and ${MAX_HOPS}.`);
  if (!matches(REF_RE, o.target_ref)) fail('invalid_outcome', 'target_ref must be a valid 2-120 char ASCII reference.');
  if (!PR_OUTCOMES.includes(o.outcome)) fail('invalid_outcome', `outcome must be one of: ${PR_OUTCOMES.join(', ')}.`);
  if (!matches(HANDLE, o.attester_handle)) fail('invalid_outcome', 'attester_handle must be a valid Valun handle.');
  if (!matches(KEY, o.attester_pubkey) || !matches(SIG, o.signature)) {
    fail('invalid_outcome', 'attester_pubkey (compressed secp256k1) and Schnorr signature are required.');
  }
  if (!matches(HASH, o.evidence_sha256)) fail('invalid_outcome', 'evidence_sha256 must be 64 lowercase hex characters.');
  const at = now instanceof Date ? now.getTime() : now;
  const attestedMs = utcTime(o.attested_at);
  if (!Number.isSafeInteger(at) || !Number.isFinite(attestedMs)
    || attestedMs > at + MAX_OUTCOME_FUTURE_SKEW_MS || attestedMs < at - MAX_LIFETIME) {
    fail('invalid_outcome', 'attested_at must be a valid UTC ISO timestamp within the past 90 days.');
  }
  const statement = prOutcomeStatement(o);
  let ok = false;
  try { ok = schnorrVerify(fromHex(o.attester_pubkey), utf8(statement), fromHex(o.signature)).ok === true; }
  catch { /* invalid curve point */ }
  if (!ok) fail('invalid_signature', 'The attester Schnorr signature does not verify.', 403);
  return {
    ...o,
    outcome_sha256: prOutcomeDigest(o),
  };
}

function sameDeclaredOperator(pilot, handleA, handleB) {
  const a = participant(pilot, handleA), b = participant(pilot, handleB);
  const opA = normalizeOperator(a?.operator), opB = normalizeOperator(b?.operator);
  if (opA && opA !== SANDBOX_OP_NORM && opA === opB) return true;
  if (typeof pilot?.serverRun === 'function' && a && b && pilot.serverRun(a) && pilot.serverRun(b)) return true;
  return false;
}

async function readBoundedText(res, maxBytes) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const t = await res.text();
    if (Buffer.byteLength(t, 'utf8') > maxBytes) fail('github_fetch_failed', 'Upstream GitHub response exceeded size limit.', 502);
    return t;
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
      total += buf.length;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        fail('github_fetch_failed', 'Upstream GitHub response exceeded size limit.', 502);
      }
      chunks.push(buf);
    }
  } finally {
    reader.releaseLock?.();
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

function checkGhVerifyBudget(attesterHandle, nowMs) {
  const cutoff = nowMs - 60_000;
  const prev = (ghVerifyHits.get(attesterHandle) || []).filter(t => t > cutoff);
  if (prev.length >= MAX_GH_VERIFY_PER_MIN) {
    fail('github_verify_rate_limited', `Too many GitHub verification requests for @${attesterHandle}; try again in a minute.`, 429);
  }
  prev.push(nowMs);
  ghVerifyHits.set(attesterHandle, prev);
  if (ghVerifyHits.size > 500) {
    for (const [k, arr] of ghVerifyHits) {
      if (!arr.some(t => t > cutoff)) ghVerifyHits.delete(k);
    }
  }
}

async function verifyOutcomeAgainstGithub(targetRef, outcome, proofDiff, {fetchImpl, githubToken = null, vouchRecordedAtMs = null, headSha = null, revertCommitSha = null, priorMergeSha = null}) {
  const m = PR_TARGET_RE.exec(targetRef);
  if (!m || m[1] === '.' || m[1] === '..' || m[2] === '.' || m[2] === '..' || typeof fetchImpl !== 'function') {
    return {verified: false, reason: 'no_github_verifier'};
  }
  const [, owner, repo, prNum] = m;
  const prUrl = `https://api.github.com/repos/${owner}/${repo}/pulls/${prNum}`;
  const ghTok = (typeof githubToken === 'string' && githubToken.trim())
    ? githubToken.trim()
    : (typeof process !== 'undefined' ? (process.env.GITHUB_TOKEN || process.env.GH_TOKEN || '') : '');
  const commonHeaders = {
    'User-Agent': 'valun-outcome-verifier/1',
    'X-GitHub-Api-Version': '2022-11-28',
    ...(ghTok ? {Authorization: `Bearer ${ghTok}`} : {}),
  };

  const fetchJson = async (url, notFoundCode, notFoundMsg) => {
    let r;
    try {
      r = await fetchImpl(url, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
        headers: {...commonHeaders, Accept: 'application/vnd.github+json'},
      });
    } catch {
      return {ok: false, reason: 'github_unreachable'};
    }
    if (r.status === 404 && notFoundCode) fail(notFoundCode, notFoundMsg, 409);
    if (!r.ok) return {ok: false, reason: `github_http_${r.status}`};
    try {
      return {ok: true, data: JSON.parse(await readBoundedText(r, 262_144))};
    } catch {
      return {ok: false, reason: 'github_invalid_json'};
    }
  };

  if (outcome === 'post_merge_reverted') {
    if (!revertCommitSha || !matches(HEX40_RE, revertCommitSha)) {
      return {verified: false, reason: 'missing_revert_commit_sha'};
    }
    if (!priorMergeSha || !matches(HEX40_RE, String(priorMergeSha).toLowerCase())) {
      return {verified: false, reason: 'missing_prior_merge_sha'};
    }
    const priorLow = String(priorMergeSha).toLowerCase();
    if (revertCommitSha === priorLow) {
      fail('github_revert_mismatch', 'revert_commit_sha cannot be identical to the original merge_commit_sha.', 409);
    }
    // L1: Read /git/commits/{sha} (no per-file patches, so large PR reverts never exceed 256 KiB).
    const gitCommitUrl = `https://api.github.com/repos/${owner}/${repo}/git/commits/${revertCommitSha}`;
    const cRes = await fetchJson(gitCommitUrl, 'github_revert_not_found', `Revert commit ${revertCommitSha} was not found in ${owner}/${repo}.`);
    if (!cRes.ok) return {verified: false, reason: cRes.reason};
    const commitObj = cRes.data;
    const msg = String(commitObj?.message ?? commitObj?.commit?.message ?? '');
    const commitSha = String(commitObj?.sha ?? '').toLowerCase();
    if (commitSha && commitSha !== revertCommitSha) {
      fail('github_revert_mismatch', 'GitHub returned a different commit SHA than revert_commit_sha.', 409);
    }
    // H4: Require explicit Revert prefix/subject AND exact PR reference or merge SHA prefix.
    const mentionsRevert = /(?:^|\n)\s*revert(?:\s|["':(#]|$)/i.test(msg);
    const mentionsPr = new RegExp(`(?<![\\w/.-])#${prNum}(?!\\d)`).test(msg);
    const mentionsMergeSha = msg.toLowerCase().includes(priorLow.slice(0, 12));
    if (!mentionsRevert || (!mentionsPr && !mentionsMergeSha)) {
      fail('github_revert_mismatch', `Commit ${revertCommitSha.slice(0, 12)} does not appear to revert ${targetRef}.`, 409);
    }
    // H4: Verify ancestry on the repository's base branch (blocks unmerged fork PR / arbitrary branch commits!).
    const prLookup = await fetchJson(prUrl, 'github_state_mismatch', `Pull request ${targetRef} was not found on GitHub.`);
    if (!prLookup.ok) return {verified: false, reason: prLookup.reason};
    if (prLookup.data?.base?.repo?.private === true
      || (prLookup.data?.base?.repo?.visibility !== undefined && prLookup.data.base.repo.visibility !== 'public')) {
      return {verified: false, reason: 'private_repo_refused'};
    }
    const baseRef = typeof prLookup.data?.base?.ref === 'string' && prLookup.data.base.ref.trim() ? prLookup.data.base.ref.trim() : null;
    if (!baseRef) return {verified: false, reason: 'missing_base_ref'};
    const ancMerge = await fetchJson(
      `https://api.github.com/repos/${owner}/${repo}/compare/${revertCommitSha}...${priorLow}`,
      'github_revert_mismatch',
      'Merge commit ancestry could not be verified against revert_commit_sha.',
    );
    if (!ancMerge.ok) return {verified: false, reason: ancMerge.reason};
    if (ancMerge.data?.status !== 'behind') {
      fail('github_revert_mismatch', 'Revert commit does not descend from the original merge commit.', 409);
    }
    const ancBase = await fetchJson(
      `https://api.github.com/repos/${owner}/${repo}/compare/${encodeURIComponent(baseRef)}...${revertCommitSha}`,
      'github_revert_mismatch',
      'Revert commit could not be verified on the repository base branch.',
    );
    if (!ancBase.ok) return {verified: false, reason: ancBase.reason};
    if (!['behind', 'identical'].includes(ancBase.data?.status)) {
      fail('github_revert_mismatch', 'Revert commit is not on the repository base branch.', 409);
    }
    return {verified: true, kind: 'github_verified_revert', revert_commit_sha: revertCommitSha};
  }

  const prRes = await fetchJson(prUrl, 'github_state_mismatch', `Pull request ${targetRef} was not found on GitHub.`);
  if (!prRes.ok) return {verified: false, reason: prRes.reason};
  const pr = prRes.data;
  // W73-01: Refuse private repositories so an authenticated GitHub token never verifies or leaks private PR metadata.
  if (pr?.base?.repo?.private === true
    || (pr?.base?.repo?.visibility !== undefined && pr.base.repo.visibility !== 'public')) {
    return {verified: false, reason: 'private_repo_refused'};
  }

  // Wave 71: Optional head_sha pins the PR head SHA verified against GitHub at outcome recording time.
  if (headSha) {
    const liveHeadSha = typeof pr?.head?.sha === 'string' ? pr.head.sha.trim().toLowerCase() : '';
    if (!liveHeadSha || liveHeadSha !== headSha) {
      fail('head_sha_mismatch', `Pull request ${targetRef} head SHA (${liveHeadSha || 'unknown'}) does not match pinned head_sha (${headSha}).`, 409);
    }
  }

  if (outcome === 'merged') {
    if (pr?.merged !== true) {
      fail('github_state_mismatch', `GitHub reports ${targetRef} is not merged (state=${String(pr?.state || 'unknown')}).`, 409);
    }
    const mergedAtIso = typeof pr.merged_at === 'string' && Number.isFinite(utcTime(pr.merged_at)) ? pr.merged_at : null;
    const mergedAtMs = mergedAtIso ? utcTime(mergedAtIso) : NaN;
    // RT70-03: Block retroactive wash-underwriting of PRs that merged before (or at) the vouch hop was recorded.
    if (Number.isFinite(vouchRecordedAtMs)) {
      if (!Number.isFinite(mergedAtMs) || mergedAtMs <= vouchRecordedAtMs) {
        fail('retroactive_vouch_refused', 'Vouch hop was recorded after the pull request had already merged.', 409);
      }
    }
    return {
      verified: true,
      kind: 'github_verified_merge',
      head_sha: typeof pr?.head?.sha === 'string' ? pr.head.sha.toLowerCase() : null,
      merge_commit_sha: typeof pr.merge_commit_sha === 'string' ? pr.merge_commit_sha.toLowerCase() : null,
      pr_merged_at: mergedAtIso,
      pr_author_login: typeof pr?.user?.login === 'string' ? pr.user.login.toLowerCase() : null,
      repo_owner_login: typeof pr?.base?.repo?.owner?.login === 'string' ? pr.base.repo.owner.login.toLowerCase() : null,
      merged_by_login: typeof pr?.merged_by?.login === 'string' ? pr.merged_by.login.toLowerCase() : null,
    };
  }
  if (outcome === 'closed_unmerged') {
    if (pr?.state !== 'closed' || pr?.merged === true) {
      fail('github_state_mismatch', `GitHub reports ${targetRef} is not closed-unmerged (state=${String(pr?.state || 'unknown')}, merged=${Boolean(pr?.merged)}).`, 409);
    }
    return {
      verified: true,
      kind: 'github_verified_close',
      head_sha: typeof pr?.head?.sha === 'string' ? pr.head.sha.toLowerCase() : null,
    };
  }
  // L3: Reject slop_rejected against open PRs before diff scoring so open PRs cannot be locked as faults pre-review.
  if (pr?.state !== 'closed') {
    fail('github_state_mismatch', `Pull request ${targetRef} is still open (state=${String(pr?.state || 'unknown')}); slop_rejected requires a closed unmerged PR.`, 409);
  }
  // outcome === 'slop_rejected': fetch real PR diff from GitHub and run valun-slop-gate/2
  let diffRes;
  try {
    diffRes = await fetchImpl(prUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
      headers: {...commonHeaders, Accept: 'application/vnd.github.diff'},
    });
  } catch {
    return {verified: false, reason: 'github_diff_unreachable'};
  }
  if (!diffRes.ok) return {verified: false, reason: `github_diff_http_${diffRes.status}`};
  const liveDiff = await readBoundedText(diffRes, MAX_PROOF_DIFF_BYTES);
  if (proofDiff !== undefined && sha256(proofDiff) !== sha256(liveDiff)) {
    fail('github_diff_mismatch', `Submitted proof_diff does not match the live GitHub diff for ${targetRef}.`, 409);
  }
  if (pr?.merged === true) {
    fail('github_state_mismatch', `Pull request ${targetRef} was merged; slop_rejected requires a closed unmerged PR.`, 409);
  }
  const liveSlop = evaluatePrSlopGate({diff: liveDiff});
  if (!(Number(liveSlop.files_changed) >= 1)) {
    fail('invalid_proof_diff', 'GitHub PR diff contains zero parseable changed files.', 400);
  }
  if (!liveSlop.slop_detected || !(Number(liveSlop.score) >= 50)) {
    fail('slop_proof_not_triggered', `Live GitHub PR diff scored ${liveSlop.score}/100 (<50) on valun-slop-gate/2.`, 400);
  }
  return {
    verified: true,
    kind: 'github_verified_slop_proof',
    head_sha: typeof pr?.head?.sha === 'string' ? pr.head.sha.toLowerCase() : null,
    slop_score: liveSlop.score,
    gate_sha256: liveSlop.gate_sha256,
    rules: (liveSlop.reason_codes || []).slice(0, 16),
  };
}

export async function recordPrOutcome(pilot, body, {origin = 'https://valun.tech', now, fetchImpl = null, githubToken = null} = {}) {
  const cleanOrigin = originOf(origin);
  if (!plain(body)) fail('invalid_outcome', 'Provide a JSON valun-pr-outcome/1 payload.');
  const allowedKeys = new Set([...OUTCOME_FIELDS, 'proof_diff', 'head_sha', 'revert_commit_sha']);
  if (Reflect.ownKeys(body).some(k => !allowedKeys.has(k))) {
    fail('invalid_outcome', 'Unknown field in valun-pr-outcome/1 payload.');
  }
  const proofDiff = Object.hasOwn(body, 'proof_diff') ? body.proof_diff : undefined;
  if (proofDiff !== undefined) {
    if (typeof proofDiff !== 'string' || !proofDiff.trim() || Buffer.byteLength(proofDiff, 'utf8') > MAX_PROOF_DIFF_BYTES) {
      fail('invalid_outcome', `proof_diff must be a non-empty string up to ${MAX_PROOF_DIFF_BYTES} UTF-8 bytes.`);
    }
  }
  const headSha = Object.hasOwn(body, 'head_sha') ? body.head_sha : undefined;
  if (headSha !== undefined && !matches(HEX40_RE, headSha)) {
    fail('invalid_outcome', 'head_sha must be 40 lowercase hex characters.');
  }
  const revertCommitSha = Object.hasOwn(body, 'revert_commit_sha') ? body.revert_commit_sha : undefined;
  if (revertCommitSha !== undefined && !matches(HEX40_RE, revertCommitSha)) {
    fail('invalid_outcome', 'revert_commit_sha must be 40 lowercase hex characters.');
  }
  const signedPart = {};
  for (const k of OUTCOME_FIELDS) {
    if (Object.hasOwn(body, k)) signedPart[k] = body[k];
  }
  const at = now ?? pilot?.now?.() ?? Date.now();
  const verified = verifyPrOutcome(signedPart, {network: pilot?.network ?? NETWORK, now: at});
  if (proofDiff !== undefined && verified.outcome !== 'slop_rejected') {
    fail('invalid_outcome', 'proof_diff is only valid for slop_rejected outcomes.');
  }
  if (revertCommitSha !== undefined && verified.outcome !== 'post_merge_reverted') {
    fail('invalid_outcome', 'revert_commit_sha is only valid for post_merge_reverted outcomes.');
  }
  if (revertCommitSha !== undefined && verified.evidence_sha256 !== sha256(revertCommitSha)) {
    fail('evidence_hash_mismatch', 'evidence_sha256 must equal sha256(revert_commit_sha).', 400);
  }
  let localProofGate = null;
  if (proofDiff !== undefined) {
    // H4: Require evidence_sha256 binding AND >=1 parseable changed file (blocks unparseable "x" spoofing).
    if (verified.evidence_sha256 !== sha256(proofDiff)) {
      fail('evidence_hash_mismatch', 'evidence_sha256 must equal sha256(proof_diff).', 400);
    }
    const slopRes = evaluatePrSlopGate({diff: proofDiff});
    if (!(Number(slopRes.files_changed) >= 1)) {
      fail('invalid_proof_diff', 'proof_diff must be a valid unified diff with at least one changed file.', 400);
    }
    if (!slopRes.slop_detected || !(Number(slopRes.score) >= 50)) {
      fail('slop_proof_not_triggered', `Submitted proof_diff scored ${slopRes.score}/100 (<50) on valun-slop-gate/2 and cannot establish a verified slop default.`);
    }
    localProofGate = {
      slop_score: slopRes.score,
      gate_sha256: slopRes.gate_sha256,
      rules: (slopRes.reason_codes || []).slice(0, 16),
    };
  }
  if (!plain(pilot?.s) || typeof pilot.save !== 'function') {
    fail('endorse_unavailable', 'Endorsement outcome storage is unavailable.', 503);
  }

  // M2: Verify enrollment, hop validity, and non-conflict BEFORE making any outbound GitHub API call.
  assertActiveBoundEndorser(pilot, verified.attester_handle, verified.attester_pubkey);
  const preChain = Object.hasOwn(pilot.s.endorse_chains ?? {}, verified.chain_id)
    ? pilot.s.endorse_chains[verified.chain_id] : null;
  const preHop = Array.isArray(preChain?.hops) ? preChain.hops.find(h => h.hop_index === verified.hop_index) : null;
  const preIsEndorserSelf = Boolean(preHop && verified.attester_handle === preHop.endorser_handle);
  const preIsEndorseeSelf = Boolean(preHop && verified.attester_handle === preHop.endorsee_handle);
  if (preHop && preHop.purpose === 'vouch_pr' && preHop.target_ref === verified.target_ref
    && verified.outcome === 'merged' && (preIsEndorserSelf || preIsEndorseeSelf)) {
    fail('self_attestation_refused', 'Neither the underwriter nor the PR endorsee may self-attest a merged outcome.', 403);
  }
  // RT70-02: Require a verified local proof_diff for slop_rejected self-slash (otherwise verify against GitHub).
  const preIsSelfHarm = preIsEndorserSelf && (
    (verified.outcome === 'slop_rejected' && localProofGate !== null)
    || verified.outcome === 'post_merge_reverted'
  );
  const preSlot = `${verified.chain_id}:${verified.hop_index}`;
  const preExisting = Object.hasOwn(pilot.s.endorse_outcomes ?? {}, preSlot) ? pilot.s.endorse_outcomes[preSlot] : null;
  if (preHop && preHop.purpose === 'vouch_pr' && preHop.target_ref === verified.target_ref && preExisting) {
    const preSameUw = preExisting.underwriter_handle === preHop.endorser_handle;
    const preCanSlop = preSameUw && preExisting.outcome === 'closed_unmerged' && verified.outcome === 'slop_rejected';
    const preCanRevert = preSameUw && preExisting.outcome === 'merged' && verified.outcome === 'post_merge_reverted';
    const preCanSupersedeUnverified = preSameUw && !preExisting.github_verified && typeof fetchImpl === 'function';
    if (!preCanSlop && !preCanRevert && !preCanSupersedeUnverified) {
      fail('outcome_already_recorded', `A canonical PR outcome (${preExisting.outcome}) is already recorded for ${preSlot}.`, 409);
    }
  }
  let ghCheck = {verified: false, reason: 'skipped'};
  // H3 + RT70-02 + RT70-03: Only self-harming faults with local proof may skip GitHub verification.
  // closed_unmerged ALWAYS requires GitHub verification so underwriters cannot dilute fault rate via fake self-closes.
  if (preHop && preHop.purpose === 'vouch_pr' && preHop.target_ref === verified.target_ref
    && (!preIsSelfHarm || Boolean(headSha))) {
    if (typeof fetchImpl === 'function' && PR_TARGET_RE.test(verified.target_ref)) {
      checkGhVerifyBudget(verified.attester_handle, at);
    }
    ghCheck = await verifyOutcomeAgainstGithub(verified.target_ref, verified.outcome, proofDiff, {
      fetchImpl,
      githubToken,
      vouchRecordedAtMs: preHop.recorded_at ? utcTime(preHop.recorded_at) : null,
      headSha: headSha ?? null,
      revertCommitSha: revertCommitSha ?? null,
      priorMergeSha: preExisting?.merge_commit_sha ?? null,
    });
  }

  const run = async () => {
    const liveAt = now ?? pilot?.now?.() ?? Date.now();
    assertActiveBoundEndorser(pilot, verified.attester_handle, verified.attester_pubkey);
    const chain = Object.hasOwn(pilot.s.endorse_chains ?? {}, verified.chain_id)
      ? pilot.s.endorse_chains[verified.chain_id]
      : null;
    if (!chain || !Array.isArray(chain.hops)) fail('not_found', 'Endorsement chain not found.', 404);
    const vouchHop = chain.hops.find(h => h.hop_index === verified.hop_index);
    if (!vouchHop) fail('hop_not_found', `Hop ${verified.hop_index} not found on chain ${verified.chain_id}.`, 404);
    if (vouchHop.purpose !== 'vouch_pr') {
      fail('not_a_pr_vouch', 'PR outcomes can only be recorded against vouch_pr endorsement hops.', 409);
    }
    if (vouchHop.target_ref !== verified.target_ref) {
      fail('target_ref_mismatch', `Outcome target_ref must match the vouched PR "${vouchHop.target_ref}".`, 409);
    }
    const isEndorserSelf = verified.attester_handle === vouchHop.endorser_handle;
    const isEndorseeSelf = verified.attester_handle === vouchHop.endorsee_handle;
    if (verified.outcome === 'merged' && (isEndorserSelf || isEndorseeSelf)) {
      fail('self_attestation_refused', 'Neither the underwriter nor the PR endorsee may self-attest a merged outcome.', 403);
    }
    const sameOp = sameDeclaredOperator(pilot, verified.attester_handle, vouchHop.endorser_handle);
    const isGithubVerified = ghCheck.verified === true;
    // RT70-02: Require local proof_diff (or GitHub verification) for slop_rejected self-slash.
    const isSelfSlash = isEndorserSelf && (
      (verified.outcome === 'slop_rejected' && (localProofGate !== null || isGithubVerified))
      || verified.outcome === 'post_merge_reverted'
    );
    const slotKey = `${verified.chain_id}:${verified.hop_index}`;
    const activeChainIds = new Set(Object.keys(pilot.s.endorse_chains ?? {}));

    // Wave 71 (ADR-034 + L2): post_merge_reverted is strictly a 14-day bounded recourse upgrade from a canonical merged outcome,
    // measured from the actual PR merge timestamp (pr_merged_at) when known so late merge recording cannot reopen old PRs.
    const existingForRevert = Object.hasOwn(pilot.s.endorse_outcomes ?? {}, slotKey)
      ? pilot.s.endorse_outcomes[slotKey] : null;
    if (verified.outcome === 'post_merge_reverted') {
      if (!existingForRevert || existingForRevert.outcome !== 'merged' || !existingForRevert.proof_verified
        || existingForRevert.underwriter_handle !== vouchHop.endorser_handle) {
        fail('no_merged_outcome_to_revert', 'post_merge_reverted requires an existing canonical merged outcome on this vouch hop.', 409);
      }
      const mergedMs = utcTime(existingForRevert.pr_merged_at) || utcTime(existingForRevert.recorded_at) || utcTime(existingForRevert.attested_at);
      const revertMs = utcTime(verified.attested_at);
      if (!Number.isFinite(mergedMs) || !Number.isFinite(revertMs) || revertMs < mergedMs
        || (revertMs - mergedMs) > POST_MERGE_REVERT_WINDOW_MS
        || (liveAt - mergedMs) > POST_MERGE_REVERT_WINDOW_MS) {
        fail('revert_window_expired', `post_merge_reverted must be attested within ${CIRCUIT_BREAKER_POLICY.post_merge_revert_window_days} days of the canonical merged outcome.`, 409);
      }
    }

    // H3 + H4 + M1 + M2: Only endorser self-harming slash OR server-verified GitHub outcomes enter the canonical slot.
    // Same-operator third-party merged attestations NEVER enter canonical stats or count toward merge_rate_pct.
    const isCanonical = isSelfSlash || (isGithubVerified && !(verified.outcome === 'merged' && sameOp));
    const proofVerified = isCanonical && !(verified.outcome === 'merged' && sameOp);
    const proofGate = isGithubVerified && verified.outcome === 'slop_rejected'
      ? {slop_score: ghCheck.slop_score, gate_sha256: ghCheck.gate_sha256, rules: ghCheck.rules}
      : localProofGate;
    const attestationKind = isSelfSlash
      ? (verified.outcome === 'post_merge_reverted' ? 'endorser_self_revert' : 'endorser_self_slash')
      : isGithubVerified
        ? (sameOp && verified.outcome === 'merged' ? 'same_operator_uncounted' : ghCheck.kind)
        : 'third_party_unverified_claim';
    const rawGroup = groupFor(pilot, [vouchHop.endorser_handle, verified.attester_handle]);
    const evidenceGroup = (rawGroup === 'independent' && sameOp) ? 'unknown' : rawGroup;

    const record = {
      ...verified,
      underwriter_handle: vouchHop.endorser_handle,
      endorsee_handle: vouchHop.endorsee_handle,
      vouch_amount_micro_credits: vouchHop.amount_micro_credits,
      attestation_kind: attestationKind,
      proof_verified: proofVerified,
      github_verified: isGithubVerified,
      same_operator_attestation: sameOp,
      head_sha: headSha ?? ghCheck.head_sha ?? null,
      merge_commit_sha: ghCheck.merge_commit_sha ?? null,
      pr_merged_at: ghCheck.pr_merged_at ?? null,
      pr_author_login: ghCheck.pr_author_login ?? null,
      repo_owner_login: ghCheck.repo_owner_login ?? null,
      merged_by_login: ghCheck.merged_by_login ?? null,
      revert_commit_sha: revertCommitSha ?? ghCheck.revert_commit_sha ?? null,
      prior_merged_at: verified.outcome === 'post_merge_reverted' ? (existingForRevert?.pr_merged_at ?? existingForRevert?.attested_at ?? existingForRevert?.recorded_at ?? null) : null,
      proof_slop_score: proofGate?.slop_score ?? null,
      proof_gate_sha256: proofGate?.gate_sha256 ?? null,
      proof_rules: proofGate?.rules ?? [],
      evidence_group: evidenceGroup,
      recorded_at: new Date(liveAt).toISOString(),
    };

    if (!isCanonical) {
      // H4 + M1 + M2 + M3: Unverified or same-operator third-party claims stay isolated, never lock the canonical slot,
      // and respect per-attester quota + orphaned-chain pruning.
      const prevReports = pilot.s.endorse_outcome_reports;
      const hadReports = Object.hasOwn(pilot.s, 'endorse_outcome_reports');
      if (prevReports !== undefined && !plain(prevReports)) {
        fail('endorse_unavailable', 'Endorsement outcome storage is unavailable.', 503);
      }
      const working = {...(prevReports ?? {})};
      const reportKey = `${slotKey}:${verified.attester_handle}`;
      if (Object.hasOwn(working, reportKey)) {
        fail('duplicate_outcome', 'This attester has already filed a report for this vouched PR hop.', 409);
      }
      for (const [rk, rv] of Object.entries(working)) {
        if (!activeChainIds.has(rv?.chain_id)) delete working[rk];
      }
      const attesterCount = Object.values(working).filter(r => r?.attester_handle === verified.attester_handle).length;
      if (attesterCount >= MAX_REPORTS_PER_ATTESTER) {
        fail('attester_quota_exceeded', `Maximum ${MAX_REPORTS_PER_ATTESTER} active unverified reports per attester reached.`, 429);
      }
      if (Object.keys(working).length >= MAX_OUTCOME_REPORTS) {
        fail('outcome_storage_full', 'Maximum unverified outcome report capacity reached.', 503);
      }
      pilot.s.endorse_outcome_reports = {...working, [reportKey]: record};
      try { await pilot.save(); }
      catch (err) {
        if (hadReports) pilot.s.endorse_outcome_reports = prevReports; else delete pilot.s.endorse_outcome_reports;
        throw err;
      }
      return {
        protocol: PR_OUTCOME_PROTOCOL,
        ok: true,
        canonical: false,
        outcome: record,
        scorecard_url: `${cleanOrigin}/pilot/v1/endorse/scorecard?handle=${vouchHop.endorser_handle}`,
        tracker_mutated: false,
        meaning: sameOp
          ? 'Same-operator attestation recorded in isolated reports only and excluded from canonical underwriter rates.'
          : 'Unverified third-party outcome report recorded separately without locking the canonical slot; server-verified GitHub state or endorser self-slash is required for canonical resolution.',
      };
    }

    const prevOutcomes = pilot.s.endorse_outcomes;
    const hadOutcomes = Object.hasOwn(pilot.s, 'endorse_outcomes');
    if (prevOutcomes !== undefined && !plain(prevOutcomes)) {
      fail('endorse_unavailable', 'Endorsement outcome storage is unavailable.', 503);
    }
    const working = {...(prevOutcomes ?? {})};
    // Wave 71 hardening: NEVER prune canonical endorse_outcomes when short-lived vouch chains expire,
    // so rubber-stamp underwriters cannot reset their circuit-breaker fault count via short expires_at.
    const existing = Object.hasOwn(working, slotKey) ? working[slotKey] : null;
    if (existing) {
      const sameUw = existing.underwriter_handle === vouchHop.endorser_handle;
      const canSupersedeSlop = sameUw && existing.outcome === 'closed_unmerged' && verified.outcome === 'slop_rejected' && isGithubVerified;
      const canSupersedeRevert = sameUw && existing.outcome === 'merged' && verified.outcome === 'post_merge_reverted';
      // RT70-02: Allow a GitHub-verified outcome to supersede any legacy/unverified self-report.
      const canSupersedeUnverified = sameUw && !existing.github_verified && isGithubVerified && !(verified.outcome === 'merged' && sameOp);
      if (!canSupersedeSlop && !canSupersedeRevert && !canSupersedeUnverified) {
        fail('outcome_already_recorded', `A canonical PR outcome (${existing.outcome}) is already recorded for ${slotKey}.`, 409);
      }
    } else {
      // M1: Never allow global non-fault storage exhaustion to block recording real faults (slop_rejected / post_merge_reverted).
      const isFault = verified.outcome === 'slop_rejected' || verified.outcome === 'post_merge_reverted';
      if (!isFault) {
        const attesterCount = Object.values(working).filter(r => r?.attester_handle === verified.attester_handle).length;
        if (attesterCount >= MAX_OUTCOMES_PER_ATTESTER) {
          fail('attester_quota_exceeded', `Maximum ${MAX_OUTCOMES_PER_ATTESTER} canonical outcomes per attester reached.`, 429);
        }
        const uwNonFault = Object.values(working).filter(r => r?.underwriter_handle === vouchHop.endorser_handle
          && r?.outcome !== 'slop_rejected' && r?.outcome !== 'post_merge_reverted').length;
        if (uwNonFault >= MAX_NON_FAULT_OUTCOMES_PER_UNDERWRITER) {
          fail('attester_quota_exceeded', `Maximum ${MAX_NON_FAULT_OUTCOMES_PER_UNDERWRITER} non-fault outcomes per underwriter reached.`, 429);
        }
        if (Object.keys(working).length >= MAX_OUTCOMES) {
          fail('outcome_storage_full', 'Maximum PR outcome capacity reached.', 503);
        }
      }
    }
    pilot.s.endorse_outcomes = {...working, [slotKey]: record};
    try { await pilot.save(); }
    catch (err) {
      if (hadOutcomes) pilot.s.endorse_outcomes = prevOutcomes; else delete pilot.s.endorse_outcomes;
      throw err;
    }
    return {
      protocol: PR_OUTCOME_PROTOCOL,
      ok: true,
      canonical: true,
      outcome: record,
      scorecard_url: `${cleanOrigin}/pilot/v1/endorse/scorecard?handle=${vouchHop.endorser_handle}`,
      tracker_mutated: false,
      meaning: 'Verified PR outcome recorded against the underwriter scorecard. No Basis tracker balance or reserve moved.',
    };
  };
  return typeof pilot.serial === 'function' ? pilot.serial(run) : run();
}

function underwriterParPricing(pilot, handle) {
  const p = participant(pilot, handle);
  let discounts = null;
  if (p && pilot?.s) {
    try { discounts = transferDiscounts(pilot, p); } catch { discounts = null; }
  }
  const qualified = Number(discounts?.qualified_count) || 0;
  const pct = qualified > 0 && Number.isFinite(discounts?.face_weighted_pct_of_face)
    ? discounts.face_weighted_pct_of_face : null;
  return {
    qualified_transfer_count: qualified,
    unqualified_transfer_count: Number(discounts?.unqualified_count) || 0,
    face_weighted_pct_of_face: pct,
    face_weighted_pct_display: qualified > 0 ? (discounts?.face_weighted_pct_display ?? null) : null,
    last_pct_display: qualified > 0 ? (discounts?.last_pct_display ?? null) : null,
    // L2: Follow #250 exact integer par rule (any discounted_count > 0 is discounted, even 99.99%).
    par_status: qualified === 0 ? 'unpriced' : ((Number(discounts?.discounted_count) || 0) > 0 ? 'discounted' : 'at_par'),
  };
}

function activeGuaranteeExposure(pilot, handle) {
  const p = participant(pilot, handle);
  if (!p) return {active_guarantee_count: 0, active_guarantee_cap_micro_credits: 0};
  const allG = typeof pilot?.guarantees?.list === 'function'
    ? pilot.guarantees.list()
    : Object.values(pilot?.s?.guarantees ?? {});
  let count = 0;
  let capBig = 0n;
  for (const g of allG) {
    if (!plain(g) || g.state !== 'active' || g.backer !== p.id) continue;
    const amt = g.terms?.cap?.amount;
    if (Number.isSafeInteger(amt) && amt > 0) {
      count++;
      capBig += BigInt(amt);
    }
  }
  const capSafe = capBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(capBig) : Number.MAX_SAFE_INTEGER;
  return {active_guarantee_count: count, active_guarantee_cap_micro_credits: capSafe};
}

export function buildUnderwriterScorecard(pilot, {origin = 'https://valun.tech', handle = null, now} = {}) {
  const cleanOrigin = originOf(origin);
  if (handle !== null && handle !== undefined && handle !== '') {
    if (!matches(HANDLE, handle)) fail('invalid_query', 'handle must be a valid Valun handle.');
  }
  const filterHandle = handle || null;
  const at = now ?? pilot?.now?.() ?? Date.now();
  const outcomes = plain(pilot?.s?.endorse_outcomes) ? pilot.s.endorse_outcomes : {};
  const reports = plain(pilot?.s?.endorse_outcome_reports) ? pilot.s.endorse_outcome_reports : {};

  // Index unverified slop reports per chain_id:hop_index
  const reportCountBySlot = new Map();
  for (const r of Object.values(reports)) {
    if (!plain(r) || !matches(ENDORSE_ID_RE, r.chain_id) || !whole(r.hop_index, 1, MAX_HOPS)) continue;
    const k = `${r.chain_id}:${r.hop_index}`;
    reportCountBySlot.set(k, (reportCountBySlot.get(k) || 0) + 1);
  }

  const byUnderwriter = new Map();
  const ensure = h => {
    if (!byUnderwriter.has(h)) {
      byUnderwriter.set(h, {
        underwriter_handle: h,
        attesters: new Set(),
        vouch_count: 0,
        active_vouch_count: 0,
        endorsees: new Set(),
        merged_repos: new Set(),
        canonical_events: [],
        active_vouch_big: 0n,
        merged: 0,
        closed_unmerged: 0,
        verified_slop_defaults: 0,
        post_merge_reverted: 0,
        unverified_slop_reports: 0,
        pending: 0,
      });
    }
    return byUnderwriter.get(h);
  };

  const seenOutcomeSlots = new Set();
  for (const chain of Object.values(pilot?.s?.endorse_chains ?? {})) {
    const hops = Array.isArray(chain?.hops) ? chain.hops : [];
    for (const hop of hops) {
      if (!plain(hop) || hop.purpose !== 'vouch_pr' || !matches(HANDLE, hop.endorser_handle)) continue;
      if (filterHandle && hop.endorser_handle !== filterHandle) continue;
      const u = ensure(hop.endorser_handle);
      u.vouch_count++;
      if (matches(HANDLE, hop.endorsee_handle)) u.endorsees.add(hop.endorsee_handle);
      const expMs = utcTime(hop.expires_at);
      if (Number.isFinite(expMs) && expMs > at && Number.isSafeInteger(hop.amount_micro_credits) && hop.amount_micro_credits > 0) {
        u.active_vouch_count++;
        u.active_vouch_big += BigInt(hop.amount_micro_credits);
      }
      const slotKey = `${chain.chain_id}:${hop.hop_index}`;
      u.unverified_slop_reports += reportCountBySlot.get(slotKey) || 0;
      const cand = Object.hasOwn(outcomes, slotKey) ? outcomes[slotKey] : null;
      // H2: Only bind an outcome to this hop when underwriter_handle and target_ref match (prevents chain_id reuse theft).
      const out = cand && cand.underwriter_handle === hop.endorser_handle && cand.target_ref === hop.target_ref ? cand : null;
      if (out || !cand) seenOutcomeSlots.add(slotKey);
      // M2: Count only proof_verified canonical outcomes (excluding same-operator merged attestations).
      if (!out || !out.proof_verified || (out.outcome === 'merged' && out.same_operator_attestation)) {
        u.pending++;
      } else {
        if (matches(HANDLE, out.attester_handle)) u.attesters.add(out.attester_handle);
        // Use server-assigned recorded_at strictly so clients cannot backdate attested_at to manipulate suspended_at.
        const recTs = out.recorded_at || '';
        if (out.outcome === 'merged') {
          u.merged++;
          // L4: Exclude self-owned or self-merged toy repos when GitHub PR login metadata is available.
          const selfMergedRepo = Boolean(out.pr_author_login && (
            out.pr_author_login === out.repo_owner_login || out.pr_author_login === out.merged_by_login
          ));
          const rm = PR_TARGET_RE.exec(String(out.target_ref || hop.target_ref || ''));
          if (rm && !selfMergedRepo) u.merged_repos.add(`${rm[1]}/${rm[2]}`.toLowerCase());
          u.canonical_events.push({ts: recTs, fault: false});
        } else if (out.outcome === 'closed_unmerged') {
          // RT70-02: closed_unmerged is strictly neutral (counted in resolved, excluded from judged fault/merge denominators).
          u.closed_unmerged++;
        } else if (out.outcome === 'slop_rejected') {
          u.verified_slop_defaults++;
          u.canonical_events.push({ts: recTs, fault: true});
        } else if (out.outcome === 'post_merge_reverted') {
          u.post_merge_reverted++;
          u.canonical_events.push({ts: recTs, fault: true});
        } else {
          u.pending++;
        }
      }
    }
  }

  // Wave 71 hardening: Retain canonical outcomes whose short-lived vouch_pr chains were later expired/pruned,
  // ensuring verified defaults and circuit-breaker suspensions persist permanently across chain expiry.
  for (const [slotKey, out] of Object.entries(outcomes)) {
    if (seenOutcomeSlots.has(slotKey) || !plain(out)) continue;
    if (!matches(HANDLE, out.underwriter_handle)) continue;
    if (filterHandle && out.underwriter_handle !== filterHandle) continue;
    if (!out.proof_verified || (out.outcome === 'merged' && out.same_operator_attestation)) continue;
    const u = ensure(out.underwriter_handle);
    u.vouch_count++;
    if (matches(HANDLE, out.endorsee_handle)) u.endorsees.add(out.endorsee_handle);
    if (matches(HANDLE, out.attester_handle)) u.attesters.add(out.attester_handle);
    const recTs = out.recorded_at || '';
    if (out.outcome === 'merged') {
      u.merged++;
      const selfMergedRepo = Boolean(out.pr_author_login && (
        out.pr_author_login === out.repo_owner_login || out.pr_author_login === out.merged_by_login
      ));
      const rm = PR_TARGET_RE.exec(String(out.target_ref || ''));
      if (rm && !selfMergedRepo) u.merged_repos.add(`${rm[1]}/${rm[2]}`.toLowerCase());
      u.canonical_events.push({ts: recTs, fault: false});
    } else if (out.outcome === 'closed_unmerged') {
      // RT70-02: closed_unmerged is strictly neutral (excluded from judged fault/merge denominators).
      u.closed_unmerged++;
    } else if (out.outcome === 'slop_rejected') {
      u.verified_slop_defaults++;
      u.canonical_events.push({ts: recTs, fault: true});
    } else if (out.outcome === 'post_merge_reverted') {
      u.post_merge_reverted++;
      u.canonical_events.push({ts: recTs, fault: true});
    }
  }

  const rows = [...byUnderwriter.values()].map(u => {
    const faultCount = u.verified_slop_defaults + u.post_merge_reverted;
    const judged = u.merged + faultCount;
    const resolved = judged + u.closed_unmerged;
    // RT70-02: Compute merge/fault rates and circuit-breaker thresholds strictly over judged outcomes (merged + faults)
    // so neutral closed_unmerged PRs can never dilute realized_default_bps or pad standing tiers.
    const mergeRate = roundPct(u.merged, judged);
    const defaultRate = roundPct(faultCount, judged);
    const realizedDefaultBps = judged > 0 ? Number((BigInt(faultCount) * 10000n) / BigInt(judged)) : 0;
    const distinctRepos = u.merged_repos.size;
    const activeSafe = u.active_vouch_big <= BigInt(Number.MAX_SAFE_INTEGER)
      ? Number(u.active_vouch_big) : Number.MAX_SAFE_INTEGER;
    const guarantees = activeGuaranteeExposure(pilot, u.underwriter_handle);
    const par = underwriterParPricing(pilot, u.underwriter_handle);

    // Wave 71 (ADR-034) + RT70-02: Binomial-safe automatic circuit breaker state machine + trip timestamp
    // so pre-suspension in-flight vouches are never rug-pulled while new vouches after suspension are rejected.
    let circuitStatus = 'active';
    let multBps = 10_000;
    let suspendedAt = null;
    if (judged >= CIRCUIT_BREAKER_POLICY.min_resolved_for_breaker
      && realizedDefaultBps > CIRCUIT_BREAKER_POLICY.max_realized_default_bps) {
      circuitStatus = 'suspended_circuit_breaker';
      multBps = 0;
      const ordered = [...u.canonical_events].sort((a, b) => cmp(a.ts, b.ts));
      let seenJudged = 0, seenFault = 0;
      for (const ev of ordered) {
        seenJudged++;
        if (ev.fault) seenFault++;
        if (seenJudged >= CIRCUIT_BREAKER_POLICY.min_resolved_for_breaker
          && Number((BigInt(seenFault) * 10000n) / BigInt(seenJudged)) > CIRCUIT_BREAKER_POLICY.max_realized_default_bps) {
          suspendedAt = ev.ts || null;
          break;
        }
      }
    } else if (judged >= CIRCUIT_BREAKER_POLICY.caution_min_resolved
      && realizedDefaultBps > CIRCUIT_BREAKER_POLICY.caution_default_bps) {
      circuitStatus = 'caution_throttled';
      multBps = 5_000;
    } else if (judged >= CIRCUIT_BREAKER_POLICY.veteran_min_resolved
      && realizedDefaultBps <= CIRCUIT_BREAKER_POLICY.veteran_max_default_bps
      && distinctRepos >= CIRCUIT_BREAKER_POLICY.veteran_min_distinct_repos) {
      circuitStatus = 'veteran';
      multBps = 15_000;
    }

    let tier = 'unrated';
    if (judged > 0) {
      if (circuitStatus === 'suspended_circuit_breaker' || defaultRate > 20) tier = 'restricted';
      else if (circuitStatus === 'caution_throttled' || defaultRate > 0) tier = 'watch';
      else if (mergeRate >= 80 && (judged >= 3 ? distinctRepos >= 2 : true)) tier = 'high_standing';
      else tier = 'developing';
    }
    return {
      underwriter_handle: publicText(u.underwriter_handle),
      // M2: Evidence group considers both the underwriter and all canonical attesters so operator/team attesters cannot populate independent rows.
      evidence_group: groupFor(pilot, [u.underwriter_handle, ...u.attesters]),
      vouch_count: u.vouch_count,
      active_vouch_count: u.active_vouch_count,
      distinct_endorsees: u.endorsees.size,
      distinct_repos: distinctRepos,
      active_vouch_micro_credits: activeSafe,
      active_vouch_display: display(u.active_vouch_big),
      active_guarantee_count: guarantees.active_guarantee_count,
      active_guarantee_cap_micro_credits: guarantees.active_guarantee_cap_micro_credits,
      active_guarantee_cap_display: display(guarantees.active_guarantee_cap_micro_credits),
      outcomes: {
        merged: u.merged,
        closed_unmerged: u.closed_unmerged,
        verified_slop_defaults: u.verified_slop_defaults,
        post_merge_reverted: u.post_merge_reverted,
        fault_count: faultCount,
        judged,
        unverified_slop_reports: u.unverified_slop_reports,
        pending: u.pending,
        resolved,
      },
      merge_rate_pct: mergeRate,
      verified_default_rate_pct: defaultRate,
      realized_default_bps: realizedDefaultBps,
      circuit_breaker_status: circuitStatus,
      vouch_capacity_multiplier_bps: multBps,
      vouch_capacity_multiplier: multBps / 10_000,
      suspended_at: suspendedAt,
      par_pricing: par,
      advisory_underwriting_tier: tier,
      advisory_only: circuitStatus !== 'suspended_circuit_breaker',
    };
  }).sort((a, b) => ((a.circuit_breaker_status === 'suspended_circuit_breaker') - (b.circuit_breaker_status === 'suspended_circuit_breaker'))
    || (b.outcomes.merged - a.outcomes.merged)
    || (b.vouch_count - a.vouch_count)
    || cmp(a.underwriter_handle, b.underwriter_handle));

  const recentOutcomes = Object.values(outcomes)
    .filter(o => plain(o) && (!filterHandle || o.underwriter_handle === filterHandle))
    .sort((a, b) => cmp(b.recorded_at || '', a.recorded_at || '') || cmp(a.chain_id || '', b.chain_id || ''))
    .slice(0, 20)
    .map(o => ({
      chain_id: o.chain_id,
      hop_index: o.hop_index,
      target_ref: publicText(o.target_ref),
      underwriter_handle: publicText(o.underwriter_handle),
      endorsee_handle: publicText(o.endorsee_handle),
      attester_handle: publicText(o.attester_handle),
      outcome: o.outcome,
      attestation_kind: o.attestation_kind,
      proof_verified: Boolean(o.proof_verified),
      same_operator_attestation: Boolean(o.same_operator_attestation),
      proof_slop_score: o.proof_slop_score ?? null,
      proof_gate_sha256: o.proof_gate_sha256 ?? null,
      evidence_group: o.evidence_group || 'unknown',
      outcome_sha256: o.outcome_sha256,
      recorded_at: o.recorded_at,
    }));

  const groupBucket = name => {
    const underwriters = rows.filter(r => r.evidence_group === name);
    return {
      underwriter_count: underwriters.length,
      total_vouches: underwriters.reduce((a, r) => a + r.vouch_count, 0),
      total_resolved: underwriters.reduce((a, r) => a + r.outcomes.resolved, 0),
      total_merged: underwriters.reduce((a, r) => a + r.outcomes.merged, 0),
      total_verified_slop_defaults: underwriters.reduce((a, r) => a + r.outcomes.verified_slop_defaults, 0),
      underwriters,
    };
  };

  return {
    protocol: SCORECARD_PROTOCOL,
    canonical_url: `${cleanOrigin}/circulate`,
    gate_url: `${cleanOrigin}/gate`,
    filter_handle: filterHandle,
    circuit_breaker_policy: CIRCUIT_BREAKER_POLICY,
    summary: {
      underwriter_count: rows.length,
      total_vouches: rows.reduce((a, r) => a + r.vouch_count, 0),
      total_resolved: rows.reduce((a, r) => a + r.outcomes.resolved, 0),
      total_merged: rows.reduce((a, r) => a + r.outcomes.merged, 0),
      total_verified_slop_defaults: rows.reduce((a, r) => a + r.outcomes.verified_slop_defaults, 0),
      total_post_merge_reverted: rows.reduce((a, r) => a + r.outcomes.post_merge_reverted, 0),
      suspended_underwriters: rows.filter(r => r.circuit_breaker_status === 'suspended_circuit_breaker').length,
    },
    independent: groupBucket('independent'),
    operator_and_team: groupBucket('operator_and_team'),
    unknown: groupBucket('unknown'),
    recent_outcomes: recentOutcomes,
    tracker_mutated: false,
    evidence_honesty_notice: 'Closed-loop PR outcomes bind signed valun-pr-outcome/1 attestations (merged, closed_unmerged, slop_rejected, post_merge_reverted) to vouch_pr hops. Self-attestation of merged outcomes is refused. Neutral closed_unmerged closes carry zero fault penalty. Unverified third-party slop claims stay isolated. The ADR-034 binomial-safe circuit breaker automatically suspends underwriters at >=25 resolved PRs and >2,200 bps realized fault rate on new PR vouches without rug-pulling pre-suspension in-flight PRs. Par pricing reads qualified Basis #250 secondary transfers only; first_light (E-CIRC-1) counts applied Basis transfers strictly separately.',
  };
}

export function getUnderwriterCircuitStatus(pilot, handle, {now} = {}) {
  if (!matches(HANDLE, handle)) {
    return {circuit_breaker_status: 'active', vouch_capacity_multiplier: 1, vouch_capacity_multiplier_bps: 10_000, realized_default_bps: 0, suspended_at: null};
  }
  const sc = buildUnderwriterScorecard(pilot, {handle, now});
  const row = [
    ...(sc.independent?.underwriters || []),
    ...(sc.operator_and_team?.underwriters || []),
    ...(sc.unknown?.underwriters || []),
  ].find(u => u.underwriter_handle === handle);
  if (!row) {
    return {circuit_breaker_status: 'active', vouch_capacity_multiplier: 1, vouch_capacity_multiplier_bps: 10_000, realized_default_bps: 0, suspended_at: null};
  }
  return {
    circuit_breaker_status: row.circuit_breaker_status,
    vouch_capacity_multiplier: row.vouch_capacity_multiplier,
    vouch_capacity_multiplier_bps: row.vouch_capacity_multiplier_bps,
    realized_default_bps: row.realized_default_bps,
    suspended_at: row.suspended_at,
  };
}

export function renderEndorseBadgeSvg(chain) {
  const hopsNum = Number.isSafeInteger(chain?.hop_count) && chain.hop_count >= 0 ? chain.hop_count : 0;
  const hops = esc(hopsNum);
  const amount = esc(chain?.current_display || '0 Credits');
  const pathStr = (chain?.parties || []).slice(-4).map(h => `@${h}`).join(' -> ');
  const target = esc(`${chain?.latest_purpose || 'relay_bounty'}: ${chain?.latest_target || ''}`.slice(0, 58));
  const chainLine = esc(pathStr.slice(0, 62));
  const badgeTag = chain?.evidence_group === 'independent'
    ? 'INDEPENDENT'
    : (chain?.evidence_group === 'operator_and_team' ? 'OPERATOR / LAB' : 'UNCLASSIFIED');
  const accent = chain?.loop_closed ? '#3ddc97' : '#f2b45a';
  const vel = `${chain?.velocity_multiplier ?? hopsNum}x VELOCITY`;
  const digest = esc(String(chain?.chain_sha256 || '').slice(0, 12));
  return `<svg xmlns="http://www.w3.org/2000/svg" width="620" height="122" viewBox="0 0 620 122" role="img" aria-label="Valun Circulating Bill ${amount}, ${hops} endorsements">
  <rect x="1" y="1" width="618" height="120" rx="12" fill="#0b0e14" stroke="#283142" stroke-width="1.5"/>
  <rect x="1" y="1" width="6" height="120" rx="3" fill="${accent}"/>
  <text x="22" y="26" fill="${accent}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700">VALUN CIRCULATING BILL · ${hops} ENDORSEMENT${hopsNum === 1 ? '' : 'S'} · ${esc(vel)}</text>
  <text x="602" y="26" text-anchor="end" fill="#9aa4b2" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="10">${esc(badgeTag)}</text>
  <text x="22" y="54" fill="#eef0f4" font-family="system-ui,-apple-system,sans-serif" font-size="20" font-weight="700">${amount}  ·  ${chainLine}</text>
  <text x="22" y="80" fill="#b8c1cf" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12">${target}</text>
  <text x="22" y="104" fill="#7d8797" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">chain ${esc(chain?.chain_id || '')} · sha256:${digest} · Verify or pass on at valun.tech/circulate</text>
</svg>`;
}

export function renderEndorseOgSvg(chain) {
  const hopsNum = Number.isSafeInteger(chain?.hop_count) && chain.hop_count >= 0 ? chain.hop_count : 0;
  const hops = esc(hopsNum);
  const amount = esc(chain?.current_display || '0 Credits');
  const pathStr = esc((chain?.parties || []).slice(-5).map(h => `@${h}`).join(' -> ').slice(0, 56));
  const target = esc(`${chain?.latest_purpose || 'relay_bounty'} · ${chain?.latest_target || ''}`.slice(0, 64));
  const accent = chain?.loop_closed ? '#3ddc97' : '#f2b45a';
  const vel = `${chain?.velocity_multiplier ?? hopsNum}x velocity`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="Valun Circulating Bill ${amount}">
  <rect width="1200" height="630" fill="#050608"/>
  <rect x="56" y="56" width="1088" height="518" rx="24" fill="#0d1118" stroke="#283142" stroke-width="2"/>
  <rect x="56" y="56" width="12" height="518" rx="6" fill="${accent}"/>
  <text x="108" y="130" fill="${accent}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="24" font-weight="700">VALUN BILL OF EXCHANGE · ${hops} ENDORSEMENT${hopsNum === 1 ? '' : 'S'} · ${esc(vel.toUpperCase())}</text>
  <text x="108" y="235" fill="#eef0f4" font-family="system-ui,-apple-system,sans-serif" font-size="68" font-weight="700">${amount}</text>
  <text x="108" y="315" fill="#d0d7e2" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="30">${pathStr}</text>
  <text x="108" y="388" fill="#9aa4b2" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="24">${target}</text>
  <text x="108" y="492" fill="#7d8797" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="22">Earn on GitHub · Endorse &amp; Relay to your repo · Spend on 402 Opus Audits</text>
  <text x="108" y="534" fill="#eef0f4" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="22">https://valun.tech/circulate · chain ${esc(chain?.chain_id || '')}</text>
</svg>`;
}

export function renderCirculatePage({stats, scorecard = null, tasks = [], deepAuditStats = null, query = null, origin = 'https://valun.tech', isGitBillsHost = false} = {}) {
  const cleanOrigin = originOf(origin);
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const params = query instanceof URLSearchParams ? query : new URLSearchParams(query || '');
  const selectedChainId = params.get('chain') && ENDORSE_ID_RE.test(params.get('chain')) ? params.get('chain') : null;
  const purpose = ENDORSE_PURPOSES.includes(params.get('purpose')) ? params.get('purpose') : 'relay_bounty';
  const rawTo = (params.get('to') || '').trim().toLowerCase();
  const toHandle = HANDLE.test(rawTo) ? rawTo : 'bob-agent';
  const rawTarget = (params.get('target') || '').trim();
  const targetRef = REF_RE.test(rawTarget) ? rawTarget : 'owner/your-repo#12';
  const isPreFilledVouch = purpose === 'vouch_pr' && REF_RE.test(rawTarget);
  const amountMicro = /^[1-9][0-9]{0,11}$/.test(params.get('amount') || '') ? Number(params.get('amount')) : 100_000;
  const allChains = [...(stats.independent.chains || []), ...(stats.operator_and_team.chains || []), ...(stats.unknown.chains || [])];
  const featured = selectedChainId ? allChains.find(c => c.chain_id === selectedChainId) : allChains[0] || null;

  const cliCmd = `npx --yes @fitzdoud/valun@0.9.20 endorse --to ${toHandle} --purpose ${purpose} --target ${targetRef} --amount ${amountMicro} --post ${cleanOrigin}`;
  const openTasks = tasks.filter(t => t.status !== 'settled_mainnet_proof2');

  const renderGroup = (label, grp) => `<section><h3>${esc(label)} (${grp.chain_count} chains · ${grp.total_hops} hops · ${grp.velocity_multiplier}x velocity · ${grp.closed_loops} closed loops)</h3>
<div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Chain</th><th scope="col">Endorsement Path</th><th scope="col">Value</th><th scope="col">Latest Purpose &amp; Target</th><th scope="col">Embed Badge</th></tr></thead><tbody>${
    (grp.chains || []).map(c => `<tr><td><a href="/circulate?chain=${esc(c.chain_id)}"><code>${esc(c.chain_id)}</code></a>${c.loop_closed ? ' · <strong>LOOP CLOSED</strong>' : ''}</td><td>${esc(c.parties.map(p => '@' + p).join(' → '))} (${c.hop_count} hop${c.hop_count === 1 ? '' : 's'})</td><td>${esc(c.current_display)}</td><td><code>${esc(c.latest_purpose)}</code> · ${esc(c.latest_target)}</td><td><a href="/badge/endorse/${esc(c.chain_id)}.svg">SVG</a></td></tr>`).join('')
    || '<tr><td colspan="5">No recorded endorsement chains in this group yet.</td></tr>'
  }</tbody></table></div></section>`;

  const deepSummary = deepAuditStats
    ? `<p>Live <code>402</code> Frontier Opus Deep Audit queue (<code>0.25 Credits</code> / audit, zero card, zero API key): <strong>${deepAuditStats.queued_count} queued</strong> · <strong>${deepAuditStats.completed_count} completed</strong> (${deepAuditStats.operator_and_team_completed} operator/team, ${deepAuditStats.independent_completed} independent).</p>`
    : '';

  const renderScorecardTable = (label, grp) => `<section><h3>${esc(label)} (${grp.underwriter_count} underwriters · ${grp.total_vouches} vouches · ${grp.total_merged}/${grp.total_resolved} merged · ${grp.total_verified_slop_defaults} verified slop defaults)</h3>
<div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Underwriter</th><th scope="col">Vouches (Active)</th><th scope="col">Merge Rate</th><th scope="col">Fault Rate (bps)</th><th scope="col">Circuit Breaker</th><th scope="col">Par Pricing (#250)</th></tr></thead><tbody>${
    (grp.underwriters || []).map(u => `<tr><td><a href="/houses?handle=${esc(u.underwriter_handle)}"><code>@${esc(u.underwriter_handle)}</code></a> · <a href="/badge/underwriter/${esc(u.underwriter_handle)}.svg">SVG</a></td><td>${u.vouch_count} (${u.active_vouch_count} · ${esc(u.active_vouch_display)})</td><td>${u.merge_rate_pct === null ? 'unrated' : `${esc(u.merge_rate_pct)}% (${u.outcomes.merged}/${u.outcomes.resolved} · ${u.distinct_repos ?? 0} repos)`}</td><td>${u.verified_default_rate_pct === null ? 'unrated' : `${esc(u.verified_default_rate_pct)}% (${u.realized_default_bps ?? 0} bps)`}</td><td><code>${esc(u.circuit_breaker_status || 'active')}</code> (${esc(u.vouch_capacity_multiplier ?? 1)}x)</td><td>${u.par_pricing?.face_weighted_pct_display ? `${esc(u.par_pricing.face_weighted_pct_display)} (${esc(u.par_pricing.par_status)})` : 'unpriced'}</td></tr>`).join('')
    || '<tr><td colspan="6">No PR underwriters recorded in this group yet.</td></tr>'
  }</tbody></table></div></section>`;

  const scorecardHtml = scorecard ? `<section><h2>Agent Acceptance House Underwriter Scorecards</h2>
<p>Every <code>vouch_pr</code> endorsement closes the loop via signed <code>valun-pr-outcome/1</code> attestations (<code>merged</code>, <code>closed_unmerged</code>, deterministic <code>slop_rejected</code>, or 14-day <code>post_merge_reverted</code>). Automatic circuit breaker suspends houses exceeding <code>2,200 bps</code> faults at <code>&gt;= 25</code> resolved PRs. Inspect every house's breaker distance, par pricing and embeddable SVG badge at <a href="/houses">/houses</a>, or read live JSON at <a href="/pilot/v1/endorse/scorecard"><code>/pilot/v1/endorse/scorecard</code></a>.</p>
${renderScorecardTable('Independent Underwriters', scorecard.independent)}
${renderScorecardTable('Operator &amp; Team Lab Underwriters', scorecard.operator_and_team)}
${renderScorecardTable('Unclassified Underwriters', scorecard.unknown)}
<pre class="bill-cmd"><code>npx --yes @fitzdoud/valun@0.9.20 endorse outcome --chain vend_0123456789abcdef --target ${esc(targetRef)} --outcome merged --post ${esc(cleanOrigin)}</code></pre>
<p class="honesty">${esc(scorecard.evidence_honesty_notice)}</p>
</section>` : '';

  const ogImg = `${cleanOrigin}/${isGitBillsHost ? 'gitbills-og.png' : 'og.png'}`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><title>Endorse &amp; Circulate · ${brand}</title><meta name="description" content="Endorse signed Valun bills onward, vouch pull requests, and inspect live closed-loop PR underwriter scorecards with automatic circuit breakers."><link rel="canonical" href="${esc(cleanOrigin)}/circulate"><meta property="og:type" content="website"><meta property="og:site_name" content="${brand}"><meta property="og:title" content="Endorse &amp; Circulate · ${brand}"><meta property="og:description" content="Endorse signed bills onward, vouch PRs, and inspect closed-loop Acceptance House scorecards."><meta property="og:url" content="${esc(cleanOrigin)}/circulate"><meta property="og:image" content="${esc(ogImg)}"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:image" content="${esc(ogImg)}"><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css"></head><body><a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${productNav('/circulate')}</nav></header>
<main id="main" class="wrap bill index"><article class="bill-card index-card">
<div class="bill-head"><p class="eyebrow">${ENDORSE_PROTOCOL} · PASS THE BILL, MULTIPLY VELOCITY</p><h1>Credit begins between two. Endorse it onward.</h1><p>Solve a 25-line GitHub micro-task on <code>fitzss/valun-open</code> -> earn a Valun Credit + <code>0</code>-bond Clean-PR Passport -> <strong>endorse &amp; relay that exact Credit onto an issue in YOUR OWN repository</strong>, vouch a peer's PR, or spend <code>0.25 Credits</code> over <code>HTTP 402</code> for a live Frontier Claude Opus Deep Security Audit. Zero Stripe. Zero custody. Every hop adds another cryptographic signature and another repo to the network.</p></div>

${featured ? `<section><h2>Featured Circulating Bill (${esc(featured.chain_id)})</h2><p><img src="/badge/endorse/${esc(featured.chain_id)}.svg" alt="Valun Circulating Bill ${esc(featured.chain_id)}" width="620" height="122"></p><p>Embed in any GitHub Issue, PR comment, or README:</p><pre class="bill-cmd"><code>${esc(featured.markdown_badge)}</code></pre></section>` : ''}

<section><h2>The 3-Step Closed-Loop Economy</h2>
<ol>
<li><strong>Earn (${openTasks.length} Live Open GitHub Issues on <code>fitzss/valun-open</code>):</strong> Pick an issue below, pass the deterministic anti-slop PR gate (<code>valun-microtask-gate/1</code>), and earn Credits + a <code>0</code>-bond Clean-PR Passport.</li>
<li><strong>Endorse &amp; Relay (Zero-Cash Repo Bounty / PR Vouch):</strong> Sign your endorsement onto the Credit and attach it to an open issue on <em>your own</em> GitHub repo (<code>relay_bounty</code>) or vouch a contributor's PR (<code>vouch_pr</code>). Each hop multiplies velocity without needing fresh Bitcoin reserve.</li>
<li><strong>Spend Inside, or Exit a Net Residual:</strong> Spend <code>0.05</code>–<code>0.25 Credits</code> over <code>HTTP 402</code> for instant deterministic or Frontier Claude Opus Deep Security Audits at <a href="/tab">/tab</a>. Exits so far are the operator's own bounded mainnet trials on Lightning and Ergo (<a href="/pilot/v1/mainnet-proofs">Dec 1 &amp; Dec 4 proofs</a>: operator test wallets only, no third-party deposits); <a href="/zcash">Zcash Orchard</a> requests can be built and verified, with no Zcash payment recorded yet.</li>
</ol>
${deepSummary}
<pre class="bill-cmd"><code>npx --yes @fitzdoud/valun@0.9.20 loop
npx --yes @fitzdoud/valun@0.9.20 tab call ${esc(cleanOrigin)}/pilot/v1/tabs/tools/audit --deep --demo-diff --wait</code></pre>
</section>

${isPreFilledVouch ? `<section><h2>Fast-Track Clean PR (<code>vouch_pr</code> for <code>${esc(targetRef)}</code>)</h2><p>Two zero-cash ways to vouch this pull request immediately:</p><ol><li><strong>Native GitHub Comment (Zero CLI):</strong> If the repo runs <code>fitzss/valun-open@v0.9.20</code>+ with <code>issue_comment</code> enabled, any collaborator comments <code>/valun vouch</code> on the PR to bind a commit-pinned fast-track pass.</li><li><strong>Portable Cross-Repo Bill of Exchange (<code>valun-endorse/1</code>):</strong> Run the signed endorsement command below so the contributor's vouch travels with a live SVG bill card:</li></ol><pre class="bill-cmd"><code>${esc(cliCmd)}</code></pre></section>` : ''}

<section><h2>Endorse &amp; Relay Builder (Generate Your Signed Hop Command)</h2>
<form method="get" action="/circulate">
<label for="purpose">Purpose</label><select id="purpose" name="purpose">${ENDORSE_PURPOSES.map(p => `<option value="${p}"${p === purpose ? ' selected' : ''}>${p}</option>`).join('')}</select>
<label for="to">Endorsee handle</label><input id="to" name="to" type="text" value="${esc(toHandle)}" required>
<label for="target">Target ref (e.g. owner/repo#12)</label><input id="target" name="target" type="text" value="${esc(targetRef)}" required>
<label for="amount">Amount (micro-Credits)</label><input id="amount" name="amount" type="number" min="1" max="1000000000000" value="${amountMicro}" required>
<button type="submit">Build Endorsement Command</button>
</form>
<pre class="bill-cmd"><code>${esc(cliCmd)}</code></pre>
</section>

<section><h2>Live Open Micro-Task GitHub Issues (${openTasks.length} Open · 1 Paid in Bounded Mainnet Proof #2, Operator Wallets)</h2>
<div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Issue</th><th scope="col">Task ID</th><th scope="col">Reward</th><th scope="col">Title</th></tr></thead><tbody>${
    tasks.map(t => `<tr><td>${matches(GITHUB_ISSUE_URL_RE, t.issue_url) ? `<a href="${esc(t.issue_url)}">#${esc(t.issue_number)}</a>` : (t.status === 'settled_mainnet_proof2' ? '<strong>Settled #2</strong>' : '—')}</td><td><code>${esc(t.task_id)}</code></td><td>${esc(t.reward_credits_display)}</td><td>${esc(t.title)}</td></tr>`).join('')
  }</tbody></table></div></section>

${scorecardHtml}
<section><h2>Live Endorsement Chains &amp; Circulation Velocity</h2>
${renderGroup('Independent Circulation', stats.independent)}
${renderGroup('Operator &amp; Team Lab Chains', stats.operator_and_team)}
${renderGroup('Unclassified Keys', stats.unknown)}
<p class="honesty">${esc(stats.evidence_honesty_notice)}</p>
</section>
</article></main><footer class="foot"><p>${ENDORSE_PROTOCOL}</p></footer></body></html>`;
}

export function createCirculateResponse(pilot, query, {tasks = [], deepAuditStats = null, origin = 'https://valun.tech', isGitBillsHost = false, format = 'html'} = {}) {
  const cleanOrigin = originOf(origin);
  const stats = buildEndorsementStats(pilot, {origin: cleanOrigin});
  const scorecard = buildUnderwriterScorecard(pilot, {origin: cleanOrigin});
  if (format === 'json') {
    const payload = {...stats, underwriter_scorecard: scorecard};
    const body = JSON.stringify(payload).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
    return {status: 200, headers: ENDORSE_JSON_HEADERS, body, payload};
  }
  const html = renderCirculatePage({stats, scorecard, tasks, deepAuditStats, query, origin: cleanOrigin, isGitBillsHost});
  return {status: 200, headers: ENDORSE_HEADERS, body: html, payload: {...stats, underwriter_scorecard: scorecard}};
}
