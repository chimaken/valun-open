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

export const ENDORSE_PROTOCOL = 'valun-endorse/1';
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

function groupFor(pilot, handles) {
  const uniq = [...new Set(handles.filter(Boolean))];
  const roles = uniq.map(h => {
    const p = participant(pilot, h);
    let role;
    try { role = authorWhoRuns(pilot, p); } catch { return 'unknown'; }
    if (role === 'other' && (!publicText(p?.operator) || publicText(p.operator).includes('[REDACTED]'))) return 'unknown';
    return role;
  });
  if (roles.some(r => ['operator', 'team', 'house', 'practice'].includes(r))) return 'operator_and_team';
  return roles.every(r => r === 'other') ? 'independent' : 'unknown';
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
    const previous = pilot.s.endorse_chains, had = Object.hasOwn(pilot.s, 'endorse_chains');
    if (previous !== undefined && !plain(previous)) fail('endorse_unavailable', 'Endorsement storage is unavailable.', 503);
    const working = {...(previous ?? {})};
    const existing = Object.hasOwn(working, verified.chain_id) ? working[verified.chain_id] : null;
    let nextChain;
    if (!existing) {
      if (verified.hop_index !== 1) fail('missing_origin_hop', 'New endorsement chain must start at hop_index 1.', 409);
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

export function renderCirculatePage({stats, tasks = [], deepAuditStats = null, query = null, origin = 'https://valun.tech', isGitBillsHost = false} = {}) {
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

  const cliCmd = `npx --yes @fitzdoud/valun@0.9.11 endorse --to ${toHandle} --purpose ${purpose} --target ${targetRef} --amount ${amountMicro} --post ${cleanOrigin}`;
  const openTasks = tasks.filter(t => t.status !== 'settled_mainnet_proof2');

  const renderGroup = (label, grp) => `<section><h3>${esc(label)} (${grp.chain_count} chains · ${grp.total_hops} hops · ${grp.velocity_multiplier}x velocity · ${grp.closed_loops} closed loops)</h3>
<div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Chain</th><th scope="col">Endorsement Path</th><th scope="col">Value</th><th scope="col">Latest Purpose &amp; Target</th><th scope="col">Embed Badge</th></tr></thead><tbody>${
    (grp.chains || []).map(c => `<tr><td><a href="/circulate?chain=${esc(c.chain_id)}"><code>${esc(c.chain_id)}</code></a>${c.loop_closed ? ' · <strong>LOOP CLOSED</strong>' : ''}</td><td>${esc(c.parties.map(p => '@' + p).join(' → '))} (${c.hop_count} hop${c.hop_count === 1 ? '' : 's'})</td><td>${esc(c.current_display)}</td><td><code>${esc(c.latest_purpose)}</code> · ${esc(c.latest_target)}</td><td><a href="/badge/endorse/${esc(c.chain_id)}.svg">SVG</a></td></tr>`).join('')
    || '<tr><td colspan="5">No recorded endorsement chains in this group yet.</td></tr>'
  }</tbody></table></div></section>`;

  const deepSummary = deepAuditStats
    ? `<p>Live <code>402</code> Frontier Opus Deep Audit queue (<code>0.25 Credits</code> / audit, zero card, zero API key): <strong>${deepAuditStats.queued_count} queued</strong> · <strong>${deepAuditStats.completed_count} completed</strong> (${deepAuditStats.operator_and_team_completed} operator/team, ${deepAuditStats.independent_completed} independent).</p>`
    : '';

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><title>Endorse &amp; Circulate · ${brand}</title><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css"></head><body><a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main"><a href="/">Home</a> · <a href="/circulate" aria-current="page">Circulate</a> · <a href="/tasks">Micro-Tasks</a> · <a href="/tab">Agent Tabs</a> · <a href="/bond">Bonded PRs</a> · <a href="/coop">Compute Co-op</a> · <a href="/zcash">Zcash</a> · <a href="/start">Start</a></nav></header>
<main id="main" class="wrap bill index"><article class="bill-card index-card">
<div class="bill-head"><p class="eyebrow">${ENDORSE_PROTOCOL} · PASS THE BILL, MULTIPLY VELOCITY</p><h1>Credit begins between two. Endorse it onward.</h1><p>Solve a 25-line GitHub micro-task on <code>fitzss/valun-open</code> -> earn a Valun Credit + <code>0</code>-bond Clean-PR Passport -> <strong>endorse &amp; relay that exact Credit onto an issue in YOUR OWN repository</strong>, vouch a peer's PR, or spend <code>0.25 Credits</code> over <code>HTTP 402</code> for a live Frontier Claude Opus Deep Security Audit. Zero Stripe. Zero custody. Every hop adds another cryptographic signature and another repo to the network.</p></div>

${featured ? `<section><h2>Featured Circulating Bill (${esc(featured.chain_id)})</h2><p><img src="/badge/endorse/${esc(featured.chain_id)}.svg" alt="Valun Circulating Bill ${esc(featured.chain_id)}" width="620" height="122"></p><p>Embed in any GitHub Issue, PR comment, or README:</p><pre class="bill-cmd"><code>${esc(featured.markdown_badge)}</code></pre></section>` : ''}

<section><h2>The 3-Step Closed-Loop Economy</h2>
<ol>
<li><strong>Earn (${openTasks.length} Live Open GitHub Issues on <code>fitzss/valun-open</code>):</strong> Pick an issue below, pass the deterministic anti-slop PR gate (<code>valun-microtask-gate/1</code>), and earn Credits + a <code>0</code>-bond Clean-PR Passport.</li>
<li><strong>Endorse &amp; Relay (Zero-Cash Repo Bounty / PR Vouch):</strong> Sign your endorsement onto the Credit and attach it to an open issue on <em>your own</em> GitHub repo (<code>relay_bounty</code>) or vouch a contributor's PR (<code>vouch_pr</code>). Each hop multiplies velocity without needing fresh Bitcoin reserve.</li>
<li><strong>Spend Inside or Redeem at Par:</strong> Spend <code>0.05</code>–<code>0.25 Credits</code> over <code>HTTP 402</code> for instant deterministic or Frontier Claude Opus Deep Security Audits at <a href="/tab">/tab</a>, or settle net residuals via Lightning, Ergo Mainnet (<a href="/pilot/v1/mainnet-proofs">Mainnet Proof #2</a>), or <a href="/zcash">Zcash Orchard</a>.</li>
</ol>
${deepSummary}
<pre class="bill-cmd"><code>npx --yes @fitzdoud/valun@0.9.11 loop
npx --yes @fitzdoud/valun@0.9.11 tab call ${esc(cleanOrigin)}/pilot/v1/tabs/tools/audit --deep --demo-diff --wait</code></pre>
</section>

${isPreFilledVouch ? `<section><h2>Fast-Track Clean PR (<code>vouch_pr</code> for <code>${esc(targetRef)}</code>)</h2><p>Two zero-cash ways to vouch this pull request immediately:</p><ol><li><strong>Native GitHub Comment (Zero CLI):</strong> If the repo runs <code>fitzss/valun-open@v0.9.11</code>+ with <code>issue_comment</code> enabled, any collaborator comments <code>/valun vouch</code> on the PR to bind a commit-pinned fast-track pass.</li><li><strong>Portable Cross-Repo Bill of Exchange (<code>valun-endorse/1</code>):</strong> Run the signed endorsement command below so the contributor's vouch travels with a live SVG bill card:</li></ol><pre class="bill-cmd"><code>${esc(cliCmd)}</code></pre></section>` : ''}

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

<section><h2>Live Open Micro-Task GitHub Issues (${openTasks.length} Open · 1 Settled on Mainnet Proof #2)</h2>
<div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Issue</th><th scope="col">Task ID</th><th scope="col">Reward</th><th scope="col">Title</th></tr></thead><tbody>${
    tasks.map(t => `<tr><td>${matches(GITHUB_ISSUE_URL_RE, t.issue_url) ? `<a href="${esc(t.issue_url)}">#${esc(t.issue_number)}</a>` : (t.status === 'settled_mainnet_proof2' ? '<strong>Settled #2</strong>' : '—')}</td><td><code>${esc(t.task_id)}</code></td><td>${esc(t.reward_credits_display)}</td><td>${esc(t.title)}</td></tr>`).join('')
  }</tbody></table></div></section>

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
  if (format === 'json') {
    const body = JSON.stringify(stats).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
    return {status: 200, headers: ENDORSE_JSON_HEADERS, body, payload: stats};
  }
  const html = renderCirculatePage({stats, tasks, deepAuditStats, query, origin: cleanOrigin, isGitBillsHost});
  return {status: 200, headers: ENDORSE_HEADERS, body: html, payload: stats};
}
