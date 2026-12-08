// Dual-Control GitHub-Merge -> Cold-Start secp256k1 Credit Line Bridge (gitbills-github-bind/1).
// Verifies a self-sovereign compressed secp256k1 Schnorr signature over a canonical binding statement
// AND a public/unlisted GitHub Gist owned by the claimed github_login containing both pubkey and signature,
// then deterministically computes the contributor's cold-start Portable Cover credit tier from external
// merged pull requests.
import {schnorrVerify, fromHex, utf8, duplicateKey} from '../../public/verify.js';
import {PilotError} from './core.mjs';
import {
  isStandingStore, standingStoreForPilot, buildContributorStanding,
  fetchPublicGitHubStanding, toWireJson,
} from './gitbills-standing.mjs';

export const GITHUB_BIND_PROTOCOL = 'gitbills-github-bind/1';
export const GITHUB_BIND_PATH = '/pilot/v1/gitbills/bind-github';
export const GITHUB_BINDINGS_PATH = '/pilot/v1/gitbills/bindings';
export const GITHUB_BIND_MAX_BYTES = 8192;
export const GITHUB_GIST_MAX_BYTES = 131_072;
export const GITHUB_GIST_TIMEOUT_MS = 10_000;
export const GITHUB_GIST_RATE_LIMIT_PER_MIN = 6;
export const GITHUB_BINDINGS_MAX_RECORDS = 1000;

export const GITHUB_BIND_HEADERS = Object.freeze({
  'Content-Type': 'application/json; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
  'Access-Control-Allow-Origin': '*',
});

const GITHUB_LOGIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIGNATURE_RE = /^0[23][0-9a-f]{128}$/;
const GIST_ID_RE = /^[0-9a-f]{20,40}$/;
const ISO_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(?:Z|\+00:00)$/;
const TRACKING_PARAM_RE = /^(?:utm_[a-z0-9_]{1,28}|fbclid|gclid|msclkid|mc_(?:cid|eid)|_hs(?:enc|mi)|ref|ref_src|source)$/i;
const MAX_FUTURE_SKEW_MS = 5 * 60_000;
const MAX_PAST_AGE_MS = 365 * 86_400_000;
const QUERY_MAX = 512;

const REQUIRED_FIELDS = Object.freeze([
  'protocol', 'github_login', 'handle', 'pubkey', 'bound_at', 'signature', 'gist_id',
]);

export const COLD_START_CREDIT_TIERS = Object.freeze({
  veteran_builder: Object.freeze({
    credit_tier: 'veteran_builder',
    label: 'Veteran builder',
    min_external_merged: 25,
    min_merge_rate: 0.75,
    min_distinct_external_orgs: 3,
    portable_cover_cap_units: 1_000_000,
  }),
  proven_builder: Object.freeze({
    credit_tier: 'proven_builder',
    label: 'Proven builder',
    min_external_merged: 5,
    min_merge_rate: 0.65,
    min_distinct_external_orgs: 2,
    portable_cover_cap_units: 250_000,
  }),
  emerging_builder: Object.freeze({
    credit_tier: 'emerging_builder',
    label: 'Emerging builder',
    min_external_merged: 1,
    min_merge_rate: 0.50,
    min_distinct_external_orgs: 0,
    portable_cover_cap_units: 50_000,
  }),
  cold_start_unbacked: Object.freeze({
    credit_tier: 'cold_start_unbacked',
    label: 'Cold-start unbacked',
    min_external_merged: 0,
    min_merge_rate: 0,
    min_distinct_external_orgs: 0,
    portable_cover_cap_units: 0,
  }),
});

const gistVerifyHits = new Map();

const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v)
  && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const ownDataKeys = o => Reflect.ownKeys(o).every(k =>
  typeof k === 'string' && Object.hasOwn(Object.getOwnPropertyDescriptor(o, k), 'value'));
const fail = (code, message, status = 400, extra = {}) => {
  throw new PilotError(code, message, status, extra);
};

export function resetGithubBindRateLimits() {
  gistVerifyHits.clear();
}

export function githubBindStatement({github_login, handle, pubkey, bound_at}) {
  return `${GITHUB_BIND_PROTOCOL}\n${github_login}\n${handle}\n${pubkey}\n${bound_at}`;
}

function parseIsoUtc(value) {
  if (typeof value !== 'string' || value.length > 35) return NaN;
  const m = ISO_UTC_RE.exec(value);
  if (!m) return NaN;
  const yr = Number(m[1]), mo = Number(m[2]), dy = Number(m[3]);
  const hr = Number(m[4]), mn = Number(m[5]), sc = Number(m[6]);
  const frac = m[7] ? Number(m[7].padEnd(3, '0').slice(0, 3)) : 0;
  const ms = Date.UTC(yr, mo - 1, dy, hr, mn, sc, frac);
  if (!Number.isFinite(ms)) return NaN;
  const d = new Date(ms);
  if (d.getUTCFullYear() !== yr || d.getUTCMonth() !== mo - 1 || d.getUTCDate() !== dy
    || d.getUTCHours() !== hr || d.getUTCMinutes() !== mn || d.getUTCSeconds() !== sc) {
    return NaN;
  }
  return ms;
}

export function extractStandingMetrics(record) {
  if (!record || typeof record !== 'object') {
    return {external_merged: 0, merge_rate: 0, distinct_external_orgs: 0};
  }
  const rawMerged = Number.isFinite(record.external_merged)
    ? record.external_merged
    : (Number.isFinite(record.external_merged_prs)
      ? record.external_merged_prs
      : (Number.isFinite(record.stats?.merged_prs) ? record.stats.merged_prs : 0));
  const external_merged = Math.max(0, Math.trunc(rawMerged));

  let rawRate = 0;
  if (typeof record.merge_rate === 'number' && Number.isFinite(record.merge_rate)) {
    rawRate = record.merge_rate;
  } else if (typeof record.external_merge_rate === 'number' && Number.isFinite(record.external_merge_rate)) {
    rawRate = record.external_merge_rate;
  } else if (record.external_merged === undefined && record.external_merged_prs === undefined
    && Number.isFinite(record.stats?.merged_prs) && record.stats.merged_prs > 0) {
    rawRate = 1;
  }
  const clampedRate = Math.max(0, Math.min(1, rawRate));
  const merge_rate = Math.round(clampedRate * 10_000) / 10_000;

  const rawOrgs = Number.isFinite(record.distinct_external_orgs)
    ? record.distinct_external_orgs
    : (Number.isFinite(record.distinct_external_owners)
      ? record.distinct_external_owners
      : (Number.isFinite(record.stats?.distinct_repo_owners) ? record.stats.distinct_repo_owners : 0));
  const distinct_external_orgs = Math.max(0, Math.trunc(rawOrgs));

  return {external_merged, merge_rate, distinct_external_orgs};
}

export function computeColdStartCreditTier(record) {
  const {external_merged, merge_rate, distinct_external_orgs} = extractStandingMetrics(record);
  if (external_merged >= 25 && merge_rate >= 0.75 && distinct_external_orgs >= 3) {
    return {credit_tier: 'veteran_builder', portable_cover_cap_units: 1_000_000};
  }
  if (external_merged >= 5 && merge_rate >= 0.65 && distinct_external_orgs >= 2) {
    return {credit_tier: 'proven_builder', portable_cover_cap_units: 250_000};
  }
  if (external_merged >= 1 && merge_rate >= 0.50) {
    return {credit_tier: 'emerging_builder', portable_cover_cap_units: 50_000};
  }
  return {credit_tier: 'cold_start_unbacked', portable_cover_cap_units: 0};
}

export function parseRawBindJson(rawBody) {
  let bytes;
  if (typeof rawBody === 'string') {
    bytes = Buffer.from(rawBody, 'utf8');
  } else if (rawBody instanceof Uint8Array) {
    bytes = Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  } else {
    fail('bad_json', 'Request body must be a UTF-8 JSON object.', 400);
  }
  if (bytes.byteLength > GITHUB_BIND_MAX_BYTES) {
    fail('too_large', `Bind payload exceeds ${GITHUB_BIND_MAX_BYTES} bytes.`, 413);
  }
  let text;
  try {
    text = new TextDecoder('utf-8', {fatal: true}).decode(bytes);
  } catch {
    fail('bad_json', 'Request body must be valid UTF-8.', 400);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    fail('bad_json', 'Request body must be valid JSON.', 400);
  }
  if (!plain(parsed) || !ownDataKeys(parsed)) {
    fail('bad_json', 'Request body must be a plain JSON object.', 400);
  }
  const dup = duplicateKey(text);
  if (dup !== null) {
    fail('bad_json', `Duplicate JSON key "${dup.slice(0, 40)}" is not allowed.`, 400);
  }
  return parsed;
}

export function verifyGithubBindPayload(body, {now = Date.now()} = {}) {
  if (!plain(body) || !ownDataKeys(body)
    || Reflect.ownKeys(body).some(k => !REQUIRED_FIELDS.includes(k))
    || REQUIRED_FIELDS.some(k => !Object.hasOwn(body, k))) {
    fail('invalid_bind_request', `Provide a closed ${GITHUB_BIND_PROTOCOL} JSON object with all required fields.`, 400);
  }
  if (body.protocol !== GITHUB_BIND_PROTOCOL) {
    fail('invalid_protocol', `protocol must be ${GITHUB_BIND_PROTOCOL}.`, 400);
  }
  if (typeof body.github_login !== 'string' || !GITHUB_LOGIN_RE.test(body.github_login)) {
    fail('invalid_github_login', 'github_login must be a lowercase GitHub username (1-39 chars, [a-z0-9-], no leading or trailing hyphen).', 400);
  }
  if (typeof body.handle !== 'string' || !HANDLE_RE.test(body.handle)) {
    fail('invalid_handle', 'handle must match ^[a-z][a-z0-9_-]{2,23}$.', 400);
  }
  if (typeof body.pubkey !== 'string' || !PUBKEY_RE.test(body.pubkey)) {
    fail('invalid_pubkey', 'pubkey must be a 33-byte compressed secp256k1 public key in 66 lowercase hex chars.', 400);
  }
  if (typeof body.signature !== 'string' || !SIGNATURE_RE.test(body.signature)) {
    fail('invalid_signature', 'signature must be a 65-byte secp256k1 Schnorr signature in 130 lowercase hex chars.', 400);
  }
  if (typeof body.gist_id !== 'string' || !GIST_ID_RE.test(body.gist_id)) {
    fail('invalid_gist_id', 'gist_id must be 20 to 40 lowercase hex characters.', 400);
  }
  const atMs = now instanceof Date ? now.getTime() : Number(now);
  const boundMs = parseIsoUtc(body.bound_at);
  if (!Number.isFinite(atMs) || !Number.isFinite(boundMs)
    || boundMs > atMs + MAX_FUTURE_SKEW_MS
    || boundMs < atMs - MAX_PAST_AGE_MS) {
    fail('invalid_bound_at', 'bound_at must be a valid ISO UTC timestamp within +5 minutes and -365 days.', 400);
  }
  const statement = githubBindStatement(body);
  let verified = false;
  try {
    verified = schnorrVerify(fromHex(body.pubkey), utf8(statement), fromHex(body.signature)).ok === true;
  } catch {
    verified = false;
  }
  if (!verified) {
    fail('invalid_signature', 'The secp256k1 Schnorr signature does not verify over the gitbills-github-bind/1 statement.', 400);
  }
  return {
    protocol: GITHUB_BIND_PROTOCOL,
    github_login: body.github_login,
    handle: body.handle,
    pubkey: body.pubkey,
    bound_at: body.bound_at,
    signature: body.signature,
    gist_id: body.gist_id,
  };
}

function assertNoHandleHijack(pilot, githubLogin, handle, pubkey) {
  const enrolled = Object.values(pilot?.s?.participants ?? {}).find(p => plain(p) && p.handle === handle);
  if (enrolled) {
    if (enrolled.status === 'revoked'
      || (Array.isArray(enrolled.past_pubkeys) && enrolled.past_pubkeys.some(k => (plain(k) ? k.pubkey : k) === pubkey))) {
      fail('frozen_key', `Handle @${handle} uses a revoked or rotated signing key.`, 409);
    }
    if (typeof enrolled.pubkey === 'string' && enrolled.pubkey.length > 0 && enrolled.pubkey !== pubkey) {
      fail('handle_pubkey_mismatch', `Handle @${handle} is already enrolled under a different secp256k1 public key.`, 409);
    }
  }
  const existingBindings = plain(pilot?.s?.github_bindings) ? Object.values(pilot.s.github_bindings) : [];
  for (const b of existingBindings) {
    if (plain(b) && b.handle === handle && b.github_login !== githubLogin && b.pubkey !== pubkey) {
      fail('handle_pubkey_mismatch', `Handle @${handle} is already bound to another GitHub login with a different secp256k1 public key.`, 409);
    }
  }
}

function enforceGistRateLimit(clientIpKey, nowMs, limitPerMin = GITHUB_GIST_RATE_LIMIT_PER_MIN) {
  const key = typeof clientIpKey === 'string' && clientIpKey.trim() ? clientIpKey.trim().slice(0, 128) : 'local';
  const cutoff = nowMs - 60_000;
  const recent = (gistVerifyHits.get(key) || []).filter(t => t > cutoff && t <= nowMs + 1000);
  if (recent.length >= limitPerMin) {
    const retryAfterMs = Math.max(1000, recent[0] + 60_000 - nowMs);
    fail('rate_limited', 'Too many GitHub Gist bind verifications from this address; try again in a minute.', 429, {
      retry_after_ms: retryAfterMs,
    });
  }
  recent.push(nowMs);
  gistVerifyHits.set(key, recent);
  if (gistVerifyHits.size > 2048) {
    for (const [k, arr] of gistVerifyHits) {
      if (!arr.some(t => t > cutoff)) gistVerifyHits.delete(k);
    }
  }
}

async function readBoundedText(res, maxBytes) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const t = typeof res.text === 'function' ? await res.text() : '';
    if (Buffer.byteLength(t, 'utf8') > maxBytes) {
      fail('gist_too_large', 'Upstream GitHub Gist response exceeded 128 KB limit.', 502);
    }
    return t;
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) break;
      const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
      total += buf.length;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        fail('gist_too_large', 'Upstream GitHub Gist response exceeded 128 KB limit.', 502);
      }
      chunks.push(buf);
    }
  } finally {
    reader.releaseLock?.();
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

async function verifyGithubGistProof({gist_id, github_login, pubkey, signature}, {
  fetchImpl = globalThis.fetch,
  githubToken = null,
  timeoutMs = GITHUB_GIST_TIMEOUT_MS,
} = {}) {
  if (typeof fetchImpl !== 'function') {
    fail('github_unavailable', 'GitHub Gist verifier fetch is unavailable.', 503);
  }
  const ghTok = typeof githubToken === 'string' && githubToken.trim() ? githubToken.trim() : '';
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': GITHUB_BIND_PROTOCOL,
    'X-GitHub-Api-Version': '2022-11-28',
    ...(ghTok ? {Authorization: `Bearer ${ghTok}`} : {}),
  };
  const gistUrl = `https://api.github.com/gists/${gist_id}`;
  let res;
  try {
    res = await fetchImpl(gistUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
      headers,
    });
  } catch {
    fail('github_fetch_failed', 'Could not reach GitHub Gist API.', 502);
  }
  if (!res || typeof res !== 'object' || !Number.isInteger(res.status)) {
    fail('github_fetch_failed', 'Invalid upstream response from GitHub Gist API.', 502);
  }
  const remaining = typeof res.headers?.get === 'function' ? res.headers.get('x-ratelimit-remaining') : null;
  if (res.status === 404) {
    fail('gist_not_found', `GitHub Gist ${gist_id} was not found.`, 404);
  }
  if (res.status === 429 || (res.status === 403 && remaining === '0')) {
    fail('github_rate_limited', 'GitHub Gist API rate limit reached; retry shortly.', 502);
  }
  if (!res.ok) {
    fail('github_fetch_failed', `GitHub Gist API answered HTTP ${res.status}.`, 502);
  }
  const rawText = await readBoundedText(res, GITHUB_GIST_MAX_BYTES);
  let gist;
  try {
    gist = JSON.parse(rawText);
  } catch {
    fail('github_fetch_failed', 'GitHub Gist API returned unreadable JSON.', 502);
  }
  if (!plain(gist)) {
    fail('github_fetch_failed', 'GitHub Gist API returned an unexpected payload.', 502);
  }
  const ownerLogin = typeof gist.owner?.login === 'string' ? gist.owner.login.trim().toLowerCase() : '';
  if (!ownerLogin || ownerLogin !== github_login) {
    fail('gist_owner_mismatch', `Gist ${gist_id} is not owned by @${github_login}.`, 403);
  }
  const files = plain(gist.files) ? Object.values(gist.files) : [];
  const hasProof = files.some(file => {
    if (!plain(file) || typeof file.content !== 'string') return false;
    const low = file.content.toLowerCase();
    return low.includes(pubkey) && low.includes(signature);
  });
  if (!hasProof) {
    fail('gist_proof_missing', `Gist ${gist_id} does not contain a file with both pubkey and signature.`, 400);
  }
}

async function resolveStandingMetrics(githubLogin, {
  pilot = null,
  standingRecord = null,
  standingReader = null,
  standingStore = null,
  standingFetch = null,
  fetchImpl = null,
  allowStandingSearch = true,
  clientIpKey = 'local',
  nowMs = Date.now(),
} = {}) {
  const candidates = [];
  if (standingRecord && typeof standingRecord === 'object') {
    candidates.push(extractStandingMetrics(standingRecord));
  } else {
    let ghRec = null;
    if (standingReader && typeof standingReader.read === 'function') {
      try {
        ghRec = await standingReader.read(githubLogin, {clientKey: clientIpKey, now: nowMs});
      } catch {
        ghRec = null;
      }
    } else if (allowStandingSearch && typeof (standingFetch ?? fetchImpl) === 'function') {
      try {
        ghRec = await fetchPublicGitHubStanding(githubLogin, {
          fetchImpl: standingFetch ?? fetchImpl,
          clientKey: clientIpKey,
          now: nowMs,
        });
      } catch {
        ghRec = null;
      }
    }
    if (ghRec) candidates.push(extractStandingMetrics(ghRec));
  }

  let store = isStandingStore(standingStore) ? standingStore : null;
  if (!store && pilot && plain(pilot.s) && typeof pilot.save === 'function') {
    try { store = standingStoreForPilot(pilot); } catch { store = null; }
  }
  if (store) {
    try {
      const s = buildContributorStanding(store, githubLogin, {now: nowMs});
      if (s?.stats?.merged_prs > 0) candidates.push(extractStandingMetrics(s));
    } catch { /* ignore store lookup failure */ }
  }

  if (!candidates.length) {
    return {external_merged: 0, merge_rate: 0, distinct_external_orgs: 0};
  }
  candidates.sort((a, b) => {
    const capDiff = computeColdStartCreditTier(b).portable_cover_cap_units
      - computeColdStartCreditTier(a).portable_cover_cap_units;
    if (capDiff !== 0) return capDiff;
    return (b.external_merged - a.external_merged) || (b.distinct_external_orgs - a.distinct_external_orgs);
  });
  return candidates[0];
}

function normalizedStoredBinding(raw) {
  if (!plain(raw)) return null;
  if (typeof raw.github_login !== 'string' || !GITHUB_LOGIN_RE.test(raw.github_login)) return null;
  if (typeof raw.handle !== 'string' || !HANDLE_RE.test(raw.handle)) return null;
  if (typeof raw.pubkey !== 'string' || !PUBKEY_RE.test(raw.pubkey)) return null;
  if (typeof raw.gist_id !== 'string' || !GIST_ID_RE.test(raw.gist_id)) return null;
  if (typeof raw.bound_at !== 'string' || !Number.isFinite(parseIsoUtc(raw.bound_at))) return null;
  if (typeof raw.verified_at !== 'string' || !Number.isFinite(parseIsoUtc(raw.verified_at))) return null;
  const metrics = extractStandingMetrics(raw);
  const tier = Object.hasOwn(COLD_START_CREDIT_TIERS, raw.credit_tier)
    && Number.isSafeInteger(raw.portable_cover_cap_units)
    ? {credit_tier: raw.credit_tier, portable_cover_cap_units: raw.portable_cover_cap_units}
    : computeColdStartCreditTier(metrics);
  return {
    github_login: raw.github_login,
    handle: raw.handle,
    pubkey: raw.pubkey,
    gist_id: raw.gist_id,
    gist_url: `https://gist.github.com/${raw.github_login}/${raw.gist_id}`,
    bound_at: raw.bound_at,
    verified_at: raw.verified_at,
    external_merged: metrics.external_merged,
    merge_rate: metrics.merge_rate,
    distinct_external_orgs: metrics.distinct_external_orgs,
    credit_tier: tier.credit_tier,
    portable_cover_cap_units: tier.portable_cover_cap_units,
  };
}

export async function bindGithubIdentity(pilot, body, {
  fetchImpl = globalThis.fetch,
  githubToken = null,
  standingStore = null,
  standingReader = null,
  standingRecord = null,
  standingFetch = null,
  allowStandingSearch = true,
  clientIpKey = 'local',
  rateLimitPerMin = GITHUB_GIST_RATE_LIMIT_PER_MIN,
  timeoutMs = GITHUB_GIST_TIMEOUT_MS,
  now,
} = {}) {
  const nowMs = now !== undefined ? Number(now instanceof Date ? now.getTime() : now) : (pilot?.now?.() ?? Date.now());
  const parsed = typeof body === 'string' || body instanceof Uint8Array ? parseRawBindJson(body) : body;
  const verified = verifyGithubBindPayload(parsed, {now: nowMs});
  assertNoHandleHijack(pilot, verified.github_login, verified.handle, verified.pubkey);
  enforceGistRateLimit(clientIpKey, nowMs, rateLimitPerMin);

  await verifyGithubGistProof(verified, {fetchImpl, githubToken, timeoutMs});
  const metrics = await resolveStandingMetrics(verified.github_login, {
    pilot,
    standingRecord,
    standingReader,
    standingStore,
    standingFetch,
    fetchImpl,
    allowStandingSearch,
    clientIpKey,
    nowMs,
  });
  const tier = computeColdStartCreditTier(metrics);

  const persist = async () => {
    const liveMs = now !== undefined ? Number(now instanceof Date ? now.getTime() : now) : (pilot?.now?.() ?? Date.now());
    assertNoHandleHijack(pilot, verified.github_login, verified.handle, verified.pubkey);
    const verifiedAt = new Date(liveMs).toISOString();
    const binding = {
      github_login: verified.github_login,
      handle: verified.handle,
      pubkey: verified.pubkey,
      gist_id: verified.gist_id,
      gist_url: `https://gist.github.com/${verified.github_login}/${verified.gist_id}`,
      bound_at: verified.bound_at,
      verified_at: verifiedAt,
      external_merged: metrics.external_merged,
      merge_rate: metrics.merge_rate,
      distinct_external_orgs: metrics.distinct_external_orgs,
      credit_tier: tier.credit_tier,
      portable_cover_cap_units: tier.portable_cover_cap_units,
    };

    if (pilot && plain(pilot.s)) {
      const had = Object.hasOwn(pilot.s, 'github_bindings');
      const previous = pilot.s.github_bindings;
      if (previous !== undefined && !plain(previous)) {
        fail('bindings_unavailable', 'GitHub binding storage is unavailable.', 503);
      }
      const working = {...(previous ?? {})};
      if (!Object.hasOwn(working, verified.github_login)) {
        const keys = Object.keys(working);
        if (keys.length >= GITHUB_BINDINGS_MAX_RECORDS) {
          const oldestKey = keys
            .map(k => [k, Date.parse(working[k]?.verified_at ?? '') || 0])
            .sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]))[0]?.[0];
          if (oldestKey) delete working[oldestKey];
        }
      }
      working[verified.github_login] = binding;
      pilot.s.github_bindings = working;
      if (typeof pilot.save === 'function') {
        try {
          await pilot.save();
        } catch (err) {
          if (had) pilot.s.github_bindings = previous;
          else delete pilot.s.github_bindings;
          throw err;
        }
      }
    }

    return {
      ok: true,
      protocol: GITHUB_BIND_PROTOCOL,
      binding,
    };
  };

  return typeof pilot?.serial === 'function' ? pilot.serial(persist) : persist();
}

export function getGithubBinding(pilot, login) {
  if (typeof login !== 'string' || !login.trim()) return null;
  const key = login.trim().replace(/^@/, '').toLowerCase();
  if (!GITHUB_LOGIN_RE.test(key)) return null;
  const map = pilot?.s?.github_bindings;
  if (!plain(map) || !Object.hasOwn(map, key)) return null;
  return normalizedStoredBinding(map[key]);
}

export function listGithubBindings(pilot) {
  const map = pilot?.s?.github_bindings;
  if (!plain(map)) return [];
  return Object.values(map)
    .map(normalizedStoredBinding)
    .filter(Boolean)
    .sort((a, b) => (Date.parse(b.verified_at) - Date.parse(a.verified_at))
      || a.github_login.localeCompare(b.github_login));
}

export function parseBindingsQuery(query) {
  const invalid = () => fail('invalid_query', 'Optional query parameter: login=<github_login>.', 400);
  const out = {login: null};
  if (query === undefined || query === null || query === '') return out;
  let entries;
  if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalid();
    entries = [...new URLSearchParams(query)];
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > QUERY_MAX) invalid();
    entries = [...query];
  } else if (plain(query)) {
    if (!ownDataKeys(query)) invalid();
    entries = Object.entries(query);
  } else {
    invalid();
  }
  let seen = false;
  for (const [key, raw] of entries) {
    if (TRACKING_PARAM_RE.test(key)) continue;
    if (key !== 'login' || seen || typeof raw !== 'string') invalid();
    seen = true;
    const cleaned = raw.trim().replace(/^@/, '').toLowerCase();
    if (!cleaned) continue;
    if (!GITHUB_LOGIN_RE.test(cleaned)) {
      fail('invalid_github_login', 'login must be a valid GitHub username.', 400);
    }
    out.login = cleaned;
  }
  return out;
}

export function createGithubBindingsGetResponse(pilot, query) {
  const q = parseBindingsQuery(query);
  if (q.login !== null) {
    const found = getGithubBinding(pilot, q.login);
    if (!found) {
      return {
        status: 404,
        headers: {...GITHUB_BIND_HEADERS},
        body: toWireJson({
          error: 'binding_not_found',
          message: `No verified secp256k1 GitHub binding found for @${q.login}.`,
        }),
      };
    }
    return {
      status: 200,
      headers: {...GITHUB_BIND_HEADERS},
      body: toWireJson({
        protocol: GITHUB_BIND_PROTOCOL,
        ...found,
        binding: found,
      }),
    };
  }
  const bindings = listGithubBindings(pilot);
  return {
    status: 200,
    headers: {...GITHUB_BIND_HEADERS},
    body: toWireJson({
      protocol: GITHUB_BIND_PROTOCOL,
      count: bindings.length,
      bindings,
    }),
  };
}
