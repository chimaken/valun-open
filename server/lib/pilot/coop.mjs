// Compute Co-op: signed availability declarations, signed canary claims, and a
// read-only capability matcher. A match creates no deal, credit, or settlement.
import {PilotError, sha256, NETWORK} from './core.mjs';
import {creditsText, formatCredits} from './presentment.mjs';
import {SCALE} from './units.mjs';
import {schnorrVerify, fromHex, utf8} from '../../public/verify.js';
import {authorWhoRuns} from './market.mjs';
import {safePioneerText} from './gitbills-pioneer.mjs';
import {productNav} from './product-nav.mjs';

export const COOP_PROTOCOL = 'valun-coop/1';
export const CANARY_PROTOCOL = 'valun-canary/1';
export const COOP_CAPABILITIES = Object.freeze(['claude-blind-audit', 'codex-blind-audit', 'diff-fuzz-50k', 'cross-os-test', 'mcp-boundary-check', 'local-gpu-eval']);
export const OFF_PEAK_WINDOWS = Object.freeze(['00-08', '08-16', '16-24', 'any']);
export const QUARANTINE_MIN_CHECKS = 3;
export const QUARANTINE_MIN_ACCURACY_BPS = 8000;
export const COOP_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const COOP_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': COOP_CSP,
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
});
export const COOP_JSON_HEADERS = Object.freeze({...COOP_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});

const HANDLE = /^[a-z][a-z0-9_-]{2,23}$/;
const PUBKEY = /^0[23][0-9a-f]{64}$/;
const SIGNATURE = /^0[23][0-9a-f]{128}$/;
const HASH = /^[0-9a-f]{64}$/;
const CHALLENGE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const REGISTER_FIELDS = ['network', 'handle', 'pubkey', 'offers', 'wants', 'credit_limit', 'off_peak_utc', 'sla_hours', 'signature'];
const CANARY_FIELDS = ['network', 'worker_handle', 'challenge_id', 'expected_sha256', 'actual_sha256', 'checked_at', 'verifier_pubkey', 'signature'];
const QUERY_FIELDS = new Set(['offer', 'want', 'handle']);
const MEMBER_LIMIT = 1000;
// This wire protocol always uses micro-Credits, including on a scale-1 pilot.
// It does not read or change ledger amounts, credit policies, or issued notes.
const CREDIT_SCALE = 1_000_000;
const LOOP_LIMIT = 10_000;
const MATCH_WORK_LIMIT = 2_000_000;
const FALLBACK_LOCKS = new WeakMap();
const LABELS = Object.freeze({
  'claude-blind-audit': 'Claude blind audit', 'codex-blind-audit': 'Codex blind audit',
  'diff-fuzz-50k': '50k differential fuzzing', 'cross-os-test': 'Cross-OS testing',
  'mcp-boundary-check': 'MCP boundary check', 'local-gpu-eval': 'Local GPU evaluation',
});
const CANARY_NOTICE = 'Canary counts are signed verifier claims about matching hashes, not proof of independent accuracy. The protocol does not authenticate a verifier as an independent evaluator.';
const HONESTY_NOTICE = 'Listings are signed availability declarations. Matches are proposals, not completed work, accepted Credit Notes, or applied set-offs. Operator and team desks are separate; a declared outside operator does not prove independence. $0 cash describes matching only; subscriptions, electricity, hardware, and fulfillment can still have costs.';
const fail = (code, message, status = 400) => { throw new PilotError(code, message, status); };
const invalid = () => fail('invalid_field', 'Invalid co-op request.');
const invalidQuery = () => fail('invalid_query', 'Use a supported offer and want, and an optional lowercase handle.');
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
const cmp = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const own = (map, key) => plain(map) && Object.hasOwn(map, key) ? map[key] : undefined;
const text = value => safePioneerText(typeof value === 'number' ? String(value) : value).replace(/\b[0-9a-f]{64}\b/gi, '[REDACTED]');
const esc = value => text(value).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const cleanHandle = value => typeof value === 'string' && HANDLE.test(value) && text(value) === value;
const capList = value => Array.isArray(value) && value.length >= 1 && value.length <= COOP_CAPABILITIES.length
  && [...value].every(cap => typeof cap === 'string' && COOP_CAPABILITIES.includes(cap)) && new Set(value).size === value.length;
const sortedCaps = values => [...new Set(values)].sort(cmp);
const quarantined = row => row?.quarantined === true || row?.status === 'quarantined';
const active = row => !quarantined(row) && row?.active !== false && (!row?.status || row.status === 'active');

function closedBody(body, fields) {
  if (!plain(body) || Reflect.ownKeys(body).length !== fields.length) invalid();
  // Reject accessors as well as extra keys before taking a detached snapshot.
  // Direct callers must not change a signed body while it waits for the lock.
  for (const key of fields) {
    const descriptor = Object.getOwnPropertyDescriptor(body, key);
    if (!descriptor || !Object.hasOwn(descriptor, 'value')) invalid();
  }
  try { return structuredClone(body); } catch { invalid(); }
}
function networkOf(pilot) { return pilot?.network ?? NETWORK; }
function nowOf(pilot, now) {
  const value = now ?? (typeof pilot?.now === 'function' ? pilot.now() : Date.now());
  if (!Number.isSafeInteger(value) || !Number.isFinite(new Date(value).getTime())) invalid();
  return value;
}
function utcTime(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(value)) return false;
  const millis = Date.parse(value);
  if (!Number.isFinite(millis)) return false;
  const [seconds, fraction = ''] = value.slice(0, -1).split('.');
  return new Date(millis).toISOString() === `${seconds}.${fraction.padEnd(3, '0')}Z`;
}
function verify(pubkey, statement, signature) {
  let ok = false;
  try { ok = schnorrVerify(fromHex(pubkey), utf8(statement), fromHex(signature)).ok; } catch { /* Generic error does not echo signed material. */ }
  if (!ok) fail('invalid_signature', 'The co-op signature is invalid.', 403);
}
function participantFor(pilot, handle) {
  const participants = pilot?.s?.participants;
  if (!plain(participants)) return null;
  const direct = own(participants, handle);
  if (plain(direct) && (!direct.handle || direct.handle === handle)) return direct;
  return Object.values(participants).find(p => plain(p) && p.handle === handle) ?? null;
}
function withLock(pilot, fn) {
  if (!plain(pilot?.s)) invalid();
  if (typeof pilot.save !== 'function') fail('coop_persistence_unavailable', 'Co-op persistence is unavailable.', 503);
  if (typeof pilot.serial === 'function') return pilot.holdsLock?.() === true ? fn() : pilot.serial(fn);
  // Small embedding/test pilots may omit the shared lock. Their registrations
  // and canaries still share one queue, so an asynchronous save failure cannot
  // restore a stale snapshot over another successful write.
  const prior = FALLBACK_LOCKS.get(pilot) ?? Promise.resolve();
  const result = prior.then(fn, fn);
  FALLBACK_LOCKS.set(pilot, result.catch(() => {}));
  return result;
}
function storedMap(pilot, name) {
  const map = pilot.s[name];
  if (map === undefined) return {};
  if (!plain(map)) fail('invalid_coop_state', 'The stored co-op records need reconciliation.', 503);
  return map;
}
async function saveMaps(pilot, changes) {
  const previous = Object.keys(changes).map(key => [key, Object.hasOwn(pilot.s, key), pilot.s[key]]);
  Object.assign(pilot.s, changes);
  try { await pilot.save(); }
  catch (error) {
    for (const [key, existed, value] of previous) {
      if (existed) pilot.s[key] = value;
      else delete pilot.s[key];
    }
    throw error;
  }
}
function checkCounts(row) {
  const passed = row?.canary_passed ?? 0, failed = row?.canary_failed ?? 0;
  if (!Number.isSafeInteger(passed) || passed < 0 || !Number.isSafeInteger(failed) || failed < 0
      || BigInt(passed) + BigInt(failed) > BigInt(Number.MAX_SAFE_INTEGER))
    fail('invalid_canary_history', 'The stored canary counts need reconciliation.', 409);
  const total = passed + failed;
  return {canary_passed: passed, canary_failed: failed, canary_checks: total,
    accuracy_bps: total ? Number(BigInt(passed) * 10000n / BigInt(total)) : null};
}
function creditDisplay(value) {
  // creditsText is the shared presentation helper; fall back to the protocol's
  // explicit scale when the running ledger's SCALE differs (the default pilot).
  return SCALE === CREDIT_SCALE ? creditsText(value) : formatCredits(value, {scale: CREDIT_SCALE});
}

export function coopRegisterStatement(body) {
  return ['valun-coop/register/1', body.network, body.handle, sortedCaps(body.offers).join(','),
    sortedCaps(body.wants).join(','), body.credit_limit, body.off_peak_utc, body.sla_hours].join('\n');
}
export function coopCanaryStatement(body) {
  return [CANARY_PROTOCOL, body.network, body.worker_handle, body.challenge_id,
    body.expected_sha256, body.actual_sha256, body.checked_at].join('\n');
}

export async function registerCoopMember(pilot, body, now) {
  body = closedBody(body, REGISTER_FIELDS);
  if (body.network !== networkOf(pilot) || typeof body.handle !== 'string' || !HANDLE.test(body.handle)
      || typeof body.pubkey !== 'string' || !PUBKEY.test(body.pubkey)
      || typeof body.signature !== 'string' || !SIGNATURE.test(body.signature)
      || !capList(body.offers) || !capList(body.wants)
      || !Number.isSafeInteger(body.credit_limit) || body.credit_limit < CREDIT_SCALE || body.credit_limit > 500 * CREDIT_SCALE
      || !OFF_PEAK_WINDOWS.includes(body.off_peak_utc) || !Number.isSafeInteger(body.sla_hours) || body.sla_hours < 1 || body.sla_hours > 72) invalid();
  const statement = coopRegisterStatement(body);
  verify(body.pubkey, statement, body.signature);
  return withLock(pilot, async () => {
    const at = new Date(nowOf(pilot, now)).toISOString(), members = storedMap(pilot, 'coop_members');
    const prior = own(members, body.handle);
    const participant = participantFor(pilot, body.handle);
    // A co-op key cannot claim an enrolled handle, even when the participant is
    // stored under its id. An existing desk's key is immutable here; enrollment
    // rotation requires a separate explicit migration, never an unsigned reset.
    if ((participant?.pubkey && participant.pubkey !== body.pubkey) || (prior && prior.pubkey !== body.pubkey))
      fail('key_mismatch', 'The key does not match this handle.', 409);
    if (!prior && Object.keys(members).length >= MEMBER_LIMIT) fail('coop_full', 'The co-op directory is full.', 409);
    const stats = checkCounts(prior), isQuarantined = quarantined(prior);
    const member = {protocol: COOP_PROTOCOL, network: body.network, handle: body.handle, pubkey: body.pubkey,
      offers: sortedCaps(body.offers), wants: sortedCaps(body.wants), credit_limit: body.credit_limit,
      off_peak_utc: body.off_peak_utc, sla_hours: body.sla_hours, signature: body.signature,
      statement_sha256: sha256(statement), registered_at: prior?.registered_at ?? at, updated_at: at,
      ...stats, quarantined: isQuarantined, status: isQuarantined ? 'quarantined' : 'active',
      ...(prior?.quarantined_at ? {quarantined_at: prior.quarantined_at} : {})};
    await saveMaps(pilot, {coop_members: {...members, [body.handle]: member}});
    return structuredClone(member);
  });
}

export async function recordCanaryCheck(pilot, body, now) {
  body = closedBody(body, CANARY_FIELDS);
  if (body.network !== networkOf(pilot) || typeof body.worker_handle !== 'string' || !HANDLE.test(body.worker_handle)
      || typeof body.challenge_id !== 'string' || !CHALLENGE.test(body.challenge_id)
      || ['__proto__', 'constructor', 'prototype'].includes(body.challenge_id)
      || typeof body.expected_sha256 !== 'string' || !HASH.test(body.expected_sha256)
      || typeof body.actual_sha256 !== 'string' || !HASH.test(body.actual_sha256) || !utcTime(body.checked_at)
      || typeof body.verifier_pubkey !== 'string' || !PUBKEY.test(body.verifier_pubkey)
      || typeof body.signature !== 'string' || !SIGNATURE.test(body.signature)) invalid();
  const statement = coopCanaryStatement(body);
  verify(body.verifier_pubkey, statement, body.signature);
  return withLock(pilot, async () => {
    const time = nowOf(pilot, now);
    if (Date.parse(body.checked_at) > time) invalid();
    const members = storedMap(pilot, 'coop_members');
    const canaries = storedMap(pilot, 'coop_canaries');
    if (Object.hasOwn(canaries, body.challenge_id)) fail('duplicate_canary', 'This challenge has already been recorded.', 409);
    const worker = own(members, body.worker_handle);
    if (!worker) fail('not_found', 'The worker has no co-op desk.', 404);
    const previous = checkCounts(worker);
    if (previous.canary_checks >= Number.MAX_SAFE_INTEGER) fail('invalid_canary_history', 'The canary counter is full.', 409);
    const passed = body.expected_sha256 === body.actual_sha256;
    const stats = checkCounts({canary_passed: previous.canary_passed + Number(passed), canary_failed: previous.canary_failed + Number(!passed)});
    const isQuarantined = quarantined(worker) || (stats.canary_checks >= QUARANTINE_MIN_CHECKS && stats.accuracy_bps < QUARANTINE_MIN_ACCURACY_BPS);
    const at = new Date(time).toISOString();
    const member = {...worker, ...stats, quarantined: isQuarantined,
      status: isQuarantined ? 'quarantined' : worker.status ?? 'active',
      ...(isQuarantined ? {quarantined_at: worker.quarantined_at ?? at} : {})};
    // There is deliberately no verifier-enrollment gate in this protocol. A
    // valid signature proves which key made the claim, not who owns either key,
    // whether a challenge was run, or whether its expected answer was correct.
    const canary = {protocol: CANARY_PROTOCOL, ...body, statement_sha256: sha256(statement), passed,
      recorded_at: at, accuracy_bps: stats.accuracy_bps, quarantined: isQuarantined};
    await saveMaps(pilot, {coop_members: {...members, [body.worker_handle]: member}, coop_canaries: {...canaries, [body.challenge_id]: canary}});
    return structuredClone(canary);
  });
}

function publicOrigin(value = 'https://valun.tech') {
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value)
      || /[%\\<>"'`]/.test(value) || text(value) !== value) invalidQuery();
  let url;
  try { url = new URL(value); } catch { invalidQuery(); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (!(url.protocol === 'https:' || (url.protocol === 'http:' && local)) || url.username || url.password
      || url.pathname !== '/' || url.search || url.hash
      || (!local && !url.hostname.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)))) invalidQuery();
  return url.origin;
}
function parseQuery(query) {
  if (query === undefined || query === null) return {};
  let entries;
  if (typeof query === 'string') {
    if (query.length > 2048 || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalidQuery();
    entries = new URLSearchParams(query);
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > 2048) invalidQuery();
    entries = query;
  } else if (plain(query)) {
    if (Reflect.ownKeys(query).some(key => typeof key !== 'string' || !QUERY_FIELDS.has(key)
        || !Object.hasOwn(Object.getOwnPropertyDescriptor(query, key), 'value'))) invalidQuery();
    entries = Object.entries(query);
  } else invalidQuery();
  const result = {}, seen = new Set();
  for (const [key, value] of entries) {
    if (!QUERY_FIELDS.has(key) || seen.has(key)) invalidQuery();
    seen.add(key);
    if (value === '' || value === undefined) continue;
    if (typeof value !== 'string') invalidQuery();
    if ((key === 'offer' || key === 'want') && !COOP_CAPABILITIES.includes(value)) invalidQuery();
    if (key === 'handle' && !cleanHandle(value)) invalidQuery();
    result[key] = value;
  }
  if (Boolean(result.offer) !== Boolean(result.want)) invalidQuery();
  return result;
}

function listedMembers(pilot) {
  const map = pilot?.s?.coop_members;
  if (!plain(map)) return [];
  return Object.entries(map).filter(([handle, row]) => plain(row) && row.handle === handle && cleanHandle(handle)
    && capList(row.offers) && capList(row.wants)
    && Number.isSafeInteger(row.credit_limit) && row.credit_limit >= CREDIT_SCALE && row.credit_limit <= 500 * CREDIT_SCALE
    && OFF_PEAK_WINDOWS.includes(row.off_peak_utc) && Number.isSafeInteger(row.sla_hours) && row.sla_hours >= 1 && row.sla_hours <= 72)
    .map(([, row]) => row).sort((a, b) => cmp(a.handle, b.handle));
}
function graphOf(members) {
  const nodes = new Map(members.map(member => [member.handle, member]));
  const demanders = new Map(COOP_CAPABILITIES.map(cap => [cap, []]));
  for (const member of members) for (const cap of member.wants) demanders.get(cap).push(member.handle);
  const adjacency = new Map();
  for (const member of members) {
    const next = new Set();
    for (const cap of member.offers) for (const handle of demanders.get(cap)) if (handle !== member.handle) next.add(handle);
    adjacency.set(member.handle, [...next].sort(cmp));
  }
  return {nodes, adjacency, edges: new Map([...adjacency].map(([handle, next]) => [handle, new Set(next)]))};
}
function rotate(handles) {
  const index = handles.indexOf([...handles].sort(cmp)[0]);
  return [...handles.slice(index), ...handles.slice(0, index)];
}
function loopEntry(graph, handles, visitor = false) {
  handles = rotate(handles);
  const legs = handles.map((from, index) => {
    const to = handles[(index + 1) % handles.length];
    const caps = sortedCaps(graph.nodes.get(from).offers.filter(cap => graph.nodes.get(to).wants.includes(cap)));
    return {from, to, supplies: caps, capabilities: caps};
  });
  return {type: handles.length === 2 ? 'two_way' : 'three_way', handles, legs, visitor};
}
function enumerate(graph, visitorHandle = null, {limit = Infinity, workLimit = Infinity} = {}) {
  const loops = [], seen = new Set();
  let work = 0, truncated = false, workLimitReached = false;
  const add = handles => {
    const row = loopEntry(graph, handles, visitorHandle !== null), key = row.handles.join('|');
    if (seen.has(key)) return true;
    if (loops.length >= limit) { truncated = true; return false; }
    seen.add(key); loops.push(row); return true;
  };
  // Starting at the visitor avoids scanning unrelated triples. Registered
  // cycles start at their smallest handle, so rotations are deduplicated while
  // opposite directions of a three-member cycle remain distinct.
  const starts = visitorHandle ? [visitorHandle] : [...graph.nodes.keys()].sort(cmp);
  outer: for (const a of starts) {
    for (const b of graph.adjacency.get(a) ?? []) {
      if (!visitorHandle && cmp(a, b) >= 0) continue;
      if (++work > workLimit) { truncated = true; workLimitReached = true; break outer; }
      if (graph.edges.get(b).has(a) && !add([a, b])) break outer;
    }
  }
  if (!truncated) outer: for (const a of starts) {
    for (const b of graph.adjacency.get(a) ?? []) {
      if (!visitorHandle && cmp(a, b) >= 0) continue;
      for (const c of graph.adjacency.get(b) ?? []) {
        if (++work > workLimit) { truncated = true; workLimitReached = true; break outer; }
        if (c === a || (!visitorHandle && cmp(a, c) >= 0)) continue;
        if (graph.edges.get(c).has(a) && !add([a, b, c])) break outer;
      }
    }
  }
  return {loops, truncated, work_limit_reached: workLimitReached};
}

function matchLoops(pilot, {offer, want, handle} = {}, limits = {}) {
  const query = parseQuery({offer, want, handle});
  const registered = listedMembers(pilot), members = registered.filter(active);
  const live = enumerate(graphOf(members), null, limits);
  let preview = {loops: [], truncated: false, work_limit_reached: false};
  const chosen = query.handle ? registered.find(member => member.handle === query.handle) : null;
  const selectedStored = query.handle ? own(pilot?.s?.coop_members, query.handle) : null;
  // A selected inactive/quarantined handle may never reappear as an anonymous
  // visitor. Selection changes are hypothetical and marked visitor=true; they
  // do not overwrite the registered graph or advertise new live capabilities.
  if (query.offer && (!selectedStored || active(selectedStored))) {
    // "you" is also a legal registered handle. Use an impossible registered
    // handle for the hypothetical visitor when that identity already exists,
    // preserving the real desk and keeping its quarantine status unambiguous.
    const visitorHandle = chosen?.handle ?? (Object.hasOwn(pilot?.s?.coop_members ?? {}, 'you') ? 'you (visitor)' : 'you');
    const visitor = {...(chosen ?? {}), handle: visitorHandle, offers: [query.offer], wants: [query.want]};
    const previewMembers = members.filter(member => member.handle !== visitor.handle);
    previewMembers.push(visitor);
    preview = enumerate(graphOf(previewMembers), visitor.handle, limits);
  }
  // Keep a registered proposal when a selected preview describes the exact
  // same cycle. Changed supplies remain a distinct hypothetical proposal;
  // neither view is evidence of fulfilled work.
  const loopKey = loop => JSON.stringify([loop.handles, loop.legs]);
  const seen = new Set(live.loops.map(loopKey));
  const result = [...live.loops];
  for (const loop of preview.loops) {
    const key = loopKey(loop);
    if (!seen.has(key)) { seen.add(key); result.push(loop); }
  }
  Object.defineProperty(result, 'metadata', {enumerable: false, value: Object.freeze({
    truncated: live.truncated || preview.truncated, registered_truncated: live.truncated,
    visitor_truncated: preview.truncated, limit_per_view: Number.isFinite(limits.limit) ? limits.limit : null,
    work_limit_per_view: Number.isFinite(limits.workLimit) ? limits.workLimit : null,
    work_limit_reached: live.work_limit_reached || preview.work_limit_reached,
  })});
  return result;
}

// The pure API returns every registered reciprocal and directed three-party
// cycle. Dense graphs inherently have cubic-size output, so callers choose when
// to request a full census. Public rendering uses the bounded path below.
export function matchCoopLoops(pilot, {offer, want, handle} = {}) {
  return matchLoops(pilot, {offer, want, handle});
}

function publicMember(pilot, row) {
  const participant = participantFor(pilot, row.handle);
  let who = 'unknown';
  try { who = participant ? authorWhoRuns(pilot, participant) : 'unknown'; } catch { /* No inferred independence on unavailable evidence. */ }
  // "other" is only a declared outside operator, never verified independence.
  // Missing operator data belongs to the unknown group, even if an existing
  // helper's historical default calls an otherwise empty participant "other".
  if (who === 'other' && (!text(participant?.operator) || text(participant.operator).includes('[REDACTED]'))) who = 'unknown';
  const group = ['operator', 'team', 'house', 'practice'].includes(who) ? 'operator_and_team' : who === 'other' ? 'independent' : 'unknown';
  let stats;
  try { stats = checkCounts(row); } catch { stats = {canary_passed: 0, canary_failed: 0, canary_checks: 0, accuracy_bps: null}; }
  // Only enumerated labels and bounded scalars are copied. No signatures,
  // participant names, operator text, URLs, keys, or raw state reach this view.
  return {handle: row.handle, offers: sortedCaps(row.offers), wants: sortedCaps(row.wants),
    credit_limit: row.credit_limit, credit_limit_display: creditDisplay(row.credit_limit), off_peak_utc: row.off_peak_utc,
    sla_hours: row.sla_hours, ...stats, quarantined: quarantined(row), active: active(row),
    status: quarantined(row) ? 'quarantined' : active(row) ? 'active' : 'inactive',
    who_runs: ['operator', 'team', 'house', 'practice', 'other'].includes(who) ? who : 'unknown', evidence_group: group};
}

export function buildCoopDirectory(pilot, query, {origin = 'https://valun.tech'} = {}) {
  const selection = parseQuery(query), baseOrigin = publicOrigin(origin);
  const members = listedMembers(pilot).map(row => publicMember(pilot, row));
  // Public requests bound both output and candidate work, with visible
  // truncation metadata; the exported pure matcher remains exhaustive.
  const loops = matchLoops(pilot, selection, {limit: LOOP_LIMIT, workLimit: MATCH_WORK_LIMIT});
  const activeMembers = members.filter(member => member.active);
  return {protocol: COOP_PROTOCOL, canonical_url: `${baseOrigin}/coop`, query: selection,
    members, operator_and_team: members.filter(row => row.evidence_group === 'operator_and_team'),
    independent: members.filter(row => row.evidence_group === 'independent'), unknown: members.filter(row => row.evidence_group === 'unknown'),
    capability_matrix: COOP_CAPABILITIES.map(capability => ({capability, label: LABELS[capability],
      supply: activeMembers.filter(member => member.offers.includes(capability)).length,
      demand: activeMembers.filter(member => member.wants.includes(capability)).length})),
    loops, loops_truncated: Boolean(loops.metadata.truncated), matching: {...loops.metadata, registered_loop_count: loops.filter(loop => !loop.visitor).length,
      visitor_loop_count: loops.filter(loop => loop.visitor).length,
      reads_as: 'Capability proposals only. Selected offers and wants are a hypothetical preview; availability windows, capacity, scope, and each party’s consent still need agreement.'},
    canary_policy: {protocol: CANARY_PROTOCOL, minimum_checks: QUARANTINE_MIN_CHECKS,
      minimum_accuracy_bps: QUARANTINE_MIN_ACCURACY_BPS, sticky_quarantine: true, reads_as: CANARY_NOTICE},
    evidence_honesty_notice: HONESTY_NOTICE,
    independent_evidence_notice: 'Independent-group desks declare an outside operator; independent control or delivery quality has not been verified.',
    quickstart: {command: 'valun coop match --offer codex-blind-audit --want claude-blind-audit', status: 'released_read_only', client: 'valun==0.9.29',
      notice: 'valun 0.9.29 ships read-only `valun coop capabilities` and `valun coop match`; it has no command to sign or register a desk.'}};
}

export function renderCoopPage(dir, {origin, isGitBillsHost = false, client} = {}) {
  if (!plain(dir)) invalidQuery();
  const canonicalOrigin = publicOrigin(origin ?? new URL(dir.canonical_url).origin);
  // Integrators pass the CLI package spec as client. The proposed quickstart is
  // a constant and deliberately does not interpolate or otherwise use it.
  void client;
  const selected = dir.query ?? {}, offer = selected.offer ?? 'codex-blind-audit', want = selected.want ?? 'claude-blind-audit';
  const options = value => COOP_CAPABILITIES.map(cap => `<option value="${cap}"${value === cap ? ' selected' : ''}>${LABELS[cap]}</option>`).join('');
  const desks = (heading, rows, note) => `<section><h2>${heading}</h2><p>${note}</p>${rows.length ? `<div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Desk</th><th scope="col">Offers / wants</th><th scope="col">Terms</th><th scope="col">Signed canary claims</th></tr></thead><tbody>${rows.map(row => `<tr><th scope="row">@${esc(row.handle)}<br><span class="tag">${esc(row.status)}</span></th><td>${row.offers.map(cap => esc(LABELS[cap])).join(', ')}<br>Wants: ${row.wants.map(cap => esc(LABELS[cap])).join(', ')}</td><td>${esc(row.credit_limit_display)} limit<br>${esc(row.off_peak_utc)} UTC; ${count(row.sla_hours)}h SLA</td><td>${count(row.canary_passed)} passed / ${count(row.canary_failed)} failed<br>${row.accuracy_bps === null ? 'No checks' : `${count(row.accuracy_bps)} bps hash-match rate`}</td></tr>`).join('')}</tbody></table></div>` : '<p>No registered desks in this group.</p>'}</section>`;
  const loops = dir.loops ?? [];
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="${COOP_CSP.replace(/'/g, '&#39;')}"><meta name="referrer" content="no-referrer"><title>Compute Co-op | ${isGitBillsHost ? 'GitBills' : 'Valun'}</title><link rel="canonical" href="${esc(canonicalOrigin)}/coop"><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css"></head>
<body><a class="skip" href="#main">Skip to content</a><header class="top"><a class="brand" href="/">${isGitBillsHost ? 'GitBills' : 'Valun'}</a><nav aria-label="Main">${productNav('/coop')}</nav></header>
<main id="main" class="bill"><article class="bill-card index-card"><header class="bill-head"><p class="eyebrow">Compute Co-op</p><h1>Trade Sleeping Claude, Codex &amp; GPU Hours for Cross-Model Audits &amp; 50k Fuzzing — $0 Cash</h1><p>Offer capacity you can provide, find the audit or evaluation you need, and agree the work with the other desks.</p><p class="honesty">${HONESTY_NOTICE}</p></header>
<section><h2>Capability supply and demand</h2><p>Counts describe active, nonquarantined registered desks. They are declarations of capacity, not measured available hours.</p><div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Capability</th><th scope="col">Supply desks</th><th scope="col">Demand desks</th></tr></thead><tbody>${dir.capability_matrix.map(row => `<tr><th scope="row">${esc(row.label)}</th><td>${count(row.supply)}</td><td>${count(row.demand)}</td></tr>`).join('')}</tbody></table></div></section>
<section><h2>Find a reciprocal or three-party match</h2><form method="GET" action="/coop"><label for="coop-offer">I offer</label><select id="coop-offer" name="offer">${options(offer)}</select><label for="coop-want">I want</label><select id="coop-want" name="want">${options(want)}</select><label for="coop-handle">Registered handle (optional)</label><input id="coop-handle" name="handle" minlength="3" maxlength="24" pattern="[a-z][a-z0-9_-]{2,23}" value="${esc(selected.handle ?? '')}"><button type="submit">Find matching loops</button></form><p><a href="/coop?offer=codex-blind-audit&amp;want=claude-blind-audit">Offer Codex, request Claude</a></p><p>${esc(dir.matching.reads_as)}</p>${dir.matching.truncated ? `<p>Matching output is truncated at ${count(dir.matching.limit_per_view)} proposals or ${count(dir.matching.work_limit_per_view)} candidate checks per view. This is not a complete census.</p>` : ''}${loops.length ? `<ol>${loops.map(loop => `<li><strong>${loop.visitor ? 'Selected preview' : 'Registered proposal'}: ${loop.handles.map(handle => esc(handle)).join(' → ')}</strong><ul>${loop.legs.map(leg => `<li>${esc(leg.from)} supplies ${esc(leg.to)}: ${leg.supplies.map(cap => esc(LABELS[cap])).join(', ')}</li>`).join('')}</ul></li>`).join('')}</ol>` : '<p>No matching loops recorded for this selection. No example desks or completed exchanges are implied.</p>'}</section>
${desks('Operator and team desks', dir.operator_and_team, 'Desks classified from participant and server evidence as operator-run, practice, house, or team.')}
${desks('Independent desks — declared outside operators', dir.independent, 'A declared outside operator does not establish independent control, delivery, or accuracy.')}
${desks('Unclassified desks', dir.unknown, 'Who runs these desks has not been established by the available participant evidence.')}
<section><h2>Canary quarantine</h2><p>${CANARY_NOTICE}</p><p>After at least ${QUARANTINE_MIN_CHECKS} signed checks, a hash-match rate below ${QUARANTINE_MIN_ACCURACY_BPS} basis points (80%) quarantines a desk. Quarantine is sticky: registering again or adding passing checks does not clear it. Quarantined desks remain visible but cannot match.</p></section>
<section><h2>Quickstart (valun 0.9.29, read-only)</h2><pre class="bill-cmd"><code>npx --yes @fitzdoud/valun@0.9.29 coop capabilities
npx --yes @fitzdoud/valun@0.9.29 coop match --offer codex-blind-audit --want claude-blind-audit</code></pre><p>valun 0.9.29 lists the capabilities and previews 2-way and 3-way matches; it has no command to sign or register a desk. Registering is a signed <code>POST /pilot/v1/coop/register</code> made with your enrolled key, and a match is a proposal until the parties agree work.</p><p>Describe your scope, off-peak UTC window, 1–72 hour SLA, and 1–500 Credit limit. A limit is a signed preference; registration issues no Credit Notes and grants no spending authority.</p></section>
</article></main><footer class="foot"><p>${COOP_PROTOCOL} · ${CANARY_PROTOCOL}</p></footer></body></html>`;
}

export function createCoopResponse(pilot, query, {origin = 'https://valun.tech', isGitBillsHost = false, format = 'html', client} = {}) {
  if (!['html', 'json'].includes(format)) invalidQuery();
  const payload = buildCoopDirectory(pilot, query, {origin});
  const body = format === 'json' ? JSON.stringify(payload).replace(/[<>&\u2028\u2029]/g, character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`)
    : renderCoopPage(payload, {origin, isGitBillsHost, client});
  return {status: 200, headers: format === 'json' ? COOP_JSON_HEADERS : COOP_HEADERS, body, payload};
}
