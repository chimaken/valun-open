// Signed review-bond records, public passports and a fork-safe gate. No custody or route registration.
import {randomBytes} from 'node:crypto';
import {schnorrVerify, fromHex, utf8} from '../../public/verify.js';
import {PilotError, sha256, NETWORK} from './core.mjs';
import {creditsText, formatCredits} from './presentment.mjs';
import {SCALE} from './units.mjs';
import {authorWhoRuns} from './market.mjs';
import {safePioneerText} from './gitbills-pioneer.mjs';
import {productNav} from './product-nav.mjs';

export const BOND_PROTOCOL = 'valun-bond/1';
export const PASSPORT_PROTOCOL = 'valun-passport/1';
export const BOND_ID_RE = /^vbond_[0-9a-f]{16}$/;
export const AGENT_HARNESSES = Object.freeze(['human', 'claude-code', 'codex', 'hermes', 'cursor', 'devin', 'openhands', 'custom']);
export const FORFEIT_REASONS = Object.freeze(['scratch_artifact_committed', 'bot_solution_placeholder_committed', 'untested_spam_diff', 'duplicate_farm_pr', 'secret_leak_attempt']);
export const RELEASE_OUTCOMES = Object.freeze(['merged', 'good_faith_closed']);
export const BOND_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const BOND_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': BOND_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
});
export const BOND_JSON_HEADERS = Object.freeze({...BOND_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});
export const BADGE_SVG_HEADERS = Object.freeze({...BOND_HEADERS, 'Content-Type': 'image/svg+xml; charset=utf-8'});

const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
const HASH_RE = /^[0-9a-f]{64}$/;
const PUBKEY_RE = /^0[23][0-9a-f]{64}$/;
const SIGNATURE_RE = /^0[23][0-9a-f]{128}$/;
const MICRO_CREDITS = 1_000_000;
const MIN_BOND_TTL_MS = 3_600_000;
const MAX_RECORDS = 2000;
const CREATE_KEYS = ['protocol', 'network', 'repo', 'pr_number', 'diff_sha256', 'contributor_handle',
  'maintainer_handle', 'amount', 'backer_handle', 'agent_harness', 'expires_at', 'contributor_pubkey',
  'maintainer_pubkey', 'contributor_signature', 'backer_pubkey', 'backer_signature', 'cap_amount'];
const PUBLIC_KEYS = [...CREATE_KEYS, 'bond_id', 'bond_digest', 'state', 'created_at', 'who_runs',
  'outcome', 'released_at', 'reason_code', 'audit_sha256', 'forfeited_at', 'maintainer_signature'];
const EVIDENCE_NOTICE = 'Signed bond records and maintainer-reported outcomes only; no funds are held or moved here. Operator and team activity is separate from independent activity. Unregistered handles are unverified. Harness labels are self-declared; a vouch is signed cover intent, not funded or issued Portable Cover.';
const plain = value => value !== null && typeof value === 'object'
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
const rows = value => Object.values(value ?? {}).filter(plain);
const fail = (field = 'body') => { throw new PilotError('invalid_field', `Invalid ${field}.`, 400); };
const invalidQuery = () => { throw new PilotError('invalid_query', 'Use a valid repository, handle, and 0.1 to 1000 Credits.', 400); };
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g,
  c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
// Public prose is scrubbed before escaping; protocol hashes and signatures remain exact in JSON.
const safeText = value => safePioneerText(typeof value === 'number' ? String(count(value)) : value)
  .replace(/\b[0-9a-f]{64}\b/gi, '[REDACTED]');
const esc = value => escapeHtml(safeText(value));
const display = value => SCALE === MICRO_CREDITS ? creditsText(value) : formatCredits(value, {scale: MICRO_CREDITS});
const rate = (forfeited, resolved) => resolved > 0 ? Number(BigInt(forfeited) * 10000n / BigInt(resolved)) : 0;

function closed(body, keys) {
  if (!plain(body) || Reflect.ownKeys(body).some(key => typeof key !== 'string' || !keys.includes(key)
      || !Object.hasOwn(Object.getOwnPropertyDescriptor(body, key), 'value'))) fail();
}
function match(value, re, field) {
  if (typeof value !== 'string' || !re.test(value)) fail(field);
  return value;
}
function repoOf(value) {
  match(value, REPO_RE, 'repo');
  if (value.split('/').some(part => part === '.' || part === '..')) fail('repo');
  return value.toLowerCase();
}
function integer(value, min, max, field) {
  if (!Number.isSafeInteger(value) || value < min || value > max) fail(field);
  return value;
}
function timeOf(value = Date.now()) {
  const ms = value instanceof Date ? value.getTime() : typeof value === 'string' ? Date.parse(value) : value;
  if (!Number.isSafeInteger(ms) || !Number.isFinite(new Date(ms).getTime())) fail('now');
  return ms;
}
const nowOf = (pilot, now) => timeOf(now ?? (typeof pilot?.now === 'function' ? pilot.now() : Date.now()));
function networkOf(value, expected) {
  if (typeof expected !== 'string' || !expected || /[\r\n]/.test(expected) || (value ?? NETWORK) !== expected) fail('network');
  return expected;
}
function verify(pk, statement, sig) {
  let ok = false;
  if (typeof pk === 'string' && PUBKEY_RE.test(pk) && typeof sig === 'string' && SIGNATURE_RE.test(sig)) {
    try { ok = schnorrVerify(fromHex(pk), utf8(statement), fromHex(sig)).ok === true; } catch { /* malformed point */ }
  }
  if (!ok) throw new PilotError('bad_signature', 'Signature verification failed.', 401);
}

export function bondCreateStatement({network, repo, pr_number, diff_sha256, contributor_handle,
  maintainer_handle, amount, backer_handle, agent_harness, expires_at}) {
  return [BOND_PROTOCOL, network, repo.toLowerCase(), pr_number, diff_sha256, contributor_handle,
    maintainer_handle, amount, backer_handle || 'self', agent_harness || 'human', expires_at].join('\n');
}
export function bondVouchStatement({network, bond_digest, backer_handle, cap_amount, expires_at}) {
  return ['valun-bond/vouch/1', network, bond_digest, backer_handle, cap_amount, expires_at].join('\n');
}
export function bondReleaseStatement({network, bond_id, outcome}) {
  return ['valun-bond/release/1', network, bond_id, outcome].join('\n');
}
export function bondForfeitStatement({network, bond_id, reason_code, audit_sha256}) {
  return ['valun-bond/forfeit/1', network, bond_id, reason_code, audit_sha256].join('\n');
}

/** Offline verification defaults to NETWORK, never the network asserted by an untrusted body. */
export function verifyBondSignature(body, {network = NETWORK, now = Date.now()} = {}) {
  closed(body, CREATE_KEYS);
  if (body.protocol !== undefined && body.protocol !== BOND_PROTOCOL) fail('protocol');
  const normalized = {...body, protocol: BOND_PROTOCOL, network: networkOf(body.network, network),
    repo: repoOf(body.repo), backer_handle: body.backer_handle ?? 'self', agent_harness: body.agent_harness ?? 'human'};
  integer(body.pr_number, 1, 10_000_000, 'pr_number');
  match(body.diff_sha256, HASH_RE, 'diff_sha256');
  for (const role of ['contributor', 'maintainer']) {
    match(body[`${role}_handle`], HANDLE_RE, `${role}_handle`);
    match(body[`${role}_pubkey`], PUBKEY_RE, `${role}_pubkey`);
  }
  if (body.contributor_handle === body.maintainer_handle) fail('maintainer_handle');
  integer(body.amount, 100_000, 1_000_000_000, 'amount');
  if (!AGENT_HARNESSES.includes(normalized.agent_harness)) fail('agent_harness');
  const expires = typeof body.expires_at === 'string' ? Date.parse(body.expires_at) : NaN, ms = timeOf(now);
  if (!Number.isFinite(expires) || new Date(expires).toISOString() !== body.expires_at
      || expires <= ms || expires > ms + 30 * 86400_000) fail('expires_at');
  const statement = bondCreateStatement(normalized), bond_digest = sha256(statement);
  verify(body.contributor_pubkey, statement, body.contributor_signature);
  if (normalized.backer_handle !== 'self') {
    match(normalized.backer_handle, HANDLE_RE, 'backer_handle');
    if (normalized.backer_handle === body.contributor_handle || normalized.backer_handle === body.maintainer_handle) {
      fail('backer_handle');
    }
    match(body.backer_pubkey, PUBKEY_RE, 'backer_pubkey');
    if (body.backer_pubkey === body.contributor_pubkey || body.backer_pubkey === body.maintainer_pubkey) {
      fail('backer_pubkey');
    }
    integer(body.cap_amount, body.amount, 1_000_000_000_000, 'cap_amount');
    verify(body.backer_pubkey, bondVouchStatement({...normalized, bond_digest}), body.backer_signature);
  } else if (['backer_pubkey', 'backer_signature', 'cap_amount'].some(key => Object.hasOwn(body, key))) fail('backer_handle');
  return {...normalized, bond_digest};
}

function participant(pilot, handle) {
  return rows(pilot?.s?.participants).find(p => p.handle === handle);
}
function registeredKey(pilot, handle, pubkey) {
  const p = participant(pilot, handle);
  if (p?.pubkey && p.pubkey !== pubkey) throw new PilotError('bad_signature', 'Public key does not match the registered participant.', 401);
}
function classification(pilot, handle) {
  const p = participant(pilot, handle);
  if (!p) return 'unregistered';
  if (p.house_agent || p.operator_run || pilot?.houseIds?.has(p.id)
      || ['operator', 'team', 'house', 'practice'].includes(authorWhoRuns(pilot, p))) return 'operator_and_team';
  return 'independent';
}
function whoRuns(pilot, bond) {
  // Preserve operator provenance even if the participant is later removed or relabelled.
  const current = classification(pilot, bond.contributor_handle);
  return bond.who_runs === 'operator_and_team' ? 'operator_and_team' : current;
}
function records(pilot) {
  return rows(pilot?.s?.pr_bonds).filter(b => b.network === (pilot?.network ?? NETWORK));
}
function publicBond(pilot, bond) {
  const view = {};
  for (const key of PUBLIC_KEYS) if (Object.hasOwn(bond, key)) view[key] = bond[key];
  for (const key of ['repo', 'contributor_handle', 'maintainer_handle', 'backer_handle']) view[key] = safeText(view[key]);
  view.who_runs = whoRuns(pilot, bond);
  view.amount_display = display(count(bond.amount));
  view.identity_verified = ['contributor', 'maintainer', ...(bond.backer_handle === 'self' ? [] : ['backer'])]
    .every(role => Boolean(participant(pilot, bond[`${role}_handle`])?.pubkey)
      && participant(pilot, bond[`${role}_handle`]).pubkey === bond[`${role}_pubkey`]);
  return view;
}

// Pilot.save is synchronous today. Also roll back rejected asynchronous stores and
// prevent overlapping bond writes while one such save is pending.
const pending = new WeakSet();
function writable(pilot) {
  if (!plain(pilot?.s) || typeof pilot?.save !== 'function') fail('pilot');
  if (pending.has(pilot)) throw new PilotError('bond_busy', 'A bond save is pending.', 409);
}
function persist(pilot, next, result) {
  const existed = Object.hasOwn(pilot.s, 'pr_bonds'), previous = pilot.s.pr_bonds;
  const rollback = () => { if (existed) pilot.s.pr_bonds = previous; else delete pilot.s.pr_bonds; };
  pending.add(pilot);
  pilot.s.pr_bonds = next;
  try {
    const saved = pilot.save();
    if (saved && typeof saved.then === 'function') return Promise.resolve(saved)
      .then(() => result, err => { rollback(); throw err; }).finally(() => pending.delete(pilot));
    pending.delete(pilot);
    return result;
  } catch (err) { rollback(); pending.delete(pilot); throw err; }
}

export function createPrBond(pilot, body, now) {
  writable(pilot);
  const ms = nowOf(pilot, now), verified = verifyBondSignature(body, {network: pilot.network ?? NETWORK, now: ms});
  if (Date.parse(verified.expires_at) < ms + MIN_BOND_TTL_MS) fail('expires_at');
  for (const role of ['contributor', 'maintainer', ...(verified.backer_handle === 'self' ? [] : ['backer'])]) {
    registeredKey(pilot, verified[`${role}_handle`], verified[`${role}_pubkey`]);
  }
  const existing = rows(pilot.s.pr_bonds);
  if (existing.some(b => b.network === verified.network && b.state === 'active' && b.repo === verified.repo
      && b.pr_number === verified.pr_number && b.contributor_handle === verified.contributor_handle
      && b.diff_sha256 === verified.diff_sha256)) throw new PilotError('duplicate_bond', 'An active bond already covers this diff.', 409);
  if (Object.keys(pilot.s.pr_bonds ?? {}).length >= MAX_RECORDS) throw new PilotError('bond_limit', 'The bond record limit has been reached.', 409);
  let bond_id;
  do { bond_id = `vbond_${randomBytes(8).toString('hex')}`; } while (Object.hasOwn(pilot.s.pr_bonds ?? {}, bond_id));
  const bond = {...verified, bond_id, state: 'active', created_at: new Date(ms).toISOString(),
    who_runs: classification(pilot, verified.contributor_handle)};
  return persist(pilot, {...pilot.s.pr_bonds, [bond_id]: bond}, publicBond(pilot, bond));
}

function storedBond(pilot, bondId) {
  match(bondId, BOND_ID_RE, 'bond_id');
  const bond = pilot?.s?.pr_bonds?.[bondId];
  if (!bond || bond.network !== (pilot?.network ?? NETWORK)) throw new PilotError('bond_not_found', 'Bond not found.', 404);
  return bond;
}
export function getPrBond(pilot, bondId) { return publicBond(pilot, storedBond(pilot, bondId)); }

function parseQuery(query, keys) {
  if (query === null || query === undefined) return {};
  let entries;
  if (typeof query === 'string' || query instanceof URLSearchParams) {
    if (String(query).length > 2048 || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(String(query))) invalidQuery();
    entries = new URLSearchParams(query);
  } else {
    try { closed(query, keys); } catch { invalidQuery(); }
    entries = Object.entries(query).filter(([, value]) => value !== undefined);
  }
  const result = {}, seen = new Set();
  for (const [key, value] of entries) {
    if (!keys.includes(key) || seen.has(key) || !['string', 'number'].includes(typeof value)) invalidQuery();
    seen.add(key); result[key] = value;
  }
  return result;
}
export function listPrBonds(pilot, query = null) {
  const q = parseQuery(query, ['repo', 'pr_number', 'contributor_handle', 'maintainer_handle', 'backer_handle', 'agent_harness', 'state']);
  try {
    if (q.repo !== undefined) q.repo = repoOf(q.repo);
    for (const key of ['contributor_handle', 'maintainer_handle', 'backer_handle']) {
      if (q[key] !== undefined && !(key === 'backer_handle' && q[key] === 'self')) match(q[key], HANDLE_RE, key);
    }
    if (q.pr_number !== undefined) {
      if (!/^[1-9][0-9]{0,7}$/.test(String(q.pr_number))) invalidQuery();
      q.pr_number = integer(Number(q.pr_number), 1, 10_000_000, 'pr_number');
    }
    if (q.agent_harness !== undefined && !AGENT_HARNESSES.includes(q.agent_harness)) invalidQuery();
    if (q.state !== undefined && !['active', 'released', 'forfeited', 'all'].includes(q.state)) invalidQuery();
  } catch { invalidQuery(); }
  const bonds = records(pilot).filter(b => Object.entries(q).every(([key, value]) => key === 'state' && value === 'all' || b[key] === value))
    .sort((a, b) => b.created_at.localeCompare(a.created_at) || a.bond_id.localeCompare(b.bond_id)).map(b => publicBond(pilot, b));
  return {protocol: BOND_PROTOCOL, total: bonds.length, bonds};
}

function resolveBond(pilot, bondId, body, now, forfeit) {
  writable(pilot);
  closed(body, forfeit ? ['network', 'reason_code', 'audit_sha256', 'maintainer_signature'] : ['network', 'outcome', 'maintainer_signature']);
  const bond = storedBond(pilot, bondId), ms = nowOf(pilot, now);
  networkOf(body.network ?? bond.network, pilot.network ?? NETWORK);
  if (bond.state !== 'active') throw new PilotError('bond_not_active', 'Bond is no longer active.', 409);
  if (Date.parse(bond.expires_at) <= ms) throw new PilotError('bond_expired', 'Bond has expired.', 409);
  registeredKey(pilot, bond.maintainer_handle, bond.maintainer_pubkey);
  const terms = {network: bond.network, bond_id: bondId};
  let patch;
  if (forfeit) {
    if (!FORFEIT_REASONS.includes(body.reason_code)) fail('reason_code');
    match(body.audit_sha256, HASH_RE, 'audit_sha256');
    Object.assign(terms, {reason_code: body.reason_code, audit_sha256: body.audit_sha256});
    patch = {state: 'forfeited', reason_code: body.reason_code, audit_sha256: body.audit_sha256, forfeited_at: new Date(ms).toISOString()};
  } else {
    if (!RELEASE_OUTCOMES.includes(body.outcome)) fail('outcome');
    terms.outcome = body.outcome;
    patch = {state: 'released', outcome: body.outcome, released_at: new Date(ms).toISOString()};
  }
  verify(bond.maintainer_pubkey, forfeit ? bondForfeitStatement(terms) : bondReleaseStatement(terms), body.maintainer_signature);
  const next = {...bond, ...patch, maintainer_signature: body.maintainer_signature};
  return persist(pilot, {...pilot.s.pr_bonds, [bondId]: next}, publicBond(pilot, next));
}
export function releasePrBond(pilot, bondId, body, now) { return resolveBond(pilot, bondId, body, now, false); }
export function forfeitPrBond(pilot, bondId, body, now) { return resolveBond(pilot, bondId, body, now, true); }

function publicOrigin(value = 'https://valun.tech') {
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value)
      || /[%\\<>"'`]/.test(value) || safeText(value) !== value) invalidQuery();
  let url;
  try { url = new URL(value); } catch { invalidQuery(); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (!(url.protocol === 'https:' || local && url.protocol === 'http:') || url.username || url.password
      || url.pathname !== '/' || url.search || url.hash
      || !local && !url.hostname.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part))) invalidQuery();
  return url.origin;
}
function statistics(bonds) {
  const released_bonds = bonds.filter(b => b.state === 'released').length;
  const forfeited_bonds = bonds.filter(b => b.state === 'forfeited').length;
  return {total_bonds: bonds.length, active_bonds: bonds.filter(b => b.state === 'active').length,
    released_bonds, forfeited_bonds, forfeit_rate_bps: rate(forfeited_bonds, released_bonds + forfeited_bonds)};
}
export function buildContributorPassport(pilot, handle, {origin = 'https://valun.tech'} = {}) {
  match(handle, HANDLE_RE, 'handle');
  const baseOrigin = publicOrigin(origin), bonds = records(pilot).filter(b => b.contributor_handle === handle);
  const stats = statistics(bonds);
  // Repeated releases of revisions of one PR are one clean PR. Good-faith closures are releases, not merges.
  const clean_prs = new Set(bonds.filter(b => b.state === 'released' && b.outcome === 'merged')
    .map(b => `${b.repo.toLowerCase()}#${b.pr_number}`)).size;
  const total = state => bonds.filter(b => b.state === state).reduce((sum, b) => sum + BigInt(count(b.amount)), 0n);
  return {protocol: PASSPORT_PROTOCOL, handle: safeText(handle), clean_prs,
    released_bonds: stats.released_bonds, forfeited_bonds: stats.forfeited_bonds, active_bonds: stats.active_bonds,
    forfeit_rate_bps: stats.forfeit_rate_bps, zero_bond_eligible: clean_prs >= 1 && stats.forfeited_bonds === 0,
    total_released_display: display(total('released')), total_forfeited_display: display(total('forfeited')),
    badge_svg_url: `${baseOrigin}/badge/passport/${encodeURIComponent(safeText(handle))}.svg`};
}
export function buildActuarialIndex(pilot, {origin = 'https://valun.tech'} = {}) {
  publicOrigin(origin);
  const bonds = records(pilot), stats = statistics(bonds);
  const group = (key, values) => values.map(value => {
    const subset = bonds.filter(b => b[key] === value), s = statistics(subset);
    return {[key]: safeText(value), ...s,
      operator_and_team_bonds: subset.filter(b => whoRuns(pilot, b) === 'operator_and_team').length,
      independent_bonds: subset.filter(b => whoRuns(pilot, b) === 'independent').length,
      unregistered_bonds: subset.filter(b => whoRuns(pilot, b) === 'unregistered').length};
  });
  const {forfeit_rate_bps, ...summary} = stats;
  return {protocol: BOND_PROTOCOL, summary: {...summary,
    operator_and_team_bonds: bonds.filter(b => whoRuns(pilot, b) === 'operator_and_team').length,
    independent_bonds: bonds.filter(b => whoRuns(pilot, b) === 'independent').length,
    unregistered_bonds: bonds.filter(b => whoRuns(pilot, b) === 'unregistered').length,
    global_forfeit_rate_bps: forfeit_rate_bps},
  by_harness: group('agent_harness', AGENT_HARNESSES),
  by_backer: group('backer_handle', [...new Set(bonds.map(b => b.backer_handle))].sort()),
  recent_bonds: listPrBonds(pilot).bonds.slice(0, 25), evidence_honesty_notice: EVIDENCE_NOTICE};
}

function creditAmount(value) {
  if (!['string', 'number'].includes(typeof value) || !/^(?:0|[1-9][0-9]{0,3})(?:\.[0-9]{1,6})?$/.test(String(value))) invalidQuery();
  const [whole, fraction = ''] = String(value).split('.');
  const amount = BigInt(whole) * BigInt(MICRO_CREDITS) + BigInt(fraction.padEnd(6, '0'));
  if (amount < 100_000n || amount > 1_000_000_000n) invalidQuery();
  return Number(amount);
}
function workflowOptions({repo = 'example-org/example-repo', maintainer = 'valun-auditor', bondCredits = '1', clientVersion = '0.8.34'} = {}) {
  try {
    repo = repoOf(repo); match(maintainer, HANDLE_RE, 'maintainer');
    if (safeText(repo) !== repo || safeText(maintainer) !== maintainer || !/^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/.test(clientVersion)) invalidQuery();
    return {repo, maintainer, amount: creditAmount(bondCredits), clientVersion};
  } catch { invalidQuery(); }
}

/** Integration contract: GET /bond?format=json&repo=...&handle=... uses createBondResponse.
 * The gate runs only built-in Node code and reads metadata/diff bytes; it never executes a PR file.
 * Registered Valun keys bind ledger handles, not GitHub accounts. Require a maintainer-owned
 * repository variable mapping GitHub logins to Valun handles before trusting a passport or bond.
 */
export function renderBondWorkflowYaml(options = {}) {
  const {repo, maintainer, amount, clientVersion} = workflowOptions(options);
  const script = [
    "import {readFileSync, appendFileSync} from 'node:fs';",
    "import {createHash} from 'node:crypto';",
    "const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));",
    'const pr = event.pull_request;',
    `const repo = '${repo}', maintainer = '${maintainer}', minimum = ${amount};`,
    'if (!pr || process.env.GITHUB_REPOSITORY.toLowerCase() !== repo) throw new Error("Repository mismatch");',
    'let verdict = "Review Bond", accepted = false;',
    'if (["OWNER", "MEMBER", "COLLABORATOR"].includes(pr.author_association) && pr.user.type !== "Bot") {',
    '  verdict = "Known Contributor"; accepted = true;',
    '} else {',
    '  const identities = JSON.parse(process.env.VALUN_IDENTITIES || "{}");',
    '  const login = pr.user.login.toLowerCase();',
    '  const handle = Object.hasOwn(identities, login) ? identities[login] : null;',
    '  if (typeof handle === "string" && /^[a-z][a-z0-9_-]{2,23}$/.test(handle)) {',
    '    const url = new URL("https://valun.tech/bond");',
    '    url.search = new URLSearchParams({format: "json", repo, handle}).toString();',
    '    const response = await fetch(url, {redirect: "error", signal: AbortSignal.timeout(15000)});',
    '    if (!response.ok) throw new Error("Bond service unavailable");',
    '    const data = await response.json();',
    '    if (data.protocol !== "valun-bond/1" || !Array.isArray(data.bonds)) throw new Error("Invalid bond response");',
    '    const bonds = data.bonds.filter(b => b.repo === repo && b.contributor_handle === handle',
    '      && b.maintainer_handle === maintainer && b.identity_verified === true);',
    '    const passport = data.passport;',
    '    if (passport?.protocol === "valun-passport/1" && passport.handle === handle',
    '        && passport.zero_bond_eligible === true && passport.clean_prs >= 1 && passport.forfeited_bonds === 0',
    '        && bonds.some(b => b.state === "released" && b.outcome === "merged")) {',
    '      verdict = "Clean Passport"; accepted = true;',
    '    } else {',
    '      const diff = await fetch(`https://api.github.com/repos/${repo}/pulls/${pr.number}`, {',
    '        headers: {Accept: "application/vnd.github.diff", Authorization: `Bearer ${process.env.GH_TOKEN}`},',
    '        redirect: "error", signal: AbortSignal.timeout(15000)});',
    '      if (!diff.ok) throw new Error("PR diff unavailable");',
    '      const digest = createHash("sha256").update(new Uint8Array(await diff.arrayBuffer())).digest("hex");',
    '      accepted = bonds.some(b => b.state === "active" && b.pr_number === pr.number && b.diff_sha256 === digest',
    '        && Number.isSafeInteger(b.amount) && b.amount >= minimum && Date.parse(b.expires_at) > Date.now());',
    '      if (accepted) verdict = "Bond Recorded";',
    '    }',
    '  }',
    '}',
    `const message = accepted ? verdict + ": review gate passed." : "Review Bond: request a refundable ${formatCredits(amount, {scale: MICRO_CREDITS})} review bond or Portable Cover vouch at https://valun.tech/bond. A maintainer must link your GitHub login in VALUN_BOND_IDENTITIES.";`,
    'appendFileSync(process.env.GITHUB_STEP_SUMMARY, message + "\\n");',
    'if (!accepted) process.exitCode = 1;',
  ];
  return [
    'name: Valun Bond Gate',
    `# valun-bond/1; client reference ${clientVersion}; Node built-ins only.`,
    '# Save as .github/workflows/valun-bond-gate.yml.',
    '# Set repository variable VALUN_BOND_IDENTITIES to {"github-login":"valun-handle"}.',
    '# Maintainers verify that mapping; PR authors cannot supply it.',
    '# Signed records do not prove held funds. No checkout or PR code execution.',
    'on:', '  pull_request_target:', '    types: [opened, edited, synchronize, reopened]',
    'permissions:', '  contents: read', '  pull-requests: read',
    'concurrency:', '  group: valun-bond-${{ github.event.pull_request.number }}', '  cancel-in-progress: true',
    'jobs:', '  bond:', '    runs-on: ubuntu-24.04', '    timeout-minutes: 3', '    steps:',
    '      - name: Check review bond', '        env:', '          GH_TOKEN: ${{ github.token }}',
    '          VALUN_IDENTITIES: ${{ vars.VALUN_BOND_IDENTITIES }}',
    '        shell: bash', '        run: |', "          node --input-type=module <<'VALUN_BOND_GATE'",
    ...script.map(line => `          ${line}`), '          VALUN_BOND_GATE', '',
  ].join('\n');
}

function pageOptions(query, client) {
  const q = parseQuery(query, ['repo', 'maintainer', 'bond_credits', 'handle', 'format']);
  if (q.format !== undefined && !['html', 'json'].includes(q.format)) invalidQuery();
  if (q.handle !== undefined && (typeof q.handle !== 'string' || !HANDLE_RE.test(q.handle) || safeText(q.handle) !== q.handle)) invalidQuery();
  const version = /^valun==([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})$/.exec(client ?? 'valun==0.9.18');
  if (!version) invalidQuery();
  return {...workflowOptions({repo: q.repo, maintainer: q.maintainer, bondCredits: q.bond_credits, clientVersion: version[1]}), handle: q.handle, format: q.format};
}
function pagePayload(pilot, query, {origin, client}) {
  const options = pageOptions(query, client), baseOrigin = publicOrigin(origin);
  const bond_credits = formatCredits(options.amount, {scale: MICRO_CREDITS}).split(' ')[0];
  const workflow_yaml = renderBondWorkflowYaml({...options, bondCredits: bond_credits});
  const url = `${baseOrigin}/bond?${new URLSearchParams({format: 'json', repo: options.repo, maintainer: options.maintainer, bond_credits})}`;
  const initScript = `import {mkdirSync,writeFileSync} from "node:fs";const r=await fetch(${JSON.stringify(url)});if(!r.ok)throw new Error("Workflow unavailable");const p=await r.json();mkdirSync(".github/workflows",{recursive:true});writeFileSync(".github/workflows/valun-bond-gate.yml",p.workflow_yaml);`;
  return {...buildActuarialIndex(pilot, {origin: baseOrigin}), repo: options.repo, maintainer: options.maintainer,
    bond_credits, client_version: options.clientVersion, workflow_yaml,
    init_command: `node --input-type=module -e '${initScript}'`,
    inspect_command: `curl --fail --silent --show-error '${url}'`,
    ...listPrBonds(pilot, {repo: options.repo, contributor_handle: options.handle}),
    passport: options.handle ? buildContributorPassport(pilot, options.handle, {origin: baseOrigin}) : null};
}

export function renderBondPage(payload, {query, origin = 'https://valun.tech', isGitBillsHost = false, client = 'valun==0.9.18'} = {}) {
  const options = pageOptions(query ?? {repo: payload.repo, maintainer: payload.maintainer, bond_credits: payload.bond_credits}, client);
  const baseOrigin = publicOrigin(origin), s = payload.summary ?? {}, prefix = isGitBillsHost ? '' : '/gitbills';
  const credits = formatCredits(options.amount, {scale: MICRO_CREDITS}).split(' ')[0];
  const workflow = renderBondWorkflowYaml({...options, bondCredits: credits});
  const table = (title, items, key) => `<section><h2>${title}</h2><div class="table-wrap"><table class="plain"><thead><tr><th scope="col">${key === 'agent_harness' ? 'Harness' : 'Backer'}</th><th scope="col">Active</th><th scope="col">Released</th><th scope="col">Forfeited</th><th scope="col">Rate (bps)</th><th scope="col">Operator / team</th><th scope="col">Independent</th><th scope="col">Unregistered</th></tr></thead><tbody>${items.map(row => `<tr><th scope="row">${esc(row[key])}</th>${['active_bonds', 'released_bonds', 'forfeited_bonds', 'forfeit_rate_bps', 'operator_and_team_bonds', 'independent_bonds', 'unregistered_bonds'].map(k => `<td>${count(row[k])}</td>`).join('')}</tr>`).join('')}</tbody></table></div>${items.length ? '' : '<p>No signed records yet.</p>'}</section>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${escapeHtml(BOND_CSP)}"><meta name="referrer" content="no-referrer">
<title>Bonded PRs | Valun</title><link rel="canonical" href="${escapeHtml(baseOrigin)}/bond"><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css"></head>
<body><a class="skip" href="#main">Skip to content</a><header class="top"><a class="brand" href="/">Valun</a><nav aria-label="Main">${productNav('/bond')}</nav></header>
<main id="main" class="wrap bill index"><article class="bill-card index-card"><header class="bill-head"><p class="eyebrow"><span class="stage stage-open">Refundable Review</span><span class="stage">Signed Evidence</span></p><h1>Good PRs earn trust.<br>Spam earns a cost.</h1><p>Known contributors and Clean PR Passport holders pass at zero bond. Unknown contributors and bots can request a refundable review bond or a Portable Cover vouch.</p></header>
<dl class="facts"><div><dt>Active bonds</dt><dd>${count(s.active_bonds)}</dd></div><div><dt>Released bonds</dt><dd>${count(s.released_bonds)}</dd></div><div><dt>Forfeit rate</dt><dd>${count(s.global_forfeit_rate_bps)} bps · ${count(s.released_bonds) + count(s.forfeited_bonds)} resolved records</dd></div><div><dt>Operator / team</dt><dd>${count(s.operator_and_team_bonds)}</dd></div><div><dt>Independent</dt><dd>${count(s.independent_bonds)}</dd></div><div><dt>Unregistered</dt><dd>${count(s.unregistered_bonds)}</dd></div></dl>
<section><h2>Install your review gate</h2><form class="topup-form" method="GET" action="/bond"><label for="repo">Repository</label><input id="repo" name="repo" maxlength="140" value="${esc(options.repo)}" required><label for="maintainer">Maintainer handle</label><input id="maintainer" name="maintainer" maxlength="24" value="${esc(options.maintainer)}" required><label for="bond-credits">Bond Credits</label><input id="bond-credits" name="bond_credits" type="number" min="0.1" max="1000" step="0.000001" value="${credits}" required><button type="submit">Customize Workflow</button></form>
<p>Set <code>VALUN_BOND_IDENTITIES</code> in repository variables to link verified GitHub logins to Valun handles. The gate reads PR metadata and diff bytes only.</p>
<p>New repo? The unified <a href="/gate">PR Gate</a> (<code>fitzss/valun-open@v0.9.18</code>, <code>mode: 'unified-gate'</code>) checks bonds, passports, peer vouches and AI slop in one fork-safe Action; this bond-only workflow remains for repos that want bonds alone.</p>
<h3>Install workflow</h3><pre class="bill-cmd"><code>${escapeHtml(payload.init_command ?? '')}</code></pre><h3>Inspect signed records</h3><pre class="bill-cmd"><code>${escapeHtml(payload.inspect_command ?? '')}</code></pre><h3>.github/workflows/valun-bond-gate.yml</h3><pre class="bill-cmd"><code>${escapeHtml(workflow)}</code></pre></section>
${table('Actuarial Agent Reliability · by harness', payload.by_harness ?? [], 'agent_harness')}${table('Actuarial Agent Reliability · by backer', payload.by_backer ?? [], 'backer_handle')}
<section><h2>Recent bond records</h2><ul class="index-list">${(payload.recent_bonds ?? []).map(b => `<li class="index-item"><div><p class="index-meta"><span class="stage">${({active: 'Bond Active', released: 'Bond Released', forfeited: 'Bond Forfeited'})[b.state] ?? 'State Unknown'}</span><span class="tag">${esc(b.who_runs)}</span></p><p>${esc(b.repo)} #${count(b.pr_number)} · @${esc(b.contributor_handle)}</p></div><p>${esc(b.amount_display)}</p></li>`).join('')}</ul>${payload.recent_bonds?.length ? '' : '<p>No bonds recorded yet.</p>'}</section>
<p class="honesty">${esc(EVIDENCE_NOTICE)}</p><nav aria-label="Next steps"><a href="${prefix}/claim">Claim your profile</a> · <a href="${prefix}/cover">Portable Cover</a></nav><p class="provenance">${BOND_PROTOCOL} · ${PASSPORT_PROTOCOL}</p></article></main></body></html>`;
}

export function createBondResponse(pilot, query, {origin = 'https://valun.tech', isGitBillsHost = false, format = 'html', client = 'valun==0.9.18'} = {}) {
  const options = pageOptions(query, client);
  const resolvedFormat = options.format ?? format;
  if (!['html', 'json'].includes(resolvedFormat)) invalidQuery();
  const json = pagePayload(pilot, query, {origin, client});
  const body = resolvedFormat === 'json' ? JSON.stringify(json).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
    : renderBondPage(json, {query, origin, isGitBillsHost, client});
  return {status: 200, body, json, headers: resolvedFormat === 'json' ? BOND_JSON_HEADERS : BOND_HEADERS};
}

function shield(label, value) {
  label = safeText(label); value = safeText(value);
  const left = Math.max(90, Math.min(600, label.length * 7 + 20)), right = Math.max(100, Math.min(600, value.length * 7 + 20));
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${left + right}" height="24" viewBox="0 0 ${left + right} 24" role="img" aria-label="${escapeHtml(`${label}: ${value}`)}"><title>${escapeHtml(`${label}: ${value}`)}</title><rect width="${left + right}" height="24" rx="4" fill="#11151e"/><path d="M${left} 0h${right}v24H${left}z" fill="#234838"/><g fill="#f2f5fa" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle"><text x="${left / 2}" y="16">${escapeHtml(label)}</text><text x="${left + right / 2}" y="16">${escapeHtml(value)}</text></g></svg>`;
}
export function renderBondRepoBadgeSvg(repo, stats = {}) {
  return shield(repo, `${count(stats.active_bonds)} active / ${count(stats.released_bonds)} released`);
}
export function renderPassportBadgeSvg(passport = {}) {
  return shield(`@${safeText(passport.handle)}`, `${count(passport.clean_prs)} clean / ${count(passport.forfeited_bonds)} forfeited`);
}
