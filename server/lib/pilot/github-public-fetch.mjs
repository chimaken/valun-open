// github-public-fetch/1 (W82): one fetch for GitHub's public REST reads. The readers behind gitbills.com's public pages
// (gate-eval.mjs, gitbills-triage.mjs, the PR receipt, and gitbills-standing.mjs's public GitHub record) read through it
// by default, so a public page no longer spends GitHub's anonymous 60 requests an hour three visitors at a time.
//   - Host and redirect lock: https://api.github.com only (no other host, port or user info), GET or HEAD with no request
//     body, redirect: 'error', and a timeout of its own (10 s) beside the caller's signal. A 200 is read into memory up to
//     512 KiB to be kept; a larger one passes on as a stream (the bytes read so far, then the rest), for the caller's
//     own bounds. An error answer is read up to 64 KiB.
//   - A bounded LRU of conditional reads (1,024 entries and 32 MiB of bodies in all), keyed by URL, Accept and API
//     version. A 200 is kept with its ETag (and without one too). Within its fresh window (45 s by default; a call may ask
//     another with init.freshTtlMs, as the standing searches ask 10 minutes) it is answered from memory: no request at all.
//     After it, for up to an hour, the request carries If-None-Match: GitHub's 304 (no rate-limit point on an
//     authenticated request) renews the entry and answers the kept 200. When GitHub answers 429, a rate-limit 403, 500,
//     502, 503 or 504, or does not answer, a kept 200 still within the hour is answered instead (stale-if-error). A 401,
//     a 404, a 410, a 422, a 451 or another 403 forgets the entry. Nothing marked no-store is kept, and no JSON body that
//     says "private": true or a private or internal visibility, however it is spaced (W82-RT). Identical reads in flight
//     at once share one request, which no caller's signal ever aborts: a caller that aborts leaves at once, and the read
//     goes on, under its own timeout, for the others. Every answer from memory carries x-gitbills-public-cache: hit,
//     revalidated or stale (a fresh read: miss).
//   - Server credentials for public reads only, and never a caller's: an Authorization or Cookie header a caller sends
//     is dropped, as is every header but Accept, User-Agent and X-GitHub-Api-Version (and a caller's own conditional
//     headers, which only turn the cache off for that read). The credential, in this order:
//       1. GITBILLS_PUBLIC_GITHUB_TOKEN (a ghp_, github_pat_ or ghs_ value), once GET /rate_limit (which costs no rate-limit
//          point) shows it is accepted and holds no repo scope: a classic token that can read private repositories is
//          never used, and neither is one GitHub refuses (401).
//       2. Else, with GITBILLS_GITHUB_APP_ID and GITBILLS_GITHUB_APP_PRIVATE_KEY: an installation found with GET
//          /app/installations (kept 10 minutes; with none, that is remembered 5 minutes and reads go out with no
//          credential, with no error) and a token minted for it with POST /app/installations/{id}/access_tokens asking
//          for {permissions: {metadata: 'read'}} only (kept 50 minutes, never past 10 minutes before it expires). Such
//          a token reads no contents and no pull request of any private repository (W73-01). A grant that names any
//          other permission is never used; a 422 (or any other refusal) means reads go out with no credential: this
//          module never asks for contents or pull_requests.
//       3. Else none: GitHub's anonymous limit.
//     A read GitHub answers 401 drops the credential and is sent once more without one. W82-RT: a read GitHub answers 403
//     for any reason but its limit is sent once more without one too (the credential is kept), so a private repository
//     the credential can see but not read answers as a visitor's read does (404, also when GitHub limits or fails that
//     second read), never as a refusal that tells it from a missing one. A reader holds W73-01 against such a credential
//     as against its own (publicFetchMayAuthenticate).
//     No token, header or GitHub answer text is ever put in an error.
//   - Only the process's own instance (defaultPublicGitHubFetch) reads the environment and holds a credential, and only
//     while globalThis.fetch is the fetch Node started with: where a test replaced it, a read goes straight through to
//     it, cleaned (the same lock and headers) but never cached and never with a credential. An instance made with a
//     fetchImpl of its own (createPublicGitHubFetch({fetchImpl})) caches, and holds a credential only when its auth option
//     names one.
import {createGitHubAppJwt} from './gitbills-github-app.mjs';

export const GITHUB_PUBLIC_FETCH_PROTOCOL = 'github-public-fetch/1';
export const GITHUB_API_ORIGIN = 'https://api.github.com';
// The one permission an installation token minted here asks for (W73-01): metadata read, which reads no contents and no
// pull request of any private repository.
export const GITHUB_APP_PUBLIC_PERMISSIONS = Object.freeze({metadata: 'read'});
// The header an answer from memory carries: hit (fresh), revalidated (GitHub's 304) or stale (stale-if-error).
export const PUBLIC_CACHE_HEADER = 'x-gitbills-public-cache';
export const PUBLIC_FETCH_DEFAULTS = Object.freeze({
  maxEntries: 1024,
  maxCacheBytes: 33_554_432,
  maxBodyBytes: 524_288,
  freshTtlMs: 45_000,
  staleTtlMs: 3_600_000,
  timeoutMs: 10_000,
  installationsTtlMs: 600_000,
  noInstallationMs: 300_000,
  installationGrantTtlMs: 3_000_000,
  retryMs: 60_000,
});

const REAL_FETCH = typeof globalThis.fetch === 'function' ? globalThis.fetch : null;
const API_VERSION = '2022-11-28';
const USER_AGENT = 'gitbills-public-reads';
const JSON_ACCEPT = 'application/vnd.github+json';
const MAX_URL_LENGTH = 2048;
const ERROR_BODY_MAX = 65_536;
const GRANT_MAX = 65_536;
const INSTALLATIONS_MAX = 1_048_576;
const GRANT_REFRESH_MS = 600_000;
const FRESH_MAX_MS = 86_400_000;
// The largest value each count or size option takes (a time takes up to 24 hours).
const LIMIT_MAX = Object.freeze({maxEntries: 1_000_000, maxCacheBytes: 1_073_741_824, maxBodyBytes: 1_073_741_824});
const PUBLIC_CREDENTIAL_RE = /^(?:(?:ghp|ghs)_[A-Za-z0-9]{20,251}|github_pat_[A-Za-z0-9_]{20,244})$/;
const GRANT_RE = /^[\x21-\x7e]{1,1024}$/;
const APP_ID_RE = /^[1-9][0-9]{0,18}$/;
const ETAG_RE = /^(?:W\/)?"[\x21\x23-\x7e]{0,200}"$/;
const HEADER_VALUE_RE = /^[\x20-\x7e]{0,1024}$/;
// The headers a read keeps (an answer from memory carries these) and the live ones a fresh answer also carries.
const KEPT_HEADERS = Object.freeze(['content-type', 'etag', 'last-modified', 'link']);
const LIVE_HEADERS = Object.freeze(['retry-after', 'x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset', 'x-ratelimit-resource',
  'x-ratelimit-used']);
const SENT_HEADERS = new Set(['accept', 'user-agent', 'x-github-api-version']);
const CALLER_CONDITIONAL = new Set(['if-none-match', 'if-modified-since', 'if-match', 'if-unmodified-since', 'if-range', 'range']);
const FORGET_STATUSES = new Set([401, 403, 404, 410, 422, 451]);
const SERVER_ERRORS = new Set([500, 502, 503, 504]);
const NULL_BODY_STATUSES = new Set([204, 205, 304]);
// W82-RT: a JSON body about something private, however it is spaced: GitHub's REST API writes `"private": true`, with a
// space, which a compact-only mark never matched, so such a body was kept.
const PRIVATE_MARKS = Object.freeze([/"private"\s*:\s*true\b/, /"visibility"\s*:\s*"(?:private|internal)"/]);

const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const whole = (v, lo, hi, name) => {
  if (!Number.isSafeInteger(v) || v < lo || v > hi) throw new TypeError(`${name} must be an integer from ${lo} to ${hi}`);
  return v;
};
const refused = message => new TypeError(`github-public-fetch: ${message}`);

// https://api.github.com/... as a string (no fragment), or null for anything else: another host, a port, user info, a
// Request object (its own headers could carry anything) or an overlong URL.
function apiUrlOf(resource) {
  const text = typeof resource === 'string' ? resource : resource instanceof URL ? resource.href : null;
  if (text === null || text.length > MAX_URL_LENGTH) return null;
  let u;
  try { u = new URL(text); } catch { return null; }
  if (u.origin !== GITHUB_API_ORIGIN || u.username || u.password) return null;
  u.hash = '';
  return u.href;
}

function headerPairs(h) {
  if (!h || typeof h !== 'object') return [];
  if (typeof h.forEach === 'function' && typeof h.get === 'function') {
    const out = [];
    h.forEach((value, name) => out.push([String(name), String(value)]));
    return out;
  }
  if (Array.isArray(h)) return h.filter(p => Array.isArray(p) && p.length === 2).map(([k, v]) => [String(k), String(v)]);
  return Object.keys(h).map(k => [k, Array.isArray(h[k]) ? h[k].join(', ') : String(h[k])]);
}

// What a read sends: Accept, User-Agent and X-GitHub-Api-Version as the caller set them (defaults otherwise), never an
// Authorization or Cookie header; a caller's own conditional headers go on only with the cache off for that read.
function sentHeaders(h) {
  const headers = {accept: JSON_ACCEPT, 'user-agent': USER_AGENT, 'x-github-api-version': API_VERSION};
  const conditional = {};
  for (const [k, v] of headerPairs(h)) {
    const name = k.toLowerCase();
    if (!HEADER_VALUE_RE.test(v)) continue;
    if (SENT_HEADERS.has(name) && v) headers[name] = v;
    else if (CALLER_CONDITIONAL.has(name)) conditional[name] = v;
  }
  return {headers, conditional: Object.keys(conditional).length ? conditional : null};
}

// A response's header, case-insensitively, from a Headers object or a plain one; null when absent or unusable.
function headerOf(res, name) {
  const h = res?.headers;
  if (!h || typeof h !== 'object') return null;
  let v;
  if (typeof h.get === 'function') v = h.get(name);
  else {
    const key = Object.keys(h).find(k => k.toLowerCase() === name);
    v = key === undefined ? null : h[key];
  }
  if (v === null || v === undefined) return null;
  const s = String(v);
  return HEADER_VALUE_RE.test(s) ? s : null;
}
const pickHeaders = (res, names) => {
  const out = {};
  for (const name of names) {
    const v = headerOf(res, name);
    if (v !== null) out[name] = v;
  }
  return out;
};
const pickFrom = (headers, names) => {
  const out = {};
  for (const name of names) if (headers[name] !== undefined) out[name] = headers[name];
  return out;
};

async function discard(res) {
  try { await res?.body?.cancel?.(); } catch { /* nothing to release */ }
}

// A response's body: {body: Buffer} when it all fits `limit` bytes, else {stream} (the bytes read so far, then the rest).
async function readUpTo(res, limit) {
  const source = res.body;
  if (source && typeof source.getReader === 'function') {
    const reader = source.getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
      const step = await reader.read();
      if (step.done) break;
      const value = step.value instanceof Uint8Array ? step.value : new Uint8Array(0);
      chunks.push(value);
      size += value.byteLength;
      if (size > limit) {
        let at = 0;
        const stream = new ReadableStream({
          async pull(controller) {
            if (at < chunks.length) { controller.enqueue(chunks[at++]); return; }
            try {
              const next = await reader.read();
              if (next.done) controller.close(); else controller.enqueue(next.value);
            } catch (error) { controller.error(error); }
          },
          async cancel(reason) {
            try { await reader.cancel(reason); } catch { /* already closed */ }
          },
        });
        return {stream};
      }
    }
    return {body: Buffer.concat(chunks.map(c => Buffer.from(c.buffer, c.byteOffset, c.byteLength)), size)};
  }
  // A response with no stream (a stand-in in a test): its bytes or text.
  let bytes = Buffer.alloc(0);
  if (typeof res.arrayBuffer === 'function') bytes = Buffer.from(await res.arrayBuffer());
  else if (typeof res.text === 'function') bytes = Buffer.from(String(await res.text()), 'utf8');
  return bytes.length > limit ? {stream: new Response(bytes).body} : {body: bytes};
}

function synthetic(status, headers, body) {
  const payload = NULL_BODY_STATUSES.has(status) || !body || !body.length ? null : Buffer.from(body);
  return new Response(payload, {status, headers});
}

// Rejects with the caller's abort reason as soon as its signal aborts; the shared read goes on for the others.
function raced(promise, signal) {
  if (!signal || typeof signal.addEventListener !== 'function') return promise;
  if (signal.aborted) return Promise.reject(signal.reason ?? refused('the read was aborted'));
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason ?? refused('the read was aborted'));
    signal.addEventListener('abort', onAbort, {once: true});
    promise.then(value => { signal.removeEventListener('abort', onAbort); resolve(value); },
      error => { signal.removeEventListener('abort', onAbort); reject(error); });
  });
}

// GitHub's limit (429, or a 403 that names its limit) or a server error: a kept 200 answers instead.
function transient(answer) {
  if (answer.status === 429 || SERVER_ERRORS.has(answer.status)) return true;
  if (answer.status !== 403) return false;
  if (answer.headers['x-ratelimit-remaining'] === '0' || answer.headers['retry-after'] !== undefined) return true;
  return Boolean(answer.body) && /rate limit/i.test(answer.body.toString('utf8'));
}

// Whether a 200 may be kept: not no-store, and no JSON body that says it is private or internal.
function keepable(answer) {
  if (!answer.body) return false;
  if (/no-store/i.test(answer.cacheControl ?? '')) return false;
  if (/json/i.test(answer.headers['content-type'] ?? '')) {
    const text = answer.body.toString('utf8');
    if (PRIVATE_MARKS.some(mark => mark.test(text))) return false;
  }
  return true;
}

// GitHub's answer for something that is not there, or not public, to a read with no credential.
const notFoundAnswer = () => new Response('{"message":"Not Found","status":"404"}', {status: 404,
  headers: {'content-type': 'application/json; charset=utf-8'}});

// A response again, with the body read from it (a 403 whose body was read to tell GitHub's limit from a refusal).
function replayed(res, body) {
  const headers = new Headers();
  for (const [name, value] of headerPairs(res.headers)) {
    try { headers.append(name, value); } catch { /* not a value a header can hold: left out */ }
  }
  return new Response(body && body.length ? body : null, {status: res.status, headers});
}

// ------------------------------------------------------------------------------------------------ credentials
function credentialSource(auth, env) {
  if (auth === 'none' || auth === null || auth === undefined) return () => ({});
  if (auth === 'env') {
    return () => {
      const source = env && typeof env === 'object' ? env : {};
      const value = name => (typeof source[name] === 'string' && source[name].trim() ? source[name].trim() : null);
      const pem = value('GITBILLS_GITHUB_APP_PRIVATE_KEY');
      return {token: value('GITBILLS_PUBLIC_GITHUB_TOKEN'), appId: value('GITBILLS_GITHUB_APP_ID'), privateKeyPem: pem ? pem.replace(/\\n/g, '\n') : null};
    };
  }
  if (plain(auth)) {
    const given = {token: typeof auth.token === 'string' ? auth.token.trim() : null,
      appId: auth.appId === undefined || auth.appId === null ? null : String(auth.appId).trim(),
      privateKeyPem: typeof auth.privateKeyPem === 'string' ? auth.privateKeyPem : null};
    return () => given;
  }
  throw new TypeError("auth must be 'env', 'none', {token} or {appId, privateKeyPem}");
}

function createCredentials({source, send, clock, limits}) {
  let conf = null;
  const token = {state: 'unchecked', retryAt: 0};
  const app = {grant: null, installation: null, noneUntil: 0, retryAt: 0};
  // One check of the public credential and one App grant at a time, however many reads wait on them.
  const pending = {check: null, grant: null};
  const once = (slot, work) => {
    pending[slot] ??= work().catch(() => {}).finally(() => { pending[slot] = null; });
    return pending[slot];
  };
  const configured = () => {
    if (conf) return conf;
    const raw = source();
    conf = {
      token: typeof raw.token === 'string' && PUBLIC_CREDENTIAL_RE.test(raw.token) ? raw.token : null,
      appId: typeof raw.appId === 'string' && APP_ID_RE.test(raw.appId) ? raw.appId : null,
      privateKeyPem: typeof raw.privateKeyPem === 'string' && raw.privateKeyPem.includes('PRIVATE KEY-----') ? raw.privateKeyPem : null,
    };
    return conf;
  };
  const useToken = () => configured().token !== null && token.state !== 'refused';
  const useApp = () => !useToken() && configured().appId !== null && configured().privateKeyPem !== null;

  // GET /rate_limit with the public credential: accepted (200) and no repo scope, else never used (a 401, a repo
  // scope); anything else is asked again a minute later, with no credential meanwhile.
  async function checkToken() {
    const now = clock();
    let res;
    try {
      res = await send(`${GITHUB_API_ORIGIN}/rate_limit`, 'GET', {accept: JSON_ACCEPT, 'user-agent': USER_AGENT, 'x-github-api-version': API_VERSION},
        `Bearer ${configured().token}`);
    } catch {
      token.retryAt = now + limits.retryMs;
      return;
    }
    await discard(res);
    if (res.status === 401) { token.state = 'refused'; return; }
    if (res.status !== 200) { token.retryAt = now + limits.retryMs; return; }
    const scopes = (headerOf(res, 'x-oauth-scopes') ?? '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
    token.state = scopes.includes('repo') ? 'refused' : 'ok';
  }

  const jwtHeaders = jwt => ({accept: JSON_ACCEPT, authorization: `Bearer ${jwt}`, 'user-agent': USER_AGENT, 'x-github-api-version': API_VERSION});

  async function installationId(jwt, now) {
    if (app.installation && now < app.installation.until) return app.installation.id;
    let res;
    try {
      res = await send(`${GITHUB_API_ORIGIN}/app/installations?per_page=100`, 'GET', jwtHeaders(jwt), null);
    } catch {
      app.retryAt = now + limits.retryMs;
      return null;
    }
    if (res.status !== 200) {
      await discard(res);
      app.retryAt = now + limits.retryMs;
      return null;
    }
    let list = null;
    try {
      const read = await readUpTo(res, INSTALLATIONS_MAX);
      list = read.body ? JSON.parse(read.body.toString('utf8')) : null;
      if (read.stream) await read.stream.cancel();
    } catch { list = null; }
    const found = Array.isArray(list)
      ? list.find(i => plain(i) && Number.isSafeInteger(i.id) && i.id > 0 && (i.suspended_at === null || i.suspended_at === undefined))
      : null;
    if (!found) {
      // No installation (or none active): remembered, and reads go out with no credential meanwhile.
      app.noneUntil = now + limits.noInstallationMs;
      app.retryAt = app.noneUntil;
      return null;
    }
    app.installation = {id: found.id, until: now + limits.installationsTtlMs};
    return found.id;
  }

  async function mintGrant() {
    const now = clock();
    if (now < app.noneUntil) return;
    let jwt;
    try {
      jwt = createGitHubAppJwt({appId: configured().appId, privateKeyPem: configured().privateKeyPem, nowSec: Math.floor(now / 1000)});
    } catch {
      app.retryAt = now + limits.noInstallationMs;
      return;
    }
    const id = await installationId(jwt, now);
    if (id === null) return;
    let res;
    try {
      res = await send(`${GITHUB_API_ORIGIN}/app/installations/${id}/access_tokens`, 'POST', {...jwtHeaders(jwt), 'content-type': 'application/json'}, null,
        JSON.stringify({permissions: {...GITHUB_APP_PUBLIC_PERMISSIONS}}));
    } catch {
      app.retryAt = now + limits.retryMs;
      return;
    }
    if (res.status !== 201) {
      await discard(res);
      // 422: the installation cannot grant metadata alone. Reads then go out with no credential: never a wider ask.
      if (res.status === 404 || res.status === 401) app.installation = null;
      app.retryAt = now + (res.status === 422 ? limits.noInstallationMs : limits.retryMs);
      return;
    }
    let grant = null;
    try {
      const read = await readUpTo(res, GRANT_MAX);
      grant = read.body ? JSON.parse(read.body.toString('utf8')) : null;
      if (read.stream) await read.stream.cancel();
    } catch { grant = null; }
    const expires = plain(grant) && typeof grant.expires_at === 'string' ? Date.parse(grant.expires_at) : NaN;
    const permissions = plain(grant) && plain(grant.permissions) ? grant.permissions : null;
    // A grant that names anything but metadata read is never used.
    const metadataOnly = permissions !== null && Object.keys(permissions).every(k => k === 'metadata') && permissions.metadata === 'read';
    const until = Math.min(now + limits.installationGrantTtlMs, expires - GRANT_REFRESH_MS);
    if (!plain(grant) || typeof grant.token !== 'string' || !GRANT_RE.test(grant.token) || !metadataOnly || !(until > now)) {
      app.retryAt = now + limits.noInstallationMs;
      return;
    }
    app.grant = {header: `Bearer ${grant.token}`, until};
  }

  return {
    // The Authorization value for a public read, or null (no credential). Never throws.
    async header() {
      try {
        if (useToken()) {
          if (token.state === 'ok') return `Bearer ${configured().token}`;
          if (clock() >= token.retryAt) await once('check', checkToken);
          if (token.state === 'ok') return `Bearer ${configured().token}`;
          if (token.state !== 'refused') return null;
        }
        if (!useApp()) return null;
        if (app.grant && clock() < app.grant.until) return app.grant.header;
        app.grant = null;
        if (clock() < app.retryAt) return null;
        await once('grant', mintGrant);
        return app.grant && clock() < app.grant.until ? app.grant.header : null;
      } catch {
        return null;
      }
    },
    // GitHub answered 401 to a read sent with `header`: drop it (the public credential is checked again a minute later).
    reject(header) {
      if (app.grant && app.grant.header === header) app.grant = null;
      if (configured().token !== null && header === `Bearer ${configured().token}` && token.state === 'ok') {
        token.state = 'unchecked';
        token.retryAt = clock() + limits.retryMs;
      }
    },
    kind() {
      if (useToken()) return 'token';
      return useApp() ? 'app' : 'none';
    },
  };
}

// ------------------------------------------------------------------------------------------------ the fetch
/**
 * A fetch for GitHub's public REST reads (see the header): fetch(url, init) with the lock, the conditional LRU, the
 * in-flight sharing and the server credential. Options: fetchImpl (the transport; left out, globalThis.fetch at call
 * time), auth ('env' reads GITBILLS_PUBLIC_GITHUB_TOKEN, GITBILLS_GITHUB_APP_ID and GITBILLS_GITHUB_APP_PRIVATE_KEY from
 * env; 'none'; {token}; {appId, privateKeyPem}; by default 'env' without a fetchImpl and 'none' with one), env
 * (process.env), clock (ms), and the bounds of PUBLIC_FETCH_DEFAULTS. init takes method (GET or HEAD), headers, signal,
 * and freshTtlMs (this read's fresh window, 1 s to 24 h). The returned function also has stats(), clear() and
 * credential() ('token', 'app' or 'none': which one reads would use).
 */
export function createPublicGitHubFetch(options = {}) {
  if (!plain(options)) throw new TypeError('options must be an object');
  const custom = options.fetchImpl ?? null;
  if (custom !== null && typeof custom !== 'function') throw new TypeError('fetchImpl must be a function');
  const limits = {...PUBLIC_FETCH_DEFAULTS};
  for (const name of Object.keys(PUBLIC_FETCH_DEFAULTS)) {
    if (options[name] !== undefined) limits[name] = whole(options[name], 1, LIMIT_MAX[name] ?? FRESH_MAX_MS, name);
  }
  if (limits.maxBodyBytes > limits.maxCacheBytes) throw new TypeError('maxBodyBytes must not exceed maxCacheBytes');
  const clock = typeof options.clock === 'function' ? options.clock : () => Date.now();
  const source = credentialSource(options.auth ?? (custom ? 'none' : 'env'), options.env ?? (typeof process === 'object' ? process.env : {}));
  const transport = () => custom ?? globalThis.fetch;
  // Caching and a credential only over this instance's own transport, or over the fetch Node started with.
  const managed = () => custom !== null || (REAL_FETCH !== null && globalThis.fetch === REAL_FETCH);

  const cache = new Map();        // key -> {status, headers, body, etag, validatedAt}, least recently used first
  const flights = new Map();      // key -> promise of a shared answer
  let cachedBytes = 0;
  const stats = {fresh_hits: 0, revalidated: 0, stale_served: 0, misses: 0, network_requests: 0, deduplicated: 0, passthrough: 0,
    credential_requests: 0, credential_refusals: 0};

  const send = async (url, method, headers, authorization, body = null, signal = null) => {
    const timeout = AbortSignal.timeout(limits.timeoutMs);
    const fetchNow = transport();
    if (typeof fetchNow !== 'function') throw refused('no fetch is available');
    const res = await fetchNow(url, {method, headers: authorization ? {...headers, authorization} : headers, redirect: 'error',
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout, ...(body === null ? {} : {body})});
    if (!res || typeof res !== 'object' || !Number.isInteger(res.status)) throw refused('GitHub did not answer');
    return res;
  };
  const credentials = createCredentials({source, clock, limits,
    send: (url, method, headers, authorization, body = null) => { stats.credential_requests++; return send(url, method, headers, authorization, body); }});

  // One read from GitHub with the server credential; a 401 drops it and the read goes once more with none. W82-RT: so
  // does a 403 that is not GitHub's limit (the credential is kept): an App grant can see a private repository of its
  // installation without reading it, and GitHub refuses it 403 ("Resource not accessible by integration") where a
  // visitor with no credential is told 404. Sent again with none, the read is answered as an anonymous one would be, so
  // the server's credential never tells a private repository from a missing one, and a public resource the grant may
  // not read is still read.
  async function network(url, method, headers, signal = null) {
    const authorization = managed() ? await credentials.header() : null;
    const once = async auth => {
      stats.network_requests++;
      try { return await send(url, method, headers, auth, null, signal); }
      catch (error) { if (signal?.aborted) throw signal.reason ?? error; throw refused('GitHub did not answer the read'); }
    };
    const res = await once(authorization);
    if (!authorization || (res.status !== 401 && res.status !== 403)) return res;
    if (res.status === 401) {
      await discard(res);
      credentials.reject(authorization);
      return once(null);
    }
    if (headerOf(res, 'x-ratelimit-remaining') === '0' || headerOf(res, 'retry-after') !== null) return res;
    let body = null;
    try {
      const read = await readUpTo(res, ERROR_BODY_MAX);
      if (read.stream) await read.stream.cancel(); else body = read.body;
    } catch { body = null; }
    if (body !== null && /rate limit/i.test(body.toString('utf8'))) return replayed(res, body);
    stats.credential_refusals++;
    // Sent again with none: should GitHub limit or fail that read (the server's anonymous limit spent), the answer is
    // the 404 a visitor is told for a private repository, never a "limited" that a missing repository (404 at once, to
    // the credential) would not give.
    let anonymous;
    try { anonymous = await once(null); }
    catch (error) { if (signal?.aborted) throw error; return notFoundAnswer(); }
    if (anonymous.status === 403 || anonymous.status === 429 || anonymous.status >= 500) {
      await discard(anonymous);
      return notFoundAnswer();
    }
    return anonymous;
  }

  const drop = key => {
    const had = cache.get(key);
    if (!had) return;
    cache.delete(key);
    cachedBytes -= had.body.length;
  };
  const keep = (key, entry) => {
    drop(key);
    cache.set(key, entry);
    cachedBytes += entry.body.length;
    while (cache.size > 0 && (cache.size > limits.maxEntries || cachedBytes > limits.maxCacheBytes)) drop(cache.keys().next().value);
  };
  const touch = (key, entry) => { cache.delete(key); cache.set(key, entry); };

  const fromMemory = (entry, how, live = {}) => ({take: () => synthetic(entry.status, {...entry.headers, ...live, [PUBLIC_CACHE_HEADER]: how}, entry.body)});
  const buffered = answer => ({take: () => synthetic(answer.status, answer.headers, answer.body)});
  const streamed = answer => {
    let taken = false;
    return {take: () => {
      if (taken) return null;
      taken = true;
      return new Response(NULL_BODY_STATUSES.has(answer.status) ? null : answer.stream, {status: answer.status, headers: answer.headers});
    }};
  };

  async function answerOf(res) {
    const headers = pickHeaders(res, [...KEPT_HEADERS, ...LIVE_HEADERS]);
    const cacheControl = headerOf(res, 'cache-control');
    if (NULL_BODY_STATUSES.has(res.status)) {
      await discard(res);
      return {status: res.status, headers, cacheControl, body: Buffer.alloc(0)};
    }
    const read = await readUpTo(res, res.status === 200 ? limits.maxBodyBytes : ERROR_BODY_MAX);
    return {status: res.status, headers, cacheControl, ...read};
  }

  // A read of `key` that GitHub has to answer: conditional when a kept 200 has an ETag, the kept 200 again on a 304 or
  // on GitHub's limit or failure, and the new 200 kept.
  async function load(key, url, headers) {
    const started = clock();
    const kept = cache.get(key);
    const usable = kept && started >= kept.validatedAt && started - kept.validatedAt < limits.staleTtlMs ? kept : null;
    if (kept && !usable) drop(key);
    let res;
    try {
      res = await network(url, 'GET', usable?.etag ? {...headers, 'if-none-match': usable.etag} : headers);
    } catch (error) {
      if (usable) { stats.stale_served++; return fromMemory(usable, 'stale'); }
      throw error;
    }
    if (res.status === 304 && usable) {
      await discard(res);
      usable.validatedAt = clock();
      const etag = headerOf(res, 'etag');
      if (etag !== null && ETAG_RE.test(etag)) { usable.etag = etag; usable.headers = {...usable.headers, etag}; }
      if (cache.get(key) === usable) touch(key, usable);
      stats.revalidated++;
      return fromMemory(usable, 'revalidated');
    }
    let answer;
    try { answer = await answerOf(res); }
    catch (error) {
      if (usable) { stats.stale_served++; return fromMemory(usable, 'stale'); }
      throw refused(error?.name === 'AbortError' || error?.name === 'TimeoutError' ? 'GitHub did not answer in time' : 'GitHub did not answer the read');
    }
    if (usable && !answer.stream && transient(answer)) { stats.stale_served++; return fromMemory(usable, 'stale'); }
    stats.misses++;
    if (answer.status !== 200) {
      if (FORGET_STATUSES.has(answer.status) && !transient(answer)) drop(key);
      return answer.stream ? streamed(answer) : buffered(answer);
    }
    if (answer.stream || !keepable(answer)) {
      drop(key);
      return answer.stream ? streamed(answer) : buffered(answer);
    }
    const etag = answer.headers.etag !== undefined && ETAG_RE.test(answer.headers.etag) ? answer.headers.etag : null;
    const kept200 = {status: 200, headers: pickFrom(answer.headers, KEPT_HEADERS), body: answer.body, etag, validatedAt: clock()};
    keep(key, kept200);
    return fromMemory(kept200, 'miss', pickFrom(answer.headers, LIVE_HEADERS));
  }

  // A read outside the cache (HEAD, a caller's own conditional headers, a stream another reader took, a test's fetch).
  async function direct(url, method, headers, signal) {
    stats.passthrough++;
    if (!managed()) {
      stats.network_requests++;
      const fetchNow = transport();
      if (typeof fetchNow !== 'function') throw refused('no fetch is available');
      return fetchNow(url, {method, headers, redirect: 'error',
        signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(limits.timeoutMs)]) : AbortSignal.timeout(limits.timeoutMs)});
    }
    return network(url, method, headers, signal);
  }

  async function publicFetch(resource, init = undefined) {
    const url = apiUrlOf(resource);
    if (url === null) throw refused('only https://api.github.com is read');
    const opts = plain(init) ? init : {};
    const method = opts.method === undefined ? 'GET' : String(opts.method).toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') throw refused('only GET and HEAD are sent');
    if (opts.body !== undefined && opts.body !== null) throw refused('no request body is sent');
    const signal = opts.signal && typeof opts.signal.addEventListener === 'function' ? opts.signal : null;
    if (signal?.aborted) throw signal.reason ?? refused('the read was aborted');
    const {headers, conditional} = sentHeaders(opts.headers);
    if (!managed() || method !== 'GET' || conditional) return direct(url, method, conditional ? {...headers, ...conditional} : headers, signal);
    const fresh = Number.isSafeInteger(opts.freshTtlMs) && opts.freshTtlMs >= 1000 && opts.freshTtlMs <= FRESH_MAX_MS ? opts.freshTtlMs : limits.freshTtlMs;
    const key = `${headers.accept}\n${headers['x-github-api-version']}\n${url}`;
    const now = clock();
    const hit = cache.get(key);
    if (hit && now >= hit.validatedAt && now - hit.validatedAt < fresh) {
      touch(key, hit);
      stats.fresh_hits++;
      return fromMemory(hit, 'hit').take();
    }
    let flight = flights.get(key);
    if (flight) stats.deduplicated++;
    else {
      flight = load(key, url, headers);
      flights.set(key, flight);
      const done = () => { if (flights.get(key) === flight) flights.delete(key); };
      flight.then(done, done);
    }
    const shared = await raced(flight, signal);
    return shared.take() ?? direct(url, method, headers, signal);
  }

  return Object.assign(publicFetch, {
    stats: () => Object.freeze({...stats, entries: cache.size, bytes: cachedBytes, in_flight: flights.size}),
    clear: () => { cache.clear(); cachedBytes = 0; },
    credential: () => (managed() ? credentials.kind() : 'none'),
  });
}

/**
 * The process's public GitHub reads: over globalThis.fetch as Node started it, with the credential the environment
 * names (GITBILLS_PUBLIC_GITHUB_TOKEN, else the GitHub App's metadata-only installation grant, else none). Where a test
 * replaced globalThis.fetch, a read goes straight to it: never cached, never with a credential.
 */
export const defaultPublicGitHubFetch = createPublicGitHubFetch();

/**
 * W82-RT: whether a read through fetchImpl may carry a server credential its caller never sees: an instance of this
 * module with one configured ('token' or 'app', checked or not). A reader then holds W73-01 as it does with a token of
 * its own: every pull request it reads must name its base repository public (private: false), and a repository that
 * names none (an empty queue) must say so itself, before anything else of it is read. Any other fetch (a test's): false.
 */
export function publicFetchMayAuthenticate(fetchImpl) {
  if (typeof fetchImpl !== 'function' || typeof fetchImpl.credential !== 'function') return false;
  try { return fetchImpl.credential() !== 'none'; } catch { return true; }
}
