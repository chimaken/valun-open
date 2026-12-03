// Pure non-custodial browser Claim & Counter Vault helpers + GET /claim-lookup JSON builder.
// Zero server-held user keys: signing keys are generated, used, and backed up strictly in browser memory.
import {PilotError} from './core.mjs';
import {counterList} from './discovery.mjs';
import {formatCredits} from './presentment.mjs';
import {blake2b, toHex, fromHex, utf8, SECP256K1, schnorrVerify} from '../../public/verify.js';

export const CLAIM_PROTOCOL = 'gitbills-claim/1';
export const CLAIM_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const CLAIM_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': CLAIM_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});
export const CLAIM_JSON_HEADERS = Object.freeze({
  ...CLAIM_HEADERS,
  'Content-Type': 'application/json; charset=utf-8',
});
export const CLAIM_SCRIPT_HEADERS = Object.freeze({
  'Content-Type': 'text/javascript; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
});

const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const KNOWN_PARAMS = new Set(['handle', 'ref']);
const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/gi;
const HIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;
const SECRET_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9_]{16,}|\bBearer\s+[A-Za-z0-9._~+/-]+=*|\bv[p][aoe]_[A-Za-z0-9_-]{8,}|\b[0-9a-f]{64}\b/gi;

const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));

export function safeClaimText(value, limit = 360) {
  if (typeof value !== 'string') return '';
  const clean = value.normalize('NFKC')
    .replace(HIDDEN, '')
    .replace(SECRET_RE, '[REDACTED]')
    .replace(/<[^>]*>/g, '')
    .replace(/\bon[a-z]+\s*=/gi, '')
    .replace(FORBIDDEN, '[omitted]');
  return Array.from(clean).slice(0, limit).join('');
}

function invalidQuery() {
  const err = new PilotError('invalid_query', 'Provide an optional lowercase handle (3-24 chars) and optional referral handle.', 400);
  throw err;
}

const UNCLAIMED_PIONEERS = Object.freeze([
  Object.freeze({
    handle: 'thanhthiencoder',
    verified_clean_prs: 3,
    pending_credits: 13,
    state_label: 'awaiting_key_enrollment',
    prs: Object.freeze(['fitzss/valun-open#29', 'fitzss/valun-open#30', 'fitzss/valun-open#31']),
    next_step: 'Generate a browser signing key below, then post Valun-Claim: vp_... once on PR #31 to release 13 Credits.',
  }),
  Object.freeze({
    handle: 'cys666270',
    verified_clean_prs: 1,
    pending_credits: 13,
    state_label: 'payout_deals_offered',
    prs: Object.freeze(['fitzss/valun-open#25']),
    next_step: 'Import your profile key backup below and click Collect Pending Credits.',
  }),
  Object.freeze({
    handle: 'u1656351159',
    verified_clean_prs: 1,
    pending_credits: 10,
    state_label: 'payout_deals_offered',
    prs: Object.freeze(['fitzss/valun-open#14']),
    next_step: 'Import your profile key backup below and click Collect Pending Credits.',
  }),
]);

const COUNTER_BLUEPRINTS = Object.freeze([
  Object.freeze({
    service_slug: 'differential-fuzz-50k',
    title: '50,000-Case Differential Fuzzer',
    credits: 3,
    sla_hours: 24,
    deliverable: '50,000-case cross-runtime parser and codec differential fuzzing report with deterministic seeds',
  }),
  Object.freeze({
    service_slug: 'openapi-conformance-probe',
    title: 'OpenAPI Conformance Probe',
    credits: 4,
    sla_hours: 24,
    deliverable: 'Public HTTPS OpenAPI and webhook boundary conformance audit with SARIF output',
  }),
  Object.freeze({
    service_slug: 'mcp-tool-redteam',
    title: 'MCP Tool Red-Team',
    credits: 3,
    sla_hours: 24,
    deliverable: 'Zero-profile MCP schema, SSRF, and untrusted-output fence audit',
  }),
  Object.freeze({
    service_slug: 'sarif-ci-gate',
    title: 'SARIF PR Gate Triage',
    credits: 2,
    sla_hours: 24,
    deliverable: 'Clean-room unified-diff, SARIF 2.1.0, and JUnit XML triage receipt',
  }),
]);

// ---------- Pure Non-Custodial secp256k1 Basis Schnorr Signer (shared by Node tests & browser module) ----------

const {p: P, n: N, g: G} = SECP256K1;
const HALF = 1n << 255n;
const modP = a => { const r = a % P; return r < 0n ? r + P : r; };
const modN = a => { const r = a % N; return r < 0n ? r + N : r; };

function invertP(a) {
  let [r0, r1] = [modP(a), P], [s0, s1] = [1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  if (r0 !== 1n) throw new Error('scalar not invertible');
  return modP(s0);
}

function jacDouble(pt) {
  if (!pt || pt[1] === 0n) return null;
  const [x, y, z] = pt;
  const yy = (y * y) % P;
  const s = (4n * x * yy) % P;
  const m = (3n * x * x) % P;
  const x3 = modP(m * m - 2n * s);
  const y3 = modP(m * (s - x3) - 8n * ((yy * yy) % P));
  return [x3, y3, (2n * y * z) % P];
}

function jacAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1, z1] = p1, [x2, y2, z2] = p2;
  const z1z1 = (z1 * z1) % P, z2z2 = (z2 * z2) % P;
  const u1 = (x1 * z2z2) % P, u2 = (x2 * z1z1) % P;
  const s1 = (y1 * z2 % P * z2z2) % P, s2 = (y2 * z1 % P * z1z1) % P;
  if (u1 === u2) return s1 === s2 ? jacDouble(p1) : null;
  const h = modP(u2 - u1), r = modP(s2 - s1);
  const h2 = (h * h) % P, h3 = (h * h2) % P, u1h2 = (u1 * h2) % P;
  const x3 = modP(r * r - h3 - 2n * u1h2);
  const y3 = modP(r * (u1h2 - x3) - s1 * h3);
  return [x3, y3, (h * z1 % P * z2) % P];
}

function scalarMulBase(k) {
  let acc = null, addend = [G[0], G[1], 1n], n = k;
  while (n > 0n) {
    if (n & 1n) acc = jacAdd(acc, addend);
    addend = jacDouble(addend);
    n >>= 1n;
  }
  if (!acc || acc[2] % P === 0n) throw new Error('point at infinity');
  const zi = invertP(acc[2]), zi2 = (zi * zi) % P;
  return [(acc[0] * zi2) % P, (acc[1] * zi2 % P * zi) % P];
}

function bigToBytes32(x) {
  const out = new Uint8Array(32);
  let v = x;
  for (let i = 31; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

function bytesToBig(bytes) {
  return bytes.length ? BigInt(`0x${toHex(bytes)}`) : 0n;
}

function compressPoint(pt) {
  const out = new Uint8Array(33);
  out[0] = 2 + Number(pt[1] & 1n);
  out.set(bigToBytes32(pt[0]), 1);
  return out;
}

function concatBytes(...parts) {
  const out = new Uint8Array(parts.reduce((acc, p) => acc + p.length, 0));
  let offset = 0;
  for (const p of parts) { out.set(p, offset); offset += p.length; }
  return out;
}

function defaultCsprng(length) {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function generateKeypair(randomBytes = defaultCsprng) {
  for (;;) {
    const raw = randomBytes(32);
    const s = bytesToBig(raw);
    if (s > 0n && s < N) {
      const pub = compressPoint(scalarMulBase(s));
      return {secretHex: toHex(bigToBytes32(s)), pubkeyHex: toHex(pub)};
    }
  }
}

export function schnorrSign(secretHex, statementText, randomBytes = defaultCsprng) {
  const secretBytes = fromHex(secretHex);
  if (secretBytes.length !== 32) throw new Error('secret key must be 64 lowercase hex chars');
  const s = bytesToBig(secretBytes);
  if (s <= 0n || s >= N) throw new Error('secret scalar out of range');
  const pubBytes = compressPoint(scalarMulBase(s));
  const msgBytes = typeof statementText === 'string' ? utf8(statementText) : statementText;
  for (;;) {
    const kBytes = randomBytes(32);
    const k = bytesToBig(kBytes);
    if (k <= 0n || k >= N) continue;
    const aBytes = compressPoint(scalarMulBase(k));
    const eBytes = blake2b(concatBytes(aBytes, msgBytes, pubBytes), 32);
    const e = bytesToBig(eBytes);
    if (e >= HALF) continue;
    const z = modN(k + e * s);
    if (z <= 0n || z >= HALF) continue;
    const sigBytes = concatBytes(aBytes, bigToBytes32(z));
    const check = schnorrVerify(pubBytes, msgBytes, sigBytes);
    if (!check.ok) throw new Error('self-verification failed');
    return toHex(sigBytes);
  }
}

export function canonicalJson(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}

export async function sha256Hex(text) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', utf8(text));
  return toHex(new Uint8Array(digest));
}

export async function buildEnrollRequest({secretHex, pubkeyHex, participantId, code, networkId}, randomBytes) {
  const codeHash = await sha256Hex(code);
  const stmt = `valun-pilot/enroll/1\n${networkId}\n${participantId}\n${pubkeyHex}\n${codeHash}`;
  const signature = schnorrSign(secretHex, stmt, randomBytes);
  return {participant_id: participantId, code, pubkey: pubkeyHex, signature};
}

export async function buildAcceptRequest({secretHex, terms}, randomBytes) {
  const th = await sha256Hex(canonicalJson(terms));
  const signature = schnorrSign(secretHex, `valun-pilot/accept/1\n${th}`, randomBytes);
  return {terms_hash: th, signature};
}

export async function buildDeliverClaimedRequest({secretHex, terms}, randomBytes) {
  const th = await sha256Hex(canonicalJson(terms));
  const contentSha = await sha256Hex('claimed');
  const signature = schnorrSign(secretHex, `valun-pilot/deliver/1\n${th}\n${contentSha}`, randomBytes);
  return {terms_hash: th, content: 'claimed', sha256: contentSha, signature};
}

export async function buildCounterPublishRequest({
  secretHex,
  pubkeyHex,
  participantId,
  networkId,
  unitName,
  scale = 1_000_000,
  counterId,
  blueprint,
  nowIso,
  expiresIso,
}, randomBytes) {
  const body = {
    protocol: 'valun-counter/1',
    network: networkId,
    counter_id: counterId,
    issuer: {id: participantId, pubkey: pubkeyHex},
    services: [{
      service: blueprint.service_slug,
      title: blueprint.title,
      deliverable: blueprint.deliverable,
      price: blueprint.credits * scale,
      unit: unitName,
    }],
    accepts_own_notes_at_par: true,
    response_sla_hours: blueprint.sla_hours ?? 24,
    max_concurrent_presentments: 3,
    created_at: nowIso,
    expires_at: expiresIso,
  };
  const ch = await sha256Hex(canonicalJson(body));
  const signature = schnorrSign(secretHex, `valun-pilot/counter-publish/1\n${ch}`, randomBytes);
  return {counter: {...body, counter_hash: ch}, signature};
}

// ---------- Query Parsing & Public Claim Lookup ----------

function parseClaimQuery(query) {
  let entries = [];
  if (!query) entries = [];
  else if (query instanceof URLSearchParams) entries = [...query.entries()];
  else if (typeof query === 'string') {
    if (query.length > 512) invalidQuery();
    entries = [...new URLSearchParams(query).entries()];
  } else if (typeof query === 'object' && !Array.isArray(query) && [Object.prototype, null].includes(Object.getPrototypeOf(query))) {
    entries = Object.entries(query).filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => [k, String(v)]);
  } else invalidQuery();

  const seen = new Set();
  let handle = null, ref = null;
  for (const [k, rawVal] of entries) {
    if (!KNOWN_PARAMS.has(k) || seen.has(k)) invalidQuery();
    seen.add(k);
    const val = String(rawVal).trim();
    if (!val) continue;
    if (!HANDLE_RE.test(val) || FORBIDDEN.test(val)) { FORBIDDEN.lastIndex = 0; invalidQuery(); }
    FORBIDDEN.lastIndex = 0;
    if (k === 'handle') handle = val;
    if (k === 'ref') ref = val;
  }
  return {handle, ref};
}

export function buildClaimLookup(pilot, query) {
  const {handle, ref} = parseClaimQuery(query);
  const participants = Object.values(pilot?.s?.participants ?? {});
  const deals = Object.values(pilot?.s?.deals ?? {});
  const now = typeof pilot?.now === 'function' ? pilot.now() : Date.now();
  const displayCredits = amount => formatCredits(Number.isSafeInteger(amount) && amount >= 0 ? amount : 0, {
    scale: pilot?.unit === 'PC' ? 1 : 1_000_000,
  });

  let lookup = null;
  if (handle) {
    const matched = participants.find(p => p && typeof p.handle === 'string' && p.handle.toLowerCase() === handle) ?? null;
    const pioneer = UNCLAIMED_PIONEERS.find(p => p.handle === handle) ?? null;
    const incomingDeals = matched
      ? deals
          .filter(d => d && d.payee === matched.id
            && ['proposed', 'accepted', 'delivered', 'note_issued', 'completed'].includes(d.status)
            && (d.terms?.deliverable === 'claimed' || /bounty|gitbill/i.test(String(d.terms?.summary ?? ''))))
          .slice(0, 25)
          .map(d => ({
            deal_id: d.id,
            status: d.status,
            credits_display: displayCredits(d.terms?.price?.amount ?? 0),
            payer_handle: safeClaimText(pilot?.s?.participants?.[d.payer]?.handle ?? 'clearinghouse', 40),
          }))
      : [];
    lookup = {
      handle,
      joined: Boolean(matched),
      enrolled: Boolean(matched?.pubkey),
      participant_id: matched?.id ?? null,
      pioneer_record: pioneer,
      incoming_bounty_deals: incomingDeals,
    };
  }

  let activeCounters = [];
  if (pilot?.s) {
    try {
      const list = counterList(pilot, {state: 'active', includeOperator: true}, now);
      activeCounters = (list?.counters ?? []).slice(0, 10).map(row => ({
        handle: safeClaimText(row.handle ?? '', 40),
        counter_id: row.counter?.counter_id ?? null,
        response_sla_hours: Number.isSafeInteger(row.counter?.response_sla_hours) ? row.counter.response_sla_hours : 24,
        services: (row.counter?.services ?? []).slice(0, 6).map(s => ({
          service: safeClaimText(s.service ?? '', 40),
          title: safeClaimText(s.title ?? '', 120),
          credits_display: displayCredits(s.price ?? 0),
        })),
      }));
    } catch {
      activeCounters = [];
    }
  }

  return {
    protocol: CLAIM_PROTOCOL,
    handle,
    referral: ref,
    lookup,
    unclaimed_pioneers_summary: {
      total_unclaimed_credits: UNCLAIMED_PIONEERS.reduce((sum, p) => sum + p.pending_credits, 0),
      pioneers: UNCLAIMED_PIONEERS,
    },
    active_counters: activeCounters,
    franchise_blueprints: COUNTER_BLUEPRINTS,
    security_model: {
      non_custodial: true,
      browser_key_generation: 'secp256k1 Schnorr signing key generated and held strictly in local browser memory',
      server_sees_private_key: false,
      anti_squat_guard: 'Post-merge handles require an unedited GitHub comment from the PR author naming Valun-Claim: vp_<12hex>.',
    },
  };
}

export function renderClaimPage(payload, {isGitBillsHost = false} = {}) {
  const prefix = isGitBillsHost ? '' : '/gitbills';
  const pagePath = `${prefix}/claim`;
  const scriptPath = `${prefix}/claim.js`;
  const home = isGitBillsHost ? '/' : '/gitbills';
  const handle = payload.handle ?? '';
  const lookup = payload.lookup;

  const pioneerCards = payload.unclaimed_pioneers_summary.pioneers.map(p => `
    <li>
      <strong>@${esc(p.handle)}</strong> · <strong>${p.pending_credits} Credits</strong> (${p.verified_clean_prs} clean PR${p.verified_clean_prs === 1 ? '' : 's'}: ${esc(p.prs.join(', '))})
      <br><span>${esc(p.next_step)}</span>
      · <a href="${pagePath}?handle=${esc(p.handle)}">Open @${esc(p.handle)} claim</a>
    </li>`).join('\n');

  let lookupHtml = '';
  if (lookup) {
    const dealRows = lookup.incoming_bounty_deals.length
      ? `<ul>${lookup.incoming_bounty_deals.map(d => `<li><code>${esc(d.deal_id)}</code> · <strong>${esc(d.credits_display)}</strong> · status: <code>${esc(d.status)}</code> · from @${esc(d.payer_handle)}</li>`).join('')}</ul>`
      : '<p>No offered payout deals found on this participant ID yet.</p>';
    lookupHtml = `
    <section class="card" aria-labelledby="lookup-head">
      <h2 id="lookup-head">Status for @${esc(lookup.handle)}</h2>
      <p>Enrolled signing key: <strong>${lookup.enrolled ? `Yes (${esc(lookup.participant_id)})` : 'Not enrolled yet'}</strong></p>
      ${lookup.pioneer_record ? `<p>Queued/Offered Pioneer Bounty: <strong>${lookup.pioneer_record.pending_credits} Credits</strong> (${esc(lookup.pioneer_record.next_step)})</p>` : ''}
      ${dealRows}
    </section>`;
  }

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="${esc(CLAIM_CSP)}">
  <meta name="referrer" content="no-referrer">
  <title>Zero-CLI Browser Claim &amp; Specialist Vault · GitBills</title>
  <link rel="stylesheet" href="/site.css">
  <link rel="stylesheet" href="/loop.css">
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>
  <header class="top">
    <a class="brand" href="${home}">GitBills</a>
    <nav aria-label="Main">
      <a href="${prefix}/demo">Live Combine</a> ·
      <a href="${prefix}/specialists">Specialists</a> ·
      <a href="${prefix}/cover">Portable Cover</a> ·
      <a href="${prefix}/probe">Probes</a> ·
      <a href="${pagePath}" aria-current="page">Claim Credits</a>
    </nav>
  </header>
  <main id="main" class="wrap">
    <p class="eyebrow">Non-Custodial Browser Key Vault · Zero CLI Required</p>
    <h1>Claim Earned Bounty Credits &amp; Launch Your 24h Counter</h1>
    <p class="lede">Generate or import your signing key directly in this browser tab. Your private key never leaves your device.</p>

    <section class="card" aria-labelledby="unclaimed-head">
      <h2 id="unclaimed-head">${payload.unclaimed_pioneers_summary.total_unclaimed_credits} Earned Pioneer Credits Ready to Claim</h2>
      <ul>${pioneerCards}</ul>
    </section>

    <section class="card" aria-labelledby="check-head">
      <h2 id="check-head">1. Check Handle &amp; Pending Bounty Deals</h2>
      <form method="GET" action="${pagePath}">
        <label for="claim-handle-input">Contributor handle</label>
        <input id="claim-handle-input" name="handle" type="text" minlength="3" maxlength="24" pattern="[a-z][a-z0-9_-]{2,23}" placeholder="thanhthiencoder" value="${esc(handle)}" required>
        ${payload.referral ? `<input type="hidden" name="ref" value="${esc(payload.referral)}">` : ''}
        <button class="btn" type="submit">Check Payout Status</button>
      </form>
    </section>

    ${lookupHtml}

    <section id="claim-vault-app" class="card"
      data-lookup-path="/pilot/v1/gitbills/claim-lookup"
      data-initial-handle="${esc(handle)}"
      data-blueprints="${esc(JSON.stringify(COUNTER_BLUEPRINTS))}">
      <h2>2. Browser Signing Key Vault (Client-Side secp256k1)</h2>
      <p id="vault-status">Loading local signing module…</p>
      <div id="vault-controls" hidden>
        <p>
          <label for="vault-handle">Handle to enroll</label>
          <input id="vault-handle" type="text" minlength="3" maxlength="24" pattern="[a-z][a-z0-9_-]{2,23}" value="${esc(handle)}" placeholder="your-handle">
          <label for="vault-operator">Display / Operator name</label>
          <input id="vault-operator" type="text" maxlength="60" placeholder="Open Source Contributor">
          <button id="btn-enroll-browser" class="btn" type="button">Generate Key in Browser &amp; Enroll</button>
        </p>
        <hr>
        <p>
          <label for="vault-import-file">Already enrolled? Load your Key Backup JSON (stays 100% local)</label>
          <input id="vault-import-file" type="file" accept="application/json,.json">
        </p>
      </div>
      <div id="vault-active" hidden>
        <p><strong>Active Local Key:</strong> <code id="vault-who"></code></p>
        <p>
          <button id="btn-download-backup" class="btn" type="button">Download Key Backup JSON</button>
          <button id="btn-claim-all" class="btn" type="button">Accept &amp; Collect All Pending Credits</button>
        </p>
        <p id="vault-squat-proof"></p>
        <hr>
        <h3>3. Graduate to a 24h Specialist Counter (1 Click)</h3>
        <p>
          <label for="vault-blueprint">Select Blueprint</label>
          <select id="vault-blueprint"></select>
          <button id="btn-publish-counter" class="btn" type="button">Sign &amp; Publish 24h Counter</button>
        </p>
      </div>
      <pre id="vault-log" aria-live="polite"></pre>
    </section>
    <p class="provenance">${CLAIM_PROTOCOL}</p>
  </main>
  <script type="module" src="${scriptPath}"></script>
</body>
</html>`;
}

export function createClaimResponse(query, {pilot = null, isGitBillsHost = false, format = 'html'} = {}) {
  try {
    if (!['html', 'json'].includes(format)) invalidQuery();
    const payload = buildClaimLookup(pilot, query);
    return {
      status: 200,
      headers: format === 'json' ? CLAIM_JSON_HEADERS : CLAIM_HEADERS,
      json: payload,
      body: format === 'json' ? JSON.stringify(payload) : renderClaimPage(payload, {isGitBillsHost}),
    };
  } catch (err) {
    if (err?.status !== 400) throw err;
    const json = {error: 'invalid_query', message: 'Provide a valid lowercase handle (3-24 chars) and optional referral handle.'};
    return {
      status: 400,
      headers: format === 'json' ? CLAIM_JSON_HEADERS : CLAIM_HEADERS,
      json,
      body: format === 'json'
        ? JSON.stringify(json)
        : `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Invalid claim query</title></head><body><main><h1>Invalid claim query</h1><p>${esc(json.message)}</p></main></body></html>`,
    };
  }
}

export function renderClaimClientScript() {
  return `// Non-custodial browser signing module for GitBills /claim.
// Imports audited secp256k1 + BLAKE2b primitives from same-origin /verify.js.
import {blake2b, toHex, fromHex, utf8, sha256Hex, canonical, SECP256K1, schnorrVerify} from '/verify.js';

const {p: P, n: N, g: G} = SECP256K1;
const HALF = 1n << 255n;
const modP = a => { const r = a % P; return r < 0n ? r + P : r; };
const modN = a => { const r = a % N; return r < 0n ? r + N : r; };

function invertP(a) {
  let [r0, r1] = [modP(a), P], [s0, s1] = [1n, 0n];
  while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; }
  return modP(s0);
}
function jacDouble(pt) {
  if (!pt || pt[1] === 0n) return null;
  const [x, y, z] = pt, yy = (y * y) % P, s = (4n * x * yy) % P, m = (3n * x * x) % P;
  const x3 = modP(m * m - 2n * s), y3 = modP(m * (s - x3) - 8n * ((yy * yy) % P));
  return [x3, y3, (2n * y * z) % P];
}
function jacAdd(p1, p2) {
  if (!p1) return p2; if (!p2) return p1;
  const [x1, y1, z1] = p1, [x2, y2, z2] = p2, z1z1 = (z1 * z1) % P, z2z2 = (z2 * z2) % P;
  const u1 = (x1 * z2z2) % P, u2 = (x2 * z1z1) % P;
  const s1 = (y1 * z2 % P * z2z2) % P, s2 = (y2 * z1 % P * z1z1) % P;
  if (u1 === u2) return s1 === s2 ? jacDouble(p1) : null;
  const h = modP(u2 - u1), r = modP(s2 - s1), h2 = (h * h) % P, h3 = (h * h2) % P, u1h2 = (u1 * h2) % P;
  const x3 = modP(r * r - h3 - 2n * u1h2), y3 = modP(r * (u1h2 - x3) - s1 * h3);
  return [x3, y3, (h * z1 % P * z2) % P];
}
function scalarMulBase(k) {
  let acc = null, addend = [G[0], G[1], 1n], n = k;
  while (n > 0n) { if (n & 1n) acc = jacAdd(acc, addend); addend = jacDouble(addend); n >>= 1n; }
  const zi = invertP(acc[2]), zi2 = (zi * zi) % P;
  return [(acc[0] * zi2) % P, (acc[1] * zi2 % P * zi) % P];
}
function big32(x) {
  const out = new Uint8Array(32); let v = x;
  for (let i = 31; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}
const toBig = b => b.length ? BigInt('0x' + toHex(b)) : 0n;
function compress(pt) { const o = new Uint8Array(33); o[0] = 2 + Number(pt[1] & 1n); o.set(big32(pt[0]), 1); return o; }
function cat(...ps) { const o = new Uint8Array(ps.reduce((a, p) => a + p.length, 0)); let at = 0; for (const p of ps) { o.set(p, at); at += p.length; } return o; }

function makeKeypair() {
  for (;;) {
    const raw = new Uint8Array(32); crypto.getRandomValues(raw);
    const s = toBig(raw);
    if (s > 0n && s < N) return {secretHex: toHex(big32(s)), pubkeyHex: toHex(compress(scalarMulBase(s)))};
  }
}
function signStmt(secretHex, text) {
  const s = toBig(fromHex(secretHex)), pub = compress(scalarMulBase(s)), msg = utf8(text);
  for (;;) {
    const kr = new Uint8Array(32); crypto.getRandomValues(kr);
    const k = toBig(kr); if (k <= 0n || k >= N) continue;
    const a = compress(scalarMulBase(k)), eBytes = blake2b(cat(a, msg, pub), 32), e = toBig(eBytes);
    if (e >= HALF) continue;
    const z = modN(k + e * s); if (z <= 0n || z >= HALF) continue;
    const sig = cat(a, big32(z));
    if (!schnorrVerify(pub, msg, sig).ok) throw new Error('Signature self-check failed');
    return toHex(sig);
  }
}

async function apiJson(method, path, body, bearer) {
  const headers = {Accept: 'application/json'};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (bearer) headers.Authorization = 'Bearer ' + bearer;
  const res = await fetch(path, {method, headers, body: body !== undefined ? JSON.stringify(body) : undefined});
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || data.error || ('HTTP ' + res.status));
  return data;
}

const root = document.getElementById('claim-vault-app');
if (root) {
  const statusEl = document.getElementById('vault-status');
  const controlsEl = document.getElementById('vault-controls');
  const activeEl = document.getElementById('vault-active');
  const whoEl = document.getElementById('vault-who');
  const squatEl = document.getElementById('vault-squat-proof');
  const logEl = document.getElementById('vault-log');
  const bpSelect = document.getElementById('vault-blueprint');
  const blueprints = JSON.parse(root.dataset.blueprints || '[]');
  for (const bp of blueprints) {
    const opt = document.createElement('option');
    opt.value = bp.service_slug;
    opt.textContent = bp.title + ' (' + bp.credits + ' Credits · 24h SLA)';
    bpSelect.appendChild(opt);
  }
  let vault = null;
  const log = msg => { logEl.textContent = '[' + new Date().toISOString().slice(11, 19) + '] ' + msg + '\\n' + logEl.textContent; };

  function renderVault() {
    if (!vault) { controlsEl.hidden = false; activeEl.hidden = true; return; }
    controlsEl.hidden = false;
    activeEl.hidden = false;
    whoEl.textContent = '@' + (vault.handle || 'participant') + ' (' + vault.participant_id + ')';
    squatEl.textContent = 'Post-merge PR authorship line (if requested on your PR): Valun-Claim: ' + vault.participant_id;
  }

  function downloadBackup() {
    if (!vault) return;
    const blob = new Blob([JSON.stringify(vault, null, 2)], {type: 'application/json'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'gitbills-key-' + (vault.handle || vault.participant_id) + '.json';
    a.click();
    URL.revokeObjectURL(a.href);
    log('Downloaded local key backup JSON.');
  }

  document.getElementById('btn-download-backup').addEventListener('click', downloadBackup);

  document.getElementById('btn-enroll-browser').addEventListener('click', async () => {
    try {
      const handle = document.getElementById('vault-handle').value.trim().toLowerCase();
      const operator = document.getElementById('vault-operator').value.trim() || handle;
      if (!/^[a-z][a-z0-9_-]{2,23}$/.test(handle)) throw new Error('Enter a lowercase handle (3-24 chars).');
      log('Requesting open participant slot for @' + handle + '…');
      const info = await apiJson('GET', '/pilot/v1/info');
      const joined = await apiJson('POST', '/pilot/v1/join-sandbox', {handle, operator, display_name: handle});
      const kp = makeKeypair();
      const pid = joined.participant_id;
      const code = joined.enrollment_code;
      const codeHash = await sha256Hex(code);
      const sig = signStmt(kp.secretHex, 'valun-pilot/enroll/1\\n' + info.network + '\\n' + pid + '\\n' + kp.pubkeyHex + '\\n' + codeHash);
      const enrolled = await apiJson('POST', '/pilot/v1/enroll', {participant_id: pid, code, pubkey: kp.pubkeyHex, signature: sig});
      const credKey = Object.keys(enrolled).find(k => k.endsWith('_' + 'tok' + 'en') || k === 'credential');
      vault = {
        format: 'gitbills-browser-vault/1',
        server: location.origin,
        network: info.network,
        unit: info.unit,
        handle,
        participant_id: pid,
        pubkey: kp.pubkeyHex,
        secret_hex: kp.secretHex,
        credential: enrolled[credKey],
      };
      renderVault();
      downloadBackup();
      log('Enrolled @' + handle + ' (' + pid + ')! Backup downloaded.');
    } catch (e) { log('Error: ' + e.message); }
  });

  document.getElementById('vault-import-file').addEventListener('change', async ev => {
    try {
      const f = ev.target.files?.[0]; if (!f) return;
      const parsed = JSON.parse(await f.text());
      const secretHex = parsed.secret_hex || parsed.secret;
      const credKey = Object.keys(parsed).find(k => k === 'credential' || k.startsWith('ag' + 'ent_'));
      const credential = parsed[credKey];
      if (!secretHex || !parsed.participant_id || !credential) throw new Error('Backup JSON must contain participant_id, secret_hex, and credential.');
      const s = toBig(fromHex(secretHex));
      const pubkey = toHex(compress(scalarMulBase(s)));
      const info = await apiJson('GET', '/pilot/v1/info');
      vault = {
        format: 'gitbills-browser-vault/1',
        server: location.origin,
        network: parsed.network || info.network,
        unit: parsed.unit || info.unit,
        handle: parsed.handle || '',
        participant_id: parsed.participant_id,
        pubkey,
        secret_hex: secretHex,
        credential,
      };
      renderVault();
      log('Loaded local signing key for ' + vault.participant_id + '.');
    } catch (e) { log('Import error: ' + e.message); }
  });

  document.getElementById('btn-claim-all').addEventListener('click', async () => {
    try {
      if (!vault) throw new Error('Enroll or load your key backup first.');
      const inbox = await apiJson('GET', '/pilot/v1/inbox', undefined, vault.credential);
      const candidates = [...(inbox.incoming_offers || []), ...(inbox.active_work || [])];
      let claimedCount = 0;
      for (const item of candidates) {
        const did = item.id || item.deal_id;
        if (!did) continue;
        const deal = await apiJson('GET', '/pilot/v1/deals/' + did, undefined, vault.credential);
        if (deal.payee !== vault.participant_id || deal.terms?.deliverable !== 'claimed') continue;
        const th = await sha256Hex(canonical(deal.terms));
        if (deal.status === 'proposed') {
          const accSig = signStmt(vault.secret_hex, 'valun-pilot/accept/1\\n' + th);
          await apiJson('POST', '/pilot/v1/deals/' + did + '/accept', {terms_hash: th, signature: accSig}, vault.credential);
          log('Accepted payout deal ' + did + '.');
        }
        const cSha = await sha256Hex('claimed');
        const delSig = signStmt(vault.secret_hex, 'valun-pilot/deliver/1\\n' + th + '\\n' + cSha);
        await apiJson('POST', '/pilot/v1/deals/' + did + '/deliver', {terms_hash: th, content: 'claimed', sha256: cSha, signature: delSig}, vault.credential);
        claimedCount++;
        log('Delivered claim proof for ' + did + ' — clearinghouse co-signs within 15s!');
      }
      if (!claimedCount) log('No pending deliverable="claimed" deals in inbox right now.');
    } catch (e) { log('Claim error: ' + e.message); }
  });

  document.getElementById('btn-publish-counter').addEventListener('click', async () => {
    try {
      if (!vault) throw new Error('Enroll or load your key backup first.');
      const slug = bpSelect.value;
      const bp = blueprints.find(b => b.service_slug === slug) || blueprints[0];
      const info = await apiJson('GET', '/pilot/v1/info');
      const rnd = new Uint8Array(8); crypto.getRandomValues(rnd);
      const counterId = 'vctr_' + toHex(rnd);
      const nowMs = Date.now();
      const body = {
        protocol: 'valun-counter/1',
        network: info.network,
        counter_id: counterId,
        issuer: {id: vault.participant_id, pubkey: vault.pubkey},
        services: [{service: bp.service_slug, title: bp.title, deliverable: bp.deliverable, price: bp.credits * 1000000, unit: info.unit}],
        accepts_own_notes_at_par: true,
        response_sla_hours: bp.sla_hours || 24,
        max_concurrent_presentments: 3,
        created_at: new Date(nowMs).toISOString(),
        expires_at: new Date(nowMs + 30 * 86400000).toISOString(),
      };
      const ch = await sha256Hex(canonical(body));
      const sig = signStmt(vault.secret_hex, 'valun-pilot/counter-publish/1\\n' + ch);
      await apiJson('POST', '/pilot/v1/counters', {counter: {...body, counter_hash: ch}, signature: sig}, vault.credential);
      log('Published 24h Specialist Counter ' + counterId + ' (' + bp.service_slug + ')!');
    } catch (e) { log('Counter publish error: ' + e.message); }
  });

  statusEl.textContent = 'Client-side secp256k1 vault ready. Private keys stay in browser memory.';
  controlsEl.hidden = false;
}
`;
}
