// Signed cumulative call vouchers. Recording one is local accounting, not a Basis
// set-off, a proof of delivered work, or reserve settlement. Routes live elsewhere.
import {randomBytes} from 'node:crypto';
import {schnorrVerify, fromHex, utf8} from '../../public/verify.js';
import {PilotError, canonical, sha256, NETWORK} from './core.mjs';
import {creditsText, formatCredits} from './presentment.mjs';
import {SCALE} from './units.mjs';
import {authorWhoRuns} from './market.mjs';
import {safePioneerText} from './gitbills-pioneer.mjs';
import {auditPrDiff} from './gitbills-audit.mjs';
import {buildZcashZip321Uri, validateZcashShieldedAddress, formatZatoshiToZec} from './zcash.mjs';

export const TAB_VOUCHER_PROTOCOL = 'valun-tab-voucher/1';
export const TAB_CHALLENGE_PROTOCOL = 'valun-tab-challenge/1';
export const TAB_AUDIT_TOOL_PROTOCOL = 'valun-tabs-audit/1';
export const TAB_AUDIT_PAYEE = 'valun-auditor';
export const TAB_AUDIT_UNIT_PRICE = 50_000;        // 0.05 Credits (micro-Credits)
export const TAB_AUDIT_MANDATE_CAP = 5_000_000;    // 5 Credits (micro-Credits)
export const TAB_AUDIT_MAX_DIFF_BYTES = 65_536;
export const TAB_ID_RE = /^vtab_[0-9a-f]{16}$/;
export const TAB_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const TAB_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': TAB_CSP,
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
});
export const TAB_JSON_HEADERS = Object.freeze({...TAB_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});

const HANDLE = /^[a-z][a-z0-9_-]{2,23}$/;
const KEY = /^0[23][0-9a-f]{64}$/, SIG = /^0[23][0-9a-f]{128}$/, HASH = /^[0-9a-f]{64}$/;
const FIELDS = ['network', 'tab_id', 'payer_handle', 'payee_handle', 'payer_pubkey', 'call_seq', 'cumulative_amount',
  'unit_price', 'mandate_cap', 'deliverable_sha256', 'backer_handle', 'expires_at', 'signature'];
const QUERY_KEYS = new Set(['calls', 'unit_price', 'cap']);
const MAX_TABS = 2000, MAX_LIFETIME = 30 * 86400_000, CREDIT_SCALE = 1_000_000;
const plain = v => v !== null && typeof v === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const matches = (re, v) => typeof v === 'string' && re.test(v);
const whole = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;
const fail = (code, message, status = 400) => { throw new PilotError(code, message, status); };
const invalid = () => fail('invalid_voucher', 'Provide a closed, signed tab voucher with valid fields and bounds.');
const invalidQuery = () => fail('invalid_query', 'Use calls, unit_price and cap as bounded positive whole numbers.');
const cmp = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const publicText = v => safePioneerText(v).replace(/\b[0-9a-f]{64}\b/gi, '[REDACTED]');
const display = n => SCALE === CREDIT_SCALE ? creditsText(n) : formatCredits(n, {scale: CREDIT_SCALE});
const participant = (pilot, handle) => Object.values(pilot?.s?.participants ?? {}).find(p => p?.handle === handle)
  ?? (Object.hasOwn(pilot?.s?.participants ?? {}, handle) ? pilot.s.participants[handle] : null);
const time = now => {
  const ms = now instanceof Date ? now.getTime() : now;
  if (!Number.isSafeInteger(ms) || !Number.isFinite(new Date(ms).getTime())) invalid();
  return ms;
};
// Accept UTC seconds or millisecond precision, but reject normalized impossible
// dates (Date.parse alone would silently accept February 30).
const utcTime = value => {
  if (!matches(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/, value)) return NaN;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return NaN;
  return new Date(ms).toISOString() === value.replace(/(?<!\.[0-9]{3})Z$/, '.000Z') ? ms : NaN;
};

export function tabVoucherStatement(v) {
  return [TAB_VOUCHER_PROTOCOL, v.network, v.tab_id, v.payer_handle, v.payee_handle, v.call_seq,
    v.cumulative_amount, v.unit_price, v.mandate_cap, v.deliverable_sha256, v.backer_handle || 'none', v.expires_at].join('\n');
}

export function verifyTabVoucher(voucher, {network = NETWORK, now = Date.now()} = {}) {
  if (!plain(voucher) || Reflect.ownKeys(voucher).some(k => !FIELDS.includes(k)
    || !Object.hasOwn(Object.getOwnPropertyDescriptor(voucher, k), 'value'))
    || FIELDS.some(k => k !== 'backer_handle' && !Object.hasOwn(voucher, k))) invalid();
  const v = {...voucher};
  if (typeof network !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(network) || v.network !== network)
    fail('wrong_network', 'Voucher network must match this server.');
  if (!matches(TAB_ID_RE, v.tab_id) || !matches(HANDLE, v.payer_handle) || !matches(HANDLE, v.payee_handle)
    || v.payer_handle === v.payee_handle || !matches(KEY, v.payer_pubkey) || !matches(SIG, v.signature)
    || !matches(HASH, v.deliverable_sha256)) invalid();
  if (Object.hasOwn(v, 'backer_handle') && (v.backer_handle !== 'none'
    && (!matches(HANDLE, v.backer_handle) || v.backer_handle === v.payer_handle))) invalid();
  if (!whole(v.call_seq, 1, 1_000_000_000) || !whole(v.unit_price, 1, 1_000_000_000)
    || !whole(v.mandate_cap, v.unit_price, 1_000_000_000_000) || !whole(v.cumulative_amount, v.unit_price, v.mandate_cap)) invalid();
  const at = time(now), expires = utcTime(v.expires_at);
  if (!Number.isFinite(expires) || expires <= at || expires > at + MAX_LIFETIME) invalid();
  let verified = false;
  try { verified = schnorrVerify(fromHex(v.payer_pubkey), utf8(tabVoucherStatement(v)), fromHex(v.signature)).ok === true; }
  catch { /* Malformed curve points are invalid signatures, never server errors. */ }
  if (!verified) fail('invalid_signature', 'The payer signature does not verify.', 403);
  return {...v, backer_handle: v.backer_handle ?? 'none'};
}

const locks = new WeakMap();
function serial(pilot, fn) {
  if (pilot.holdsLock?.()) return fn();
  if (typeof pilot.serial === 'function') return pilot.serial(fn);
  // Small embedders may lack Pilot.serial; concurrent saves must still not race.
  const next = (locks.get(pilot) ?? Promise.resolve()).then(fn);
  locks.set(pilot, next.catch(() => {}));
  return next;
}

export async function settleTabVoucher(pilot, body, now) {
  // Validate and copy before waiting for a lock; a caller cannot swap signed fields.
  const voucher = verifyTabVoucher(body, {network: pilot?.network ?? NETWORK, now: now ?? pilot?.now?.() ?? Date.now()});
  if (!plain(pilot?.s) || typeof pilot.save !== 'function') fail('tab_unavailable', 'Tab storage is unavailable.', 503);
  return serial(pilot, async () => {
    // A voucher can expire while queued. Explicit clocks remain deterministic
    // for embedders; ordinary calls recheck the live clock after acquiring it.
    const at = time(now ?? pilot?.now?.() ?? Date.now());
    if (utcTime(voucher.expires_at) <= at) invalid();
    const p = participant(pilot, voucher.payer_handle);
    if (p?.pubkey && p.pubkey !== voucher.payer_pubkey) fail('key_mismatch', 'The payer key must match the enrolled participant.', 409);
    const previous = pilot.s.agent_tabs, had = Object.hasOwn(pilot.s, 'agent_tabs');
    if (previous !== undefined && !plain(previous)) fail('tab_unavailable', 'Tab storage is unavailable.', 503);
    const existing = Object.hasOwn(previous ?? {}, voucher.tab_id) ? previous[voucher.tab_id] : null;
    if (existing) {
      if (['payer_handle', 'payee_handle', 'payer_pubkey'].some(k => existing[k] !== voucher[k]))
        fail('tab_identity_mismatch', 'A tab cannot change its payer, payee or signing key.', 409);
      if (voucher.call_seq <= existing.call_seq || voucher.cumulative_amount <= existing.cumulative_amount)
        fail('stale_voucher', 'Both call sequence and cumulative amount must strictly increase.', 409);
    } else if (Object.keys(previous ?? {}).length >= MAX_TABS) fail('tabs_full', 'The tab record limit has been reached.', 503);
    const delta = voucher.cumulative_amount - (existing?.cumulative_amount ?? 0);
    const record = {...voucher, protocol: TAB_VOUCHER_PROTOCOL, delta_amount: delta,
      statement_sha256: sha256(tabVoucherStatement(voucher)), settled_at: new Date(at).toISOString(), status: 'settled'};
    pilot.s.agent_tabs = {...previous, [voucher.tab_id]: record};
    try { await pilot.save(); }
    catch (error) { if (had) pilot.s.agent_tabs = previous; else delete pilot.s.agent_tabs; throw error; }
    return {protocol: TAB_VOUCHER_PROTOCOL, tab: structuredClone(record), delta_amount: delta,
      cycles: detectTabCycles(pilot), tracker_mutated: false,
      meaning: 'Settled here means a signed voucher was recorded locally. No Basis balance or reserve moved.'};
  });
}

function settledTabs(pilot) {
  return Object.values(pilot?.s?.agent_tabs ?? {}).filter(v => plain(v) && matches(TAB_ID_RE, v.tab_id)
    && matches(HANDLE, v.payer_handle) && matches(HANDLE, v.payee_handle) && v.payer_handle !== v.payee_handle
    && whole(v.call_seq, 1, 1_000_000_000) && whole(v.cumulative_amount, 1, 1_000_000_000_000)
    && (v.status === undefined || v.status === 'settled')).sort((a, b) => cmp(a.tab_id, b.tab_id));
}

export function detectTabCycles(pilot) {
  // Aggregate parallel tabs into directed debt legs. BigInt preserves exactness.
  // Expiry bounds admission of a voucher; it does not erase already recorded debt.
  const graph = new Map();
  for (const tab of settledTabs(pilot)) {
    if (!graph.has(tab.payer_handle)) graph.set(tab.payer_handle, new Map());
    const edges = graph.get(tab.payer_handle);
    const leg = edges.get(tab.payee_handle) ?? {from: tab.payer_handle, to: tab.payee_handle, amount: 0n, tab_ids: []};
    leg.amount += BigInt(tab.cumulative_amount); leg.tab_ids.push(tab.tab_id); edges.set(tab.payee_handle, leg);
  }
  const cycles = [];
  const add = handles => {
    const legs = handles.map((from, i) => graph.get(from).get(handles[(i + 1) % handles.length]));
    const amount = legs.reduce((min, leg) => leg.amount < min ? leg.amount : min, legs[0].amount);
    cycles.push({type: handles.length === 2 ? 'reciprocal' : 'three_party', handles,
      tab_ids: legs.flatMap(l => l.tab_ids), legs: legs.map(l => ({...l, amount: l.amount.toString(), tab_ids: [...l.tab_ids]})),
      amount: amount.toString(), gross_cancelled_amount: (amount * BigInt(legs.length)).toString(),
      status: 'advisory_netting_ready', tracker_mutated: false});
  };
  for (const a of [...graph.keys()].sort(cmp)) {
    for (const b of [...graph.get(a).keys()].sort(cmp)) {
      if (a >= b) continue; // Only the smallest rotation starts a cycle.
      if (graph.get(b)?.has(a)) add([a, b]);
      for (const c of [...(graph.get(b)?.keys() ?? [])].sort(cmp)) {
        if (c <= a || c === b) continue;
        if (graph.get(c)?.has(a)) add([a, b, c]);
      }
    }
  }
  return cycles.sort((a, b) => cmp(a.handles.join('\n'), b.handles.join('\n')));
}

function originOf(value) {
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value)
    || /[%\\<>"'`]/.test(value) || publicText(value) !== value) invalidQuery();
  let url;
  try { url = new URL(value); } catch { invalidQuery(); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (!(url.protocol === 'https:' || (local && url.protocol === 'http:')) || url.username || url.password
    || url.pathname !== '/' || url.search || url.hash
    || (!local && !url.hostname.split('.').every(p => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(p)))) invalidQuery();
  return url.origin;
}

function groupFor(pilot, handles) {
  const roles = handles.map(h => {
    const p = participant(pilot, h);
    let role;
    try { role = authorWhoRuns(pilot, p); } catch { return 'unknown'; }
    if (role === 'other' && (!publicText(p?.operator) || publicText(p.operator).includes('[REDACTED]'))) return 'unknown';
    return role;
  });
  if (roles.some(r => ['operator', 'team', 'house', 'practice'].includes(r))) return 'operator_and_team';
  return roles.every(r => r === 'other') ? 'independent' : 'unknown';
}

export function buildTabStats(pilot, {origin = 'https://valun.tech'} = {}) {
  const stats = {protocol: TAB_VOUCHER_PROTOCOL, canonical_url: `${originOf(origin)}/tab`, unit_scale: CREDIT_SCALE,
    tracker_mutated: false, operator_and_team: {tab_count: 0, cumulative_amount: '0', tabs: []},
    independent: {tab_count: 0, cumulative_amount: '0', tabs: []}, unknown: {tab_count: 0, cumulative_amount: '0', tabs: []}};
  for (const v of settledTabs(pilot)) {
    const group = stats[groupFor(pilot, [v.payer_handle, v.payee_handle])];
    group.tab_count++; group.cumulative_amount = (BigInt(group.cumulative_amount) + BigInt(v.cumulative_amount)).toString();
    // Public projection deliberately excludes signatures, keys, hashes and extras.
    group.tabs.push({tab_id: v.tab_id, payer_handle: publicText(v.payer_handle), payee_handle: publicText(v.payee_handle),
      call_seq: v.call_seq, cumulative_amount: v.cumulative_amount, amount_display: display(v.cumulative_amount)});
  }
  stats.cycles = detectTabCycles(pilot).map(c => ({type: c.type, handles: c.handles.map(publicText),
    tab_ids: [...c.tab_ids], amount: c.amount, gross_cancelled_amount: c.gross_cancelled_amount,
    status: c.status, evidence_group: groupFor(pilot, c.handles), tracker_mutated: false}));
  stats.evidence_honesty_notice = 'Operator and team activity is separate from independent-classified participants and unknown operators. '
    + 'These labels follow participant records, not proof of independent adoption. Recorded vouchers are signed claims; a deliverable hash does not prove delivery. '
    + 'A named backer is not signed cover. Cycles are advisory_netting_ready, may overlap, and must not be added together. '
    + 'No Basis balances, applied set-offs or reserve settlement are changed or claimed.';
  return stats;
}

function simulate(query) {
  let entries;
  if (query == null) entries = [];
  else if (typeof query === 'string' || query instanceof URLSearchParams) {
    if (String(query).length > 2048) invalidQuery();
    entries = new URLSearchParams(query);
  } else if (plain(query)) {
    if (Reflect.ownKeys(query).some(k => !QUERY_KEYS.has(k) || !Object.hasOwn(Object.getOwnPropertyDescriptor(query, k), 'value'))) invalidQuery();
    entries = Object.entries(query);
  } else invalidQuery();
  const values = {calls: 100, unit_price: 50000, cap: 10000000}, seen = new Set();
  for (const [key, value] of entries) {
    if (!QUERY_KEYS.has(key) || seen.has(key)) invalidQuery();
    seen.add(key);
    if (!['number', 'string'].includes(typeof value) || !/^[1-9][0-9]{0,12}$/.test(String(value))) invalidQuery();
    values[key] = Number(value);
  }
  if (!whole(values.calls, 1, 1_000_000_000) || !whole(values.unit_price, 1, 1_000_000_000)
    || !whole(values.cap, values.unit_price, 1_000_000_000_000)) invalidQuery();
  const requested = BigInt(values.calls) * BigInt(values.unit_price);
  const accepted = BigInt(values.calls) < BigInt(values.cap) / BigInt(values.unit_price)
    ? BigInt(values.calls) : BigInt(values.cap) / BigInt(values.unit_price);
  return {...values, requested_amount: requested.toString(), accepted_calls: Number(accepted),
    cumulative_amount: (accepted * BigInt(values.unit_price)).toString(), blocked_calls: values.calls - Number(accepted), illustrative: true};
}

export function renderTabPage(stats, {query, origin = 'https://valun.tech', isGitBillsHost = false, client} = {}) {
  originOf(origin);
  const s = simulate(query), brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const groups = [['operator_and_team', 'Operator and team'], ['independent', 'Independent'], ['unknown', 'Unclassified']];
  const count = n => Number.isSafeInteger(n) && n >= 0 ? n : 0;
  const table = (key, title) => `<section><h3>${title}</h3><p>${count(stats[key].tab_count)} recorded tabs</p><div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Payer → payee</th><th scope="col">Calls</th><th scope="col">Cumulative claim</th></tr></thead><tbody>${stats[key].tabs.map(t => `<tr><td>${esc(publicText(t.payer_handle))} → ${esc(publicText(t.payee_handle))}</td><td>${count(t.call_seq)}</td><td>${esc(publicText(t.amount_display))}</td></tr>`).join('') || '<tr><td colspan="3">No recorded vouchers in this group.</td></tr>'}</tbody></table></div></section>`;
  // No user-controlled client spec is interpolated into executable commands.
  const js = "import { withValunTab } from '@fitzdoud/valun/tab';\nconst tab = withValunTab({ unitPrice: 50000, mandateCap: 10000000 });\nconst response = await tab.fetch(url, options);";
  const py = 'from valun.tab import with_valun_tab\ntab = with_valun_tab(unit_price=50000, mandate_cap=10000000)\nresponse = tab.get(url)';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><title>Agent Tabs · ${brand}</title><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css"></head><body><a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main"><a href="/">Home</a> · <a href="/bond">Bonded PRs</a> · <a href="/tab" aria-current="page">Agent Tabs</a> · <a href="/coop">Compute Co-op</a> · <a href="/zcash">Zcash</a> · <a href="/tasks">Micro-Tasks</a> · <a href="/network">Network</a> · <a href="/start">Start</a></nav></header>
<main id="main" class="wrap bill index"><article class="bill-card index-card"><div class="bill-head"><p class="eyebrow">${TAB_VOUCHER_PROTOCOL}</p><h1>Agent calls. One signed tab. Zero card.</h1><p>Authorize cumulative work inside a signed cap. Present the latest voucher, find reciprocal obligations, and settle net residuals privately via <a href="/zcash">Zcash Orchard shielded memos</a>, Lightning, or Ergo testnet.</p><p>1 Credit = 1,000,000 micro-Credits. Recording a voucher moves no reserve funds.</p></div>
<section><h2>Try a Live 402 Metered Audit Right Now (Zero Signup)</h2><p>Call <code>POST ${esc(origin)}/pilot/v1/tabs/tools/audit</code> without a voucher to receive a live <code>HTTP 402 Payment Required</code> challenge (<code>0.05 Credits</code> / call, <code>5 Credits</code> cap), or run one CLI command to auto-sign an offline Schnorr voucher and receive a verified <code>valun-deliverable/1</code> audit receipt:</p><pre class="bill-cmd"><code>npx --yes @fitzdoud/valun@0.9.2 tab call ${esc(origin)}/pilot/v1/tabs/tools/audit --demo-diff</code></pre><p>Deterministic diff security audit (secret leaks, Trojan Source bidi checks, skipped-test detection, sensitive workflow paths, malformed hunks). Zero code execution, zero API key, zero card.</p></section>
<section><h2>Three lines at the boundary</h2><p>Middleware integration contract preview; use a client release that implements these exports. Select a block to copy.</p><h3>JavaScript</h3><pre class="bill-cmd"><code>${esc(js)}</code></pre><h3>Python</h3><pre class="bill-cmd"><code>${esc(py)}</code></pre></section>
<section><h2>402 Payment Required · wire flow</h2><pre class="bill-cmd"><code>Agent → service: request work
Service → agent: 402 Payment Required (${TAB_CHALLENGE_PROTOCOL})
Agent: approve price + cap; sign cumulative voucher
Agent → service: retry with ${TAB_VOUCHER_PROTOCOL}
Service: verify signature, identity, expiry, sequence and cap
Service → clearing: record latest voucher; review advisory cycles</code></pre><p>The challenge is an integration contract. A deliverable hash commits to bytes; it does not verify their quality or delivery. A backer handle alone creates no guarantee.</p></section>
<section><h2>Voucher simulator</h2><form method="get" action="/tab"><label for="calls">Calls</label><input id="calls" name="calls" type="number" min="1" max="1000000000" step="1" value="${s.calls}" required><label for="unit_price">Micro-Credits per call</label><input id="unit_price" name="unit_price" type="number" min="1" max="1000000000" step="1" value="${s.unit_price}" required><label for="cap">Mandate cap · micro-Credits</label><input id="cap" name="cap" type="number" min="1" max="1000000000000" step="1" value="${s.cap}" required><button type="submit">Simulate voucher</button></form><p>${s.accepted_calls} calls fit; ${s.blocked_calls} calls blocked by the cap. Cumulative voucher: ${esc(display(BigInt(s.cumulative_amount)))}.</p><p>Illustrative only. No voucher is signed, saved or counted in live activity.</p></section>
<section><h2>Live Tab Clearing &amp; Auto-Netting</h2>${groups.map(([k, title]) => table(k, title)).join('')}<h3>Advisory cycles</h3><ul>${stats.cycles.map(c => `<li>${esc(c.handles.map(publicText).join(' → '))} → ${esc(publicText(c.handles[0]))}: ${esc(display(BigInt(c.amount)))} per leg · ${esc(publicText(c.evidence_group))} · advisory_netting_ready</li>`).join('') || '<li>No reciprocal or three-party cycles recorded.</li>'}</ul><p class="honesty">${esc(publicText(stats.evidence_honesty_notice))}</p></section>
</article></main><footer class="foot"><p>${TAB_VOUCHER_PROTOCOL}</p></footer></body></html>`;
}

export function createTabResponse(pilot, query, {origin = 'https://valun.tech', isGitBillsHost = false, format = 'html', client} = {}) {
  if (!['html', 'json'].includes(format)) invalidQuery();
  const payload = {...buildTabStats(pilot, {origin}), simulator: simulate(query)};
  const body = format === 'json' ? JSON.stringify(payload).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
    : renderTabPage(payload, {query, origin, isGitBillsHost, client});
  return {status: 200, headers: format === 'json' ? TAB_JSON_HEADERS : TAB_HEADERS, body, payload};
}

function encodeHeaderJson(value) {
  return Buffer.from(canonical(value), 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeVoucherHeader(rawHeader) {
  if (typeof rawHeader !== 'string') fail('invalid_voucher', 'Tab voucher header must be text.');
  const trimmed = rawHeader.trim().replace(/^ValunTab\s+/i, '');
  if (!trimmed || trimmed.length > 16_384 || !/^[A-Za-z0-9_-]+$/.test(trimmed)) {
    fail('invalid_voucher', 'X-Valun-Tab header must be unpadded base64url JSON.');
  }
  const padded = trimmed + '='.repeat((4 - (trimmed.length % 4)) % 4);
  const bytes = Buffer.from(padded.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  let parsed;
  try { parsed = JSON.parse(bytes.toString('utf8')); }
  catch { fail('invalid_voucher', 'X-Valun-Tab header did not decode to valid JSON.'); }
  if (!plain(parsed)) fail('invalid_voucher', 'X-Valun-Tab voucher must be a plain JSON object.');
  return parsed;
}

export function buildTabAuditChallenge({network = NETWORK, origin = 'https://valun.tech', now = Date.now()} = {}) {
  const at = time(now);
  const cleanOrigin = originOf(origin);
  const challenge = {
    protocol: TAB_CHALLENGE_PROTOCOL,
    network,
    tab_id: `vtab_${randomBytes(8).toString('hex')}`,
    payee_handle: TAB_AUDIT_PAYEE,
    unit_price: TAB_AUDIT_UNIT_PRICE,
    mandate_cap: TAB_AUDIT_MANDATE_CAP,
    expires_at: new Date(at + 3600_000).toISOString(),
  };
  const payload = {
    status: 402,
    challenge,
    tool: TAB_AUDIT_TOOL_PROTOCOL,
    unit_price_display: display(TAB_AUDIT_UNIT_PRICE),
    mandate_cap_display: display(TAB_AUDIT_MANDATE_CAP),
    header: 'X-Valun-Tab',
    settlement_rails: ['zcash-shielded', 'zcash-testnet', 'lightning-regtest', 'ergo-testnet', 'testnet-ack'],
    docs_url: `${cleanOrigin}/tab`,
    zcash_url: `${cleanOrigin}/zcash`,
  };
  const headers = {
    ...TAB_JSON_HEADERS,
    'Access-Control-Allow-Origin': '*',
    'WWW-Authenticate': `ValunTab realm="${TAB_CHALLENGE_PROTOCOL}", network="${network}", payee="${TAB_AUDIT_PAYEE}", unit_price="${TAB_AUDIT_UNIT_PRICE}", mandate_cap="${TAB_AUDIT_MANDATE_CAP}"`,
  };
  return {status: 402, headers, payload};
}

export async function executeMeteredTabAudit(pilot, {voucherHeader, body, origin = 'https://valun.tech', now} = {}) {
  if (!plain(body)) fail('invalid_field', 'Request body must be a JSON object with a unified diff string.');
  if (typeof body.diff !== 'string' || !body.diff.trim()) fail('invalid_diff', 'Provide a non-empty unified diff string in `diff`.');
  if (Buffer.byteLength(body.diff, 'utf8') > TAB_AUDIT_MAX_DIFF_BYTES) {
    fail('diff_too_large', `Diff exceeds ${TAB_AUDIT_MAX_DIFF_BYTES} bytes.`);
  }
  const network = pilot?.network ?? NETWORK;
  const at = now ?? pilot?.now?.() ?? Date.now();
  const zcashAddr = typeof body.zcash_address === 'string' && body.zcash_address.trim() ? body.zcash_address.trim() : null;
  if (zcashAddr) {
    validateZcashShieldedAddress(zcashAddr, {allowTestnet: true});
    if (body.zcash_amount_zatoshi !== undefined) formatZatoshiToZec(body.zcash_amount_zatoshi);
  }
  const prMeta = {};
  if (typeof body.repo === 'string' && body.pr_number !== undefined) {
    prMeta.repo = body.repo;
    prMeta.pull_number = body.pr_number;
  }
  if (!voucherHeader) {
    const ch = buildTabAuditChallenge({network, origin, now: at});
    return {status: 402, headers: ch.headers, body: ch.payload};
  }
  const voucher = decodeVoucherHeader(voucherHeader);
  if (voucher.payee_handle !== TAB_AUDIT_PAYEE) {
    fail('wrong_payee', `This endpoint requires payee_handle "${TAB_AUDIT_PAYEE}".`, 402);
  }
  if (!whole(voucher.unit_price, TAB_AUDIT_UNIT_PRICE, 1_000_000_000) || !whole(voucher.cumulative_amount, TAB_AUDIT_UNIT_PRICE, 1_000_000_000_000)) {
    fail('underpriced_voucher', `Minimum unit_price is ${TAB_AUDIT_UNIT_PRICE} micro-Credits (0.05 Credits).`, 402);
  }
  // Run deterministic diff audit before mutating tab storage so malformed prMeta/diff never burns call_seq.
  const audit = auditPrDiff(body.diff, prMeta);
  const settled = await settleTabVoucher(pilot, voucher, at);
  const result = {
    protocol: TAB_AUDIT_TOOL_PROTOCOL,
    tool: 'deterministic_pr_diff_audit',
    audit,
  };
  if (zcashAddr) {
    const zatoshi = Number.isSafeInteger(body.zcash_amount_zatoshi) ? body.zcash_amount_zatoshi : settled.tab.cumulative_amount;
    result.zcash_zip321 = buildZcashZip321Uri({
      address: zcashAddr,
      amount_zatoshi: zatoshi,
      network,
      kind: 'tab_settlement',
      ref_id: settled.tab.tab_id,
      commitment_sha256: settled.tab.statement_sha256,
      label: `Valun tab ${settled.tab.tab_id}`,
      allowTestnet: true,
    });
  }
  const deliverable_sha256 = sha256(canonical(result));
  const receipt = {
    protocol: 'valun-deliverable/1',
    network: settled.tab.network,
    tab_id: settled.tab.tab_id,
    call_seq: settled.tab.call_seq,
    cumulative_amount: settled.tab.cumulative_amount,
    deliverable_sha256,
  };
  const headers = {
    ...TAB_JSON_HEADERS,
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Expose-Headers': 'X-Valun-Deliverable, WWW-Authenticate',
    'X-Valun-Deliverable': encodeHeaderJson(receipt),
  };
  return {
    status: 200,
    headers,
    body: {
      status: 200,
      ok: true,
      result,
      receipt,
      tab: settled.tab,
      delta_amount: settled.delta_amount,
      cycles: settled.cycles,
      tracker_mutated: false,
      meaning: settled.meaning,
    },
  };
}
