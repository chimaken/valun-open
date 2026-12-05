// Signed cumulative call vouchers. Recording one is local accounting, not a Basis
// set-off, a proof of delivered work, or reserve settlement. Routes live elsewhere.
import {randomBytes} from 'node:crypto';
import {schnorrVerify, fromHex, utf8} from '../../public/verify.js';
import {PilotError, canonical, canonicalAscii, sha256, safeTechnicalText, NETWORK} from './core.mjs';
import {creditsText, formatCredits} from './presentment.mjs';
import {SCALE} from './units.mjs';
import {authorWhoRuns} from './market.mjs';
import {portableCoveredAmount, qualifies as qualifiesFirstLight, normOp as normalizeOperator} from './first-light.mjs';
import {productNav} from './product-nav.mjs';
import {auditPrDiff} from './gitbills-audit.mjs';
import {buildZcashZip321Uri, validateZcashShieldedAddress, formatZatoshiToZec} from './zcash.mjs';

export const TAB_VOUCHER_PROTOCOL = 'valun-tab-voucher/1';
export const TAB_CHALLENGE_PROTOCOL = 'valun-tab-challenge/1';
export const CLAIM_SPEND_PROTOCOL = 'valun-claim-spend/1';
export const CLAIM_KINDS = Object.freeze(['endorsement_chain', 'backed_deal_transfer']);
export const CLAIM_NONCE_RE = /^vcls_[0-9a-f]{16}$/;
export const TAB_AUDIT_TOOL_PROTOCOL = 'valun-tabs-audit/1';
export const TAB_DEEP_AUDIT_PROTOCOL = 'valun-tabs-deep-audit/1';
export const TAB_AUDIT_PAYEE = 'valun-auditor';
export const TAB_DEEP_AUDIT_PAYEE = 'house-opus-auditor';
export const TAB_AUDIT_UNIT_PRICE = 50_000;        // 0.05 Credits (micro-Credits)
export const TAB_DEEP_AUDIT_UNIT_PRICE = 250_000;  // 0.25 Credits (micro-Credits)
export const TAB_AUDIT_MANDATE_CAP = 5_000_000;    // 5 Credits (micro-Credits)
export const TAB_AUDIT_MAX_DIFF_BYTES = 65_536;
export const TAB_DEEP_AUDIT_MAX_DIFF_BYTES = 32_768;
export const TAB_DEEP_JOB_RE = /^vda_[0-9a-f]{16}$/;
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
const CLAIM_SPEND_FIELDS = ['protocol', 'network', 'claim_kind', 'claim_id', 'issuer_handle', 'spender_handle',
  'spender_pubkey', 'payee_handle', 'backer_handle', 'amount_micro_credits', 'consideration_micro_credits',
  'deliverable_sha256', 'nonce', 'expires_at', 'signature'];
const ENDORSE_CHAIN_ID_RE = /^vend_[0-9a-f]{16}$/;
const BASIS_TRANSFER_ID_RE = /^[A-Za-z0-9_-]{4,64}$/;
const MAX_CLAIM_REDEMPTIONS = 2000;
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
const publicText = v => safeTechnicalText(v, 1500);
const display = n => SCALE === CREDIT_SCALE ? creditsText(n) : formatCredits(n, {scale: CREDIT_SCALE});
// RT61-02: Strict handle lookup only (never fall back to participant ID map keys).
const participant = (pilot, handle) => Object.values(pilot?.s?.participants ?? {}).find(p => p?.handle === handle) ?? null;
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
    if (p) {
      if (p.status === 'revoked' || p.status === 'awaiting_agent' || !p.pubkey
        || (Array.isArray(p.past_pubkeys) && p.past_pubkeys.includes(voucher.payer_pubkey))) {
        fail('frozen_key', 'This participant signing key is revoked or inactive.', 409);
      }
      if (p.pubkey !== voucher.payer_pubkey) fail('key_mismatch', 'The payer key must match the enrolled participant.', 409);
    }
    const previous = pilot.s.agent_tabs, had = Object.hasOwn(pilot.s, 'agent_tabs');
    if (previous !== undefined && !plain(previous)) fail('tab_unavailable', 'Tab storage is unavailable.', 503);
    const working = {...(previous ?? {})};
    const existing = Object.hasOwn(working, voucher.tab_id) ? working[voucher.tab_id] : null;
    if (existing) {
      if (['payer_handle', 'payee_handle', 'payer_pubkey'].some(k => existing[k] !== voucher[k]))
        fail('tab_identity_mismatch', 'A tab cannot change its payer, payee or signing key.', 409);
      if (voucher.call_seq <= existing.call_seq || voucher.cumulative_amount <= existing.cumulative_amount)
        fail('stale_voucher', 'Both call sequence and cumulative amount must strictly increase.', 409);
    } else if (Object.keys(working).length >= MAX_TABS) {
      // RT61-11: Evict expired tabs before returning 503 tabs_full.
      for (const [tid, rec] of Object.entries(working)) {
        if (rec?.expires_at && utcTime(rec.expires_at) <= at) delete working[tid];
      }
      if (Object.keys(working).length >= MAX_TABS) fail('tabs_full', 'The tab record limit has been reached.', 503);
    }
    const delta = voucher.cumulative_amount - (existing?.cumulative_amount ?? 0);
    const record = {...voucher, protocol: TAB_VOUCHER_PROTOCOL, delta_amount: delta,
      statement_sha256: sha256(tabVoucherStatement(voucher)), settled_at: new Date(at).toISOString(), status: 'settled'};
    pilot.s.agent_tabs = {...working, [voucher.tab_id]: record};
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
  const js = "import { withValunTab } from '@fitzdoud/valun/tab';\nconst paidTool = withValunTab(handler, { payee_handle: 'your-handle', unit_price: 50000, mandate_cap: 10000000, payerPublicKey });\nconst answer = await paidTool(input, { headers }); // 402 + challenge until a valid X-Valun-Tab voucher";
  const py = "from valun.tab import with_valun_tab\npaid_tool = with_valun_tab(handler, payer_public_key=payer_pubkey, payee_handle='your-handle', unit_price=50000, mandate_cap=10000000)\nanswer = paid_tool(value, {'headers': headers})  # 402 + challenge until a valid voucher";
  const ogImg = `${origin}/${isGitBillsHost ? 'gitbills-og.png' : 'og.png'}`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><title>Agent Tabs · ${brand}</title><meta name="description" content="Metered HTTP 402 agent tabs and transferable backed-claim redemptions (X-Valun-Tab and X-Valun-Claim)."><link rel="canonical" href="${esc(origin)}/tab"><meta property="og:type" content="website"><meta property="og:site_name" content="${brand}"><meta property="og:title" content="Agent Tabs &amp; 402 Transferable Claims · ${brand}"><meta property="og:description" content="Pay HTTP 402 endpoints with a direct signed tab (X-Valun-Tab) or spend a third-party backed claim (X-Valun-Claim)."><meta property="og:url" content="${esc(origin)}/tab"><meta property="og:image" content="${esc(ogImg)}"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:image" content="${esc(ogImg)}"><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css"></head><body><a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${productNav('/tab')}</nav></header>
<main id="main" class="wrap bill index"><article class="bill-card index-card"><div class="bill-head"><p class="eyebrow">${TAB_VOUCHER_PROTOCOL}</p><h1>Agent calls. One signed tab. Zero card.</h1><p>Authorize cumulative work inside a signed cap. Present the latest voucher, spend earned micro-task Credits on instant deterministic or <strong>Frontier Claude Opus Deep Security Audits</strong>, endorse &amp; circulate Credits at <a href="/circulate">/circulate</a>, or build a private net-residual request for <a href="/zcash">Zcash Orchard</a> (Lightning and Ergo exits have run only as the operator's bounded mainnet trials: <a href="/pilot/v1/mainnet-proofs">proofs</a>).</p><p>1 Credit = 1,000,000 micro-Credits. Recording a voucher moves no reserve funds.</p></div>
<section><h2>Try a Live 402 Metered Audit Right Now (Zero Signup · Two Tiers · Direct Tab or Transferable Claim)</h2><p>Call <code>POST ${esc(origin)}/pilot/v1/tabs/tools/audit</code> without payment to receive a live <code>HTTP 402 Payment Required</code> challenge — <strong>Fast Tier</strong> (<code>0.05 Credits</code>, synchronous deterministic vulnerability &amp; boundary audit) or <strong>Deep Frontier Tier</strong> (<code>0.25 Credits</code>, queued for live flat-quota Claude Opus adversarial review with signed <code>valun-deliverable/1</code> receipt). Pay with either a direct bilateral voucher (<code>X-Valun-Tab</code>) OR spend a third-party backed claim you hold from Issuer A (<code>X-Valun-Claim</code>, <code>${CLAIM_SPEND_PROTOCOL}</code>, live ledger at <a href="/pilot/v1/tabs/claims"><code>/pilot/v1/tabs/claims</code></a>):</p><pre class="bill-cmd"><code>npx --yes @fitzdoud/valun@0.9.15 tab call ${esc(origin)}/pilot/v1/tabs/tools/audit --demo-diff
npx --yes @fitzdoud/valun@0.9.15 tab call ${esc(origin)}/pilot/v1/tabs/tools/audit --deep --demo-diff --wait
npx --yes @fitzdoud/valun@0.9.15 tab call ${esc(origin)}/pilot/v1/tabs/tools/audit --claim-id vend_0123456789abcdef --issuer alice-agent --demo-diff</code></pre><p>Fast tier checks secret leaks, Trojan Source bidi, skipped tests, eval/exec, shell/SQL injection sinks, prototype pollution, SSRF redirects, unpinned GitHub Actions, and ReDoS patterns in &lt;50ms. Deep tier runs full adversarial frontier model review with zero API key and zero credit card.</p></section>
<section><h2>Three lines at the boundary</h2><p>Shipped in valun 0.9.15 (server side): wrap a tool so it answers <code>402</code> with a challenge until the caller presents a valid cumulative voucher (<code>X-Valun-Tab</code>) or transferable backed claim (<code>X-Valun-Claim</code>); callers sign vouchers or claim spends with <code>TabClient</code> or the CLI above. Select a block to copy.</p><h3>JavaScript</h3><pre class="bill-cmd"><code>${esc(js)}</code></pre><h3>Python</h3><pre class="bill-cmd"><code>${esc(py)}</code></pre></section>
<section><h2>402 Payment Required · wire flow</h2><pre class="bill-cmd"><code>Agent → service: request work
Service → agent: 402 Payment Required (${TAB_CHALLENGE_PROTOCOL})
Agent: approve price + cap; sign cumulative voucher
Agent → service: retry with ${TAB_VOUCHER_PROTOCOL}
Service: verify signature, identity, expiry, sequence and cap
Service → clearing: record latest voucher; review advisory cycles</code></pre><p>The challenge is an integration contract. A deliverable hash commits to bytes; it does not verify their quality or delivery. A backer handle alone creates no guarantee.</p></section>
<section><h2>Voucher simulator</h2><form method="get" action="/tab"><label for="calls">Calls</label><input id="calls" name="calls" type="number" min="1" max="1000000000" step="1" value="${s.calls}" required><label for="unit_price">Micro-Credits per call</label><input id="unit_price" name="unit_price" type="number" min="1" max="1000000000" step="1" value="${s.unit_price}" required><label for="cap">Mandate cap · micro-Credits</label><input id="cap" name="cap" type="number" min="1" max="1000000000000" step="1" value="${s.cap}" required><button type="submit">Simulate voucher</button></form><p>${s.accepted_calls} calls fit; ${s.blocked_calls} calls blocked by the cap. Cumulative voucher: ${esc(display(BigInt(s.cumulative_amount)))}.</p><p>Illustrative only. No voucher is signed, saved or counted in live activity.</p></section>
<section><h2>Live Tab Clearing &amp; Auto-Netting</h2>${groups.map(([k, title]) => table(k, title)).join('')}<h3>Advisory cycles</h3><ul>${stats.cycles.map(c => `<li>${esc(c.handles.map(publicText).join(' → '))} → ${esc(publicText(c.handles[0]))}: ${esc(display(BigInt(c.amount)))} per leg · ${esc(publicText(c.evidence_group))} · advisory_netting_ready</li>`).join('') || '<li>No reciprocal or three-party cycles recorded.</li>'}</ul><p class="honesty">${esc(publicText(stats.evidence_honesty_notice))}</p></section>
${stats.claim_redemptions ? `<section><h2>Transferable Backed-Claim Redemptions (<code>${CLAIM_SPEND_PROTOCOL}</code> · A → B → C)</h2><p>Independent: <strong>${count(stats.claim_redemptions.independent?.redemption_count)}</strong> (${count(stats.claim_redemptions.independent?.basis_transfer_verified_count)} Basis-verified) · Operator/Team: <strong>${count(stats.claim_redemptions.operator_and_team?.redemption_count)}</strong> · Unclassified: <strong>${count(stats.claim_redemptions.unknown?.redemption_count)}</strong> · Live JSON: <a href="/pilot/v1/tabs/claims"><code>/pilot/v1/tabs/claims</code></a>.</p><p class="honesty">${esc(publicText(stats.claim_redemptions.evidence_honesty_notice))}</p></section>` : ''}
</article></main><footer class="foot"><p>${TAB_VOUCHER_PROTOCOL}</p></footer></body></html>`;
}

export function createTabResponse(pilot, query, {origin = 'https://valun.tech', isGitBillsHost = false, format = 'html', client} = {}) {
  if (!['html', 'json'].includes(format)) invalidQuery();
  const payload = {...buildTabStats(pilot, {origin}), claim_redemptions: buildClaimRedemptionStats(pilot, {origin}), simulator: simulate(query)};
  const body = format === 'json' ? JSON.stringify(payload).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
    : renderTabPage(payload, {query, origin, isGitBillsHost, client});
  return {status: 200, headers: format === 'json' ? TAB_JSON_HEADERS : TAB_HEADERS, body, payload};
}

function encodeHeaderJson(value) {
  return Buffer.from(canonicalAscii(value), 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeVoucherHeader(rawHeader) {
  if (typeof rawHeader !== 'string') fail('invalid_voucher', 'Tab voucher header must be text.', 402);
  const trimmed = rawHeader.trim().replace(/^ValunTab\s+/i, '');
  if (!trimmed || trimmed.length > 16_384 || trimmed.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(trimmed)) {
    fail('invalid_voucher', 'X-Valun-Tab header must be unpadded base64url JSON.', 402);
  }
  const padded = trimmed + '='.repeat((4 - (trimmed.length % 4)) % 4);
  const bytes = Buffer.from(padded.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  if (bytes.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') !== trimmed) {
    fail('invalid_voucher', 'Non-canonical base64url X-Valun-Tab header.', 402);
  }
  let textStr;
  try { textStr = new TextDecoder('utf-8', {fatal: true}).decode(bytes); }
  catch { fail('invalid_voucher', 'X-Valun-Tab header is not valid UTF-8.', 402); }
  let parsed;
  try { parsed = JSON.parse(textStr); }
  catch { fail('invalid_voucher', 'X-Valun-Tab header did not decode to valid JSON.', 402); }
  if (!plain(parsed)) fail('invalid_voucher', 'X-Valun-Tab voucher must be a plain JSON object.', 402);
  if (encodeHeaderJson(parsed) !== trimmed) {
    fail('invalid_voucher', 'X-Valun-Tab header must contain canonical JSON.', 402);
  }
  return parsed;
}

// RT61-13: Strictly linear-time O(N) static rules (no overlapping/nested .* backtracking).
const DEEP_STATIC_RULES = Object.freeze([
  ['dangerous_eval_or_exec', 'high', /\b(?:eval|new[ \t]+Function|vm\.runInNewContext|execSync|child_process\.exec)[ \t]*\(/],
  ['shell_command_interpolation', 'high', /\b(?:exec|spawn|system|popen)[ \t]*\([^()\n]{0,200}(?:\$\{|\+[ \t]*[a-zA-Z_]|shell[ \t]*:[ \t]*true|shell[ \t]*=[ \t]*True)/],
  ['prototype_pollution_sink', 'high', /\b(?:__proto__|constructor\.prototype|Object\.assign[ \t]*\([ \t]*\{[ \t]*\}[ \t]*,[ \t]*JSON\.parse)/],
  ['unsafe_sql_interpolation', 'high', /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,200}(?:\$\{|['"][ \t]*\+[ \t]*[a-zA-Z_])/i],
  ['unpinned_github_action', 'medium', /^[ \t]*(?:-[ \t]*)?uses:[ \t]*[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@(?:main|master|head|latest|v\d+(?:\.\d+)*)[ \t]*$/i],
  ['insecure_http_fetch_or_redirect', 'medium', /\bfetch[ \t]*\([ \t]*(?:`http:\/\/|['"]http:\/\/|req\.|user|input)/i],
  ['hardcoded_secret_or_jwt', 'high', /(?:eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|(?:api[_-]?key|secret|password)[ \t]*[:=][ \t]*['"][A-Za-z0-9_\-/+=]{16,}['"])/i],
  ['redos_nested_quantifier', 'medium', /\/[^/\n]{0,80}\([^()\n]{1,60}[+*][^()\n]{0,60}\)[+*]/],
]);
const MAX_DEEP_JOBS = 100;
const MAX_QUEUED_PER_PAYER = 10;
const DEEP_JOB_EXPIRY_MS = 24 * 3600_000;
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const SEV_RANK = Object.freeze({critical: 0, high: 1, medium: 2, low: 3, info: 4});

export function runDeepStaticSignals(diffText) {
  const lines = String(diffText || '').split('\n');
  let currentFile = null;
  let inHunk = false;
  let oldRem = 0;
  let newRem = 0;
  const collected = [];
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    if (line.startsWith('diff --git ')) { inHunk = false; oldRem = 0; newRem = 0; continue; }
    if (!inHunk || (oldRem <= 0 && newRem <= 0)) {
      if (line.startsWith('+++ b/')) { currentFile = line.slice(6).trim().slice(0, 200); inHunk = false; continue; }
      if (line.startsWith('--- ')) { inHunk = false; continue; }
    }
    if (line.startsWith('@@ ')) {
      const m = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (m) {
        oldRem = m[2] === undefined ? 1 : Number(m[2]);
        newRem = m[4] === undefined ? 1 : Number(m[4]);
        inHunk = true;
      } else {
        inHunk = false;
      }
      continue;
    }
    if (inHunk) {
      if (line.startsWith('+')) {
        newRem--;
        const added = line.slice(1).slice(0, 1024);
        for (const [rule, severity, re] of DEEP_STATIC_RULES) {
          if (re.test(added)) {
            collected.push({rule, severity, file: currentFile, diff_line: i + 1});
            if (collected.length >= 256) break;
          }
        }
        if (collected.length >= 256) break;
      } else if (line.startsWith('-')) {
        oldRem--;
      } else if (line.startsWith(' ') || (line === '' && i < lines.length - 1 && (oldRem > 0 || newRem > 0))) {
        oldRem--;
        newRem--;
      } else if (line !== '\\ No newline at end of file') {
        inHunk = false;
      }
    }
  }
  collected.sort((a, b) => (SEV_RANK[a.severity] ?? 4) - (SEV_RANK[b.severity] ?? 4) || a.diff_line - b.diff_line);
  const signals = collected.slice(0, 64);
  const score = Math.min(100, signals.reduce((acc, s) => acc + (s.severity === 'high' || s.severity === 'critical' ? 25 : 10), 0));
  return {
    signal_count: signals.length,
    risk_score: score,
    signals,
  };
}

export function buildTabAuditChallenge({network = NETWORK, origin = 'https://valun.tech', now = Date.now(), tier = 'fast', payeeHandle = null} = {}) {
  const at = time(now);
  const cleanOrigin = originOf(origin);
  const isDeep = tier === 'deep';
  const unitPrice = isDeep ? TAB_DEEP_AUDIT_UNIT_PRICE : TAB_AUDIT_UNIT_PRICE;
  const payee = matches(HANDLE, payeeHandle) ? payeeHandle : (isDeep ? TAB_DEEP_AUDIT_PAYEE : TAB_AUDIT_PAYEE);
  const challenge = {
    protocol: TAB_CHALLENGE_PROTOCOL,
    network,
    tab_id: `vtab_${randomBytes(8).toString('hex')}`,
    payee_handle: payee,
    unit_price: unitPrice,
    mandate_cap: TAB_AUDIT_MANDATE_CAP,
    expires_at: new Date(at + 3600_000).toISOString(),
  };
  const claimChallenge = {
    protocol: CLAIM_SPEND_PROTOCOL,
    network,
    payee_handle: payee,
    min_amount_micro_credits: unitPrice,
    accepted_claim_modes: [...CLAIM_KINDS],
    header: 'X-Valun-Claim',
    expires_at: challenge.expires_at,
  };
  const payload = {
    status: 402,
    tier: isDeep ? 'deep' : 'fast',
    challenge,
    claim_challenge: claimChallenge,
    tool: isDeep ? TAB_DEEP_AUDIT_PROTOCOL : TAB_AUDIT_TOOL_PROTOCOL,
    unit_price_display: display(unitPrice),
    mandate_cap_display: display(TAB_AUDIT_MANDATE_CAP),
    header: 'X-Valun-Tab',
    transferable_claim_header: 'X-Valun-Claim',
    accepted_claim_modes: [...CLAIM_KINDS],
    settlement_rails: ['zcash-shielded', 'zcash-testnet', 'lightning-regtest', 'ergo-testnet', 'testnet-ack'],
    docs_url: `${cleanOrigin}/tab`,
    circulate_url: `${cleanOrigin}/circulate`,
    claims_url: `${cleanOrigin}/pilot/v1/tabs/claims`,
    zcash_url: `${cleanOrigin}/zcash`,
  };
  const headers = {
    ...TAB_JSON_HEADERS,
    'Access-Control-Allow-Origin': '*',
    'WWW-Authenticate': `ValunTab realm="${TAB_CHALLENGE_PROTOCOL}", network="${network}", tier="${isDeep ? 'deep' : 'fast'}", payee="${payee}", unit_price="${unitPrice}", mandate_cap="${TAB_AUDIT_MANDATE_CAP}"`,
  };
  return {status: 402, headers, payload};
}

function publicDeepJob(pilot, job, origin = 'https://valun.tech') {
  const cleanOrigin = originOf(origin);
  const evidenceGroup = groupFor(pilot, [job.payer_handle, job.payee_handle]);
  const buyerEvidenceGroup = groupFor(pilot, [job.payer_handle]);
  return {
    protocol: TAB_DEEP_AUDIT_PROTOCOL,
    job_id: job.job_id,
    status: job.status,
    tier: 'deep',
    tab_id: job.tab_id,
    payer_handle: publicText(job.payer_handle),
    payee_handle: publicText(job.payee_handle),
    amount_micro_credits: job.amount_micro_credits,
    amount_display: display(job.amount_micro_credits),
    diff_sha256: job.diff_sha256,
    diff_bytes: job.diff_bytes,
    repo: job.repo ? publicText(job.repo) : null,
    pr_number: job.pr_number ?? null,
    focus: job.focus ? publicText(job.focus) : null,
    queued_at: job.queued_at,
    fulfilled_at: job.fulfilled_at ?? null,
    pre_audit: job.pre_audit,
    deep_report: job.deep_report ?? null,
    deliverable_sha256: job.deliverable_sha256 ?? null,
    evidence_group: evidenceGroup,
    buyer_evidence_group: buyerEvidenceGroup,
    poll_url: `${cleanOrigin}/pilot/v1/tabs/tools/deep-audit/${job.job_id}`,
    tracker_mutated: false,
  };
}

export function buildDeepAuditStats(pilot, {origin = 'https://valun.tech'} = {}) {
  const cleanOrigin = originOf(origin);
  const jobs = Object.values(pilot?.s?.deep_audit_jobs ?? {})
    .filter(j => plain(j) && matches(TAB_DEEP_JOB_RE, j.job_id))
    .map(j => publicDeepJob(pilot, j, cleanOrigin))
    .sort((a, b) => cmp(b.queued_at || '', a.queued_at || '') || cmp(a.job_id, b.job_id));
  const completed = jobs.filter(j => j.status === 'completed');
  return {
    protocol: TAB_DEEP_AUDIT_PROTOCOL,
    default_payee: TAB_DEEP_AUDIT_PAYEE,
    unit_price: TAB_DEEP_AUDIT_UNIT_PRICE,
    unit_price_display: display(TAB_DEEP_AUDIT_UNIT_PRICE),
    queued_count: jobs.filter(j => j.status === 'queued').length,
    completed_count: completed.length,
    operator_and_team_completed: completed.filter(j => j.evidence_group === 'operator_and_team').length,
    independent_completed: completed.filter(j => j.evidence_group === 'independent').length,
    external_buyer_completed: completed.filter(j => j.buyer_evidence_group === 'independent').length,
    recent_jobs: jobs.slice(0, 12),
    tracker_mutated: false,
  };
}

export function getDeepAuditJob(pilot, jobId, {origin = 'https://valun.tech'} = {}) {
  if (!matches(TAB_DEEP_JOB_RE, jobId)) fail('invalid_job_id', 'job_id must match vda_<16hex>.');
  const job = Object.hasOwn(pilot?.s?.deep_audit_jobs ?? {}, jobId) ? pilot.s.deep_audit_jobs[jobId] : null;
  if (!job) fail('not_found', 'Deep audit job not found.', 404);
  return publicDeepJob(pilot, job, origin);
}

export function listDeepAuditQueue(pilot, worker, {origin = 'https://valun.tech', offset = 0, limit = 25} = {}) {
  if (!worker || !matches(HANDLE, worker.handle)) fail('unauthorized', 'Authenticated enrolled Valun worker required.', 401);
  const cleanOrigin = originOf(origin);
  const off = Number.isSafeInteger(offset) && offset >= 0 ? offset : 0;
  const lim = Number.isSafeInteger(limit) && limit >= 1 ? Math.min(limit, 100) : 25;
  const allPending = Object.values(pilot?.s?.deep_audit_jobs ?? {})
    .filter(j => plain(j) && j.status === 'queued' && j.payee_handle === worker.handle)
    .sort((a, b) => cmp(a.queued_at || '', b.queued_at || ''));
  const pending = allPending
    .slice(off, off + lim)
    .map(j => ({
      ...publicDeepJob(pilot, j, cleanOrigin),
      diff: j.diff,
    }));
  return {
    protocol: TAB_DEEP_AUDIT_PROTOCOL,
    worker_handle: worker.handle,
    pending_count: pending.length,
    total_pending_count: allPending.length,
    offset: off,
    jobs: pending,
  };
}

export async function fulfillDeepAuditJob(pilot, worker, jobId, body, {origin = 'https://valun.tech', now} = {}) {
  if (!worker || !matches(HANDLE, worker.handle)) fail('unauthorized', 'Authenticated enrolled Valun worker required.', 401);
  if (!matches(TAB_DEEP_JOB_RE, jobId)) fail('invalid_job_id', 'job_id must match vda_<16hex>.');
  if (!plain(body)) fail('invalid_field', 'Fulfillment payload must be a JSON object.');
  if (!plain(pilot?.s) || typeof pilot.save !== 'function') fail('tab_unavailable', 'Deep audit storage is unavailable.', 503);
  const modelLabel = publicText(String(body.model_label || '')).trim().slice(0, 80);
  if (!modelLabel) fail('invalid_field', 'model_label is required (e.g. claude-opus-4-6-flat-quota).');
  const verdict = ['clean', 'findings_detected', 'critical_risk'].includes(body.verdict) ? body.verdict : null;
  if (!verdict) fail('invalid_field', 'verdict must be clean, findings_detected, or critical_risk.');
  const summary = publicText(String(body.summary || '')).trim().slice(0, 1500);
  if (!summary) fail('invalid_field', 'summary is required.');
  const rawFindings = Array.isArray(body.findings) ? body.findings.slice(0, 25) : [];
  const findings = rawFindings.map(f => {
    if (!plain(f)) fail('invalid_field', 'Each finding must be a JSON object.');
    const sev = SEVERITIES.has(String(f.severity || '').toLowerCase()) ? String(f.severity).toLowerCase() : 'info';
    return {
      severity: sev,
      title: publicText(String(f.title || 'Finding')).trim().slice(0, 160),
      file: f.file ? publicText(String(f.file)).trim().slice(0, 200) : null,
      detail: publicText(String(f.detail || '')).trim().slice(0, 800),
      recommendation: publicText(String(f.recommendation || '')).trim().slice(0, 600),
    };
  });
  const recommendations = Array.isArray(body.patch_recommendations)
    ? body.patch_recommendations.slice(0, 10).map(x => publicText(String(x || '')).trim().slice(0, 400)).filter(Boolean)
    : [];
  const severityCounts = {critical: 0, high: 0, medium: 0, low: 0, info: 0};
  for (const f of findings) severityCounts[f.severity]++;

  return serial(pilot, async () => {
    const existing = Object.hasOwn(pilot.s.deep_audit_jobs ?? {}, jobId) ? pilot.s.deep_audit_jobs[jobId] : null;
    if (!existing) fail('not_found', 'Deep audit job not found.', 404);
    if (existing.payee_handle !== worker.handle) {
      fail('forbidden', `Only assigned payee "${existing.payee_handle}" may fulfill this deep audit job.`, 403);
    }
    if (existing.status === 'completed') fail('already_fulfilled', 'This deep audit job is already completed.', 409);
    const at = time(now ?? pilot?.now?.() ?? Date.now());
    const deepReport = {
      protocol: TAB_DEEP_AUDIT_PROTOCOL,
      job_id: jobId,
      diff_sha256: existing.diff_sha256,
      worker_handle: worker.handle,
      model_label: modelLabel,
      verdict,
      summary,
      severity_counts: severityCounts,
      findings,
      patch_recommendations: recommendations,
      fulfilled_at: new Date(at).toISOString(),
    };
    const deliverableSha = sha256(canonicalAscii(deepReport));
    const previous = pilot.s.deep_audit_jobs;
    const updated = {
      ...existing,
      status: 'completed',
      fulfilled_at: deepReport.fulfilled_at,
      deep_report: deepReport,
      deliverable_sha256: deliverableSha,
      diff: undefined, // Drop raw untrusted diff after fulfillment to minimize retention.
    };
    pilot.s.deep_audit_jobs = {...previous, [jobId]: updated};
    try { await pilot.save(); }
    catch (err) { pilot.s.deep_audit_jobs = previous; throw err; }
    return publicDeepJob(pilot, updated, origin);
  });
}

export function claimSpendStatement(c) {
  return [
    CLAIM_SPEND_PROTOCOL,
    c.network,
    c.claim_kind,
    c.claim_id,
    c.issuer_handle,
    c.spender_handle,
    c.payee_handle,
    c.backer_handle || 'none',
    c.amount_micro_credits,
    c.consideration_micro_credits,
    String(c.deliverable_sha256 ?? '').toLowerCase(),
    c.nonce,
    c.expires_at,
  ].join('\n');
}

export function verifyClaimSpend(claim, {network = NETWORK, now = Date.now()} = {}) {
  const bad = (msg = 'Provide a closed, signed valun-claim-spend/1 object with valid fields and bounds.') => fail('invalid_claim_spend', msg, 400);
  if (!plain(claim) || Reflect.ownKeys(claim).some(k => !CLAIM_SPEND_FIELDS.includes(k)
    || !Object.hasOwn(Object.getOwnPropertyDescriptor(claim, k), 'value'))
    || CLAIM_SPEND_FIELDS.some(k => k !== 'backer_handle' && !Object.hasOwn(claim, k))) bad();
  const c = {...claim};
  if (c.protocol !== CLAIM_SPEND_PROTOCOL) bad(`protocol must be ${CLAIM_SPEND_PROTOCOL}.`);
  if (typeof network !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(network) || c.network !== network) {
    fail('wrong_network', 'Claim spend network must match this server.');
  }
  if (!CLAIM_KINDS.includes(c.claim_kind)) bad(`claim_kind must be one of: ${CLAIM_KINDS.join(', ')}.`);
  const idRe = c.claim_kind === 'endorsement_chain' ? ENDORSE_CHAIN_ID_RE : BASIS_TRANSFER_ID_RE;
  if (!matches(idRe, c.claim_id)) bad('Invalid claim_id for the specified claim_kind.');
  if (!matches(HANDLE, c.issuer_handle) || !matches(HANDLE, c.spender_handle) || !matches(HANDLE, c.payee_handle)) {
    bad('issuer_handle, spender_handle, and payee_handle must be valid Valun handles.');
  }
  // Strict A != B != C three-party non-circularity for transferable claim spending.
  if (c.issuer_handle === c.spender_handle || c.spender_handle === c.payee_handle || c.issuer_handle === c.payee_handle) {
    fail('circular_claim_parties', 'Transferable claim spend requires three distinct handles: issuer (A) != spender (B) != payee (C).', 400);
  }
  if (Object.hasOwn(c, 'backer_handle') && c.backer_handle !== 'none'
    && (!matches(HANDLE, c.backer_handle) || c.backer_handle === c.spender_handle)) {
    bad('backer_handle must be "none" or a valid handle distinct from spender_handle.');
  }
  if (!matches(KEY, c.spender_pubkey) || !matches(SIG, c.signature) || !matches(HASH, c.deliverable_sha256)
    || !matches(CLAIM_NONCE_RE, c.nonce)) {
    bad('spender_pubkey, signature, deliverable_sha256, and nonce (vcls_<16hex>) are required.');
  }
  if (!whole(c.amount_micro_credits, 1, 1_000_000_000_000)
    || !whole(c.consideration_micro_credits, 1, c.amount_micro_credits)) {
    bad('amount_micro_credits and consideration_micro_credits (<= amount_micro_credits) must be positive integers.');
  }
  const at = time(now), expires = utcTime(c.expires_at);
  if (!Number.isFinite(expires) || expires <= at || expires > at + MAX_LIFETIME) bad('expires_at must be a valid future UTC timestamp within 30 days.');
  const clean = {...c, backer_handle: c.backer_handle ?? 'none'};
  let verified = false;
  try { verified = schnorrVerify(fromHex(clean.spender_pubkey), utf8(claimSpendStatement(clean)), fromHex(clean.signature)).ok === true; }
  catch { /* malformed curve point */ }
  if (!verified) fail('invalid_signature', 'The spender Schnorr signature does not verify.', 403);
  return clean;
}

function decodeClaimHeader(rawHeader) {
  if (typeof rawHeader !== 'string') fail('invalid_claim_spend', 'Claim spend header must be text.', 402);
  const trimmed = rawHeader.trim().replace(/^ValunClaim\s+/i, '');
  if (!trimmed || trimmed.length > 16_384 || trimmed.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(trimmed)) {
    fail('invalid_claim_spend', 'X-Valun-Claim header must be unpadded base64url JSON.', 402);
  }
  const padded = trimmed + '='.repeat((4 - (trimmed.length % 4)) % 4);
  const bytes = Buffer.from(padded.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  if (bytes.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') !== trimmed) {
    fail('invalid_claim_spend', 'Non-canonical base64url X-Valun-Claim header.', 402);
  }
  let textStr;
  try { textStr = new TextDecoder('utf-8', {fatal: true}).decode(bytes); }
  catch { fail('invalid_claim_spend', 'X-Valun-Claim header is not valid UTF-8.', 402); }
  let parsed;
  try { parsed = JSON.parse(textStr); }
  catch { fail('invalid_claim_spend', 'X-Valun-Claim header did not decode to valid JSON.', 402); }
  if (!plain(parsed)) fail('invalid_claim_spend', 'X-Valun-Claim payload must be a plain JSON object.', 402);
  if (encodeHeaderJson(parsed) !== trimmed) {
    fail('invalid_claim_spend', 'X-Valun-Claim header must contain canonical JSON.', 402);
  }
  return parsed;
}

function hasActiveGuaranteeForIssuer(pilot, backerHandle, issuerHandle, minAmount = 1, at = Date.now()) {
  const b = participant(pilot, backerHandle), a = participant(pilot, issuerHandle);
  if (!b || !a || b.id === a.id) return false;
  const list = typeof pilot?.guarantees?.list === 'function'
    ? pilot.guarantees.list()
    : Object.values(pilot?.s?.guarantees ?? {});
  return list.some(g => {
    if (!plain(g) || g.state !== 'active' || g.backer !== b.id || g.issuer !== a.id) return false;
    if (!Number.isSafeInteger(g.terms?.cap?.amount) || g.terms.cap.amount < minAmount) return false;
    if (g.terms?.expires_at !== undefined && g.terms?.expires_at !== null) {
      const expMs = utcTime(g.terms.expires_at);
      if (!Number.isFinite(expMs) || expMs <= at) return false;
    }
    return true;
  });
}

function transferHasBacker(pilot, tr, backerHandle, issuerHandle, minAmount, at) {
  if (backerHandle === issuerHandle) return false;
  const b = participant(pilot, backerHandle);
  if (!b) return false;
  const gs = Array.isArray(tr?.portable_backing_at_transfer?.guarantees) ? tr.portable_backing_at_transfer.guarantees : null;
  if (gs && gs.length > 0) {
    const allG = pilot?.s?.guarantees ?? {};
    return gs.some(entry => {
      if (!plain(entry) || !(Number.isSafeInteger(entry.moving_covered_amount) && entry.moving_covered_amount > 0)) return false;
      if (entry.backer_handle === backerHandle || entry.backer === b.id) return true;
      const stored = entry.guarantee_id && Object.hasOwn(allG, entry.guarantee_id) ? allG[entry.guarantee_id] : null;
      return Boolean(stored && stored.backer === b.id);
    });
  }
  const anyStoredGuarantees = Object.keys(pilot?.s?.guarantees ?? {}).length > 0;
  if (anyStoredGuarantees) return hasActiveGuaranteeForIssuer(pilot, backerHandle, issuerHandle, minAmount, at);
  return true;
}

export async function settleTransferableClaimSpend(pilot, body, {minPrice = 1, requestedPayee = null, fixedPayee = null, requestSha = null, deepJobDraft = null, now} = {}) {
  const claim = verifyClaimSpend(body, {network: pilot?.network ?? NETWORK, now: now ?? pilot?.now?.() ?? Date.now()});
  // RT70-05: Enforce fixedPayee across BOTH endorsement_chain and backed_deal_transfer so callers cannot spoof payee_handle on /audit.
  const requiredPayee = fixedPayee || requestedPayee;
  if (requiredPayee && claim.payee_handle !== requiredPayee) {
    fail('wrong_payee', `This endpoint requires payee_handle "${requiredPayee}".`, 402);
  }
  if (claim.consideration_micro_credits < minPrice) {
    fail('underpriced_claim', `Minimum consideration for this tool is ${minPrice} micro-Credits (${display(minPrice)}).`, 402);
  }
  if (requestSha && claim.deliverable_sha256 !== requestSha) {
    fail('deliverable_mismatch', 'Claim spend deliverable_sha256 must match sha256(canonical({tier, diff_sha256, focus})).', 409);
  }
  if (!plain(pilot?.s) || typeof pilot.save !== 'function') fail('tab_unavailable', 'Claim redemption storage is unavailable.', 503);

  return serial(pilot, async () => {
    const at = time(now ?? pilot?.now?.() ?? Date.now());
    if (utcTime(claim.expires_at) <= at) fail('invalid_claim_spend', 'Claim spend expired before recording.', 400);
    const spender = participant(pilot, claim.spender_handle);
    if (!spender) fail('unenrolled_spender', `Enroll @${claim.spender_handle} before spending transferable claims.`, 403);
    if (spender.status === 'revoked' || spender.status === 'awaiting_agent' || !spender.pubkey
      || (Array.isArray(spender.past_pubkeys) && spender.past_pubkeys.includes(claim.spender_pubkey))) {
      fail('frozen_key', `@${claim.spender_handle} does not have an active enrolled signing key.`, 409);
    }
    if (spender.pubkey !== claim.spender_pubkey) {
      fail('key_mismatch', 'Spender public key must match the enrolled Valun participant.', 409);
    }

    const previous = pilot.s.claim_redemptions;
    const had = Object.hasOwn(pilot.s, 'claim_redemptions');
    if (previous !== undefined && !plain(previous)) fail('tab_unavailable', 'Claim redemption storage is unavailable.', 503);
    const working = {...(previous ?? {})};
    if (Object.hasOwn(working, claim.nonce)) {
      fail('replay_nonce', `Claim spend nonce ${claim.nonce} has already been redeemed.`, 409);
    }

    // H2 + RT70-01: Combine live redemptions with permanent non-evictable per-claim spent tombstones.
    // For endorsement_chain, balance deductions are scoped per (chain_id, hop_index) so partial spend at Hop k
    // followed by onward endorsement at Hop k+1 never double-subtracts Hop k's spend, while claimKey stays a permanent chain tombstone.
    const prevTotals = pilot.s.claim_spent_totals;
    const hadTotals = Object.hasOwn(pilot.s, 'claim_spent_totals');
    if (prevTotals !== undefined && !plain(prevTotals)) fail('tab_unavailable', 'Claim redemption storage is unavailable.', 503);
    const workingTotals = {...(prevTotals ?? {})};
    const claimKey = `${claim.claim_kind}:${claim.claim_id}`;

    const parseTombBig = key => {
      const raw = workingTotals[key];
      if (typeof raw === 'string' && /^[0-9]+$/.test(raw)) {
        try { return BigInt(raw); } catch { return 0n; }
      }
      return 0n;
    };

    let alreadySpentBig = 0n;
    let hopIndexForRecord = null;
    let hopTombKey = null;
    let maxClaimBig = 0n;
    let backingStatus = 'unbacked_claim_only';
    let basisTransferVerified = false;
    let portableCovered = 0;
    let countsTowardFirstLight = false;

    if (claim.claim_kind === 'endorsement_chain') {
      const chain = Object.hasOwn(pilot.s.endorse_chains ?? {}, claim.claim_id)
        ? pilot.s.endorse_chains[claim.claim_id]
        : null;
      const hops = Array.isArray(chain?.hops) ? chain.hops : [];
      if (!hops.length) fail('claim_not_found', `Endorsement chain ${claim.claim_id} not found.`, 404);
      const firstHop = hops[0], lastHop = hops[hops.length - 1];
      if (utcTime(lastHop.expires_at) <= at) fail('claim_expired', `Endorsement chain ${claim.claim_id} has expired.`, 409);
      if (firstHop.endorser_handle !== claim.issuer_handle) {
        fail('issuer_mismatch', `Chain ${claim.claim_id} origin issuer is "${firstHop.endorser_handle}", not "${claim.issuer_handle}".`, 409);
      }
      // RT70-05: Refuse spending non-payment vouch_pr standing hops directly as 402 compute payment, and refuse revoked origin issuers.
      if (lastHop.purpose === 'vouch_pr') {
        fail('vouch_hop_not_spendable', 'PR vouch hops (purpose=vouch_pr) are standing endorsements and cannot be spent directly on HTTP 402 tools.', 409);
      }
      const originIssuer = participant(pilot, firstHop.endorser_handle);
      if (originIssuer && originIssuer.status === 'revoked') {
        fail('revoked_issuer', `Origin issuer @${firstHop.endorser_handle} is revoked.`, 409);
      }
      if (lastHop.endorsee_handle !== claim.spender_handle) {
        fail('not_current_holder', `Only current chain holder "${lastHop.endorsee_handle}" may spend ${claim.claim_id}.`, 403);
      }
      hopIndexForRecord = lastHop.hop_index;
      hopTombKey = `${claimKey}:${lastHop.hop_index}`;
      let sumHopBig = 0n;
      for (const r of Object.values(working)) {
        if (plain(r) && r.claim_kind === 'endorsement_chain' && r.claim_id === claim.claim_id
          && (r.hop_index ?? 1) === lastHop.hop_index
          && Number.isSafeInteger(r.amount_micro_credits) && r.amount_micro_credits > 0) {
          sumHopBig += BigInt(r.amount_micro_credits);
        }
      }
      let hopTombBig = parseTombBig(hopTombKey);
      if (hopTombBig === 0n && lastHop.hop_index === 1 && !Object.hasOwn(workingTotals, hopTombKey)) {
        hopTombBig = parseTombBig(claimKey);
      }
      alreadySpentBig = hopTombBig > sumHopBig ? hopTombBig : sumHopBig;
      maxClaimBig = BigInt(lastHop.amount_micro_credits);
      if (alreadySpentBig + BigInt(claim.amount_micro_credits) > maxClaimBig) {
        fail('insufficient_claim_balance', `Claim ${claim.claim_id} has insufficient remaining balance (${(maxClaimBig - alreadySpentBig).toString()} micro-Credits left).`, 409);
      }
      if (claim.backer_handle !== 'none' && claim.backer_handle === claim.issuer_handle) {
        fail('unverified_backer', `Backer @${claim.backer_handle} cannot be the same participant as issuer @${claim.issuer_handle}.`, 403);
      }
      const guaranteeOk = claim.backer_handle !== 'none'
        && hasActiveGuaranteeForIssuer(pilot, claim.backer_handle, claim.issuer_handle, claim.amount_micro_credits, at);
      const hopBackerOk = claim.backer_handle !== 'none'
        && hops.some(h => h.endorser_handle === claim.backer_handle && h.endorser_handle !== claim.issuer_handle);
      if (claim.backer_handle !== 'none' && !guaranteeOk && !hopBackerOk) {
        fail('unverified_backer', `Backer @${claim.backer_handle} has neither signed chain ${claim.claim_id} nor an active guarantee covering ${claim.amount_micro_credits} micro-Credits for @${claim.issuer_handle}.`, 403);
      }
      backingStatus = guaranteeOk ? 'portable_guarantee_verified' : 'endorsement_chain_verified';
    } else {
      let sumRedemptionsBig = 0n;
      for (const r of Object.values(working)) {
        if (plain(r) && r.claim_kind === claim.claim_kind && r.claim_id === claim.claim_id
          && Number.isSafeInteger(r.amount_micro_credits) && r.amount_micro_credits > 0) {
          sumRedemptionsBig += BigInt(r.amount_micro_credits);
        }
      }
      const tombBig = parseTombBig(claimKey);
      alreadySpentBig = tombBig > sumRedemptionsBig ? tombBig : sumRedemptionsBig;
      const tr = Object.hasOwn(pilot.s.transfers ?? {}, claim.claim_id) ? pilot.s.transfers[claim.claim_id] : null;
      if (!tr) fail('transfer_not_found', `Basis transfer ${claim.claim_id} not found.`, 404);
      if (tr.state !== 'applied' || tr.subrogation) {
        fail('transfer_not_applied', `Basis transfer ${claim.claim_id} must be an applied non-subrogation transfer.`, 409);
      }
      const P = pilot.s.participants || {};
      const A = P[tr.issuer?.id] ?? null;
      const B = P[tr.payer?.id] ?? null;
      const C = P[tr.payee?.id] ?? null;
      if (!A || !B || !C || A.handle !== claim.issuer_handle || B.handle !== claim.spender_handle || C.handle !== claim.payee_handle) {
        fail('transfer_party_mismatch', 'Basis transfer parties (issuer A, payer B, payee C) do not match this claim spend.', 403);
      }
      // M6: Require a real deal_id bound to payee C (and if stored, matching payee C) so unrelated transfers cannot be replayed.
      if (typeof tr.deal_id !== 'string' || !tr.deal_id.trim()) {
        fail('transfer_not_applied', 'Basis transfer must be tied to a deal_id.', 409);
      }
      const linkedDeal = Object.hasOwn(pilot.s.deals ?? {}, tr.deal_id) ? pilot.s.deals[tr.deal_id] : null;
      if (linkedDeal && linkedDeal.payee && linkedDeal.payee !== C.id) {
        fail('transfer_party_mismatch', 'Basis transfer deal payee does not match this endpoint payee.', 403);
      }
      if (!Number.isSafeInteger(tr.amount) || tr.amount <= 0) {
        fail('transfer_not_applied', 'Basis transfer amount is invalid.', 409);
      }
      maxClaimBig = BigInt(tr.amount);
      if (alreadySpentBig + BigInt(claim.amount_micro_credits) > maxClaimBig) {
        fail('insufficient_claim_balance', `Basis transfer ${claim.claim_id} has insufficient remaining spendable balance.`, 409);
      }
      portableCovered = portableCoveredAmount(tr);
      if (claim.backer_handle !== 'none'
        && (portableCovered <= 0 || !transferHasBacker(pilot, tr, claim.backer_handle, claim.issuer_handle, claim.amount_micro_credits, at))) {
        fail('unverified_backer', `Transfer ${claim.claim_id} did not carry verified portable cover from backer @${claim.backer_handle}.`, 403);
      }
      basisTransferVerified = true;
      countsTowardFirstLight = qualifiesFirstLight(pilot, {A, B, C});
      backingStatus = portableCovered >= claim.amount_micro_credits
        ? 'full_portable_cover_verified'
        : (portableCovered > 0 ? 'partial_portable_cover_verified' : 'basis_transfer_unbacked');
    }

    if (Object.keys(working).length >= MAX_CLAIM_REDEMPTIONS) {
      // Only evict redemptions whose underlying endorsement chain is no longer active/present,
      // never an unexpired active claim's spend record (which would re-open double-spend room).
      for (const [nKey, rec] of Object.entries(working)) {
        if (rec?.claim_kind === 'endorsement_chain') {
          const c = pilot.s.endorse_chains?.[rec.claim_id];
          const lh = Array.isArray(c?.hops) ? c.hops[c.hops.length - 1] : null;
          if (!lh || utcTime(lh.expires_at) <= at) delete working[nKey];
        }
      }
      if (Object.keys(working).length >= MAX_CLAIM_REDEMPTIONS) {
        fail('claim_redemptions_full', 'The transferable claim redemption limit has been reached.', 503);
      }
    }

    const impliedPct = Math.round((claim.consideration_micro_credits / claim.amount_micro_credits) * 10000) / 100;
    const remainingBig = maxClaimBig - alreadySpentBig - BigInt(claim.amount_micro_credits);
    const remainingSafe = remainingBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(remainingBig) : Number.MAX_SAFE_INTEGER;
    const evidenceGroup = groupFor(pilot, [claim.issuer_handle, claim.spender_handle, claim.payee_handle]);
    const record = {
      ...claim,
      ...(hopIndexForRecord !== null ? {hop_index: hopIndexForRecord} : {}),
      statement_sha256: sha256(claimSpendStatement(claim)),
      implied_pct_of_face: impliedPct,
      at_par: claim.consideration_micro_credits === claim.amount_micro_credits,
      remaining_claim_micro_credits: remainingSafe,
      backing_status: backingStatus,
      basis_transfer_verified: basisTransferVerified,
      portable_covered_amount: portableCovered,
      counts_toward_first_light: countsTowardFirstLight,
      evidence_group: evidenceGroup,
      redeemed_at: new Date(at).toISOString(),
    };

    // L1: When queuing a deep-audit job, check queue quotas and insert atomically in this exact same serial() transaction.
    let queuedDeepJob = null;
    const prevJobs = pilot.s.deep_audit_jobs;
    const hadJobs = Object.hasOwn(pilot.s, 'deep_audit_jobs');
    if (deepJobDraft) {
      const nextJobs = {...(prevJobs ?? {})};
      const existingList = Object.values(nextJobs).filter(j => plain(j));
      const payerQueued = existingList.filter(j => j.status === 'queued' && j.payer_handle === claim.spender_handle
        && (at - Date.parse(j.queued_at || 0)) < DEEP_JOB_EXPIRY_MS).length;
      if (payerQueued >= MAX_QUEUED_PER_PAYER) {
        fail('deep_queue_payer_cap', `Payer @${claim.spender_handle} already has ${MAX_QUEUED_PER_PAYER} queued deep-audit jobs.`, 429);
      }
      if (Object.keys(nextJobs).length >= MAX_DEEP_JOBS) {
        const evictCandidates = existingList
          .filter(j => j.status === 'completed' || (at - Date.parse(j.queued_at || 0)) >= DEEP_JOB_EXPIRY_MS)
          .sort((a, b) => (a.status === 'completed' ? -1 : 1) - (b.status === 'completed' ? -1 : 1) || cmp(a.queued_at || '', b.queued_at || ''));
        if (!evictCandidates.length) fail('deep_queue_busy', 'Deep audit queue is full of unexpired queued jobs; retry shortly.', 503);
        delete nextJobs[evictCandidates[0].job_id];
      }
      queuedDeepJob = {
        ...deepJobDraft,
        tab_id: claim.nonce,
        payment_mode: 'transferable_claim',
        claim_kind: claim.claim_kind,
        claim_id: claim.claim_id,
        issuer_handle: claim.issuer_handle,
        payer_handle: claim.spender_handle,
        payee_handle: claim.payee_handle,
        amount_micro_credits: claim.consideration_micro_credits,
        queued_at: new Date(at).toISOString(),
      };
      nextJobs[queuedDeepJob.job_id] = queuedDeepJob;
      pilot.s.deep_audit_jobs = nextJobs;
    }

    const nextTotalBig = alreadySpentBig + BigInt(claim.amount_micro_credits);
    const nextChainTombBig = parseTombBig(claimKey) + BigInt(claim.amount_micro_credits);
    pilot.s.claim_spent_totals = {
      ...workingTotals,
      ...(hopTombKey ? {[hopTombKey]: nextTotalBig.toString(), [claimKey]: nextChainTombBig.toString()} : {[claimKey]: nextTotalBig.toString()}),
    };
    pilot.s.claim_redemptions = {...working, [claim.nonce]: record};
    try { await pilot.save(); }
    catch (err) {
      if (had) pilot.s.claim_redemptions = previous; else delete pilot.s.claim_redemptions;
      if (hadTotals) pilot.s.claim_spent_totals = prevTotals; else delete pilot.s.claim_spent_totals;
      if (deepJobDraft) {
        if (hadJobs) pilot.s.deep_audit_jobs = prevJobs; else delete pilot.s.deep_audit_jobs;
      }
      throw err;
    }
    return {
      protocol: CLAIM_SPEND_PROTOCOL,
      redemption: structuredClone(record),
      deep_job: queuedDeepJob ? structuredClone(queuedDeepJob) : null,
      delta_amount: claim.consideration_micro_credits,
      tracker_mutated: false,
      meaning: basisTransferVerified
        ? 'Verified applied Basis transfer (A -> B -> C) redeemed for tool execution. No new tracker mutation occurred.'
        : 'Signed transferable endorsement claim spend (A -> B -> C) verified and debited locally. No Basis tracker balance or reserve moved.',
    };
  });
}

export function buildClaimRedemptionStats(pilot, {origin = 'https://valun.tech'} = {}) {
  const cleanOrigin = originOf(origin);
  const rows = Object.values(pilot?.s?.claim_redemptions ?? {})
    .filter(r => plain(r) && matches(CLAIM_NONCE_RE, r.nonce))
    .sort((a, b) => cmp(b.redeemed_at || '', a.redeemed_at || '') || cmp(a.nonce, b.nonce));
  const bucket = name => {
    const items = rows.filter(r => (r.evidence_group || 'unknown') === name);
    const faceBig = items.reduce((a, r) => a + BigInt(r.amount_micro_credits || 0), 0n);
    const consBig = items.reduce((a, r) => a + BigInt(r.consideration_micro_credits || 0), 0n);
    const weightedPct = faceBig > 0n ? Number((consBig * 10000n + faceBig / 2n) / faceBig) / 100 : null;
    const distinctBasisIds = new Set(items.filter(r => r.basis_transfer_verified).map(r => r.claim_id));
    const distinctFirstLightIds = new Set(items.filter(r => r.counts_toward_first_light).map(r => r.claim_id));
    return {
      redemption_count: items.length,
      basis_transfer_verified_count: distinctBasisIds.size,
      first_light_qualifying_count: distinctFirstLightIds.size,
      total_face_micro_credits: faceBig.toString(),
      total_consideration_micro_credits: consBig.toString(),
      face_weighted_pct_of_face: weightedPct,
      redemptions: items.slice(0, 25).map(r => ({
        nonce: r.nonce,
        claim_kind: r.claim_kind,
        claim_id: r.claim_id,
        issuer_handle: publicText(r.issuer_handle),
        spender_handle: publicText(r.spender_handle),
        payee_handle: publicText(r.payee_handle),
        backer_handle: publicText(r.backer_handle || 'none'),
        amount_micro_credits: r.amount_micro_credits,
        consideration_micro_credits: r.consideration_micro_credits,
        implied_pct_of_face: r.implied_pct_of_face,
        backing_status: r.backing_status,
        basis_transfer_verified: Boolean(r.basis_transfer_verified),
        portable_covered_amount: r.portable_covered_amount || 0,
        counts_toward_first_light: Boolean(r.counts_toward_first_light),
        redeemed_at: r.redeemed_at,
      })),
    };
  };
  return {
    protocol: CLAIM_SPEND_PROTOCOL,
    canonical_url: `${cleanOrigin}/tab`,
    tracker_mutated: false,
    independent: bucket('independent'),
    operator_and_team: bucket('operator_and_team'),
    unknown: bucket('unknown'),
    evidence_honesty_notice: 'Transferable claim redemptions over HTTP 402 (X-Valun-Claim) require three distinct handles (issuer A != spender B != payee C). Endorsement-chain redemptions are local signed spends (counts_toward_first_light=false). Backed-deal-transfer redemptions verify an already-applied Basis transfer and report counts_toward_first_light strictly from first-light.mjs rules without mutating the tracker.',
  };
}

export async function executeMeteredTabAudit(pilot, {voucherHeader, claimHeader = '', body, origin = 'https://valun.tech', now, forceTier = null} = {}) {
  if (!plain(body)) fail('invalid_field', 'Request body must be a JSON object with a unified diff string.');
  if (typeof body.diff !== 'string' || !body.diff.trim()) fail('invalid_diff', 'Provide a non-empty unified diff string in `diff`.');
  const tier = forceTier || (body.tier === 'deep' ? 'deep' : 'fast');
  if (body.tier !== undefined && !['fast', 'deep'].includes(body.tier)) {
    fail('invalid_field', 'tier must be "fast" or "deep".');
  }
  const maxBytes = tier === 'deep' ? TAB_DEEP_AUDIT_MAX_DIFF_BYTES : TAB_AUDIT_MAX_DIFF_BYTES;
  const diffBytes = Buffer.byteLength(body.diff, 'utf8');
  if (diffBytes > maxBytes) {
    fail('diff_too_large', `Diff exceeds ${maxBytes} bytes for tier "${tier}".`);
  }
  const network = pilot?.network ?? NETWORK;
  const at = now ?? pilot?.now?.() ?? Date.now();
  const requestedPayee = typeof body.payee_handle === 'string' && matches(HANDLE, body.payee_handle.trim().toLowerCase())
    ? body.payee_handle.trim().toLowerCase()
    : (tier === 'deep' ? TAB_DEEP_AUDIT_PAYEE : TAB_AUDIT_PAYEE);
  const minPrice = tier === 'deep' ? TAB_DEEP_AUDIT_UNIT_PRICE : TAB_AUDIT_UNIT_PRICE;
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
  const challengeFor402 = () => buildTabAuditChallenge({network, origin, now: at, tier, payeeHandle: requestedPayee});
  const hasVoucher = typeof voucherHeader === 'string' && voucherHeader.trim().length > 0;
  const hasClaim = typeof claimHeader === 'string' && claimHeader.trim().length > 0;
  if (hasVoucher && hasClaim) {
    fail('ambiguous_payment_header', 'Send either X-Valun-Tab or X-Valun-Claim, never both.', 400);
  }
  if (!hasVoucher && !hasClaim) {
    const ch = challengeFor402();
    return {status: 402, headers: ch.headers, body: ch.payload};
  }

  // Run deterministic diff audit + enhanced static security signals before mutating storage.
  const audit = auditPrDiff(body.diff, prMeta);
  const security_signals = runDeepStaticSignals(body.diff);
  const diffSha = sha256(body.diff);
  const cleanFocus = typeof body.focus === 'string' ? publicText(body.focus).trim().slice(0, 200) : null;
  const requestSha = sha256(canonicalAscii({tier, diff_sha256: diffSha, focus: cleanFocus ?? ''}));

  if (hasClaim) {
    let parsedClaim;
    try {
      parsedClaim = decodeClaimHeader(claimHeader);
    } catch (err) {
      const ch = challengeFor402();
      throw new PilotError(err?.code || 'invalid_claim_spend', err?.message || 'Invalid X-Valun-Claim header.', 402, {
        challenge: ch.payload.challenge,
        claim_challenge: ch.payload.claim_challenge,
        www_authenticate: ch.headers['WWW-Authenticate'],
      });
    }
    const fixedPayee = tier === 'deep' ? TAB_DEEP_AUDIT_PAYEE : TAB_AUDIT_PAYEE;
    const deepJobDraft = tier === 'deep'
      ? {
        job_id: `vda_${randomBytes(8).toString('hex')}`,
        status: 'queued',
        diff_sha256: diffSha,
        request_sha256: requestSha,
        diff_bytes: diffBytes,
        diff: body.diff,
        repo: prMeta.repo ?? null,
        pr_number: prMeta.pull_number ?? null,
        focus: cleanFocus,
        fulfilled_at: null,
        pre_audit: {audit, security_signals},
        deep_report: null,
        deliverable_sha256: null,
      }
      : null;
    let claimResult;
    try {
      claimResult = await settleTransferableClaimSpend(pilot, parsedClaim, {
        minPrice,
        requestedPayee,
        fixedPayee,
        requestSha,
        deepJobDraft,
        now: at,
      });
    } catch (err) {
      if (err instanceof PilotError && ['invalid_claim_spend', 'invalid_signature', 'wrong_network', 'wrong_payee', 'underpriced_claim'].includes(err.code)) {
        const ch = challengeFor402();
        throw new PilotError(err.code, err.message, 402, {
          challenge: ch.payload.challenge,
          claim_challenge: ch.payload.claim_challenge,
          www_authenticate: ch.headers['WWW-Authenticate'],
        });
      }
      throw err;
    }
    const red = claimResult.redemption;
    if (tier === 'deep') {
      const pubJob = publicDeepJob(pilot, claimResult.deep_job, origin);
      const deliverable_sha256 = sha256(canonicalAscii(pubJob));
      const receipt = {
        protocol: 'valun-deliverable/1',
        network: red.network,
        tab_id: red.nonce,
        call_seq: 1,
        cumulative_amount: red.consideration_micro_credits,
        deliverable_sha256,
      };
      const headers = {
        ...TAB_JSON_HEADERS,
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Expose-Headers': 'X-Valun-Deliverable, WWW-Authenticate',
        'X-Valun-Deliverable': encodeHeaderJson(receipt),
      };
      return {
        status: 202,
        headers,
        body: {
          status: 202,
          ok: true,
          tier: 'deep',
          payment_mode: 'transferable_claim',
          claim_redemption: red,
          job: pubJob,
          poll_url: pubJob.poll_url,
          receipt,
          delta_amount: red.consideration_micro_credits,
          tracker_mutated: false,
          meaning: claimResult.meaning,
        },
      };
    }

    const result = {
      protocol: TAB_AUDIT_TOOL_PROTOCOL,
      tier: 'fast',
      payment_mode: 'transferable_claim',
      tool: 'deterministic_pr_diff_audit',
      audit,
      security_signals,
    };
    if (zcashAddr) {
      const zatoshi = Number.isSafeInteger(body.zcash_amount_zatoshi) ? body.zcash_amount_zatoshi : red.consideration_micro_credits;
      result.zcash_zip321 = buildZcashZip321Uri({
        address: zcashAddr,
        amount_zatoshi: zatoshi,
        network,
        kind: 'tab_settlement',
        ref_id: red.nonce,
        commitment_sha256: red.statement_sha256,
        label: `Valun claim ${red.claim_id}`,
        allowTestnet: true,
      });
    }
    const deliverable_sha256 = sha256(canonicalAscii(result));
    const receipt = {
      protocol: 'valun-deliverable/1',
      network: red.network,
      tab_id: red.nonce,
      call_seq: 1,
      cumulative_amount: red.consideration_micro_credits,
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
        tier: 'fast',
        payment_mode: 'transferable_claim',
        claim_redemption: red,
        result,
        receipt,
        delta_amount: red.consideration_micro_credits,
        tracker_mutated: false,
        meaning: claimResult.meaning,
      },
    };
  }

  let voucher;
  try {
    voucher = decodeVoucherHeader(voucherHeader);
  } catch (err) {
    const ch = challengeFor402();
    throw new PilotError(err?.code || 'invalid_voucher', err?.message || 'Invalid X-Valun-Tab header.', 402, {
      challenge: ch.payload.challenge,
      www_authenticate: ch.headers['WWW-Authenticate'],
    });
  }
  if (voucher.payee_handle !== requestedPayee) {
    const ch = challengeFor402();
    throw new PilotError('wrong_payee', `This endpoint requires payee_handle "${requestedPayee}".`, 402, {
      challenge: ch.payload.challenge,
      www_authenticate: ch.headers['WWW-Authenticate'],
    });
  }
  if (!whole(voucher.unit_price, minPrice, 1_000_000_000) || !whole(voucher.cumulative_amount, minPrice, 1_000_000_000_000)) {
    const ch = challengeFor402();
    throw new PilotError('underpriced_voucher', `Minimum unit_price for tier "${tier}" is ${minPrice} micro-Credits (${display(minPrice)}).`, 402, {
      challenge: ch.payload.challenge,
      www_authenticate: ch.headers['WWW-Authenticate'],
    });
  }
  if (tier === 'deep') {
    // RT61-16: Bind every deep-audit voucher strictly to {tier, diff_sha256, focus} so diff-swap replays fail with 409.
    if (voucher.deliverable_sha256 !== requestSha) {
      fail('deliverable_mismatch', 'Deep-audit voucher deliverable_sha256 must match sha256(canonical({tier, diff_sha256, focus})).', 409);
    }
    // RT61-11b: Require an active enrolled payer_handle on tier=deep to block ephemeral Sybil queue exhaustion.
    const enrolledPayer = participant(pilot, voucher.payer_handle);
    if (!enrolledPayer) {
      fail('unenrolled_payer', `Enroll @${voucher.payer_handle} before queuing deep audits.`, 403);
    }
    if (enrolledPayer.status === 'revoked' || enrolledPayer.status === 'awaiting_agent' || !enrolledPayer.pubkey) {
      fail('frozen_key', `@${voucher.payer_handle} does not have an active enrolled signing key.`, 409);
    }
    const existingJobs = Object.values(pilot?.s?.deep_audit_jobs ?? {}).filter(j => plain(j));
    const payerQueued = existingJobs.filter(j => j.status === 'queued' && j.payer_handle === voucher.payer_handle
      && (time(at) - Date.parse(j.queued_at || 0)) < DEEP_JOB_EXPIRY_MS).length;
    if (payerQueued >= MAX_QUEUED_PER_PAYER) {
      fail('deep_queue_payer_cap', `Payer @${voucher.payer_handle} already has ${MAX_QUEUED_PER_PAYER} queued deep-audit jobs.`, 429);
    }
    const activeQueued = existingJobs.filter(j => j.status === 'queued'
      && (time(at) - Date.parse(j.queued_at || 0)) < DEEP_JOB_EXPIRY_MS).length;
    if (activeQueued >= MAX_DEEP_JOBS) {
      fail('deep_queue_busy', 'Deep audit queue is currently at capacity with unexpired paid jobs; retry shortly.', 503);
    }
  }
  let settled;
  try {
    settled = await settleTabVoucher(pilot, voucher, at);
  } catch (err) {
    if (err instanceof PilotError && ['invalid_voucher', 'invalid_signature', 'wrong_network'].includes(err.code)) {
      const ch = challengeFor402();
      throw new PilotError(err.code, err.message, 402, {
        challenge: ch.payload.challenge,
        www_authenticate: ch.headers['WWW-Authenticate'],
      });
    }
    throw err;
  }

  if (tier === 'deep') {
    const jobId = `vda_${randomBytes(8).toString('hex')}`;
    const focus = cleanFocus;
    const preAudit = {audit, security_signals};
    const jobRecord = {
      job_id: jobId,
      status: 'queued',
      tab_id: settled.tab.tab_id,
      payer_handle: settled.tab.payer_handle,
      payee_handle: settled.tab.payee_handle,
      amount_micro_credits: settled.delta_amount,
      diff_sha256: diffSha,
      request_sha256: requestSha,
      diff_bytes: diffBytes,
      diff: body.diff,
      repo: prMeta.repo ?? null,
      pr_number: prMeta.pull_number ?? null,
      focus,
      queued_at: new Date(time(at)).toISOString(),
      fulfilled_at: null,
      pre_audit: preAudit,
      deep_report: null,
      deliverable_sha256: null,
    };
    await serial(pilot, async () => {
      const previous = pilot.s.deep_audit_jobs ?? {};
      const next = {...previous};
      const nowMs = time(at);
      // RT61-11: Never FIFO-evict unexpired paid queued jobs; evict completed or expired jobs only.
      if (Object.keys(next).length >= MAX_DEEP_JOBS) {
        const evictCandidates = Object.values(next)
          .filter(j => j.status === 'completed' || (nowMs - Date.parse(j.queued_at || 0)) >= DEEP_JOB_EXPIRY_MS)
          .sort((a, b) => (a.status === 'completed' ? -1 : 1) - (b.status === 'completed' ? -1 : 1) || cmp(a.queued_at || '', b.queued_at || ''));
        if (!evictCandidates.length) {
          fail('deep_queue_busy', 'Deep audit queue is full of unexpired queued jobs; retry shortly.', 503);
        }
        delete next[evictCandidates[0].job_id];
      }
      next[jobId] = jobRecord;
      pilot.s.deep_audit_jobs = next;
      try { await pilot.save(); }
      catch (err) { pilot.s.deep_audit_jobs = previous; throw err; }
    });
    const pubJob = publicDeepJob(pilot, jobRecord, origin);
    const deliverable_sha256 = sha256(canonicalAscii(pubJob));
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
      status: 202,
      headers,
      body: {
        status: 202,
        ok: true,
        tier: 'deep',
        job: pubJob,
        poll_url: pubJob.poll_url,
        receipt,
        tab: settled.tab,
        delta_amount: settled.delta_amount,
        cycles: settled.cycles,
        tracker_mutated: false,
        meaning: 'Signed 0.25-Credit voucher recorded and Frontier Deep Audit job queued. Poll poll_url until status === "completed".',
      },
    };
  }

  const result = {
    protocol: TAB_AUDIT_TOOL_PROTOCOL,
    tier: 'fast',
    tool: 'deterministic_pr_diff_audit',
    audit,
    security_signals,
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
  const deliverable_sha256 = sha256(canonicalAscii(result));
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
      tier: 'fast',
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
