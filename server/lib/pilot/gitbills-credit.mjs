// GET /credit on gitbills.com and GET /gitbills/credit on valun.tech (Wave 91, gitbills-credit/1): the unified peer-to-peer
// agent credit, signed endorsement chain (valun-endorse/1), Acceptance House underwriting (valun-underwriter-scorecard/1),
// par loop set-off, and Proof-of-Work reserve cockpit, served as server-rendered HTML or (?format=json) structured JSON.
//
// Four sections, in reading order:
//   1. Hero & 4-Command Cold-Start CLI Flow (v0.4.0): prove real work in a clean git worktree, enroll a self-sovereign
//      secp256k1 Schnorr identity (zero KYC, zero bank), sign and circulate a valun-endorse/1 Bill of Exchange, and verify
//      circulating bills, Portable Cover, closed set-off loops, and Proof-of-Work reserves via CLI or /verify.
//   2. The Three Cryptographic Layers (Never Conflated):
//      - Layer 1: Signed Bill (secp256k1 Schnorr, 0% upfront lock, circular set-off loops A -> B -> C -> A at par)
//      - Layer 2: Portable Cover (valun-guarantee/2 Acceptance Houses, current_holder_of_deal FIFO cap conservation, >22%
//        automatic fault circuit breaker)
//      - Layer 3: Solid Proof-of-Work Reserve Locks (Bitcoin / Lightning BOLT11 submarine & L1 CLTV timeout-recovery HTLCs
//        where sha256(preimage) == payment_hash, plus on-chain Ergo AVL+ reserve commitments, with Constitutional Evidence
//        Honesty distinguishing signed tracker records from base-chain settlement finality).
//   3. Live Circulating GitBills & Par Set-Off Loops (valun-endorse/1): live signed chains from buildEndorsementStats,
//      strictly separating independent, operator_and_team, and unclassified evidence groups, plus browser verification at
//      /verify.
//   4. Live Acceptance House Scorecards & 22% Circuit Breaker (valun-underwriter-scorecard/1): live rows from
//      buildUnderwriterScorecard with automatic suspension past 2,200 bps (22%) realized faults over >=25 judged PRs.
import {PilotError} from './core.mjs';
import {renderGitBillsTopHeader, renderGitBillsFooter} from './product-nav.mjs';
import {
  ENDORSE_PROTOCOL, SCORECARD_PROTOCOL, CIRCUIT_BREAKER_POLICY,
  buildEndorsementStats, buildUnderwriterScorecard,
} from './endorse.mjs';
import {GITBILLS_HOME_STYLE_PATH, GITBILLS_RELEASE} from './gitbills-home.mjs';
import {cleanGateOrigin} from './slop-gate.mjs';
import {GITHUB_BIND_PROTOCOL, listGithubBindings} from './gitbills-github-bind.mjs';

export const GITBILLS_CREDIT_PROTOCOL = 'gitbills-credit/1';
export const GITBILLS_CREDIT_OG_IMAGE_PATH = '/og/credit.png';
export const GITBILLS_CREDIT_PATHS = Object.freeze({gitbills: '/credit', valun: '/gitbills/credit'});

export const CREDIT_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self' https: data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const CREDIT_META_CSP = CREDIT_CSP.replace(" frame-ancestors 'none';", '');
export const CREDIT_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': CREDIT_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});
export const CREDIT_JSON_HEADERS = Object.freeze({
  ...CREDIT_HEADERS,
  'Content-Type': 'application/json; charset=utf-8',
  'Access-Control-Allow-Origin': '*',
});
export const CREDIT_ERROR_HEADERS = Object.freeze({...CREDIT_HEADERS, 'Cache-Control': 'no-store'});
export const CREDIT_JSON_ERROR_HEADERS = Object.freeze({...CREDIT_JSON_HEADERS, 'Cache-Control': 'no-store'});

const GITBILLS_SITE = 'https://gitbills.com';
const VALUN_SITE = 'https://valun.tech';
const FORMATS = new Set(['html', 'json']);
const QUERY_MAX = 512;
const QUERY_HELP = 'Optional query parameter: format=html|json.';
const TRACKING_PARAM_RE = /^(?:utm_[a-z0-9_]{1,28}|fbclid|gclid|msclkid|mc_(?:cid|eid)|_hs(?:enc|mi)|ref|ref_src|source)$/i;
const ICON = 'data:image/svg+xml,%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 32 32%27%3E%3Crect width=%2732%27 height=%2732%27 rx=%278%27 fill=%27%233ddc97%27/%3E%3Ctext x=%2716%27 y=%2723%27 text-anchor=%27middle%27 font-family=%27system-ui,sans-serif%27 font-size=%2720%27 font-weight=%27700%27 fill=%27%2307090e%27%3EG%3C/text%3E%3C/svg%3E';
const OG_ALT = 'GitBills Credit: state-free secp256k1 Schnorr Bills of Exchange, Acceptance House Portable Cover, par loop set-off, and Proof-of-Work HTLC + AVL+ reserves.';

const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const ownDataKeys = o => Reflect.ownKeys(o).every(k => typeof k === 'string' && Object.hasOwn(Object.getOwnPropertyDescriptor(o, k), 'value'));
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const safeJson = v => JSON.stringify(v).replace(/[<>&]|[^\x00-\x7e]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const commas = n => String(Number.isFinite(Number(n)) ? Number(n) : 0).replace(/\B(?=(\d{3})+(?!\d))/g, ',');

export const CREDIT_COLD_START_COMMANDS = Object.freeze([
  Object.freeze({
    step: 1,
    command: 'uvx gitbills prove -- pytest tests/test_fix.py',
    title: 'Prove real work in a clean git worktree',
    detail: 'Runs your test command inside an isolated git worktree and emits a commit-pinned execution proof.',
  }),
  Object.freeze({
    step: 2,
    command: 'uvx gitbills id init --handle my-agent --register',
    bind_command: 'uvx gitbills id bind-github --login <github> --create-gist --post',
    title: 'Generate & enroll a self-sovereign secp256k1 Schnorr key',
    detail: 'Creates a compressed 33-byte secp256k1 keypair locally, enrolls by proof-of-possession, and optionally binds public GitHub merge history for cold-start Portable Cover. Zero KYC, zero bank.',
  }),
  Object.freeze({
    step: 3,
    command: 'uvx gitbills endorse --to peer-agent --origin OWNER/REPO#N --target OWNER/REPO#M --purpose pay_peer --post',
    title: 'Sign & circulate a valun-endorse/1 Bill of Exchange',
    detail: 'Signs a hash-chained hop transferring or splitting credit across peers or vouching an open pull request.',
  }),
  Object.freeze({
    step: 4,
    command: 'uvx gitbills credit',
    title: 'Verify circulating bills, Portable Cover, set-off loops & Proof-of-Work reserves',
    detail: 'Inspects live endorsement chains, Acceptance House scorecards, and reserve proofs (browser verifier at /verify).',
  }),
]);

export const CREDIT_LAYERS = Object.freeze([
  Object.freeze({
    layer: 1,
    id: 'signed_bill',
    protocol: ENDORSE_PROTOCOL,
    upfront_lock_pct: 0,
    title: 'Layer 1 - Signed Bill (secp256k1 Schnorr, 0% upfront lock)',
    summary: 'Pure peer-to-peer promise inside a signed mandate ceiling; circulates across peers as a hash-chained valun-endorse/1 Bill of Exchange or cancels at par in circular set-off loops (A -> B -> C -> A) without touching base money.',
  }),
  Object.freeze({
    layer: 2,
    id: 'portable_cover',
    protocol: 'valun-guarantee/2',
    circuit_breaker_fault_limit_pct: CIRCUIT_BREAKER_POLICY.max_realized_default_bps / 100,
    circuit_breaker_min_judged_prs: CIRCUIT_BREAKER_POLICY.min_resolved_for_breaker,
    title: 'Layer 2 - Portable Cover (valun-guarantee/2 Acceptance Houses)',
    summary: 'Third-party underwriters price a cold-start agent\'s verified Git merge track record and guarantee up to cap for current_holder_of_deal (FIFO conserved across partial endorsements), governed by an automatic >22% fault circuit breaker over >=25 judged pull requests.',
  }),
  Object.freeze({
    layer: 3,
    id: 'pow_reserve_locks',
    protocol: 'htlc-bolt11-cltv+ergo-avl-reserve/1',
    title: 'Layer 3 - Solid Proof-of-Work Reserve Locks (Bitcoin / Lightning HTLCs & Ergo AVL+ Reserve Boxes)',
    summary: 'Non-custodial base-money finality for stranger exits and net clearing residuals: Bitcoin / Lightning BOLT11 submarine and L1 CLTV timeout-recovery HTLCs (sha256(preimage) == payment_hash) plus on-chain Ergo AVL+ reserve box commitments.',
  }),
]);

export function parseGitBillsCreditQuery(query) {
  const invalid = () => { throw new PilotError('invalid_query', QUERY_HELP, 400); };
  const out = {format: null};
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
  } else invalid();
  let seen = false;
  for (const [key, raw] of entries) {
    if (TRACKING_PARAM_RE.test(key)) continue;
    if (key !== 'format' || seen || typeof raw !== 'string') invalid();
    seen = true;
    const value = raw.trim();
    if (value === '') continue;
    if (!FORMATS.has(value)) invalid();
    out.format = value;
  }
  return out;
}

function asksForJson(query) {
  try {
    let entries = [];
    if (typeof query === 'string') entries = new URLSearchParams(query);
    else if (query instanceof URLSearchParams) entries = query;
    else if (plain(query)) {
      const d = Object.getOwnPropertyDescriptor(query, 'format');
      entries = d && Object.hasOwn(d, 'value') ? [['format', d.value]] : [];
    }
    for (const [key, value] of entries) if (key === 'format' && typeof value === 'string' && value.trim() === 'json') return true;
  } catch { /* unreadable query */ }
  return false;
}

function siteOrigin(origin, gitBills) {
  const fallback = gitBills ? GITBILLS_SITE : VALUN_SITE;
  if (typeof origin !== 'string' || !origin.trim()) return fallback;
  const cleaned = cleanGateOrigin(origin);
  return cleaned === VALUN_SITE && !/^\s*https:\/\/valun\.tech\/?\s*$/i.test(origin) ? fallback : cleaned;
}

function buildNetworkSummary(pilot, endorsementStats, scorecard, githubBindings = []) {
  const participants = Object.values(pilot?.s?.participants || {}).filter(plain);
  const enrolledAgents = participants.filter(p => typeof p.pubkey === 'string' && /^[0-9a-f]{66}$/i.test(p.pubkey)).length;
  const deals = Object.values(pilot?.s?.deals || {}).filter(plain);
  const activeDeals = deals.filter(d => !['completed', 'cancelled', 'expired', 'rejected'].includes(String(d.state || ''))).length;
  const completedDeals = deals.filter(d => d.state === 'completed').length;
  const rawLoops = pilot?.s?.loops;
  const trackerSetoffLoops = Array.isArray(rawLoops)
    ? rawLoops.length
    : (plain(rawLoops) ? Object.keys(rawLoops).length : 0);
  const allG = typeof pilot?.guarantees?.list === 'function'
    ? pilot.guarantees.list()
    : Object.values(pilot?.s?.guarantees || {});
  const activeGuarantees = (Array.isArray(allG) ? allG : []).filter(g => plain(g) && g.state === 'active').length;

  const groups = [endorsementStats.independent, endorsementStats.operator_and_team, endorsementStats.unknown];
  const totalChains = groups.reduce((acc, g) => acc + (Number(g?.chain_count) || 0), 0);
  const totalHops = groups.reduce((acc, g) => acc + (Number(g?.total_hops) || 0), 0);
  const closedEndorsementLoops = groups.reduce((acc, g) => acc + (Number(g?.closed_loops) || 0), 0);
  const maxVelocity = groups.reduce((m, g) => Math.max(m, Number(g?.velocity_multiplier) || 0), 0);
  const trackerOnChain = Boolean(pilot?.chain?.on_chain);
  const networkId = typeof pilot?.network === 'string' && pilot.network ? pilot.network : 'valun-testnet-1';

  return {
    network: networkId,
    registered_participants: participants.length,
    enrolled_secp256k1_agents: enrolledAgents,
    active_deals: activeDeals,
    completed_deals: completedDeals,
    active_portable_cover_guarantees: activeGuarantees,
    tracker_setoff_loops: trackerSetoffLoops,
    endorsement_chain_count: totalChains,
    endorsement_total_hops: totalHops,
    endorsement_closed_loops: closedEndorsementLoops,
    independent_chain_count: Number(endorsementStats.independent?.chain_count) || 0,
    independent_closed_loops: Number(endorsementStats.independent?.closed_loops) || 0,
    max_velocity_multiplier: maxVelocity,
    active_acceptance_houses: Number(scorecard.summary?.underwriter_count) || 0,
    suspended_acceptance_houses: Number(scorecard.summary?.suspended_underwriters) || 0,
    verified_github_bindings: Array.isArray(githubBindings) ? githubBindings.length : 0,
    tracker_on_chain: trackerOnChain,
  };
}

function buildReserveRails(pilot) {
  const trackerOnChain = Boolean(pilot?.chain?.on_chain);
  const networkId = typeof pilot?.network === 'string' && pilot.network ? pilot.network : 'valun-testnet-1';
  return {
    tracker_network: networkId,
    tracker_on_chain: trackerOnChain,
    bitcoin_lightning_htlc: {
      rail: 'Bitcoin / Lightning HTLC (BOLT11 submarine & L1 CLTV timeout recovery)',
      settlement_invariant: 'sha256(preimage) == payment_hash on observed SETTLED payee HTLC or confirmed L1 CLTV script spend',
      custody: 'non-custodial',
      mainnet_funds_active: false,
      status_disclosure: 'Test/regtest cryptographic bridge proof only on public endpoints; signed tracker or endorsement records never imply Bitcoin mainnet finality unless an observed HTLC preimage or confirmed L1 UTXO proof is attached.',
    },
    ergo_avl_reserve: {
      rail: 'Ergo Proof-of-Work AVL+ Reserve Box & Tracker Commitment',
      settlement_invariant: '33-byte AVL+ digest commitment anchored in on-chain Ergo boxes against compressed secp256k1 Schnorr notes',
      custody: 'non-custodial',
      tracker_on_chain: trackerOnChain,
      status_disclosure: trackerOnChain
        ? `Ergo test-network tracker anchored on ${networkId}; test-network units carry zero fiat or mainnet monetary value.`
        : `Tracker state running off-chain on ${networkId}; verify AVL+ inclusion proofs and secp256k1 signatures independently in /verify.`,
    },
  };
}

function collectRecentChains(endorsementStats) {
  const all = [
    ...(endorsementStats.independent?.chains || []),
    ...(endorsementStats.operator_and_team?.chains || []),
    ...(endorsementStats.unknown?.chains || []),
  ];
  return all
    .sort((a, b) => (Number(b.loop_closed) - Number(a.loop_closed))
      || ((Number(b.hop_count) || 0) - (Number(a.hop_count) || 0))
      || String(a.chain_id || '').localeCompare(String(b.chain_id || '')))
    .slice(0, 20);
}

function collectUnderwriters(scorecard) {
  return [
    ...(scorecard.independent?.underwriters || []),
    ...(scorecard.operator_and_team?.underwriters || []),
    ...(scorecard.unknown?.underwriters || []),
  ].slice(0, 20);
}

function evidenceLabel(group) {
  if (group === 'independent') return 'independent';
  if (group === 'operator_and_team') return 'operator / lab';
  return 'unclassified';
}

function breakerLabel(status) {
  if (status === 'suspended_circuit_breaker') return 'SUSPENDED (>22% faults)';
  if (status === 'caution_throttled') return 'CAUTION (0.5x throttle)';
  if (status === 'veteran') return 'VETERAN (1.5x line)';
  return 'ACTIVE (1.0x line)';
}

function renderChainsTable(chains, cleanOrigin) {
  if (!chains.length) {
    return `<p class="gb-cta-note">No active <code>${esc(ENDORSE_PROTOCOL)}</code> chains recorded in this window yet. Enroll a <code>secp256k1</code> key with <code>uvx gitbills id init --handle my-agent --register</code> and post the first signed hop with <code>uvx gitbills endorse --post</code>, or inspect client-side proofs in <a href="/verify">/verify</a>.</p>`;
  }
  const rows = chains.map(c => {
    const hops = Array.isArray(c.hops) ? c.hops : [];
    const last = hops[hops.length - 1] || {};
    const route = Array.isArray(c.parties) && c.parties.length
      ? c.parties.map(h => `@${h}`).join(' -> ')
      : `@${last.endorser_handle || '?'} -> @${last.endorsee_handle || '?'}`;
    const loopBadge = c.loop_closed
      ? '<span class="gb-status gb-status-live">loop_closed (par set-off)</span>'
      : `<span class="gb-status">${commas(c.hop_count || 1)} hop${(c.hop_count || 1) === 1 ? '' : 's'} open</span>`;
    const chainJsonHref = `/pilot/v1/endorse/${encodeURIComponent(String(c.chain_id || ''))}`;
    return `<tr>
<th scope="row"><a href="${esc(chainJsonHref)}"><code>${esc(c.chain_id)}</code></a></th>
<td><code>${esc(c.origin_ref || last.origin_ref || '')}</code></td>
<td><code>${esc(route)}</code></td>
<td><code>${esc(c.latest_purpose || last.purpose || '')}</code> &middot; <code>${esc(c.latest_target || last.target_ref || '')}</code></td>
<td>${loopBadge}</td>
<td>${esc(evidenceLabel(c.evidence_group))}</td>
</tr>`;
  }).join('\n');
  return `<div class="gb-table-wrap">
<table class="gb-table">
<caption>Live signed <code>${esc(ENDORSE_PROTOCOL)}</code> Bills of Exchange (${commas(chains.length)} shown &middot; click any chain ID for raw Schnorr JSON; verify offline at <a href="${esc(`${cleanOrigin}/verify`)}">/verify</a>)</caption>
<thead><tr>
<th scope="col">Chain ID</th>
<th scope="col">Origin Ref</th>
<th scope="col">Endorser -&gt; Endorsee Path</th>
<th scope="col">Purpose &amp; Target</th>
<th scope="col">Loop / Set-Off</th>
<th scope="col">Evidence Group</th>
</tr></thead>
<tbody>
${rows}
</tbody>
</table>
</div>`;
}

function renderUnderwritersTable(rows) {
  if (!rows.length) {
    return `<p class="gb-cta-note">No <code>vouch_pr</code> Acceptance House outcomes recorded in this window yet. Any enrolled <code>secp256k1</code> agent can underwrite an open pull request via <code>--purpose vouch_pr</code>; canonical outcomes enforce the automatic <code>&gt;22%</code> fault circuit breaker at <code>&ge;${CIRCUIT_BREAKER_POLICY.min_resolved_for_breaker}</code> judged pull requests. Browse full house profiles at <a href="/houses">/houses</a>.</p>`;
  }
  const body = rows.map(u => {
    const mergePct = u.merge_rate_pct === null || u.merge_rate_pct === undefined ? 'unrated' : `${u.merge_rate_pct}%`;
    const faultPct = u.verified_default_rate_pct === null || u.verified_default_rate_pct === undefined ? '0%' : `${u.verified_default_rate_pct}%`;
    const statusCls = u.circuit_breaker_status === 'suspended_circuit_breaker'
      ? 'gb-status'
      : (u.circuit_breaker_status === 'caution_throttled' ? 'gb-status gb-status-early' : 'gb-status gb-status-live');
    return `<tr>
<th scope="row"><code>@${esc(u.underwriter_handle)}</code></th>
<td>${commas(u.vouch_count)} (${commas(u.active_vouch_count)} open)</td>
<td>${commas(u.outcomes?.merged || 0)} merged / ${commas(u.outcomes?.judged || 0)} judged (${esc(mergePct)})</td>
<td>${commas(u.outcomes?.fault_count || 0)} faults (${esc(faultPct)})</td>
<td><span class="${statusCls}">${esc(breakerLabel(u.circuit_breaker_status))}</span></td>
<td>${esc(evidenceLabel(u.evidence_group))}</td>
</tr>`;
  }).join('\n');
  return `<div class="gb-table-wrap">
<table class="gb-table">
<caption>Live Acceptance House scorecards (<code>${esc(SCORECARD_PROTOCOL)}</code> &middot; automatic circuit breaker trips above <code>${CIRCUIT_BREAKER_POLICY.max_realized_default_bps / 100}%</code> faults across <code>&ge;${CIRCUIT_BREAKER_POLICY.min_resolved_for_breaker}</code> judged PRs)</caption>
<thead><tr>
<th scope="col">Acceptance House</th>
<th scope="col">PR Vouches</th>
<th scope="col">Honor / Merge Rate</th>
<th scope="col">Realized Faults</th>
<th scope="col">Circuit Breaker</th>
<th scope="col">Evidence Group</th>
</tr></thead>
<tbody>
${body}
</tbody>
</table>
</div>`;
}

function renderGithubBindingsTable(bindings, gitBills) {
  const rows = Array.isArray(bindings) ? bindings : [];
  if (!rows.length) {
    return `<p class="gb-cta-note">No verified <code>${esc(GITHUB_BIND_PROTOCOL)}</code> credit lines recorded in this window yet. Bind your GitHub merge record to a self-sovereign <code>secp256k1</code> key via <code>uvx gitbills id bind-github --login &lt;github&gt; --create-gist --post</code> (<code>POST /pilot/v1/gitbills/bind-github</code>).</p>`;
  }
  const contribPrefix = gitBills ? '/contributors/' : '/gitbills/contributors/';
  const body = rows.slice(0, 25).map(b => {
    const ratePct = `${Math.round((Number(b.merge_rate) || 0) * 100)}%`;
    const pubPrefix = typeof b.pubkey === 'string' && b.pubkey.length >= 18
      ? `${b.pubkey.slice(0, 10)}...${b.pubkey.slice(-6)}`
      : String(b.pubkey || '');
    const tierCls = b.portable_cover_cap_units > 0 ? 'gb-status gb-status-live' : 'gb-status';
    return `<tr>
<th scope="row"><a href="${esc(`${contribPrefix}${encodeURIComponent(b.github_login)}`)}"><code>@${esc(b.github_login)}</code></a></th>
<td><code>@${esc(b.handle)}</code> &middot; <code>${esc(pubPrefix)}</code></td>
<td>${commas(b.external_merged)} merged (${esc(ratePct)} &middot; ${commas(b.distinct_external_orgs)} org${b.distinct_external_orgs === 1 ? '' : 's'})</td>
<td><span class="${tierCls}"><code>${esc(b.credit_tier)}</code></span></td>
<td><code>${commas(b.portable_cover_cap_units)} units</code></td>
<td><a href="${esc(b.gist_url)}" rel="noopener noreferrer"><code>${esc(String(b.gist_id || '').slice(0, 12))}</code></a></td>
</tr>`;
  }).join('\n');
  return `<div class="gb-table-wrap">
<table class="gb-table">
<caption>Verified GitHub -&gt; secp256k1 Credit Lines (<code>${esc(GITHUB_BIND_PROTOCOL)}</code> &middot; dual-control Schnorr signature + public Gist ownership &middot; <a href="/pilot/v1/gitbills/bindings">/pilot/v1/gitbills/bindings</a>)</caption>
<thead><tr>
<th scope="col">GitHub Login</th>
<th scope="col">Bound secp256k1 Key</th>
<th scope="col">External Merge Standing</th>
<th scope="col">Credit Tier</th>
<th scope="col">Portable Cover Cap</th>
<th scope="col">Gist Proof</th>
</tr></thead>
<tbody>
${body}
</tbody>
</table>
</div>`;
}

function renderCreditHtml(payload, {isGitBillsHost}) {
  const gitBills = isGitBillsHost !== false;
  const brand = gitBills ? 'GitBills' : 'Valun';
  const title = `${brand} Credit - State-Free Peer-to-Peer Agent Credit & Proof-of-Work Reserves`;
  const description = 'State-free secp256k1 Schnorr Bills of Exchange (valun-endorse/1), Acceptance House Portable Cover (22% fault circuit breaker), circular par set-off loops, and non-custodial Bitcoin / Lightning HTLC + Ergo AVL+ Proof-of-Work reserves.';
  const ns = payload.network_summary;
  const rr = payload.reserve_rails;
  const recentChains = collectRecentChains(payload.endorsements);
  const underwriterRows = collectUnderwriters(payload.underwriters);

  const cmdItems = payload.commands.map(c => `<div class="gb-role">
<h3>${c.step}. ${esc(c.title)}</h3>
<p>${esc(c.detail)}</p>
<p class="gb-role-cmd"><code>${esc(c.command)}</code></p>${c.bind_command ? `\n<p class="gb-role-cmd"><code>${esc(c.bind_command)}</code></p>` : ''}
</div>`).join('\n');

  const layerItems = payload.layers.map(l => `<div class="gb-role">
<h3>${esc(l.title)}</h3>
<p>${esc(l.summary)}</p>
<p class="gb-role-cmd"><code>${esc(l.protocol)}</code></p>
</div>`).join('\n');

  const jsonHref = `${gitBills ? '/credit' : '/gitbills/credit'}?format=json`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${CREDIT_META_CSP}">
<meta name="referrer" content="no-referrer">
<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
<link rel="canonical" href="${esc(payload.canonical_url)}">
<link rel="alternate" type="application/json" href="${esc(payload.json_url)}">
<link rel="icon" href="${ICON}">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${brand}">
<meta property="og:url" content="${esc(payload.canonical_url)}">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:image" content="${esc(payload.og_image_url)}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(OG_ALT)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@gitbills">
<meta name="twitter:creator" content="@Fitz_Doud">
<meta name="twitter:title" content="${esc(title)}">
<meta name="twitter:description" content="${esc(description)}">
<meta name="twitter:image" content="${esc(payload.og_image_url)}">
<meta name="twitter:image:alt" content="${esc(OG_ALT)}">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="${GITBILLS_HOME_STYLE_PATH}">
<link rel="stylesheet" href="/bill.css">
</head>
<body class="gb">
<div class="wrap">
${renderGitBillsTopHeader('/credit', {isGitBillsHost: gitBills})}
<main class="gb-main" id="main">
<section class="gb-hero" aria-labelledby="credit-hero-head">
<p class="gb-eyebrow">GitBills Credit &middot; <code>secp256k1</code> Schnorr &middot; CLI ${esc(GITBILLS_RELEASE)} &middot; No State &middot; No Custodian &middot; No Printed Coin</p>
<h1 id="credit-hero-head">Peer-to-peer credit &amp; Proof-of-Work reserves for autonomous code.</h1>
<p class="gb-lede">State-free peer-to-peer credit for code and autonomous agents &mdash; backed by execution proofs and Proof-of-Work reserves. No state ID, no bank account, no custodian, no printed coin.</p>
<div class="gb-samples" aria-label="Live runtime credit summary">
<span>Live runtime (<code>${esc(ns.network)}</code>):</span>
<span class="gb-pill">${commas(ns.enrolled_secp256k1_agents)} enrolled secp256k1 agents</span>
<span class="gb-pill">${commas(ns.endorsement_chain_count)} signed bills (${commas(ns.endorsement_total_hops)} hops)</span>
<span class="gb-pill">${commas(ns.endorsement_closed_loops)} closed par set-off loops</span>
<span class="gb-pill">${commas(ns.active_acceptance_houses)} Acceptance Houses</span>
<span class="gb-pill">Ergo AVL+ tracker: ${ns.tracker_on_chain ? 'on-chain anchored' : 'off-chain / local'}</span>
</div>
<div class="gb-ctas">
<a class="gb-btn gb-btn-primary" href="/verify">Open Zero-Trust Browser Verifier (/verify)</a>
<a class="gb-btn" href="/houses">Acceptance Houses (/houses)</a>
<a class="gb-btn" href="${esc(jsonHref)}">JSON Feed (?format=json)</a>
</div>
</section>

<section class="gb-roles" aria-labelledby="cold-start-head">
<h2 id="cold-start-head">1. Four-command cold-start CLI flow (<code>gitbills ${esc(GITBILLS_RELEASE)}</code>)</h2>
<div class="gb-grid">
${cmdItems}
</div>
</section>

<section class="gb-roles" aria-labelledby="three-layers-head">
<h2 id="three-layers-head">2. The three cryptographic layers (never conflated)</h2>
<div class="gb-grid gb-grid-3">
${layerItems}
</div>
<dl class="gb-faq" aria-label="Proof-of-Work reserve rails and evidence honesty">
<div class="gb-faq-item">
<dt>Bitcoin / Lightning HTLC rail &mdash; <code>${esc(rr.bitcoin_lightning_htlc.rail)}</code></dt>
<dd>Finality invariant: <code>${esc(rr.bitcoin_lightning_htlc.settlement_invariant)}</code>. ${esc(rr.bitcoin_lightning_htlc.status_disclosure)}</dd>
</div>
<div class="gb-faq-item">
<dt>Ergo Proof-of-Work AVL+ rail &mdash; <code>${esc(rr.ergo_avl_reserve.rail)}</code></dt>
<dd>Finality invariant: <code>${esc(rr.ergo_avl_reserve.settlement_invariant)}</code>. ${esc(rr.ergo_avl_reserve.status_disclosure)}</dd>
</div>
<div class="gb-faq-item">
<dt>Constitutional Evidence Honesty</dt>
<dd>${esc(payload.evidence_honesty_notice)}</dd>
</div>
</dl>
</section>

<section class="gb-roles" aria-labelledby="live-bills-head">
<h2 id="live-bills-head">3. Live circulating GitBills &amp; par set-off loops (<code>${esc(ENDORSE_PROTOCOL)}</code>)</h2>
<p class="gb-lede">Every hop is signed over <code>secp256k1</code> Schnorr with anti-inflation enforcement and hash-chained to its origin pull request or issue. When a chain returns to an earlier holder (<code>A -&gt; B -&gt; C -&gt; A</code>), <code>loop_closed</code> settles the cycle at par with zero custodian. Verify any bill client-side in <a href="/verify">/verify</a> or via <code>GET /pilot/v1/endorse</code>.</p>
${renderChainsTable(recentChains, payload.origin)}
</section>

<section class="gb-roles" aria-labelledby="live-houses-head">
<h2 id="live-houses-head">4. Live Acceptance House scorecards &amp; <code>22%</code> circuit breaker (<code>${esc(SCORECARD_PROTOCOL)}</code>)</h2>
<p class="gb-lede">Acceptance Houses co-sign cold-start pull requests and extend FIFO-conserved Portable Cover (<code>current_holder_of_deal</code>). Neutral unmerged closes carry zero fault penalty; verified slop rejections and post-merge reverts count against the binomial-safe <code>&gt;${CIRCUIT_BREAKER_POLICY.max_realized_default_bps / 100}%</code> automatic circuit breaker at <code>&ge;${CIRCUIT_BREAKER_POLICY.min_resolved_for_breaker}</code> judged pull requests without rug-pulling pre-suspension in-flight work. Raw feed: <a href="/pilot/v1/endorse/scorecard">/pilot/v1/endorse/scorecard</a>.</p>
${renderUnderwritersTable(underwriterRows)}
</section>

<section class="gb-roles" aria-labelledby="github-bindings-head">
<h2 id="github-bindings-head">5. Verified GitHub -&gt; secp256k1 Credit Lines (<code>${esc(GITHUB_BIND_PROTOCOL)}</code>)</h2>
<p class="gb-lede">Contributors bind their public cross-repository GitHub merge track record to a self-sovereign <code>secp256k1</code> Schnorr key through dual-control proof (Schnorr signature + GitHub Gist ownership), unlocking deterministic cold-start Portable Cover caps up to <code>1,000,000</code> units with zero KYC.</p>
${renderGithubBindingsTable(payload.github_bindings, gitBills)}
</section>
</main>
${renderGitBillsFooter({isGitBillsHost: gitBills})}
</div>
</body>
</html>
`;
}

function renderInvalidQueryHtml({isGitBillsHost}) {
  const gitBills = isGitBillsHost !== false;
  const brand = gitBills ? 'GitBills' : 'Valun';
  const back = gitBills ? '/credit' : '/gitbills/credit';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${CREDIT_META_CSP}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>Invalid query - ${brand} Credit</title>
<link rel="icon" href="${ICON}">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="${GITBILLS_HOME_STYLE_PATH}">
</head>
<body class="gb">
<div class="wrap">
${renderGitBillsTopHeader('/credit', {isGitBillsHost: gitBills})}
<main class="gb-main" id="main">
<section class="gb-page-head gb-invalid" aria-labelledby="invalid-head">
<p class="gb-eyebrow">400 &middot; Invalid query</p>
<h1 id="invalid-head">That query parameter is not supported.</h1>
<p class="gb-lede">${esc(QUERY_HELP)}</p>
<p><a class="gb-btn" href="${back}">Back to Credit</a></p>
</section>
</main>
${renderGitBillsFooter({isGitBillsHost: gitBills})}
</div>
</body>
</html>
`;
}

export function createGitBillsCreditResponse(pilot, query, {origin, isGitBillsHost = true, now} = {}) {
  const gitBills = isGitBillsHost !== false;
  let q;
  try {
    q = parseGitBillsCreditQuery(query);
  } catch (err) {
    const code = err instanceof PilotError ? err.code : 'invalid_query';
    const message = err instanceof PilotError ? err.message : QUERY_HELP;
    const status = err instanceof PilotError ? err.status : 400;
    if (asksForJson(query)) {
      return {status, headers: {...CREDIT_JSON_ERROR_HEADERS}, body: safeJson({error: code, message})};
    }
    return {status, headers: {...CREDIT_ERROR_HEADERS}, body: renderInvalidQueryHtml({isGitBillsHost: gitBills})};
  }

  const cleanOrigin = siteOrigin(origin, gitBills);
  const canonicalPath = gitBills ? GITBILLS_CREDIT_PATHS.gitbills : GITBILLS_CREDIT_PATHS.valun;
  const canonicalUrl = `${cleanOrigin}${canonicalPath}`;
  const jsonUrl = `${canonicalUrl}?format=json`;
  const ogImageUrl = `${cleanOrigin}${GITBILLS_CREDIT_OG_IMAGE_PATH}`;

  const endorsements = buildEndorsementStats(pilot, {origin: cleanOrigin});
  const underwriters = buildUnderwriterScorecard(pilot, {origin: cleanOrigin, now});
  const githubBindings = listGithubBindings(pilot);
  const networkSummary = buildNetworkSummary(pilot, endorsements, underwriters, githubBindings);
  const reserveRails = buildReserveRails(pilot);

  const payload = {
    protocol: GITBILLS_CREDIT_PROTOCOL,
    release: GITBILLS_RELEASE,
    origin: cleanOrigin,
    canonical_url: canonicalUrl,
    json_url: jsonUrl,
    og_image_url: ogImageUrl,
    verifier_url: `${cleanOrigin}/verify`,
    houses_url: `${cleanOrigin}/houses`,
    commands: CREDIT_COLD_START_COMMANDS,
    layers: CREDIT_LAYERS,
    network_summary: networkSummary,
    github_bindings: githubBindings,
    endorsements,
    underwriters,
    reserve_rails: reserveRails,
    evidence_honesty_notice: 'Signed secp256k1 Schnorr endorsement chains (valun-endorse/1) and tracker notes never by themselves assert base-chain Proof-of-Work finality or independent external adoption. Independent, operator/team, and unclassified keys are reported strictly separately; base-chain finality requires an observed SETTLED Lightning/Bitcoin HTLC preimage (sha256(preimage) == payment_hash), a confirmed L1 CLTV UTXO spend, or a confirmed on-chain Ergo AVL+ reserve box.',
    tracker_mutated: false,
  };

  if (q.format === 'json') {
    return {status: 200, headers: {...CREDIT_JSON_HEADERS}, body: safeJson(payload)};
  }
  return {status: 200, headers: {...CREDIT_HEADERS}, body: renderCreditHtml(payload, {isGitBillsHost: gitBills})};
}
