// Read-only public atlas and illustrative integer accounting; no route registration.
import {PilotError} from './core.mjs';
import {billList} from './bills.mjs';
import {counterList} from './discovery.mjs';
import {creditsText, formatCredits} from './presentment.mjs';
import {SCALE as LEDGER_SCALE} from './units.mjs';
import {buildPioneerPassport, safePioneerText} from './gitbills-pioneer.mjs';

export const NETWORK_PROTOCOL = 'gitbills-network/1';
export const NETWORK_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const NETWORK_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': NETWORK_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
});
const JSON_HEADERS = Object.freeze({...NETWORK_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});
const SCALE = 1_000_000n;
const SPECIALTIES = Object.freeze(['fuzz', 'openapi', 'mcp', 'sarif']);
const HANDLES = Object.freeze(['thanhthiencoder', 'cys666270', 'u1656351159', 'veriton-dev']);
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const QUERY_KEYS = new Set(['credits', 'merged_prs', 'specialty', 'ref']);
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
const units = value => BigInt(count(value));
const list = value => value && typeof value === 'object' ? Object.values(value).filter(Boolean) : [];
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const invalid = () => { throw new PilotError('invalid_query', 'Use 0.01 to 100000 Credits with up to 6 decimal places, 0 to 1000 merged PRs, a supported specialty, and an optional public referral handle.', 400); };

export function safeNetworkText(value) { return safePioneerText(value); }
const esc = value => safeNetworkText(typeof value === 'number' ? String(count(value)) : value)
  .replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const decimal = value => {
  const fraction = (value % SCALE).toString().padStart(6, '0').replace(/0+$/, '');
  return `${value / SCALE}${fraction ? `.${fraction}` : ''}`;
};
const display = value => formatCredits(value, {scale: 1_000_000});
// Individual ledger amounts are safe integers; their aggregate can exceed that range.
function ledgerDisplay(value) {
  if (value <= BigInt(Number.MAX_SAFE_INTEGER)) return creditsText(value);
  const scale = BigInt(LEDGER_SCALE), places = String(LEDGER_SCALE).length - 1;
  const fraction = (value % scale).toString().padStart(places, '0').replace(/0+$/, '');
  return `${value / scale}${fraction ? `.${fraction}` : ''} Credits`;
}

function creditUnits(value) {
  if (!['string', 'number'].includes(typeof value)) invalid();
  const text = String(value);
  if (!/^(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,6})?$/.test(text)) invalid();
  const [whole, fraction = ''] = text.split('.');
  const result = BigInt(whole) * SCALE + BigInt(fraction.padEnd(6, '0'));
  if (result < 10_000n || result > 100_000n * SCALE) invalid();
  return result;
}
function mergedCount(value) {
  if (typeof value === 'string' && /^(?:0|[1-9][0-9]{0,3})$/.test(value)) value = Number(value);
  if (!Number.isSafeInteger(value) || value < 0 || value > 1000) invalid();
  return value;
}
function referral(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value !== 'string' || !HANDLE_RE.test(value) || safeNetworkText(value) !== value) invalid();
  return value;
}
function publicOrigin(value) {
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value)
      || /[%\\<>"'`]/.test(value) || safeNetworkText(value) !== value) invalid();
  let url;
  try { url = new URL(value); } catch { invalid(); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (!(url.protocol === 'https:' || (url.protocol === 'http:' && local))
      || url.username || url.password || url.pathname !== '/' || url.search || url.hash
      || (!local && !url.hostname.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)))) invalid();
  if (safeNetworkText(url.origin) !== url.origin) invalid();
  return url.origin;
}
function parseQuery(query) {
  if (query === null || query === undefined) return {};
  let entries;
  if (typeof query === 'string') {
    if (query.length > 2048 || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalid();
    entries = new URLSearchParams(query);
  } else if (query instanceof URLSearchParams) entries = query;
  else if (plain(query)) {
    if (Reflect.ownKeys(query).some(key => typeof key !== 'string' || !QUERY_KEYS.has(key))) invalid();
    entries = Object.entries(query).filter(([, value]) => value !== undefined);
  } else invalid();
  const result = {}, seen = new Set();
  for (const [key, value] of entries) {
    if (!QUERY_KEYS.has(key) || seen.has(key)) invalid();
    seen.add(key); result[key] = value;
  }
  return result;
}

/** Each amount is a decimal string derived from integer micro-Credits. */
export function simulateClearingLanes({credits = '10', merged_prs = 3, specialty = 'mcp', ref = null,
  origin = 'https://valun.tech', isGitBillsHost = false} = {}) {
  const face = creditUnits(credits), merged = mergedCount(merged_prs), validRef = referral(ref);
  if (!SPECIALTIES.includes(specialty)) invalid();
  const baseOrigin = publicOrigin(origin), prefix = isGitBillsHost ? '' : '/gitbills';
  const feeBps = merged >= 3 ? 100 : merged >= 1 ? 200 : null;
  // Round the underwriting fee up once, as the Portable Cover calculator does.
  const fee = feeBps === null ? null : (face * BigInt(feeBps) + 9999n) / 10000n;
  // Cancel the same integer amount on each edge, preserving every member's net position.
  const eachCancelled = face * 80n / 100n, cancelled = eachCancelled * 3n, gross = face * 3n;
  return {
    credits: decimal(face), merged_prs: merged, specialty, ref: validRef,
    illustrative_conservation_example: true,
    direct_counter_redemption: {
      title: 'Direct Standing Redemption Counter', face_credits: decimal(face), sla_hours: 24,
      protocol_fee_bps: 0, net_credits_received: decimal(face), par_ratio_pct: 100,
      base_settlement_needed_credits: '0',
      explanation: 'The holder presents Signed Credit Notes to their issuing Standing Redemption Counter for the full face value in services within its 24h SLA.',
    },
    mutual_loop_setoff: {
      title: 'Mutual Set-Off', path: ['A', 'B', 'C', 'A'], face_credits: decimal(face),
      illustrative_conservation_example: true, illustrative_overlap_pct: 80,
      gross_obligations_cleared_credits: decimal(gross), cancelled_by_setoff_credits: decimal(cancelled),
      net_residual_credits: decimal(gross - cancelled),
      cancelled_per_leg_credits: decimal(eachCancelled), residual_per_leg_credits: decimal(face - eachCancelled),
      explanation: 'A pays Pioneer B; B buys an audit from Specialist C; C presents at A’s counter. This example cancels 80% on each of three equal obligations, rounded down per leg. Gross equals cancellation plus residual; residual obligations still require fulfillment. This is not an observed loop.',
    },
    portable_cover_par_acceptance: {
      title: 'Portable Cover At Par Acceptance', face_credits: decimal(face), eligible: feeBps !== null,
      fee_bps: feeBps, underwriting_fee_credits: fee === null ? null : decimal(fee),
      specialist_net_credits: fee === null ? null : decimal(face - fee),
      buyer_par_acceptance_pct: feeBps === null ? null : 100,
      buyer_par_redemption_credits: feeBps === null ? null : decimal(face),
      fallback_sla_hours: feeBps === null ? null : 24, live_signed_guarantee_issued: false,
      explanation: 'Schedule illustration only, assuming zero dishonored presentments. Accepted Portable Cover gives the buyer 100% At Par Acceptance and 24h Clearinghouse Fallback Fulfillment under its terms. Counter publication, applicable amount limits, evidence, capacity, and any required offline blueprint and rehearsal need separate review. This calculation issues no guarantee.',
    },
    cover_url: `${baseOrigin}${prefix}/cover${validRef ? `?ref=${validRef}` : ''}`,
    evidence_honesty_notice: 'These are three acceptance paths for services. Simulated amounts and provisional underwriting fees establish no live activity or external settlement.',
  };
}

// Existing list helpers initialize absent maps. Give them a detached state shell;
// records remain read-only and expiry is projected by their existing read methods.
function readPilot(pilot) {
  const view = Object.create(pilot ?? null), state = {...(pilot?.s ?? {})};
  for (const key of ['participants', 'bills', 'redemption_counters', 'redemption_counters_by_id', 'presentments', 'deals', 'setoffs', 'guarantees']) state[key] ??= {};
  Object.defineProperty(view, 's', {value: state});
  if (typeof view.now !== 'function') Object.defineProperty(view, 'now', {value: () => Date.now()});
  return view;
}

function counterEntry(row) {
  const counter = row.counter ?? {}, stats = row.stats ?? {};
  const services = (counter.services ?? []).map(service => ({
    service: safeNetworkText(service.service), title: safeNetworkText(service.title),
    deliverable: safeNetworkText(service.deliverable), price_credits_display: creditsText(count(service.price)),
  }));
  const handle = safeNetworkText(row.handle);
  return {handle, who_runs: safeNetworkText(row.who_runs), response_sla_hours: count(counter.response_sla_hours),
    services_count: services.length, services, honored_presentments: count(stats.honored_presentments),
    dishonored_presentments: count(stats.dishonored_presentments),
    counter_url: HANDLE_RE.test(handle) && handle === row.handle ? `/counter/${handle}` : null};
}

export function buildNetworkAtlas(pilot = null, {query = null, origin = 'https://valun.tech', isGitBillsHost = false} = {}) {
  const parsed = parseQuery(query), simulator = simulateClearingLanes({...parsed, origin, isGitBillsHost});
  const baseOrigin = publicOrigin(origin), prefix = isGitBillsHost ? '' : '/gitbills';
  const view = readPilot(pilot), now = view.now();
  const bills = billList(view, {includeOperator: true}, now, {limit: null}).bills;
  const repositories = new Map();
  for (const bill of bills) {
    // Repository identity is case-insensitive before its public label is cleaned.
    const key = bill.repo.toLowerCase();
    if (!repositories.has(key)) repositories.set(key, {repo: safeNetworkText(bill.repo), open_bills_count: 0, awarded_bills_count: 0, openUnits: 0n});
    const row = repositories.get(key);
    if (bill.state === 'open') { row.open_bills_count++; row.openUnits += units(bill.amount); }
    if (bill.state === 'awarded') row.awarded_bills_count++;
  }
  const operator = [], independent = [], unknown = [];
  const counterRows = counterList(view, {state: 'active', includeOperator: true}, now);
  for (const row of counterRows.counters) {
    const target = row.who_runs === 'other' ? independent
      : ['operator', 'team', 'house', 'practice'].includes(row.who_runs) ? operator : unknown;
    target.push(counterEntry(row));
  }
  const applied = list(view.s.setoffs).filter(row => row.state === 'applied');
  const settled = list(view.s.deals).filter(row => ['note_issued', 'paid_by_transfer', 'completed'].includes(row.status));
  // Count accepted, signed, unexpired records, never the eligibility schedule.
  const guarantees = list(view.s.guarantees).filter(row => row.state === 'active'
    && Date.parse(row.terms?.expires_at) > now && typeof row.offer?.signature === 'string' && row.offer.signature.length > 0
    && typeof row.acceptance?.signature === 'string' && row.acceptance.signature.length > 0);
  const suffix = simulator.ref ? `?ref=${simulator.ref}` : '';
  const repoRows = [...repositories.values()].map(({openUnits, ...row}) => ({...row, open_credits_display: ledgerDisplay(openUnits)}))
    .sort((a, b) => a.repo.localeCompare(b.repo));
  const openCount = repoRows.reduce((sum, row) => sum + row.open_bills_count, 0);
  return {
    protocol: NETWORK_PROTOCOL, canonical_url: `${baseOrigin}${prefix}/network`, ref: simulator.ref,
    repositories: repoRows,
    counters: {operator_and_team_counters: operator, independent_specialist_counters: independent,
      unclassified_counters: unknown, listed_counters_count: counterRows.counters.length,
      total_counters_count: counterRows.total, truncated: counterRows.total > counterRows.counters.length},
    verified_pioneers: HANDLES.map(handle => buildPioneerPassport(handle, {pilot: view, ref: simulator.ref, origin: baseOrigin, isGitBillsHost})),
    ledger_telemetry: {
      open_bills_count: openCount, signed_open_bounties: openCount,
      awarded_bills_count: repoRows.reduce((sum, row) => sum + row.awarded_bills_count, 0),
      settled_deals_count: settled.length, applied_loop_setoffs_count: applied.length,
      gross_loop_cleared_credits_display: ledgerDisplay(applied.reduce((sum, row) => sum + units(row.amount), 0n)),
      live_signed_guarantees_count: guarantees.length,
      evidence_scope: 'Current local ledger records. Settled deals count issued Signed Credit Notes, completed transfers, and completed deals; this does not establish external settlement. Applied Mutual Set-Off records and signed guarantees are counted separately.',
    },
    clearing_simulator: simulator,
    flywheel_entrypoints: Object.fromEntries([['xray', '/xray'], ['claim', '/claim'], ['cover', '/cover'],
      ['probe_preview', '/probe/preview'], ['specialists', '/specialists'], ['gate', '/gate']].map(([key, path]) => [key, `${prefix}${path}${suffix}`])),
    evidence_honesty_notice: 'Operator and team counters are separate from independent specialist counters. Open bounties are signed obligations; awards, recorded Credit settlement, applied Mutual Set-Off, and live signed guarantees each have their own counts. The Portable Cover schedule is provisional eligibility, not issued cover. Illustrative circulation never increments the live ledger.',
  };
}

export function renderNetworkTopologySvg(atlas = {}) {
  const ledger = atlas.ledger_telemetry ?? {}, counters = atlas.counters ?? {};
  const columns = [
    ['Repositories & Bounties', `${count(atlas.repositories?.length)} repositories`, `${count(ledger.open_bills_count)} signed open bounties`, `${count(ledger.awarded_bills_count)} awarded bounties`],
    ['Combine Pioneers', `${count(atlas.verified_pioneers?.length)} canonical pioneers`, 'Verified work evidence', 'Enrollment shown separately'],
    ['24h Standing Counters', `${count(counters.operator_and_team_counters?.length)} ${counters.truncated ? 'listed ' : ''}operator / team`, `${count(counters.independent_specialist_counters?.length)} ${counters.truncated ? 'listed ' : ''}independent specialists`, 'Live SLA shown per counter'],
    ['Loop Set-Off & Portable Cover', `${count(ledger.applied_loop_setoffs_count)} applied set-offs`, `${count(ledger.live_signed_guarantees_count)} live signed guarantees`, 'Schedule is not live cover'],
  ];
  const text = (x, y, value, size = 14, fill = '#f2f5fa') => `<text x="${x}" y="${y}" font-size="${size}" fill="${fill}">${esc(value)}</text>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="960" height="300" viewBox="0 0 960 300" role="img" aria-label="Live GitBills network atlas" font-family="Verdana,sans-serif">
<rect width="960" height="300" fill="#090b10"/>
${columns.map((column, i) => {
    const x = 12 + i * 238;
    return `${i < 3 ? `<line x1="${x + 222}" y1="143" x2="${x + 238}" y2="143" stroke="#8cf2c2" stroke-width="2"/>` : ''}<rect x="${x}" y="50" width="222" height="186" rx="12" fill="#11151e" stroke="#27303d"/>
<circle cx="${x + 18}" cy="76" r="5" fill="#8cf2c2"/>
${text(x + 12, 105, column[0], 12, '#8cf2c2')}${text(x + 12, 145, column[1], 13)}${text(x + 12, 177, column[2], 12)}${text(x + 12, 209, column[3], 11, '#a4afc0')}`;
  }).join('\n')}
${text(24, 274, 'Observed counts only. The acceptance path simulator is an illustrative conservation example.', 13, '#a4afc0')}
</svg>`;
}

function renderNetworkPage(atlas, isGitBillsHost) {
  const prefix = isGitBillsHost ? '' : '/gitbills', s = atlas.clearing_simulator, live = atlas.ledger_telemetry;
  const fact = (label, value) => `<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`;
  const counterRows = rows => rows.map(row => `<tr><th scope="row">${esc(row.handle)}</th><td>${row.response_sla_hours}h</td><td>${row.services_count}</td><td>${row.honored_presentments}</td><td>${row.dishonored_presentments}</td></tr>`).join('');
  const table = (title, rows) => `<section><h2>${title}</h2><div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Handle</th><th scope="col">SLA</th><th scope="col">Services</th><th scope="col">Honored</th><th scope="col">Dishonored</th></tr></thead><tbody>${counterRows(rows)}</tbody></table></div>${rows.length ? '' : '<p>No active counters recorded in this group.</p>'}</section>`;
  const d = s.direct_counter_redemption, m = s.mutual_loop_setoff, c = s.portable_cover_par_acceptance;
  const creditDisplay = amount => display(creditUnits(amount));
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${esc(NETWORK_CSP)}"><meta name="referrer" content="no-referrer">
<title>Live Network &amp; Clearing Atlas | GitBills</title><link rel="canonical" href="${esc(atlas.canonical_url)}"><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/loop.css"></head>
<body><a class="skip" href="#main">Skip to content</a><header class="top"><a class="brand" href="${prefix || '/'}">GitBills</a></header>
<main id="main" class="card"><h1>Live Network &amp; Clearing Atlas</h1><p>Signed Credit Notes connect verified work, Standing Redemption Counters, Mutual Set-Off, and Portable Cover.</p>
${renderNetworkTopologySvg(atlas)}<p class="honesty">${esc(atlas.evidence_honesty_notice)}</p>
<section><h2>Repositories &amp; Bounties</h2><div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Repository</th><th scope="col">Signed open bounties</th><th scope="col">Awarded</th><th scope="col">Open Credits</th></tr></thead><tbody>${atlas.repositories.map(row => `<tr><th scope="row">${esc(row.repo)}</th><td>${row.open_bills_count}</td><td>${row.awarded_bills_count}</td><td>${esc(row.open_credits_display)}</td></tr>`).join('')}</tbody></table></div></section>
${atlas.counters.truncated ? `<p>Showing ${atlas.counters.listed_counters_count} of ${atlas.counters.total_counters_count} active counters under the public directory limit. Group and diagram counts describe the listed subset.</p>` : ''}
${table('Operator and team counters', atlas.counters.operator_and_team_counters)}${table('Independent specialist counters', atlas.counters.independent_specialist_counters)}
<section><h2>Combine Pioneers</h2><ul>${atlas.verified_pioneers.map(p => `<li><a href="${esc(p.passport_url)}">@${esc(p.handle)}</a>: ${count(p.verified_clean_prs)} verified clean PRs; ${esc(p.earned_credits_display)} earned; ${esc(p.queued_credits_display)} queued. Portable Cover schedule: ${p.portable_cover_tier.fee_bps === null ? 'not yet eligible' : `${p.portable_cover_tier.fee_bps} bps`}.</li>`).join('')}</ul></section>
<section><h2>Live ledger evidence</h2><dl class="facts">${fact('Signed open bounties', live.open_bills_count)}${fact('Awarded bounties', live.awarded_bills_count)}${fact('Recorded Credit settlements', live.settled_deals_count)}${fact('Applied loop set-offs', live.applied_loop_setoffs_count)}${fact('Gross obligations cleared by live set-off', live.gross_loop_cleared_credits_display)}${fact('Live signed guarantees', live.live_signed_guarantees_count)}</dl><p>${esc(live.evidence_scope)}</p></section>
<section><h2>Acceptance Path Simulator</h2><form method="GET" action="${prefix}/network"><label for="credits">Credits</label><input id="credits" name="credits" type="number" min="0.01" max="100000" step="0.000001" value="${esc(s.credits)}" required>
<label for="merged">Verified clean merged PRs</label><input id="merged" name="merged_prs" type="number" min="0" max="1000" step="1" value="${s.merged_prs}" required><label for="specialty">Specialty</label><select id="specialty" name="specialty">${SPECIALTIES.map(value => `<option value="${value}"${s.specialty === value ? ' selected' : ''}>${value}</option>`).join('')}</select><label for="ref">Referral handle</label><input id="ref" name="ref" minlength="3" maxlength="24" pattern="[a-z][a-z0-9_-]{2,23}" value="${esc(s.ref ?? '')}"><button type="submit">Simulate clearing lanes</button></form>
<p>Illustrative conservation example only. Each lane begins with ${esc(creditDisplay(s.credits))}. The Cover schedule assumes zero dishonored presentments.</p>
<div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Direct counter redemption</th><th scope="col">Mutual Set-Off</th><th scope="col">Portable Cover At Par Acceptance</th></tr></thead><tbody><tr>
<td>${esc(d.net_credits_received)} Credits in services; 0 bps protocol fee; 100% At Par; ${d.sla_hours}h SLA; 0 Credits base settlement needed.</td>
<td>A → B → C → A: ${esc(m.gross_obligations_cleared_credits)} gross = ${esc(m.cancelled_by_setoff_credits)} cancelled + ${esc(m.net_residual_credits)} residual Credits. Residual fulfillment remains due.</td>
<td>${c.eligible ? `${c.fee_bps} bps; ${esc(c.underwriting_fee_credits)} Credits fee + ${esc(c.specialist_net_credits)} Credits specialist net = ${esc(c.face_credits)} Credits face. Buyer: 100% At Par Acceptance; 24h Clearinghouse Fallback Fulfillment under accepted terms.` : 'One verified clean merged PR unlocks the 200 bps schedule; three unlock 100 bps. No fee or guarantee is quoted for zero PRs.'}</td>
</tr></tbody></table></div><p>${esc(m.explanation)}</p><p>${esc(c.explanation)}</p><p>${esc(s.evidence_honesty_notice)}</p></section>
<nav aria-label="Next steps">${Object.entries(atlas.flywheel_entrypoints).map(([key, url]) => `<a href="${esc(url)}">${esc({xray: 'Repository X-Ray', claim: 'Launch a counter', cover: 'Portable Cover', probe_preview: 'Preview a probe', specialists: 'Specialist counters', gate: 'PR gate'}[key])}</a>`).join(' · ')}</nav>
</main><footer class="foot"><p>${NETWORK_PROTOCOL}</p></footer></body></html>`;
}

export function createNetworkResponse(query, {pilot = null, origin = 'https://valun.tech', isGitBillsHost = false, format = 'html'} = {}) {
  if (!['html', 'json'].includes(format)) invalid();
  const payload = buildNetworkAtlas(pilot, {query, origin, isGitBillsHost});
  const body = format === 'json' ? JSON.stringify(payload).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
    : renderNetworkPage(payload, isGitBillsHost);
  return {status: 200, headers: format === 'json' ? JSON_HEADERS : NETWORK_HEADERS, body, payload};
}
