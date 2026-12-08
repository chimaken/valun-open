// Wave 73: the Acceptance House Observatory (GET /houses, also /gitbills/houses) and the embeddable underwriter badges
// (GET /badge/underwriter/<handle>.svg).
//
// /houses reads the live closed-loop PR underwriter scorecard (lib/pilot/endorse.mjs buildUnderwriterScorecard): every
// house that vouched a pull request with a signed vouch_pr hop, its GitHub-verified valun-pr-outcome/1 outcomes, its
// ADR-034 circuit-breaker status and its #250 par pricing, in the independent, operator_and_team and unknown evidence
// groups. Beside it, and never mixed into it, an interactive replay of the Wave 69 deterministic 2,000-PR simulation
// (SEED 2026120469): a frozen snapshot (WAVE69_SIMULATION_SNAPSHOT) that every surface showing it labels as a simulated
// model, and that counts toward nothing live (no scorecard row, no first light).
//
// The page has no inline script or style (HOUSES_CSP: script-src 'self', style-src 'self'). /site.css, /bill.css and
// /houses.css style it; /houses.js (renderHousesClientScript: plain DOM, createElement and textContent, never innerHTML)
// drives the epoch buttons and the copy buttons. Every value is HTML-escaped. The badges are renderBadge's two-part SVG
// (lib/pilot/badges.mjs: <svg>, <rect> and <text> only), which lib/http.mjs serves with BADGE_HEADERS.
//
// Nothing here writes: no tracker balance, reserve, note or record moves (tracker_mutated: false).
import {PilotError} from './core.mjs';
import {NETWORK, ON_TESTNET} from './units.mjs';
import {renderBadge} from './badges.mjs';
import {buildUnderwriterScorecard, CIRCUIT_BREAKER_POLICY, SCORECARD_PROTOCOL, PR_OUTCOME_PROTOCOL} from './endorse.mjs';
import {computeFirstLight} from './first-light.mjs';
import {productNav} from './product-nav.mjs';

export const HOUSES_PROTOCOL = 'valun-acceptance-houses/1';
export const HOUSES_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const HOUSES_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': HOUSES_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});
export const HOUSES_JSON_HEADERS = Object.freeze({...HOUSES_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});
export const HOUSES_SCRIPT_HEADERS = Object.freeze({
  'Content-Type': 'text/javascript; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
});
// A README shows a badge without the page's honesty notes, so on the testnet its left label says so (as the counter's
// badge does). gitbills.com's copy carries its own brand instead.
export const UNDERWRITER_BADGE_LABEL = ON_TESTNET ? 'Acceptance House (testnet)' : 'Acceptance House';
export const GITBILLS_UNDERWRITER_BADGE_LABEL = 'GitBills Underwriter';
export const UNDERWRITER_HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
export const SIMULATION_LABEL = 'SIMULATED MODEL · SEED 2026120469 · NOT LIVE TESTNET ACTIVITY';
export const LIVE_LABEL = `LIVE ${ON_TESTNET ? 'TESTNET' : 'NETWORK'} · ${NETWORK} · $0 REAL-MONEY VALUE`;
// The oldest released client whose `endorse`, `endorse outcome` and `endorse scorecard` the 3-command section names.
export const HOUSES_MIN_CLIENT = 'valun==0.9.29';

const BADGE_COLORS = Object.freeze({unrated: '#6b7280', suspended: '#dc2626', caution: '#b7791f', good: '#2f8f5b'});
const GROUP_KEYS = Object.freeze(['independent', 'operator_and_team', 'unknown']);
const GROUPS = Object.freeze([
  Object.freeze(['independent', 'Independent Acceptance Houses', 'The house and every canonical attester of its outcomes declare distinct outside operators. A declared operator does not prove independence.']),
  Object.freeze(['operator_and_team', 'Operator & Team Lab Houses', 'Run by the operator or the team (house, practice or team agents): lab evidence, never outside adoption.']),
  Object.freeze(['unknown', 'Unclassified Houses', 'Who runs these houses is not established by the participant record (no operator declared, a placeholder, or an operator shared between the house and an attester).']),
]);
const GROUP_TAGS = Object.freeze({independent: 'Independent', operator_and_team: 'Operator & team', unknown: 'Unclassified'});
const STATUS_WORDS = Object.freeze({veteran: 'VETERAN', active: 'ACTIVE', caution_throttled: 'CAUTION', suspended_circuit_breaker: 'SUSPENDED', unrated: 'UNRATED'});
const STATUS_TONES = Object.freeze({veteran: 'good', active: 'good', caution_throttled: 'caution', suspended_circuit_breaker: 'over', unrated: 'none'});
const QUERY_FIELDS = new Set(['handle', 'format']);
const FORMATS = new Set(['html', 'json']);
const QUERY_MAX = 512;
const CLIENT_PIN_RE = /^valun==(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,3})$/;

const fail = (code, message, status = 400) => { throw new PilotError(code, message, status); };
const invalidQuery = (message = 'Use an optional lowercase underwriter handle (3-24 characters: a-z, 0-9, _ and -, starting with a letter) and an optional format=html or format=json, each at most once; no other parameter.') => fail('invalid_query', message);
const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const whole = v => (Number.isFinite(Number(v)) ? Math.trunc(Number(v)) : 0);
const commas = n => String(whole(n)).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
const plural = (n, word) => `${commas(n)} ${whole(n) === 1 ? word : /(?:ch|sh|s|x)$/.test(word) ? `${word}es` : `${word}s`}`;
const pctText = v => (Number.isFinite(v) ? `${v}%` : 'unrated');
// JSON for a page or a script: <, >, & and the two Unicode line terminators (U+2028, U+2029) as escapes.
const JSON_UNSAFE_RE = new RegExp(`[<>&${String.fromCharCode(0x2028, 0x2029)}]`, 'g');
const safeJson = v => JSON.stringify(v).replace(JSON_UNSAFE_RE, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};

// An origin as the page names itself: https (or http on a loopback name), a host and no path, query or credentials.
function publicOrigin(value) {
  const bad = () => invalidQuery('Invalid origin URL.');
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value) || /[%\\<>"'`]/.test(value)) bad();
  let url;
  try { url = new URL(value); } catch { bad(); }
  const host = url.hostname, local = ['localhost', '127.0.0.1', '[::1]'].includes(host);
  const domain = local || (host.includes('.') && !host.startsWith('.') && !host.endsWith('.')
    && host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)));
  if (!domain || !(url.protocol === 'https:' || (local && url.protocol === 'http:')) || url.username || url.password
    || url.pathname !== '/' || url.search || url.hash) bad();
  return url.origin;
}

// The client release the commands name: the pin given (valun==X.Y.Z), never older than HOUSES_MIN_CLIENT; anything else
// (a hostile or malformed string) is never interpolated: the minimum is named instead.
export function housesClientVersion(client) {
  const min = CLIENT_PIN_RE.exec(HOUSES_MIN_CLIENT).slice(1).map(Number);
  const m = typeof client === 'string' ? CLIENT_PIN_RE.exec(client) : null;
  const v = m ? m.slice(1).map(Number) : min;
  const newer = v[0] !== min[0] ? v[0] > min[0] : v[1] !== min[1] ? v[1] > min[1] : v[2] >= min[2];
  return (newer ? v : min).join('.');
}

// ---------- the badges (GET /badge/underwriter/<handle>.svg) ----------
export const underwriterBadgePath = handle => `/badge/underwriter/${handle}.svg`;
export const underwriterBadgeLabel = ({isGitBillsHost = false} = {}) => (isGitBillsHost ? GITBILLS_UNDERWRITER_BADGE_LABEL : UNDERWRITER_BADGE_LABEL);
export function underwriterEmbedMarkdown(handle, {origin = 'https://valun.tech', isGitBillsHost = false} = {}) {
  if (typeof handle !== 'string' || !UNDERWRITER_HANDLE_RE.test(handle)) invalidQuery();
  const o = publicOrigin(origin);
  return `[![${underwriterBadgeLabel({isGitBillsHost})}](${o}${underwriterBadgePath(handle)})](${o}/houses?handle=${handle})`;
}

// The scorecard row of `handle` in any of the three evidence groups (null when it has none).
export function findUnderwriterRow(scorecard, handle) {
  for (const key of GROUP_KEYS) {
    const rows = scorecard?.[key]?.underwriters;
    if (!Array.isArray(rows)) continue;
    const row = rows.find(r => r?.underwriter_handle === handle);
    if (row) return row;
  }
  return null;
}

// The badge of `handle`, read from `scorecard` (buildUnderwriterScorecard's answer, whole or filtered to the handle):
// {status, svg}. 400 with a grey "invalid handle" badge for anything but a Valun handle; 200 otherwise.
export function renderUnderwriterBadgeSvg(scorecard, handle, {isGitBillsHost = false} = {}) {
  const label = underwriterBadgeLabel({isGitBillsHost});
  if (typeof handle !== 'string' || !UNDERWRITER_HANDLE_RE.test(handle)) {
    return {status: 400, svg: renderBadge(label, 'invalid handle', BADGE_COLORS.unrated)};
  }
  const row = findUnderwriterRow(scorecard, handle);
  const judged = whole(row?.outcomes?.judged);
  if (!row || judged === 0) return {status: 200, svg: renderBadge(label, `@${handle} · unrated · 0 judged`, BADGE_COLORS.unrated)};
  const par = row.par_pricing?.face_weighted_pct_display;
  const parSuffix = typeof par === 'string' && par ? ` · ${par}` : '';
  switch (row.circuit_breaker_status) {
    case 'suspended_circuit_breaker':
      return {status: 200, svg: renderBadge(label, `@${handle} · SUSPENDED · ${pctText(row.verified_default_rate_pct)} fault`, BADGE_COLORS.suspended)};
    case 'caution_throttled': {
      const mult = Number.isFinite(row.vouch_capacity_multiplier) ? row.vouch_capacity_multiplier : 0.5;
      return {status: 200, svg: renderBadge(label, `@${handle} · CAUTION · ${pctText(row.merge_rate_pct)} merge · ${mult}x`, BADGE_COLORS.caution)};
    }
    case 'veteran':
      return {status: 200, svg: renderBadge(label, `@${handle} · VETERAN · ${pctText(row.merge_rate_pct)} merge${parSuffix}`, BADGE_COLORS.good)};
    default:
      return {status: 200, svg: renderBadge(label, `@${handle} · ${pctText(row.merge_rate_pct)} merge${parSuffix}`, BADGE_COLORS.good)};
  }
}

// ---------- the live readouts ----------
const statusOf = row => {
  if (!row || !(whole(row.outcomes?.judged) > 0)) return 'unrated';
  const s = row.circuit_breaker_status;
  return s !== 'unrated' && Object.hasOwn(STATUS_WORDS, s) ? s : 'active';
};

// How far `row` stands from the ADR-034 breaker (CIRCUIT_BREAKER_POLICY: it trips above max_realized_default_bps once
// min_resolved_for_breaker outcomes are judged; neutral closes are never judged).
export function breakerDistance(row) {
  const P = CIRCUIT_BREAKER_POLICY, max = P.max_realized_default_bps, armAt = P.min_resolved_for_breaker;
  const judged = Math.max(0, whole(row?.outcomes?.judged)), bps = Math.max(0, whole(row?.realized_default_bps));
  const distance = max - bps, armed = judged >= armAt;
  const out = (state, text, short) => ({state, armed, judged, min_judged_to_arm: armAt, realized_default_bps: bps, breaker_bps: max,
    distance_bps: distance, text, short});
  if (row?.circuit_breaker_status === 'suspended_circuit_breaker') {
    return out('tripped', `Tripped: ${commas(bps)} bps > ${commas(max)} bps over ${plural(judged, 'judged outcome')}${row.suspended_at ? ` (suspended at ${row.suspended_at})` : ''}. New vouch_pr hops are refused; PR-specific vouches made before the trip keep their pass.`, 'tripped');
  }
  if (judged === 0) return out('unrated', `Unrated: no judged outcome yet. The breaker arms at ${armAt} judged outcomes.`, `arms at ${armAt} judged`);
  if (!armed) {
    return out('not_armed', distance >= 0
      ? `${commas(distance)} bps below the ${commas(max)} bps line; the breaker arms at ${armAt} judged outcomes (${judged}/${armAt} so far).`
      : `${commas(-distance)} bps above the ${commas(max)} bps line, but the breaker arms only at ${armAt} judged outcomes (${judged}/${armAt} so far).`,
    `arms at ${armAt} judged (${judged}/${armAt})`);
  }
  return out('armed', `${commas(distance)} bps of headroom below the ${commas(max)} bps breaker (armed: ${plural(judged, 'judged outcome')}).`, `${commas(distance)} bps headroom`);
}

const P = CIRCUIT_BREAKER_POLICY;
const MULTIPLIER_NOTES = Object.freeze({
  veteran: `veteran: at least ${P.veteran_min_resolved} judged, at most ${commas(P.veteran_max_default_bps)} bps, at least ${P.veteran_min_distinct_repos} distinct repos`,
  active: 'active',
  caution_throttled: `caution: above ${commas(P.caution_default_bps)} bps at ${P.caution_min_resolved} or more judged`,
  suspended_circuit_breaker: `suspended: above ${commas(P.max_realized_default_bps)} bps at ${P.min_resolved_for_breaker} or more judged`,
  unrated: 'unrated: no judged outcome yet',
});
const multiplierText = row => {
  const mult = Number.isFinite(row?.vouch_capacity_multiplier) ? row.vouch_capacity_multiplier : 1;
  return `${mult}x (${MULTIPLIER_NOTES[statusOf(row)]})`;
};
const parText = par => {
  if (!par || !(whole(par.qualified_transfer_count) > 0) || !par.face_weighted_pct_display) {
    return `unpriced: no qualified #250 secondary transfer of this house's notes yet${whole(par?.unqualified_transfer_count) > 0 ? ` (${plural(par.unqualified_transfer_count, 'unqualified transfer')}, not counted)` : ''}`;
  }
  return `${par.face_weighted_pct_display} of face, face-weighted over ${plural(par.qualified_transfer_count, 'qualified transfer')} (${par.par_status === 'at_par' ? 'at par' : par.par_status})`;
};
const parShort = par => (par?.face_weighted_pct_display && whole(par.qualified_transfer_count) > 0
  ? `${par.face_weighted_pct_display} (${par.par_status === 'at_par' ? 'at par' : par.par_status})` : 'unpriced');

// What the live record says of first light (E-CIRC-1): applied Basis transfers A -> B -> C among three independent
// participants, which underwriter vouches and PR outcomes never are. null when it cannot be read here.
function firstLightCount(pilot) {
  if (!plain(pilot?.s)) return 0;
  try {
    const n = computeFirstLight(pilot).count;
    return Number.isSafeInteger(n) && n >= 0 ? n : null;
  } catch { return null; }
}

function liveEvidence(pilot, scorecard) {
  const rows = GROUP_KEYS.flatMap(k => (Array.isArray(scorecard?.[k]?.underwriters) ? scorecard[k].underwriters : []));
  const byStatus = Object.fromEntries(Object.keys(STATUS_WORDS).map(s => [s, 0]));
  for (const r of rows) byStatus[statusOf(r)] += 1;
  return {
    network: NETWORK,
    testnet: ON_TESTNET,
    simulated: false,
    label: LIVE_LABEL,
    real_money_value_usd: 0,
    first_light_count: firstLightCount(pilot),
    houses_by_status: byStatus,
    evidence_groups: Object.fromEntries(GROUP_KEYS.map(k => [k, whole(scorecard?.[k]?.underwriter_count)])),
    judged_outcomes: rows.reduce((a, r) => a + whole(r.outcomes?.judged), 0),
    neutral_closes: rows.reduce((a, r) => a + whole(r.outcomes?.closed_unmerged), 0),
    reads_as: `Read from this server's signed records on every request: vouch_pr endorsement hops and GitHub-verified ${PR_OUTCOME_PROTOCOL} attestations. On valun-testnet-1, Credits carry $0 real-money value. Underwriter vouches and PR outcomes never count toward first light (E-CIRC-1), which counts only applied Basis transfers A -> B -> C among three independent participants with distinct operators.`,
  };
}

// ---------- the Wave 69 simulation (frozen; never live) ----------
const SIM_HOUSES = Object.freeze({
  rubber: Object.freeze({handle: 'rubber-stamp-house', vouches: 25, merged: 7, neutral: 2, fault: 16, fault_bps: 6400, net_cr: '-3.0320', equilibrium_fee_bps: null}),
  prudent: Object.freeze({handle: 'prudent-house', vouches: 166, merged: 135, neutral: 18, fault: 13, fault_bps: 783, net_cr: '+2.5434', equilibrium_fee_bps: 344}),
  guild: Object.freeze({handle: 'guild-specialty-house', vouches: 142, merged: 104, neutral: 29, fault: 9, fault_bps: 633, net_cr: '+0.2646', equilibrium_fee_bps: 307}),
});
// One house at one milestone epoch: its breaker status and the figures the snapshot publishes for that epoch (null where
// it publishes none: the two active houses' figures are published for Epoch 40 only).
const atEpoch = (house, status, {figures = false, money = false, note}) => ({
  handle: house.handle, status, figures_published: figures,
  vouches: figures ? house.vouches : null, merged: figures ? house.merged : null, neutral: figures ? house.neutral : null,
  fault: figures ? house.fault : null, fault_bps: figures ? house.fault_bps : null,
  net_cr: money ? house.net_cr : null, equilibrium_fee_bps: money ? house.equilibrium_fee_bps : null, note,
});
const HALTED = 'Halted since Epoch 1: takes no new vouches (Epochs 2..40); figures as at the trip.';
const NOT_TRIPPED = 'Active: has not tripped the breaker. Its per-epoch figures are published for Epoch 40 only.';

export const WAVE69_SIMULATION_SNAPSHOT = deepFreeze({
  name: 'Wave 69 deterministic 2,000-PR simulation (SEED 2026120469)',
  label: SIMULATION_LABEL,
  simulated: true,
  deterministic: true,
  seed: 2026120469,
  counts_toward_live_testnet: false,
  counts_toward_first_light: false,
  total_prs: 2000,
  epochs: 40,
  slop_prs: 1000,
  zero_capital_legit_prs: 471,
  circuit_breaker: {max_fault_bps: 2200, threshold_pct: 22, min_resolved_vouches: 25},
  fault_bps_basis: 'Fault bps in this snapshot are faults over all resolved vouches (merged + neutral + fault), as the Wave 69 model computed them. Live scorecards (since Wave 72) compute them over judged outcomes only (merged + fault), so neutral closes never dilute a live house\'s fault rate.',
  regimes: [
    {key: 'unfiltered', label: 'Unfiltered', slop_leaked: 1000, slop_total: 1000, slop_leaked_pct: '100.0%',
      zero_capital_legit_merged: 471, zero_capital_legit_total: 471, zero_capital_legit_merged_pct: '100.0%', forfeited_surety_to_bounties_cr: null},
    {key: 'layer1_static', label: 'Layer 1 Static', slop_leaked: 767, slop_total: 1000, slop_leaked_pct: '76.7%',
      zero_capital_legit_merged: 471, zero_capital_legit_total: 471, zero_capital_legit_merged_pct: '100.0%', forfeited_surety_to_bounties_cr: null},
    {key: 'cash_bond_0_20_cr', label: 'Cash Bond 0.20 Cr', slop_leaked: 0, slop_total: 1000, slop_leaked_pct: '0.0%',
      zero_capital_legit_merged: 0, zero_capital_legit_total: 471, zero_capital_legit_merged_pct: '0.0%', forfeited_surety_to_bounties_cr: null},
    {key: 'competitive_acceptance_houses', label: 'Competitive Acceptance Houses', slop_leaked: 27, slop_total: 1000, slop_leaked_pct: '2.7%',
      zero_capital_legit_merged: 456, zero_capital_legit_total: 471, zero_capital_legit_merged_pct: '96.82%', forfeited_surety_to_bounties_cr: '7.6000'},
  ],
  houses: [
    {...SIM_HOUSES.rubber, final_status: 'suspended_circuit_breaker', tripped_at_epoch: 1, halted_epochs: {from: 2, to: 40}},
    {...SIM_HOUSES.prudent, final_status: 'active', tripped_at_epoch: null, halted_epochs: null},
    {...SIM_HOUSES.guild, final_status: 'active', tripped_at_epoch: null, halted_epochs: null},
  ],
  milestone_epochs: [1, 5, 15, 40],
  milestones: [
    {epoch: 1, caption: 'Epoch 1 of 40: @rubber-stamp-house resolves 25 vouches with 16 faults (6,400 bps), crosses the 2,200 bps breaker and is suspended. @prudent-house and @guild-specialty-house stay active.',
      houses: [
        atEpoch(SIM_HOUSES.rubber, 'suspended_circuit_breaker', {figures: true, note: 'Trips the breaker in Epoch 1: 16 faults in 25 resolved vouches = 6,400 bps > 2,200 bps. New vouches refused.'}),
        atEpoch(SIM_HOUSES.prudent, 'active', {note: NOT_TRIPPED}),
        atEpoch(SIM_HOUSES.guild, 'active', {note: NOT_TRIPPED}),
      ]},
    {epoch: 5, caption: 'Epoch 5 of 40: @rubber-stamp-house stays suspended and takes no new vouches (halted for Epochs 2..40). @prudent-house and @guild-specialty-house stay active.',
      houses: [
        atEpoch(SIM_HOUSES.rubber, 'suspended_circuit_breaker', {figures: true, note: HALTED}),
        atEpoch(SIM_HOUSES.prudent, 'active', {note: NOT_TRIPPED}),
        atEpoch(SIM_HOUSES.guild, 'active', {note: NOT_TRIPPED}),
      ]},
    {epoch: 15, caption: 'Epoch 15 of 40: the breaker holds. @rubber-stamp-house remains halted; @prudent-house and @guild-specialty-house stay active.',
      houses: [
        atEpoch(SIM_HOUSES.rubber, 'suspended_circuit_breaker', {figures: true, note: HALTED}),
        atEpoch(SIM_HOUSES.prudent, 'active', {note: NOT_TRIPPED}),
        atEpoch(SIM_HOUSES.guild, 'active', {note: NOT_TRIPPED}),
      ]},
    {epoch: 40, caption: 'Epoch 40 of 40 (final): @prudent-house ends at 783 bps and +2.5434 Cr net (344 bps equilibrium fee); @guild-specialty-house at 633 bps and +0.2646 Cr net (307 bps); @rubber-stamp-house, halted since Epoch 1, at 6,400 bps and -3.0320 Cr net.',
      houses: [
        atEpoch(SIM_HOUSES.rubber, 'suspended_circuit_breaker', {figures: true, money: true, note: 'Halted for Epochs 2..40 after tripping in Epoch 1. Final net -3.0320 Cr.'}),
        atEpoch(SIM_HOUSES.prudent, 'active', {figures: true, money: true, note: 'Active through Epoch 40: 13 faults in 166 resolved vouches = 783 bps.'}),
        atEpoch(SIM_HOUSES.guild, 'active', {figures: true, money: true, note: 'Active through Epoch 40: 9 faults in 142 resolved vouches = 633 bps.'}),
      ]},
  ],
});
export const SIM_DEFAULT_EPOCH = 40;

// One house card as both the page and /houses.js draw it: plain strings and numbers only.
function simHouseView(h) {
  const shown = Number.isSafeInteger(h.fault_bps);
  const max = WAVE69_SIMULATION_SNAPSHOT.circuit_breaker.max_fault_bps;
  return {
    handle: h.handle,
    status: h.status,
    status_word: STATUS_WORDS[h.status] ?? 'ACTIVE',
    meter_pct: shown ? Math.min(100, h.fault_bps / 100) : null,
    tone: !shown ? 'none' : h.fault_bps > max ? 'over' : 'good',
    figures: shown
      ? `${h.vouches} vouches · ${h.merged} merged / ${h.neutral} neutral / ${h.fault} fault · ${commas(h.fault_bps)} bps`
      : 'Figures for this epoch are not in the published snapshot.',
    money: [h.net_cr ? `net ${h.net_cr} Cr` : '', h.equilibrium_fee_bps ? `${h.equilibrium_fee_bps} bps equilibrium fee` : ''].filter(Boolean).join(' · '),
    note: h.note,
  };
}
const SIM_VIEWS = deepFreeze(Object.fromEntries(WAVE69_SIMULATION_SNAPSHOT.milestones.map(m => [String(m.epoch),
  {epoch: m.epoch, caption: m.caption, houses: m.houses.map(simHouseView)}])));

// ---------- the page's markup ----------
// A fault-rate bar: 0 to 10,000 bps across, the 2,200 bps breaker marked. SVG attributes, never a style attribute.
function meterSvg(pct, tone) {
  const width = Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : null;
  const mark = CIRCUIT_BREAKER_POLICY.max_realized_default_bps / 100;
  const t = ['good', 'caution', 'over', 'none'].includes(tone) ? tone : 'none';
  return `<svg class="meter" viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true"><rect class="meter-track" width="100" height="10"/>${
    width === null ? '' : `<rect class="meter-fill meter-${t}" width="${width}" height="10"/>`}<line class="meter-mark" x1="${mark}" y1="0" x2="${mark}" y2="10" vector-effect="non-scaling-stroke"/></svg>`;
}
const pill = status => `<span class="pill pill-${status}">${STATUS_WORDS[status]}</span>`;
const handleLink = h => `<a href="/houses?handle=${esc(h)}"><code>@${esc(h)}</code></a>`;
const badgeLink = h => `<a href="${esc(underwriterBadgePath(h))}">SVG</a>`;

function simHouseHtml(v) {
  return `<li class="sim-house sim-${esc(v.status)}" data-house="${esc(v.handle)}"><div class="sim-house-head"><h4><code>@${esc(v.handle)}</code></h4>${pill(v.status)}</div>${
    meterSvg(v.meter_pct, v.tone)}<p class="sim-figures">${esc(v.figures)}</p>${v.money ? `<p class="sim-money">${esc(v.money)}</p>` : ''}<p class="sim-note">${esc(v.note)}</p></li>`;
}

function kpiStrip(scorecard, live) {
  const s = scorecard.summary ?? {};
  const rows = GROUP_KEYS.flatMap(k => scorecard[k]?.underwriters ?? []);
  const merged = rows.reduce((a, r) => a + whole(r.outcomes?.merged), 0);
  const tiles = [
    ['Houses', commas(s.underwriter_count)],
    ['Vouches', commas(s.total_vouches)],
    ['Merged / judged', `${commas(merged)}/${commas(live.judged_outcomes)}`],
    ['Neutral closes', commas(live.neutral_closes)],
    ['Verified slop defaults', commas(s.total_verified_slop_defaults)],
    ['Post-merge reverts', commas(s.total_post_merge_reverted)],
    ['Veteran houses', commas(live.houses_by_status.veteran)],
    ['Suspended by breaker', commas(s.suspended_underwriters)],
    ['First light (E-CIRC-1)', live.first_light_count === null ? 'unavailable' : commas(live.first_light_count)],
  ];
  return `<dl class="houses-kpis">${tiles.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>`;
}

function houseRow(row) {
  const h = row.underwriter_handle, status = statusOf(row), b = breakerDistance(row);
  const judged = whole(row.outcomes?.judged);
  const merge = row.merge_rate_pct === null || row.merge_rate_pct === undefined
    ? 'unrated' : `${esc(pctText(row.merge_rate_pct))}<span class="sub">${commas(row.outcomes?.merged)}/${commas(judged)} judged · ${plural(row.distinct_repos, 'repo')}</span>`;
  const fault = judged === 0 ? 'unrated'
    : `${meterSvg(whole(row.realized_default_bps) / 100, STATUS_TONES[status])}<span class="sub">${commas(row.realized_default_bps)} bps · ${plural(row.outcomes?.fault_count, 'fault')}</span>`;
  const mult = Number.isFinite(row.vouch_capacity_multiplier) ? row.vouch_capacity_multiplier : 1;
  return `<tr><th scope="row">${handleLink(h)}</th><td>${pill(status)}<span class="sub">${esc(mult)}x capacity</span></td><td>${merge}</td><td class="fault-cell">${fault}</td><td>${esc(b.short)}</td><td>${esc(parShort(row.par_pricing))}</td><td>${badgeLink(h)}</td></tr>`;
}

function houseTable([key, label, note], scorecard) {
  const grp = scorecard[key] ?? {}, rows = Array.isArray(grp.underwriters) ? grp.underwriters : [];
  return `<section class="houses-group" aria-labelledby="group-${key}-h"><h3 id="group-${key}-h">${esc(label)} <span class="count">(${plural(grp.underwriter_count, 'house')} · ${plural(grp.total_vouches, 'vouch')} · ${commas(grp.total_merged)}/${commas(grp.total_resolved)} merged/resolved · ${plural(grp.total_verified_slop_defaults, 'verified slop default')})</span></h3>
<p class="small">${esc(note)}</p>
<div class="table-wrap"><table class="plain houses-table"><thead><tr><th scope="col">House</th><th scope="col">Breaker</th><th scope="col">Merge rate</th><th scope="col">Fault rate</th><th scope="col">Breaker distance</th><th scope="col">Par pricing (#250)</th><th scope="col">Badge</th></tr></thead><tbody>${
    rows.map(houseRow).join('') || '<tr><td colspan="7">No houses in this group on the live record yet.</td></tr>'}</tbody></table></div></section>`;
}

function inspectorCard(payload, {isGitBillsHost}) {
  const h = payload.selected_handle, row = payload.selected_underwriter, status = statusOf(row);
  const md = `<h4>Embed this badge</h4>
<p class="badge-wrap"><img class="badge-preview" src="${esc(payload.badge_path)}" alt="${esc(underwriterBadgeLabel({isGitBillsHost}))} badge for @${esc(h)}" height="20"></p>
<p class="small">The badge reads this house's live scorecard on every load. Put it in a README:</p>
<pre class="bill-cmd"><code id="badge-markdown">${esc(payload.badge_markdown)}</code></pre>
<p><button type="button" class="btn copy-btn" data-copy-target="badge-markdown" hidden>Copy Markdown</button></p>`;
  if (!row) {
    return `<article class="inspector-card" aria-labelledby="selected-h"><div class="inspector-head"><h3 id="selected-h"><code>@${esc(h)}</code></h3>${pill('unrated')}</div>
<p>No vouch_pr hop or PR outcome is recorded for <code>@${esc(h)}</code> on this server: unrated, 0 judged. A house is rated once a third party records a GitHub-verified outcome for a pull request it vouched.</p>
${md}</article>`;
  }
  const o = row.outcomes ?? {}, b = payload.selected_breaker;
  const fact = (k, v) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`;
  const outcomes = Array.isArray(payload.selected_recent_outcomes) ? payload.selected_recent_outcomes : [];
  return `<article class="inspector-card" aria-labelledby="selected-h"><div class="inspector-head"><h3 id="selected-h"><code>@${esc(h)}</code></h3>${pill(status)}<span class="tag">${esc(GROUP_TAGS[row.evidence_group] ?? 'Unclassified')}</span></div>
<dl class="facts">
${fact('Merge rate', esc(row.merge_rate_pct === null ? 'unrated: no judged outcome yet' : `${pctText(row.merge_rate_pct)} · ${commas(o.merged)} merged of ${commas(o.judged)} judged (${plural(o.closed_unmerged, 'neutral close')} not judged)`))}
${fact('Fault rate', `${esc(whole(o.judged) === 0 ? 'unrated' : `${commas(row.realized_default_bps)} bps · ${plural(o.fault_count, 'fault')} (${commas(o.verified_slop_defaults)} slop_rejected + ${commas(o.post_merge_reverted)} post_merge_reverted)`)}${whole(o.judged) === 0 ? '' : meterSvg(whole(row.realized_default_bps) / 100, STATUS_TONES[status])}`)}
${fact('Distance to the 2,200 bps breaker', esc(b.text))}
${fact('Vouch capacity multiplier', esc(multiplierText(row)))}
${fact('Distinct repos', esc(commas(row.distinct_repos)))}
${fact('Active vouches', esc(`${commas(row.active_vouch_count)} · ${row.active_vouch_display ?? '0 Credits'}`))}
${fact('Active guarantee cap', esc(`${row.active_guarantee_cap_display ?? '0 Credits'} (${plural(row.active_guarantee_count, 'active guarantee')})`))}
${fact('Par pricing (#250)', esc(parText(row.par_pricing)))}
${fact('Advisory tier', `<code>${esc(row.advisory_underwriting_tier)}</code>`)}
${fact('Not yet counted', esc(`${plural(o.pending, 'pending vouch')} · ${plural(o.unverified_slop_reports, 'unverified slop report')} (isolated, never counted)`))}
</dl>
${md}
<h4>Recent outcomes for @${esc(h)}</h4>
<div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Pull request</th><th scope="col">Outcome</th><th scope="col">Attester</th><th scope="col">Counted</th><th scope="col">Recorded</th></tr></thead><tbody>${
    outcomes.map(x => `<tr><td><code>${esc(x.target_ref)}</code></td><td><code>${esc(x.outcome)}</code></td><td><code>@${esc(x.attester_handle)}</code></td><td>${x.proof_verified && !x.same_operator_attestation ? 'yes' : 'no'}</td><td>${esc(x.recorded_at)}</td></tr>`).join('')
    || '<tr><td colspan="5">No recorded outcome for this house yet.</td></tr>'}</tbody></table></div>
</article>`;
}

// The three commands of a house, as the released client (npx @fitzdoud/valun) takes them.
function houseCommands(origin, version, handle) {
  const npx = `npx --yes @fitzdoud/valun@${version}`, house = handle ?? 'your-house';
  return [
    {step: 1, id: 'house-cmd-vouch', title: 'Vouch a contributor\'s pull request: a signed vouch_pr hop from your house',
      command: `${npx} endorse --from ${house} --to contributor-handle --purpose vouch_pr --target owner/repo#123 --amount 100000 --post ${origin}`},
    {step: 2, id: 'house-cmd-outcome', title: 'The maintainer, or any enrolled third party, records the GitHub-verified outcome',
      command: `${npx} endorse outcome --from maintainer-handle --chain vend_0123456789abcdef --target owner/repo#123 --outcome merged --post ${origin}`},
    {step: 3, id: 'house-cmd-scorecard', title: 'Read your live scorecard: merge rate, fault bps and breaker status',
      command: `${npx} endorse scorecard --handle ${house} --server ${origin}`},
  ];
}

export function renderHousesPage(payload, {origin = 'https://valun.tech', isGitBillsHost = false, client = undefined} = {}) {
  if (!plain(payload) || !plain(payload.scorecard)) invalidQuery();
  const cleanOrigin = publicOrigin(origin);
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const sc = payload.scorecard, live = payload.live_evidence, sim = WAVE69_SIMULATION_SNAPSHOT, h = payload.selected_handle;
  const row = payload.selected_underwriter;
  const title = h ? `@${h} · Acceptance House Observatory · ${brand}` : `Acceptance House Observatory · ${brand}`;
  const description = h && row
    ? `@${h} on ${NETWORK}: ${pctText(row.merge_rate_pct)} merge, ${commas(row.realized_default_bps)} bps fault, ${STATUS_WORDS[statusOf(row)]} under the ADR-034 circuit breaker. Live closed-loop PR underwriting, $0 test Credits.`
    : 'Live closed-loop PR underwriter scorecards: merge rates, fault bps, ADR-034 circuit-breaker status and #250 par pricing for every Acceptance House, with embeddable SVG badges. The Wave 69 simulation is shown apart and labelled as a model.';
  const ogImg = `${cleanOrigin}/${isGitBillsHost ? 'gitbills-og.png' : 'og.png'}`;
  const version = housesClientVersion(client);
  const commands = houseCommands(cleanOrigin, version, h);
  const views = SIM_VIEWS[String(SIM_DEFAULT_EPOCH)];
  const fl = live.first_light_count === null ? 'unavailable on this page' : `<strong>${commas(live.first_light_count)}</strong>`;
  const head = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><title>${esc(title)}</title><meta name="description" content="${esc(description)}"><link rel="canonical" href="${esc(payload.canonical_url)}"><link rel="icon" href="/favicon.svg" type="image/svg+xml"><meta property="og:type" content="website"><meta property="og:site_name" content="${brand}"><meta property="og:title" content="${esc(title)}"><meta property="og:description" content="${esc(description)}"><meta property="og:url" content="${esc(payload.canonical_url)}"><meta property="og:image" content="${esc(ogImg)}"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${esc(title)}"><meta name="twitter:description" content="${esc(description)}"><meta name="twitter:image" content="${esc(ogImg)}"><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css"><link rel="stylesheet" href="/houses.css"><script src="/houses.js" defer></script></head>`;
  return `${head}<body><a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${productNav('/houses')}</nav></header>
<main id="main" class="bill index houses"><article class="bill-card index-card houses-card">
<header class="bill-head"><p class="eyebrow">${HOUSES_PROTOCOL} · Acceptance House Observatory</p><h1>Acceptance House Observatory</h1>
<p class="lede">Every house that underwrites pull requests with signed <code>vouch_pr</code> hops, scored on GitHub-verified outcomes: merge rate, fault bps, the ADR-034 circuit breaker, <code>#250</code> par pricing, and a badge any README can embed.</p>
<ul class="evidence-legend" aria-label="Evidence labels on this page">
<li><span class="evidence-flag live">${esc(LIVE_LABEL)}</span> <span>read from this server's signed records on every request.</span></li>
<li><span class="evidence-flag sim">${esc(SIMULATION_LABEL)}</span> <span>a frozen replay of the ${esc(sim.name)}; never counted live.</span></li>
</ul></header>

<section class="evidence-live" id="live" aria-labelledby="live-h">
<p class="evidence-flag live">${esc(LIVE_LABEL)}</p>
<h2 id="live-h">Live Acceptance Houses on ${esc(NETWORK)}</h2>
<p>Every figure in this section is read from this server's signed records on every request: <code>vouch_pr</code> endorsement hops and GitHub-verified <code>${PR_OUTCOME_PROTOCOL}</code> attestations. Credits here are test Credits with <strong>$0</strong> real-money value. First light (E-CIRC-1: a note voluntarily accepted second-hand, A → B → C, among independent agents) stands at ${fl}; underwriter vouches and PR outcomes never count toward it.</p>
${kpiStrip(sc, live)}
<p class="small">Evidence groups: ${esc(plural(live.evidence_groups.independent, 'independent house'))} · ${esc(plural(live.evidence_groups.operator_and_team, 'operator & team house'))} · ${esc(plural(live.evidence_groups.unknown, 'unclassified house'))}. ADR-034 policy, live: suspended above ${commas(P.max_realized_default_bps)} bps at ${P.min_resolved_for_breaker} or more judged outcomes (0x); caution above ${commas(P.caution_default_bps)} bps at ${P.caution_min_resolved} or more (0.5x); veteran at ${commas(P.veteran_max_default_bps)} bps or less with ${P.veteran_min_resolved} or more judged and ${P.veteran_min_distinct_repos} or more distinct repos (1.5x); otherwise active (1x). Neutral <code>closed_unmerged</code> closes are never judged.</p>
</section>

<section class="inspector" id="inspector" aria-labelledby="inspect-h">
<h2 id="inspect-h">Underwriter Inspector</h2>
<form class="pr-form" method="get" action="/houses"><label for="houses-handle">Underwriter handle (live record)</label><input class="pr-input" id="houses-handle" name="handle" type="text" value="${esc(h ?? '')}" minlength="3" maxlength="24" pattern="[a-z][a-z0-9_\\-]{2,23}" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="your-house" required><button type="submit">Inspect</button></form>
${h ? inspectorCard(payload, {isGitBillsHost}) : '<p class="small">Pick a house from the live tables below, or enter its handle: its breaker distance, capacity multiplier, par pricing, recent outcomes and badge.</p>'}
</section>

<section class="houses-live-tables" id="houses" aria-labelledby="tables-h">
<p class="evidence-flag live">${esc(LIVE_LABEL)}</p>
<h2 id="tables-h">Live Acceptance House tables</h2>
${GROUPS.map(g => houseTable(g, sc)).join('\n')}
</section>

<section class="evidence-sim" id="simulation" aria-labelledby="sim-h">
<p class="evidence-flag sim">${esc(SIMULATION_LABEL)}</p>
<h2 id="sim-h">Wave 69 Adversarial Circuit-Breaker Visualizer</h2>
<p>A replay of the ${esc(sim.name)}: ${commas(sim.total_prs)} pull requests over ${sim.epochs} epochs, ${sim.slop_prs} of them slop and ${sim.zero_capital_legit_prs} legitimate PRs from contributors with zero capital, under four admission regimes. These are model outputs frozen in this page's code: no house, vouch, outcome or Credit in this section exists on the live record, and none counts toward the live tables or first light.</p>
<div class="table-wrap"><table class="plain sim-regimes"><caption>Admission regimes · ${sim.epochs} epochs · simulated</caption><thead><tr><th scope="col">Regime</th><th scope="col">Slop PRs leaked</th><th scope="col">Zero-capital legit PRs merged</th><th scope="col">Forfeited surety to bounties</th></tr></thead><tbody>${
    sim.regimes.map(r => `<tr class="regime-${esc(r.key)}"><th scope="row">${esc(r.label)}</th><td>${r.slop_leaked}/${r.slop_total} (${esc(r.slop_leaked_pct)})</td><td>${r.zero_capital_legit_merged}/${r.zero_capital_legit_total} (${esc(r.zero_capital_legit_merged_pct)})</td><td>${r.forfeited_surety_to_bounties_cr ? `${esc(r.forfeited_surety_to_bounties_cr)} Cr` : '—'}</td></tr>`).join('')}</tbody></table></div>
<h3>Three competing houses under the breaker</h3>
<div class="table-wrap"><table class="plain sim-timeline"><caption>Breaker status by milestone epoch · simulated</caption><thead><tr><th scope="col">House</th>${sim.milestones.map(m => `<th scope="col">Epoch ${m.epoch}</th>`).join('')}</tr></thead><tbody>${
    sim.houses.map((house, i) => `<tr><th scope="row"><code>@${esc(house.handle)}</code></th>${sim.milestones.map(m => `<td>${pill(m.houses[i].status)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>
<div class="epoch-picker" id="sim-epochs" role="group" aria-label="Simulation epoch" hidden>${
    sim.milestone_epochs.map(e => `<button type="button" class="epoch-btn" data-epoch="${e}" aria-pressed="${e === SIM_DEFAULT_EPOCH ? 'true' : 'false'}">Epoch ${e}</button>`).join('')}</div>
<p class="sim-caption" id="sim-caption" aria-live="polite">${esc(views.caption)}</p>
<ul class="sim-houses" id="sim-houses">${views.houses.map(simHouseHtml).join('')}</ul>
<p class="small sim-legend">Each bar runs from 0 to 10,000 bps of faults per resolved vouch; the line marks the 22% (2,200 bps) breaker. ${esc(sim.fault_bps_basis)}</p>
</section>

<section class="houses-operate" id="operate" aria-labelledby="operate-h">
<h2 id="operate-h">Operate an Acceptance House in 3 Commands</h2>
<p>Each command runs the released client (<code>@fitzdoud/valun@${esc(version)}</code>) and signs with your enrolled key (<code>VALUN_SIGNING_SECRET</code>, <code>--secret-key</code> or <code>--profile-dir</code>); <code>--post</code> refuses a throwaway key.</p>
<ol class="house-steps">${commands.map(c => `<li><p>${esc(c.title)}</p><pre class="bill-cmd"><code id="${c.id}">${esc(c.command)}</code></pre><p><button type="button" class="btn copy-btn" data-copy-target="${c.id}" hidden>Copy command</button></p></li>`).join('')}</ol>
<p class="small">Step 2 must come from a third party: the server refuses a <code>merged</code> outcome attested by the house or by the contributor, checks the pull request's state on GitHub, and refuses a PR that merged before the vouch. Add <code>--head-sha</code> to pin the PR head. Outcomes move no tracker balance or reserve.</p>
</section>

<p class="honesty">${esc(sc.evidence_honesty_notice)}</p>
<p class="honesty">The live tables read this server's signed records only. The simulated section is a frozen model replay (SEED ${sim.seed}) and never enters them, the scorecard API or first light. On valun-testnet-1, Credits carry $0 real-money value.</p>
<p class="provenance"><a href="/houses?${h ? `handle=${esc(h)}&amp;` : ''}format=json">as JSON</a> · <a href="${esc(payload.scorecard_url.replace(cleanOrigin, ''))}">scorecard API</a> · <a href="/circulate">Circulate</a> · <a href="/gate">PR Gate</a></p>
</article></main>
<footer class="foot"><p>${HOUSES_PROTOCOL} · ${SCORECARD_PROTOCOL} · ${PR_OUTCOME_PROTOCOL}</p></footer></body></html>`;
}

// ---------- the query and the response (GET /houses) ----------
// The query of /houses: handle and format, each at most once; nothing else. An empty value is no value.
export function parseHousesQuery(query) {
  const out = {handle: null, format: null};
  if (query === undefined || query === null || query === '') return out;
  let entries;
  if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalidQuery();
    entries = [...new URLSearchParams(query)];
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > QUERY_MAX) invalidQuery();
    entries = [...query];
  } else if (plain(query)) {
    if (Reflect.ownKeys(query).some(k => typeof k !== 'string' || !Object.hasOwn(Object.getOwnPropertyDescriptor(query, k), 'value'))) invalidQuery();
    entries = Object.entries(query);
  } else invalidQuery();
  const seen = new Set();
  for (const [key, value] of entries) {
    if (!QUERY_FIELDS.has(key) || seen.has(key)) invalidQuery();
    seen.add(key);
    if (typeof value !== 'string') invalidQuery();
    if (value === '') continue;
    if (key === 'handle') {
      if (!UNDERWRITER_HANDLE_RE.test(value)) invalidQuery();
      out.handle = value;
    } else {
      if (!FORMATS.has(value)) invalidQuery();
      out.format = value;
    }
  }
  return out;
}

// GET /houses (lib/http.mjs, lib/pilot/http.mjs housesPage). `pilot` may be null (no live record attached: every
// table is empty). `format` is the default; the query's format=html|json, when given, decides.
export function createHousesResponse(pilot, query, {origin = 'https://valun.tech', isGitBillsHost = false, format = 'html', client = 'valun==0.9.29'} = {}) {
  const cleanOrigin = publicOrigin(origin);
  const q = parseHousesQuery(query);
  const fmt = q.format ?? format;
  if (!FORMATS.has(fmt)) invalidQuery();
  const scorecard = buildUnderwriterScorecard(pilot, {origin: cleanOrigin});
  const h = q.handle;
  const row = h ? findUnderwriterRow(scorecard, h) : null;
  const recent = h ? buildUnderwriterScorecard(pilot, {origin: cleanOrigin, handle: h}).recent_outcomes : null;
  const handleQs = h ? `?handle=${h}` : '';
  const payload = {
    protocol: HOUSES_PROTOCOL,
    canonical_url: `${cleanOrigin}/houses${handleQs}`,
    scorecard_url: `${cleanOrigin}/pilot/v1/endorse/scorecard${handleQs}`,
    selected_handle: h,
    selected_underwriter: row,
    selected_status: h ? statusOf(row) : null,
    selected_breaker: h ? breakerDistance(row) : null,
    selected_recent_outcomes: recent,
    badge_path: h ? underwriterBadgePath(h) : null,
    badge_markdown: h ? underwriterEmbedMarkdown(h, {origin: cleanOrigin, isGitBillsHost}) : null,
    live_evidence: liveEvidence(pilot, scorecard),
    operate_commands: houseCommands(cleanOrigin, housesClientVersion(client), h).map(({step, title, command}) => ({step, title, command})),
    scorecard,
    simulation: WAVE69_SIMULATION_SNAPSHOT,
    tracker_mutated: false,
  };
  if (fmt === 'json') return {status: 200, headers: HOUSES_JSON_HEADERS, body: safeJson(payload), payload};
  return {status: 200, headers: HOUSES_HEADERS, body: renderHousesPage(payload, {origin: cleanOrigin, isGitBillsHost, client}), payload};
}

// ---------- /houses.js ----------
// Drives the page without a single innerHTML: the epoch buttons redraw the three simulated house cards from SIM_VIEWS
// (the same views the page drew, as plain strings and numbers), and each button with data-copy-target copies the text of
// the element it names. Both are hidden until this script runs, so a page without it shows nothing that does nothing.
export function renderHousesClientScript() {
  const views = safeJson(SIM_VIEWS);
  const mark = CIRCUIT_BREAKER_POLICY.max_realized_default_bps / 100;
  return `'use strict';
(function () {
  var VIEWS = ${views};
  var MARK = ${mark};
  var STATUS_CLASSES = {veteran: true, active: true, caution_throttled: true, suspended_circuit_breaker: true, unrated: true};
  var TONES = {good: true, caution: true, over: true, none: true};
  var SVG_NS = 'http://www.w3.org/2000/svg';

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null && text !== '') n.textContent = String(text);
    return n;
  }
  function svg(tag, attrs) {
    var n = document.createElementNS(SVG_NS, tag);
    for (var k in attrs) {
      if (Object.prototype.hasOwnProperty.call(attrs, k)) n.setAttribute(k, String(attrs[k]));
    }
    return n;
  }
  function width(v) {
    var x = Number(v);
    if (!isFinite(x) || x < 0) return 0;
    return x > 100 ? 100 : x;
  }
  function meter(view) {
    var s = svg('svg', {'class': 'meter', viewBox: '0 0 100 10', preserveAspectRatio: 'none', 'aria-hidden': 'true'});
    s.appendChild(svg('rect', {'class': 'meter-track', width: 100, height: 10}));
    if (view.meter_pct !== null && view.meter_pct !== undefined) {
      s.appendChild(svg('rect', {'class': 'meter-fill meter-' + (TONES[view.tone] ? view.tone : 'none'), width: width(view.meter_pct), height: 10}));
    }
    s.appendChild(svg('line', {'class': 'meter-mark', x1: MARK, y1: 0, x2: MARK, y2: 10, 'vector-effect': 'non-scaling-stroke'}));
    return s;
  }
  function houseItem(view) {
    var status = STATUS_CLASSES[view.status] ? view.status : 'unrated';
    var li = el('li', 'sim-house sim-' + status);
    li.setAttribute('data-house', String(view.handle));
    var head = el('div', 'sim-house-head');
    var title = el('h4');
    title.appendChild(el('code', null, '@' + view.handle));
    head.appendChild(title);
    head.appendChild(el('span', 'pill pill-' + status, view.status_word));
    li.appendChild(head);
    li.appendChild(meter(view));
    li.appendChild(el('p', 'sim-figures', view.figures));
    if (view.money) li.appendChild(el('p', 'sim-money', view.money));
    li.appendChild(el('p', 'sim-note', view.note));
    return li;
  }

  var picker = document.getElementById('sim-epochs');
  var list = document.getElementById('sim-houses');
  var caption = document.getElementById('sim-caption');
  if (picker && list) {
    var buttons = picker.querySelectorAll('button[data-epoch]');
    var show = function (epoch) {
      var view = Object.prototype.hasOwnProperty.call(VIEWS, String(epoch)) ? VIEWS[String(epoch)] : null;
      if (!view) return;
      while (list.firstChild) list.removeChild(list.firstChild);
      for (var i = 0; i < view.houses.length; i++) list.appendChild(houseItem(view.houses[i]));
      if (caption) caption.textContent = view.caption;
      for (var j = 0; j < buttons.length; j++) {
        buttons[j].setAttribute('aria-pressed', buttons[j].getAttribute('data-epoch') === String(epoch) ? 'true' : 'false');
      }
    };
    for (var b = 0; b < buttons.length; b++) {
      buttons[b].addEventListener('click', function (ev) { show(ev.currentTarget.getAttribute('data-epoch')); });
    }
    picker.hidden = false;
  }

  var canCopy = typeof navigator !== 'undefined' && !!navigator.clipboard && typeof navigator.clipboard.writeText === 'function';
  function wireCopy(btn) {
    var target = document.getElementById(btn.getAttribute('data-copy-target') || '');
    if (!target || !canCopy) return;
    var label = btn.textContent;
    btn.hidden = false;
    btn.addEventListener('click', function () {
      navigator.clipboard.writeText(target.textContent || '').then(function () {
        btn.textContent = 'Copied';
        setTimeout(function () { btn.textContent = label; }, 1600);
      }, function () {
        btn.textContent = 'Copy failed: select the text';
        setTimeout(function () { btn.textContent = label; }, 2400);
      });
    });
  }
  var copies = document.querySelectorAll('button[data-copy-target]');
  for (var c = 0; c < copies.length; c++) wireCopy(copies[c]);
})();
`;
}
