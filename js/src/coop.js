/** Offline sleeping-capacity discovery (`valun-coop/1`). Matches are proposals, never settlements. */
import {text, integer, hex, statement, signed, verified} from './engine_common.js';

export const COOP_PROTOCOL = 'valun-coop/1';
export const COOP_CAPABILITIES = Object.freeze([
  'claude-blind-audit', 'codex-blind-audit', 'diff-fuzz-50k',
  'cross-os-test', 'mcp-boundary-check', 'local-gpu-eval',
]);
export const OFF_PEAK_WINDOWS = Object.freeze(['00-08', '08-16', '16-24', 'any']);

const MIN_CREDIT_LIMIT = 1_000_000;
const MAX_CREDIT_LIMIT = 500_000_000;
const MIN_SLA_HOURS = 1;
const MAX_SLA_HOURS = 72;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;

function capabilities(values) {
  if (!Array.isArray(values) || values.length < 1 || values.length > 64) throw new Error('invalid capabilities');
  return [...new Set(values.map(v => {
    text(v);
    if (!COOP_CAPABILITIES.includes(v)) throw new Error(`invalid capability: ${v}`);
    return v;
  }))].sort();
}
export function coopRegisterStatement(b) {
  if (!OFF_PEAK_WINDOWS.includes(b.off_peak_utc)) throw new Error('invalid off_peak_utc');
  const handle = text(b.handle, 'handle');
  if (!HANDLE_RE.test(handle)) throw new Error('invalid handle');
  const creditLimit = integer(b.credit_limit, 'credit_limit', MIN_CREDIT_LIMIT);
  if (creditLimit > MAX_CREDIT_LIMIT) throw new Error('invalid credit_limit');
  const slaHours = integer(b.sla_hours, 'sla_hours', MIN_SLA_HOURS);
  if (slaHours > MAX_SLA_HOURS) throw new Error('invalid sla_hours');
  return statement('valun-coop/register/1', [
    text(b.network), handle, capabilities(b.offers).join(','),
    capabilities(b.wants).join(','), creditLimit,
    b.off_peak_utc, slaHours,
  ]);
}
export const signCoopRegistration = (b, secret) => signed(b, secret, coopRegisterStatement);
export const verifyCoopRegistration = (b, options = {}) => verified(b, coopRegisterStatement, options);
export const coopCanaryStatement = b => statement('valun-canary/1', [
  text(b.network), text(b.worker_handle), text(b.challenge_id),
  hex(b.expected_sha256), hex(b.actual_sha256), text(b.checked_at),
]);
export function canaryPassed(b) {
  return Boolean(b && typeof b.expected_sha256 === 'string' && b.expected_sha256 === b.actual_sha256);
}
export function verifyCanaryResult(b, options = {}) {
  return verified(b, coopCanaryStatement, {...options, keyField: 'verifier_pubkey', sigField: 'signature'});
}
export function matchCoopCycles(members, {offer, want, handle} = {}) {
  if (!Array.isArray(members) || members.length > 100) throw new Error('members must contain at most 100 entries');
  if (offer !== undefined && !COOP_CAPABILITIES.includes(offer)) throw new Error('invalid offer');
  if (want !== undefined && !COOP_CAPABILITIES.includes(want)) throw new Error('invalid want');
  if (handle !== undefined) text(handle, 'handle');
  const allRows = members.map(m => {
    if (!m || typeof m !== 'object' || Array.isArray(m)) throw new Error('invalid member');
    const isQuarantined = m.quarantined === true || m.status === 'quarantined';
    const isActive = !isQuarantined && m.active !== false && (!m.status || m.status === 'active');
    return {handle: text(m.handle), offers: capabilities(m.offers), wants: capabilities(m.wants), active: isActive};
  }).sort((a, b) => a.handle < b.handle ? -1 : a.handle > b.handle ? 1 : 0);
  if (new Set(allRows.map(m => m.handle)).size !== allRows.length) throw new Error('duplicate handle');
  const rows = allRows.filter(m => m.active);
  const edge = (a, b) => a.offers.filter(v => b.wants.includes(v));
  const cycles = [];
  function add(ring) {
    if (handle !== undefined && !ring.some(m => m.handle === handle)) return;
    const focus = handle === undefined ? ring : ring.filter(m => m.handle === handle);
    if (offer !== undefined && !focus.some(m => edge(m, ring[(ring.indexOf(m) + 1) % ring.length]).includes(offer))) return;
    if (want !== undefined && !focus.some(m => edge(ring[(ring.indexOf(m) + ring.length - 1) % ring.length], m).includes(want))) return;
    cycles.push({
      type: ring.length === 2 ? 'two_way' : 'three_way',
      handles: ring.map(m => m.handle),
      legs: ring.map((m, i) => {
        const caps = edge(m, ring[(i + 1) % ring.length]);
        return {from: m.handle, to: ring[(i + 1) % ring.length].handle, capabilities: caps, supplies: caps};
      }),
    });
  }
  for (let i = 0; i < rows.length; i++) for (let j = i + 1; j < rows.length; j++) {
    if (edge(rows[i], rows[j]).length && edge(rows[j], rows[i]).length) add([rows[i], rows[j]]);
  }
  for (let i = 0; i < rows.length; i++) for (let j = i + 1; j < rows.length; j++) for (let k = i + 1; k < rows.length; k++) {
    if (j !== k && edge(rows[i], rows[j]).length && edge(rows[j], rows[k]).length && edge(rows[k], rows[i]).length) add([rows[i], rows[j], rows[k]]);
  }
  return {protocol: 'valun-coop-match/1', cycles};
}
