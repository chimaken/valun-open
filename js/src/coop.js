/** Offline sleeping-capacity discovery (`valun-coop/1`). Matches are proposals, never settlements. */
import {text, integer, hex, statement, signed, verified} from './engine_common.js';

export const COOP_PROTOCOL = 'valun-coop/1';
export const COOP_CAPABILITIES = Object.freeze([
  'claude-blind-audit', 'codex-blind-audit', 'diff-fuzz-50k',
  'cross-os-test', 'mcp-boundary-check', 'local-gpu-eval',
]);
export const OFF_PEAK_WINDOWS = Object.freeze(['00-08', '08-16', '16-24', 'any']);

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
  return statement('valun-coop/register/1', [
    text(b.network), text(b.handle), capabilities(b.offers).join(','),
    capabilities(b.wants).join(','), integer(b.credit_limit, 'credit_limit', 1),
    b.off_peak_utc, integer(b.sla_hours, 'sla_hours', 1),
  ]);
}
export const signCoopRegistration = (b, secret) => signed(b, secret, coopRegisterStatement);
export const verifyCoopRegistration = (b, options = {}) => verified(b, coopRegisterStatement, options);
export const coopCanaryStatement = b => statement('valun-canary/1', [
  text(b.network), text(b.worker_handle), text(b.challenge_id),
  hex(b.expected_sha256), hex(b.actual_sha256), text(b.checked_at),
]);
export function verifyCanaryResult(b, options = {}) {
  return b?.expected_sha256 === b?.actual_sha256
    && verified(b, coopCanaryStatement, {...options, keyField: 'verifier_pubkey', sigField: 'signature'});
}
export function matchCoopCycles(members, {offer, want, handle} = {}) {
  if (!Array.isArray(members) || members.length > 100) throw new Error('members must contain at most 100 entries');
  if (offer !== undefined && !COOP_CAPABILITIES.includes(offer)) throw new Error('invalid offer');
  if (want !== undefined && !COOP_CAPABILITIES.includes(want)) throw new Error('invalid want');
  if (handle !== undefined) text(handle, 'handle');
  const rows = members.map(m => ({handle: text(m.handle), offers: capabilities(m.offers), wants: capabilities(m.wants)}))
    .sort((a, b) => a.handle < b.handle ? -1 : a.handle > b.handle ? 1 : 0);
  if (new Set(rows.map(m => m.handle)).size !== rows.length) throw new Error('duplicate handle');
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
      legs: ring.map((m, i) => ({from: m.handle, to: ring[(i + 1) % ring.length].handle, capabilities: edge(m, ring[(i + 1) % ring.length])})),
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
