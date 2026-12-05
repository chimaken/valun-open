import test from 'node:test';
import assert from 'node:assert/strict';
import {NETWORK, PilotError} from '../lib/pilot/core.mjs';
import {generateKeypair, schnorrSign} from '../lib/pilot/gitbills-claim.mjs';
import * as T from '../lib/pilot/tab-clearing.mjs';
import * as C from '../lib/pilot/coop.mjs';

const NOW = Date.parse('2026-12-03T17:00:00.000Z');
// Representative pinned CLI package; keep tests within the allowed dependencies.
const CLIENT = 'valun==0.8.34';
const DAY = 86_400_000;
const iso = time => new Date(time).toISOString();
const HASH = 'ab'.repeat(32);
const OTHER_HASH = 'cd'.repeat(32);
const SECRET = 'sk_live_' + 'Q'.repeat(24);
const CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

// Deterministic scalars still exercise the real secp256k1 signer and verifier.
function randomScalars(start = 1) {
  let counter = start;
  return length => {
    const bytes = new Uint8Array(length);
    new DataView(bytes.buffer).setUint32(length - 4, counter++);
    return bytes;
  };
}
const KEYS = [1, 2, 3, 4].map(seed => generateKeypair(randomScalars(seed)));
let nonce = 100;
const sign = (key, statement) => schnorrSign(key.secretHex, statement, randomScalars(nonce += 100));
const tabId = n => `vtab_${n.toString(16).padStart(16, '0')}`;

function fixture() {
  let saves = 0;
  const s = {participants: {}, agent_tabs: {}, coop_members: {}, coop_canaries: {},
    edges: {sentinel: {issued_PC: 123, setoff_PC: 7}}, setoffs: {}, deals: {}};
  const pilot = {s, now: () => NOW, network: NETWORK,
    byHandle: handle => Object.values(s.participants).find(p => p.handle === handle) ?? null,
    serverRun: p => Boolean(p?.operator_run), houseIds: new Set(), sandboxIds: new Set(),
    operatorTestIds: new Set(),
    save: () => { saves++; },
    store: {save: () => assert.fail('helpers persist through pilot.save()')},
    basis: new Proxy({}, {get() { assert.fail('advisory helpers must never contact the tracker'); }}),
  };
  function person(handle, key = KEYS[0], extra = {}) {
    const id = `vp_${(Object.keys(s.participants).length + 1).toString(16).padStart(12, '0')}`;
    const p = {id, handle, pubkey: key.pubkeyHex, status: 'active', operator: `Independent maintainer ${handle}`, ...extra};
    s.participants[id] = p;
    return p;
  }
  person('alice', KEYS[0]); person('bravo', KEYS[1]); person('charlie', KEYS[2]);
  return {pilot, person, saves: () => saves};
}

function unsignedTab(overrides = {}) {
  return {network: NETWORK, tab_id: tabId(1), payer_handle: 'alice', payee_handle: 'bravo',
    payer_pubkey: KEYS[0].pubkeyHex, call_seq: 1, cumulative_amount: 50_000,
    unit_price: 50_000, mandate_cap: 10_000_000, deliverable_sha256: HASH,
    expires_at: iso(NOW + DAY), ...overrides};
}
function expectedTabStatement(v) {
  return [T.TAB_VOUCHER_PROTOCOL, v.network, v.tab_id, v.payer_handle, v.payee_handle,
    v.call_seq, v.cumulative_amount, v.unit_price, v.mandate_cap, v.deliverable_sha256,
    v.backer_handle || 'none', v.expires_at].join('\n');
}
function voucher(overrides = {}, key = KEYS[0]) {
  const v = unsignedTab(overrides);
  return {...v, signature: sign(key, expectedTabStatement(v))};
}
function errorIs(status, code) {
  return error => error instanceof PilotError && error.status === status && (!code || error.code === code);
}
function rejectsWrite(pilot, action, status, code) {
  const before = structuredClone(pilot.s);
  return assert.rejects(action, errorIs(status, code)).then(() => assert.deepEqual(pilot.s, before));
}
function freeze(value) {
  if (value && typeof value === 'object') {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}

test('tab protocol signs the exact ordered newline statement and returns a normalized voucher', () => {
  const v = voucher();
  assert.equal(T.TAB_VOUCHER_PROTOCOL, 'valun-tab-voucher/1');
  assert.equal(T.TAB_CHALLENGE_PROTOCOL, 'valun-tab-challenge/1');
  assert.equal(T.tabVoucherStatement(v), expectedTabStatement(v));
  assert.ok(!T.tabVoucherStatement(v).endsWith('\n'));
  assert.equal(T.tabVoucherStatement({...v, backer_handle: 'charlie'}).split('\n').at(-2), 'charlie');
  assert.ok(T.TAB_ID_RE.test(tabId(1)));
  assert.ok(!T.TAB_ID_RE.test('vtab_ABCDEF0123456789'));
  const verified = T.verifyTabVoucher(v, {network: NETWORK, now: NOW});
  for (const key of Object.keys(v)) assert.equal(verified[key], v[key]);
});

test('tab signature binds every semantic field and rejects signatures from another key', () => {
  const valid = voucher();
  const changes = {tab_id: tabId(2), payer_handle: 'charlie', payee_handle: 'delta',
    payer_pubkey: KEYS[1].pubkeyHex, call_seq: 2, cumulative_amount: 100_000,
    unit_price: 25_000, mandate_cap: 20_000_000, deliverable_sha256: OTHER_HASH,
    backer_handle: 'charlie', expires_at: iso(NOW + 2 * DAY)};
  for (const [field, value] of Object.entries(changes)) {
    assert.throws(() => T.verifyTabVoucher({...valid, [field]: value}, {network: NETWORK, now: NOW}),
      errorIs(403), field);
  }
  assert.throws(() => T.verifyTabVoucher(voucher({}, KEYS[1]), {network: NETWORK, now: NOW}), errorIs(403));
  assert.throws(() => T.verifyTabVoucher(valid, {network: NETWORK + '-other', now: NOW}), errorIs(400));
});

test('tab schema rejects unknown properties, exotic objects, unsafe integers, and ambiguous strings', () => {
  const good = voucher();
  const bad = [null, [], new Date(NOW), Object.assign(Object.create({inherited: true}), good),
    {...good, extra: 'unsigned'}, {...good, protocol: T.TAB_VOUCHER_PROTOCOL},
    {...good, payer_handle: 'Alice'}, {...good, payee_handle: 'ab'},
    {...good, payer_handle: 'a'.repeat(25)}, {...good, payee_handle: 'alice'},
    {...good, tab_id: 'vtab_' + 'A'.repeat(16)}, {...good, payer_pubkey: '04' + 'ab'.repeat(32)},
    {...good, signature: good.signature.slice(2)},
    {...good, call_seq: 0}, {...good, call_seq: 1_000_000_001}, {...good, call_seq: '1'},
    {...good, unit_price: 0}, {...good, unit_price: 1_000_000_001}, {...good, unit_price: 0.5},
    {...good, cumulative_amount: Number.MAX_SAFE_INTEGER + 1}, {...good, cumulative_amount: 49_999},
    {...good, cumulative_amount: 10_000_001}, {...good, cumulative_amount: NaN},
    {...good, mandate_cap: 1_000_000_000_001}, {...good, mandate_cap: 49_999},
    {...good, deliverable_sha256: HASH.toUpperCase()}, {...good, backer_handle: ''},
    {...good, backer_handle: null}, {...good, expires_at: '2026-12-04T17:00:00+00:00'},
    {...good, expires_at: '2026-12-04'}, {...good, expires_at: iso(NOW)},
    {...good, expires_at: iso(NOW + 30 * DAY + 1)}];
  for (const value of bad) assert.throws(() => T.verifyTabVoucher(value, {network: NETWORK, now: NOW}), errorIs(400));
  const edge = voucher({call_seq: 1_000_000_000, cumulative_amount: 1_000_000_000_000,
    unit_price: 1_000_000_000, mandate_cap: 1_000_000_000_000, expires_at: iso(NOW + 30 * DAY)});
  assert.equal(T.verifyTabVoucher(edge, {network: NETWORK, now: NOW}).mandate_cap, 1_000_000_000_000);
});

test('tab validates UTC calendar dates, rejects body accessors and accepts canonical UTC seconds', () => {
  const seconds = voucher({expires_at: '2026-12-04T17:00:00Z'});
  assert.equal(T.verifyTabVoucher(seconds, {network: NETWORK, now: NOW}).expires_at, seconds.expires_at);
  assert.throws(() => T.verifyTabVoucher({...seconds, expires_at: '2026-02-30T17:00:00Z'},
    {network: NETWORK, now: Date.parse('2026-02-01T17:00:00Z')}), errorIs(400));
  const accessor = Object.defineProperty({...seconds}, 'payer_handle', {
    enumerable: true, get() { assert.fail('signed body accessor must not execute'); },
  });
  assert.throws(() => T.verifyTabVoucher(accessor, {network: NETWORK, now: NOW}), errorIs(400));
  assert.throws(() => T.verifyTabVoucher({...seconds, [Symbol('unsigned')]: 1}, {network: NETWORK, now: NOW}), errorIs(400));
  assert.throws(() => T.verifyTabVoucher({...seconds, payer_pubkey: '02' + 'ff'.repeat(32)},
    {network: NETWORK, now: NOW}), errorIs(403));
});

test('settlement pins the enrolled payer key and only records the cumulative delta', async () => {
  const {pilot, saves} = fixture();
  const beforeEdges = structuredClone(pilot.s.edges);
  const first = await T.settleTabVoucher(pilot, voucher(), NOW);
  assert.equal(first.delta_amount, 50_000);
  assert.equal(first.tracker_mutated, false);
  assert.equal(first.tab.tab_id, tabId(1));
  assert.equal(pilot.s.agent_tabs[tabId(1)].cumulative_amount, 50_000);
  const second = await T.settleTabVoucher(pilot, voucher({call_seq: 5, cumulative_amount: 200_000}), NOW);
  assert.equal(second.delta_amount, 150_000);
  assert.equal(saves(), 2);
  assert.deepEqual(pilot.s.edges, beforeEdges);
  const badKey = voucher({tab_id: tabId(2), payer_pubkey: KEYS[1].pubkeyHex}, KEYS[1]);
  await rejectsWrite(pilot, () => T.settleTabVoucher(pilot, badKey, NOW), 409);
});

test('tab replay protection requires both sequence and cumulative amount to advance', async () => {
  const {pilot, saves} = fixture();
  const current = voucher({call_seq: 5, cumulative_amount: 250_000});
  await T.settleTabVoucher(pilot, current, NOW);
  for (const update of [current, voucher({call_seq: 4, cumulative_amount: 300_000}),
    voucher({call_seq: 6, cumulative_amount: 250_000}), voucher({call_seq: 6, cumulative_amount: 200_000})]) {
    await rejectsWrite(pilot, () => T.settleTabVoucher(pilot, update, NOW), 409, 'stale_voucher');
  }
  assert.equal(saves(), 1);
});

test('an existing tab cannot be reassigned even with a valid new signature', async () => {
  const {pilot} = fixture();
  await T.settleTabVoucher(pilot, voucher(), NOW);
  const updates = [voucher({call_seq: 2, cumulative_amount: 100_000, payee_handle: 'charlie'}),
    voucher({call_seq: 2, cumulative_amount: 100_000, payer_handle: 'charlie', payer_pubkey: KEYS[2].pubkeyHex}, KEYS[2])];
  for (const update of updates) await rejectsWrite(pilot, () => T.settleTabVoucher(pilot, update, NOW), 409);
  pilot.byHandle('alice').pubkey = KEYS[3].pubkeyHex;
  await rejectsWrite(pilot, () => T.settleTabVoucher(pilot,
    voucher({call_seq: 2, cumulative_amount: 100_000, payer_pubkey: KEYS[3].pubkeyHex}, KEYS[3]), NOW), 409);
});

test('tab registry cap prevents new tabs but permits updates to an existing tab', async () => {
  const {pilot} = fixture();
  await T.settleTabVoucher(pilot, voucher(), NOW);
  for (let n = 2; n <= 2_000; n++) pilot.s.agent_tabs[tabId(n)] = {...pilot.s.agent_tabs[tabId(1)], tab_id: tabId(n)};
  await rejectsWrite(pilot, () => T.settleTabVoucher(pilot, voucher({tab_id: tabId(2_001)}), NOW), 503);
  await T.settleTabVoucher(pilot, voucher({call_seq: 2, cumulative_amount: 100_000}), NOW);
  assert.equal(Object.keys(pilot.s.agent_tabs).length, 2_000);
});

test('tab persistence failure rolls back new records and updates for sync and async save failures', async () => {
  for (const asynchronous of [false, true]) for (const existing of [false, true]) {
    const {pilot} = fixture();
    if (existing) await T.settleTabVoucher(pilot, voucher(), NOW);
    const before = structuredClone(pilot.s);
    pilot.save = asynchronous ? async () => { throw new Error('disk unavailable'); }
      : () => { throw new Error('disk unavailable'); };
    await assert.rejects(() => T.settleTabVoucher(pilot,
      voucher({call_seq: 2, cumulative_amount: 100_000}), NOW), /disk unavailable/);
    assert.deepEqual(pilot.s, before);
  }
});

test('tab failed first save restores an absent registry instead of leaving an empty map', async () => {
  for (const asynchronous of [false, true]) {
    const {pilot} = fixture();
    delete pilot.s.agent_tabs;
    const before = structuredClone(pilot.s);
    pilot.save = asynchronous ? async () => { throw new Error('first save failed'); }
      : () => { throw new Error('first save failed'); };
    await assert.rejects(() => T.settleTabVoucher(pilot, voucher(), NOW), /first save failed/);
    assert.deepEqual(pilot.s, before);
    assert.equal(Object.hasOwn(pilot.s, 'agent_tabs'), false);
  }
});

test('concurrent tab writes serialize async rollback and snapshot the queued signed body', async () => {
  const {pilot} = fixture();
  let rejectFirst, enteredFirst;
  const firstStarted = new Promise(resolve => { enteredFirst = resolve; });
  const firstSave = new Promise((resolve, reject) => { rejectFirst = reject; });
  let saves = 0;
  pilot.save = () => { if (++saves === 1) { enteredFirst(); return firstSave; } };
  const failed = T.settleTabVoucher(pilot, voucher(), NOW);
  const queuedBody = voucher({tab_id: tabId(2)});
  const successful = T.settleTabVoucher(pilot, queuedBody, NOW);
  const outcomes = Promise.allSettled([failed, successful]);
  queuedBody.cumulative_amount = 500_000;
  await firstStarted;
  assert.equal(saves, 1, 'second save waits for first save and rollback');
  rejectFirst(new Error('first write failed'));
  const results = await outcomes;
  assert.equal(results[0].status, 'rejected');
  assert.equal(results[1].status, 'fulfilled');
  assert.equal(Object.hasOwn(pilot.s.agent_tabs, tabId(1)), false);
  assert.equal(pilot.s.agent_tabs[tabId(2)].cumulative_amount, 50_000);
  assert.equal(saves, 2);
});

test('tab cycle detection deduplicates rotations and reports only advisory integer amounts', () => {
  const {pilot} = fixture();
  const add = (id, payer, payee, amount) => { pilot.s.agent_tabs[tabId(id)] = unsignedTab({tab_id: tabId(id),
    payer_handle: payer, payee_handle: payee, cumulative_amount: amount, mandate_cap: 1_000_000_000_000}); };
  add(1, 'alice', 'bravo', 120_000); add(2, 'bravo', 'alice', 80_000);
  add(3, 'bravo', 'charlie', 100_000); add(4, 'charlie', 'alice', 90_000);
  const before = structuredClone(pilot.s);
  freeze(pilot.s);
  const cycles = T.detectTabCycles(pilot);
  assert.equal(cycles.length, 2);
  const two = cycles.find(cycle => cycle.handles.length === 2);
  const three = cycles.find(cycle => cycle.handles.length === 3);
  assert.equal(two.amount, '80000'); assert.equal(two.gross_cancelled_amount, '160000');
  assert.equal(three.amount, '90000'); assert.equal(three.gross_cancelled_amount, '270000');
  for (const cycle of cycles) {
    assert.equal(cycle.status, 'advisory_netting_ready');
    assert.equal(cycle.tracker_mutated, false);
    assert.equal(new Set(cycle.handles).size, cycle.handles.length);
    assert.equal(cycle.tab_ids.length, cycle.handles.length);
  }
  assert.deepEqual(pilot.s, before);
});

test('tab cycles aggregate parallel legs with BigInt and never imply a four-party clearing', () => {
  const {pilot} = fixture();
  const add = (n, from, to, amount) => { pilot.s.agent_tabs[tabId(n)] = unsignedTab({tab_id: tabId(n),
    payer_handle: from, payee_handle: to, cumulative_amount: amount, mandate_cap: 1_000_000_000_000}); };
  add(1, 'alice', 'bravo', 1_000_000_000_000); add(2, 'alice', 'bravo', 1_000_000_000_000);
  add(3, 'bravo', 'alice', 1_000_000_000_000);
  const cycles = T.detectTabCycles(pilot);
  assert.equal(cycles.length, 1);
  assert.equal(cycles[0].amount, '1000000000000');
  assert.equal(cycles[0].gross_cancelled_amount, '2000000000000');
  assert.deepEqual(new Set(cycles[0].tab_ids), new Set([tabId(1), tabId(2), tabId(3)]));
  pilot.s.agent_tabs = {};
  add(1, 'alice', 'bravo', 100_000); add(2, 'bravo', 'charlie', 100_000);
  add(3, 'charlie', 'delta', 100_000); add(4, 'delta', 'alice', 100_000);
  assert.deepEqual(T.detectTabCycles(pilot), []);
});

function unsignedMember(overrides = {}) {
  return {network: NETWORK, handle: 'alice', pubkey: KEYS[0].pubkeyHex,
    offers: [C.COOP_CAPABILITIES[0]], wants: [C.COOP_CAPABILITIES[1]],
    credit_limit: 10_000_000, off_peak_utc: '00-08', sla_hours: 24, ...overrides};
}
function expectedMemberStatement(member) {
  return ['valun-coop/register/1', member.network, member.handle,
    [...new Set(member.offers)].sort().join(','), [...new Set(member.wants)].sort().join(','),
    member.credit_limit, member.off_peak_utc, member.sla_hours].join('\n');
}
function member(overrides = {}, key = KEYS[0]) {
  const value = unsignedMember(overrides);
  return {...value, signature: sign(key, expectedMemberStatement(value))};
}
function unsignedCanary(overrides = {}) {
  return {network: NETWORK, worker_handle: 'alice', challenge_id: 'canary-001',
    expected_sha256: HASH, actual_sha256: HASH, checked_at: iso(NOW - 1_000),
    verifier_pubkey: KEYS[1].pubkeyHex, ...overrides};
}
function expectedCanaryStatement(check) {
  return [C.CANARY_PROTOCOL, check.network, check.worker_handle, check.challenge_id,
    check.expected_sha256, check.actual_sha256, check.checked_at].join('\n');
}
function canary(overrides = {}, key = KEYS[1]) {
  const value = unsignedCanary(overrides);
  return {...value, signature: sign(key, expectedCanaryStatement(value))};
}

test('cooperative registration and canary use exact independent canonical statements', () => {
  const value = unsignedMember({offers: [C.COOP_CAPABILITIES[2], C.COOP_CAPABILITIES[0], C.COOP_CAPABILITIES[2]],
    wants: [C.COOP_CAPABILITIES[1], C.COOP_CAPABILITIES[0]]});
  assert.equal(C.COOP_PROTOCOL, 'valun-coop/1');
  assert.equal(C.CANARY_PROTOCOL, 'valun-canary/1');
  assert.equal(C.coopRegisterStatement(value), expectedMemberStatement(value));
  assert.ok(!C.coopRegisterStatement(value).endsWith('\n'));
  assert.equal(C.coopCanaryStatement(unsignedCanary()), expectedCanaryStatement(unsignedCanary()));
  assert.ok(!C.coopCanaryStatement(unsignedCanary()).endsWith('\n'));
});

test('cooperative registration stores unique sorted capabilities and pins the enrolled key', async () => {
  const {pilot, saves} = fixture();
  const offers = [C.COOP_CAPABILITIES[2], C.COOP_CAPABILITIES[0]];
  const wants = [C.COOP_CAPABILITIES[1], C.COOP_CAPABILITIES[0]];
  await C.registerCoopMember(pilot, member({offers, wants}), NOW);
  assert.deepEqual(pilot.s.coop_members.alice.offers, [...new Set(offers)].sort());
  assert.deepEqual(pilot.s.coop_members.alice.wants, [...new Set(wants)].sort());
  assert.equal(saves(), 1);
  await rejectsWrite(pilot, () => C.registerCoopMember(pilot,
    member({pubkey: KEYS[2].pubkeyHex}, KEYS[2]), NOW), 409, 'key_mismatch');
  await rejectsWrite(pilot, () => C.registerCoopMember(pilot, member({}, KEYS[1]), NOW), 403, 'invalid_signature');
});

test('cooperative registration rejects unknown keys, malformed capability sets and out-of-range limits', async () => {
  const {pilot} = fixture();
  const good = member();
  const invalid = [null, [], new Date(NOW), Object.assign(Object.create({inherited: true}), good),
    {...good, extra: true}, {...good, protocol: C.COOP_PROTOCOL}, {...good, network: NETWORK + '-other'},
    {...good, handle: 'Alice'}, {...good, handle: 'ab'}, {...good, pubkey: '04' + 'ab'.repeat(32)},
    {...good, offers: []}, {...good, wants: []}, {...good, offers: ['anything']},
    {...good, offers: [C.COOP_CAPABILITIES[0], C.COOP_CAPABILITIES[0]]},
    {...good, offers: new Array(1)}, {...good, wants: new Array(1)},
    {...good, offers: C.COOP_CAPABILITIES[0]}, {...good, wants: [null]},
    {...good, credit_limit: 999_999}, {...good, credit_limit: 500_000_001},
    {...good, credit_limit: '1000000'}, {...good, credit_limit: 1_000_000.5},
    {...good, off_peak_utc: '23-04'}, {...good, off_peak_utc: ['00-08']},
    {...good, sla_hours: 0}, {...good, sla_hours: 73}, {...good, sla_hours: 1.5},
    {...good, signature: good.signature.slice(2)}];
  for (const value of invalid) await rejectsWrite(pilot, () => C.registerCoopMember(pilot, value, NOW), 400);
  for (const credit_limit of [1_000_000, 500_000_000]) {
    await C.registerCoopMember(pilot, member({credit_limit, sla_hours: credit_limit === 1_000_000 ? 1 : 72}), NOW);
  }
});

test('cooperative registration signatures bind every registered preference', async () => {
  const {pilot, person} = fixture();
  person('delta', KEYS[0]);
  const good = member();
  const changes = {handle: 'delta', offers: [C.COOP_CAPABILITIES[2]], wants: [C.COOP_CAPABILITIES[2]],
    credit_limit: 20_000_000, off_peak_utc: 'any', sla_hours: 48};
  for (const [field, value] of Object.entries(changes)) {
    await rejectsWrite(pilot, () => C.registerCoopMember(pilot, {...good, [field]: value}, NOW), 403, 'invalid_signature');
  }
});

test('cooperative registry cap prevents new handles and still allows signed updates', async () => {
  const {pilot} = fixture();
  await C.registerCoopMember(pilot, member(), NOW);
  for (let n = 1; n < 1_000; n++) pilot.s.coop_members[`filler${n}`] = {...pilot.s.coop_members.alice, handle: `filler${n}`};
  await rejectsWrite(pilot, () => C.registerCoopMember(pilot,
    member({handle: 'bravo', pubkey: KEYS[1].pubkeyHex}, KEYS[1]), NOW), 409, 'coop_full');
  await C.registerCoopMember(pilot, member({credit_limit: 20_000_000}), NOW);
  assert.equal(Object.keys(pilot.s.coop_members).length, 1_000);
  assert.equal(pilot.s.coop_members.alice.credit_limit, 20_000_000);
});

test('cooperative registration rolls back both inserts and replacements when saving fails', async () => {
  for (const asynchronous of [false, true]) for (const existing of [false, true]) {
    const {pilot} = fixture();
    if (existing) await C.registerCoopMember(pilot, member(), NOW);
    const before = structuredClone(pilot.s);
    pilot.save = asynchronous ? async () => { throw new Error('save failed'); } : () => { throw new Error('save failed'); };
    await assert.rejects(() => C.registerCoopMember(pilot, member({credit_limit: 20_000_000}), NOW), /save failed/);
    assert.deepEqual(pilot.s, before);
  }
});

test('canary signatures bind worker, challenge, both result hashes and check time', async () => {
  const {pilot} = fixture();
  await C.registerCoopMember(pilot, member(), NOW);
  await C.registerCoopMember(pilot, member({handle: 'charlie', pubkey: KEYS[2].pubkeyHex}, KEYS[2]), NOW);
  const good = canary();
  const changes = {worker_handle: 'charlie', challenge_id: 'canary-002', expected_sha256: OTHER_HASH,
    actual_sha256: OTHER_HASH, checked_at: iso(NOW - 2_000), verifier_pubkey: KEYS[2].pubkeyHex};
  for (const [field, value] of Object.entries(changes)) {
    await rejectsWrite(pilot, () => C.recordCanaryCheck(pilot, {...good, [field]: value}, NOW), 403, 'invalid_signature');
  }
  await rejectsWrite(pilot, () => C.recordCanaryCheck(pilot, canary({}, KEYS[2]), NOW), 403, 'invalid_signature');
});

test('canary closed schema rejects future checks and malformed hashes before mutation', async () => {
  const {pilot} = fixture();
  await C.registerCoopMember(pilot, member(), NOW);
  const good = canary();
  for (const value of [null, [], new Date(NOW), {...good, extra: true},
    {...good, network: NETWORK + '-other'}, {...good, worker_handle: 'Alice'},
    {...good, challenge_id: '__proto__'}, {...good, challenge_id: ''}, {...good, challenge_id: 'x'.repeat(129)},
    {...good, expected_sha256: HASH.toUpperCase()}, {...good, actual_sha256: 'abc'},
    {...good, verifier_pubkey: '04' + 'ab'.repeat(32)}, {...good, signature: 'ab'},
    canary({checked_at: iso(NOW + 1)}), {...good, checked_at: '2026-02-30T12:00:00.000Z'},
    {...good, checked_at: '2026-12-03T17:00:00+00:00'}]) {
    await rejectsWrite(pilot, () => C.recordCanaryCheck(pilot, value, NOW), 400);
  }
});

test('canary challenge IDs are globally single-use, including for a different worker', async () => {
  const {pilot, saves} = fixture();
  await C.registerCoopMember(pilot, member(), NOW);
  await C.registerCoopMember(pilot, member({handle: 'charlie', pubkey: KEYS[2].pubkeyHex}, KEYS[2]), NOW);
  const result = await C.recordCanaryCheck(pilot, canary(), NOW);
  assert.equal(result.passed, true);
  assert.equal(result.accuracy_bps, 10_000);
  assert.equal(result.quarantined, false);
  assert.equal(Object.keys(pilot.s.coop_canaries).length, 1);
  await rejectsWrite(pilot, () => C.recordCanaryCheck(pilot, canary(), NOW), 409, 'duplicate_canary');
  await rejectsWrite(pilot, () => C.recordCanaryCheck(pilot, canary({worker_handle: 'charlie'}), NOW), 409, 'duplicate_canary');
  assert.equal(saves(), 3);
});

test('canary scores use exact basis points, quarantine starts at three checks, and registration cannot clear it', async () => {
  const {pilot} = fixture();
  await C.registerCoopMember(pilot, member(), NOW);
  const results = [];
  for (let n = 1; n <= 3; n++) results.push(await C.recordCanaryCheck(pilot,
    canary({challenge_id: `check-${n}`, actual_sha256: n === 1 ? HASH : OTHER_HASH}), NOW));
  assert.deepEqual(results.map(r => r.accuracy_bps), [10_000, 5_000, 3_333]);
  assert.deepEqual(results.map(r => r.quarantined), [false, false, true]);
  const before = structuredClone(pilot.s.coop_members.alice);
  await C.registerCoopMember(pilot, member({credit_limit: 20_000_000}), NOW);
  const after = pilot.s.coop_members.alice;
  assert.equal(after.quarantined, true);
  for (const key of Object.keys(before).filter(key => /canary|accuracy|checks|passes|failures|quarantin/.test(key))) {
    assert.deepEqual(after[key], before[key], `registration preserves ${key}`);
  }
  assert.equal(after.credit_limit, 20_000_000);
});

test('exactly 80 percent canary accuracy does not quarantine a member', async () => {
  const {pilot} = fixture();
  await C.registerCoopMember(pilot, member(), NOW);
  let result;
  for (let n = 1; n <= 5; n++) result = await C.recordCanaryCheck(pilot,
    canary({challenge_id: `boundary-${n}`, actual_sha256: n === 5 ? OTHER_HASH : HASH}), NOW);
  assert.equal(result.accuracy_bps, 8_000);
  assert.equal(result.quarantined, false);
});

test('canary save failures restore both the receipt map and the member score', async () => {
  for (const asynchronous of [false, true]) {
    const {pilot} = fixture();
    await C.registerCoopMember(pilot, member(), NOW);
    await C.recordCanaryCheck(pilot, canary(), NOW);
    const before = structuredClone(pilot.s);
    pilot.save = asynchronous ? async () => { throw new Error('canary save failed'); }
      : () => { throw new Error('canary save failed'); };
    await assert.rejects(() => C.recordCanaryCheck(pilot,
      canary({challenge_id: 'check-rollback', actual_sha256: OTHER_HASH}), NOW), /canary save failed/);
    assert.deepEqual(pilot.s, before);
  }
});

test('cooperative and canary first-write failures restore absent maps', async () => {
  for (const asynchronous of [false, true]) {
    const {pilot} = fixture();
    delete pilot.s.coop_members;
    delete pilot.s.coop_canaries;
    const before = structuredClone(pilot.s);
    const failSave = asynchronous ? async () => { throw new Error('initial write failed'); }
      : () => { throw new Error('initial write failed'); };
    pilot.save = failSave;
    await assert.rejects(() => C.registerCoopMember(pilot, member(), NOW), /initial write failed/);
    assert.deepEqual(pilot.s, before);
    pilot.save = () => {};
    await C.registerCoopMember(pilot, member(), NOW);
    const registered = structuredClone(pilot.s);
    pilot.save = failSave;
    await assert.rejects(() => C.recordCanaryCheck(pilot, canary(), NOW), /initial write failed/);
    assert.deepEqual(pilot.s, registered);
    assert.equal(Object.hasOwn(pilot.s, 'coop_canaries'), false);
  }
});

test('cooperative registration and canary share one queue across an async rollback', async () => {
  const {pilot} = fixture();
  await C.registerCoopMember(pilot, member(), NOW);
  let rejectFirst, enteredFirst, saves = 0;
  const firstStarted = new Promise(resolve => { enteredFirst = resolve; });
  const firstSave = new Promise((resolve, reject) => { rejectFirst = reject; });
  pilot.save = () => { if (++saves === 1) { enteredFirst(); return firstSave; } };
  const failed = C.registerCoopMember(pilot, member({credit_limit: 20_000_000}), NOW);
  const queuedBody = canary();
  const successful = C.recordCanaryCheck(pilot, queuedBody, NOW);
  const outcomes = Promise.allSettled([failed, successful]);
  queuedBody.actual_sha256 = OTHER_HASH;
  await firstStarted;
  assert.equal(saves, 1);
  rejectFirst(new Error('registration failed'));
  const results = await outcomes;
  assert.equal(results[0].status, 'rejected'); assert.equal(results[1].status, 'fulfilled');
  assert.equal(pilot.s.coop_members.alice.credit_limit, 10_000_000);
  assert.equal(pilot.s.coop_members.alice.canary_passed, 1);
  assert.equal(pilot.s.coop_members.alice.canary_failed, 0);
  assert.equal(pilot.s.coop_canaries['canary-001'].passed, true);
});

test('concurrent duplicate canaries produce one saved receipt and one score increment', async () => {
  const {pilot, saves} = fixture();
  await C.registerCoopMember(pilot, member(), NOW);
  const results = await Promise.allSettled([
    C.recordCanaryCheck(pilot, canary(), NOW), C.recordCanaryCheck(pilot, canary(), NOW),
  ]);
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(results.find(result => result.status === 'rejected').reason.code, 'duplicate_canary');
  assert.equal(pilot.s.coop_members.alice.canary_checks, 1);
  assert.equal(Object.keys(pilot.s.coop_canaries).length, 1);
  assert.equal(saves(), 2);
});

test('canary basis points remain exact when safe counters exceed floating product precision', async () => {
  const {pilot} = fixture();
  await C.registerCoopMember(pilot, member(), NOW);
  const totalAfter = 9_007_199_254_740_982;
  const passed = 7_205_759_403_792_785;
  Object.assign(pilot.s.coop_members.alice, {canary_passed: passed, canary_failed: totalAfter - 1 - passed});
  const result = await C.recordCanaryCheck(pilot, canary({actual_sha256: OTHER_HASH}), NOW);
  assert.equal(Math.floor(passed * 10_000 / totalAfter), 8_000, 'fixture would cross the boundary with floating arithmetic');
  assert.equal(result.accuracy_bps, 7_999);
  assert.equal(result.quarantined, true);
});

test('tab simulator uses exact products and admits only whole calls without persisting', () => {
  const {pilot} = fixture();
  const before = structuredClone(pilot.s);
  pilot.save = () => assert.fail('GET simulator must not save');
  freeze(pilot.s);
  const defaults = T.createTabResponse(pilot, null, {format: 'json'}).payload.simulator;
  assert.equal(defaults.calls, 100); assert.equal(defaults.unit_price, 50_000); assert.equal(defaults.cap, 10_000_000);
  assert.equal(defaults.cumulative_amount, '5000000'); assert.equal(defaults.illustrative, true);
  const partial = T.createTabResponse(pilot, 'calls=10&unit_price=3&cap=20', {format: 'json'}).payload.simulator;
  assert.equal(partial.requested_amount, '30'); assert.equal(partial.accepted_calls, 6);
  assert.equal(partial.cumulative_amount, '18'); assert.equal(partial.blocked_calls, 4);
  const huge = T.createTabResponse(pilot, {calls: 1_000_000_000, unit_price: 999_999_999, cap: 1_000_000_000_000},
    {format: 'json'}).payload.simulator;
  assert.equal(huge.requested_amount, '999999999000000000');
  assert.equal(huge.accepted_calls, 1_000); assert.equal(huge.cumulative_amount, '999999999000');
  assert.deepEqual(pilot.s, before);
});

test('tab queries reject unknown, repeated, inherited and ambiguous numeric inputs', () => {
  const {pilot} = fixture();
  for (const query of ['unknown=1', 'calls=1&calls=2', 'calls=01', 'calls=1e3', 'calls=1.5',
    'calls=-1', 'calls=0', 'calls=1000000001', 'unit_price=0', 'cap=1000000000001',
    'unit_price=10&cap=9', 'calls=%201', '?calls=1&x=2', {calls: true}, {calls: Infinity},
    {calls: Number.MAX_SAFE_INTEGER + 1}, {calls: null}, [], new Date(NOW), Object.create({calls: 1})]) {
    assert.throws(() => T.createTabResponse(pilot, query), errorIs(400, 'invalid_query'));
  }
  const accessor = Object.defineProperty({}, 'calls', {enumerable: true, get() { assert.fail('query accessor must not execute'); }});
  assert.throws(() => T.createTabResponse(pilot, accessor), errorIs(400, 'invalid_query'));
});

test('tab public statistics separate declared team, independent and absent participants', async () => {
  const {pilot, person} = fixture();
  person('teamworker', KEYS[3], {operator: 'Ｆｉｔｚ Valun lab'});
  person('unknownworker', KEYS[3], {operator: ''});
  await T.settleTabVoucher(pilot, voucher(), NOW);
  await T.settleTabVoucher(pilot, voucher({tab_id: tabId(2), payee_handle: 'teamworker'}), NOW);
  await T.settleTabVoucher(pilot, voucher({tab_id: tabId(3), payee_handle: 'unregistered'}), NOW);
  await T.settleTabVoucher(pilot, voucher({tab_id: tabId(4), payee_handle: 'unknownworker'}), NOW);
  const before = structuredClone(pilot.s);
  pilot.save = () => assert.fail('public statistics must not save');
  freeze(pilot.s);
  const stats = T.buildTabStats(pilot);
  assert.equal(stats.operator_and_team.tab_count, 1);
  assert.equal(stats.independent.tab_count, 1);
  assert.equal(stats.unknown.tab_count, 2);
  assert.equal(stats.independent.cumulative_amount, '50000');
  assert.equal(stats.tracker_mutated, false);
  assert.deepEqual(pilot.s, before);
});

test('cooperative evidence labels distinguish a declared team from missing operator evidence', async () => {
  const {pilot} = fixture();
  pilot.byHandle('bravo').operator = 'Basis_QA';
  pilot.byHandle('charlie').operator = '';
  for (const [handle, key] of [['alice', KEYS[0]], ['bravo', KEYS[1]], ['charlie', KEYS[2]], ['unregistered', KEYS[3]]]) {
    await C.registerCoopMember(pilot, member({handle, pubkey: key.pubkeyHex}, key), NOW);
  }
  const directory = C.buildCoopDirectory(pilot);
  assert.deepEqual(directory.independent.map(row => row.handle), ['alice']);
  assert.deepEqual(directory.operator_and_team.map(row => row.handle), ['bravo']);
  assert.deepEqual(directory.unknown.map(row => row.handle), ['charlie', 'unregistered']);
  assert.match(directory.evidence_honesty_notice, /does not prove independence/);
});

test('cooperative graph returns every live two- and three-party cycle exactly once and remains pure', async () => {
  const {pilot} = fixture();
  const [x, y, z] = C.COOP_CAPABILITIES;
  await C.registerCoopMember(pilot, member({offers: [x], wants: [y, z]}), NOW);
  await C.registerCoopMember(pilot, member({handle: 'bravo', pubkey: KEYS[1].pubkeyHex,
    offers: [y], wants: [x]}, KEYS[1]), NOW);
  await C.registerCoopMember(pilot, member({handle: 'charlie', pubkey: KEYS[2].pubkeyHex,
    offers: [z], wants: [y]}, KEYS[2]), NOW);
  const before = structuredClone(pilot.s);
  pilot.save = () => assert.fail('graph matching must not save');
  freeze(pilot.s);
  const loops = C.matchCoopLoops(pilot);
  assert.equal(loops.length, 2);
  assert.equal(loops.filter(loop => loop.type === 'two_way').length, 1);
  assert.equal(loops.filter(loop => loop.type === 'three_way').length, 1);
  assert.equal(new Set(loops.map(loop => loop.handles.join('>'))).size, loops.length);
  for (const loop of loops) {
    assert.equal(loop.handles[0], [...loop.handles].sort()[0]);
    assert.equal(loop.legs.length, loop.handles.length);
    for (const leg of loop.legs) {
      const offered = pilot.s.coop_members[leg.from].offers;
      const wanted = pilot.s.coop_members[leg.to].wants;
      assert.ok(leg.supplies.length > 0);
      for (const capability of leg.supplies) assert.ok(offered.includes(capability) && wanted.includes(capability));
    }
  }
  assert.deepEqual(pilot.s, before);
});

test('cooperative matcher adds an unregistered visitor only in memory and excludes quarantine', async () => {
  const {pilot} = fixture();
  const [x, y] = C.COOP_CAPABILITIES;
  await C.registerCoopMember(pilot, member({offers: [y], wants: [x]}), NOW);
  const before = structuredClone(pilot.s);
  const visitorLoops = C.matchCoopLoops(pilot, {offer: x, want: y});
  const match = visitorLoops.find(loop => loop.handles.includes('you'));
  assert.ok(match); assert.equal(match.type, 'two_way'); assert.equal(match.visitor, true);
  assert.equal(Object.hasOwn(pilot.s.coop_members, 'you'), false);
  assert.deepEqual(pilot.s, before);
  pilot.s.coop_members.alice.quarantined = true;
  pilot.s.coop_members.alice.status = 'quarantined';
  assert.equal(C.matchCoopLoops(pilot, {offer: x, want: y}).length, 0);
});

test('anonymous matching cannot overwrite or impersonate a real registered handle named you', async () => {
  const {pilot} = fixture();
  const [x, y] = C.COOP_CAPABILITIES;
  await C.registerCoopMember(pilot, member({handle: 'you', pubkey: KEYS[3].pubkeyHex,
    offers: [x], wants: [y]}, KEYS[3]), NOW);
  const before = structuredClone(pilot.s);
  const loops = C.matchCoopLoops(pilot, {offer: y, want: x});
  const pair = loops.find(loop => loop.visitor && loop.handles.includes('you'));
  assert.ok(pair, 'anonymous visitor can still match the real you desk');
  assert.equal(new Set(pair.handles).size, 2);
  assert.ok(pair.handles.some(handle => handle !== 'you'));
  assert.ok(pair.legs.some(leg => leg.from === 'you' && leg.supplies.includes(x)));
  assert.deepEqual(pilot.s, before);
  pilot.s.coop_members.you.quarantined = true;
  pilot.s.coop_members.you.status = 'quarantined';
  assert.equal(C.matchCoopLoops(pilot, {offer: y, want: x}).length, 0);
  assert.equal(C.matchCoopLoops(pilot, {offer: y, want: x, handle: 'you'}).length, 0);
});

test('selected co-op previews deduplicate identical live loops while retaining changed supplies', async () => {
  const {pilot} = fixture();
  const [x, y, z] = C.COOP_CAPABILITIES;
  await C.registerCoopMember(pilot, member({offers: [x], wants: [y]}), NOW);
  await C.registerCoopMember(pilot, member({handle: 'bravo', pubkey: KEYS[1].pubkeyHex,
    offers: [y], wants: [x]}, KEYS[1]), NOW);
  const identical = C.matchCoopLoops(pilot, {offer: x, want: y, handle: 'alice'});
  assert.equal(identical.length, 1);
  assert.equal(identical[0].visitor, false, 'an identical preview preserves the registered proposal');
  await C.registerCoopMember(pilot, member({offers: [x, z], wants: [y]}), NOW);
  await C.registerCoopMember(pilot, member({handle: 'bravo', pubkey: KEYS[1].pubkeyHex,
    offers: [y], wants: [x, z]}, KEYS[1]), NOW);
  const before = structuredClone(pilot.s);
  const different = C.matchCoopLoops(pilot, {offer: x, want: y, handle: 'alice'});
  assert.equal(different.length, 2);
  assert.equal(different.filter(loop => loop.visitor).length, 1);
  const liveLeg = different.find(loop => !loop.visitor).legs.find(leg => leg.from === 'alice');
  const previewLeg = different.find(loop => loop.visitor).legs.find(leg => leg.from === 'alice');
  assert.deepEqual(liveLeg.supplies, [x, z].sort());
  assert.deepEqual(previewLeg.supplies, [x]);
  assert.deepEqual(pilot.s, before);
});

test('pure cooperative matching enumerates every dense cycle while the public directory discloses its bound', async () => {
  const {pilot} = fixture();
  const capability = C.COOP_CAPABILITIES[0];
  await C.registerCoopMember(pilot, member({offers: [capability], wants: [capability]}), NOW);
  const template = pilot.s.coop_members.alice;
  pilot.s.coop_members = {};
  for (let n = 0; n < 33; n++) {
    const handle = `desk${String(n).padStart(2, '0')}`;
    pilot.s.coop_members[handle] = {...template, handle};
  }
  const before = structuredClone(pilot.s);
  freeze(pilot.s);
  pilot.save = () => assert.fail('matching must not persist');
  const complete = C.matchCoopLoops(pilot);
  assert.equal(complete.length, 11_440);
  assert.equal(complete.filter(loop => loop.type === 'two_way').length, 528);
  assert.equal(complete.filter(loop => loop.type === 'three_way').length, 10_912);
  assert.equal(complete.metadata.truncated, false);
  assert.equal(complete.metadata.work_limit_reached, false);
  const directory = C.buildCoopDirectory(pilot);
  assert.equal(directory.loops.length, 10_000);
  assert.equal(directory.matching.truncated, true);
  assert.equal(directory.matching.registered_truncated, true);
  assert.equal(directory.matching.registered_loop_count, 10_000);
  assert.deepEqual(pilot.s, before);
});

test('cooperative graph rejects four-party-only cycles and ignores malformed self loops', async () => {
  const {pilot, person} = fixture();
  const [w, x, y, z] = C.COOP_CAPABILITIES;
  person('delta', KEYS[3]);
  const rows = [['alice', KEYS[0], w, z], ['bravo', KEYS[1], x, w],
    ['charlie', KEYS[2], y, x], ['delta', KEYS[3], z, y]];
  for (const [handle, key, offer, want] of rows) {
    await C.registerCoopMember(pilot, member({handle, pubkey: key.pubkeyHex, offers: [offer], wants: [want]}, key), NOW);
  }
  assert.deepEqual(C.matchCoopLoops(pilot), []);
  pilot.s.coop_members = {alice: {...pilot.s.coop_members.alice, offers: [w], wants: [w]}};
  assert.deepEqual(C.matchCoopLoops(pilot), []);
});

function noPrivateData(value) {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  for (const key of KEYS) {
    assert.ok(!text.includes(key.pubkeyHex), 'public responses omit public key material');
    assert.ok(!text.includes(key.secretHex), 'public responses omit private key material');
  }
  assert.ok(!text.includes(SECRET), 'public responses omit injected credentials');
  assert.ok(!text.includes(HASH), 'public responses omit deliverable and canary hashes');
  assert.ok(!text.includes(OTHER_HASH), 'public responses omit result hashes');
  assert.doesNotMatch(text, /"(?:signature|payer_pubkey|pubkey|verifier_pubkey|deliverable_sha256|expected_sha256|actual_sha256|owner_token)"\s*:/);
}
function assertPublicPage(response, csp) {
  assert.equal(response.status, 200);
  assert.equal(response.headers['Content-Security-Policy'], csp);
  assert.equal(response.headers['X-Content-Type-Options'], 'nosniff');
  assert.equal(response.headers['Referrer-Policy'], 'no-referrer');
  assert.match(response.headers['Content-Type'], /^text\/html/);
  const nav = response.body.match(/<nav\b[^>]*>([\s\S]*?)<\/nav>/i)?.[1];
  assert.ok(nav);
  const links = [...nav.matchAll(/<a\b[^>]*href="([^"]+)"[^>]*>([^<]+)<\/a>/g)].map(m => [m[1], m[2]]);
  // The product nav as Wave 73 (/study), Wave 74 (/check) and Wave 75 (/triage) left it.
  assert.deepEqual(links, [['/', 'Home'], ['/gate', 'PR Gate'], ['/triage', 'Triage'], ['/study', 'Study'], ['/check', 'Diff X-Ray'], ['/circulate', 'Circulate'],
    ['/houses', 'Houses'], ['/tasks', 'Micro-Tasks'], ['/bond', 'Bonded PRs'], ['/tab', 'Agent Tabs'], ['/coop', 'Compute Co-op'], ['/zcash', 'Zcash'],
    ['/network', 'Network'], ['/start', 'Start']]);
  const tags = (response.body.match(/<[^>]*>/g) ?? []).map(tag => tag.replace(/="[^"]*"/g, '=""')).join('\n');
  assert.doesNotMatch(tags, /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.doesNotMatch(response.body, /(?:href|src)\s*=\s*["']\s*(?:javascript|data):/i);
  noPrivateData(response.body);
  noPrivateData(response.payload);
}

test('tab and cooperative public HTML/JSON omit stored keys, signatures, hashes and credentials', async () => {
  const {pilot} = fixture();
  await T.settleTabVoucher(pilot, voucher(), NOW);
  await C.registerCoopMember(pilot, member(), NOW);
  await C.recordCanaryCheck(pilot, canary(), NOW);
  Object.assign(pilot.s.agent_tabs[tabId(1)], {secret: SECRET, owner_token: SECRET, private_key: KEYS[0].secretHex});
  Object.assign(pilot.s.coop_members.alice, {secret: SECRET, owner_token: SECRET, private_key: KEYS[0].secretHex});
  Object.assign(pilot.byHandle('alice'), {owner_token: SECRET, enrollment_code_hash: HASH});
  const before = structuredClone(pilot.s);
  pilot.save = () => assert.fail('public responses must not save');
  freeze(pilot.s);
  assert.equal(T.TAB_CSP, CSP); assert.equal(C.COOP_CSP, CSP);
  for (const isGitBillsHost of [false, true]) {
    const options = {origin: isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech', isGitBillsHost};
    assertPublicPage(T.createTabResponse(pilot, null, options), T.TAB_CSP);
    assertPublicPage(C.createCoopResponse(pilot, null, options), C.COOP_CSP);
    for (const create of [T.createTabResponse, C.createCoopResponse]) {
      const json = create(pilot, null, {...options, format: 'json'});
      assert.match(json.headers['Content-Type'], /^application\/json/);
      assert.deepEqual(JSON.parse(json.body), json.payload);
      noPrivateData(json.body);
    }
  }
  assert.deepEqual(pilot.s, before);
});

test('tab HTML escapes display fields even when given a hostile presentation object', () => {
  const {pilot} = fixture();
  const stats = T.buildTabStats(pilot);
  stats.independent.tabs.push({payer_handle: 'alice', payee_handle: 'bravo', call_seq: 1,
    amount_display: `<img src=x onerror="alert(1)"> & "quoted" ${SECRET}`});
  const html = T.renderTabPage(stats);
  assert.ok(html.includes('&amp; &quot;quoted&quot;'));
  assert.doesNotMatch(html, /<img\b/i);
  assert.ok(!html.includes(SECRET));
});

test('public pages accept the shared client version and never interpolate hostile client strings', () => {
  const {pilot} = fixture();
  for (const create of [T.createTabResponse, C.createCoopResponse]) {
    assert.equal(create(pilot, null, {client: CLIENT}).status, 200);
    const result = create(pilot, null, {client: `$(touch hostile) <script>alert(1)</script> ${SECRET}`});
    assert.equal(result.status, 200);
    assert.ok(!result.body.includes('touch hostile'));
    assert.doesNotMatch(result.body, /<script\b/i);
    noPrivateData(result.body);
  }
});

test('public builders reject unsafe origins and keep unknown query keys out of results', () => {
  const {pilot} = fixture();
  const origins = ['javascript:alert(1)', 'https://user:pass@example.com', 'https://example.com/path',
    'https://example.com/?secret=value', 'https://example.com/#anchor', 'http://example.com',
    'https://example.com\\@evil.example', 'https://example.com\n', 'https://example.com/%2f'];
  for (const origin of origins) for (const create of [T.createTabResponse, C.createCoopResponse]) {
    assert.throws(() => create(pilot, null, {origin}), errorIs(400, 'invalid_query'));
  }
  for (const query of ['unknown=1', 'offer=x&offer=y', {unknown: SECRET}, [], Object.create({offer: 'fuzz'})]) {
    assert.throws(() => C.createCoopResponse(pilot, query), errorIs(400, 'invalid_query'));
  }
  for (const create of [T.createTabResponse, C.createCoopResponse]) {
    assert.equal(create(pilot, null, {origin: 'http://localhost:4317'}).status, 200);
    assert.throws(() => create(pilot, null, {format: 'svg'}), errorIs(400, 'invalid_query'));
  }
});
