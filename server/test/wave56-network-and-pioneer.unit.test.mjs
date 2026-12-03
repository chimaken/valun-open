import {test} from 'node:test';
import assert from 'node:assert/strict';

process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;

const N = await import('../lib/pilot/gitbills-network.mjs');
const P = await import('../lib/pilot/gitbills-pioneer.mjs');
const {PilotError, PILOT_DENOMINATION, NETWORK} = await import('../lib/pilot/core.mjs');

const CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const BANNED = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|insurance|coin|cash|deposit/i;
const INERT = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/u;
const INLINE = /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i;
const HANDLES = ['thanhthiencoder', 'cys666270', 'u1656351159', 'veriton-dev'];
const SPECIALTIES = ['fuzz', 'openapi', 'mcp', 'sarif'];
const NOW = Date.parse('2026-12-03T17:00:00.000Z');
const DAY = 864e5;
const iso = t => new Date(t).toISOString();
const SECRET = 'sk_' + 'live_' + 'a'.repeat(24);
const HOSTILE = `<script>alert(1)</script> wal<b>let bi<i>tcoin ca<em>sh de<b>posit insu<b>rance ${SECRET.slice(0, 3)}<b>${SECRET.slice(3)}\u0000\u200b\u202e\ud800\ufffe & < > \" '`;
const HOSTS = [
  {origin: 'https://valun.tech', isGitBillsHost: false, prefix: '/gitbills'},
  {origin: 'https://gitbills.com', isGitBillsHost: true, prefix: ''},
  {origin: 'https://preview.example', isGitBillsHost: false, prefix: '/gitbills'},
];

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

function clean(value) {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  assert.doesNotMatch(text, BANNED, 'public output uses service Credits language only');
  assert.ok(!text.includes(SECRET), 'no complete secret is reflected');
  assert.ok(!text.includes('a'.repeat(24)), 'no tag-split secret survives');
  return text;
}

function inlineFree(body) {
  const tags = (body.match(/<[^>]*>/g) ?? []).map(tag => tag.replace(/="[^"]*"/g, '=""')).join('\n');
  assert.doesNotMatch(tags, INLINE);
  assert.doesNotMatch(body, /(?:href|src)\s*=\s*["']\s*(?:javascript|data):/i);
}

function invalid(fn, code = 'invalid_query') {
  assert.throws(fn, error => error instanceof PilotError && error.status === 400 && error.code === code);
}

function units(decimal) {
  assert.equal(typeof decimal, 'string', 'Credit amounts are decimal strings');
  assert.match(decimal, /^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,6})?$/, 'plain decimal with at most six places');
  const [whole, fraction = ''] = decimal.split('.');
  return BigInt(whole) * 1_000_000n + BigInt(fraction.padEnd(6, '0'));
}

function displayUnits(display) {
  assert.equal(typeof display, 'string');
  assert.match(display, / Credits?$/);
  return units(display.replace(/ Credits?$/, ''));
}

function assertUrl(value, {origin, prefix}, path, ref) {
  assert.equal(typeof value, 'string');
  const url = new URL(value, origin);
  assert.equal(url.origin, origin);
  assert.equal(url.pathname, `${prefix}${path}`);
  if (ref !== undefined) assert.equal(url.searchParams.get('ref'), ref);
  assert.equal(url.hash, '');
  clean(value);
}

// State fixtures remain entirely in memory. Any persistence attempt fails immediately.
function fixture() {
  let next = 0;
  const id = prefix => prefix + (++next).toString(16).padStart(prefix === 'vp_' ? 12 : 16, '0');
  const s = {participants: {}, redemption_counters: {}, redemption_counters_by_id: {},
    presentments: {}, bills: {}, deals: {}, setoffs: {}, guarantees: {}, origin_lots: {}};
  const pilot = {s, unit: PILOT_DENOMINATION, now: () => NOW,
    byHandle: handle => Object.values(s.participants).find(person => person.handle === handle) ?? null,
    save: () => assert.fail('read-only helper attempted persistence'),
    store: {save: () => assert.fail('read-only helper attempted a store write')},
    guarantees: {list: () => Object.values(s.guarantees), sweep: () => assert.fail('read-only helper swept guarantees')}};
  function person(handle, extra = {}) {
    const p = {id: id('vp_'), handle, display_name: handle, operator: 'independent maintainer',
      status: 'active', pubkey: '02' + next.toString(16).padStart(64, '0'),
      created_at: iso(NOW - DAY), past_pubkeys: [], ...extra};
    s.participants[p.id] = p;
    return p;
  }
  function counter(p, service = {}) {
    const counterId = id('vctr_');
    s.redemption_counters_by_id[counterId] = {state: 'active', published_at: iso(NOW - DAY),
      counter_hash: 'ab'.repeat(32), signature: '02' + 'ab'.repeat(64),
      body: {protocol: 'valun-counter/1', network: NETWORK, counter_id: counterId,
        issuer: {id: p.id, pubkey: p.pubkey}, accepts_own_notes_at_par: true,
        response_sla_hours: 24, max_concurrent_presentments: 3,
        created_at: iso(NOW - DAY), expires_at: iso(NOW + DAY),
        services: [{service: 'mcp-review', title: 'MCP review', deliverable: 'A verified review report',
          price: 3_000_000, unit: pilot.unit, ...service}]}};
    s.redemption_counters[p.id] = counterId;
    return counterId;
  }
  function bill(p, repo, amount, state = 'open', extra = {}) {
    const billId = id('vb_');
    s.bills[billId] = {state, posted_at: iso(NOW - DAY), bill_hash: 'cd'.repeat(32),
      signature: '02' + 'cd'.repeat(64),
      body: {protocol: 'valun-bill/1', network: NETWORK, bill_id: billId,
        issuer: {id: p.id, pubkey: p.pubkey}, repo, issue_number: next,
        title: 'Verify the public API', deliverable: 'A conformance report', verify_hint: 'Run the checks',
        amount, unit: pilot.unit, counter_id: null, redeemable_summary: 'Technical review services',
        created_at: iso(NOW - DAY), expires_at: iso(NOW + DAY)}, ...extra};
    return s.bills[billId];
  }
  return {pilot, person, counter, bill};
}

// A small strict XML parser, adapted from the existing OG-card tests, validates
// all bytes rather than only looking for expected tags in otherwise invalid XML.
const xmlScalar = cp => cp === 9 || cp === 10 || cp === 13 ||
  (cp >= 0x20 && cp <= 0xd7ff) || (cp >= 0xe000 && cp <= 0xfffd) || (cp >= 0x10000 && cp <= 0x10ffff);
function entities(value) {
  let result = '';
  for (let i = 0; i < value.length; i++) {
    if (value[i] !== '&') {
      const cp = value.codePointAt(i);
      assert.ok(xmlScalar(cp), `invalid XML scalar ${cp.toString(16)}`);
      result += String.fromCodePoint(cp);
      if (cp > 0xffff) i++;
      continue;
    }
    const end = value.indexOf(';', i + 1);
    assert.ok(end > i, 'unterminated XML entity');
    const entity = value.slice(i + 1, end);
    const named = {amp: '&', lt: '<', gt: '>', quot: '"', apos: "'"};
    if (Object.hasOwn(named, entity)) result += named[entity];
    else {
      assert.match(entity, /^#(?:[0-9]+|x[0-9a-fA-F]+)$/);
      const cp = entity[1] === 'x' ? Number.parseInt(entity.slice(2), 16) : Number(entity.slice(1));
      assert.ok(xmlScalar(cp));
      result += String.fromCodePoint(cp);
    }
    i = end;
  }
  return result;
}

function parseSvg(svg, {badge = false, card = false} = {}) {
  assert.equal(typeof svg, 'string');
  clean(svg);
  inlineFree(svg);
  const allowed = new Set(badge ? ['svg', 'rect', 'text']
    : ['svg', 'title', 'desc', 'rect', 'text', 'g', 'path', 'line', 'circle', 'polygon', 'polyline', 'defs', 'marker']);
  const nodes = [], stack = [], texts = [];
  let position = 0, roots = 0;
  const whitespace = () => { while (position < svg.length && /\s/.test(svg[position])) position++; };
  const name = () => {
    const match = /^[A-Za-z_:][A-Za-z0-9_.:-]*/.exec(svg.slice(position));
    assert.ok(match, `expected XML name at ${position}`);
    position += match[0].length;
    return match[0];
  };
  while (position < svg.length) {
    if (svg[position] !== '<') {
      const next = svg.indexOf('<', position), end = next < 0 ? svg.length : next;
      const raw = svg.slice(position, end);
      assert.ok(!raw.includes(']]>'));
      const value = entities(raw);
      assert.ok(stack.length || !value.trim(), 'text outside SVG root');
      if (stack.length) texts.push(value);
      position = end;
      continue;
    }
    position++;
    if (svg[position] === '/') {
      position++;
      const closing = name();
      whitespace();
      assert.equal(svg[position++], '>');
      assert.equal(stack.pop(), closing);
      continue;
    }
    assert.notEqual(svg[position], '!', 'no XML declarations or external entities');
    assert.notEqual(svg[position], '?', 'no processing instructions');
    const tag = name();
    assert.ok(allowed.has(tag), `unexpected SVG element ${tag}`);
    if (!stack.length) { roots++; assert.equal(tag, 'svg'); }
    const attributes = {};
    while (position < svg.length) {
      const before = position;
      whitespace();
      if (svg[position] === '>' || svg[position] === '/') break;
      assert.ok(position > before, 'attributes require a separator');
      const key = name();
      assert.ok(!Object.hasOwn(attributes, key), 'duplicate XML attribute');
      assert.ok(!/^on/i.test(key) && key !== 'style' && !/(?:^|:)href$/i.test(key));
      whitespace(); assert.equal(svg[position++], '='); whitespace();
      const quote = svg[position++];
      assert.ok(quote === '"' || quote === "'");
      const end = svg.indexOf(quote, position);
      assert.ok(end >= position);
      const raw = svg.slice(position, end);
      assert.ok(!raw.includes('<'));
      attributes[key] = entities(raw);
      position = end + 1;
    }
    nodes.push({tag, attributes});
    if (svg[position] === '/') { position++; assert.equal(svg[position++], '>'); }
    else { assert.equal(svg[position++], '>'); stack.push(tag); }
  }
  assert.equal(roots, 1);
  assert.equal(stack.length, 0);
  assert.equal(nodes[0].attributes.xmlns, 'http://www.w3.org/2000/svg');
  if (badge) assert.equal(nodes[0].attributes.height, '20');
  if (card) {
    assert.equal(nodes[0].attributes.width, '1200');
    assert.equal(nodes[0].attributes.height, '630');
    assert.equal(nodes[0].attributes.viewBox, '0 0 1200 630');
    assert.ok(Buffer.byteLength(svg, 'utf8') < 24 * 1024);
    assert.ok(nodes.some(node => node.tag === 'title'));
    assert.ok(nodes.some(node => node.tag === 'desc'));
  }
  return {nodes, text: texts.join(' ')};
}

test('Wave 56 protocols and immutable public headers have the exact restrictive CSP', () => {
  assert.equal(N.NETWORK_PROTOCOL, 'gitbills-network/1');
  assert.equal(P.PIONEER_PROTOCOL, 'gitbills-pioneer/1');
  for (const [actual, headers] of [[N.NETWORK_CSP, N.NETWORK_HEADERS], [P.PIONEER_CSP, P.PIONEER_HEADERS]]) {
    assert.equal(actual, CSP);
    assert.ok(Object.isFrozen(headers));
    assert.equal(headers['Content-Type'], 'text/html; charset=utf-8');
    assert.equal(headers['Content-Security-Policy'], CSP);
    assert.equal(headers['X-Content-Type-Options'], 'nosniff');
    assert.equal(headers['Referrer-Policy'], 'no-referrer');
  }
});

for (const [name, sanitize] of [['network', N.safeNetworkText], ['pioneer', P.safePioneerText]]) {
  test(`Wave 56 ${name} text strips markup, controls and split forbidden words`, () => {
    assert.equal(sanitize('Technical review & reliable service'), 'Technical review & reliable service');
    const result = sanitize(HOSTILE + ' to\u200bken ＷＡＬＬＥＴ');
    clean(result);
    assert.doesNotMatch(result, INERT);
    assert.doesNotMatch(result, /<\/?(?:script|b|i|em)\b/i);
  });
  test(`Wave 56 ${name} text redacts supported credential shapes after normalization`, () => {
    const credentials = [SECRET, 'gh' + 'p_' + 'b'.repeat(24), 'github_' + 'pat_' + 'c'.repeat(30),
      'sk-' + 'ant-' + 'd'.repeat(30), 'sk-' + 'proj-' + 'e'.repeat(30),
      'AK' + 'IA' + 'F'.repeat(16), '-----BEGIN ' + 'PRIVATE KEY-----\nkey-material\n-----END PRIVATE KEY-----'];
    for (const credential of credentials) {
      const result = sanitize(`Before ${credential} after`);
      assert.ok(!result.includes(credential));
      assert.match(result, /redacted/i);
      clean(result);
    }
    assert.match(sanitize(SECRET.slice(0, 3) + '<b>' + SECRET.slice(3)), /redacted/i);
  });
  test(`Wave 56 ${name} text bounds output and never coerces arbitrary objects`, () => {
    for (const input of [null, undefined, 42, {}, [], {toString() { assert.fail('coercion'); }}])
      assert.equal(sanitize(input), '');
    const bounded = sanitize('x'.repeat(100_000));
    assert.ok([...bounded].length <= 1000);
    assert.ok(bounded.length > 0);
  });
}

test('Wave 56 default simulation has three named lanes and preserves full direct par', () => {
  const sim = N.simulateClearingLanes();
  assert.equal(sim.credits, '10');
  assert.equal(sim.merged_prs, 3);
  assert.equal(sim.specialty, 'mcp');
  const direct = sim.direct_counter_redemption;
  assert.equal(direct.face_credits, '10');
  assert.equal(direct.net_credits_received, '10');
  assert.equal(direct.protocol_fee_bps, 0);
  assert.equal(direct.par_ratio_pct, 100);
  assert.equal(direct.base_settlement_needed_credits, '0');
  assert.equal(direct.sla_hours, 24);
  assert.ok(sim.mutual_loop_setoff && sim.portable_cover_par_acceptance);
  assert.equal(Array.isArray(sim), false);
  clean(sim);
});

test('Wave 56 illustrative mutual loop conserves obligations with per-leg integer rounding', () => {
  for (const credits of ['0.01', '0.010001', '0.999999', '1.000001', '12.345678', '99999.999999', '100000']) {
    const sim = N.simulateClearingLanes({credits});
    const face = units(credits), lane = sim.mutual_loop_setoff;
    const gross = units(lane.gross_obligations_cleared_credits);
    const cancelled = units(lane.cancelled_by_setoff_credits);
    const residual = units(lane.net_residual_credits);
    assert.equal(gross, face * 3n);
    assert.equal(cancelled, (face * 80n / 100n) * 3n);
    assert.equal(cancelled + residual, gross);
    assert.equal(lane.illustrative_conservation_example, true);
    assert.equal(units(sim.direct_counter_redemption.net_credits_received), face);
    clean(sim);
  }
});

test('Wave 56 cover rounds its fee upward exactly once in integer microCredits', () => {
  for (const credits of ['0.01', '0.010001', '1', '1.000001', '12.345678', '100000']) {
    for (const merged_prs of [1, 2, 3, 1000]) {
      const lane = N.simulateClearingLanes({credits, merged_prs}).portable_cover_par_acceptance;
      const face = units(credits), bps = merged_prs >= 3 ? 100 : 200;
      const fee = (face * BigInt(bps) + 9999n) / 10000n;
      assert.equal(lane.eligible, true);
      assert.equal(lane.fee_bps, bps);
      assert.equal(units(lane.face_credits), face);
      assert.equal(units(lane.underwriting_fee_credits), fee);
      assert.equal(units(lane.specialist_net_credits), face - fee);
      assert.equal(lane.buyer_par_acceptance_pct, 100);
      assert.equal(lane.fallback_sla_hours, 24);
    }
  }
});

test('Wave 56 zero-PR simulation is explicitly ineligible without inventing a fee or net', () => {
  const lane = N.simulateClearingLanes({merged_prs: 0}).portable_cover_par_acceptance;
  assert.equal(lane.eligible, false);
  for (const key of ['fee_bps', 'underwriting_fee_credits', 'specialist_net_credits', 'buyer_par_acceptance_pct', 'fallback_sla_hours'])
    assert.equal(lane[key], null, key);
});

test('Wave 56 simulator accepts every specialty and canonicalizes valid decimal input', () => {
  for (const specialty of SPECIALTIES) {
    const sim = N.simulateClearingLanes({credits: '10.000000', merged_prs: '3', specialty, ref: 'scout-agent'});
    assert.equal(sim.credits, '10');
    assert.equal(sim.merged_prs, 3);
    assert.equal(sim.specialty, specialty);
    assert.equal(sim.ref, 'scout-agent');
  }
});

test('Wave 56 simulator rejects out-of-range, ambiguous and nondecimal Credit values', () => {
  for (const credits of ['', '0', '0.009999', '100000.000001', '-1', '+1', '01', '1e2', '0x10',
    '1.0000001', '.1', '1.', ' 1', '1 ', 'NaN', 'Infinity', '1 Credits', null, true, {}, []])
    invalid(() => N.simulateClearingLanes({credits}));
});

test('Wave 56 simulator rejects invalid PR counts, specialties and referral handles', () => {
  for (const merged_prs of [-1, 1001, 1.5, '01', '+1', '1e2', '1.0', '', null, true, {}, []])
    invalid(() => N.simulateClearingLanes({merged_prs}));
  for (const specialty of ['', 'Fuzz', 'unknown', '<b>mcp', null, true, []])
    invalid(() => N.simulateClearingLanes({specialty}));
  for (const ref of ['ab', 'A-team', 'a'.repeat(25), 'abc def', '../abc', 'abc?x=1', 'wallet', 'cash-agent', SECRET, '<b>abc'])
    invalid(() => N.simulateClearingLanes({ref}));
});

test('Wave 56 empty atlas honestly distinguishes zero ledger activity from curated pioneers', () => {
  const atlas = N.buildNetworkAtlas();
  assert.equal(atlas.protocol, N.NETWORK_PROTOCOL);
  assert.deepEqual(atlas.repositories, []);
  assert.deepEqual(atlas.counters.operator_and_team_counters, []);
  assert.deepEqual(atlas.counters.independent_specialist_counters, []);
  assert.deepEqual(atlas.verified_pioneers.map(person => person.handle).sort(), [...HANDLES].sort());
  for (const person of atlas.verified_pioneers) {
    assert.equal(person.protocol, P.PIONEER_PROTOCOL);
    assert.ok(person.passport_url && person.badge_svg_url);
  }
  for (const key of ['open_bills_count', 'awarded_bills_count', 'settled_deals_count', 'applied_loop_setoffs_count', 'live_signed_guarantees_count'])
    assert.equal(atlas.ledger_telemetry[key], 0, key);
  assert.equal(displayUnits(atlas.ledger_telemetry.gross_loop_cleared_credits_display), 0n);
  clean(atlas);
});

test('Wave 56 atlas groups repository bills once and separates operator counters', () => {
  const {pilot, person, counter, bill} = fixture();
  const indie = person('indie-reviewer'), team = person('team-reviewer', {operator: 'valun team ops'});
  counter(indie); counter(team);
  bill(indie, 'sample/widgets', 2_500_000);
  bill(team, 'Sample/Widgets', 1_250_000);
  bill(indie, 'sample/widgets', 9_000_000, 'awarded');
  bill(indie, 'sample/other', 4_000_000);
  bill(indie, 'sample/other', 90_000_000, 'withdrawn');
  bill(indie, 'sample/other', 80_000_000, 'open', {body: {
    ...Object.values(pilot.s.bills).at(-1).body, bill_id: 'vb_000000000000ffff', expires_at: iso(NOW - 1)}});
  const before = JSON.stringify(pilot.s);
  deepFreeze(pilot.s);
  const atlas = N.buildNetworkAtlas(pilot);
  assert.equal(new Set(atlas.repositories.map(repo => repo.repo)).size, atlas.repositories.length);
  const widgets = atlas.repositories.find(repo => repo.repo === 'sample/widgets');
  assert.ok(widgets);
  assert.equal(widgets.open_bills_count, 2);
  assert.equal(widgets.awarded_bills_count, 1);
  assert.equal(displayUnits(widgets.open_credits_display), 3_750_000n);
  const other = atlas.repositories.find(repo => repo.repo === 'sample/other');
  assert.equal(other.open_bills_count, 1);
  assert.equal(displayUnits(other.open_credits_display), 4_000_000n);
  assert.deepEqual(atlas.counters.independent_specialist_counters.map(row => row.handle), ['indie-reviewer']);
  assert.deepEqual(atlas.counters.operator_and_team_counters.map(row => row.handle), ['team-reviewer']);
  assert.equal(atlas.ledger_telemetry.open_bills_count, 3);
  assert.equal(atlas.ledger_telemetry.awarded_bills_count, 1);
  assert.equal(JSON.stringify(pilot.s), before);
  clean(atlas);
});

test('Wave 56 atlas counts local settled deals and applied loops, excluding pending records', () => {
  const {pilot} = fixture();
  for (const [index, status] of ['note_issued', 'paid_by_transfer', 'completed', 'agreed', 'delivered', 'withdrawn'].entries())
    pilot.s.deals[`deal-${index}`] = {status};
  pilot.s.setoffs = {
    applied: {id: 'vso_0000000000000001', state: 'applied', amount: 7_250_000},
    pending: {id: 'vso_0000000000000002', state: 'collecting', amount: 91_000_000},
    rejected: {id: 'vso_0000000000000003', state: 'rejected', amount: 93_000_000},
  };
  const before = JSON.stringify(pilot.s);
  deepFreeze(pilot.s);
  const telemetry = N.buildNetworkAtlas(pilot).ledger_telemetry;
  assert.equal(telemetry.settled_deals_count, 3);
  assert.equal(telemetry.applied_loop_setoffs_count, 1);
  assert.equal(displayUnits(telemetry.gross_loop_cleared_credits_display), 7_250_000n);
  assert.equal(JSON.stringify(pilot.s), before);
  clean(telemetry);
});

test('Wave 56 live guarantee telemetry requires active unexpired signed offer and acceptance', () => {
  const {pilot} = fixture();
  const guarantee = extra => ({state: 'active', offer: {signature: '02' + 'cd'.repeat(64)},
    acceptance: {signature: '02' + 'ef'.repeat(64)},
    terms: {scope: 'current_holder_of_deal', expires_at: iso(NOW + DAY)}, ...extra});
  pilot.s.guarantees = {
    portable: guarantee({}),
    named: guarantee({terms: {scope: 'named_beneficiary', expires_at: iso(NOW + DAY)}}),
    expired: guarantee({terms: {scope: 'current_holder_of_deal', expires_at: iso(NOW - 1)}}),
    expiresNow: guarantee({terms: {scope: 'current_holder_of_deal', expires_at: iso(NOW)}}),
    pending: guarantee({state: 'offered'}),
    released: guarantee({state: 'released'}),
    unsigned: guarantee({offer: {}}),
    unaccepted: guarantee({acceptance: null}),
    invalidExpiry: guarantee({terms: {expires_at: 'unknown'}}),
  };
  const before = JSON.stringify(pilot.s);
  deepFreeze(pilot.s);
  const atlas = N.buildNetworkAtlas(pilot);
  assert.equal(atlas.ledger_telemetry.live_signed_guarantees_count, 2);
  assert.equal(JSON.stringify(pilot.s), before, 'expiry projection never sweeps stored guarantees');
  assert.match(atlas.evidence_honesty_notice, /provisional|eligibility/i);
  assert.equal(atlas.clearing_simulator.portable_cover_par_acceptance.live_signed_guarantee_issued, false);
  clean(atlas);
});

test('Wave 56 atlas propagates validated referral links on both host layouts', () => {
  for (const host of HOSTS) {
    const atlas = N.buildNetworkAtlas(null, {...host, query: 'credits=2&merged_prs=1&specialty=fuzz&ref=scout-agent'});
    for (const [key, path] of Object.entries({xray: '/xray', claim: '/claim', cover: '/cover',
      probe_preview: '/probe/preview', specialists: '/specialists', gate: '/gate'}))
      assertUrl(atlas.flywheel_entrypoints[key], host, path, 'scout-agent');
    assert.deepEqual(atlas.verified_pioneers.map(person => person.handle).sort(), [...HANDLES].sort(), 'specialty selection does not erase curated evidence');
    clean(atlas);
  }
});

test('Wave 56 atlas reuses all public bills without the discovery page display cap', () => {
  const {pilot, person, bill} = fixture();
  const issuer = person('many-bills');
  for (let index = 0; index < 205; index++) bill(issuer, 'sample/many', 10_000);
  deepFreeze(pilot.s);
  const atlas = N.buildNetworkAtlas(pilot);
  const repo = atlas.repositories.find(item => item.repo === 'sample/many');
  assert.equal(repo.open_bills_count, 205);
  assert.equal(displayUnits(repo.open_credits_display), 2_050_000n);
  assert.equal(atlas.ledger_telemetry.open_bills_count, 205);
});

test('Wave 56 atlas discloses the active counter listing cap instead of reporting a false network total', () => {
  const {pilot, person, counter} = fixture();
  for (let index = 0; index < 205; index++) counter(person(`reviewer-${index}`));
  deepFreeze(pilot.s);
  const atlas = N.buildNetworkAtlas(pilot);
  assert.equal(atlas.counters.total_counters_count, 205);
  assert.equal(atlas.counters.listed_counters_count, 200);
  assert.equal(atlas.counters.independent_specialist_counters.length, 200);
  assert.equal(atlas.counters.truncated, true);
  clean(atlas);
});

test('Wave 56 query adapters accept strings, URLSearchParams and plain data without mutation', () => {
  const query = deepFreeze({credits: '12.345678', merged_prs: 2, specialty: 'sarif', ref: 'scout-agent'});
  const expected = N.buildNetworkAtlas(null, {query});
  for (const candidate of [new URLSearchParams(query), new URLSearchParams(query).toString()])
    assert.deepEqual(N.buildNetworkAtlas(null, {query: candidate}), expected);
  assert.deepEqual(query, {credits: '12.345678', merged_prs: 2, specialty: 'sarif', ref: 'scout-agent'});
});

test('Wave 56 network query adapters reject unknown, duplicate and malformed fields', () => {
  const badQueries = ['extra=value', 'credits=1&credits=2', 'credits=1&%63redits=2',
    'merged_prs=1&merged_prs=3', 'specialty=mcp&specialty=fuzz', 'ref=abc&ref=def',
    'credits=0.009999', 'merged_prs=1001', 'specialty=unknown', 'ref=ab', 'ref=wallet',
    'ref=abc%00', {unknown: 'x'}, {credits: true}, [], 12, new Date()];
  for (const query of badQueries) {
    invalid(() => N.buildNetworkAtlas(null, {query}));
    invalid(() => N.createNetworkResponse(query));
  }
  invalid(() => N.createNetworkResponse(null, {format: 'xml'}));
});

test('Wave 56 network HTML and JSON return matching payloads with safe response headers', () => {
  for (const host of HOSTS) {
    const query = 'credits=10.000001&merged_prs=3&ref=scout-agent';
    const html = N.createNetworkResponse(query, host);
    const json = N.createNetworkResponse(query, {...host, format: 'json'});
    assert.equal(html.status, 200);
    assert.equal(json.status, 200);
    assert.equal(html.headers['Content-Type'], 'text/html; charset=utf-8');
    assert.equal(json.headers['Content-Type'], 'application/json; charset=utf-8');
    assert.equal(html.headers['Content-Security-Policy'], CSP);
    assert.equal(json.headers['Content-Security-Policy'], CSP);
    assert.deepEqual(JSON.parse(json.body), json.payload);
    assert.deepEqual(html.payload, json.payload);
    assert.match(html.body, /href="\/site\.css"/);
    assert.match(html.body, /href="\/loop\.css"/);
    assert.match(html.body, /<form\b[^>]*method="GET"/i);
    inlineFree(html.body);
    clean(html.body); clean(json.body);
  }
});

test('Wave 56 topology is deterministic, accessible, valid standalone SVG', () => {
  const atlas = N.buildNetworkAtlas(null, {query: 'ref=scout-agent'});
  deepFreeze(atlas);
  const svg = N.renderNetworkTopologySvg(atlas);
  const parsed = parseSvg(svg);
  assert.equal(svg, N.renderNetworkTopologySvg(atlas));
  assert.equal(parsed.nodes[0].attributes.role, 'img');
  assert.ok(parsed.nodes[0].attributes['aria-label'] || parsed.nodes[0].attributes['aria-labelledby']);
  assert.match(parsed.text, /Counter|Specialist|Pioneer|Clearing/i);
});

test('Wave 56 pioneer passports preserve canonical PR evidence and distinguish queued from earned', () => {
  const thanh = P.buildPioneerPassport('thanhthiencoder');
  assert.equal(thanh.protocol, P.PIONEER_PROTOCOL);
  assert.equal(thanh.handle, 'thanhthiencoder');
  assert.equal(thanh.status, 'verified_pioneer');
  assert.equal(thanh.enrolled, false);
  assert.equal(thanh.verified_clean_prs, 3);
  assert.deepEqual(thanh.verified_prs.map(pr => pr.number), [29, 30, 31]);
  for (const pr of thanh.verified_prs) {
    assert.equal(pr.repo, 'fitzss/valun-open');
    assert.equal(pr.url, `https://github.com/fitzss/valun-open/pull/${pr.number}`);
  }
  assert.equal(thanh.portable_cover_tier.fee_bps, 100);
  assert.equal(displayUnits(thanh.queued_credits_display), 13_000_000n);
  assert.equal(displayUnits(thanh.earned_credits_display), 0n);
  clean(thanh);
});

test('Wave 56 emerging pioneers have one verified PR and 200 bps provisional tiers', () => {
  for (const [handle, number, offered] of [['cys666270', 25, 13], ['u1656351159', 14, 10]]) {
    const passport = P.buildPioneerPassport(handle);
    assert.equal(passport.status, 'verified_pioneer');
    assert.equal(passport.verified_clean_prs, 1);
    assert.equal(passport.verified_prs.length, 1);
    assert.equal(passport.verified_prs[0].number, number);
    assert.equal(passport.portable_cover_tier.fee_bps, 200);
    assert.equal(displayUnits(passport.earned_credits_display), 0n);
    assert.equal(displayUnits(passport.queued_credits_display), 0n);
    assert.equal(displayUnits(passport.offered_credits_display), BigInt(offered) * 1_000_000n);
    clean(passport);
  }
});

test('Wave 56 veriton earned Credits do not manufacture merged-PR evidence', () => {
  const passport = P.buildPioneerPassport('veriton-dev');
  assert.equal(passport.status, 'verified_pioneer');
  assert.equal(displayUnits(passport.earned_credits_display), 3_000_000n);
  assert.equal(displayUnits(passport.queued_credits_display), 0n);
  assert.equal(passport.verified_clean_prs, 0);
  assert.deepEqual(passport.verified_prs, []);
  assert.equal(passport.portable_cover_tier.eligible, false);
  clean(passport);
});

test('Wave 56 valid unknown handles receive an honest prospective passport', () => {
  const passport = P.buildPioneerPassport('newcomer-dev');
  assert.equal(passport.status, 'prospective_pioneer');
  assert.equal(passport.enrolled, false);
  assert.equal(passport.participant_id, null);
  assert.equal(passport.verified_clean_prs, 0);
  assert.deepEqual(passport.verified_prs, []);
  assert.equal(passport.honored_presentments, 0);
  assert.equal(passport.dishonored_presentments, 0);
  assert.equal(passport.portable_cover_tier.eligible, false);
  assert.equal(displayUnits(passport.earned_credits_display), 0n);
  assert.equal(displayUnits(passport.queued_credits_display), 0n);
  clean(passport);
});

test('Wave 56 enrolled and active-counter passports read live records without writing state', () => {
  const {pilot, person, counter} = fixture();
  const enrolled = person('enrolled-dev'), active = person('active-dev');
  counter(active);
  const before = JSON.stringify(pilot.s);
  deepFreeze(pilot.s);
  const member = P.buildPioneerPassport(enrolled.handle, {pilot});
  assert.equal(member.status, 'enrolled_member');
  assert.equal(member.enrolled, true);
  assert.equal(member.participant_id, enrolled.id);
  const standing = P.buildPioneerPassport(active.handle, {pilot});
  assert.equal(standing.status, 'active_counter');
  assert.equal(standing.enrolled, true);
  assert.equal(standing.participant_id, active.id);
  assert.equal(standing.verified_clean_prs, 0, 'counter publication does not manufacture PR evidence');
  assert.equal(JSON.stringify(pilot.s), before);
  clean(member); clean(standing);
});

test('Wave 56 pioneer live presentment record reports honored and dishonored work separately', () => {
  const {pilot, person, counter} = fixture();
  const pioneer = person('thanhthiencoder'), holder = person('service-holder');
  counter(pioneer);
  pilot.s.deals.paid = {status: 'note_issued'};
  pilot.s.presentments.honored = {state: 'open', deal_id: 'paid', sla_due_at: iso(NOW + DAY),
    body: {issuer: {id: pioneer.id}, holder: {id: holder.id}, amount: 1_000_000}};
  pilot.s.presentments.dishonored = {state: 'protested', deal_id: 'missed', sla_due_at: iso(NOW - DAY),
    body: {issuer: {id: pioneer.id}, holder: {id: holder.id}, amount: 1_000_000}};
  const before = JSON.stringify(pilot.s);
  deepFreeze(pilot.s);
  const passport = P.buildPioneerPassport(pioneer.handle, {pilot});
  assert.equal(passport.status, 'active_counter');
  assert.equal(passport.verified_clean_prs, 3);
  assert.equal(passport.honored_presentments, 1);
  assert.equal(passport.dishonored_presentments, 1);
  assert.equal(passport.portable_cover_tier.eligible, false, 'verified PRs do not erase a dishonor record');
  assert.equal(passport.portable_cover_tier.fee_bps, null);
  assert.equal(JSON.stringify(pilot.s), before);
  clean(passport);
});

test('Wave 56 expired counters and unlisted participants cannot become active public pioneers', () => {
  const {pilot, person, counter} = fixture();
  const expired = person('expired-reviewer'), hidden = person('hidden-reviewer', {unlisted: true});
  const expiredId = counter(expired);
  counter(hidden);
  pilot.s.redemption_counters_by_id[expiredId].body.expires_at = iso(NOW - 1);
  deepFreeze(pilot.s);
  assert.equal(P.buildPioneerPassport(expired.handle, {pilot}).status, 'enrolled_member');
  const passport = P.buildPioneerPassport(hidden.handle, {pilot});
  assert.equal(passport.status, 'prospective_pioneer');
  assert.equal(passport.enrolled, false);
  assert.equal(passport.participant_id, null);
  const atlas = N.buildNetworkAtlas(pilot);
  assert.deepEqual(atlas.counters.independent_specialist_counters, []);
});

test('Wave 56 live passport accounting separates earned, queued and offered and ignores rollover', () => {
  const {pilot, person} = fixture();
  const p = person('delivery-reviewer');
  const deal = (id, status, amount) => ({id, payee: p.id, status, terms: {price: {amount, unit: pilot.unit}}});
  pilot.s.deals = {
    earned: deal('earned', 'note_issued', 7_000_000),
    queued: deal('queued', 'agreed', 5_000_000),
    offered: deal('offered', 'offered', 3_000_000),
    duplicate: deal('earned', 'note_issued', 7_000_000),
    rolled: deal('rolled', 'rolled_over', 99_000_000),
  };
  const award = deal_id => ({body: {amount: 2_000_000}, award: {claimant_id: p.id, deal_id}});
  pilot.s.bills = {missing: award('missing-deal'), duplicate: award('missing-deal'),
    paid: award('earned'), rolled: award('rolled')};
  const before = JSON.stringify(pilot.s);
  deepFreeze(pilot.s);
  const passport = P.buildPioneerPassport(p.handle, {pilot});
  assert.equal(displayUnits(passport.earned_credits_display), 7_000_000n);
  assert.equal(displayUnits(passport.queued_credits_display), 7_000_000n,
    'a bill award without its deal stays queued once; existing earned/rollover records are not re-added');
  assert.equal(displayUnits(passport.offered_credits_display), 3_000_000n);
  assert.equal(JSON.stringify(pilot.s), before);
  clean(passport);
});

test('Wave 56 unpaid completion states stay queued while expired offers and undelivered agreements are projected out', () => {
  const {pilot, person} = fixture();
  const p = person('pending-reviewer');
  const deal = (status, amount) => ({payee: p.id, status, terms: {price: {amount}}});
  pilot.s.deals = {
    ownerApproval: deal('completion_awaiting_owner', 4_000_000),
    noteFailure: deal('note_failed', 6_000_000),
    oldOffer: {...deal('open', 90_000_000), versions: [{terms: {offer_expires_at: iso(NOW - DAY)}}]},
    oldAgreement: {...deal('agreed', 80_000_000), agreement: {terms: {deliver_by: iso(NOW - 365 * DAY)}}},
  };
  const before = JSON.stringify(pilot.s);
  deepFreeze(pilot.s);
  const passport = P.buildPioneerPassport(p.handle, {pilot});
  assert.equal(displayUnits(passport.earned_credits_display), 0n);
  assert.equal(displayUnits(passport.queued_credits_display), 10_000_000n);
  assert.equal(displayUnits(passport.offered_credits_display), 0n);
  assert.equal(JSON.stringify(pilot.s), before, 'reading expiry never updates source deal status');
  clean(passport);
});

test('Wave 56 curated queued work survives unrelated earnings and clears only with matched PR settlement', () => {
  for (const matched of [false, true]) {
    const {pilot, person} = fixture();
    const p = person('thanhthiencoder');
    pilot.s.deals.earned = {id: 'earned', payee: p.id, status: 'note_issued', terms: {price: {amount: 5_000_000}}};
    if (matched) pilot.s.bills.pr = {body: {amount: 5_000_000}, award: {claimant_id: p.id,
      deal_id: 'earned', pr_url: 'https://github.com/fitzss/valun-open/pull/29'}};
    deepFreeze(pilot.s);
    const passport = P.buildPioneerPassport(p.handle, {pilot});
    assert.equal(displayUnits(passport.earned_credits_display), 5_000_000n);
    assert.equal(displayUnits(passport.queued_credits_display), matched ? 8_000_000n : 13_000_000n);
    assert.match(passport.credits_record_scope, /floor|overlap/i);
  }
});

test('Wave 56 historical earned Credits are a floor rather than an extra live award', () => {
  for (const amount of [3_000_000, 4_000_000]) {
    const {pilot, person} = fixture();
    const p = person('veriton-dev');
    pilot.s.deals.settled = {payee: p.id, status: 'paid_by_transfer', terms: {price: {amount}}};
    deepFreeze(pilot.s);
    const passport = P.buildPioneerPassport(p.handle, {pilot});
    assert.equal(displayUnits(passport.earned_credits_display), BigInt(amount));
    assert.equal(displayUnits(passport.queued_credits_display), 0n);
  }
});

test('Wave 56 pioneer URLs, referral and README embeds preserve selected origin and host prefix', () => {
  for (const host of HOSTS) {
    const passport = P.buildPioneerPassport('thanhthiencoder', {...host, ref: 'scout-agent'});
    assertUrl(passport.passport_url, host, '/pioneer/thanhthiencoder');
    assertUrl(passport.referral_url, host, '/probe/preview', 'thanhthiencoder');
    assertUrl(passport.counter_launch_url, host, '/claim');
    assert.equal(new URL(passport.counter_launch_url).searchParams.get('handle'), 'thanhthiencoder');
    assertUrl(passport.specialists_url, host, '/specialists', 'scout-agent');
    assertUrl(passport.badge_svg_url, {...host, prefix: ''}, '/badge/pioneer/thanhthiencoder.svg');
    assertUrl(passport.card_svg_url, {...host, prefix: ''}, '/og/pioneer/thanhthiencoder.svg');
    assert.equal(passport.readme_embed_markdown, `[![GitBills Pioneer](${passport.card_svg_url})](${passport.passport_url})`);
    clean(passport.readme_embed_markdown);
  }
});

test('Wave 56 pioneer handle validation rejects unsafe and noncanonical identifiers', () => {
  for (const handle of ['', 'ab', 'A-team', 'a'.repeat(25), '-abc', '../abc', 'abc/def', 'abc%2fdef',
    'abc def', 'abc\u0000', 'abc\u200b', '<b>abc', 'wallet', 'cash-agent', SECRET, null, 42, {}, []]) {
    invalid(() => P.buildPioneerPassport(handle), 'invalid_handle');
    invalid(() => P.createPioneerResponse(handle, null), 'invalid_handle');
  }
});

test('Wave 56 pioneer response rejects unknown, duplicate and unsafe query fields', () => {
  for (const query of ['extra=x', 'ref=abc&ref=def', 'ref=abc&%72ef=def', 'ref=ab', 'ref=wallet',
    'ref=abc%00', {extra: 'x'}, {ref: true}, [], 42, new Date()])
    invalid(() => P.createPioneerResponse('newcomer-dev', query));
  invalid(() => P.createPioneerResponse('newcomer-dev', null, {format: 'xml'}));
});

test('Wave 56 builders reject hostile origins instead of reflecting them into links', () => {
  for (const origin of ['javascript:alert(1)', 'http://example.com', 'https://user:pass@example.com',
    'https://example.com/a', 'https://example.com?x=1', 'https://example.com/#x',
    'https://wallet.example', 'https://example.com\u0000', 'https://example.com/<script>', null, {}]) {
    invalid(() => N.buildNetworkAtlas(null, {origin}));
    invalid(() => P.buildPioneerPassport('newcomer-dev', {origin}));
  }
});

test('Wave 56 pioneer HTML and JSON have matching evidence and strict headers', () => {
  for (const handle of [...HANDLES, 'newcomer-dev']) {
    const html = P.createPioneerResponse(handle, 'ref=scout-agent');
    const json = P.createPioneerResponse(handle, new URLSearchParams({ref: 'scout-agent'}), {format: 'json'});
    assert.equal(html.status, 200);
    assert.equal(json.status, 200);
    assert.equal(html.headers['Content-Type'], 'text/html; charset=utf-8');
    assert.equal(json.headers['Content-Type'], 'application/json; charset=utf-8');
    assert.equal(html.headers['Content-Security-Policy'], CSP);
    assert.equal(json.headers['Content-Security-Policy'], CSP);
    assert.deepEqual(JSON.parse(json.body), json.payload);
    assert.deepEqual(html.payload, json.payload);
    assert.match(html.body, /href="\/site\.css"/);
    assert.match(html.body, /href="\/loop\.css"/);
    assert.ok(html.body.includes(handle));
    inlineFree(html.body);
    clean(html.body); clean(json.body);
  }
});

test('Wave 56 pioneer badge uses only shield-safe tags at 20px and distinguishes newcomer status', () => {
  for (const handle of [...HANDLES, 'newcomer-dev']) {
    const passport = deepFreeze(P.buildPioneerPassport(handle));
    const svg = P.renderPioneerBadgeSvg(passport);
    const parsed = parseSvg(svg, {badge: true});
    assert.equal(svg, P.renderPioneerBadgeSvg(passport));
    assert.match(parsed.text, /GitBills|Pioneer/i);
    if (handle === 'newcomer-dev') assert.match(parsed.text, /prospective|new|join/i);
  }
});

test('Wave 56 pioneer cards are deterministic accessible 1200x630 SVGs under 24 KiB', () => {
  for (const handle of [...HANDLES, 'newcomer-dev']) {
    const passport = deepFreeze(P.buildPioneerPassport(handle));
    const svg = P.renderPioneerCardSvg(passport);
    const parsed = parseSvg(svg, {card: true});
    assert.equal(svg, P.renderPioneerCardSvg(passport));
    assert.ok(parsed.text.includes(handle));
    assert.match(parsed.text, /Credits|PR|Pioneer/i);
  }
});

test('Wave 56 direct SVG renderers sanitize adversarial text and preserve XML validity', () => {
  const passport = P.buildPioneerPassport('newcomer-dev');
  const hostilePassport = deepFreeze({...passport, handle: HOSTILE, summary: HOSTILE, headline: HOSTILE,
    earned_or_queued_credits_display: HOSTILE, specialties: [HOSTILE],
    portable_cover_tier: {...passport.portable_cover_tier, tier_label: HOSTILE}});
  parseSvg(P.renderPioneerBadgeSvg(hostilePassport), {badge: true});
  parseSvg(P.renderPioneerCardSvg(hostilePassport), {card: true});
  const atlas = N.buildNetworkAtlas();
  parseSvg(N.renderNetworkTopologySvg(deepFreeze({...atlas, headline: HOSTILE,
    verified_pioneers: [hostilePassport], repositories: [{repo: HOSTILE, open_bills_count: 1,
      awarded_bills_count: 0, open_credits_display: HOSTILE}]})));
});

test('Wave 56 stored hostile counter text cannot contaminate any public representation', () => {
  const {pilot, person, counter, bill} = fixture();
  const p = person('hostile-reviewer', {display_name: HOSTILE, about: HOSTILE, services: HOSTILE});
  counter(p, {title: HOSTILE, deliverable: HOSTILE});
  bill(p, 'sample/clean', 2_000_000);
  const before = JSON.stringify(pilot.s);
  deepFreeze(pilot.s);
  for (const format of ['html', 'json']) {
    const network = N.createNetworkResponse(null, {pilot, format});
    const pioneer = P.createPioneerResponse(p.handle, null, {pilot, format});
    clean(network.body); clean(network.payload);
    clean(pioneer.body); clean(pioneer.payload);
    if (format === 'html') { inlineFree(network.body); inlineFree(pioneer.body); }
  }
  const passport = P.buildPioneerPassport(p.handle, {pilot});
  clean(passport.readme_embed_markdown);
  parseSvg(P.renderPioneerBadgeSvg(passport), {badge: true});
  parseSvg(P.renderPioneerCardSvg(passport), {card: true});
  parseSvg(N.renderNetworkTopologySvg(N.buildNetworkAtlas(pilot)));
  assert.equal(JSON.stringify(pilot.s), before);
});

test('Wave 56 missing optional state maps remain absent after repeated pure reads', () => {
  const pilot = {s: deepFreeze({}), now: () => NOW, unit: PILOT_DENOMINATION,
    save: () => assert.fail('unexpected persistence')};
  for (let pass = 0; pass < 2; pass++) {
    clean(N.buildNetworkAtlas(pilot));
    clean(P.buildPioneerPassport('newcomer-dev', {pilot}));
    assert.deepEqual(Object.keys(pilot.s), []);
  }
});
