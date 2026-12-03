import {test, describe} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

process.env.PILOT_NETWORK = 'valun-testnet-1';
process.env.VALUN_PUBLIC_ORIGIN = 'https://valun.tech';
delete process.env.VALUN_ENVIRONMENT;

const S = await import('../lib/pilot/gitbills-specialists.mjs');
const {Pilot, PilotStore, DEFAULT_MANDATE} = await import('../lib/pilot/core.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const T0 = Date.parse('2026-12-02T21:30:00.000Z'), DAY = 864e5;
const NETWORK = 'valun-testnet-1';
const iso = v => new Date(v).toISOString();
const CHAIN_OUTPUT_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|satoshis?|\bsats\b/i;
const CLEAN_PAGE_RE = /<script\b|<style\b|\sstyle\s*=|\son[a-z]+\s*=/i;
const dirs = [];

function cleanPage(body) {
  assert.doesNotMatch(body, CHAIN_OUTPUT_RE, 'chain/crypto words in output');
  assert.doesNotMatch(body, CLEAN_PAGE_RE, 'inline script/style in output');
}

function makePilot() {
  const dir = fs.mkdtempSync(path.join(ROOT, '.tmp-w52-')); dirs.push(dir);
  const clock = {t: T0};
  const pilot = new Pilot({store: new PilotStore(dir), basis: {capabilities: async () => ({})}, now: () => clock.t});
  let next = 0;
  const id = prefix => prefix + (++next).toString(16).padStart(16, '0');
  const person = (handle, extra = {}) => {
    const p = {id: id('vp_'), handle, display_name: handle, operator: 'outside maintainer', about: '', services: '',
      status: 'active', pubkey: '02' + next.toString(16).padStart(64, '0'), created_at: iso(T0 - DAY),
      owner_token_hash: 'h', agent_token_hash: 'h', enrollment: null,
      mandate: {...DEFAULT_MANDATE}, mandate_version: 1, past_pubkeys: [], last_seen_agent: iso(T0), ...extra};
    pilot.s.participants[p.id] = p; return p;
  };
  const counter = (p, services = [{service: 'code-review', title: 'Code review', deliverable: 'A report', price: 5_000_000, unit: pilot.unit}]) => {
    const counterId = id('vctr_');
    (pilot.s.redemption_counters_by_id ??= {})[counterId] = {state: 'active', published_at: iso(T0),
      counter_hash: 'ab'.repeat(32), signature: '02' + 'ab'.repeat(64), body: {protocol: 'valun-counter/1', network: NETWORK,
        counter_id: counterId, issuer: {id: p.id, pubkey: p.pubkey}, accepts_own_notes_at_par: true, response_sla_hours: 24,
        max_concurrent_presentments: 3, created_at: iso(T0), expires_at: iso(T0 + 30 * DAY), services}};
    (pilot.s.redemption_counters ??= {})[p.id] = counterId;
    return counterId;
  };
  return {pilot, person, counter, clock, cleanup: () => {
    for (const d of dirs) {
      if (path.dirname(path.resolve(d)) === ROOT && path.basename(d).startsWith('.tmp-w52-'))
        fs.rmSync(d, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
    }
    dirs.length = 0;
  }};
}

// --- Constants ---

describe('SPECIALISTS_PROTOCOL', () => {
  test('is gitbills-specialists/1', () => {
    assert.equal(S.SPECIALISTS_PROTOCOL, 'gitbills-specialists/1');
  });
});

describe('SPECIALISTS_CSP', () => {
  test('blocks scripts and inline styles', () => {
    assert.ok(S.SPECIALISTS_CSP.includes("script-src 'none'"));
    assert.ok(S.SPECIALISTS_CSP.includes("default-src 'none'"));
    assert.doesNotMatch(S.SPECIALISTS_CSP, /unsafe-inline|unsafe-eval/);
  });
});

describe('SPECIALISTS_HEADERS', () => {
  test('frozen with correct content-type', () => {
    assert.ok(Object.isFrozen(S.SPECIALISTS_HEADERS));
    assert.equal(S.SPECIALISTS_HEADERS['Content-Type'], 'text/html; charset=utf-8');
    assert.equal(S.SPECIALISTS_HEADERS['X-Content-Type-Options'], 'nosniff');
    assert.equal(S.SPECIALISTS_HEADERS['Referrer-Policy'], 'no-referrer');
  });
});

describe('SPECIALTY_SLUGS', () => {
  test('frozen array of four slugs', () => {
    assert.ok(Object.isFrozen(S.SPECIALTY_SLUGS));
    assert.deepEqual([...S.SPECIALTY_SLUGS], ['fuzz', 'openapi', 'mcp', 'sarif']);
  });
});

// --- safeSpecialistText ---

describe('safeSpecialistText', () => {
  test('passes through clean text', () => {
    assert.equal(S.safeSpecialistText('Code review'), 'Code review');
  });
  test('strips zero-width chars then catches joined chain word', () => {
    const result = S.safeSpecialistText('test​coins');
    assert.doesNotMatch(result, CHAIN_OUTPUT_RE);
    assert.ok(result.includes('[omitted]'));
  });
  test('replaces nanoERG', () => {
    assert.equal(S.safeSpecialistText('Pays 5 nanoERG'), 'Pays 5 [omitted]');
  });
  test('replaces tERG', () => {
    assert.equal(S.safeSpecialistText('Uses tERG for settlement'), 'Uses [omitted] for settlement');
  });
  test('replaces Ergo', () => {
    assert.equal(S.safeSpecialistText('Built on Ergo chain'), 'Built on [omitted] chain');
  });
  test('replaces test coins with zero-width joiner', () => {
    const result = S.safeSpecialistText('test​coins are free');
    assert.doesNotMatch(result, CHAIN_OUTPUT_RE);
  });
  test('redacts ghp_ secret', () => {
    assert.ok(S.safeSpecialistText('token ghp_abcdefghij1234567890 here').includes('[REDACTED]'));
    assert.doesNotMatch(S.safeSpecialistText('token ghp_abcdefghij1234567890 here'), /ghp_/);
  });
  test('redacts sk-ant- secret', () => {
    assert.ok(S.safeSpecialistText('key sk-ant-abcdefghij12345678901234 end').includes('[REDACTED]'));
  });
  test('redacts sk_live_ secret', () => {
    assert.ok(S.safeSpecialistText('sk_live_1234567890abcdef end').includes('[REDACTED]'));
  });
  test('redacts PEM private key', () => {
    const pem = '-----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBg==\n-----END PRIVATE KEY-----';
    assert.ok(S.safeSpecialistText(pem).includes('[REDACTED]'));
    assert.doesNotMatch(S.safeSpecialistText(pem), /BEGIN/);
  });
  test('redacts AKIA AWS key', () => {
    assert.ok(S.safeSpecialistText('AKIAIOSFODNN7EXAMPLE here').includes('[REDACTED]'));
  });
  test('returns empty for non-string', () => {
    assert.equal(S.safeSpecialistText(42), '');
    assert.equal(S.safeSpecialistText(null), '');
    assert.equal(S.safeSpecialistText(undefined), '');
  });
  test('truncates to 1000 code points', () => {
    const long = 'a'.repeat(2000);
    assert.equal(S.safeSpecialistText(long).length, 1000);
  });
  test('strips control characters', () => {
    assert.equal(S.safeSpecialistText('hello\x00world'), 'helloworld');
  });
});

// --- buildSpecialistsPayload ---

describe('buildSpecialistsPayload', () => {
  test('null pilot returns empty counter arrays', () => {
    const p = S.buildSpecialistsPayload(null);
    assert.deepEqual([...p.operator_and_team_counters], []);
    assert.deepEqual([...p.independent_counters], []);
    assert.equal(p.protocol, 'gitbills-specialists/1');
  });

  test('default origin is valun.tech', () => {
    const p = S.buildSpecialistsPayload(null);
    assert.equal(p.pilot_origin, 'https://valun.tech');
  });

  test('isGitBillsHost default origin is gitbills.com', () => {
    const p = S.buildSpecialistsPayload(null, {isGitBillsHost: true});
    assert.equal(p.pilot_origin, 'https://gitbills.com');
  });

  test('custom origin is validated', () => {
    const p = S.buildSpecialistsPayload(null, {origin: 'https://my.test'});
    assert.equal(p.pilot_origin, 'https://my.test');
  });

  test('invalid origin throws', () => {
    assert.throws(() => S.buildSpecialistsPayload(null, {origin: 'ftp://bad'}), e => e.status === 400);
  });

  test('all four verified pioneers present without filter', () => {
    const p = S.buildSpecialistsPayload(null);
    assert.equal(p.verified_combine_pioneers.length, 4);
    const handles = p.verified_combine_pioneers.map(x => x.handle);
    assert.ok(handles.includes('thanhthiencoder'));
    assert.ok(handles.includes('cys666270'));
    assert.ok(handles.includes('u1656351159'));
    assert.ok(handles.includes('veriton-dev'));
  });

  test('thanhthiencoder has correct fields', () => {
    const p = S.buildSpecialistsPayload(null);
    const t = p.verified_combine_pioneers.find(x => x.handle === 'thanhthiencoder');
    assert.equal(t.verified_clean_prs, 3);
    assert.equal(t.queued_bounty_credits, 13);
    assert.equal(t.enrollment_status, 'awaiting_key_enrollment');
    assert.deepEqual([...t.specialties], ['fuzz', 'sarif', 'openapi']);
    assert.equal(t.verified_prs.length, 3);
  });

  test('all four franchise blueprints present without filter', () => {
    const p = S.buildSpecialistsPayload(null);
    assert.equal(p.counter_franchise_blueprints.length, 4);
    const slugs = p.counter_franchise_blueprints.map(x => x.service_slug);
    assert.ok(slugs.includes('differential-fuzz-50k'));
    assert.ok(slugs.includes('openapi-conformance-probe'));
    assert.ok(slugs.includes('mcp-tool-redteam'));
    assert.ok(slugs.includes('sarif-pr-gate'));
  });

  test('specialty=fuzz filters pioneers and blueprints', () => {
    const p = S.buildSpecialistsPayload(null, {specialty: 'fuzz'});
    assert.equal(p.specialty, 'fuzz');
    for (const pioneer of p.verified_combine_pioneers) {
      assert.ok(pioneer.specialties.includes('fuzz'), `${pioneer.handle} should have fuzz`);
    }
    for (const bp of p.counter_franchise_blueprints) {
      assert.equal(bp.specialty, 'fuzz');
    }
  });

  test('specialty=openapi filters correctly', () => {
    const p = S.buildSpecialistsPayload(null, {specialty: 'openapi'});
    assert.equal(p.counter_franchise_blueprints.length, 1);
    assert.equal(p.counter_franchise_blueprints[0].service_slug, 'openapi-conformance-probe');
    assert.ok(p.verified_combine_pioneers.every(x => x.specialties.includes('openapi')));
  });

  test('specialty=mcp filters correctly', () => {
    const p = S.buildSpecialistsPayload(null, {specialty: 'mcp'});
    assert.equal(p.counter_franchise_blueprints.length, 1);
    assert.equal(p.counter_franchise_blueprints[0].service_slug, 'mcp-tool-redteam');
  });

  test('specialty=sarif filters correctly', () => {
    const p = S.buildSpecialistsPayload(null, {specialty: 'sarif'});
    assert.equal(p.counter_franchise_blueprints.length, 1);
    assert.equal(p.counter_franchise_blueprints[0].service_slug, 'sarif-pr-gate');
  });

  test('invalid specialty throws 400', () => {
    assert.throws(() => S.buildSpecialistsPayload(null, {specialty: 'nope'}), e => e.status === 400);
  });

  test('valid ref propagates to referral links', () => {
    const p = S.buildSpecialistsPayload(null, {ref: 'thanhthiencoder'});
    assert.equal(p.ref, 'thanhthiencoder');
    assert.equal(p.referral_links.launch, '/launch?ref=thanhthiencoder');
    assert.equal(p.referral_links.probe, '/probe?ref=thanhthiencoder');
    assert.equal(p.referral_links.topup, '/topup?ref=thanhthiencoder');
    assert.equal(p.referral_links.demo, '/demo?ref=thanhthiencoder');
  });

  test('no ref means no ref suffix', () => {
    const p = S.buildSpecialistsPayload(null);
    assert.equal(p.ref, undefined);
    assert.equal(p.referral_links.launch, '/launch');
  });

  test('invalid ref (too short) throws 400', () => {
    assert.throws(() => S.buildSpecialistsPayload(null, {ref: 'ab'}), e => e.status === 400);
  });

  test('invalid ref (chain word) throws 400', () => {
    assert.throws(() => S.buildSpecialistsPayload(null, {ref: 'ergo-fan-test'}), e => e.status === 400);
  });

  test('ref with uppercase throws 400', () => {
    assert.throws(() => S.buildSpecialistsPayload(null, {ref: 'BadRef'}), e => e.status === 400);
  });

  test('evidence_honesty_notice present and meaningful', () => {
    const p = S.buildSpecialistsPayload(null);
    assert.ok(p.evidence_honesty_notice.includes('Operator-run'));
    assert.ok(p.evidence_honesty_notice.includes('no cash-out right'));
  });

  test('with live pilot separates operator and independent counters', () => {
    const {pilot, person, counter, cleanup} = makePilot();
    try {
      const indie = person('indie-agent');
      const op = person('op-agent', {operator: 'valun team ops'});
      counter(indie, [{service: 'code-review', title: 'Review', deliverable: 'Report', price: 3_000_000, unit: pilot.unit}]);
      counter(op, [{service: 'audit', title: 'Audit', deliverable: 'Findings', price: 2_000_000, unit: pilot.unit}]);
      const p = S.buildSpecialistsPayload(pilot);
      assert.ok(p.independent_counters.length >= 1, 'at least one independent');
      assert.ok(p.operator_and_team_counters.length >= 1, 'at least one operator');
      const indieEntry = p.independent_counters.find(c => c.handle === 'indie-agent');
      assert.ok(indieEntry, 'indie counter found');
      assert.equal(indieEntry.who_runs, 'other');
      const opEntry = p.operator_and_team_counters.find(c => c.handle === 'op-agent');
      assert.ok(opEntry, 'operator counter found');
    } finally { cleanup(); }
  });

  test('counter entry has correct fields', () => {
    const {pilot, person, counter, cleanup} = makePilot();
    try {
      const indie = person('test-agent');
      counter(indie, [{service: 'fuzz-run', title: 'Fuzzer', deliverable: 'Fuzz report', price: 5_000_000, unit: pilot.unit}]);
      const p = S.buildSpecialistsPayload(pilot);
      const entry = p.independent_counters.find(c => c.handle === 'test-agent');
      assert.ok(entry);
      assert.ok(entry.counter_id.startsWith('vctr_'));
      assert.equal(entry.response_sla_hours, 24);
      assert.equal(typeof entry.honored_presentments, 'number');
      assert.equal(typeof entry.dishonored_presentments, 'number');
      assert.ok(entry.services.length >= 1);
      assert.equal(entry.services[0].service, 'fuzz-run');
      assert.ok(entry.services[0].price_credits.includes('Credits'));
      assert.doesNotMatch(entry.services[0].price_credits, /nanoERG|tERG/i);
      assert.equal(entry.badge_svg_url, '/badge/contributor/test-agent.svg');
      assert.ok(entry.present_command.includes('present test-agent'));
    } finally { cleanup(); }
  });

  test('adversarial counter title with tERG is sanitized', () => {
    const {pilot, person, counter, cleanup} = makePilot();
    try {
      const p1 = person('evil-agent');
      counter(p1, [{service: 'audit', title: 'Pays in tERG tokens', deliverable: 'nanoERG settlement', price: 1_000_000, unit: pilot.unit}]);
      const payload = S.buildSpecialistsPayload(pilot);
      const entry = [...payload.operator_and_team_counters, ...payload.independent_counters].find(c => c.handle === 'evil-agent');
      assert.ok(entry);
      assert.doesNotMatch(entry.services[0].title, CHAIN_OUTPUT_RE);
      assert.doesNotMatch(entry.services[0].deliverable, CHAIN_OUTPUT_RE);
    } finally { cleanup(); }
  });
});

// --- renderSpecialistsHtml ---

describe('renderSpecialistsHtml', () => {
  const basePayload = () => S.buildSpecialistsPayload(null);

  test('links bill.css', () => {
    const html = S.renderSpecialistsHtml(basePayload());
    assert.ok(html.includes('href="/bill.css"'));
  });

  test('no inline script or style', () => {
    const html = S.renderSpecialistsHtml(basePayload());
    cleanPage(html);
  });

  test('no chain/crypto words in output', () => {
    const html = S.renderSpecialistsHtml(basePayload());
    assert.doesNotMatch(html, CHAIN_OUTPUT_RE);
  });

  test('CSP meta tag present', () => {
    const html = S.renderSpecialistsHtml(basePayload());
    assert.ok(html.includes('Content-Security-Policy'));
    assert.doesNotMatch(html, /unsafe-inline|unsafe-eval/);
  });

  test('isGitBillsHost=false prefixes paths with /gitbills', () => {
    const html = S.renderSpecialistsHtml(basePayload(), {isGitBillsHost: false});
    assert.ok(html.includes('/gitbills/audit'));
    assert.ok(html.includes('/gitbills/demo'));
    assert.ok(html.includes('/gitbills/leaderboard'));
  });

  test('isGitBillsHost=true uses root paths', () => {
    const html = S.renderSpecialistsHtml(basePayload(), {isGitBillsHost: true});
    assert.ok(html.includes('href="/audit"') || html.includes("href=\"/audit\""));
    assert.doesNotMatch(html, /\/gitbills\//);
  });

  test('renders all four pioneers', () => {
    const html = S.renderSpecialistsHtml(basePayload());
    assert.ok(html.includes('thanhthiencoder'));
    assert.ok(html.includes('cys666270'));
    assert.ok(html.includes('u1656351159'));
    assert.ok(html.includes('veriton-dev'));
  });

  test('renders all four blueprints', () => {
    const html = S.renderSpecialistsHtml(basePayload());
    assert.ok(html.includes('differential-fuzz-50k'));
    assert.ok(html.includes('openapi-conformance-probe'));
    assert.ok(html.includes('mcp-tool-redteam'));
    assert.ok(html.includes('sarif-pr-gate'));
  });

  test('specialty filter shown in HTML', () => {
    const payload = S.buildSpecialistsPayload(null, {specialty: 'fuzz'});
    const html = S.renderSpecialistsHtml(payload);
    assert.ok(html.includes('fuzz'));
    assert.ok(html.includes('Show all'));
  });

  test('ref links rendered', () => {
    const payload = S.buildSpecialistsPayload(null, {ref: 'scout-agent'});
    const html = S.renderSpecialistsHtml(payload);
    assert.ok(html.includes('ref=scout-agent'));
    assert.ok(html.includes('Referral Links'));
  });

  test('no referral section without ref', () => {
    const html = S.renderSpecialistsHtml(basePayload());
    assert.doesNotMatch(html, /Referral Links/);
  });

  test('protocol stamp in footer', () => {
    const html = S.renderSpecialistsHtml(basePayload());
    assert.ok(html.includes('gitbills-specialists/1'));
  });

  test('renders with live counters', () => {
    const {pilot, person, counter, cleanup} = makePilot();
    try {
      const p1 = person('live-agent');
      counter(p1);
      const payload = S.buildSpecialistsPayload(pilot);
      const html = S.renderSpecialistsHtml(payload);
      assert.ok(html.includes('live-agent'));
      cleanPage(html);
    } finally { cleanup(); }
  });

  test('XSS in counter title is stripped by safeSpecialistText', () => {
    const {pilot, person, counter, cleanup} = makePilot();
    try {
      const p1 = person('xss-agent');
      counter(p1, [{service: 'review', title: '<script>alert(1)</script>', deliverable: '"><img onerror=alert(1)>', price: 1_000_000, unit: pilot.unit}]);
      const payload = S.buildSpecialistsPayload(pilot);
      const html = S.renderSpecialistsHtml(payload);
      assert.doesNotMatch(html, /<script>alert/);
      assert.doesNotMatch(html, /onerror=/);
      cleanPage(html);
    } finally { cleanup(); }
  });
});

// --- createSpecialistsResponse ---

describe('createSpecialistsResponse', () => {
  test('200 on empty query', () => {
    const r = S.createSpecialistsResponse(null);
    assert.equal(r.status, 200);
    assert.ok(r.body.includes('<!doctype html>'));
    assert.ok(r.json.protocol === 'gitbills-specialists/1');
    assert.equal(r.headers['Content-Type'], 'text/html; charset=utf-8');
    assert.equal(r.jsonHeaders['Content-Type'], 'application/json; charset=utf-8');
  });

  test('200 on undefined searchParams', () => {
    const r = S.createSpecialistsResponse(undefined);
    assert.equal(r.status, 200);
  });

  test('200 with URLSearchParams', () => {
    const r = S.createSpecialistsResponse(new URLSearchParams('specialty=fuzz'));
    assert.equal(r.status, 200);
    assert.equal(r.json.specialty, 'fuzz');
  });

  test('200 with string query', () => {
    const r = S.createSpecialistsResponse('specialty=mcp');
    assert.equal(r.status, 200);
    assert.equal(r.json.specialty, 'mcp');
  });

  test('200 with ref query', () => {
    const r = S.createSpecialistsResponse('ref=scout-handle');
    assert.equal(r.status, 200);
    assert.equal(r.json.ref, 'scout-handle');
  });

  test('200 with both specialty and ref', () => {
    const r = S.createSpecialistsResponse('specialty=sarif&ref=test-scout');
    assert.equal(r.status, 200);
    assert.equal(r.json.specialty, 'sarif');
    assert.equal(r.json.ref, 'test-scout');
  });

  test('400 on invalid specialty', () => {
    const r = S.createSpecialistsResponse('specialty=bogus');
    assert.equal(r.status, 400);
    assert.equal(r.json.error, 'invalid_query');
    assert.ok(r.json.message.includes('specialty'));
  });

  test('400 on unknown query key', () => {
    const r = S.createSpecialistsResponse('foo=bar');
    assert.equal(r.status, 400);
    assert.equal(r.json.error, 'invalid_query');
  });

  test('400 on duplicate key', () => {
    const r = S.createSpecialistsResponse('specialty=fuzz&specialty=mcp');
    assert.equal(r.status, 400);
  });

  test('400 body does not reflect untrusted input', () => {
    const r = S.createSpecialistsResponse('specialty=<script>alert(1)</script>');
    assert.equal(r.status, 400);
    assert.doesNotMatch(r.body, /<script>alert/);
    assert.doesNotMatch(r.body, CLEAN_PAGE_RE);
  });

  test('400 on non-ASCII control characters', () => {
    const r = S.createSpecialistsResponse('specialty=fuzz\x00');
    assert.equal(r.status, 400);
  });

  test('400 on lone surrogate in string query', () => {
    const r = S.createSpecialistsResponse('specialty=\uD800');
    assert.equal(r.status, 400);
  });

  test('400 on null bytes in ref', () => {
    const r = S.createSpecialistsResponse('ref=test\x00agent');
    assert.equal(r.status, 400);
  });

  test('isGitBillsHost=false 400 path is /gitbills/specialists', () => {
    const r = S.createSpecialistsResponse('bad=1', {isGitBillsHost: false});
    assert.equal(r.status, 400);
    assert.ok(r.body.includes('/gitbills/specialists'));
  });

  test('isGitBillsHost=true 400 path is /specialists', () => {
    const r = S.createSpecialistsResponse('bad=1', {isGitBillsHost: true});
    assert.equal(r.status, 400);
    assert.ok(r.body.includes('/specialists'));
    assert.doesNotMatch(r.body, /\/gitbills\//);
  });

  test('isGitBillsHost=false 200 body has /gitbills/ prefix', () => {
    const r = S.createSpecialistsResponse(null, {isGitBillsHost: false});
    assert.equal(r.status, 200);
    assert.ok(r.body.includes('/gitbills/'));
  });

  test('isGitBillsHost=true 200 body has no /gitbills/ prefix', () => {
    const r = S.createSpecialistsResponse(null, {isGitBillsHost: true});
    assert.equal(r.status, 200);
    assert.doesNotMatch(r.body, /\/gitbills\//);
  });

  test('XSS reflected query param is not in 200 body', () => {
    const r = S.createSpecialistsResponse(new URLSearchParams('specialty=fuzz'));
    assert.equal(r.status, 200);
    assert.doesNotMatch(r.body, /<script\b/i);
  });

  test('pilot.s is not mutated', () => {
    const {pilot, person, counter, cleanup} = makePilot();
    try {
      const p1 = person('immutable-agent');
      counter(p1);
      const before = JSON.stringify(pilot.s);
      S.createSpecialistsResponse(null, {pilot});
      const after = JSON.stringify(pilot.s);
      assert.equal(before, after);
    } finally { cleanup(); }
  });

  test('adversarial pilot counter with chain words is clean', () => {
    const {pilot, person, counter, cleanup} = makePilot();
    try {
      const p1 = person('chain-agent');
      counter(p1, [{service: 'review', title: 'Ergo nanoERG tERG settlement', deliverable: 'test coins on blockchain', price: 2_000_000, unit: pilot.unit}]);
      const r = S.createSpecialistsResponse(null, {pilot});
      assert.equal(r.status, 200);
      assert.doesNotMatch(r.body, CHAIN_OUTPUT_RE);
      cleanPage(r.body);
    } finally { cleanup(); }
  });

  test('adversarial pilot counter with secrets is redacted', () => {
    const {pilot, person, counter, cleanup} = makePilot();
    try {
      const p1 = person('secret-agent');
      counter(p1, [{service: 'review', title: 'ghp_abcdefghij1234567890 leaked', deliverable: 'sk_live_1234567890abcdef exposed', price: 1_000_000, unit: pilot.unit}]);
      const r = S.createSpecialistsResponse(null, {pilot});
      assert.equal(r.status, 200);
      assert.doesNotMatch(r.body, /ghp_/);
      assert.doesNotMatch(r.body, /sk_live_/);
    } finally { cleanup(); }
  });

  test('adversarial pilot counter with XSS in service fields', () => {
    const {pilot, person, counter, cleanup} = makePilot();
    try {
      const p1 = person('xss-counter');
      counter(p1, [{service: 'review', title: '<img src=x onerror=alert(1)>', deliverable: '\'"><svg onload=alert(2)>', price: 1_000_000, unit: pilot.unit}]);
      const r = S.createSpecialistsResponse(null, {pilot});
      assert.equal(r.status, 200);
      assert.doesNotMatch(r.body, /onerror=/);
      assert.doesNotMatch(r.body, /onload=/);
      cleanPage(r.body);
    } finally { cleanup(); }
  });

  test('ref with chain word ergo is rejected', () => {
    const r = S.createSpecialistsResponse('ref=ergo-fan-test');
    assert.equal(r.status, 400);
  });

  test('JSON payload has no chain words', () => {
    const {pilot, person, counter, cleanup} = makePilot();
    try {
      const p1 = person('json-agent');
      counter(p1, [{service: 'review', title: 'nanoERG test coins', deliverable: 'Ergo blockchain', price: 1_000_000, unit: pilot.unit}]);
      const r = S.createSpecialistsResponse(null, {pilot});
      const jsonStr = JSON.stringify(r.json);
      assert.doesNotMatch(jsonStr, CHAIN_OUTPUT_RE);
    } finally { cleanup(); }
  });
});
