// Wave 73: the Acceptance House Observatory (GET /houses) and the underwriter badges (GET /badge/underwriter/<handle>.svg).
import {test, after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';

// The live testnet's network, as valun.tech runs it (the badge label and the live banner say so).
process.env.PILOT_NETWORK = 'valun-testnet-1';
delete process.env.VALUN_ENVIRONMENT;
delete process.env.VALUN_PUBLIC_ORIGIN;

const {Pilot, PilotStore, NETWORK, sha256} = await import('../lib/pilot/core.mjs');
const {createPilotRoutes, PUBLIC_CACHE_MS} = await import('../lib/pilot/http.mjs');
const {createHandler} = await import('../lib/http.mjs');
const {generateKeypair, schnorrSign} = await import('../lib/pilot/gitbills-claim.mjs');
const {PUBLIC_ORIGIN} = await import('../lib/pilot/units.mjs');
const {BADGE_HEADERS, BADGE_TYPE} = await import('../lib/pilot/badges.mjs');
const {PRODUCT_NAV} = await import('../lib/pilot/product-nav.mjs');
const {PR_OUTCOME_PROTOCOL, SCORECARD_PROTOCOL, endorseStatement, prOutcomeStatement} = await import('../lib/pilot/endorse.mjs');
const H = await import('../lib/pilot/houses.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, {recursive: true, force: true, maxRetries: 5, retryDelay: 100}); });

const REQUIRED_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const SIM = 'SIMULATED MODEL · SEED 2026120469 · NOT LIVE TESTNET ACTIVITY';
const LIVE = 'LIVE TESTNET · valun-testnet-1 · $0 REAL-MONEY VALUE';
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const nav = h => /<nav\b[^>]*>([\s\S]*?)<\/nav>/.exec(h)?.[1] ?? '';
const links = h => [...nav(h).matchAll(/<a\b[^>]*href="([^"]+)"[^>]*>([^<]+)<\/a>/g)].map(m => [m[1], m[2]]);
const current = h => [...nav(h).matchAll(/<a href="([^"]+)" aria-current="page">/g)].map(m => m[1]);
const between = (h, from, to) => { const a = h.indexOf(from), b = h.indexOf(to, a + 1); assert.ok(a >= 0 && b > a, `${from} .. ${to}`); return h.slice(a, b); };
const errorIs = (status, code) => e => e?.name === 'PilotError' && e.status === status && e.code === code;
const esc = s => s.replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));

function assertNoInlineCode(html) {
  const tags = (html.match(/<[^>]*>/g) ?? []).map(t => t.replace(/="[^"]*"/g, '=""')).join('\n');
  assert.doesNotMatch(tags, /<style\b|\sstyle\s*=|\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /(?:href|src|action)\s*=\s*["']\s*(?:javascript|data):/i);
  const scripts = [...html.matchAll(/<script\b[^>]*>[\s\S]*?<\/script>/gi)].map(m => m[0]);
  assert.deepEqual(scripts, ['<script src="/houses.js" defer></script>']);
  assert.equal((html.match(/<script\b/gi) ?? []).length, 1);
}
function assertSafeSvg(svg) {
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" width="\d+(?:\.\d+)?" height="20" /);
  for (const [, el] of svg.matchAll(/<([a-zA-Z][\w:-]*)/g)) assert.ok(['svg', 'rect', 'text'].includes(el), `element <${el}>`);
  assert.doesNotMatch(svg, /<script|<style|foreignObject|<image|<a\b|href|\sstyle=|\son[a-z]+\s*=/i);
}
const fillOf = svg => [...svg.matchAll(/<rect x="\d+(?:\.\d+)?" width="\d+(?:\.\d+)?" height="20" fill="(#[0-9a-f]{6})"\/>/g)].map(m => m[1])[0];
const rightText = svg => [...svg.matchAll(/<text [^>]*>([^<]*)<\/text>/g)].map(m => m[1])[1];

// A scorecard row as buildUnderwriterScorecard writes one.
const row = (handle, over = {}) => ({
  underwriter_handle: handle, evidence_group: 'independent', vouch_count: 30, active_vouch_count: 1, distinct_endorsees: 3, distinct_repos: 4,
  active_vouch_micro_credits: 100_000, active_vouch_display: '0.1 Credits', active_guarantee_count: 0, active_guarantee_cap_micro_credits: 0,
  active_guarantee_cap_display: '0 Credits',
  outcomes: {merged: 25, closed_unmerged: 5, verified_slop_defaults: 0, post_merge_reverted: 0, fault_count: 0, judged: 25,
    unverified_slop_reports: 0, pending: 0, resolved: 30},
  merge_rate_pct: 100, verified_default_rate_pct: 0, realized_default_bps: 0, circuit_breaker_status: 'active',
  vouch_capacity_multiplier_bps: 10_000, vouch_capacity_multiplier: 1, suspended_at: null,
  par_pricing: {qualified_transfer_count: 0, unqualified_transfer_count: 0, face_weighted_pct_of_face: null, face_weighted_pct_display: null,
    last_pct_display: null, par_status: 'unpriced'},
  advisory_underwriting_tier: 'high_standing', advisory_only: true, ...over,
});
const scorecardOf = ({independent = [], operator_and_team = [], unknown = []} = {}) => ({
  independent: {underwriter_count: independent.length, underwriters: independent},
  operator_and_team: {underwriter_count: operator_and_team.length, underwriters: operator_and_team},
  unknown: {underwriter_count: unknown.length, underwriters: unknown},
});

test('Wave 73 badges: unrated, active, veteran, caution 0.5x and suspended rows; par suffix; strict SVG', () => {
  assert.equal(BADGE_HEADERS['Content-Security-Policy'], "default-src 'none'; style-src 'none'; sandbox");
  assert.equal(BADGE_TYPE, 'image/svg+xml; charset=utf-8');
  assert.equal(H.UNDERWRITER_BADGE_LABEL, 'Acceptance House (testnet)');
  const sc = scorecardOf({
    independent: [
      row('steady-house', {merge_rate_pct: 81.25, outcomes: {...row('x').outcomes, merged: 13, fault_count: 3, judged: 16}, realized_default_bps: 1875}),
      row('priced-house', {merge_rate_pct: 90, par_pricing: {qualified_transfer_count: 2, face_weighted_pct_display: '98.5%', par_status: 'discounted'}}),
      row('tiny-par-house', {merge_rate_pct: 75, par_pricing: {qualified_transfer_count: 1, face_weighted_pct_display: '<0.01%', par_status: 'discounted'}}),
      row('fresh-house', {merge_rate_pct: null, verified_default_rate_pct: null, outcomes: {...row('x').outcomes, merged: 0, closed_unmerged: 2, judged: 0, resolved: 2}}),
    ],
    operator_and_team: [row('vet-house', {circuit_breaker_status: 'veteran', vouch_capacity_multiplier: 1.5,
      par_pricing: {qualified_transfer_count: 3, face_weighted_pct_display: '100%', par_status: 'at_par'}})],
    unknown: [
      row('careful-house', {circuit_breaker_status: 'caution_throttled', merge_rate_pct: 60, vouch_capacity_multiplier: 0.5, realized_default_bps: 4000}),
      row('stamp-house', {circuit_breaker_status: 'suspended_circuit_breaker', merge_rate_pct: 76, verified_default_rate_pct: 24, realized_default_bps: 2400, vouch_capacity_multiplier: 0}),
    ],
  });
  const cases = [
    ['ghost-house', '@ghost-house · unrated · 0 judged', '#6b7280'],
    ['fresh-house', '@fresh-house · unrated · 0 judged', '#6b7280'],
    ['steady-house', '@steady-house · 81.25% merge', '#2f8f5b'],
    ['priced-house', '@priced-house · 90% merge · 98.5%', '#2f8f5b'],
    ['tiny-par-house', '@tiny-par-house · 75% merge · &lt;0.01%', '#2f8f5b'],
    ['vet-house', '@vet-house · VETERAN · 100% merge · 100%', '#2f8f5b'],
    ['careful-house', '@careful-house · CAUTION · 60% merge · 0.5x', '#b7791f'],
    ['stamp-house', '@stamp-house · SUSPENDED · 24% fault', '#dc2626'],
  ];
  for (const [handle, text, color] of cases) {
    const r = H.renderUnderwriterBadgeSvg(sc, handle);
    assert.equal(r.status, 200, handle);
    assertSafeSvg(r.svg);
    assert.equal(rightText(r.svg), text, handle);
    assert.equal(fillOf(r.svg), color, handle);
    assert.ok(r.svg.includes('>Acceptance House (testnet)</text>'), handle);
  }
  // A null or partial scorecard reads as no record: unrated.
  assert.equal(rightText(H.renderUnderwriterBadgeSvg(null, 'ghost-house').svg), '@ghost-house · unrated · 0 judged');
  assert.equal(rightText(H.renderUnderwriterBadgeSvg({independent: {}}, 'ghost-house').svg), '@ghost-house · unrated · 0 judged');
  // gitbills.com's copy: its own brand, no chain words.
  const g = H.renderUnderwriterBadgeSvg(sc, 'stamp-house', {isGitBillsHost: true});
  assert.ok(g.svg.includes('>GitBills Underwriter</text>'));
  assert.doesNotMatch(g.svg, FORBIDDEN_RE);
  assert.equal(H.underwriterBadgePath('steady-house'), '/badge/underwriter/steady-house.svg');
  assert.equal(H.underwriterEmbedMarkdown('steady-house', {origin: 'https://valun.tech'}),
    '[![Acceptance House (testnet)](https://valun.tech/badge/underwriter/steady-house.svg)](https://valun.tech/houses?handle=steady-house)');
  assert.equal(H.underwriterEmbedMarkdown('steady-house', {origin: 'https://gitbills.com', isGitBillsHost: true}),
    '[![GitBills Underwriter](https://gitbills.com/badge/underwriter/steady-house.svg)](https://gitbills.com/houses?handle=steady-house)');
  assert.throws(() => H.underwriterEmbedMarkdown('<x>'), errorIs(400, 'invalid_query'));
  assert.throws(() => H.underwriterEmbedMarkdown('steady-house', {origin: 'javascript:alert(1)'}), errorIs(400, 'invalid_query'));
});

test('Wave 73 badges: invalid, hostile and traversal handles answer a 400 badge that echoes nothing', () => {
  const rlo = String.fromCharCode(0x202e), zw = String.fromCharCode(0x200b);
  for (const bad of ['', 'ab', 'Upper-House', '9house', '-house', 'has space', 'a'.repeat(25), '<script>alert(1)</script>', '../../etc/passwd',
    '..%2F..%2Fetc', `${rlo}evil-house`, `evil${zw}house`, 'house.svg', null, undefined, 42, {}, ['steady-house']]) {
    const r = H.renderUnderwriterBadgeSvg(scorecardOf({independent: [row('steady-house')]}), bad);
    assert.equal(r.status, 400, String(bad));
    assertSafeSvg(r.svg);
    assert.equal(rightText(r.svg), 'invalid handle', String(bad));
    assert.equal(fillOf(r.svg), '#6b7280');
    assert.doesNotMatch(r.svg, /alert|passwd|etc|evil|Upper/);
  }
});

test('Wave 73 /houses HTML: strict CSP, no inline code, one product nav, OG cards, live and simulated sections kept apart', () => {
  const r = H.createHousesResponse(null, '', {});
  assert.equal(r.status, 200);
  assert.equal(H.HOUSES_CSP, REQUIRED_CSP);
  assert.deepEqual(r.headers, H.HOUSES_HEADERS);
  assert.equal(r.headers['Content-Security-Policy'], REQUIRED_CSP);
  assert.equal(r.headers['X-Content-Type-Options'], 'nosniff');
  assert.equal(r.headers['Referrer-Policy'], 'no-referrer');
  assert.equal(r.headers['Cache-Control'], 'no-store');
  assert.equal(H.HOUSES_PROTOCOL, 'valun-acceptance-houses/1');
  assertNoInlineCode(r.body);
  // The product nav: Houses right after Circulate, current on /houses.
  const at = PRODUCT_NAV.findIndex(([href]) => href === '/circulate');
  assert.deepEqual(PRODUCT_NAV[at + 1], ['/houses', 'Houses']);
  assert.deepEqual(links(r.body), PRODUCT_NAV.map(([h, l]) => [h, l]));
  assert.deepEqual(current(r.body), ['/houses']);
  assert.doesNotMatch(PRODUCT_NAV.map(([, l]) => l).join(' '), FORBIDDEN_RE);
  assert.deepEqual([...r.body.matchAll(/<link rel="stylesheet" href="([^"]+)">/g)].map(m => m[1]), ['/site.css', '/bill.css', '/houses.css']);
  assert.match(r.body, /<link rel="canonical" href="https:\/\/valun\.tech\/houses">/);
  assert.match(r.body, /<meta property="og:image" content="https:\/\/valun\.tech\/og\.png">/);
  assert.match(r.body, /<meta name="twitter:card" content="summary_large_image">/);
  assert.match(r.body, /<meta name="twitter:image" content="https:\/\/valun\.tech\/og\.png">/);
  assert.match(r.body, /<a class="brand" href="\/">Valun<\/a>/);
  for (const s of ['Acceptance House Observatory', 'Underwriter Inspector', '<form class="pr-form" method="get" action="/houses">', 'name="handle"',
    'Independent Acceptance Houses', 'Operator &amp; Team Lab Houses', 'Unclassified Houses', 'class="houses-kpis"', 'First light (E-CIRC-1)',
    'Wave 69 Adversarial Circuit-Breaker Visualizer', 'Wave 69 deterministic 2,000-PR simulation (SEED 2026120469)', SIM, LIVE,
    'Operate an Acceptance House in 3 Commands', 'data-copy-target="house-cmd-vouch"', 'data-copy-target="house-cmd-outcome"',
    'data-copy-target="house-cmd-scorecard"', 'npx --yes @fitzdoud/valun@0.9.27 endorse --from your-house --to contributor-handle --purpose vouch_pr',
    'endorse outcome --from maintainer-handle', 'endorse scorecard --handle your-house --server https://valun.tech',
    '1000/1000 (100.0%)', '767/1000 (76.7%)', '0/1000 (0.0%)', '27/1000 (2.7%)', '471/471 (100.0%)', '0/471 (0.0%)', '456/471 (96.82%)', '7.6000 Cr',
    'Cash Bond 0.20 Cr', 'Layer 1 Static', 'Competitive Acceptance Houses', '6,400 bps', '783 bps', '633 bps', '344 bps equilibrium fee',
    '307 bps equilibrium fee', 'net -3.0320 Cr', 'net +2.5434 Cr', 'net +0.2646 Cr', '22% (2,200 bps) breaker']) {
    assert.ok(r.body.includes(s), s);
  }
  for (const e of [1, 5, 15, 40]) {
    assert.match(r.body, new RegExp(`<button type="button" class="epoch-btn" data-epoch="${e}" aria-pressed="${e === 40}">Epoch ${e}</button>`));
  }
  assert.match(r.body, /<div class="epoch-picker" id="sim-epochs" role="group" aria-label="Simulation epoch" hidden>/);
  // Copy buttons wait for the script: none is shown that cannot work.
  for (const b of r.body.match(/<button type="button" class="btn copy-btn"[^>]*>/g)) assert.match(b, / hidden>$/);
  // The live sections hold no simulated house, and the simulated section links into no live record.
  const liveHtml = between(r.body, 'id="live"', 'id="simulation"');
  assert.doesNotMatch(liveHtml, /rubber-stamp-house|prudent-house|guild-specialty-house|SEED 2026120469/);
  const simHtml = between(r.body, 'id="simulation"', 'id="operate"');
  assert.ok(simHtml.includes(SIM));
  assert.doesNotMatch(simHtml, /href="\/houses\?handle=|\/badge\/underwriter\//);
  assert.ok(r.body.indexOf('id="live"') < r.body.indexOf('id="inspector"'));
  assert.ok(r.body.indexOf('id="inspector"') < r.body.indexOf('id="houses"'));
  assert.ok(r.body.indexOf('id="houses"') < r.body.indexOf('id="simulation"'));
  assert.ok(r.body.indexOf('id="simulation"') < r.body.indexOf('id="operate"'));
  // With no record attached every table says so.
  assert.equal((r.body.match(/No houses in this group on the live record yet\./g) ?? []).length, 3);
});

test('Wave 73 /houses on gitbills.com: GitBills brand and gitbills-og.png, never valun.tech/og.png', () => {
  const r = H.createHousesResponse(null, 'handle=steady-house', {origin: 'https://gitbills.com', isGitBillsHost: true});
  assert.equal(r.status, 200);
  assertNoInlineCode(r.body);
  assert.match(r.body, /<a class="brand" href="\/">GitBills<\/a>/);
  assert.match(r.body, /<meta property="og:image" content="https:\/\/gitbills\.com\/gitbills-og\.png">/);
  assert.match(r.body, /<meta name="twitter:image" content="https:\/\/gitbills\.com\/gitbills-og\.png">/);
  assert.doesNotMatch(r.body, /og:image" content="[^"]*\/og\.png"|valun\.tech\/og\.png/);
  assert.match(r.body, /<link rel="canonical" href="https:\/\/gitbills\.com\/houses\?handle=steady-house">/);
  assert.ok(r.body.includes(esc('[![GitBills Underwriter](https://gitbills.com/badge/underwriter/steady-house.svg)](https://gitbills.com/houses?handle=steady-house)')));
  assert.ok(r.body.includes('--post https://gitbills.com'));
  assert.deepEqual(current(r.body), ['/houses']);
});

test('Wave 73 /houses?format=json: sanitized JSON, simulation tagged simulated and never live, tracker untouched', () => {
  for (const r of [H.createHousesResponse(null, 'format=json', {}), H.createHousesResponse(null, null, {format: 'json'}),
    H.createHousesResponse(null, new URLSearchParams('format=json'), {format: 'html'})]) {
    assert.equal(r.status, 200);
    assert.deepEqual(r.headers, H.HOUSES_JSON_HEADERS);
    assert.equal(r.headers['Content-Type'], 'application/json; charset=utf-8');
    assert.equal(r.headers['Content-Security-Policy'], REQUIRED_CSP);
    assert.doesNotMatch(r.body, /[<>&]/);
    const j = JSON.parse(r.body);
    assert.deepEqual(j, JSON.parse(JSON.stringify(r.payload)));
    for (const k of ['protocol', 'canonical_url', 'scorecard_url', 'selected_handle', 'selected_underwriter', 'badge_path', 'badge_markdown', 'scorecard', 'simulation', 'tracker_mutated']) {
      assert.ok(Object.hasOwn(j, k), k);
    }
    assert.equal(j.protocol, 'valun-acceptance-houses/1');
    assert.equal(j.canonical_url, 'https://valun.tech/houses');
    assert.equal(j.scorecard_url, 'https://valun.tech/pilot/v1/endorse/scorecard');
    assert.equal(j.selected_handle, null);
    assert.equal(j.selected_underwriter, null);
    assert.equal(j.badge_path, null);
    assert.equal(j.badge_markdown, null);
    assert.equal(j.scorecard.protocol, SCORECARD_PROTOCOL);
    assert.equal(j.tracker_mutated, false);
    assert.equal(j.simulation.simulated, true);
    assert.equal(j.simulation.seed, 2026120469);
    assert.equal(j.simulation.counts_toward_live_testnet, false);
    assert.equal(j.simulation.counts_toward_first_light, false);
    assert.equal(j.simulation.label, SIM);
    assert.deepEqual(j.live_evidence, {network: 'valun-testnet-1', testnet: true, simulated: false, label: LIVE, real_money_value_usd: 0,
      first_light_count: 0, houses_by_status: {veteran: 0, active: 0, caution_throttled: 0, suspended_circuit_breaker: 0, unrated: 0},
      evidence_groups: {independent: 0, operator_and_team: 0, unknown: 0}, judged_outcomes: 0, neutral_closes: 0, reads_as: j.live_evidence.reads_as});
    assert.match(j.live_evidence.reads_as, /never count toward first light/);
    assert.deepEqual(j.operate_commands.map(c => c.step), [1, 2, 3]);
  }
  assert.equal(H.createHousesResponse(null, 'format=json', {}).payload.simulation, H.WAVE69_SIMULATION_SNAPSHOT);
  const sel = H.createHousesResponse(null, 'handle=steady-house&format=json', {}).payload;
  assert.equal(sel.selected_handle, 'steady-house');
  assert.equal(sel.selected_status, 'unrated');
  assert.equal(sel.selected_breaker.state, 'unrated');
  assert.deepEqual(sel.selected_recent_outcomes, []);
  assert.equal(sel.badge_path, '/badge/underwriter/steady-house.svg');
  assert.equal(sel.badge_markdown, '[![Acceptance House (testnet)](https://valun.tech/badge/underwriter/steady-house.svg)](https://valun.tech/houses?handle=steady-house)');
  assert.equal(sel.canonical_url, 'https://valun.tech/houses?handle=steady-house');
  assert.equal(sel.scorecard_url, 'https://valun.tech/pilot/v1/endorse/scorecard?handle=steady-house');
  assert.match(sel.operate_commands[0].command, /--from steady-house /);
});

test('Wave 73 /houses query: only handle and format, once each; unsafe origins and hostile client pins refused or never echoed', () => {
  for (const q of ['bogus=1', 'handle=a&handle=b', 'handle=steady-house&handle=steady-house', 'format=svg', 'format=JSON', 'format=json&format=json',
    'handle=Upper-House', 'handle=%3Cscript%3E', 'handle=..%2F..%2Fetc', 'handle=ab', `handle=${'a'.repeat(25)}`, 'chain=vend_0123456789abcdef',
    `handle=${'x'.repeat(600)}`, {handle: 'steady-house', extra: '1'}, {handle: 42}, [], Object.create({handle: 'steady-house'}), 7,
    new URLSearchParams('handle=steady-house&q=1')]) {
    assert.throws(() => H.createHousesResponse(null, q, {}), errorIs(400, 'invalid_query'), JSON.stringify(String(q)));
  }
  assert.throws(() => H.createHousesResponse(null, '', {format: 'svg'}), errorIs(400, 'invalid_query'));
  for (const origin of ['javascript:alert(1)', 'https://user:pass@example.com', 'https://example.com/path', 'https://example.com/?x=1',
    'https://example.com/#a', 'http://example.com', 'https://example.com\\@evil.example', 'https://exa mple.com', 'https://example.com/%2f']) {
    assert.throws(() => H.createHousesResponse(null, '', {origin}), errorIs(400, 'invalid_query'), origin);
  }
  // Empty values are no values; a local origin is fine.
  assert.equal(H.createHousesResponse(null, 'handle=&format=', {}).payload.selected_handle, null);
  assert.equal(H.createHousesResponse(null, {handle: 'steady-house'}, {origin: 'http://localhost:4320'}).payload.canonical_url, 'http://localhost:4320/houses?handle=steady-house');
  // The client pin: the release given, never older than 0.9.27, and nothing else is ever written into a command.
  assert.equal(H.housesClientVersion('valun==0.9.27'), '0.9.27');
  assert.equal(H.housesClientVersion('valun==0.10.2'), '0.10.2');
  assert.equal(H.housesClientVersion('valun==1.0.0'), '1.0.0');
  assert.equal(H.housesClientVersion('valun==0.8.27'), '0.9.27');
  for (const client of ['$(touch hostile) <script>alert(1)</script>', 'valun==0.9.27; rm -rf /', 'valun==0.9.27\nx', null, 15]) {
    const r = H.createHousesResponse(null, '', {client});
    assert.equal(r.status, 200);
    assert.ok(!r.body.includes('touch hostile') && !r.body.includes('rm -rf'));
    assert.ok(r.body.includes('npx --yes @fitzdoud/valun@0.9.27 endorse'));
    assertNoInlineCode(r.body);
  }
});

test('Wave 73 Wave 69 snapshot: frozen, exact, internally consistent and labelled simulated everywhere', () => {
  const S = H.WAVE69_SIMULATION_SNAPSHOT;
  const frozenAll = o => Object.isFrozen(o) && Object.values(o).every(v => v === null || typeof v !== 'object' || frozenAll(v));
  assert.ok(frozenAll(S));
  assert.throws(() => { 'use strict'; S.regimes[0].slop_leaked = 0; }, TypeError);
  assert.equal(S.simulated, true);
  assert.equal(S.seed, 2026120469);
  assert.equal(S.counts_toward_live_testnet, false);
  assert.equal(S.label, SIM);
  assert.equal(S.name, 'Wave 69 deterministic 2,000-PR simulation (SEED 2026120469)');
  assert.deepEqual([S.total_prs, S.epochs, S.slop_prs, S.zero_capital_legit_prs], [2000, 40, 1000, 471]);
  assert.deepEqual(S.circuit_breaker, {max_fault_bps: 2200, threshold_pct: 22, min_resolved_vouches: 25});
  assert.deepEqual(S.regimes.map(r => [r.label, r.slop_leaked, r.slop_total, r.slop_leaked_pct, r.zero_capital_legit_merged, r.zero_capital_legit_total,
    r.zero_capital_legit_merged_pct, r.forfeited_surety_to_bounties_cr]), [
    ['Unfiltered', 1000, 1000, '100.0%', 471, 471, '100.0%', null],
    ['Layer 1 Static', 767, 1000, '76.7%', 471, 471, '100.0%', null],
    ['Cash Bond 0.20 Cr', 0, 1000, '0.0%', 0, 471, '0.0%', null],
    ['Competitive Acceptance Houses', 27, 1000, '2.7%', 456, 471, '96.82%', '7.6000'],
  ]);
  for (const r of S.regimes) {
    assert.equal(r.slop_leaked_pct, `${(r.slop_leaked * 100 / r.slop_total).toFixed(1)}%`, r.label);
    const z = r.zero_capital_legit_merged * 100 / r.zero_capital_legit_total;
    assert.ok([`${z.toFixed(1)}%`, `${z.toFixed(2)}%`].includes(r.zero_capital_legit_merged_pct), r.label);
  }
  assert.deepEqual(S.houses.map(h => [h.handle, h.vouches, h.merged, h.neutral, h.fault, h.fault_bps, h.net_cr, h.equilibrium_fee_bps, h.final_status, h.tripped_at_epoch]), [
    ['rubber-stamp-house', 25, 7, 2, 16, 6400, '-3.0320', null, 'suspended_circuit_breaker', 1],
    ['prudent-house', 166, 135, 18, 13, 783, '+2.5434', 344, 'active', null],
    ['guild-specialty-house', 142, 104, 29, 9, 633, '+0.2646', 307, 'active', null],
  ]);
  assert.deepEqual(S.houses[0].halted_epochs, {from: 2, to: 40});
  for (const h of S.houses) {
    assert.equal(h.merged + h.neutral + h.fault, h.vouches, h.handle);
    // The model's fault bps: faults over all resolved vouches, floored (as fault_bps_basis says).
    assert.equal(h.fault_bps, Math.floor(h.fault * 10_000 / h.vouches), h.handle);
    assert.equal(h.fault_bps > S.circuit_breaker.max_fault_bps, h.final_status === 'suspended_circuit_breaker', h.handle);
  }
  assert.match(S.fault_bps_basis, /over all resolved vouches/);
  assert.deepEqual(S.milestone_epochs, [1, 5, 15, 40]);
  assert.deepEqual(S.milestones.map(m => m.epoch), [1, 5, 15, 40]);
  for (const m of S.milestones) {
    assert.match(m.caption, new RegExp(`^Epoch ${m.epoch} of 40`));
    assert.deepEqual(m.houses.map(h => [h.handle, h.status]), [['rubber-stamp-house', 'suspended_circuit_breaker'], ['prudent-house', 'active'], ['guild-specialty-house', 'active']]);
    // The tripped house's figures never change after the trip; the active houses' are published for Epoch 40 only.
    assert.deepEqual([m.houses[0].vouches, m.houses[0].fault_bps], [25, 6400]);
    for (const h of m.houses.slice(1)) assert.equal(h.figures_published, m.epoch === 40, `${h.handle} @${m.epoch}`);
  }
  const last = S.milestones.at(-1).houses;
  assert.deepEqual(last.map(h => [h.fault_bps, h.net_cr, h.equilibrium_fee_bps]), [[6400, '-3.0320', null], [783, '+2.5434', 344], [633, '+0.2646', 307]]);
});

// A small DOM for /houses.js: enough to run it, with innerHTML refused outright.
const SVG_NS = 'http://www.w3.org/2000/svg';
class FakeElement {
  constructor(tag, ns = null) { this.tagName = tag; this.namespaceURI = ns; this.childNodes = []; this.attrs = new Map(); this.listeners = new Map(); this.hidden = false; this.ownText = ''; }
  get className() { return this.attrs.get('class') ?? ''; }
  set className(v) { this.attrs.set('class', String(v)); }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  appendChild(c) { this.childNodes.push(c); return c; }
  removeChild(c) { const i = this.childNodes.indexOf(c); if (i < 0) throw new Error('not a child'); this.childNodes.splice(i, 1); return c; }
  get firstChild() { return this.childNodes[0] ?? null; }
  get textContent() { return this.ownText + this.childNodes.map(c => c.textContent).join(''); }
  set textContent(v) { this.childNodes = []; this.ownText = String(v); }
  get innerHTML() { throw new Error('innerHTML read'); }
  set innerHTML(_) { throw new Error('innerHTML written'); }
  insertAdjacentHTML() { throw new Error('insertAdjacentHTML'); }
  addEventListener(type, fn) { if (!this.listeners.has(type)) this.listeners.set(type, []); this.listeners.get(type).push(fn); }
  click() { for (const fn of this.listeners.get('click') ?? []) fn({currentTarget: this, target: this, preventDefault() {}}); }
  *walk() { for (const c of this.childNodes) { yield c; yield* c.walk(); } }
  querySelectorAll(sel) {
    const m = /^([a-z0-9]+)\[([a-z-]+)\]$/.exec(sel);
    if (!m) throw new Error(`unsupported selector ${sel}`);
    return [...this.walk()].filter(e => e.tagName === m[1] && e.attrs.has(m[2]));
  }
}
const add = (parent, tag, attrs = {}, text = '') => {
  const e = parent.appendChild(new FakeElement(tag));
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text) e.textContent = text;
  return e;
};
// The markup the server writes for a fake element (attribute order kept; an SVG rect or line closes itself).
const serialize = e => {
  const attrs = [...e.attrs].map(([k, v]) => ` ${k}="${esc(v)}"`).join('');
  if (e.namespaceURI === SVG_NS && ['rect', 'line'].includes(e.tagName)) return `<${e.tagName}${attrs}/>`;
  return `<${e.tagName}${attrs}>${esc(e.ownText)}${e.childNodes.map(serialize).join('')}</${e.tagName}>`;
};
function runClientScript({clipboard = true} = {}) {
  const root = new FakeElement('body');
  const picker = add(root, 'div', {id: 'sim-epochs'});
  picker.hidden = true;
  const buttons = [1, 5, 15, 40].map(e => add(picker, 'button', {'data-epoch': String(e), 'aria-pressed': String(e === 40)}, `Epoch ${e}`));
  const caption = add(root, 'p', {id: 'sim-caption'}, 'server caption');
  const list = add(root, 'ul', {id: 'sim-houses'});
  add(list, 'li', {}, 'server-rendered card');
  add(root, 'code', {id: 'badge-markdown'}, '[![Acceptance House (testnet)](https://valun.tech/badge/underwriter/steady-house.svg)](https://valun.tech/houses?handle=steady-house)');
  const copy = add(root, 'button', {'data-copy-target': 'badge-markdown'}, 'Copy Markdown');
  copy.hidden = true;
  const orphan = add(root, 'button', {'data-copy-target': 'no-such-id'}, 'Copy');
  orphan.hidden = true;
  const copied = [];
  const document = {
    createElement: tag => new FakeElement(tag),
    createElementNS: (ns, tag) => new FakeElement(tag, ns),
    getElementById: id => [root, ...root.walk()].find(e => e.getAttribute('id') === id) ?? null,
    querySelectorAll: sel => root.querySelectorAll(sel),
  };
  const navigator = clipboard ? {clipboard: {writeText: async t => { copied.push(t); }}} : {};
  vm.runInNewContext(H.renderHousesClientScript(), {document, navigator, setTimeout: () => 0});
  return {picker, buttons, caption, list, copy, orphan, copied};
}

test('Wave 73 /houses.js: plain DOM only; epoch buttons redraw the simulated houses exactly as the server draws them', async () => {
  const js = H.renderHousesClientScript();
  assert.ok(js.startsWith("'use strict';\n"));
  for (const banned of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', 'setAttribute(\'style', 'fetch(', 'XMLHttpRequest']) {
    assert.ok(!js.includes(banned), banned);
  }
  for (const used of ['createElement', 'createElementNS', 'textContent', 'data-copy-target', 'navigator.clipboard', 'aria-pressed']) assert.ok(js.includes(used), used);
  const embedded = /\n {2}var VIEWS = (.*);\n/.exec(js)[1];
  assert.doesNotMatch(embedded, /[<>&]/, 'embedded views are escaped');
  assert.equal(JSON.parse(embedded)['1'].houses[0].note, H.WAVE69_SIMULATION_SNAPSHOT.milestones[0].houses[0].note);

  const page = H.createHousesResponse(null, '', {}).body;
  const serverCards = /<ul class="sim-houses" id="sim-houses">([\s\S]*?)<\/ul>/.exec(page)[1];
  const serverCaption = /<p class="sim-caption" id="sim-caption" aria-live="polite">([\s\S]*?)<\/p>/.exec(page)[1];
  const d = runClientScript();
  assert.equal(d.picker.hidden, false, 'the picker shows once the script runs');
  assert.equal(d.copy.hidden, false);
  assert.equal(d.orphan.hidden, true, 'a copy button with no target stays hidden');

  d.buttons[0].click();
  assert.deepEqual(d.buttons.map(b => b.getAttribute('aria-pressed')), ['true', 'false', 'false', 'false']);
  assert.match(d.caption.textContent, /^Epoch 1 of 40: @rubber-stamp-house resolves 25 vouches with 16 faults \(6,400 bps\)/);
  assert.equal(d.list.childNodes.length, 3);
  const [rubber, prudent] = d.list.childNodes;
  assert.equal(rubber.getAttribute('data-house'), 'rubber-stamp-house');
  assert.equal(rubber.className, 'sim-house sim-suspended_circuit_breaker');
  assert.ok(serialize(rubber).includes('<span class="pill pill-suspended_circuit_breaker">SUSPENDED</span>'));
  assert.ok(serialize(rubber).includes('<rect class="meter-fill meter-over" width="64" height="10"/>'));
  assert.ok(serialize(rubber).includes('<line class="meter-mark" x1="22" y1="0" x2="22" y2="10" vector-effect="non-scaling-stroke"/>'));
  assert.equal(prudent.getAttribute('data-house'), 'prudent-house');
  assert.ok(serialize(prudent).includes('<span class="pill pill-active">ACTIVE</span>'));
  assert.ok(!serialize(prudent).includes('meter-fill'), 'no bar for figures the snapshot does not publish');
  assert.ok(prudent.textContent.includes('Figures for this epoch are not in the published snapshot.'));

  d.buttons[3].click();
  assert.deepEqual(d.buttons.map(b => b.getAttribute('aria-pressed')), ['false', 'false', 'false', 'true']);
  assert.equal(d.list.childNodes.map(serialize).join(''), serverCards, 'Epoch 40 redrawn byte for byte as the server drew it');
  assert.equal(esc(d.caption.textContent), serverCaption);
  assert.ok(d.list.childNodes[1].textContent.includes('166 vouches · 135 merged / 18 neutral / 13 fault · 783 bps'));
  assert.ok(d.list.childNodes[1].textContent.includes('net +2.5434 Cr · 344 bps equilibrium fee'));

  // Every epoch draws as the server's own renderer would.
  for (const m of H.WAVE69_SIMULATION_SNAPSHOT.milestones) {
    d.buttons[[1, 5, 15, 40].indexOf(m.epoch)].click();
    assert.equal(d.caption.textContent, m.caption);
    assert.deepEqual(d.list.childNodes.map(li => li.getAttribute('data-house')), m.houses.map(h => h.handle));
  }

  d.copy.click();
  await new Promise(r => setImmediate(r));
  assert.deepEqual(d.copied, ['[![Acceptance House (testnet)](https://valun.tech/badge/underwriter/steady-house.svg)](https://valun.tech/houses?handle=steady-house)']);
  assert.equal(d.copy.textContent, 'Copied');

  const none = runClientScript({clipboard: false});
  assert.equal(none.copy.hidden, true, 'no clipboard: the copy button stays hidden');
  assert.equal(none.picker.hidden, false);
});

// ---------- the live server ----------
function enroll(pilot, handle, operator) {
  const kp = generateKeypair();
  const id = `vp_${sha256(handle).slice(0, 12)}`;
  pilot.s.participants[id] = {id, handle, pubkey: kp.pubkeyHex, status: 'active', operator, created_at: '2026-12-01T00:00:00.000Z'};
  return {id, handle, pubkey: kp.pubkeyHex, secretHex: kp.secretHex};
}
function signVouch({chainId, originRef, endorser, endorsee, targetRef, expiresAt}) {
  const hop = {network: NETWORK, chain_id: chainId, hop_index: 1, prev_hop_sha256: '0'.repeat(64), origin_ref: originRef,
    endorser_handle: endorser.handle, endorser_pubkey: endorser.pubkey, endorsee_handle: endorsee.handle, amount_micro_credits: 100_000,
    purpose: 'vouch_pr', target_ref: targetRef, expires_at: expiresAt};
  return {...hop, signature: schnorrSign(endorser.secretHex, endorseStatement(hop))};
}
function signOutcome({chainId, targetRef, outcome, attester, attestedAt}) {
  const o = {protocol: PR_OUTCOME_PROTOCOL, network: NETWORK, chain_id: chainId, hop_index: 1, target_ref: targetRef, outcome,
    attester_handle: attester.handle, attester_pubkey: attester.pubkey, evidence_sha256: sha256(`${chainId}:${outcome}`), attested_at: attestedAt};
  return {...o, signature: schnorrSign(attester.secretHex, prOutcomeStatement(o))};
}
// A canonical outcome written straight into the record, as the Wave 71 breaker tests seed one (a verified history).
function seedOutcome(pilot, {house, dev, attester, idx, repo, outcome, at}) {
  const chainId = `vend_${sha256(`${house.handle}:${idx}`).slice(0, 16)}`, targetRef = `${repo}#${idx}`;
  const hop = signVouch({chainId, originRef: `seed-${house.handle}-${idx}`, endorser: house, endorsee: dev, targetRef, expiresAt: new Date(at + 30 * 86400_000).toISOString()});
  pilot.s.endorse_chains = pilot.s.endorse_chains ?? {};
  pilot.s.endorse_chains[chainId] = {chain_id: chainId, created_at: new Date(at).toISOString(), hops: [{...hop, hop_sha256: sha256(chainId), recorded_at: new Date(at).toISOString()}]};
  pilot.s.endorse_outcomes = pilot.s.endorse_outcomes ?? {};
  pilot.s.endorse_outcomes[`${chainId}:1`] = {...signOutcome({chainId, targetRef, outcome, attester, attestedAt: new Date(at + 1000).toISOString()}),
    underwriter_handle: house.handle, endorsee_handle: dev.handle, proof_verified: true, github_verified: true, same_operator_attestation: false,
    recorded_at: new Date(at + 1000).toISOString()};
}
function request(base, p, {method = 'GET', host, body} = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(base + p);
    const headers = {...(host ? {host} : {}), ...(body ? {'content-type': 'application/json', 'content-length': Buffer.byteLength(body)} : {})};
    const req = http.request({hostname: u.hostname, port: u.port, path: p, method, headers}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8')}));
    });
    req.on('error', reject);
    req.end(body);
  });
}

test('Wave 73 live HTTP: /houses, ?handle=, ?format=json, /houses.js, /houses.css and badges follow recorded outcomes', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w73-houses-'));
  dirs.push(tmp);
  const pilot = new Pilot({store: new PilotStore(tmp), basis: {capabilities: async () => ({})}, log: () => {}});
  const steady = enroll(pilot, 'steady-house', 'Steady House Underwriting');
  const stamp = enroll(pilot, 'stamp-house', 'Stamp House Inc');
  const lab = enroll(pilot, 'lab-house', 'Valun Lab');
  const dev = enroll(pilot, 'bob-dev', 'Bob Dev Studio');
  const maint = enroll(pilot, 'maint-alpha', 'Alpha Maintainers Guild');
  await pilot.save();
  const github = [];
  const fetchImpl = async url => {
    github.push(String(url));
    if (String(url) === 'https://api.github.com/repos/acme/widgets/pulls/7') {
      return new Response(JSON.stringify({state: 'closed', merged: true, merged_at: new Date(Date.now() + 60_000).toISOString(), head: {sha: 'a'.repeat(40)},
        base: {ref: 'main', repo: {owner: {login: 'acme'}}}, merge_commit_sha: 'b'.repeat(40), user: {login: 'bob-gh'}, merged_by: {login: 'alpha-gh'}}), {status: 200});
    }
    return new Response('{}', {status: 404});
  };
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10_000, publicCacheMs: PUBLIC_CACHE_MS, fetchImpl}});
  const server = http.createServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const origin = PUBLIC_ORIGIN;
  try {
    // 1. A signed vouch_pr hop over HTTP: the house is on record, unrated.
    const chainId = 'vend_7300000000000001';
    const vouch = await request(base, '/pilot/v1/endorse', {method: 'POST', body: JSON.stringify(signVouch({chainId, originRef: 'w73-origin-1', endorser: steady,
      endorsee: dev, targetRef: 'acme/widgets#7', expiresAt: new Date(Date.now() + 14 * 86400_000).toISOString()}))});
    assert.equal(vouch.status, 200, vouch.text);
    const before = await request(base, '/badge/underwriter/steady-house.svg');
    assert.equal(before.status, 200);
    assert.equal(before.headers['content-type'], BADGE_TYPE);
    assert.equal(before.headers['content-security-policy'], "default-src 'none'; style-src 'none'; sandbox");
    assert.equal(before.headers['x-content-type-options'], 'nosniff');
    assert.equal(before.headers['cache-control'], 'public, max-age=30');
    assertSafeSvg(before.text);
    assert.equal(rightText(before.text), '@steady-house · unrated · 0 judged');
    const computed = routes.cacheStats().computed;
    assert.equal(rightText((await request(base, '/badge/underwriter/steady-house.svg')).text), '@steady-house · unrated · 0 judged');
    assert.equal(routes.cacheStats().computed, computed, 'an unchanged record serves the badge from the public cache');
    const unrated = await request(base, '/houses?handle=steady-house');
    assert.equal(unrated.status, 200);
    assert.ok(unrated.text.includes('<span class="pill pill-unrated">UNRATED</span>'));
    assert.ok(unrated.text.includes('1 pending vouch'));

    // 2. The maintainer records the GitHub-verified merge: the badge and the page change at once (the save moves the cache).
    const outcome = await request(base, '/pilot/v1/endorse/outcome', {method: 'POST', body: JSON.stringify(signOutcome({chainId, targetRef: 'acme/widgets#7',
      outcome: 'merged', attester: maint, attestedAt: new Date().toISOString()}))});
    assert.equal(outcome.status, 200, outcome.text);
    assert.equal(JSON.parse(outcome.text).canonical, true);
    assert.ok(github.includes('https://api.github.com/repos/acme/widgets/pulls/7'));
    const after1 = await request(base, '/badge/underwriter/steady-house.svg');
    assert.equal(after1.status, 200);
    assert.equal(rightText(after1.text), '@steady-house · 100% merge');
    assert.equal(fillOf(after1.text), '#2f8f5b');

    // 3. A rubber-stamping history trips the breaker: 19 merged + 6 slop_rejected = 2,400 bps over 25 judged.
    const t0 = Date.now() - 3 * 86400_000;
    for (let i = 1; i <= 25; i++) {
      seedOutcome(pilot, {house: stamp, dev, attester: i <= 19 ? maint : stamp, idx: i, repo: `acme/repo${i % 4}`, outcome: i <= 19 ? 'merged' : 'slop_rejected', at: t0 + i * 60_000});
    }
    seedOutcome(pilot, {house: lab, dev, attester: maint, idx: 1, repo: 'lab/sandbox', outcome: 'merged', at: t0});
    await pilot.save();
    const suspended = await request(base, '/badge/underwriter/stamp-house.svg');
    assert.equal(suspended.status, 200);
    assertSafeSvg(suspended.text);
    assert.equal(rightText(suspended.text), '@stamp-house · SUSPENDED · 24% fault');
    assert.equal(fillOf(suspended.text), '#dc2626');

    // 4. The observatory reflects all three groups, with deep-dive and badge links.
    const page = await request(base, '/houses');
    assert.equal(page.status, 200);
    assert.equal(page.headers['content-type'], 'text/html; charset=utf-8');
    assert.equal(page.headers['content-security-policy'], REQUIRED_CSP);
    assert.equal(page.headers['x-content-type-options'], 'nosniff');
    assert.equal(page.headers['cache-control'], 'no-store');
    assertNoInlineCode(page.text);
    assert.deepEqual(current(page.text), ['/houses']);
    const independent = between(page.text, 'id="group-independent-h"', 'id="group-operator_and_team-h"');
    for (const h of ['steady-house', 'stamp-house']) {
      assert.ok(independent.includes(`<a href="/houses?handle=${h}"><code>@${h}</code></a>`), h);
      assert.ok(independent.includes(`<a href="/badge/underwriter/${h}.svg">SVG</a>`), h);
    }
    assert.ok(independent.includes('<span class="pill pill-suspended_circuit_breaker">SUSPENDED</span>'));
    assert.ok(between(page.text, 'id="group-operator_and_team-h"', 'id="group-unknown-h"').includes('href="/houses?handle=lab-house"'));
    assert.match(page.text, /<div><dt>Houses<\/dt><dd>3<\/dd><\/div>/);
    assert.match(page.text, /<div><dt>Suspended by breaker<\/dt><dd>1<\/dd><\/div>/);
    assert.match(page.text, /<div><dt>First light \(E-CIRC-1\)<\/dt><dd>0<\/dd><\/div>/);
    assert.ok(page.text.includes(LIVE) && page.text.includes(SIM));

    // 5. The deep dive of the suspended house: breaker distance, multiplier, repos, guarantee cap, par pricing, badge, outcomes.
    const deep = await request(base, '/houses?handle=stamp-house');
    assert.equal(deep.status, 200);
    assertNoInlineCode(deep.text);
    const card = between(deep.text, '<article class="inspector-card"', '</article>');
    for (const s of ['<span class="pill pill-suspended_circuit_breaker">SUSPENDED</span>', '<span class="tag">Independent</span>',
      '76% · 19 merged of 25 judged', '2,400 bps · 6 faults (6 slop_rejected + 0 post_merge_reverted)', 'Tripped: 2,400 bps &gt; 2,200 bps over 25 judged outcomes',
      '0x (suspended: above 2,200 bps at 25 or more judged)', '<dt>Distinct repos</dt><dd>4</dd>', '<dt>Active guarantee cap</dt>',
      "unpriced: no qualified #250 secondary transfer of this house&#39;s notes yet", '<img class="badge-preview" src="/badge/underwriter/stamp-house.svg"',
      esc(`[![Acceptance House (testnet)](${origin}/badge/underwriter/stamp-house.svg)](${origin}/houses?handle=stamp-house)`),
      'data-copy-target="badge-markdown"', 'Recent outcomes for @stamp-house']) {
      assert.ok(card.includes(s), s);
    }
    assert.equal((card.match(/<td><code>slop_rejected<\/code><\/td>/g) ?? []).length, 6);
    assert.doesNotMatch(card, /steady-house|lab-house/, 'recent outcomes are filtered to the house');
    assert.ok(deep.text.includes('--from stamp-house') && deep.text.includes('--handle stamp-house'));
    const steadyDeep = await request(base, '/houses?handle=steady-house');
    assert.ok(steadyDeep.text.includes('2,200 bps below the 2,200 bps line; the breaker arms at 25 judged outcomes (1/25 so far).'));
    assert.ok(steadyDeep.text.includes('<code>acme/widgets#7</code>'));

    // 6. JSON with CORS: the same live rows, the simulation apart and tagged.
    const json = await request(base, '/houses?format=json&handle=steady-house');
    assert.equal(json.status, 200);
    assert.equal(json.headers['content-type'], 'application/json; charset=utf-8');
    assert.equal(json.headers['access-control-allow-origin'], '*');
    const j = JSON.parse(json.text);
    assert.equal(j.selected_underwriter.underwriter_handle, 'steady-house');
    assert.equal(j.selected_underwriter.outcomes.merged, 1);
    assert.equal(j.selected_underwriter.evidence_group, 'independent');
    assert.equal(j.selected_breaker.distance_bps, 2200);
    assert.equal(j.scorecard.summary.suspended_underwriters, 1);
    assert.equal(j.live_evidence.houses_by_status.suspended_circuit_breaker, 1);
    assert.deepEqual(j.live_evidence.evidence_groups, {independent: 2, operator_and_team: 1, unknown: 0});
    assert.equal(j.simulation.simulated, true);
    assert.equal(j.simulation.counts_toward_live_testnet, false);
    assert.equal(j.tracker_mutated, false);
    assert.ok(!j.scorecard.independent.underwriters.some(u => /rubber-stamp|prudent-house|guild-specialty/.test(u.underwriter_handle)));

    // 7. Refused queries are 400 invalid_query, never 500.
    for (const q of ['?bogus=1', '?handle=a&handle=b', '?format=svg', '?handle=%3Cscript%3E']) {
      const bad = await request(base, `/houses${q}`);
      assert.equal(bad.status, 400, q);
      assert.equal(JSON.parse(bad.text).error, 'invalid_query', q);
    }

    // 8. Malformed badge names: a 400 badge, never cached, never echoed.
    for (const p of ['/badge/underwriter/%3Cscript%3Ealert(1)%3C%2Fscript%3E.svg', '/badge/underwriter/Steady-House.svg', '/badge/underwriter/..%2F..%2Fetc.svg',
      '/badge/underwriter/%E0%A4%A.svg', '/badge/underwriter/ab.svg']) {
      const bad = await request(base, p);
      assert.equal(bad.status, 400, p);
      assert.equal(bad.headers['content-type'], BADGE_TYPE);
      assert.equal(bad.headers['cache-control'], 'no-store');
      assert.equal(bad.headers['content-security-policy'], "default-src 'none'; style-src 'none'; sandbox");
      assertSafeSvg(bad.text);
      assert.equal(rightText(bad.text), 'invalid handle');
      assert.doesNotMatch(bad.text, /script|alert|etc|Steady/);
    }
    const head = await request(base, '/badge/underwriter/steady-house.svg', {method: 'HEAD'});
    assert.equal(head.status, 200);
    assert.equal(head.text, '');
    assert.ok(Number(head.headers['content-length']) > 100);

    // 9. The script and the stylesheet.
    const js = await request(base, '/houses.js');
    assert.equal(js.status, 200);
    assert.equal(js.headers['content-type'], 'text/javascript; charset=utf-8');
    assert.equal(js.headers['cache-control'], 'public, max-age=300');
    assert.equal(js.headers['x-content-type-options'], 'nosniff');
    assert.equal(js.text, H.renderHousesClientScript());
    assert.equal((await request(base, '/gitbills/houses.js')).text, js.text);
    const css = await request(base, '/houses.css');
    assert.equal(css.status, 200);
    assert.equal(css.headers['content-type'], 'text/css; charset=utf-8');
    assert.equal(css.text, fs.readFileSync(path.join(PUBLIC_DIR, 'houses.css'), 'utf8'));
    for (const cls of ['.evidence-flag.live', '.evidence-flag.sim', '.houses-kpis', '.pill-veteran', '.pill-active', '.pill-caution_throttled',
      '.pill-suspended_circuit_breaker', '.pill-unrated', '.meter-mark', '.epoch-btn[aria-pressed="true"]', '.houses [hidden]']) {
      assert.ok(css.text.includes(cls), cls);
    }

    // 10. gitbills.com: its brand, its card image, its badge label.
    const g = await request(base, '/gitbills/houses', {host: 'gitbills.com'});
    assert.equal(g.status, 200);
    assert.match(g.text, /<meta property="og:image" content="https:\/\/gitbills\.com\/gitbills-og\.png">/);
    assert.match(g.text, /<a class="brand" href="\/">GitBills<\/a>/);
    const gb = await request(base, '/badge/underwriter/steady-house.svg', {host: 'gitbills.com'});
    assert.ok(gb.text.includes('>GitBills Underwriter</text>'));
    assert.doesNotMatch(gb.text, FORBIDDEN_RE);
    const v = await request(base, '/houses', {host: 'valun.tech'});
    assert.match(v.text, new RegExp(`<meta property="og:image" content="${origin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/og\\.png">`));

    // 11. /circulate's scorecard links each house to its deep dive and badge, and points at /houses.
    const circ = await request(base, '/circulate');
    assert.equal(circ.status, 200);
    assert.ok(circ.text.includes('<a href="/houses?handle=steady-house"><code>@steady-house</code></a> · <a href="/badge/underwriter/steady-house.svg">SVG</a>'));
    assert.ok(circ.text.includes('<a href="/houses">/houses</a>'));
    assert.deepEqual(links(circ.text), PRODUCT_NAV.map(([h, l]) => [h, l]));
  } finally {
    await new Promise(r => server.close(r));
  }
});

test('Wave 73 routes without a pilot, and the per-address read budget on the page and the badge', async () => {
  const fallback = http.createServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: null}));
  await new Promise(r => fallback.listen(0, '127.0.0.1', r));
  const fb = `http://127.0.0.1:${fallback.address().port}`;
  try {
    const page = await request(fb, '/houses?handle=steady-house');
    assert.equal(page.status, 200);
    assert.equal(page.headers['content-security-policy'], REQUIRED_CSP);
    assertNoInlineCode(page.text);
    assert.ok(page.text.includes('<span class="pill pill-unrated">UNRATED</span>'));
    const json = await request(fb, '/gitbills/houses?format=json');
    assert.equal(json.status, 200);
    assert.equal(json.headers['access-control-allow-origin'], '*');
    assert.equal(JSON.parse(json.text).simulation.simulated, true);
    assert.equal((await request(fb, '/houses?nope=1')).status, 400);
    const badge = await request(fb, '/badge/underwriter/steady-house.svg');
    assert.equal(badge.status, 200);
    assert.equal(badge.headers['cache-control'], 'public, max-age=30');
    assert.equal(rightText(badge.text), '@steady-house · unrated · 0 judged');
    const bad = await request(fb, '/badge/underwriter/%3Cx%3E.svg');
    assert.equal(bad.status, 400);
    assert.equal(bad.headers['cache-control'], 'no-store');
    assert.equal((await request(fb, '/houses.js')).status, 200);
  } finally {
    await new Promise(r => fallback.close(r));
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'valun-w73-budget-'));
  dirs.push(tmp);
  const pilot = new Pilot({store: new PilotStore(tmp), basis: {capabilities: async () => ({})}, log: () => {}});
  const routes = createPilotRoutes({pilot, cfg: {pilotRateLimitPerMinute: 10_000, pilotIpReadLimitPerMinute: 2}});
  const server = http.createServer(createHandler({service: {}, mcp: {}, cfg: {}, publicDir: PUBLIC_DIR, pilotRoutes: routes}));
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await request(base, '/houses')).status, 200);
    assert.equal((await request(base, '/badge/underwriter/steady-house.svg')).status, 200);
    for (const p of ['/houses', '/badge/underwriter/steady-house.svg', '/badge/underwriter/%3Cx%3E.svg']) {
      const limited = await request(base, p);
      assert.equal(limited.status, 429, p);
      assert.match(limited.headers['retry-after'], /^[1-9][0-9]*$/, p);
      // W85E: a badge's refusal is an image too (the busy shield, never JSON); the page's is the JSON every budget gives.
      if (p.endsWith('.svg')) {
        assert.deepEqual([limited.headers['content-type'], limited.headers['cache-control']], ['image/svg+xml; charset=utf-8', 'no-store'], p);
        assert.match(limited.text, /^<svg[\s\S]*busy, retry soon/, p);
        continue;
      }
      const body = JSON.parse(limited.text);
      assert.equal(body.error, 'rate_limited', p);
      assert.ok(body.retry_after_ms > 0, p);
    }
  } finally {
    await new Promise(r => server.close(r));
  }
});
