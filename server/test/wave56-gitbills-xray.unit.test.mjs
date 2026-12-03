// Wave 56: bounded static manifest inspection, deterministic reports and safe public art.
// All manifests and GitHub replies are fixtures; this suite never needs the network.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {PilotError} from '../lib/pilot/core.mjs';
import {PREVIEW_CSP} from '../lib/pilot/gitbills-probe-preview.mjs';
import * as X from '../lib/pilot/gitbills-xray.mjs';

const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const INVISIBLE = /[\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u0000-\u0008\u000b-\u001f\u007f-\u009f]/u;
const KINDS = ['package_json', 'pyproject_toml', 'requirements_txt', 'cargo_toml', 'mcp_config'];
const CATEGORIES = ['mcp_and_agent', 'parser_and_schema', 'http_and_transport', 'auth_and_signing', 'core_and_runtime'];
const PRESET_IDS = ['mcp_agent_stack', 'dual_runtime_sdk', 'webhook_api_service'];
const T0 = Date.parse('2026-12-03T12:00:00Z');
const REPO = 'acme/demo';
const ROOT_URL = `https://api.github.com/repos/${REPO}/contents/`;
const SECRET_VALUES = ['AKIA' + 'A'.repeat(16), 'ghp_' + 'b'.repeat(36),
  'github_' + 'pat_' + 'c'.repeat(40), 'sk-' + 'ant-' + 'd'.repeat(30),
  'sk-' + 'proj-' + 'e'.repeat(30), 'sk_' + 'live_' + 'f'.repeat(30),
  '-----BEGIN ' + 'PRIVATE KEY-----hidden-material-----END ' + 'PRIVATE KEY-----'];
const DIRTY_WORDS = ['nanoERG', 'tERG', 'Ergo', 'test coins', 'blockchain', 'on-chain',
  'bitcoin', 'lightning', 'crypto', 'wallet', 'gas fees', 'token', 'tokens',
  'mainnet', 'testnet', 'satoshi', 'satoshis', 'sats'];
const FIXTURES = Object.freeze({
  package_json: JSON.stringify({name: 'fixture-service', version: '1.0.0', dependencies: {
    '@modelcontextprotocol/sdk': '^1.0.0', zod: '^3.0.0', express: '^4.0.0', jose: '^5.0.0', lodash: '^4.0.0'},
    devDependencies: {typescript: '^5.0.0'}}),
  pyproject_toml: '[project]\nname = "fixture-service"\nversion = "1.0.0"\ndependencies = [\n  "mcp>=1.0",\n  "pydantic>=2.0",\n  "httpx>=0.27",\n  "PyJWT>=2.0"\n]\n',
  requirements_txt: '# Runtime dependencies\nmcp>=1.0\npydantic>=2.0\nhttpx>=0.27\nPyJWT>=2.0\n',
  cargo_toml: '[package]\nname = "fixture-service"\nversion = "0.1.0"\n[dependencies]\nserde = { version = "1", features = ["derive"] }\nreqwest = "0.12"\njsonwebtoken = "9"\ntokio = { version = "1", features = ["full"] }\n',
  mcp_config: JSON.stringify({mcpServers: {filesystem: {command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/tmp']},
    inspector: {command: 'uvx', args: ['mcp-server-fetch']}}}),
});
const inline = (extra = {}) => ({manifest_kind: 'package_json', manifest_text: FIXTURES.package_json, ...extra});
const invalid = error => error instanceof PilotError && error.status === 400;
const upstream = error => error instanceof PilotError && error.status === 502;
const header = (headers, name) => Object.entries(headers).find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1];
const response = (text = '{}', status = 200) => new Response(text, {status});

function cleanText(value) {
  assert.equal(typeof value, 'string');
  assert.doesNotMatch(value, FORBIDDEN);
  for (const secret of SECRET_VALUES) assert.equal(value.includes(secret), false, 'public text excludes secret material');
}

function cleanHtml(value) {
  cleanText(value);
  assert.match(value, /<!doctype html>/i);
  assert.doesNotMatch(value, /<script\b|<style\b|<[^>]*\s(?:style|on[a-z]+)\s*=/i);
  assert.doesNotMatch(value, /unsafe-inline|unsafe-eval/);
}

// Strict parser for the passive XML subset emitted by these SVG renderers. It
// consumes every character, checks nesting and quoted attributes, and rejects
// declarations/entities rather than relying on a forgiving HTML parser.
function validateSvgXml(value) {
  assert.doesNotMatch(value, /[\u0000-\u0008\u000b\u000c\u000e-\u001f]|\]\]>/);
  assert.doesNotMatch(value, /&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[\da-f]+;)/i);
  const source = value.replace(/^\s*<\?xml\s+version=(?:"1\.0"|'1\.0')\s*\?>/, '');
  const stack = [];
  let at = 0, roots = 0;
  while (at < source.length) {
    if (source[at] !== '<') {
      const next = source.indexOf('<', at), end = next < 0 ? source.length : next;
      if (!stack.length) assert.equal(source.slice(at, end).trim(), '', 'no text outside the root');
      at = end;
      continue;
    }
    const tail = source.slice(at);
    const close = /^<\/([A-Za-z_][\w.:-]*)\s*>/.exec(tail);
    if (close) {
      assert.equal(stack.pop(), close[1], 'XML elements must close in order');
      at += close[0].length;
      continue;
    }
    const open = /^<([A-Za-z_][\w.:-]*)((?:\s+[A-Za-z_][\w.:-]*\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/?)>/.exec(tail);
    assert.ok(open, `invalid XML at offset ${at}`);
    if (!stack.length) { roots++; assert.equal(open[1], 'svg'); }
    const names = new Set();
    for (const attribute of open[2].matchAll(/([A-Za-z_][\w.:-]*)\s*=\s*(?:"[^"<]*"|'[^'<]*')/g)) {
      assert.equal(names.has(attribute[1]), false, 'XML attributes cannot be repeated');
      names.add(attribute[1]);
    }
    if (!open[3]) stack.push(open[1]);
    at += open[0].length;
  }
  assert.equal(roots, 1, 'exactly one XML root');
  assert.equal(stack.length, 0, 'all XML elements must close');
}

function cleanSvg(value, width, height) {
  cleanText(value);
  validateSvgXml(value);
  assert.match(value, /^\s*(?:<\?xml[^>]*>\s*)?<svg\b/);
  assert.match(value, /xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.match(value, /<\/svg>\s*$/);
  assert.match(value, new RegExp(`\\bheight="${height}"`));
  if (width) assert.match(value, new RegExp(`\\bwidth="${width}"`));
  assert.doesNotMatch(value, /<script\b|foreignObject|<style\b|\sstyle\s*=|\son[a-z]+\s*=|<!DOCTYPE|<!ENTITY/i);
  assert.doesNotMatch(value, /&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[\da-f]+;)/i, 'SVG text uses XML entities');
}

function validReport(report) {
  assert.equal(report.protocol, X.XRAY_PROTOCOL);
  assert.equal(report.analysis_mode, 'static_only');
  assert.ok(Number.isInteger(report.total_dependencies) && report.total_dependencies >= 0 && report.total_dependencies <= 60);
  assert.ok(Number.isFinite(report.readiness_score) && report.readiness_score >= 0 && report.readiness_score <= 100);
  assert.match(report.grade, /^[ABCD]$/);
  assert.ok(Array.isArray(report.seams) && report.seams.length <= 25);
  assert.ok(Number.isInteger(report.critical_seams_count) && report.critical_seams_count >= 0);
  assert.deepEqual(Object.keys(report.seam_counts).sort(), [...CATEGORIES].sort());
  for (const count of Object.values(report.seam_counts)) assert.ok(Number.isInteger(count) && count >= 0);
  for (const seam of report.seams) {
    for (const key of ['package_name', 'ecosystem', 'category', 'priority', 'boundary_hazard', 'recommended_specialty']) {
      assert.equal(typeof seam[key], 'string', key);
      assert.ok(seam[key].trim(), key);
    }
    assert.ok(CATEGORIES.includes(seam.category));
    for (const key of ['probe_preview_url', 'launch_bounty_url']) assert.ok(typeof seam[key] === 'string' || seam[key] === null, key);
  }
  assert.ok(typeof report.disclosure === 'string' && report.disclosure.length);
  assert.match(report.disclosure, /static|not executed|no execution/i);
  assert.equal(typeof report.markdown_report, 'string');
  assert.ok(report.markdown_report.trim().split(/\r?\n/).length >= 12);
  assert.ok(report.markdown_report.trim().split(/\r?\n/).length <= 18);
  cleanText(JSON.stringify(report));
  cleanText(report.markdown_report);
  cleanText(report.badge_markdown);
}

test('Wave 56 stable public constants match the preview security policy', () => {
  assert.equal(X.XRAY_PROTOCOL, 'gitbills-xray/1');
  assert.equal(X.XRAY_CSP, PREVIEW_CSP);
  assert.equal(header(X.XRAY_HEADERS, 'Content-Security-Policy'), PREVIEW_CSP);
  assert.equal(header(X.XRAY_HEADERS, 'X-Content-Type-Options'), 'nosniff');
  assert.equal(header(X.XRAY_HEADERS, 'Referrer-Policy'), 'no-referrer');
  assert.equal(X.MAX_MANIFEST_CHARS, 32768);
  assert.equal(X.MAX_DEPS, 60);
  assert.deepEqual([...X.MANIFEST_KINDS], KINDS);
  assert.deepEqual([...X.SEAM_CATEGORIES], CATEGORIES);
  assert.equal(Object.isFrozen(X.MANIFEST_KINDS), true);
  assert.equal(Object.isFrozen(X.SEAM_CATEGORIES), true);
  assert.equal(Object.isFrozen(X.PRESETS), true);
  assert.deepEqual(Object.keys(X.PRESETS).sort(), [...PRESET_IDS].sort());
  assert.ok(X.FORBIDDEN_RE instanceof RegExp);
  assert.equal(X.FORBIDDEN_RE.global, false, 'repeated public-copy checks cannot retain lastIndex');
  for (const word of DIRTY_WORDS) {
    assert.equal(X.FORBIDDEN_RE.test(word), true, word);
    assert.equal(X.FORBIDDEN_RE.test(word), true, word);
  }
});

test('Wave 56 sanitizer accepts only strings and removes markup, controls and hidden text', () => {
  for (const value of [undefined, null, 42, true, {}, [], Symbol('fixture')]) assert.equal(X.safeXrayText(value), '');
  const text = X.safeXrayText('<script>alert(1)</script><b>Useful</b>\u0000\u0007\u202e\u200b\ufeff\u2066');
  assert.match(text, /Useful/);
  assert.doesNotMatch(text, /<[^>]*>|[\u0000\u0007]/);
  assert.doesNotMatch(text, INVISIBLE);
});

test('Wave 56 sanitizer redacts complete credentials before removing prohibited wording', () => {
  const embedded = 'sk_' + 'live_' + 'wallet' + 'x'.repeat(30);
  const raw = [...SECRET_VALUES, embedded, 'Bearer ' + 'g'.repeat(40), 'password="private-value"', ...DIRTY_WORDS].join(' ');
  const clean = X.safeXrayText(raw);
  cleanText(clean);
  assert.equal(clean.includes(embedded), false);
  assert.equal(clean.includes('x'.repeat(30)), false, 'forbidden-word replacement must not break credential redaction');
  assert.equal(clean.includes('private-value'), false);
  assert.equal(clean.includes('g'.repeat(40)), false);
  assert.match(clean, /REDACTED/i);
});

test('Wave 56 sanitizer handles invisible-separated prohibited words and secret boundaries', () => {
  cleanText(X.safeXrayText('E\u200brgo w\u202eallet t\u2060oken'));
  const long = X.safeXrayText('a'.repeat(32760) + SECRET_VALUES[1]);
  assert.equal(long.includes('ghp_'), false, 'truncate only after redacting a secret that crosses the output bound');
  assert.ok(long.length <= X.MAX_MANIFEST_CHARS);
});

for (const manifest_kind of KINDS) test(`Wave 56 parses ${manifest_kind} without executing its content`, () => {
  const report = X.analyzeManifest({manifest_kind, manifest_text: FIXTURES[manifest_kind]});
  validReport(report);
  assert.ok(report.total_dependencies > 0);
  assert.ok(report.seams.length > 0);
  assert.equal(report.network_calls_made, 0);
  assert.equal(report.cache_hit, false);
});

for (const preset of PRESET_IDS) test(`Wave 56 ${preset} preset is a complete local deterministic report`, async () => {
  const definition = X.PRESETS[preset];
  assert.ok(typeof definition.title === 'string' && definition.title.trim());
  assert.ok(typeof definition.description === 'string' && definition.description.trim());
  assert.ok(Array.isArray(definition.manifests) && definition.manifests.length > 0);
  for (const manifest of definition.manifests) {
    assert.ok(KINDS.includes(manifest.manifest_kind));
    assert.equal(typeof manifest.manifest_text, 'string');
    assert.ok(manifest.manifest_text.length <= 32768);
  }
  const report = X.buildXrayReport({preset});
  validReport(report);
  assert.equal(report.preset, preset);
  assert.ok(report.total_dependencies > 0);
  assert.equal(report.network_calls_made, 0);
  assert.deepEqual(report, X.buildXrayReport({preset}));
  for (const format of ['html', 'json']) {
    const res = await X.createXrayResponse({query: {preset}, format});
    assert.equal(res.status, 200, res.body);
    validReport(res.payload);
    if (format === 'html') cleanHtml(res.body);
    else { cleanText(res.body); assert.deepEqual(JSON.parse(res.body), res.payload); }
    assert.equal(header(res.headers, 'Content-Security-Policy'), X.XRAY_CSP);
  }
});

test('Wave 56 default page selects a useful preset and an empty manifest honestly scores zero', async () => {
  validReport(X.buildXrayReport({}));
  const report = X.analyzeManifest(inline({manifest_text: '{}'}));
  validReport(report);
  assert.equal(report.total_dependencies, 0);
  assert.equal(report.readiness_score, 0);
  assert.equal(report.grade, 'D');
  assert.equal(report.seams.length, 0);
  assert.equal((await X.createXrayResponse()).status, 200);
});

test('Wave 56 package analysis recognizes all five seam categories', () => {
  const report = X.analyzeManifest(inline());
  assert.deepEqual([...new Set(report.seams.map(seam => seam.category))].sort(), [...CATEGORIES].sort());
  for (const category of CATEGORIES) assert.ok(report.seam_counts[category] > 0, category);
  assert.ok(report.seams.some(seam => seam.package_name === '@modelcontextprotocol/sdk'));
  assert.ok(report.seams.some(seam => seam.package_name === 'zod'));
  assert.ok(report.seams.some(seam => seam.package_name === 'express'));
  assert.ok(report.seams.some(seam => seam.package_name === 'jose'));
});

test('Wave 56 combined manifests are deterministic, bounded and leave caller input untouched', () => {
  const manifests = Object.freeze(KINDS.slice(0, 2).map(manifest_kind => Object.freeze({manifest_kind, manifest_text: FIXTURES[manifest_kind]})));
  const input = Object.freeze({manifests, repo: REPO, ref: 'scout-56'});
  const before = JSON.stringify(input);
  const first = X.buildXrayReport(input);
  validReport(first);
  assert.deepEqual(first, X.buildXrayReport(input));
  assert.equal(JSON.stringify(input), before);
  first.seams[0].boundary_hazard = 'Changed by caller';
  first.seam_counts.mcp_and_agent = 999;
  const next = X.buildXrayReport(input);
  assert.notEqual(next.seams[0].boundary_hazard, 'Changed by caller');
  assert.notEqual(next.seam_counts.mcp_and_agent, 999);
});

test('Wave 56 dependency and seam caps hold on a large valid manifest', () => {
  const dependencies = Object.fromEntries(Array.from({length: 100}, (_, i) => [`fixture-package-${String(i).padStart(3, '0')}`, '^1.0.0']));
  const report = X.analyzeManifest(inline({manifest_text: JSON.stringify({dependencies})}));
  validReport(report);
  assert.equal(report.total_dependencies, 60);
  assert.equal(report.seams.length, 25);
});

test('Wave 56 inline and preset routes never call the ambient or injected network', async () => {
  const saved = globalThis.fetch;
  const forbiddenFetch = () => assert.fail('static reports must not request any resource');
  globalThis.fetch = forbiddenFetch;
  try {
    for (const preset of PRESET_IDS) {
      validReport(X.buildXrayReport({preset}));
      assert.equal((await X.createXrayResponse({query: {preset}, fetchImpl: forbiddenFetch})).status, 200);
    }
    for (const manifest_kind of KINDS) {
      validReport(X.analyzeManifest({manifest_kind, manifest_text: FIXTURES[manifest_kind]}));
      const res = await X.createXrayResponse({body: {manifest_kind, manifest_text: FIXTURES[manifest_kind]}, fetchImpl: forbiddenFetch});
      assert.equal(res.status, 200, res.body);
    }
    const res = await X.createXrayResponse({body: inline({repo: REPO}), fetchImpl: forbiddenFetch});
    assert.equal(res.status, 200, res.body);
    assert.equal(res.payload.repo, REPO);
  } finally { globalThis.fetch = saved; }
});

test('Wave 56 unavailable live state stays unknown while an empty successful read reports zero', () => {
  const missing = X.analyzeManifest(inline({repo: REPO}));
  assert.equal(missing.live_repo_open_bills_count, null);
  assert.equal(missing.active_specialist_counters_count, null);
  const pilot = {s: {bills: {}, participants: {}, redemption_counters_by_id: {}, redemption_counters: {}},
    unit: 'credits', now: () => T0, save: () => assert.fail('read-only report cannot save')};
  const before = JSON.stringify(pilot.s);
  const empty = X.analyzeManifest(inline({repo: REPO, pilot}));
  assert.equal(empty.live_repo_open_bills_count, 0);
  assert.equal(empty.active_specialist_counters_count, 0);
  assert.equal(JSON.stringify(pilot.s), before);
  const failed = X.analyzeManifest(inline({repo: REPO, pilot: {get s() { throw Error('private-state-failure'); }}}));
  assert.equal(failed.live_repo_open_bills_count, null);
  assert.equal(failed.active_specialist_counters_count, null);
  assert.equal(JSON.stringify(failed).includes('private-state-failure'), false);
});

test('Wave 56 live reads do not initialize missing maps on frozen caller state', () => {
  const state = Object.freeze({participants: Object.freeze({})});
  const pilot = {s: state, unit: 'credits', now: () => T0, save: () => assert.fail('read-only report cannot save')};
  const report = X.analyzeManifest(inline({repo: REPO, pilot}));
  assert.equal(report.live_repo_open_bills_count, 0);
  assert.equal(report.active_specialist_counters_count, 0);
  assert.deepEqual(Object.keys(state), ['participants']);
  const withoutRepo = X.analyzeManifest(inline({pilot}));
  assert.equal(withoutRepo.live_repo_open_bills_count, null);
  assert.equal(withoutRepo.active_specialist_counters_count, 0);
});

test('Wave 56 live counts use uncapped public totals and include operator records', () => {
  const state = {participants: {}, bills: {}, redemption_counters_by_id: {}, redemption_counters: {}, presentments: {}};
  const created = new Date(T0 - 1000).toISOString(), expires = new Date(T0 + 86400000).toISOString();
  for (let i = 1; i <= 205; i++) {
    const suffix = i.toString(16).padStart(16, '0'), id = 'vp_' + suffix.slice(-12), pubkey = '02' + '11'.repeat(32);
    const counterId = 'vctr_' + suffix, billId = 'vb_' + suffix;
    const issuer = {id, pubkey};
    state.participants[id] = {id, pubkey, handle: `fixture-${i}`, status: 'active', operator: i % 2 ? 'Fitz lab' : 'Outside maintainer'};
    state.redemption_counters_by_id[counterId] = {state: 'active', published_at: created, body: {
      counter_id: counterId, issuer, created_at: created, expires_at: expires, response_sla_hours: 24,
      max_concurrent_presentments: 2, services: [{service: 'fixture-review', title: 'Review work', price: 1000000, unit: 'credits'}],
    }};
    state.redemption_counters[id] = counterId;
    state.bills[billId] = {state: 'open', posted_at: created, body: {
      bill_id: billId, issuer, repo: i % 2 ? 'ACME/DEMO' : REPO, issue_number: i, amount: 1000000, unit: 'credits',
      title: 'Review boundary', deliverable: 'A reviewed patch', redeemable_summary: 'Review work',
      counter_id: null, created_at: created, expires_at: expires,
    }};
  }
  // This repository's counts must not include a valid bill from a different one.
  state.bills.vb_other = {...state.bills.vb_0000000000000001,
    body: {...state.bills.vb_0000000000000001.body, bill_id: 'vb_other', repo: 'other/project'}};
  const before = JSON.stringify(state);
  Object.freeze(state);
  const pilot = {s: state, unit: 'credits', now: () => T0, save: () => assert.fail('read-only report cannot save')};
  const report = X.analyzeManifest(inline({repo: REPO, pilot}));
  assert.equal(report.live_repo_open_bills_count, 205, 'the 200-row public listing cap is not the total');
  assert.equal(report.active_specialist_counters_count, 205, 'all active public specialties count');
  assert.equal(JSON.stringify(state), before);
  validReport(report);
});

test('Wave 56 public JSON, Markdown, HTML and SVG redact manifest secrets and prohibited wording', async () => {
  const dirty = [...SECRET_VALUES, ...DIRTY_WORDS, '<script>unsafe()</script>', '\u202e\u0000'].join(' ');
  const manifest_text = JSON.stringify({name: dirty, description: dirty, dependencies: {[dirty]: '1.0.0', zod: '1.0.0'},
    scripts: {install: 'node -e "process.exit(99)"'}, credentials: dirty});
  const report = X.analyzeManifest(inline({manifest_text}));
  validReport(report);
  cleanSvg(X.renderXrayBadgeSvg(report), null, 20);
  cleanSvg(X.renderXrayOgSvg(report), 1200, 630);
  for (const format of ['html', 'json']) {
    const res = await X.createXrayResponse({body: inline({manifest_text}), format});
    assert.equal(res.status, 200, res.body);
    cleanText(res.body);
    assert.doesNotMatch(res.body, /process\.exit|unsafe\(\)/);
    if (format === 'html') cleanHtml(res.body);
  }
});

test('Wave 56 repository wording is sanitized without fabricating rewritten destinations', () => {
  const repo = 'acme/wallet-sdk';
  const report = X.analyzeManifest(inline({repo}));
  validReport(report);
  assert.notEqual(report.repo, repo);
  for (const value of [report.share_url, report.badge_svg_url, report.og_svg_url,
    ...report.seams.flatMap(seam => [seam.probe_preview_url, seam.launch_bounty_url])]) {
    if (value !== null && value !== undefined) {
      cleanText(value);
      assert.equal(value.includes('[omitted]'), false, 'redacted text cannot become a link destination');
      assert.equal(value.includes('%5Bomitted%5D'), false);
    }
  }
});

test('Wave 56 SVG art uses bounded passive XML with the required dimensions', () => {
  for (const preset of PRESET_IDS) {
    const report = X.buildXrayReport({preset});
    const badge = X.renderXrayBadgeSvg(report), og = X.renderXrayOgSvg(report);
    cleanSvg(badge, null, 20);
    cleanSvg(og, 1200, 630);
    assert.ok(Buffer.byteLength(og, 'utf8') < 24 * 1024);
    assert.equal(badge, X.renderXrayBadgeSvg(report));
    assert.equal(og, X.renderXrayOgSvg(report));
  }
});

test('Wave 56 SVG XML remains valid for reserved punctuation and hostile summary values', () => {
  const report = {repo: 'A&B "quoted" <script>ignore</script>', grade: '<invalid>', readiness_score: NaN,
    total_dependencies: -1, critical_seams_count: 'bad'};
  const badge = X.renderXrayBadgeSvg(report), og = X.renderXrayOgSvg(report);
  cleanSvg(badge, null, 20);
  cleanSvg(og, 1200, 630);
  assert.match(og, /A&amp;B/);
  assert.doesNotMatch(og, /NaN|undefined|<invalid>/);
  for (const broken of ['<svg><g></svg>', '<svg x="1" x="2"/>', '<svg><text>A&B</text></svg>',
    '<svg><text>unfinished</svg>', '<svg/><svg/>', '<svg bad=unquoted/>']) assert.throws(() => validateSvgXml(broken));
});

test('Wave 56 manifest input accepts the exact character cap and rejects larger or non-string values', () => {
  validReport(X.analyzeManifest(inline({manifest_text: '{}' + ' '.repeat(32766)})));
  for (const manifest_text of [' '.repeat(32769), undefined, null, 42, [], {}])
    assert.throws(() => X.analyzeManifest(inline({manifest_text})), invalid);
  for (const manifest_kind of [undefined, null, '', 'PACKAGE_JSON', 'unknown', '__proto__', 42, [], {}])
    assert.throws(() => X.analyzeManifest(inline({manifest_kind})), invalid);
  assert.throws(() => X.buildXrayReport({manifests: [inline(), inline(), inline()]}), invalid);
});

test('Wave 56 invalid repository values are rejected before analysis or network', async () => {
  for (const repo of ['', 'acme', 'a/b/c', 'a/..', './demo', '../demo', 'a/.', 'a/b\n', ' a/b', 'a/b ',
    'a/b\0', 'a'.repeat(40) + '/b', 'a/' + 'b'.repeat(101), 'https://evil.invalid/acme/demo',
    'http://github.com/acme/demo', 'https://github.com/acme/demo?x=1', 'https://github.com/acme/demo#x',
    'https://user@github.com/acme/demo', 'https://github.com/acme/%2e%2e', 'https://github.com/acme/demo/issues/1', 42, {}, []]) {
    assert.throws(() => X.analyzeManifest(inline({repo})), invalid, String(repo));
    const res = await X.createXrayResponse({query: {repo}, fetchImpl: () => assert.fail('invalid repo cannot fetch')});
    assert.equal(res.status, 400, String(repo));
  }
});

test('Wave 56 strict repository names preserve caller case without accepting complete URLs', () => {
  for (const repo of ['Acme/DEMO', REPO]) assert.equal(X.analyzeManifest(inline({repo})).repo, repo);
  for (const repo of ['https://github.com/Acme/DEMO', 'https://github.com/acme/demo/'])
    assert.throws(() => X.analyzeManifest(inline({repo})), invalid);
});

test('Wave 56 valid referrals survive public links on both hosts', () => {
  for (const ref of ['abc', 'a_b', 'a-b', 'a'.repeat(24)]) {
    for (const {origin, isGitBillsHost, prefix} of [
      {origin: 'https://gitbills.com', isGitBillsHost: true, prefix: ''},
      {origin: 'https://valun.tech', isGitBillsHost: false, prefix: '/gitbills'},
    ]) {
      const report = X.analyzeManifest(inline({repo: REPO, ref, origin, isGitBillsHost}));
      validReport(report);
      assert.equal(report.ref, ref);
      const share = new URL(report.share_url, origin);
      assert.equal(share.origin, origin);
      assert.equal(share.pathname, `${prefix}/xray`);
      assert.equal(share.searchParams.get('ref'), ref);
      for (const seam of report.seams) {
        for (const key of ['probe_preview_url', 'launch_bounty_url']) {
          assert.ok(seam[key]);
          const url = new URL(seam[key], origin);
          assert.equal(url.origin, origin);
          assert.equal(url.searchParams.get('ref'), ref, key);
          assert.ok(url.pathname.startsWith(prefix + '/'));
        }
      }
    }
  }
});

test('Wave 56 malformed and prohibited referrals are rejected instead of rewritten', async () => {
  for (const ref of ['', 'ab', 'Aaa', '1aa', 'a'.repeat(25), ' abc', 'abc ', 'abc\n',
    'a;echo fail', 'abc&extra=1', 'wallet-dev', 'token-dev', 'ergo-dev', 3, [], {}]) {
    assert.throws(() => X.analyzeManifest(inline({ref})), invalid, String(ref));
    assert.equal((await X.createXrayResponse({query: {preset: 'mcp_agent_stack', ref}})).status, 400, String(ref));
    assert.equal((await X.createXrayResponse({body: inline({ref})})).status, ref === '' ? 200 : 400, String(ref));
  }
});

test('Wave 56 request adapters accept query objects, query strings and URLSearchParams', async () => {
  const fields = {preset: 'mcp_agent_stack', ref: 'scout-56'};
  const encoded = new URLSearchParams(fields);
  const results = [];
  for (const query of [fields, encoded.toString(), encoded]) {
    const res = await X.createXrayResponse({query, format: 'json'});
    assert.equal(res.status, 200, res.body);
    assert.match(header(res.headers, 'Content-Type'), /^application\/json/);
    results.push(res.payload);
  }
  assert.deepEqual(results[0], results[1]);
  assert.deepEqual(results[0], results[2]);
});

test('Wave 56 request adapters accept form, raw JSON and parsed JSON bodies', async () => {
  const fields = inline({ref: 'scout-56'});
  const results = [];
  for (const body of [fields, JSON.stringify(fields), new URLSearchParams(fields).toString()]) {
    const res = await X.createXrayResponse({body, format: 'json'});
    assert.equal(res.status, 200, res.body);
    validReport(res.payload);
    results.push(res.payload);
  }
  assert.deepEqual(results[0], results[1]);
  assert.deepEqual(results[0], results[2]);
});

test('Wave 56 Markdown responses expose the same concise safe report', async () => {
  for (const preset of PRESET_IDS) {
    const res = await X.createXrayResponse({query: {preset}, format: 'markdown'});
    assert.equal(res.status, 200);
    assert.match(header(res.headers, 'Content-Type'), /^text\/markdown/);
    assert.equal(res.body, res.payload.markdown_report);
    cleanText(res.body);
    validReport(res.payload);
  }
});

test('Wave 56 duplicate or unknown parameters and ambiguous input modes receive status 400', async () => {
  const cases = [
    {query: 'preset=mcp_agent_stack&preset=dual_runtime_sdk'},
    {query: 'preset=mcp_agent_stack&ref=abc&ref=def'},
    {query: new URLSearchParams('preset=mcp_agent_stack&preset=mcp_agent_stack')},
    {query: {preset: 'mcp_agent_stack', extra: 'x'}},
    {body: {...inline(), extra: 'x'}},
    {body: new URLSearchParams(inline()).toString() + '&manifest_kind=package_json'},
    {query: {ref: 'abc'}, body: inline({ref: 'def'})},
    {query: {preset: 'mcp_agent_stack'}, body: inline()},
    {query: {preset: 'mcp_agent_stack', repo: REPO}},
    {body: {preset: 'mcp_agent_stack', ...inline()}},
    {query: {preset: 'missing'}},
    {query: {preset: '__proto__'}},
    {query: []}, {query: 4}, {body: []}, {body: 4}, {body: 'null'}, {body: '{invalid'},
    {body: {manifest_kind: 'package_json'}}, {body: {manifest_text: '{}'}},
    {body: inline({manifest_text: 'x'.repeat(32769)})},
    {body: inline({manifest_kind: 'unsupported'})},
  ];
  for (const input of cases) {
    const res = await X.createXrayResponse({...input, format: 'json', fetchImpl: () => assert.fail('invalid request cannot fetch')});
    assert.equal(res.status, 400, JSON.stringify(input).slice(0, 160));
    cleanText(res.body);
    assert.doesNotMatch(res.body, /stack trace|node_modules|private-upstream-message/i);
    assert.equal(header(res.headers, 'Content-Security-Policy'), X.XRAY_CSP);
  }
});

test('Wave 56 repository-only requests require explicit fetch injection', async () => {
  const saved = globalThis.fetch;
  globalThis.fetch = () => assert.fail('request adapter cannot silently enable remote reads');
  try {
    const res = await X.createXrayResponse({query: {repo: REPO}, format: 'json'});
    assert.equal(res.status, 400);
    cleanText(res.body);
  } finally { globalThis.fetch = saved; }
});

test('Wave 56 GitHub reads use fixed content endpoints and stop after two manifests', async () => {
  const calls = [], mixedRepo = 'Acme/DEMO', rootUrl = `https://api.github.com/repos/${mixedRepo}/contents/`;
  const fetchImpl = async (url, options) => {
    calls.push(url);
    assert.equal(options.method, 'GET');
    assert.equal(options.redirect, 'error');
    const headers = new Headers(options.headers);
    assert.equal(headers.has('authorization'), false);
    assert.match(headers.get('accept'), /raw/i);
    if (url === rootUrl + 'package.json') return response(FIXTURES.package_json);
    if (url === rootUrl + 'pyproject.toml') return response(FIXTURES.pyproject_toml);
    assert.fail(`unexpected third request: ${url}`);
  };
  const result = await X.fetchRepoManifests(mixedRepo, {fetchImpl});
  assert.equal(result.repo, mixedRepo);
  assert.equal(result.network_calls_made, 2);
  assert.equal(result.cache_hit, false);
  assert.deepEqual(calls, [rootUrl + 'package.json', rootUrl + 'pyproject.toml']);
  assert.deepEqual(result.manifests, [
    {manifest_kind: 'package_json', manifest_text: FIXTURES.package_json},
    {manifest_kind: 'pyproject_toml', manifest_text: FIXTURES.pyproject_toml},
  ]);
});

test('Wave 56 GitHub fallback skips 404s in the fixed order and returns later supported kinds', async () => {
  const calls = [];
  const fetchImpl = async url => {
    calls.push(url);
    if (url.endsWith('/package.json') || url.endsWith('/pyproject.toml')) return response('not present', 404);
    if (url.endsWith('/Cargo.toml')) return response(FIXTURES.cargo_toml);
    if (url.endsWith('/requirements.txt')) return response(FIXTURES.requirements_txt);
    assert.fail(`unexpected endpoint: ${url}`);
  };
  const result = await X.fetchRepoManifests(REPO, {fetchImpl});
  assert.deepEqual(calls, ['package.json', 'pyproject.toml', 'Cargo.toml', 'requirements.txt'].map(path => ROOT_URL + path));
  assert.deepEqual(result.manifests.map(item => item.manifest_kind), ['cargo_toml', 'requirements_txt']);
  assert.equal(result.network_calls_made, 4);
});

test('Wave 56 a GitHub scan with no supported files returns a safe 404 response', async () => {
  let calls = 0;
  const res = await X.createXrayResponse({query: {repo: REPO}, format: 'json', fetchImpl: async () => {
    calls++;
    return response('private-upstream-message', 404);
  }});
  assert.equal(res.status, 404);
  assert.equal(calls, 4);
  assert.equal(res.body.includes('private-upstream-message'), false);
  cleanText(res.body);
});

test('Wave 56 redirects, failed requests and upstream failures never become manifest content', async () => {
  const implementations = [
    async () => response('private-upstream-message', 302),
    async () => response('private-upstream-message', 500),
    async () => { throw Error('private-upstream-message'); },
    async () => ({ok: true, redirected: true, body: {cancel: async () => {}}}),
  ];
  for (const fetchImpl of implementations) {
    await assert.rejects(X.fetchRepoManifests(REPO, {fetchImpl}), upstream);
    const res = await X.createXrayResponse({query: {repo: REPO}, format: 'json', fetchImpl});
    assert.equal(res.status, 502);
    assert.equal(res.body.includes('private-upstream-message'), false);
    cleanText(res.body);
  }
});

test('Wave 56 remote size cap is 32768 bytes and allows the exact ASCII boundary', async () => {
  const exact = '{}' + ' '.repeat(32766);
  assert.equal(Buffer.byteLength(exact), 32768);
  const result = await X.fetchRepoManifests(REPO, {fetchImpl: async url => url.endsWith('/package.json')
    ? response(exact) : response('missing', 404)});
  assert.equal(result.manifests.length, 1);
  assert.equal(result.manifests[0].manifest_text, exact);
  for (const manifest_text of [exact + ' ', 'é'.repeat(16385)]) {
    assert.ok(manifest_text.length <= 32769);
    assert.ok(Buffer.byteLength(manifest_text, 'utf8') > 32768);
    await assert.rejects(X.fetchRepoManifests(REPO, {fetchImpl: async () => response(manifest_text)}), invalid);
  }
});

test('Wave 56 oversized streamed manifests cancel promptly and report status 400', async () => {
  let cancelled = false, reads = 0, calls = 0;
  const stream = new ReadableStream({
    pull(controller) { reads++; controller.enqueue(new Uint8Array(8192).fill(65)); },
    cancel() { cancelled = true; },
  });
  const res = await X.createXrayResponse({query: {repo: REPO}, format: 'json', fetchImpl: async () => {
    calls++;
    return new Response(stream);
  }});
  assert.equal(res.status, 400);
  assert.equal(cancelled, true);
  assert.ok(reads <= 6, 'reader stops at the first chunk over the byte cap');
  assert.equal(calls, 1, 'oversized files cannot silently fall through to later paths');
  cleanText(res.body);
});

test('Wave 56 five-minute cache has a precise expiry and returns independent results', async t => {
  let time = T0, calls = 0;
  t.mock.method(Date, 'now', () => time);
  const fetchImpl = async url => { calls++; return response(url.endsWith('/package.json') ? FIXTURES.package_json : FIXTURES.pyproject_toml); };
  const first = await X.fetchRepoManifests(REPO, {fetchImpl});
  assert.equal(first.cache_hit, false);
  assert.equal(calls, 2);
  first.manifests[0].manifest_text = 'changed by caller';
  time += 299999;
  const cached = await X.fetchRepoManifests(REPO, {fetchImpl});
  assert.equal(cached.cache_hit, true);
  assert.equal(cached.network_calls_made, 0);
  assert.equal(calls, 2);
  assert.equal(cached.manifests[0].manifest_text, FIXTURES.package_json);
  time++;
  const expired = await X.fetchRepoManifests(REPO, {fetchImpl});
  assert.equal(expired.cache_hit, false);
  assert.equal(expired.network_calls_made, 2);
  assert.equal(calls, 4);
});

test('Wave 56 cache isolates repositories and injected fetch implementations', async () => {
  let firstCalls = 0, secondCalls = 0;
  const firstFetch = async () => { firstCalls++; return response('{}'); };
  const secondFetch = async () => { secondCalls++; return response('{}'); };
  assert.equal((await X.fetchRepoManifests('acme/cache-a', {fetchImpl: firstFetch})).cache_hit, false);
  assert.equal((await X.fetchRepoManifests('acme/cache-b', {fetchImpl: firstFetch})).cache_hit, false);
  assert.equal((await X.fetchRepoManifests('acme/cache-a', {fetchImpl: secondFetch})).cache_hit, false);
  assert.equal(firstCalls, 4);
  assert.equal(secondCalls, 2);
  assert.equal((await X.fetchRepoManifests('ACME/CACHE-A', {fetchImpl: firstFetch})).cache_hit, true);
  assert.equal(firstCalls, 4);
});

test('Wave 56 cache stays bounded to 128 repository entries', async t => {
  t.mock.method(Date, 'now', () => T0);
  let calls = 0;
  const fetchImpl = async () => { calls++; return response('{}'); };
  for (let i = 0; i < 129; i++) await X.fetchRepoManifests(`acme/bounded-${i}`, {fetchImpl});
  assert.equal(calls, 258);
  assert.equal((await X.fetchRepoManifests('acme/bounded-128', {fetchImpl})).cache_hit, true);
  assert.equal(calls, 258);
  const evicted = await X.fetchRepoManifests('acme/bounded-0', {fetchImpl});
  assert.equal(evicted.cache_hit, false);
  assert.equal(calls, 260);
});
