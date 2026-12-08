// Wave 78: GitBills' standalone front door (lib/pilot/gitbills-home.mjs: /, /docs, /pricing and /gitbills-home.js),
// the unified GitBills nav and its header and footer (lib/pilot/product-nav.mjs), the pages' stylesheet
// (public/gitbills-home.css), and the 1200x630 PNG cards (lib/pilot/gitbills-png-og.mjs), decoded here byte by byte.
// Every special character in this file is built from its code point and every private word from pieces, so the file
// is plain ASCII and holds neither.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import {PilotError} from '../lib/pilot/core.mjs';
import {EMPIRICAL_STUDY_DATA} from '../lib/pilot/gitbills-study.mjs';
import {TRIAGE_MAX_LIMIT} from '../lib/pilot/gitbills-triage.mjs';
import {RESERVED_FIRST_SEGMENTS} from '../lib/pilot/gitbills-url-swap.mjs';
import {evaluateDiffPlayground} from '../lib/pilot/gitbills-check.mjs';
import {PRODUCT_NAV, GITBILLS_NAV, productNav, gitBillsNav, renderGitBillsTopHeader, renderGitBillsFooter} from '../lib/pilot/product-nav.mjs';
import {
  GITBILLS_HOME_PROTOCOL, GITBILLS_HOME_SCRIPT_PATH, GITBILLS_HOME_STYLE_PATH, GITBILLS_OG_IMAGE_PATH, GITBILLS_PAGE_PATHS,
  GITBILLS_APP_INSTALL_URL, GITBILLS_PREFLIGHT_COMMAND, GITBILLS_ACTION_USES, GITBILLS_HOME_RESERVED, GITBILLS_AGENTS_SNIPPET,
  GITBILLS_UVX_PROVE_COMMAND, GITBILLS_UVX_PREFLIGHT_COMMAND, GITBILLS_UVX_HOOK_COMMAND,
  GITBILLS_HOMEBREW_TAP_URL, GITBILLS_BREW_INSTALL_COMMAND, GITBILLS_BREW_GH_BILLS_COMMAND,
  GITBILLS_MCP_COMMAND, GITBILLS_MCP_REGISTRY_NAME, GITBILLS_HERMES_PLUGIN_REPO, GITBILLS_HERMES_INSTALL_COMMAND,
  HOME_CSP, HOME_META_CSP, HOME_HEADERS, HOME_JSON_HEADERS, HOME_ERROR_HEADERS, HOME_JSON_ERROR_HEADERS, HOME_REDIRECT_HEADERS, HOME_SCRIPT_HEADERS,
  createGitBillsHomeResponse, createGitBillsDocsResponse, createGitBillsPricingResponse, renderGitBillsHomeClientScript,
  parseGitBillsPageQuery, inspectPathOf,
} from '../lib/pilot/gitbills-home.mjs';
import {
  PNG_OG_PROTOCOL, PNG_OG_WIDTH, PNG_OG_HEIGHT, PNG_OG_TYPE, PNG_OG_MAX_BYTES, PNG_OG_HEADERS, PNG_OG_CHARSET,
  pngOgEtag, pngOgHeaders, pngOgResponse, pngCrc32, cleanPngText,
  renderBrandOgPng, renderReportOgPng, renderPrReceiptPng, renderRepoQueuePng, renderStandingPng,
} from '../lib/pilot/gitbills-png-og.mjs';

const cp = (...codes) => String.fromCodePoint(...codes);
const MIDDOT = cp(0xb7), RARR = cp(0x2192), RSQUO = cp(0x2019), MDASH = cp(0x2014), NDASH = cp(0x2013), ELLIPSIS = cp(0x2026);
const RLO = cp(0x202e), ZWSP = cp(0x200b), LRI = cp(0x2066), CYRILLIC_A = cp(0x430);
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
// The private words the open-source sync refuses, assembled at run time so this file never holds one whole.
const PRIVATE_WORDS = [['Sup', 'erior'], ['valun-muse', '-lab'], ['Muse', ' lab'], ['fitzss/valun', '-app'], ['valun-fix', '-inbox'],
  ['Grok', ' bot'], ['grok', 'bot'], ['valun-', 'tracker'], ['TR', '-14'], ['fitzdoud', '@'], ['anti', 'gravity'], ['bra', 'in/e8dc'],
  ['C:/Users/', 'fitzd'], ['/home/', 'fitzd']].map(parts => parts.join(''));
const privateHit = text => PRIVATE_WORDS.find(w => text.toLowerCase().includes(w.toLowerCase())) ?? null;
const FILES = {
  home: new URL('../lib/pilot/gitbills-home.mjs', import.meta.url),
  png: new URL('../lib/pilot/gitbills-png-og.mjs', import.meta.url),
  nav: new URL('../lib/pilot/product-nav.mjs', import.meta.url),
  css: new URL('../public/gitbills-home.css', import.meta.url),
  test: new URL(import.meta.url),
};
const read = url => fs.readFileSync(url, 'utf8');
const decode = s => s.replace(/&#x([0-9a-f]+);/gi, (_, h) => cp(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => cp(Number(d)))
  .replace(/&middot;/g, MIDDOT).replace(/&rarr;/g, RARR).replace(/&rsquo;/g, RSQUO).replace(/&mdash;/g, MDASH).replace(/&ndash;/g, NDASH)
  .replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
// The page as a reader copies it: keepCodeWhole's no-wrap spans and line-break hints (inside inline code only, however
// many one code holds) add no characters.
const unwrapped = html => html.replace(/<code\b([^>]*)>([\s\S]*?)<\/code>/g, (all, attrs, inner) => `<code${attrs}>${inner.replace(/<span class="nw">|<\/span>|<wbr>/g, '')}</code>`);
const mainOf = html => /<main\b[^>]*>([\s\S]*?)<\/main>/.exec(html)?.[1] ?? '';
// What a reader sees of some HTML: inline tags dropped in place, other tags as a space, entities decoded.
const words = html => decode(unwrapped(html).replace(/<\/?(?:code|a|b|strong|em|span|wbr|del|ins)\b[^>]*>/g, '').replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ').trim();
const wordCount = html => words(html).split(' ').filter(w => /[A-Za-z0-9]/.test(w)).length;
const HOSTS = Object.freeze([
  {name: 'gitbills.com', isGitBillsHost: true, origin: 'https://gitbills.com', prefix: ''},
  {name: 'valun.tech', isGitBillsHost: false, origin: 'https://valun.tech', prefix: '/gitbills'},
]);
const PAGES = Object.freeze([
  {page: 'home', make: createGitBillsHomeResponse, current: '/'},
  {page: 'docs', make: createGitBillsDocsResponse, current: '/docs'},
  {page: 'pricing', make: createGitBillsPricingResponse, current: '/pricing'},
]);
// valun.tech's product nav names Valun's own Zcash page (W74-RT-09); everything else on either host keeps to the words.
const wordsChecked = (body, h, current) => (h.isGitBillsHost ? body : body.split(productNav(current)).join(''));
const meta = (html, attr, name) => new RegExp(`<meta ${attr}="${name.replace(/[:.]/g, '\\$&')}" content="([^"]*)">`).exec(html)?.[1] ?? null;
const ASCII_RE = /^[\x09\x0a\x0d\x20-\x7e]*$/;
// fitzss/gitbills's v0.3.3 tag, read from GitHub (git ls-remote https://github.com/fitzss/gitbills "refs/tags/v0.3.3^{}").
const GITBILLS_V020_COMMIT = '9322594ec3c0b35d3a68bace190cf9f473dfa6e1';
// A workflow added as a new file, as git writes the diff.
const newFileDiff = (file, text) => {
  const lines = text.split('\n');
  return [`diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..1111111', '--- /dev/null', `+++ b/${file}`,
    `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`), ''].join('\n');
};

// ======================================================================================================================
// The nav, the header and the footer
// ======================================================================================================================
test('GITBILLS_NAV: the five standalone routes in order (Wave 83), deeply frozen, every word and path clear of the forbidden list', () => {
  assert.deepEqual(GITBILLS_NAV, [['/', 'Home'], ['/triage', 'Triage'], ['/contributors', 'Standing'], ['/docs', 'Docs'], ['/app', 'Install']]);
  assert.ok(Object.isFrozen(GITBILLS_NAV) && GITBILLS_NAV.every(Object.isFrozen));
  for (const [href, label] of GITBILLS_NAV) {
    assert.doesNotMatch(`${href} ${label}`, FORBIDDEN_RE);
    assert.doesNotMatch(`${href} ${label}`, /valun/i);
    assert.match(href, /^\/[a-z]*$/);
  }
  assert.equal(new Set(GITBILLS_NAV.map(([href]) => href)).size, 5);
  // The pages the nav dropped (Wave 78 had eight links) stay one click away in the front door's footer.
  for (const href of ['/pricing', '/report', '/policy']) assert.ok(!GITBILLS_NAV.some(([h]) => h === href) && renderGitBillsFooter().includes(`href="${href}"`), href);
  const html = gitBillsNav('/docs');
  assert.equal(html, GITBILLS_NAV.map(([href, label]) => `<a href="${href}"${href === '/docs' ? ' aria-current="page"' : ''}>${label}</a>`).join(` ${MIDDOT} `));
  assert.equal((html.match(/aria-current/g) ?? []).length, 1);
  assert.equal((gitBillsNav('').match(/aria-current/g) ?? []).length, 0);
  assert.doesNotMatch(html, FORBIDDEN_RE);
  // Every nav page's first segment is one the inspect redirect never sends to, so no repository name can shadow it.
  for (const [href] of GITBILLS_NAV.filter(([href]) => href !== '/')) assert.ok(GITBILLS_HOME_RESERVED.includes(href.slice(1)), href);
});

test('PRODUCT_NAV is unchanged: Valun\'s fourteen links as Wave 75 left them', () => {
  assert.deepEqual(PRODUCT_NAV, [['/', 'Home'], ['/gate', 'PR Gate'], ['/triage', 'Triage'], ['/study', 'Study'], ['/check', 'Diff X-Ray'],
    ['/circulate', 'Circulate'], ['/houses', 'Houses'], ['/tasks', 'Micro-Tasks'], ['/bond', 'Bonded PRs'], ['/tab', 'Agent Tabs'],
    ['/coop', 'Compute Co-op'], ['/zcash', 'Zcash'], ['/network', 'Network'], ['/start', 'Start']]);
  assert.ok(Object.isFrozen(PRODUCT_NAV) && PRODUCT_NAV.every(Object.isFrozen));
  assert.equal((productNav('/gate').match(/aria-current/g) ?? []).length, 1);
});

test('renderGitBillsTopHeader and renderGitBillsFooter: the same chrome on every GitBills page; no Valun on gitbills.com', () => {
  for (const current of ['/', '/docs', '/pricing', '/radar', '']) {
    const header = renderGitBillsTopHeader(current);
    assert.equal(header, `<header class="top gb-top"><a class="brand gb-brand" href="/">GitBills</a><nav aria-label="Main">${gitBillsNav(current)}</nav></header>`);
    assert.equal(renderGitBillsTopHeader(current, {isGitBillsHost: true}), header);
    assert.doesNotMatch(header, /valun/i);
    assert.doesNotMatch(header, FORBIDDEN_RE);
    const vt = renderGitBillsTopHeader(current, {isGitBillsHost: false});
    assert.ok(vt.includes(`<nav aria-label="Main">${productNav(current)}</nav>`) && vt.includes('>Valun</a>'));
  }
  const footer = renderGitBillsFooter();
  assert.equal(footer, renderGitBillsFooter({isGitBillsHost: true}));
  assert.doesNotMatch(footer, /valun/i);
  assert.doesNotMatch(footer, FORBIDDEN_RE);
  for (const href of ['/docs', '/report', '/pricing', '/triage', '/check', '/policy', '/contributors', '/app', 'https://github.com/fitzss/gitbills']) assert.ok(footer.includes(`href="${href}"`), href);
  const vt = renderGitBillsFooter({isGitBillsHost: false});
  assert.ok(vt.includes('Signed receipts follow the open Valun specification.'));
  assert.equal((vt.match(/Valun/g) ?? []).length, 1, 'one honest attribution line on valun.tech, none on gitbills.com');
  for (const href of ['/gitbills/docs', '/gitbills/pricing', '/gitbills/contributors', '/radar', '/study', '/app']) assert.ok(vt.includes(`href="${href}"`), href);
  assert.doesNotMatch(vt, FORBIDDEN_RE);
});

// ======================================================================================================================
// The pages: HTML and JSON on both hosts
// ======================================================================================================================
test('every page on both hosts: 200 HTML under its own CSP, site.css then gitbills-home.css, one external script, no inline style or script', () => {
  assert.match(HOME_CSP, /script-src 'self'/);
  assert.match(HOME_CSP, /style-src 'self'/);
  assert.match(HOME_CSP, /frame-ancestors 'none'/);
  assert.match(HOME_CSP, /form-action 'self'/);
  assert.doesNotMatch(HOME_CSP, /unsafe-inline|unsafe-eval/);
  assert.equal(HOME_META_CSP, HOME_CSP.replace(" frame-ancestors 'none';", ''));
  assert.doesNotMatch(HOME_META_CSP, /frame-ancestors/);
  assert.deepEqual(HOME_HEADERS, {'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': HOME_CSP, 'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer', 'Cache-Control': 'public, max-age=300'});
  for (const frozen of [HOME_HEADERS, HOME_JSON_HEADERS, HOME_ERROR_HEADERS, HOME_JSON_ERROR_HEADERS, HOME_REDIRECT_HEADERS, HOME_SCRIPT_HEADERS, GITBILLS_PAGE_PATHS, GITBILLS_HOME_RESERVED]) assert.ok(Object.isFrozen(frozen));
  for (const h of HOSTS) {
    for (const {page, make, current} of PAGES) {
      const r = make('', {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
      const label = `${page} on ${h.name}`;
      assert.equal(r.status, 200, label);
      assert.equal(r.headers, HOME_HEADERS, label);
      assert.equal(r.payload.protocol, GITBILLS_HOME_PROTOCOL);
      const html = r.body;
      assert.ok(html.startsWith('<!doctype html>'), label);
      assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="${HOME_META_CSP.replace(/'/g, '&#39;')}">`), label);
      const sheets = [...html.matchAll(/<link rel="stylesheet" href="([^"]+)">/g)].map(m => m[1]);
      assert.deepEqual(sheets, ['/site.css', GITBILLS_HOME_STYLE_PATH], label);
      assert.deepEqual([...html.matchAll(/<script\b[^>]*>/g)].map(m => m[0]), [`<script src="${GITBILLS_HOME_SCRIPT_PATH}" defer>`], label);
      assert.doesNotMatch(html, /<style\b/i, label);
      assert.doesNotMatch(html, /\sstyle\s*=/i, label);
      assert.doesNotMatch(html, /\son[a-z]+\s*=/i, label);
      assert.doesNotMatch(html, /javascript:/i, label);
      assert.ok(html.includes(renderGitBillsTopHeader(current, {isGitBillsHost: h.isGitBillsHost})), `${label}: the shared header`);
      assert.ok(html.includes(renderGitBillsFooter({isGitBillsHost: h.isGitBillsHost})), `${label}: the shared footer`);
      assert.equal((html.match(/<main\b/g) ?? []).length, 1, label);
      assert.equal((html.match(/<h1\b/g) ?? []).length, 1, label);
      assert.doesNotMatch(wordsChecked(html, h, current), FORBIDDEN_RE, label);
      assert.equal(privateHit(html), null, label);
      // every external link opens without a referrer or an opener
      for (const m of html.matchAll(/<a\b[^>]*href="(https?:[^"]+)"[^>]*>/g)) assert.match(m[0], /rel="noopener noreferrer"/, `${label}: ${m[1]}`);
    }
  }
});

test('brand purity: on gitbills.com no page names Valun, not in <main>, not in the footer, not in the icon or the JSON', () => {
  for (const {page, make} of PAGES) {
    const r = make('', {origin: 'https://gitbills.com', isGitBillsHost: true});
    assert.doesNotMatch(mainOf(r.body), /valun/i, `${page}: main`);
    assert.doesNotMatch(r.body, /valun/i, `${page}: the whole page`);
    assert.doesNotMatch(r.body, /favicon\.svg/, `${page}: GitBills' own tab icon`);
    assert.match(r.body, /<link rel="icon" href="data:image\/svg\+xml,[^"]+" type="image\/svg\+xml">/);
    const json = make('format=json', {origin: 'https://gitbills.com', isGitBillsHost: true});
    assert.doesNotMatch(json.body, /valun/i, `${page}: JSON`);
    assert.doesNotMatch(json.body, FORBIDDEN_RE, `${page}: JSON`);
  }
});

test('the home page: hero, inspect form, samples, the URL swap as a diff, prove and preflight, Diff X-Ray link, four ways in, Voss FAQ, under 525 words', () => {
  const r = createGitBillsHomeResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true});
  const html = unwrapped(r.body);
  const main = mainOf(html);
  const D = EMPIRICAL_STUDY_DATA.cohort3_blind_holdout;
  const n = wordCount(main);
  assert.ok(n < 525, `the home page's main content is ${n} words`);
  assert.ok(n > 120, `and says enough: ${n} words`);
  assert.ok(main.includes('<p class="gb-eyebrow">GitBills &middot; Zero-checkout PR receipts &amp; execution proofs &middot; MIT</p>'));
  assert.ok(main.includes('<h1 id="gb-title">A clean bill of health for pull requests.</h1>'));
  // the holdout's figures are cited accurately in the Skeptic's FAQ
  assert.equal(D.total_prs, 100);
  assert.equal(D.maintainer_rejected_prs, 50);
  assert.equal(D.diff_structure.passed_diff_check.rejected, 50);
  const lede = words(/<p class="gb-lede">([\s\S]*?)<\/p>/.exec(main)[1]);
  assert.equal(lede, `AI made opening a PR free; reviewing one still costs maintainer hours. Swap hub for bills on any GitHub PR, repo, or @username `
    + `to see 14-rule diff security, AGENTS.md policy compliance, and real cross-repo merge history ${MDASH} `
    + 'or run uvx gitbills prove locally to prove your test fails on base and passes on HEAD.');
  assert.ok(main.includes('<a href="/report">100-PR blind holdout</a>'));
  // the inspect form: a plain GET to / that the script enhances
  const form = /<form class="gb-inspect"[^>]*>/.exec(main)[0];
  assert.match(form, /method="get"/);
  assert.match(form, /action="\/"/);
  assert.match(form, /data-gb-inspect/);
  assert.match(form, /data-gb-prefix=""/);
  const input = /<input class="gb-inspect-input"[^>]*>/.exec(main)[0];
  assert.match(input, /name="q"/);
  assert.match(input, /placeholder="owner\/repo\/pull\/123, owner\/repo, or @username \(or paste any github\.com URL\)"/);
  assert.match(input, /required/);
  assert.ok(main.includes('<button class="gb-btn gb-btn-primary" type="submit">Inspect Live &rarr;</button>'));
  assert.ok(main.includes('<label class="gb-sr" for="gb-q">'), 'the input has a label');
  assert.match(main, /<p class="gb-inspect-error" id="gb-q-error" aria-live="polite" hidden>/);
  for (const [href, label] of [['/mitmproxy/mitmproxy/pull/8284', 'mitmproxy#8284'], ['/ghostty-org/ghostty', 'ghostty-org/ghostty'],
    ['/contributors/thomass-dev', '@thomass-dev'], ['/report', '100-PR blind holdout']]) {
    assert.ok(main.includes(`<a class="gb-pill" href="${href}">${label}</a>`), href);
  }
  // the URL swap: hub struck out, bills added
  assert.ok(main.includes('<code>git<del>hub</del>.com/owner/repo/pull/42</code>'));
  assert.ok(main.includes('<code>git<ins>bills</ins>.com/owner/repo/pull/42</code>'));
  assert.ok(main.includes('Replace <strong>hub</strong> with <strong>bills</strong> on any public'));
  // install, prove and preflight
  assert.equal(GITBILLS_APP_INSTALL_URL, 'https://github.com/apps/gitbills-pr-gate/installations/new');
  assert.ok(main.includes(`<a class="gb-btn gb-btn-primary gb-btn-lg" href="${GITBILLS_APP_INSTALL_URL}" rel="noopener noreferrer">Install GitHub App (Free, Zero YAML)</a>`));
  assert.equal(GITBILLS_UVX_PROVE_COMMAND, 'uvx gitbills prove -- pytest tests/test_fix.py');
  assert.ok(main.includes(`<code>${GITBILLS_UVX_PROVE_COMMAND}</code><button class="gb-copy" type="button" data-copy="${GITBILLS_UVX_PROVE_COMMAND}" hidden>Copy</button>`));
  assert.equal(GITBILLS_PREFLIGHT_COMMAND, 'npx --yes github:fitzss/gitbills#v0.3.3 preflight');
  assert.ok(main.includes(`<code>${GITBILLS_PREFLIGHT_COMMAND}</code><button class="gb-copy" type="button" data-copy="${GITBILLS_PREFLIGHT_COMMAND}" hidden>Copy</button>`));
  // Wave 82: the same preflight from PyPI, beside it
  assert.equal(GITBILLS_UVX_PREFLIGHT_COMMAND, 'uvx gitbills preflight');
  assert.ok(main.includes(`<code>${GITBILLS_UVX_PREFLIGHT_COMMAND}</code><button class="gb-copy" type="button" data-copy="${GITBILLS_UVX_PREFLIGHT_COMMAND}" hidden>Copy</button>`));
  assert.ok(main.includes('href="https://gitbills.com/github.user.js" rel="noopener noreferrer">Add inline receipts on github.com</a>'));
  assert.ok(main.includes('Paste a raw diff in the <a href="/check">Diff X-Ray sandbox</a>.'));
  assert.ok(main.indexOf(GITBILLS_UVX_PROVE_COMMAND) < main.indexOf(GITBILLS_UVX_PREFLIGHT_COMMAND));
  assert.ok(main.indexOf(GITBILLS_UVX_PREFLIGHT_COMMAND) < main.indexOf(GITBILLS_PREFLIGHT_COMMAND), 'uvx sits above the long npx command');
  // the four ways in, each with what it does and the command or snippet it means
  const titles = [...main.matchAll(/<h3 id="gb-role-[a-z-]+">([^<]+)<\/h3>/g)].map(m => decode(m[1]));
  assert.deepEqual(titles, ['Maintainers', 'Executable AGENTS.md', 'Newcomers & Scouts', 'Coding Agents & MCP']);
  assert.ok(main.includes(`Sort your newest ${TRIAGE_MAX_LIMIT} open pull requests into Ready, Needs Vouch, Batch and Attention.`), 'the triage\'s own limit');
  for (const s of ['<code>/gitbills vouch &lt;sha&gt;</code>', '<code>/gitbills vouch &lt;sha&gt; --scout</code>', 'past 22% rejected co-signs',
    'No org badge required.', `<code>${GITBILLS_MCP_COMMAND}</code>`, 'Claude Code, Cursor, OpenAI Codex or Windsurf',
    '<section class="gb-skeptic"', 'What GitBills isn&rsquo;t']) assert.ok(main.includes(s), s);
  assert.equal((main.match(/<div class="gb-faq-item">/g) ?? []).length, 5, 'five Voss Skeptic FAQ items');
  assert.ok(!main.includes('Reviewer Share'), 'bounty/funded-merge splits stay off the front door');
  assert.doesNotMatch(words(main), /underwriter|\bcarry\b|\bavals?\b|reciprocal|scout's line/i, 'plain words, no bill-of-exchange jargon');
  assert.ok(main.includes(`<pre class="gb-snippet"><code>${GITBILLS_AGENTS_SNIPPET}</code></pre>`));
  assert.equal(GITBILLS_AGENTS_SNIPPET.split('\n').length, 4, 'a four-line AGENTS.md block');
  assert.equal(GITBILLS_AGENTS_SNIPPET.split('\n')[0], '## Pull requests from agents');
});

test('the home page\'s head: canonical, Open Graph and X card on the PNG brand card, per host', () => {
  for (const h of HOSTS) {
    const r = createGitBillsHomeResponse('', {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
    const canonical = h.isGitBillsHost ? h.origin : `${h.origin}/gitbills/overview`;
    assert.ok(r.body.includes(`<link rel="canonical" href="${canonical}">`), h.name);
    assert.equal(meta(r.body, 'property', 'og:url'), canonical);
    assert.equal(meta(r.body, 'property', 'og:image'), `${h.origin}/og/gitbills.png`);
    assert.equal(meta(r.body, 'property', 'og:image:type'), 'image/png');
    assert.equal(meta(r.body, 'property', 'og:image:width'), '1200');
    assert.equal(meta(r.body, 'property', 'og:image:height'), '630');
    assert.equal(meta(r.body, 'name', 'twitter:card'), 'summary_large_image');
    assert.equal(meta(r.body, 'name', 'twitter:image'), `${h.origin}/og/gitbills.png`);
    assert.equal(GITBILLS_OG_IMAGE_PATH, '/og/gitbills.png');
    assert.ok(meta(r.body, 'property', 'og:image:alt').length > 20);
    assert.equal(r.payload.canonical_url, canonical);
    assert.equal(r.payload.og_image_url, `${h.origin}/og/gitbills.png`);
  }
  // valun.tech: the form posts back to the page's own path there and the swap goes under /gitbills/
  const vt = unwrapped(createGitBillsHomeResponse('', {origin: 'https://valun.tech', isGitBillsHost: false}).body);
  assert.match(vt, /<form class="gb-inspect" method="get" action="\/gitbills\/overview"[^>]*data-gb-prefix="\/gitbills"/);
  assert.ok(vt.includes('<a class="gb-pill" href="/gitbills/ghostty-org/ghostty">ghostty-org/ghostty</a>'));
  assert.deepEqual(GITBILLS_PAGE_PATHS, {home: {gitbills: '/', valun: '/gitbills/overview'}, docs: {gitbills: '/docs', valun: '/gitbills/docs'},
    pricing: {gitbills: '/pricing', valun: '/gitbills/pricing'}});
  // an untrusted origin never reaches the page
  for (const origin of ['https://evil.example/path', 'javascript:alert(1)', 'http://gitbills.com', ' https://x.example"><script>', 42]) {
    const r = createGitBillsHomeResponse('', {origin, isGitBillsHost: true});
    assert.equal(r.payload.origin, 'https://gitbills.com', String(origin));
    assert.doesNotMatch(r.body, /evil\.example|<script>|x\.example/);
  }
});

test('the home page as JSON: gitbills-home/1, the same content, ASCII only, for any origin', () => {
  for (const h of HOSTS) {
    const r = createGitBillsHomeResponse('format=json', {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
    assert.equal(r.status, 200);
    assert.equal(r.headers, HOME_JSON_HEADERS);
    assert.equal(r.headers['Access-Control-Allow-Origin'], '*');
    assert.match(r.body, ASCII_RE);
    const j = JSON.parse(r.body);
    assert.deepEqual(j, r.payload);
    assert.equal(j.protocol, 'gitbills-home/1');
    assert.equal(j.page, 'home');
    assert.equal(j.brand, 'GitBills');
    assert.equal(j.eyebrow, `GitBills ${MIDDOT} Zero-checkout PR receipts & execution proofs ${MIDDOT} MIT`);
    assert.equal(j.headline, 'A clean bill of health for pull requests.');
    assert.deepEqual(j.evidence, {blind_holdout_prs: 100, rejected_prs: 50, rejected_passed_diff_only_check: 50, repos: 25,
      source_url: `${h.origin}/study`, report_url: `${h.origin}${h.isGitBillsHost ? '/report' : '/gitbills/report'}`});
    assert.equal(j.inspect.field, 'q');
    assert.equal(j.inspect.method, 'GET');
    assert.equal(j.inspect.action, h.isGitBillsHost ? '/' : '/gitbills/overview');
    assert.deepEqual(j.inspect.samples.map(s => s.path), [`${h.prefix}/mitmproxy/mitmproxy/pull/8284`, `${h.prefix}/ghostty-org/ghostty`,
      h.isGitBillsHost ? '/contributors/thomass-dev' : '/gitbills/contributors/thomass-dev',
      h.isGitBillsHost ? '/report' : '/gitbills/report']);
    assert.deepEqual(j.url_swap, {rule: 'Replace hub with bills on any public GitHub PR, repo, or @username.', from: 'github.com/owner/repo/pull/42', to: 'gitbills.com/owner/repo/pull/42'});
    assert.deepEqual(j.install, {label: 'Install GitHub App (Free, Zero YAML)', url: GITBILLS_APP_INSTALL_URL});
    assert.equal(j.preflight.command, GITBILLS_PREFLIGHT_COMMAND);
    assert.equal(j.preflight.prove_command, GITBILLS_UVX_PROVE_COMMAND);
    assert.equal(j.skeptic_faq.length, 5);
    assert.deepEqual(j.audiences.map(a => a.id), ['maintainers', 'agents_md', 'scouts', 'agents']);
    assert.ok(j.audiences.every(a => !a.summary.includes('`')), 'plain text in the JSON');
    assert.equal(j.persisted, false);
    assert.doesNotMatch(r.body, FORBIDDEN_RE);
    assert.equal(privateHit(r.body), null);
  }
  // format=html and an empty format are the page
  assert.equal(createGitBillsHomeResponse('format=html').body, createGitBillsHomeResponse('').body);
  assert.equal(createGitBillsHomeResponse('format=').body, createGitBillsHomeResponse(undefined).body);
});

test('the App option: a valid slug names the install link, anything else keeps the public gitbills-pr-gate App', () => {
  const urlOf = app => createGitBillsHomeResponse('format=json', {app}).payload.install.url;
  assert.equal(urlOf({appSlug: 'gitbills-staging'}), 'https://github.com/apps/gitbills-staging/installations/new');
  assert.equal(urlOf({app_slug: 'gitbills-two'}), 'https://github.com/apps/gitbills-two/installations/new');
  for (const app of [{}, null, undefined, {appSlug: 'Bad Slug'}, {appSlug: 'x/../y'}, {appSlug: 'token-app'}, {appSlug: 'wallet'}, {appSlug: 42}, 'gitbills']) {
    assert.equal(urlOf(app), GITBILLS_APP_INSTALL_URL, JSON.stringify(app ?? null));
  }
  assert.equal(createGitBillsPricingResponse('format=json', {app: {appSlug: 'gitbills-staging'}}).payload.install.url, 'https://github.com/apps/gitbills-staging/installations/new');
  assert.equal(createGitBillsDocsResponse('format=json', {app: {appSlug: 'gitbills-staging'}}).payload.github_app.install_url, 'https://github.com/apps/gitbills-staging/installations/new');
});

test('/docs: the six sections, the eight AGENTS.md directives, CLI and Action, the agent integrations and the public APIs', () => {
  const r = createGitBillsDocsResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true});
  const html = unwrapped(r.body);
  const ids = ['url-swap', 'app', 'agents-md', 'cli', 'agents', 'api'];
  for (const id of ids) {
    assert.ok(html.includes(`<section class="gb-doc" id="${id}"`), id);
    assert.ok(html.includes(`<li><a href="#${id}">`), `${id} in the table of contents`);
  }
  assert.ok(html.includes('<h1 id="gb-docs-title">GitBills docs</h1>'));
  // 1. the URL swap
  assert.ok(html.includes('<a href="/fastapi/fastapi"><code>gitbills.com/fastapi/fastapi</code></a>'));
  assert.ok(html.includes('<a href="/vitejs/vite/pull/24292"><code>gitbills.com/vitejs/vite/pull/24292</code></a>'));
  // 2. the App and vouches (no Reviewer Share, no Review Credits / work-bill, no require_bond)
  for (const c of ['/gitbills vouch &lt;40-hex-sha&gt;', '/gitbills vouch &lt;40-hex-sha&gt; --scout', '/gitbills unvouch', '/gitbills reject-slop']) {
    assert.ok(html.includes(`<code>${c}</code>`), c);
  }
  assert.ok(html.includes(`href="${GITBILLS_APP_INSTALL_URL}"`));
  assert.ok(html.includes('<p id="co-signs">Co-signs (<code>--scout</code>): a contributor with standing in other repositories can co-sign a clean newcomer pull request'));
  assert.ok(html.includes('more than 22% of them were rejected as slop, their co-signing stops automatically, for good.'));
  assert.ok(!html.includes('Reviewer Share') && !html.includes('work-bill') && !html.includes('Review Credits') && !html.includes('require_bond'));
  assert.ok(html.includes('data-copy="uvx gitbills prove -- pytest"') && html.includes('data-copy="gh bills prove -- pytest"') && html.includes('gitbills_prove'));
  // 3. AGENTS.md: the heading, the copyable snippet, the eight directives with their defaults
  assert.ok(html.includes('<code>## Pull requests from agents</code>'));
  assert.ok(html.includes(`data-copy="${GITBILLS_AGENTS_SNIPPET}"`));
  const directives = [...html.matchAll(/<tr><th scope="row"><code>([a-z_]+)<\/code><\/th>/g)].map(m => m[1]);
  assert.deepEqual(directives, ['agents', 'max_open_prs_per_author', 'max_diff_lines', 'require_linked_issue', 'require_disclosure', 'require_tests_for_code',
    'commercial_vendor_prs', 'scout_vouches']);
  const j = createGitBillsDocsResponse('format=json').payload;
  assert.deepEqual(j.agents_md.directives.map(d => [d.key, d.default]), [['agents', 'allowed_with_preflight'], ['max_open_prs_per_author', 'no cap'],
    ['max_diff_lines', 'no cap'], ['require_linked_issue', 'false'], ['require_disclosure', 'false'], ['require_tests_for_code', 'false'],
    ['commercial_vendor_prs', 'require_vouch'], ['scout_vouches', 'allow']]);
  assert.deepEqual(j.agents_md.directives[0].values, ['welcome', 'allowed_with_preflight', 'vouch_required', 'maintainers_only']);
  // 4. the CLI, Homebrew tap, pre-push hook and the Action
  for (const sub of ['preflight', 'triage owner/repo', 'policy owner/repo', 'standing LOGIN']) assert.ok(html.includes(`data-copy="npx --yes github:fitzss/gitbills#v0.3.3 ${sub}"`), sub);
  assert.ok(html.includes('data-copy="uvx gitbills preflight"') && html.includes('also runs as <code>uvx gitbills &lt;command&gt;</code>.'), 'PyPI too');
  assert.equal(GITBILLS_UVX_HOOK_COMMAND, 'uvx gitbills hook install');
  assert.ok(html.includes(`data-copy="${GITBILLS_UVX_HOOK_COMMAND}"`) && html.includes('pre-push git hook'));
  assert.deepEqual([GITBILLS_HOMEBREW_TAP_URL, GITBILLS_BREW_INSTALL_COMMAND, GITBILLS_BREW_GH_BILLS_COMMAND],
    ['https://github.com/fitzss/homebrew-tap', 'brew install fitzss/tap/gitbills', 'brew install fitzss/tap/gh-bills']);
  assert.ok(html.includes(`<a href="${GITBILLS_HOMEBREW_TAP_URL}" rel="noopener noreferrer"><code>fitzss/homebrew-tap</code></a>`));
  assert.ok(html.includes(`data-copy="${GITBILLS_BREW_INSTALL_COMMAND}"`) && html.includes(`data-copy="${GITBILLS_BREW_GH_BILLS_COMMAND}"`));
  assert.equal(GITBILLS_ACTION_USES, `fitzss/gitbills@${GITBILLS_V020_COMMIT}`);
  assert.ok(html.includes(`      - uses: fitzss/gitbills@${GITBILLS_V020_COMMIT}   # v0.3.3`));
  assert.deepEqual([j.action.uses, j.action.release], [`fitzss/gitbills@${GITBILLS_V020_COMMIT}`, 'v0.3.3']);
  // 5. the agents: the MCP server for each client, the Hermes plugin (official catalog) and skill, OpenClaw, the Claude Code hook
  assert.ok(html.includes('<h2 id="agents-title">MCP, Hermes, OpenClaw and Claude Code</h2>'));
  assert.deepEqual(j.integrations.map(i => i.id), ['mcp', 'hermes', 'openclaw', 'claude_code']);
  assert.deepEqual(j.mcp, {command: 'uvx gitbills mcp', registry_name: 'io.github.fitzss/gitbills', transport: 'stdio'});
  assert.deepEqual([GITBILLS_MCP_COMMAND, GITBILLS_MCP_REGISTRY_NAME, GITBILLS_HERMES_PLUGIN_REPO, GITBILLS_HERMES_INSTALL_COMMAND],
    ['uvx gitbills mcp', 'io.github.fitzss/gitbills', 'fitzss/hermes-plugin-gitbills', 'hermes plugins install gitbills']);
  for (const copy of ['uvx gitbills mcp', 'claude mcp add gitbills -- uvx gitbills mcp', 'hermes plugins install gitbills',
    'hermes skills install fitzss/gitbills']) {
    assert.ok(html.includes(`data-copy="${copy}"`), copy);
  }
  assert.equal(j.integrations.find(i => i.id === 'hermes').command, 'hermes plugins install gitbills');
  assert.ok(html.includes('<code>io.github.fitzss/gitbills</code>') && html.includes('<code>fitzss/hermes-plugin-gitbills</code>'));
  const mcp = j.integrations[0];
  assert.deepEqual(mcp.snippets.map(s => s.label), ['Claude Code', 'Cursor (.cursor/mcp.json) and Windsurf (mcp_config.json)', 'OpenAI Codex (~/.codex/config.toml)']);
  assert.deepEqual(JSON.parse(mcp.snippets[1].text), {mcpServers: {gitbills: {command: 'uvx', args: ['gitbills', 'mcp']}}});
  assert.equal(mcp.snippets[2].text, '[mcp_servers.gitbills]\ncommand = "uvx"\nargs = ["gitbills", "mcp"]');
  assert.ok(html.includes('<h3>OpenClaw</h3>') && html.includes('ClawHub') && html.includes('<h3>Claude Code hook</h3>') && html.includes('<code>PreToolUse</code>'));
  // 6. the public JSON and PNG
  for (const path of ['/owner/repo/pull/123?format=json', '/og/pr/owner/repo/123.png', '/pilot/v1/gate/triage-repo', '/api/v1/policy/owner/repo',
    '/contributors/LOGIN?format=json', '/og/gitbills.png']) assert.ok(html.includes(`<code>https://gitbills.com${path}</code>`), path);
  assert.deepEqual(j.sections.map(s => s.id), ids);
  assert.equal(j.page, 'docs');
  assert.equal(j.canonical_url, 'https://gitbills.com/docs');
  // on valun.tech the swap examples go under /gitbills/, the API addresses stay gitbills.com's
  const vt = unwrapped(createGitBillsDocsResponse('', {origin: 'https://valun.tech', isGitBillsHost: false}).body);
  assert.ok(vt.includes('<a href="/gitbills/fastapi/fastapi">'));
  assert.ok(vt.includes('<code>https://gitbills.com/api/v1/policy/owner/repo</code>'));
  assert.ok(vt.includes('<link rel="canonical" href="https://valun.tech/gitbills/docs">'));
});

test('the CLI and the Action run the v0.3.3 release: npx the tag, uses: its full commit, and the workflow grades clean in the site\'s Diff X-Ray', () => {
  // Every gitbills install on every page, both hosts, HTML and JSON: never main's HEAD, never a movable tag in uses:.
  for (const h of HOSTS) {
    for (const {page, make} of PAGES) {
      for (const format of ['', 'format=json']) {
        const r = make(format, {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
        const text = format ? r.body : decode(unwrapped(r.body));
        assert.doesNotMatch(text, /github:fitzss\/gitbills(?!#v0\.3\.3\b)/, `${h.name} ${page} ${format}: npx runs the release tag`);
        assert.doesNotMatch(text, /fitzss\/gitbills@(?![0-9a-f]{40}\b)/, `${h.name} ${page} ${format}: uses: pins a full commit`);
      }
    }
  }
  // The release's own workflow (its docs/github-action.md), the commit filled in: pull_request_target, so a pull request
  // cannot replace the gate; a comment run only for a vouch (either name holds ' vouch '); no checkout, no run: step.
  const yaml = createGitBillsDocsResponse('format=json').payload.action.workflow;
  assert.deepEqual(yaml.split('\n').filter(l => /^\s*(?:-\s*)?uses:/.test(l)), [`      - uses: fitzss/gitbills@${GITBILLS_V020_COMMIT}   # v0.3.3`]);
  assert.match(yaml, /^on:\n {2}pull_request_target:\n {4}types: \[opened, synchronize, reopened, edited\]\n {2}issue_comment:\n/m);
  assert.doesNotMatch(yaml, /^on: pull_request$|^ {2}pull_request:/m);
  assert.ok(yaml.includes("    if: github.event_name != 'issue_comment' || (github.event.issue.pull_request && contains(github.event.comment.body, ' vouch '))"));
  assert.doesNotMatch(yaml, /checkout|\brun:/);
  // The site's own Diff X-Ray, on the workflow added where a maintainer saves it: clean, risk A, no signal. The form
  // /docs showed before (on: pull_request, uses: a tag) was blocked there.
  const r = evaluateDiffPlayground({diff: newFileDiff('.github/workflows/gitbills.yml', yaml)});
  assert.equal(r.overall_verdict, 'clean', `${JSON.stringify(r.verdict_reasons)} ${JSON.stringify(r.security.signals)}`);
  assert.deepEqual([r.security.risk_grade, r.security.signal_count, r.slop_gate.slop_detected], ['A', 0, false]);
  const before = ['name: GitBills', 'on: pull_request', 'permissions:', '  contents: read', 'jobs:', '  gitbills:', '    runs-on: ubuntu-latest',
    '    steps:', '      - uses: fitzss/gitbills@v0.1.0'].join('\n');
  const old = evaluateDiffPlayground({diff: newFileDiff('.github/workflows/gitbills.yml', before)});
  assert.equal(old.overall_verdict, 'blocked_security');
  assert.deepEqual(old.security.signals.map(s => s.rule), ['unpinned_github_action']);
});

test('/pricing: two clean tiers, honest about what is live, zero clearing fees or review bonds, as HTML and JSON', () => {
  const r = createGitBillsPricingResponse('', {origin: 'https://gitbills.com', isGitBillsHost: true});
  const html = unwrapped(r.body);
  const names = [...html.matchAll(/<h2 id="tier-[a-z_]+">([^<]+)<\/h2>/g)].map(m => decode(m[1]));
  assert.deepEqual(names, ['Open Source & Public Repos', 'GitBills Team']);
  const prices = [...html.matchAll(/<span class="gb-price-amount">([^<]+)<\/span>/g)].map(m => decode(m[1]));
  assert.deepEqual(prices, ['$0', '$49']);
  const statuses = [...html.matchAll(/<p class="gb-status [a-z-]+">([^<]+)<\/p>/g)].map(m => m[1]);
  assert.deepEqual(statuses, ['Live', 'Early access']);
  for (const s of ['Unlimited public repository triage', '1-click GitHub App', '<code>/gitbills vouch</code> and <code>--scout</code> co-signing',
    'Local CLI <code>preflight</code> and <code>prove</code> with <code>uvx</code> or <code>npx</code>', 'MCP server for coding agents',
    'Private repositories', 'Slack and Discord', 'SOC 2', 'not self-serve yet']) assert.ok(html.includes(s), s);
  for (const leak of ['clearing fee', 'Reviewer Share', 'review bond', 'Commercial Lanes']) assert.ok(!html.includes(leak), leak);
  assert.doesNotMatch(words(mainOf(html)), /underwriter|\bcarry\b|\bavals?\b|reciprocal|newcomer lines?\b/i, 'plain words');
  assert.equal((html.match(/Install GitHub App/g) ?? []).length, 1, 'one call to action: the live tier');
  const j = createGitBillsPricingResponse('format=json').payload;
  assert.equal(j.currency, 'USD');
  assert.deepEqual(j.tiers.map(t => [t.id, t.price, t.status]), [['open_source', '$0', 'Live'], ['team', '$49', 'Early access']]);
  assert.equal(j.tiers[0].amount_usd, 0);
  assert.equal(j.tiers[1].amount_usd, 49);
});

// ======================================================================================================================
// The query: what each page takes, the inspect redirect, and every way to try to leave the site
// ======================================================================================================================
test('parseGitBillsPageQuery: format and (home) q at most once, link-tracking ignored, anything else invalid_query 400', () => {
  assert.deepEqual(parseGitBillsPageQuery(''), {format: null, q: null});
  assert.deepEqual(parseGitBillsPageQuery('format=json&utm_source=x&fbclid=y&ref=z'), {format: 'json', q: null});
  assert.deepEqual(parseGitBillsPageQuery(new URLSearchParams('q=astral-sh/uv')), {format: null, q: 'astral-sh/uv'});
  assert.deepEqual(parseGitBillsPageQuery({format: 'html'}), {format: 'html', q: null});
  assert.deepEqual(parseGitBillsPageQuery('q=+&format='), {format: null, q: null}, 'an empty value is no value');
  const refused = (query, page = 'home') => assert.throws(() => parseGitBillsPageQuery(query, {page}),
    e => e instanceof PilotError && e.code === 'invalid_query' && e.status === 400, `${page}: ${JSON.stringify(String(query))}`);
  for (const q of ['evil=1', 'format=xml', 'format=json&format=html', 'q=a/b&q=c/d', `q=${'a'.repeat(301)}`, 'q=a%0Ab/c', `q=a${encodeURIComponent(RLO)}b/c`,
    'x'.repeat(1025), `format=json${String.fromCharCode(0)}`, 42, ['format', 'json'], new Map()]) refused(q);
  refused(Object.defineProperty({}, 'format', {get: () => 'json', enumerable: true}));
  refused({format: ['json']});
  for (const page of ['docs', 'pricing']) {
    refused('q=astral-sh/uv', page);
    refused('limit=3', page);
    assert.deepEqual(parseGitBillsPageQuery('format=json&utm_campaign=x', {page}), {format: 'json', q: null});
  }
});

const REDIRECTS = Object.freeze([
  ['astral-sh/uv', '/astral-sh/uv'],
  ['  astral-sh/uv  ', '/astral-sh/uv'],
  ['astral-sh/uv#23505', '/astral-sh/uv/pull/23505'],
  ['astral-sh/uv/pull/7', '/astral-sh/uv/pull/7'],
  ['astral-sh/uv/pulls/7', '/astral-sh/uv/pull/7'],
  ['https://github.com/astral-sh/uv', '/astral-sh/uv'],
  ['https://github.com/astral-sh/uv/', '/astral-sh/uv'],
  ['https://github.com/astral-sh/uv.git', '/astral-sh/uv'],
  ['https://github.com/astral-sh/uv/pulls', '/astral-sh/uv'],
  ['https://github.com/astral-sh/uv/pull/42', '/astral-sh/uv/pull/42'],
  ['https://github.com/astral-sh/uv/pull/42/', '/astral-sh/uv/pull/42'],
  ['https://github.com/astral-sh/uv/pull/42/files', '/astral-sh/uv/pull/42'],
  ['https://github.com/astral-sh/uv/pull/42/commits', '/astral-sh/uv/pull/42'],
  ['https://github.com/astral-sh/uv/pull/42#issuecomment-1', '/astral-sh/uv/pull/42'],
  ['https://github.com/astral-sh/uv/pull/42?w=1', '/astral-sh/uv/pull/42'],
  ['http://www.github.com/astral-sh/uv', '/astral-sh/uv'],
  ['github.com/ghostty-org/ghostty', '/ghostty-org/ghostty'],
  ['HTTPS://GitHub.com/BurntSushi/ripgrep', '/BurntSushi/ripgrep'],
  ['https://gitbills.com/fastapi/fastapi/pull/9', '/fastapi/fastapi/pull/9'],
  ['owner.name/repo_name-2', '/owner.name/repo_name-2'],
  ['astral-sh/uv/', '/astral-sh/uv'],
  ['astral-sh/uv/pull/42/', '/astral-sh/uv/pull/42'],
  ['https://github.com/astral-sh/uv/pull/42/changes', '/astral-sh/uv/pull/42'],
  ['https://github.com/astral-sh/uv/pull/42/commits/0123456', '/astral-sh/uv/pull/42'],
  ['https://github.com/astral-sh/uv/issues/1', '/astral-sh/uv/pull/1'],
  ['https://github.com/astral-sh/uv/tree/main', '/astral-sh/uv'],
  ['https://github.com/astral-sh/uv/blob/main/README.md', '/astral-sh/uv'],
]);
const USER_REDIRECTS = Object.freeze([
  ['simonw', '/simonw', '/gitbills/contributors/simonw'],
  ['@simonw', '/simonw', '/gitbills/contributors/simonw'],
  ['https://github.com/simonw', '/simonw', '/gitbills/contributors/simonw'],
  ['https://github.com/@thomass-dev/', '/thomass-dev', '/gitbills/contributors/thomass-dev'],
]);
const REFUSED = Object.freeze([
  'https://evil.com/a/b', 'http://evil.com/a/b', '//evil.com', '//evil.com/a/b', '///evil.com/a', '/\\evil.com/a', '\\\\evil.com\\a\\b', 'https:evil.com/a/b',
  'https://github.com.evil.com/a/b', 'https://evil.com/github.com/a/b', 'https://github.com@evil.com/a/b', 'https://user@github.com/a/b',
  'https://gitbills.com.evil.com/a/b', 'https://github.com:443/a/b', 'https://evil.com/?github.com/a/b', '%2F%2Fevil.com/a', 'javascript:alert(1)',
  'data:text/html,x', 'owner/..', '../x', './x', '../../etc/passwd', 'owner/.', 'https://github.com/../x', 'https://github.com/a/../../b',
  'a//b', 'owner/repo/extra', 'owner', 'https://github.com/owner', '/owner/repo', '/simonw', 'owner/repo#0', 'owner/repo#00', 'owner/repo#12345678', 'owner/repo/pull/0', 'owner/repo/pull/x',
  '-owner/repo', 'owner/-repo', '-simonw', 'simonw-', 'own er/repo', 'owner/re po', `owner/repo${ZWSP}`, `${CYRILLIC_A}stral-sh/uv`, `astral-sh/uv${LRI}`, 'owner/repo%0a',
  'docs', '@docs', 'https://github.com/docs', 'docs/x', 'pricing/x', 'contributors/x', 'policy/x', 'overview/x', 'api/v1', 'og/pr', 'pilot/v1', 'gitbills/x', '.well-known/x', 'triage/x', 'app/x',
  `${'a'.repeat(40)}/repo`, `owner/${'r'.repeat(101)}`, `${'a'.repeat(301)}`, 'github.com', 'https://github.com/', '',
]);
const SAFE_LOCATION_RE = /^\/(?:(?:gitbills\/)?[A-Za-z0-9_.][A-Za-z0-9_.-]{0,38}\/[A-Za-z0-9_.][A-Za-z0-9_.-]{0,99}(?:\/pull\/[1-9][0-9]{0,6})?|(?:gitbills\/contributors\/)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)$/;

test('q= without the script: a public repository, pull request, or @username answers 302 to its swapped path on this host, written from its parts', () => {
  for (const h of HOSTS) {
    for (const [input, path] of REDIRECTS) {
      const r = createGitBillsHomeResponse(new URLSearchParams([['q', input]]), {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
      const want = `${h.prefix}${path}`;
      assert.equal(r.status, 302, `${h.name}: ${input}`);
      assert.equal(r.location, want, `${h.name}: ${input}`);
      assert.equal(r.headers.Location, want);
      assert.equal(r.headers['Cache-Control'], 'no-store');
      assert.equal(r.body, '');
      assert.equal(r.payload, null);
      assert.match(r.location, SAFE_LOCATION_RE);
      // with format=json too: the redirect wins, the JSON is for the page itself
      assert.equal(createGitBillsHomeResponse(new URLSearchParams([['q', input], ['format', 'json']]), {origin: h.origin, isGitBillsHost: h.isGitBillsHost}).location, want);
    }
    for (const [input, gbPath, vtPath] of USER_REDIRECTS) {
      const r = createGitBillsHomeResponse(new URLSearchParams([['q', input]]), {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
      const want = h.isGitBillsHost ? gbPath : vtPath;
      assert.equal(r.status, 302, `${h.name}: ${input}`);
      assert.equal(r.location, want, `${h.name}: ${input}`);
      assert.match(r.location, SAFE_LOCATION_RE);
    }
  }
  assert.deepEqual(HOME_REDIRECT_HEADERS, {'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store'});
});

test('q= can never leave the site: other hosts, schemes, protocol-relative and backslash forms, dot segments and reserved names are 400s that echo nothing', () => {
  for (const h of HOSTS) {
    for (const input of REFUSED) {
      const r = createGitBillsHomeResponse(new URLSearchParams([['q', input]]), {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
      if (input === '') {
        assert.equal(r.status, 200, 'an empty q is the page');
        continue;
      }
      assert.equal(r.status, 400, `${h.name}: ${JSON.stringify(input)}`);
      assert.equal(r.headers.Location, undefined);
      assert.equal(r.location, undefined);
      assert.deepEqual(r.error, {code: 'invalid_query', message: 'Use only format=html or format=json and q= (owner/repo, owner/repo#123, @username, or a github.com repository, pull request, or profile address), each at most once.'});
      assert.equal(r.headers, HOME_ERROR_HEADERS);
      assert.match(r.body, /<meta name="robots" content="noindex">/);
      assert.ok(!r.body.includes('evil'), `${input}: nothing of the input is echoed`);
      assert.doesNotMatch(wordsChecked(r.body, h, ''), FORBIDDEN_RE);
      const j = createGitBillsHomeResponse(new URLSearchParams([['q', input], ['format', 'json']]), {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
      assert.equal(j.status, 400);
      assert.equal(j.headers, HOME_JSON_ERROR_HEADERS);
      assert.deepEqual(JSON.parse(j.body), {error: 'invalid_query', message: r.error.message});
    }
  }
  // inspectPathOf itself: null for each, and never a path from a bad prefix or a missing reserved list
  for (const input of REFUSED) assert.equal(inspectPathOf(input, '', [...GITBILLS_HOME_RESERVED]), null, JSON.stringify(input));
  assert.equal(inspectPathOf('astral-sh/uv', '//evil.com', [...GITBILLS_HOME_RESERVED]), null);
  assert.equal(inspectPathOf('astral-sh/uv', 'https://evil.com', [...GITBILLS_HOME_RESERVED]), null);
  assert.equal(inspectPathOf('astral-sh/uv', '', null), null);
  assert.equal(inspectPathOf(42, '', []), null);
  // the reserved list: the URL swap's names and this wave's pages, less a name the word list holds (the client script
  // carries the list); such an owner goes to its swapped path, where the URL swap's own reserved check answers 404
  for (const name of RESERVED_FIRST_SEGMENTS) assert.equal(GITBILLS_HOME_RESERVED.includes(name), !FORBIDDEN_RE.test(name), name);
  for (const name of ['docs', 'pricing', 'contributors', 'policy', 'overview']) assert.ok(GITBILLS_HOME_RESERVED.includes(name), name);
  assert.ok(GITBILLS_HOME_RESERVED.every(name => name === name.toLowerCase() && !FORBIDDEN_RE.test(name)));
  const left = RESERVED_FIRST_SEGMENTS.filter(name => FORBIDDEN_RE.test(name));
  assert.ok(left.length >= 1, 'valun.tech keeps such a route');
  for (const name of left) assert.equal(inspectPathOf(`${name}/x`, '', [...GITBILLS_HOME_RESERVED]), `/${name}/x`);
});

test('q= fuzz: any input is refused or becomes one local path of validated parts (seeded, 8000 cases)', () => {
  let seed = 0x9e3779b9;
  const rand = () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return (seed >>> 0) / 4294967296; };
  const pick = list => list[Math.floor(rand() * list.length)];
  // free-form junk
  const parts = ['/', '//', '\\', ':', '@', '.', '..', '#', '?', '%2f', 'github.com', 'gitbills.com', 'evil.com', 'https://', 'http:', 'pull', 'pulls', '1', '0', '42',
    'owner', 'repo', '-x', '.git', ' ', 'www.', 'docs', 'api', 'files', '%', '&', '=', cp(0x2215), cp(0xff0f), MIDDOT];
  // and address-shaped inputs, so that many are valid
  const heads = ['', '', 'https://', 'http://www.', 'github.com/', 'https://github.com/', 'https://gitbills.com/', 'HTTPS://GITHUB.COM/', '//', 'https://evil.com/',
    'https://github.com.evil.com/', 'https://github.com@evil.com/', '\\\\', '/'];
  const owners = ['owner', 'a.b', 'a_b', 'A-1', '-x', '..', '.', 'docs', 'api', 'og', 'x'.repeat(39), 'x'.repeat(40), 'own er', `ow${ZWSP}ner`];
  const repos = ['repo', 'r.git', 'x-y', '..', '.', '-r', 'r'.repeat(100), 'r'.repeat(101), 're/po'];
  const tails = ['', '', '/', '#1', '#0', '#9999999', '#10000000', '/pull/2', '/pulls/3', '/pull/0', '/files', '/pull/9/files', '/pull/9/checks', '?x=1', '#frag',
    '//', '/pull/1?a=b', '/pull/1#c', '/issues/1', '/tree/main', '/pulls'];
  let accepted = 0;
  for (let i = 0; i < 8000; i++) {
    let s;
    if (i % 2) {
      s = '';
      for (let k = 0, n = 1 + Math.floor(rand() * 9); k < n; k++) s += pick(parts);
    } else s = `${pick(heads)}${pick(owners)}/${pick(repos)}${pick(tails)}`;
    const path = inspectPathOf(s, rand() < 0.5 ? '' : '/gitbills', [...GITBILLS_HOME_RESERVED]);
    if (path === null) continue;
    accepted++;
    assert.match(path, SAFE_LOCATION_RE, JSON.stringify(s));
    // a same-origin path whatever the input named: never protocol-relative, never a backslash, never a dot segment
    assert.ok(!path.startsWith('//') && !path.includes('\\') && !/\/\.\.?(?:\/|$)/.test(path), JSON.stringify(s));
    assert.equal(new URL(path, 'https://gitbills.com').origin, 'https://gitbills.com', JSON.stringify(s));
  }
  assert.ok(accepted > 100, `many fuzzed inputs are valid addresses: ${accepted}`);
});

test('unknown parameters and bad formats: 400 invalid_query on every page, HTML or JSON, never cached', () => {
  for (const {page, make} of PAGES) {
    for (const query of ['evil=1', 'format=xml', `format=${encodeURIComponent('<script>')}`, 'format=html&format=html']) {
      const r = make(query);
      assert.equal(r.status, 400, `${page}: ${query}`);
      assert.equal(r.error.code, 'invalid_query');
      assert.equal(r.headers, HOME_ERROR_HEADERS);
      assert.doesNotMatch(r.body, /<script>|evil/);
      assert.match(r.body, /<meta name="robots" content="noindex">/);
    }
    // a refused query that asked for JSON gets its refusal as JSON
    for (const query of ['evil=1&format=json', 'format=json&format=json', 'format=json&limit=3']) {
      const j = make(query);
      assert.equal(j.status, 400, `${page}: ${query}`);
      assert.equal(j.headers, HOME_JSON_ERROR_HEADERS);
      assert.equal(JSON.parse(j.body).error, 'invalid_query');
    }
    // a refused query's page still keeps every rule: one script, no inline style, nothing forbidden, no Valun on gitbills.com
    const html = make('evil=1').body;
    assert.doesNotMatch(html, /<style\b|\sstyle=|\son[a-z]+=/i);
    assert.doesNotMatch(html, /valun/i);
    assert.doesNotMatch(html, FORBIDDEN_RE);
  }
  // a query object with a getter is refused without the getter ever running
  let called = false;
  const r = createGitBillsHomeResponse({get format() { called = true; return 'json'; }});
  assert.equal(r.status, 400);
  assert.equal(called, false);
});

// ======================================================================================================================
// The client script: the same function decides on both sides
// ======================================================================================================================
function runClient(prefix) {
  const listeners = {};
  const input = {value: '', attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; }, focus() {},
    addEventListener(type, fn) { listeners[`input:${type}`] = fn; }};
  const error = {hidden: true};
  const attrs = {'data-gb-error': 'gb-q-error', 'data-gb-prefix': prefix};
  const form = {getAttribute: k => attrs[k] ?? null, querySelector: () => input, addEventListener(type, fn) { listeners[`form:${type}`] = fn; }};
  const button = {hidden: true, textContent: 'Copy', getAttribute: () => GITBILLS_PREFLIGHT_COMMAND, addEventListener(type, fn) { listeners[`button:${type}`] = fn; }};
  const document = {querySelector: sel => (sel === 'form[data-gb-inspect]' ? form : null), querySelectorAll: () => [button], getElementById: id => (id === 'gb-q-error' ? error : null)};
  const assigned = [];
  const context = vm.createContext({document, navigator: {}, window: {location: {assign: p => assigned.push(p)}, setTimeout: () => 0}});
  vm.runInContext(renderGitBillsHomeClientScript(), context, {filename: 'gitbills-home.js'});
  const submit = value => {
    input.value = value;
    assigned.length = 0;
    error.hidden = true;
    let prevented = false;
    listeners['form:submit']({preventDefault() { prevented = true; }});
    assert.ok(prevented, 'the script always handles the submit itself');
    return {path: assigned[0] ?? null, errorShown: !error.hidden, invalid: input.attrs['aria-invalid'] ?? null};
  };
  return {submit, button, listeners, input, error};
}

test('/gitbills-home.js: the inspect form navigates exactly where the server would redirect, or says what it takes', () => {
  assert.equal(GITBILLS_HOME_SCRIPT_PATH, '/gitbills-home.js');
  assert.deepEqual(HOME_SCRIPT_HEADERS, {'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=300', 'X-Content-Type-Options': 'nosniff'});
  for (const h of HOSTS) {
    const client = runClient(h.prefix);
    assert.equal(client.button.hidden, false, 'the copy button shows once the script runs');
    for (const input of [...REDIRECTS.map(([i]) => i), ...USER_REDIRECTS.map(([i]) => i), ...REFUSED.filter(Boolean)]) {
      const server = createGitBillsHomeResponse(new URLSearchParams([['q', input]]), {origin: h.origin, isGitBillsHost: h.isGitBillsHost});
      const got = client.submit(input);
      assert.equal(got.path, server.status === 302 ? server.location : null, `${h.name}: ${JSON.stringify(input)}`);
      assert.equal(got.errorShown, server.status !== 302);
      assert.equal(got.invalid, server.status !== 302 ? 'true' : null);
    }
    client.listeners['input:input']();
    assert.equal(client.error.hidden, true, 'typing clears the error');
  }
  // a prefix attribute the page did not write falls back to the root
  assert.equal(runClient('https://evil.com').submit('astral-sh/uv').path, '/astral-sh/uv');
  // the copy button without a clipboard says so
  const client = runClient('');
  client.listeners['button:click']();
  assert.equal(client.button.textContent, 'Copy failed');
  // the script itself: no network, no storage, no HTML from text, nothing forbidden
  const js = renderGitBillsHomeClientScript();
  assert.equal(js, renderGitBillsHomeClientScript());
  assert.match(js, ASCII_RE);
  assert.doesNotMatch(js, /fetch\(|XMLHttpRequest|WebSocket|sendBeacon|localStorage|sessionStorage|document\.cookie|innerHTML|outerHTML|insertAdjacentHTML|eval\(|new Function/);
  assert.doesNotMatch(js, FORBIDDEN_RE);
  assert.doesNotMatch(js, /valun/i);
  assert.equal(privateHit(js), null);
});

// ======================================================================================================================
// The stylesheet
// ======================================================================================================================
test('public/gitbills-home.css: scoped to GitBills pages, the spec palette, no import, no remote resource, nothing forbidden', () => {
  const css = read(FILES.css);
  assert.match(css, ASCII_RE);
  assert.doesNotMatch(css, /@import|url\(|expression\(|behavior:|-moz-binding|javascript:/i);
  assert.doesNotMatch(css, /:root|@font-face/, 'site.css\'s tokens and fonts are used as they are');
  for (const hex of ['#07090e', '#101520', '#1e293b', '#3ddc97', '#f59e0b', '#ef4444', '#f8fafc', '#94a3b8']) assert.ok(css.includes(hex), hex);
  // every rule's selectors are scoped: .gb (the body class), a .gb- class, or html:has(> body.gb); @media blocks hold the same
  const body = css.replace(/\/\*[\s\S]*?\*\//g, '');
  const selectors = [...body.matchAll(/(?:^|})\s*([^{}@]+?)\s*\{/g)].map(m => m[1].trim()).filter(s => s && !/^(?:from|to|\d+%)$/.test(s));
  assert.ok(selectors.length > 60, `rules found: ${selectors.length}`);
  for (const group of selectors) {
    for (const sel of group.split(',').map(s => s.trim())) assert.match(sel, /^(?:\.gb\b|\.gb-|html:has\(> body\.gb\))/, sel);
  }
  assert.doesNotMatch(css, FORBIDDEN_RE);
  assert.doesNotMatch(css, /valun/i);
  assert.equal(privateHit(css), null);
  assert.equal(GITBILLS_HOME_STYLE_PATH, '/gitbills-home.css');
});

// ======================================================================================================================
// The PNG cards, decoded
// ======================================================================================================================
const CRC_TABLE = (() => {
  const t = [];
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t.push(c >>> 0);
  }
  return t;
})();
const crc32 = buf => {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
const SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
// A strict decoder of exactly what the cards may be: IHDR, PLTE, IDAT..., IEND, every CRC checked.
function decodePng(buf) {
  assert.ok(Buffer.isBuffer(buf), 'a Buffer');
  assert.deepEqual([...buf.subarray(0, 8)], SIGNATURE, 'the PNG signature');
  const chunks = [];
  let at = 8;
  while (at < buf.length) {
    const length = buf.readUInt32BE(at);
    const type = buf.toString('latin1', at + 4, at + 8);
    const data = buf.subarray(at + 8, at + 8 + length);
    const crc = buf.readUInt32BE(at + 8 + length);
    assert.equal(crc, crc32(buf.subarray(at + 4, at + 8 + length)), `${type} CRC`);
    assert.equal(crc, pngCrc32(buf.subarray(at + 4, at + 8 + length)), `${type} CRC (the module's own)`);
    chunks.push({type, data, crc});
    at += 12 + length;
  }
  assert.equal(at, buf.length, 'nothing after IEND');
  const types = chunks.map(c => c.type);
  assert.equal(types[0], 'IHDR');
  assert.equal(types[1], 'PLTE');
  assert.equal(types.at(-1), 'IEND');
  assert.ok(types.slice(2, -1).length >= 1 && types.slice(2, -1).every(t => t === 'IDAT'), `chunks: ${types.join(' ')}`);
  const iend = chunks.at(-1);
  assert.equal(iend.data.length, 0);
  assert.equal(iend.crc, 0xae426082, 'IEND\'s fixed CRC');
  const ihdr = chunks[0].data;
  assert.equal(ihdr.length, 13);
  const width = ihdr.readUInt32BE(0), height = ihdr.readUInt32BE(4);
  assert.deepEqual([width, height, ihdr[8], ihdr[9], ihdr[10], ihdr[11], ihdr[12]], [1200, 630, 8, 3, 0, 0, 0], 'IHDR: 1200x630, 8-bit indexed, no interlace');
  const plte = chunks[1].data;
  assert.ok(plte.length >= 3 && plte.length <= 768 && plte.length % 3 === 0, `PLTE of ${plte.length} bytes`);
  const palette = [];
  for (let i = 0; i < plte.length; i += 3) palette.push([plte[i], plte[i + 1], plte[i + 2]]);
  const raw = zlib.inflateSync(Buffer.concat(chunks.filter(c => c.type === 'IDAT').map(c => c.data)));
  assert.equal(raw.length, 630 * (1 + 1200), 'the scanlines, exactly');
  for (let y = 0; y < height; y++) assert.equal(raw[y * 1201], 0, `scanline ${y}: filter None`);
  let maxIndex = 0;
  for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) maxIndex = Math.max(maxIndex, raw[y * 1201 + 1 + x]);
  assert.ok(maxIndex < palette.length, `every pixel names a palette entry (${maxIndex} < ${palette.length})`);
  const pixel = (x, y) => palette[raw[y * 1201 + 1 + x]];
  return {width, height, palette, raw, pixel, types};
}
const hexRgb = hex => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16));
const RGB = Object.freeze({bg: hexRgb('#07090e'), card: hexRgb('#101520'), border: hexRgb('#1e293b'), emerald: hexRgb('#3ddc97'), amber: hexRgb('#f59e0b'),
  crimson: hexRgb('#ef4444'), ink: hexRgb('#f8fafc'), muted: hexRgb('#94a3b8')});
const same = (a, b) => a[0] === b[0] && a[1] === b[1] && a[2] === b[2];
const SHA = '0123456789abcdef0123456789abcdef01234567';
const RECEIPT = Object.freeze({protocol: 'gitbills-pr-receipt/1', repo: 'astral-sh/uv', repo_display: 'astral-sh/uv', pr_number: 23505,
  title: 'Add a --locked check to uv sync', verdict: 'awaiting_maintainer_vouch', author: 'octo-newcomer', head_sha: SHA, lines_added: 128, lines_removed: 14,
  security: {risk_grade: 'A'}, standing: {decision: 'needs_endorsement_or_bond'}, attention_reasons: []});
const CARDS = Object.freeze([
  ['brand', () => renderBrandOgPng()],
  ['report', () => renderReportOgPng()],
  ['receipt ready', () => renderPrReceiptPng({...RECEIPT, verdict: 'ready_for_review'})],
  ['receipt needs vouch', () => renderPrReceiptPng(RECEIPT)],
  ['receipt blocked', () => renderPrReceiptPng({...RECEIPT, verdict: 'attention_required', security: {risk_grade: 'D'}, attention_reasons: ['security_signal']})],
  ['receipt card words', () => renderPrReceiptPng({repo: 'fastapi/fastapi', number: '9', verdict: 'fast_tracked', additions: 1, deletions: 2, security_grade: 'B'})],
  ['receipt garbage', () => renderPrReceiptPng({repo_display: '../../etc', pr_number: -1, title: {toString() { throw new Error('never called'); }}, verdict: 'x', author: '<b>', head_sha: 'zz', lines_added: 'many'})],
  ['receipt nothing', () => renderPrReceiptPng(undefined)],
  ['queue triage', () => renderRepoQueuePng({display: 'ghostty-org/ghostty', summary: {bucket_counts: {attention_required: 3, ready_for_review: 9, batch_triage_bursts_and_vendors: 2, newcomers_awaiting_vouch: 6}}})],
  ['queue plain', () => renderRepoQueuePng({repo: 'astral-sh/uv', ready: 4, needs_vouch: 0, attention: 1})],
  ['queue empty', () => renderRepoQueuePng({repo: 'a/b', ready: 0, needs_vouch: 0, attention: 0})],
  ['queue nothing', () => renderRepoQueuePng(null)],
  ['standing ok', () => renderStandingPng({login: 'octocat', stats: {merged_prs: 42, scouted_merged_prs: 7, adverse_rate: 0.04}, circuit_breaker: {tripped: false}, vouch_line_capacity: 3, open_avals_count: 1})],
  ['standing tripped', () => renderStandingPng({login: 'reviewer-bot[bot]', merged_prs: 3, scouted_merged_prs: 9, circuit_breaker: 'tripped', adverse_rate: 0.4})],
  ['standing nothing', () => renderStandingPng('octocat')],
]);

test('PNG headers and constants: image/png under a sandboxing CSP, CORS *, a SHA-256 ETag of the exact bytes', () => {
  assert.equal(PNG_OG_PROTOCOL, 'gitbills-og-png/1');
  assert.deepEqual([PNG_OG_WIDTH, PNG_OG_HEIGHT, PNG_OG_TYPE, PNG_OG_MAX_BYTES], [1200, 630, 'image/png', 65535]);
  assert.deepEqual(PNG_OG_HEADERS, {'Content-Type': 'image/png', 'Content-Security-Policy': "default-src 'none'; sandbox", 'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=300'});
  assert.ok(Object.isFrozen(PNG_OG_HEADERS));
  const buf = renderBrandOgPng();
  const etag = `"${crypto.createHash('sha256').update(buf).digest('hex')}"`;
  assert.equal(pngOgEtag(buf), etag);
  assert.deepEqual(pngOgHeaders(buf), {...PNG_OG_HEADERS, ETag: etag});
  assert.deepEqual(pngOgResponse(buf), {status: 200, headers: {...PNG_OG_HEADERS, ETag: etag}, body: buf});
  assert.throws(() => pngOgEtag('not bytes'), TypeError);
  assert.equal(pngCrc32(Buffer.from('IEND', 'latin1')), 0xae426082);
  assert.equal(pngCrc32(Buffer.from('123456789', 'latin1')), 0xcbf43926, 'the CRC-32 check value');
});

test('every card: a valid 1200x630 indexed PNG (signature, IHDR, PLTE, IDAT to exact scanlines, IEND, CRCs), under 64 KiB, deterministic', () => {
  for (const [name, render] of CARDS) {
    const buf = render();
    assert.ok(buf.length < 65536, `${name}: ${buf.length} bytes`);
    const png = decodePng(buf);
    assert.deepEqual(png.types.filter(t => !['IHDR', 'PLTE', 'IDAT', 'IEND'].includes(t)), [], `${name}: no text or other chunk`);
    assert.ok(same(png.pixel(3, 300), RGB.bg) && same(png.pixel(1196, 620), RGB.bg), `${name}: the background`);
    const again = render();
    assert.ok(again.equals(buf), `${name}: the same bytes every time`);
    assert.equal(pngOgEtag(again), pngOgEtag(buf));
    assert.doesNotMatch(buf.toString('latin1'), /tEXt|iTXt|zTXt|eXIf|tIME/, `${name}: no metadata`);
  }
});

test('every card renders in under 50 ms (median of five, after one warm-up)', () => {
  for (const [name, render] of CARDS) {
    render();
    const times = [];
    for (let i = 0; i < 5; i++) {
      const t0 = process.hrtime.bigint();
      render();
      times.push(Number(process.hrtime.bigint() - t0) / 1e6);
    }
    times.sort((a, b) => a - b);
    assert.ok(times[2] < 50, `${name}: median ${times[2].toFixed(2)} ms (${times.map(t => t.toFixed(1)).join(', ')})`);
  }
});

test('the cards draw what they say: the accent and pill in the verdict\'s colour, the stacked bar in its buckets\' order', () => {
  const accent = buf => decodePng(buf).pixel(600, 3);
  assert.ok(same(accent(renderBrandOgPng()), RGB.emerald), 'brand: emerald');
  assert.ok(same(accent(renderPrReceiptPng({...RECEIPT, verdict: 'ready_for_review'})), RGB.emerald), 'FAST-TRACKED: emerald');
  assert.ok(same(accent(renderPrReceiptPng(RECEIPT)), RGB.amber), 'CLEAN, NEEDS VOUCH: amber');
  assert.ok(same(accent(renderPrReceiptPng({...RECEIPT, verdict: 'attention_required'})), RGB.crimson), 'BLOCKED: crimson');
  assert.ok(same(accent(renderPrReceiptPng({...RECEIPT, verdict: 'blocked'})), RGB.crimson), 'blocked: crimson');
  assert.ok(same(accent(renderPrReceiptPng({...RECEIPT, verdict: 'something else'})), RGB.border), 'no verdict: neutral');
  // the pill: a run of the verdict's colour down the column just inside its left edge
  for (const [verdict, color] of [['ready_for_review', RGB.emerald], ['awaiting_maintainer_vouch', RGB.amber], ['attention_required', RGB.crimson]]) {
    const png = decodePng(renderPrReceiptPng({...RECEIPT, verdict}));
    let run = 0;
    for (let y = 200; y < 420; y++) run += same(png.pixel(90, y), color) ? 1 : 0;
    assert.ok(run >= 20, `${verdict}: the pill (${run} px)`);
  }
  // the queue's bar: emerald, then amber, then crimson, left to right, sized by the counts
  const q = decodePng(renderRepoQueuePng({repo: 'a/b', ready: 5, needs_vouch: 3, attention: 2}));
  const colors = [];
  for (let x = 70; x < 1130; x++) {
    const c = q.pixel(x, 476);
    const name = same(c, RGB.emerald) ? 'emerald' : same(c, RGB.amber) ? 'amber' : same(c, RGB.crimson) ? 'crimson' : null;
    if (name && colors.at(-1) !== name) colors.push(name);
  }
  assert.deepEqual(colors, ['emerald', 'amber', 'crimson']);
  let emerald = 0;
  for (let x = 56; x < 1144; x++) emerald += same(q.pixel(x, 476), RGB.emerald) ? 1 : 0;
  assert.ok(Math.abs(emerald - 1088 * 0.5) < 30, `half the bar is ready: ${emerald} px`);
  // an empty queue: no bucket colour in the bar
  const empty = decodePng(renderRepoQueuePng({repo: 'a/b', ready: 0, needs_vouch: 0, attention: 0}));
  for (let x = 60; x < 1140; x += 7) assert.ok(![RGB.emerald, RGB.amber, RGB.crimson].some(c => same(empty.pixel(x, 476), c)), `x ${x}`);
});

test('untrusted text never reaches the pixels as written: forbidden words, bidi and invisible characters, and a policy-blocked author', () => {
  const card = extra => renderPrReceiptPng({...RECEIPT, ...extra});
  assert.ok(card({title: 'feat: add wallet token support'}).equals(card({title: 'feat: add [omitted] [omitted] support'})), 'forbidden words are drawn as [omitted]');
  assert.ok(card({title: 'Bitcoin and Lightning via testnet sats'}).equals(card({title: '[omitted] and [omitted] via [omitted] [omitted]'})));
  assert.ok(card({title: `fix${RLO}evil${ZWSP}${LRI} parser`}).equals(card({title: 'fixevil parser'})), 'bidi and zero-width characters are dropped');
  assert.ok(card({title: `Caf${cp(0xe9)} na${cp(0xef)}ve`}).equals(card({title: 'Cafe naive'})), 'accents fold to ASCII');
  assert.ok(card({title: `ship it ${cp(0x1f680)}${cp(0x4e2d)}${cp(0x6587)}`}).equals(card({title: 'ship it'})), 'what the font lacks is dropped');
  assert.ok(!card({title: 'one title'}).equals(card({title: 'another title'})), 'the title is drawn');
  // VOUCHED.td policy block: never the author's login beside it (W77-RT F-6)
  const blocked = {verdict: 'attention_required', standing: {decision: 'blocked_by_vouched_td_policy'}};
  assert.ok(card({...blocked, author: 'alice'}).equals(card({...blocked, author: null})));
  assert.ok(card({verdict: 'attention_required', attention_reasons: ['vouched_td_policy'], author: 'alice'}).equals(card({verdict: 'attention_required', attention_reasons: ['vouched_td_policy'], author: null})));
  assert.ok(!card({author: 'alice'}).equals(card({author: null})), 'otherwise the author is drawn');
  // only GitHub's own forms are shown: a bad login, commit or repository is unknown, never guessed
  assert.ok(card({author: 'not a login!'}).equals(card({author: undefined})));
  assert.ok(card({head_sha: 'abc123'}).equals(card({head_sha: null})));
  assert.ok(card({repo_display: '../../etc', repo: '../../etc'}).equals(card({repo_display: undefined, repo: undefined})));
  assert.ok(card({repo_display: 'tokenizer/token-bucket', repo: undefined}).length < 65536, 'a forbidden word in a repository name is drawn as [omitted]');
  // huge and hostile inputs stay bounded
  const huge = renderPrReceiptPng({...RECEIPT, title: 'x'.repeat(1e6), author: 'a'.repeat(1e5)});
  assert.ok(huge.length < 65536);
  decodePng(huge);
  // the queue: the triage's own shape and plain counts agree (needs a vouch = newcomers + batch triage)
  assert.ok(renderRepoQueuePng({display: 'a/b', summary: {bucket_counts: {ready_for_review: 2, newcomers_awaiting_vouch: 1, batch_triage_bursts_and_vendors: 3, attention_required: 4}}})
    .equals(renderRepoQueuePng({repo: 'a/b', ready: 2, needs_vouch: 4, attention: 4})));
  // standing: tripped and not tripped differ; a non-boolean breaker is unknown
  assert.ok(!renderStandingPng({login: 'a', circuit_breaker: {tripped: true}}).equals(renderStandingPng({login: 'a', circuit_breaker: {tripped: false}})));
  assert.ok(renderStandingPng({login: 'a', circuit_breaker: {tripped: 'yes'}}).equals(renderStandingPng({login: 'a'})));
  assert.ok(renderStandingPng({login: 'wallet-fan'}).equals(renderStandingPng({login: undefined})), 'a login holding a forbidden word is not drawn');
});

test('cleanPngText: bounded, font-only, scrubbed, and no cut ever makes a forbidden word', () => {
  assert.equal(cleanPngText('  hello \n\t world  '), 'hello world');
  assert.equal(cleanPngText(`a${RLO}b${ZWSP}c${String.fromCharCode(7)}d`), 'abcd');
  assert.equal(cleanPngText(`${cp(0x201c)}quoted${cp(0x201d)} ${cp(0x2018)}single${cp(0x2019)} a${NDASH}b${MDASH}c`), '"quoted" \'single\' a-b-c');
  assert.equal(cleanPngText('my wallet holds tokens'), 'my [omitted] holds [omitted]');
  assert.equal(cleanPngText('ERGO and Zcash'), '[omitted] and [omitted]');
  for (const v of [null, undefined, {}, [], true, Symbol('x'), () => 'x', NaN, Infinity]) assert.equal(cleanPngText(v), '', String(v?.toString?.() ?? v));
  assert.equal(cleanPngText(42), '42');
  assert.equal(cleanPngText('abcdefghij', 5), `abcd${ELLIPSIS}`);
  assert.equal([...cleanPngText('x'.repeat(5000), 120)].length, 120);
  // "satsuma" cut to "sats" + an ellipsis would be the whole word sats: the cut is scrubbed too
  for (let max = 1; max <= 12; max++) {
    for (const s of ['satsuma juice', 'tokenizer', 'ergonomic chair', 'the sats', 'a cryptographer']) {
      const out = cleanPngText(s, max);
      assert.doesNotMatch(out, FORBIDDEN_RE, `${s} at ${max}: ${out}`);
      assert.ok([...out].length <= max, `${s} at ${max}: ${out}`);
    }
  }
  // the font: printable ASCII, the ellipsis, the middle dot and the right arrow
  const ascii = Array.from({length: 0x7f - 0x20}, (_, i) => String.fromCharCode(0x20 + i));
  assert.equal(PNG_OG_CHARSET.length, ascii.length + 3);
  for (const ch of [...ascii, ELLIPSIS, MIDDOT, RARR]) assert.ok(PNG_OG_CHARSET.includes(ch), JSON.stringify(ch));
});

// ======================================================================================================================
// The files themselves
// ======================================================================================================================
test('the new files: plain ASCII, no private word, only documented error codes, and none of the phrases lib-wide tests forbid', () => {
  for (const key of ['home', 'png', 'css', 'test']) {
    const text = read(FILES[key]);
    assert.match(text, ASCII_RE, `${key} is plain ASCII`);
    assert.equal(privateHit(text), null, key);
  }
  assert.equal(privateHit(read(FILES.nav)), null);
  const docs = fs.readFileSync(new URL('../docs/PILOT-API.md', import.meta.url), 'utf8');
  for (const key of ['home', 'png', 'nav']) {
    const text = read(FILES[key]);
    for (const m of text.matchAll(/new PilotError\('([a-z_]+)'/g)) assert.ok(docs.includes(`\`${m[1]}`), `${key}: ${m[1]} is documented`);
    assert.doesNotMatch(text, /['"]rate_limited['"]/, `${key}: no rate_limited refusal without retry_after_ms`);
    const code = text.split('\n').filter(l => !/^\s*\/\//.test(l)).join('\n');
    assert.doesNotMatch(code, /usually within|within minutes|up to about 30|5 to 15 minutes|within 15 minutes/, key);
  }
  // the PNG module reads nothing at run time but its own constants
  const png = read(FILES.png);
  assert.doesNotMatch(png, /from 'node:(?:fs|http|https|net|child_process|os)'|process\.env|Date\.now|Math\.random|fetch\(/);
  assert.deepEqual([...png.matchAll(/^import .* from '([^']+)';$/gm)].map(m => m[1]), ['node:zlib', 'node:crypto']);
});
