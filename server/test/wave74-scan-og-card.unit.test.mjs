// Wave 74 (Track 2): the shareable repo queue scorecard, GET /og/scan.svg (lib/pilot/gitbills-scan-og.mjs), and the
// snippets that share a repo scan: buildScanShareSnippets on the server and gitbillsScanShare, its twin for /gate.js.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import vm from 'node:vm';
import {PilotError} from '../lib/pilot/core.mjs';
import {createGateBadgeResponse} from '../lib/pilot/gitbills-gate.mjs';
import {
  SCAN_OG_PROTOCOL, SCAN_OG_TYPE, SCAN_OG_HEADERS, SCAN_OG_ERROR_HEADERS, parseScanOgQuery, renderScanOgSvg,
  createScanOgResponse, scanSvgText, buildScanShareSnippets, scanShareCounts, renderScanShareClientHelper,
} from '../lib/pilot/gitbills-scan-og.mjs';

const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
const MODULE_SOURCE = fs.readFileSync(new URL('../lib/pilot/gitbills-scan-og.mjs', import.meta.url), 'utf8');
const cp = (...points) => String.fromCodePoint(...points);
const ELLIPSIS = cp(0x2026);
const COLORS = Object.freeze({slop: '#ef4444', paused: '#f59e0b', fast: '#3ddc97'});
const TRACK = '#1a2029';
const EYEBROW = 'PULL REQUEST QUEUE · ZERO-CHECKOUT SCAN';
// W74-RT-06: the counts come from the link, and the card says so in its header, its tagline and its label.
const HEADER = 'PREVIEW · COUNTS FROM THIS LINK';
const TAGLINE = 'COUNTS SET BY LINK, NOT VERIFIED · RUN LIVE SCAN';
const LABEL_PREFIX = 'Preview (unverified counts): ';
const GITBILLS_HOSTS = new Set(['gitbills.com', 'www.gitbills.com']);
const isInvalidQuery = err => err instanceof PilotError && err.code === 'invalid_query' && err.status === 400;
// Every refusal answers these same bytes: no caller input is echoed.
const INVALID_BODY = createScanOgResponse('').body;

// What each element may carry: the card is plain shapes and text, nothing that loads, links, runs or styles.
const ALLOWED = Object.freeze({
  svg: new Set(['xmlns', 'width', 'height', 'viewBox', 'role', 'aria-label']),
  rect: new Set(['x', 'y', 'width', 'height', 'rx', 'fill', 'stroke', 'stroke-width']),
  line: new Set(['x1', 'y1', 'x2', 'y2', 'stroke', 'stroke-width']),
  text: new Set(['x', 'y', 'fill', 'font-family', 'font-size', 'font-weight', 'letter-spacing', 'text-anchor', 'textLength', 'lengthAdjust']),
});
const ENTITIES = Object.freeze({amp: '&', lt: '<', gt: '>', quot: '"', apos: "'"});
const decode = s => s.replace(/&(amp|lt|gt|quot|apos);/g, (_, e) => ENTITIES[e]);
const BARE_AMP = /&(?!(?:amp|lt|gt|quot|apos);)/;

// A strict reader for a card: well-formed XML with one <svg> root whose children are only rect, line and text; every
// attribute quoted, allowed for its element and escaped; text without markup and with only the five XML entities.
function readCard(svg) {
  const tag = /<(\/?)([A-Za-z][\w:.-]*)((?:\s+[^\s=/>]+="[^"]*")*)\s*(\/?)>/y;
  const elements = [];
  const open = [];
  let i = 0;
  while (i < svg.length) {
    tag.lastIndex = i;
    const m = tag.exec(svg);
    if (m) {
      const [whole, closing, name, attrText, selfClosing] = m;
      if (closing) {
        assert.ok(!attrText && !selfClosing, `closing tag ${whole}`);
        assert.equal(open.pop()?.name, name, `</${name}> closes what it opened`);
      } else {
        assert.ok(Object.hasOwn(ALLOWED, name), `element <${name}>`);
        if (!elements.length) assert.equal(name, 'svg', 'the root is <svg>');
        else assert.deepEqual(open.map(e => e.name), ['svg'], `<${name}> sits directly in the one root`);
        const attrs = {};
        for (const [, key, value] of attrText.matchAll(/\s+([^\s=/>]+)="([^"]*)"/g)) {
          assert.ok(ALLOWED[name].has(key), `<${name} ${key}=...>`);
          assert.ok(!Object.hasOwn(attrs, key), `one ${key} on <${name}>`);
          assert.ok(!/[<>]/.test(value) && !BARE_AMP.test(value), `${key} is escaped`);
          attrs[key] = decode(value);
        }
        const element = {name, attrs, text: ''};
        elements.push(element);
        if (selfClosing) assert.notEqual(name, 'svg');
        else open.push(element);
      }
      i += whole.length;
      continue;
    }
    const end = svg.indexOf('<', i);
    const chunk = svg.slice(i, end === -1 ? svg.length : end);
    assert.ok(chunk.length, `markup at ${i}: ${svg.slice(i, i + 40)}`);
    assert.ok(!chunk.includes('>') && !BARE_AMP.test(chunk), 'text is escaped');
    if (open.length > 1) open.at(-1).text += decode(chunk);
    else assert.match(chunk, /^\s*$/, 'no loose text in or after the root');
    i += chunk.length;
  }
  assert.equal(open.length, 0, 'every element is closed');
  assert.equal(elements[0]?.name, 'svg');
  return elements;
}

const UNSAFE_CHARS = [...Array(0x20).keys()].filter(c => c !== 10).concat([0x7f, 0x85, 0x9f, 0xad, 0x61c, 0x200b, 0x200d,
  0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x2060, 0x2066, 0x2069, 0xfeff, 0xfffe, 0xffff]).map(c => cp(c));
function assertSafeCard(svg) {
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="[^"<>]+">\n/);
  assert.doesNotMatch(svg, /<script|<style|foreignObject|<image|<use\b|<a\b|href|\sstyle\s*=|\sclass\s*=|\sid\s*=|\son[a-z]+\s*=|javascript:|data:|url\(|<!|<\?/i);
  for (const ch of UNSAFE_CHARS) assert.ok(!svg.includes(ch), `no U+${ch.codePointAt(0).toString(16)}`);
  return readCard(svg);
}

// A card as a reader sees it: its text lines in order, the three tiles, the stacked bar and the title and link lines.
function drawn(query, opts) {
  const res = createScanOgResponse(query, opts);
  assert.equal(res.status, 200, `200 for ${String(query)}: ${res.status === 200 ? '' : res.body}`);
  assert.equal(res.headers, SCAN_OG_HEADERS);
  const elements = assertSafeCard(res.body);
  const texts = elements.filter(e => e.name === 'text');
  const tile = label => {
    const at = texts.findIndex(e => e.text === label);
    assert.ok(at >= 0, `tile ${label}`);
    return {count: texts[at + 1].text, color: texts[at + 1].attrs.fill, of: texts[at + 2].text, caption: texts[at + 3].text};
  };
  const rects = elements.filter(e => e.name === 'rect');
  const t = rects.findIndex(e => e.attrs.fill === TRACK);
  assert.ok(t > 0, 'the bar track');
  const track = rects[t];
  const segments = [];
  for (let j = t + 1; j < rects.length && rects[j].attrs.y === track.attrs.y && rects[j].attrs.height === track.attrs.height; j++) {
    segments.push({fill: rects[j].attrs.fill, x: Number(rects[j].attrs.x), width: Number(rects[j].attrs.width)});
  }
  return {
    body: res.body, root: elements[0].attrs, lines: texts.map(e => e.text),
    title: texts[texts.findIndex(e => e.text === EYEBROW) + 1], link: texts.at(-1),
    tiles: {slop: tile('SLOP BLOCKED'), paused: tile('PAUSED (NEEDS VOUCH)'), fast: tile('FAST-TRACKED')},
    track: {x: Number(track.attrs.x), width: Number(track.attrs.width)}, segments,
  };
}

function assertInvalid(res, why) {
  assert.equal(res.status, 400, why);
  assert.equal(res.headers, SCAN_OG_ERROR_HEADERS, why);
  assert.equal(res.body, INVALID_BODY, why);
}

test('Wave 74 /og/scan.svg: a 1200x630 GitBills card with exact KPI counts, stacked bar and the badges\' sandbox headers', () => {
  assert.equal(SCAN_OG_PROTOCOL, 'gitbills-scan-og/1');
  assert.equal(SCAN_OG_TYPE, 'image/svg+xml; charset=utf-8');
  assert.deepEqual({...SCAN_OG_HEADERS}, {
    'Content-Type': 'image/svg+xml; charset=utf-8',
    'Content-Security-Policy': "default-src 'none'; style-src 'none'; sandbox",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'public, max-age=300',
  });
  assert.ok(Object.isFrozen(SCAN_OG_HEADERS) && Object.isFrozen(SCAN_OG_ERROR_HEADERS));
  assert.equal(SCAN_OG_ERROR_HEADERS['Content-Type'], 'application/json; charset=utf-8');
  assert.equal(SCAN_OG_ERROR_HEADERS['Cache-Control'], 'no-store');
  assert.equal(SCAN_OG_ERROR_HEADERS['Access-Control-Allow-Origin'], '*');

  // The default host is gitbills.com.
  const card = drawn('repo=continuedev/continue&total=8&slop=2&paused=3&fast=3');
  assert.equal(card.root.width, '1200');
  assert.equal(card.root.height, '630');
  assert.equal(card.root.viewBox, '0 0 1200 630');
  assert.equal(card.root.role, 'img');
  assert.equal(card.root['aria-label'], `${LABEL_PREFIX}GitBills PR Gate queue scorecard for continuedev/continue: 8 PRs scanned, 2 slop blocked, `
    + '3 paused for a vouch, 3 fast-tracked');
  assert.deepEqual(card.lines, [
    'G', 'GITBILLS PR GATE', HEADER, EYEBROW,
    'continuedev/continue', '8 PRs scanned · 6 clean diffs · 25% slop rate',
    'SLOP BLOCKED', '2', 'of 8', 'AI slop caught before review',
    'PAUSED (NEEDS VOUCH)', '3', 'of 8', 'Clean diff · waits for a vouch',
    'FAST-TRACKED', '3', 'of 8', 'Clean diff · cleared for review',
    TAGLINE, 'gitbills.com/gate?scan=continuedev/continue',
  ]);
  for (const key of ['slop', 'paused', 'fast']) assert.equal(card.tiles[key].color, COLORS[key], key);
  // 2/3/3 of 8 across the 1040px bar: exactly 260, 390 and 390, left to right with no gap.
  assert.deepEqual(card.track, {x: 80, width: 1040});
  assert.deepEqual(card.segments, [
    {fill: COLORS.slop, x: 80, width: 260}, {fill: COLORS.paused, x: 340, width: 390}, {fill: COLORS.fast, x: 730, width: 390},
  ]);
  // A GitBills card says nothing of Valun, and none of the gate's forbidden words.
  assert.doesNotMatch(card.body, /valun/i);
  assert.doesNotMatch(card.body, FORBIDDEN_RE);
  assert.ok(Buffer.byteLength(card.body) < 24 * 1024);
});

test('Wave 74 /og/scan.svg on valun.tech: Valun brand, unsorted clean PRs left in the track, and the brand parameter', () => {
  const card = drawn('repo=huggingface/transformers&total=10&slop=1&paused=2&fast=3', {isGitBillsHost: false});
  assert.deepEqual(card.lines, [
    'V', 'VALUN PR GATE', HEADER, EYEBROW,
    'huggingface/transformers', '10 PRs scanned · 9 clean diffs · 10% slop rate · 4 not yet sorted',
    'SLOP BLOCKED', '1', 'of 10', 'AI slop caught before review',
    'PAUSED (NEEDS VOUCH)', '2', 'of 10', 'Clean diff · waits for a vouch',
    'FAST-TRACKED', '3', 'of 10', 'Clean diff · cleared for review',
    TAGLINE, 'valun.tech/gate?scan=huggingface/transformers',
  ]);
  assert.equal(card.root['aria-label'], `${LABEL_PREFIX}Valun PR Gate queue scorecard for huggingface/transformers: 10 PRs scanned, 1 slop blocked, `
    + '2 paused for a vouch, 3 fast-tracked, 4 not yet sorted');
  // 104 + 208 + 312 px drawn; the last 416 px of track are the 4 clean PRs the query did not sort.
  assert.deepEqual(card.segments, [
    {fill: COLORS.slop, x: 80, width: 104}, {fill: COLORS.paused, x: 184, width: 208}, {fill: COLORS.fast, x: 392, width: 312},
  ]);
  assert.doesNotMatch(card.body, /gitbills/i);
  assert.doesNotMatch(card.body, FORBIDDEN_RE);

  // brand picks the card on valun.tech; gitbills.com draws GitBills cards only.
  const q = 'repo=acme/sdk&total=8&slop=2&paused=3&fast=3';
  assert.equal(drawn(`${q}&brand=gitbills`, {isGitBillsHost: false}).lines[1], 'GITBILLS PR GATE');
  assert.equal(drawn(`${q}&brand=valun`, {isGitBillsHost: false}).lines[1], 'VALUN PR GATE');
  assert.equal(drawn(`${q}&brand=gitbills`, {isGitBillsHost: true}).lines[1], 'GITBILLS PR GATE');
  assertInvalid(createScanOgResponse(`${q}&brand=valun`, {isGitBillsHost: true}), 'brand=valun on gitbills.com');
  assertInvalid(createScanOgResponse(`${q}&brand=valun`), 'brand=valun on the default host');
  for (const brand of ['GitBills', 'VALUN', 'evil', 'valun.tech', 'gitbills.com', '', ' gitbills', 'gitbills%0A']) {
    for (const isGitBillsHost of [true, false]) {
      assertInvalid(createScanOgResponse(`${q}&brand=${brand}`, {isGitBillsHost}), `brand=${brand}`);
    }
  }

  // Singular forms, and the 0 and 100 edges.
  assert.equal(drawn('repo=acme/sdk&total=1&slop=1').lines[5], '1 PR scanned · 0 clean diffs · 100% slop rate');
  assert.equal(drawn('repo=acme/sdk&total=1&fast=1').lines[5], '1 PR scanned · 1 clean diff · 0% slop rate');
  const empty = drawn('repo=acme/sdk');
  assert.equal(empty.lines[5], '0 PRs scanned · 0 clean diffs');
  assert.deepEqual(empty.segments, []);
  assert.deepEqual([empty.tiles.slop.of, empty.tiles.paused.count, empty.tiles.fast.count], ['of 0', '0', '0']);
  const full = drawn('repo=acme/sdk&total=100&slop=100');
  assert.deepEqual(full.segments, [{fill: COLORS.slop, x: 80, width: 1040}]);
  assert.equal(full.tiles.slop.count, '100');
});

test('Wave 74 /og/scan.svg: counts derive cleanly, and the bar is exact for every scan of up to 9 PRs', () => {
  const counts = q => {
    const {repo, brand, ...rest} = parseScanOgQuery(`repo=acme/sdk&${q}`);
    assert.deepEqual([repo, brand], ['acme/sdk', 'gitbills']);
    return rest;
  };
  assert.deepEqual(counts('total=8&slop=2&paused=3&fast=3'), {total: 8, slop: 2, clean: 6, paused: 3, fast: 3, unsorted: 0});
  assert.deepEqual(counts('slop=2&paused=3&fast=3'), {total: 8, slop: 2, clean: 6, paused: 3, fast: 3, unsorted: 0});
  assert.deepEqual(counts('total=8&slop=2'), {total: 8, slop: 2, clean: 6, paused: 0, fast: 0, unsorted: 6});
  assert.deepEqual(counts('slop=2&clean=6'), {total: 8, slop: 2, clean: 6, paused: 0, fast: 0, unsorted: 6});
  assert.deepEqual(counts('slop=2&clean=6&paused=1&fast=5'), {total: 8, slop: 2, clean: 6, paused: 1, fast: 5, unsorted: 0});
  assert.deepEqual(counts('total=8&slop=2&clean=6&paused=3&fast=3'), {total: 8, slop: 2, clean: 6, paused: 3, fast: 3, unsorted: 0});
  assert.deepEqual(counts('clean=100'), {total: 100, slop: 0, clean: 100, paused: 0, fast: 0, unsorted: 100});
  assert.deepEqual(counts('total=0'), {total: 0, slop: 0, clean: 0, paused: 0, fast: 0, unsorted: 0});
  assert.ok(Object.isFrozen(parseScanOgQuery('repo=acme/sdk')));

  // Uneven shares: largest remainder, ties to the earlier part, never a gap or an overlap.
  assert.deepEqual(drawn('repo=acme/sdk&slop=1&paused=1&fast=1').segments.map(s => s.width), [347, 347, 346]);
  assert.deepEqual(drawn('repo=acme/sdk&slop=1&paused=1&fast=5').segments.map(s => s.width), [149, 148, 743]);

  let cards = 0;
  for (let total = 0; total <= 9; total++) {
    for (let slop = 0; slop <= total; slop++) {
      for (let paused = 0; slop + paused <= total; paused++) {
        for (let fast = 0; slop + paused + fast <= total; fast++) {
          const q = `repo=acme/sdk&total=${total}&slop=${slop}&paused=${paused}&fast=${fast}`;
          const card = drawn(q);
          assert.deepEqual([card.tiles.slop.count, card.tiles.paused.count, card.tiles.fast.count], [slop, paused, fast].map(String), q);
          assert.ok([card.tiles.slop.of, card.tiles.paused.of, card.tiles.fast.of].every(of => of === `of ${total}`), q);
          const want = [['slop', slop], ['paused', paused], ['fast', fast]].filter(([, n]) => n > 0);
          assert.deepEqual(card.segments.map(s => s.fill), want.map(([key]) => COLORS[key]), q);
          let x = card.track.x;
          card.segments.forEach((segment, j) => {
            assert.equal(segment.x, x, `${q}: contiguous`);
            assert.ok(segment.width >= 1 && Math.abs(segment.width - (card.track.width * want[j][1]) / total) < 1, `${q}: within a pixel`);
            x += segment.width;
          });
          if (total && slop + paused + fast === total) assert.equal(x, card.track.x + card.track.width, `${q}: a sorted scan fills the bar`);
          if (slop + paused + fast < total) assert.ok(x < card.track.x + card.track.width, `${q}: unsorted PRs leave track`);
          cards++;
        }
      }
    }
  }
  assert.equal(cards, 715);
});

test('Wave 74 /og/scan.svg refuses hostile, CRLF, bidi and traversal repos with 400 invalid_query', () => {
  const body = JSON.parse(INVALID_BODY);
  assert.deepEqual(Object.keys(body), ['error', 'message', 'protocol']);
  assert.equal(body.error, 'invalid_query');
  assert.equal(body.protocol, SCAN_OG_PROTOCOL);
  // The one refusal serves both hosts: no markup, and no Valun on gitbills.com.
  assert.doesNotMatch(INVALID_BODY, /[<>]|valun/i);

  const HOSTILE = [
    '<script>alert(1)</script>/x', 'acme/"><svg onload=alert(1)>', 'acme/sdk" onload="alert(1)', "acme/sdk'><x",
    `acme/sdk${cp(13, 10)}X-Injected: 1`, `acme/sdk${cp(13, 10)}`, `${cp(13, 10)}acme/sdk`, `acme${cp(10)}/sdk`, `acme/sdk${cp(0)}`,
    `acme/sdk${cp(0x202e)}`, `acme/${cp(0x200b)}sdk`, `${cp(0xfeff)}acme/sdk`, `${cp(0x61c)}acme/sdk`, `acme/sdk${cp(0x2066)}`,
    `acme/s${cp(0xad)}dk`, `acme/sdk${cp(0x85)}`, `acme/sdk${cp(0xfffe)}`, `acme/sdk${cp(0xd800)}`, `${cp(0x430)}cme/sdk`,
    '../etc', '../../etc/passwd', 'acme/..', '../sdk', './sdk', 'acme/.', '..', '.', 'acme/sdk/extra', 'acme', '/sdk', 'acme/',
    '/', '', 'acme\\sdk', 'acme/sdk%00', 'acme/ sdk', ' acme/sdk', 'acme/sdk ', `acme/sdk${cp(9)}`, 'javascript:alert(1)/x',
    'https://github.com/acme/sdk', 'acme/sdk#1', 'acme/sdk?x=1', 'acme/sd&k', 'acme/sdk;', `${'o'.repeat(40)}/sdk`,
    `acme/${'r'.repeat(101)}`,
  ];
  for (const repo of HOSTILE) {
    for (const isGitBillsHost of [true, false]) {
      const params = new URLSearchParams({repo, total: '8', slop: '2', paused: '3', fast: '3'});
      assertInvalid(createScanOgResponse(params, {isGitBillsHost}), JSON.stringify(repo));
    }
    assert.throws(() => renderScanOgSvg({repo, total: 8}), isInvalidQuery, JSON.stringify(repo));
  }
  // The same through a raw query string, which the parser percent-decodes first.
  for (const q of [
    'repo=acme%2F..', 'repo=..%2Fetc', 'repo=%2E%2E/etc', 'repo=acme%2Fsdk%0D%0ASet-Cookie:%20x=1', 'repo=acme/sdk%0A',
    'repo=acme/sdk%E2%80%AE', 'repo=acme/%E2%80%8Bsdk', 'repo=%EF%BB%BFacme/sdk', 'repo=%3Cscript%3Ealert(1)%3C/script%3E/x',
    'repo=acme/sdk%22%20onload%3D%22alert(1)', 'repo=acme/sdk+', 'repo=+acme/sdk', 'repo=acme/sdk%E2%80', 'repo=acme/sdk%',
    'repo=acme%5Csdk', 'repo=acme/sdk%00', 'repo=', 'repo', 'total=8&slop=2', '', '?', '&&&',
  ]) {
    assertInvalid(createScanOgResponse(`${q}&total=8&slop=2&paused=3&fast=3`), q);
    assertInvalid(createScanOgResponse(q), q);
  }
});

test('Wave 74 /og/scan.svg refuses bad and inconsistent counts, unknown and duplicate parameters with 400', () => {
  for (const q of [
    // inconsistent
    'total=5&slop=6', 'total=8&slop=2&paused=3&fast=4', 'total=8&paused=9', 'total=8&fast=9', 'total=8&clean=9',
    'total=8&slop=2&clean=5', 'total=8&slop=2&clean=7', 'slop=2&clean=6&paused=4&fast=3', 'slop=60&paused=50',
    'slop=100&fast=1', 'clean=100&slop=1', 'total=0&slop=1',
    // not a whole number from 0 to 100
    'total=-1', 'slop=-1', 'total=8.5', 'total=8.0', 'total=1e2', 'total=08', 'total=%2B8', 'total=0x10', 'total=101',
    'slop=101', 'total=1000', 'total=%208', 'total=8%20', 'total=', 'slop=', 'total=NaN', 'total=Infinity', `total=${cp(0xff18)}`,
    `total=${cp(0x668)}`, 'total=8%00',
    // duplicate or unknown
    'total=8&total=8', 'slop=1&slop=1', 'repo=acme/sdk', 'brand=gitbills&brand=gitbills', 'foo=1', 'Repo=acme/sdk', 'TOTAL=8',
    'repo[]=acme/sdk', 'utm_source=x', 'callback=alert', 'clean_diffs=6', 'scan=acme/sdk', 'pr=acme/sdk%231',
  ]) {
    assertInvalid(createScanOgResponse(`repo=acme/sdk&${q}`), q);
    assertInvalid(createScanOgResponse(`repo=acme/sdk&${q}`, {isGitBillsHost: false}), q);
  }
  assert.throws(() => parseScanOgQuery('repo=../x'), isInvalidQuery);
  assert.throws(() => renderScanOgSvg('repo=acme/sdk&total=8&slop=9'), isInvalidQuery);

  // Only strings, URLSearchParams and plain objects of strings and finite numbers are queries.
  assertInvalid(createScanOgResponse(`repo=acme/sdk&x=${'y'.repeat(600)}`), 'over 512 characters');
  for (const query of [42, true, ['repo', 'acme/sdk'], new Map([['repo', 'acme/sdk']]), new (class Q { repo = 'acme/sdk'; })(),
    {repo: 'acme/sdk', total: 8.5}, {repo: 'acme/sdk', total: true}, {repo: 'acme/sdk', total: [8]}, {repo: 'acme/sdk', total: NaN},
    {repo: 'acme/sdk', total: {toString: () => '8'}}, {repo: ['acme/sdk']}, {}, null, undefined]) {
    assertInvalid(createScanOgResponse(query), String(query));
  }
  // A failure that is not the caller's query is not dressed up as a 400.
  assert.throws(() => createScanOgResponse({get repo() { throw new Error('boom'); }}), /boom/);
});

test('Wave 74 /og/scan.svg draws real repo names as written, as /og/gate.svg does, and cuts only what cannot fit', () => {
  // The repos the gate's RT65-02 accepts: a repo's own name is its own, even where the gate's prose avoids the word.
  for (const repo of ['huggingface/tokenizers', 'openai/tiktoken', 'pyca/cryptography', 'acme/.github', 'A-Z_0.9/x.y_z-1', 'a/b']) {
    const card = drawn(`repo=${encodeURIComponent(repo)}&total=3&slop=1&paused=1&fast=1`);
    assert.equal(card.title.text, repo);
    assert.equal(card.link.text, `gitbills.com/gate?scan=${repo}`);
    assert.ok(card.root['aria-label'].includes(`for ${repo}:`));
  }
  // A short name keeps its natural width; the longest name GitHub allows is cut, held to the column and named in full
  // in the label.
  const short = drawn('repo=acme/sdk');
  assert.equal(short.title.attrs['font-size'], '58');
  assert.equal(short.title.attrs.textLength, undefined);
  const repo = `${'o'.repeat(39)}/${'n'.repeat(100)}`;
  const long = drawn(`repo=${repo}&total=3&slop=1&paused=1&fast=1`);
  assert.ok(long.title.text.endsWith(ELLIPSIS) && repo.startsWith(long.title.text.slice(0, -1)), long.title.text);
  assert.equal(long.title.attrs['font-size'], '30');
  assert.ok(Number(long.title.attrs.textLength) <= 1040);
  assert.equal(long.title.attrs.lengthAdjust, 'spacing');
  assert.ok(long.link.text.startsWith('gitbills.com/gate?scan=ooo') && long.link.text.endsWith(ELLIPSIS));
  assert.ok(Number(long.link.attrs.textLength) <= 1040);
  assert.ok(long.root['aria-label'].includes(repo));
  assert.ok(Buffer.byteLength(long.body) < 24 * 1024);
});

test('Wave 74 scanSvgText drops control, bidi, invisible and noncharacter code points, then XML-escapes', () => {
  const unsafe = [0x0, 0x7, 0x9, 0xa, 0xd, 0x1b, 0x7f, 0x85, 0x9f, 0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x17b4, 0x180e, 0x200b,
    0x200c, 0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202d, 0x202e, 0x2060, 0x2064, 0x2066, 0x2069, 0x206f, 0x3164,
    0xfdd0, 0xfdef, 0xfe00, 0xfe0f, 0xfeff, 0xffa0, 0xfff9, 0xfffc, 0xfffd, 0xfffe, 0xffff, 0xd800, 0xdfff, 0xe000, 0xf8ff,
    0x1d173, 0x1fffe, 0xe0001, 0xe0041, 0xe0100, 0xf0000, 0x10ffff];
  const visible = 'acme/sdk';
  let mixed = '';
  unsafe.forEach((c, i) => { mixed += cp(c) + visible[i % visible.length]; });
  const expected = unsafe.map((_, i) => visible[i % visible.length]).join('');
  assert.equal(scanSvgText(mixed), expected);
  assert.equal(scanSvgText(`<a href="x" onload='y'>&amp;</a>`), '&lt;a href=&quot;x&quot; onload=&apos;y&apos;&gt;&amp;amp;&lt;/a&gt;');
  // Visible text, astral characters included, is kept as it is.
  const kept = `owner/repo · ${cp(0x2713)} ${cp(0x1f600)} ${cp(0xe9)}${ELLIPSIS}`;
  assert.equal(scanSvgText(kept), kept);
  assert.equal(scanSvgText(null), '');
});

test('Wave 74 /og/scan.svg is pure: same bytes for the same card, no clock, no network, one import', async () => {
  const realFetch = globalThis.fetch;
  const realNow = Date.now;
  let calls = 0;
  globalThis.fetch = async () => { calls++; throw new Error('no network for the scan card'); };
  try {
    const q = 'repo=acme/sdk&total=8&slop=2&paused=3&fast=3';
    const first = createScanOgResponse(q).body;
    Date.now = () => 0;
    for (const query of [
      q, `?${q}`, 'fast=3&paused=3&slop=2&total=8&repo=acme/sdk', 'repo=acme%2Fsdk&total=8&slop=2&paused=3&fast=3',
      new URLSearchParams(q), {repo: 'acme/sdk', total: 8, slop: 2, paused: 3, fast: 3},
      Object.assign(Object.create(null), {repo: 'acme/sdk', total: '8', slop: '2', paused: '3', fast: '3', clean: undefined}),
      'repo=acme/sdk&slop=2&paused=3&fast=3', 'repo=acme/sdk&total=8&slop=2&clean=6&paused=3&fast=3',
    ]) {
      assert.equal(createScanOgResponse(query).body, first, typeof query === 'string' ? query : JSON.stringify({...query}));
    }
    assert.equal(renderScanOgSvg(q), first);
    buildScanShareSnippets({repo: 'acme/sdk', total: 8, slop: 2, paused: 3, fast: 3});
  } finally {
    globalThis.fetch = realFetch;
    Date.now = realNow;
  }
  assert.equal(calls, 0);
  const imports = MODULE_SOURCE.split('\n').filter(l => /^\s*(?:import|export\s.*\sfrom\s)/.test(l));
  assert.deepEqual(imports, ["import {PilotError} from './core.mjs';"]);
  assert.doesNotMatch(MODULE_SOURCE, /\bfetch\s*\(|\bimport\s*\(|\brequire\s*\(|\bprocess\.|Date\.now|new Date\b|Math\.random|node:/);
});

test('Wave 74: no card, refusal, snippet or source text uses the gate\'s forbidden words', () => {
  const repos = ['continuedev/continue', 'acme/sdk', 'vercel/next.js', 'rust-lang/rust', 'facebook/react'];
  for (const repo of repos) {
    for (const isGitBillsHost of [true, false]) {
      for (const q of ['', '&total=0', '&total=8&slop=2&paused=3&fast=3', '&total=10&slop=1&paused=2&fast=3', '&total=100&slop=100',
        '&total=5&fast=5', '&slop=2&clean=6']) {
        assert.doesNotMatch(drawn(`repo=${repo}${q}`, {isGitBillsHost}).body, FORBIDDEN_RE, `${repo}${q}`);
      }
      const origin = isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech';
      assert.doesNotMatch(JSON.stringify(buildScanShareSnippets({repo, total: 8, slop: 2, paused: 3, fast: 3, origin, isGitBillsHost})), FORBIDDEN_RE);
    }
  }
  assert.doesNotMatch(INVALID_BODY, FORBIDDEN_RE);
  assert.doesNotMatch(renderScanShareClientHelper(), FORBIDDEN_RE);
  assert.doesNotMatch(MODULE_SOURCE, FORBIDDEN_RE);
});

const LINKED_IMAGE = /^\[!\[((?:[^[\]\\]|\\.)*)\]\(([^\s()<>"'`]+)\)\]\(([^\s()<>"'`]+)\)$/;
// Each snippet as GitHub reads it: a linked image whose image and link are this server's own, and which answer 200.
function readSnippets(s) {
  assert.deepEqual(Object.keys(s), ['scan_url', 'og_svg_url', 'markdown_card', 'markdown_badge']);
  const card = LINKED_IMAGE.exec(s.markdown_card);
  const badge = LINKED_IMAGE.exec(s.markdown_badge);
  assert.ok(card && badge, 'linked images');
  assert.equal(card[2], s.og_svg_url);
  assert.equal(card[3], s.scan_url);
  assert.equal(badge[3], s.scan_url);
  const scan = new URL(s.scan_url);
  const og = new URL(s.og_svg_url);
  const shield = new URL(badge[2]);
  assert.equal(scan.pathname, '/gate');
  assert.deepEqual([...scan.searchParams.keys()], ['scan']);
  assert.equal(og.pathname, '/og/scan.svg');
  assert.equal(shield.pathname, '/badge/gate.svg');
  assert.ok(scan.origin === og.origin && og.origin === shield.origin);
  const isGitBillsHost = GITBILLS_HOSTS.has(og.hostname);
  assert.equal(createScanOgResponse(og.searchParams, {isGitBillsHost}).status, 200);
  assert.equal(createGateBadgeResponse(shield.searchParams, {isGitBillsHost}).status, 200);
  return {scan, og, alt: card[1].replace(/\\(.)/g, '$1'), rawAlt: card[1], card: parseScanOgQuery(og.searchParams, {isGitBillsHost})};
}

test('Wave 74 buildScanShareSnippets: the links and Markdown that share a scan, on both hosts', () => {
  const gb = buildScanShareSnippets({repo: 'continuedev/continue', total: 8, slop: 2, paused: 3, fast: 3});
  assert.deepEqual(gb, {
    scan_url: 'https://gitbills.com/gate?scan=continuedev%2Fcontinue',
    og_svg_url: 'https://gitbills.com/og/scan.svg?repo=continuedev%2Fcontinue&total=8&slop=2&paused=3&fast=3',
    markdown_card: '[![GitBills PR Gate queue scorecard for continuedev/continue: 2 slop blocked, 3 paused, 3 fast-tracked of 8 scanned]'
      + '(https://gitbills.com/og/scan.svg?repo=continuedev%2Fcontinue&total=8&slop=2&paused=3&fast=3)]'
      + '(https://gitbills.com/gate?scan=continuedev%2Fcontinue)',
    markdown_badge: '[![GitBills PR Gate](https://gitbills.com/badge/gate.svg?decision=pass_clean_pr_passport&score=0&repo=continuedev%2Fcontinue)]'
      + '(https://gitbills.com/gate?scan=continuedev%2Fcontinue)',
  });
  const read = readSnippets(gb);
  assert.equal(read.scan.searchParams.get('scan'), 'continuedev/continue');
  assert.deepEqual({...read.card}, {repo: 'continuedev/continue', brand: 'gitbills', total: 8, slop: 2, clean: 6, paused: 3, fast: 3, unsorted: 0});
  assert.doesNotMatch(JSON.stringify(gb), /valun/i);

  const v = buildScanShareSnippets({repo: 'huggingface/transformers', total: 10, slop: 1, paused: 2, fast: 3,
    origin: 'https://valun.tech', isGitBillsHost: false});
  assert.equal(v.scan_url, 'https://valun.tech/gate?scan=huggingface%2Ftransformers');
  assert.equal(v.og_svg_url, 'https://valun.tech/og/scan.svg?repo=huggingface%2Ftransformers&total=10&slop=1&paused=2&fast=3');
  assert.ok(v.markdown_card.startsWith('[![Valun PR Gate queue scorecard for huggingface/transformers: 1 slop blocked, 2 paused, '
    + '3 fast-tracked of 10 scanned]('));
  assert.ok(v.markdown_badge.startsWith('[![Valun PR Gate](https://valun.tech/badge/gate.svg?'));
  assert.equal(readSnippets(v).card.unsorted, 4);
  assert.doesNotMatch(JSON.stringify(v), /gitbills/i);

  // Counts as the card takes them: strings or numbers, a left-out total is the sum.
  assert.deepEqual(buildScanShareSnippets({repo: 'acme/sdk', total: '8', slop: '2', paused: '3', fast: '3'}),
    buildScanShareSnippets({repo: 'acme/sdk', slop: 2, paused: 3, fast: 3}));
  assert.equal(readSnippets(buildScanShareSnippets({repo: 'acme/sdk'})).card.total, 0);
  for (const bad of [
    {repo: '../x'}, {repo: 'acme'}, {repo: '<b>/x'}, {repo: `acme/sdk${cp(10)}`}, {repo: 42}, {},
    {repo: 'acme/sdk', total: 8, slop: 9}, {repo: 'acme/sdk', total: 101}, {repo: 'acme/sdk', slop: -1}, {repo: 'acme/sdk', slop: 1.5},
    {repo: 'acme/sdk', slop: '1.5'}, {repo: 'acme/sdk', slop: true}, {repo: 'acme/sdk', slop: [1]}, {repo: 'acme/sdk', slop: '08'},
    {repo: 'acme/sdk', slop: NaN}, {repo: 'acme/sdk', total: 5, paused: 3, fast: 3}, {repo: 'acme/sdk', slop: 60, fast: 41},
  ]) {
    assert.throws(() => buildScanShareSnippets(bad), isInvalidQuery, JSON.stringify(bad));
  }
  assert.throws(() => buildScanShareSnippets(), isInvalidQuery);
});

test('Wave 74 buildScanShareSnippets: escaped Markdown, safe origins, and a brand that never puts Valun on gitbills.com', () => {
  // A repo name's Markdown is escaped in the alt text and percent-encoded in the links.
  const s = buildScanShareSnippets({repo: 'acme/_internal_', total: 2, slop: 1, fast: 1});
  const read = readSnippets(s);
  assert.ok(read.rawAlt.includes('acme/\\_internal\\_'), read.rawAlt);
  assert.ok(read.alt.includes('acme/_internal_'));
  assert.equal(s.scan_url, 'https://gitbills.com/gate?scan=acme%2F_internal_');
  assert.equal(read.card.repo, 'acme/_internal_');

  // A bad origin falls back to the brand's own; links never carry what the caller's origin smuggles in.
  for (const origin of ['javascript:alert(1)', 'https://evil.example/path', 'https://user:pw@evil.example', 'https://evil.example)](https://x',
    'http://evil.example', 'https://evil.example?x=1', 'https://evil.example#x', 'https://evil .example', ' https://gitbills.com',
    `https://gitbills.com${cp(10)}`, 'ftp://gitbills.com', '//gitbills.com', 'https://', '', null, 42, {}]) {
    for (const isGitBillsHost of [true, false]) {
      const out = buildScanShareSnippets({repo: 'acme/sdk', total: 1, fast: 1, origin, isGitBillsHost});
      const base = isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech';
      assert.equal(out.scan_url, `${base}/gate?scan=acme%2Fsdk`, String(origin));
      assert.ok(!out.og_svg_url.includes('brand='), String(origin));
      readSnippets(out);
    }
  }
  // Good origins are kept (lower-cased, without a trailing slash).
  const at = (origin, isGitBillsHost) => buildScanShareSnippets({repo: 'acme/sdk', total: 1, fast: 1, origin, isGitBillsHost});
  assert.equal(at('https://GitBills.com/', true).scan_url, 'https://gitbills.com/gate?scan=acme%2Fsdk');
  assert.equal(at('https://www.gitbills.com', true).og_svg_url, 'https://www.gitbills.com/og/scan.svg?repo=acme%2Fsdk&total=1&slop=0&paused=0&fast=1');
  assert.equal(at('http://localhost:3000', false).scan_url, 'http://localhost:3000/gate?scan=acme%2Fsdk');
  assert.equal(at('http://[::1]:3000', false).scan_url, 'http://[::1]:3000/gate?scan=acme%2Fsdk');
  // A GitBills card linked from another origin names its brand, so that origin draws it as GitBills.
  const staged = at('https://staging.example.dev', true);
  assert.ok(staged.og_svg_url.endsWith('&brand=gitbills'));
  assert.equal(readSnippets(staged).card.brand, 'gitbills');
  assert.ok(at('https://valun.tech', true).markdown_card.startsWith('[![GitBills PR Gate queue scorecard'));
  assert.equal(readSnippets(at('https://valun.tech', true)).card.brand, 'gitbills');
  // A gitbills.com origin is GitBills's whatever the flag says.
  const onGitBills = at('https://gitbills.com', false);
  assert.ok(onGitBills.markdown_card.startsWith('[![GitBills PR Gate'));
  assert.doesNotMatch(JSON.stringify(onGitBills), /valun/i);
});

test('Wave 74 gitbillsScanShare (for /gate.js) gives what the server builder gives, or null where it refuses', () => {
  const src = renderScanShareClientHelper();
  assert.match(src, /^function gitbillsScanShare\(data, origin, isGitBillsHost\) \{\n/);
  assert.doesNotMatch(src, /=>|\blet\b|\bconst\b|\?\?|\bclass\b|\$\{/, 'plain ES5, nothing left to interpolate');
  assert.doesNotMatch(src, /\bfetch\b|XMLHttpRequest|document\.|window\.|innerHTML|eval\(|Function\(/);
  // It compiles inside /gate.js's strict IIFE.
  assert.doesNotThrow(() => new vm.Script(`'use strict';\n(function () {\n${src}\n})();`));
  const share = vm.runInNewContext(`${src}\ngitbillsScanShare;`, {});
  const plain = value => JSON.parse(JSON.stringify(value));

  const slop = {slop_detected: true, pass: false};
  const paused = {slop_detected: false, pass: false};
  const fast = {slop_detected: false, pass: true};
  const results = [
    {repo: 'continuedev/continue', prs: [slop, slop, paused, paused, paused, fast, fast, fast], summary: {total_scanned: 8}},
    {repo: 'acme/_internal_', prs: []},
    {repo: 'a/b', prs: [null, {}, {pass: true}, {slop_detected: true, pass: true}, 0]},
    {repo: 'huggingface/tokenizers', prs: Array.from({length: 100}, (_, i) => ({slop_detected: i % 5 === 0, pass: i % 3 === 0}))},
  ];
  assert.deepEqual(scanShareCounts(results[0]), {repo: 'continuedev/continue', total: 8, slop: 2, paused: 3, fast: 3});
  // A slop flag wins over a pass; anything else that does not pass waits for a vouch.
  assert.deepEqual(scanShareCounts(results[2]), {repo: 'a/b', total: 5, slop: 1, paused: 3, fast: 1});
  const origins = ['https://gitbills.com', 'https://www.gitbills.com', 'https://valun.tech', 'https://GitBills.com/', 'http://localhost:3000',
    'http://127.0.0.1:8080/', 'http://[::1]:3000', 'https://staging.example.dev', 'javascript:alert(1)', 'https://evil.example/x',
    'http://evil.example', '', undefined, null, 7];
  for (const result of results) {
    for (const origin of origins) {
      for (const isGitBillsHost of [true, false, undefined]) {
        const server = buildScanShareSnippets({...scanShareCounts(result), origin, isGitBillsHost});
        assert.deepEqual(plain(share(result, origin, isGitBillsHost)), server, `${result.repo} ${String(origin)} ${isGitBillsHost}`);
      }
    }
  }
  // The integrator's call: the page's origin and brand.
  assert.deepEqual(plain(share(results[0], 'https://gitbills.com', true)), buildScanShareSnippets({repo: 'continuedev/continue', total: 8, slop: 2, paused: 3, fast: 3}));

  for (const bad of [null, undefined, 0, 'acme/sdk', {}, {repo: 'acme/sdk'}, {repo: 'acme/sdk', prs: 'x'}, {repo: 'acme/sdk', prs: {length: 1}},
    {repo: '../x', prs: []}, {repo: 'acme/..', prs: []}, {repo: 'acme', prs: []}, {repo: 42, prs: []}, {repo: `acme/sdk${cp(10)}`, prs: []},
    {repo: `${'o'.repeat(40)}/x`, prs: []}, {repo: 'acme/sdk', prs: Array(101).fill(fast)}]) {
    assert.equal(share(bad, 'https://gitbills.com', true), null, JSON.stringify(bad));
    assert.throws(() => scanShareCounts(bad), isInvalidQuery, JSON.stringify(bad));
  }
});

test('Wave 74 /og/scan.svg over HTTP: the {status, headers, body} answer passes through a server as written', async () => {
  const srv = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const r = createScanOgResponse(url.searchParams, {isGitBillsHost: req.headers.host === 'gitbills.com'});
    res.writeHead(r.status, {...r.headers, 'Content-Length': Buffer.byteLength(r.body)});
    res.end(r.body);
  });
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  const get = (path, host) => new Promise((resolve, reject) => {
    http.get({hostname: '127.0.0.1', port: srv.address().port, path, headers: host ? {Host: host} : {}}, res => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', chunk => { body += chunk; });
      res.on('end', () => resolve({status: res.statusCode, headers: res.headers, body}));
    }).on('error', reject);
  });
  try {
    const share = buildScanShareSnippets({repo: 'continuedev/continue', total: 8, slop: 2, paused: 3, fast: 3});
    const ok = await get(new URL(share.og_svg_url).pathname + new URL(share.og_svg_url).search, 'gitbills.com');
    assert.equal(ok.status, 200);
    assert.equal(ok.headers['content-type'], 'image/svg+xml; charset=utf-8');
    assert.equal(ok.headers['content-security-policy'], "default-src 'none'; style-src 'none'; sandbox");
    assert.equal(ok.headers['x-content-type-options'], 'nosniff');
    assert.equal(ok.headers['access-control-allow-origin'], '*');
    assert.equal(ok.headers['cache-control'], 'public, max-age=300');
    assert.equal(ok.body, createScanOgResponse(new URL(share.og_svg_url).searchParams).body);
    const valun = await get('/og/scan.svg?repo=acme%2Fsdk&total=2&slop=1&fast=1', 'valun.tech');
    assert.ok(valun.body.includes('VALUN PR GATE'));
    const bad = await get('/og/scan.svg?repo=acme%2Fsdk%0D%0ASet-Cookie:%20x=1&total=8', 'gitbills.com');
    assert.equal(bad.status, 400);
    assert.equal(bad.headers['content-type'], 'application/json; charset=utf-8');
    assert.equal(bad.headers['set-cookie'], undefined);
    assert.equal(bad.body, INVALID_BODY);
  } finally {
    await new Promise(resolve => srv.close(resolve));
  }
});
