// Wave 74 (Track 2): the shareable repo queue scorecard. GET /og/scan.svg (createScanOgResponse) draws one /gate repo
// scan as a 1200x630 social card from its query alone: the repo, how many pull requests the scan read, and how the gate
// sorted them (slop blocked; clean but paused for a vouch; fast-tracked). buildScanShareSnippets writes the links and the
// Markdown that share a scan (GitHub issues, PR comments, READMEs; the plain scan_url for chat), and
// renderScanShareClientHelper is the same builder as browser code, for the repo scan result on /gate.
//
// Anyone can write any counts into the link, so the card says so (W74-RT-06): its header reads PREVIEW · COUNTS FROM
// THIS LINK, its last line before the link COUNTS SET BY LINK, NOT VERIFIED · RUN LIVE SCAN, and its aria-label starts
// with "Preview (unverified counts): ". The live scan behind the link (/gate?scan=) is the verified result.
//
// A pure renderer: no clock, environment, file or network read, so one query always gives the same bytes. The query is
// strict: only repo, total, slop, clean, paused, fast and brand, each at most once and never empty; anything else is a
// PilotError invalid_query (400), which createScanOgResponse answers as JSON. repo is owner/repo by the gate's rule (no
// "." or ".." segment) and is drawn as written, as /og/gate.svg draws it: a repo's own name is never reworded. The counts
// are whole numbers 0-100 with slop + paused + fast <= total, and clean (the PRs not blocked) = total - slop. A count
// left out is 0; a left-out total is slop + clean when clean is given, else slop + paused + fast. Clean PRs the query
// does not split into paused and fast stay in the bar's track as "not yet sorted". brand is gitbills or valun, by
// default the host's; gitbills.com draws GitBills cards only, so brand=valun there is a 400.
//
// The SVG holds only <svg>, <rect>, <line> and <text>: no script, style, foreignObject, link, event or style attribute.
// Every text goes through scanSvgText (control, bidi, invisible and noncharacter code points dropped, then XML-escaped).
// SCAN_OG_HEADERS are the badges' sandbox (lib/pilot/badges.mjs BADGE_HEADERS: default-src 'none'; style-src 'none';
// sandbox, nosniff) with /og/gate.svg's any-origin CORS and five-minute public cache.
//
// Wiring (left to the integrator): lib/http.mjs answers GET /og/scan.svg beside /og/gate.svg with
// createScanOgResponse(url.searchParams, {isGitBillsHost}), whose {status, headers, body} go to send() as the gate
// card's do. /gate.js: renderGateClientScript embeds renderScanShareClientHelper(), and renderScanResult calls
// gitbillsScanShare(data, scanOrigin, scanBrand === 'GitBills PR Gate'), which is null for a result it cannot share,
// then shows share.markdown_card with addCopyBlock.
import {PilotError} from './core.mjs';

export const SCAN_OG_PROTOCOL = 'gitbills-scan-og/1';
export const SCAN_OG_TYPE = 'image/svg+xml; charset=utf-8';
export const SCAN_OG_HEADERS = Object.freeze({
  'Content-Type': SCAN_OG_TYPE,
  'Content-Security-Policy': "default-src 'none'; style-src 'none'; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Access-Control-Allow-Origin': '*',
  'Cache-Control': 'public, max-age=300',
});
// A refused query: JSON, never cached, readable from any origin (as /og/gate.svg's 400).
export const SCAN_OG_ERROR_HEADERS = Object.freeze({
  'Content-Type': 'application/json; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Access-Control-Allow-Origin': '*',
  'Cache-Control': 'no-store',
});

const MAX_COUNT = 100;
const MAX_REPO = 140;
const MAX_QUERY = 512;
const MAX_VALUE = 160;
const PARAMS = new Set(['repo', 'total', 'slop', 'clean', 'paused', 'fast', 'brand']);
const COUNT_KEYS = Object.freeze(['total', 'slop', 'clean', 'paused', 'fast']);
const BRANDS = Object.freeze(['gitbills', 'valun']);
// Canonical whole numbers only: no sign, leading zero, fraction, exponent or space.
const COUNT_RE = /^(?:0|[1-9][0-9]?|100)$/;
const REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
// The origins a share link may use: https, or http on this machine's own names; no user, path, query or fragment.
const ORIGIN_RE = /^(https:\/\/[a-z0-9.-]{1,253}(?::[0-9]{1,5})?|http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?)\/?$/i;
const SCHEME_RE = /^https?:\/\//;
const PORT_RE = /:[0-9]+$/;
// Markdown that could change how a link's text reads; backslash-escaped in alt text.
const MD_RE = /[\\`*_[\]<>]/g;
const GITBILLS_HOSTS = new Set(['gitbills.com', 'www.gitbills.com']);
// One message for every refusal on every host: it names no caller input and no other host's brand.
const INVALID = 'Use repo=owner/repo and whole-number counts from 0 to 100 (total, slop, clean, paused, fast), where '
  + 'slop + paused + fast is at most total and clean is total - slop; a brand, if given, must be one this host draws. '
  + 'Each parameter at most once.';

const invalidQuery = () => { throw new PilotError('invalid_query', INVALID, 400); };
const validScanRepo = value => typeof value === 'string' && value.length <= MAX_REPO && REPO_RE.test(value)
  && value.split('/').every(part => part !== '.' && part !== '..');
const parseCount = value => (COUNT_RE.test(value) ? Number(value) : invalidQuery());

function queryEntries(query) {
  if (query === undefined || query === null) return [];
  if (query instanceof URLSearchParams) return query;
  if (typeof query === 'string') {
    if (query.length > MAX_QUERY) invalidQuery();
    return new URLSearchParams(query);
  }
  if (typeof query === 'object' && !Array.isArray(query) && [Object.prototype, null].includes(Object.getPrototypeOf(query))) {
    return Object.entries(query).filter(([, value]) => value !== undefined && value !== null)
      .map(([key, value]) => (typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value))
        ? [key, String(value)] : invalidQuery()));
  }
  return invalidQuery();
}

// The five counts from those given (each a whole number 0-100), or a 400 when they cannot all hold.
function resolveCounts({total, slop = 0, clean, paused = 0, fast = 0}) {
  const sorted = slop + paused + fast;
  const all = total ?? (clean === undefined ? sorted : slop + clean);
  if (all > MAX_COUNT || sorted > all) invalidQuery();
  const notBlocked = all - slop;
  if (clean !== undefined && clean !== notBlocked) invalidQuery();
  return {total: all, slop, clean: notBlocked, paused, fast, unsorted: notBlocked - paused - fast};
}

/** The card a query asks for: {repo, brand, total, slop, clean, paused, fast, unsorted}, or a PilotError invalid_query. */
export function parseScanOgQuery(query, {isGitBillsHost = true} = {}) {
  const seen = new Map();
  for (const [key, raw] of queryEntries(query)) {
    if (!PARAMS.has(key) || seen.has(key)) invalidQuery();
    const value = String(raw);
    if (!value || value.length > MAX_VALUE) invalidQuery();
    seen.set(key, value);
  }
  const repo = seen.get('repo');
  if (!validScanRepo(repo)) invalidQuery();
  const given = {};
  for (const key of COUNT_KEYS) if (seen.has(key)) given[key] = parseCount(seen.get(key));
  const brand = seen.get('brand') ?? (isGitBillsHost ? 'gitbills' : 'valun');
  if (!BRANDS.includes(brand) || (isGitBillsHost && brand !== 'gitbills')) invalidQuery();
  return Object.freeze({repo, brand, ...resolveCounts(given)});
}

// ---------- drawing ----------
// C0 and C1 controls, format characters (bidi marks, embeddings, overrides and isolates, zero-width joiners, the byte
// order mark), lone surrogates, private use, line and paragraph separators, default-ignorable and noncharacter code
// points, and the specials block: dropped before escaping, so a text is one visible line.
const UNSAFE_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}\u{FFF0}-\u{FFFF}]/gu;
const XML_ESCAPES = Object.freeze({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;'});
export const scanSvgText = value => String(value ?? '').replace(UNSAFE_RE, '').replace(/[&<>"']/g, c => XML_ESCAPES[c]);

const SANS = 'system-ui,-apple-system,BlinkMacSystemFont,Roboto,Helvetica,Arial,sans-serif';
const MONO = 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace';
const C = Object.freeze({
  bg: '#050608', card: '#0d1118', edge: '#1a2130', tile: '#111722', tileEdge: '#1d2634', track: '#1a2029', tick: '#2a3341',
  ink: '#f4f7fb', body: '#c6d0dc', soft: '#9aa7b8', muted: '#7d8a9c', teal: '#3ddc97', amber: '#f59e0b', red: '#ef4444',
});
// The content column (x 80..1120), the three tiles across it, and the stacked bar under them.
const COL_X = 80;
const COL_W = 1040;
const TILE_W = 336;
const TILE_GAP = 16;
const TILE_Y = 302;
const BAR = Object.freeze({x: COL_X, y: 476, width: COL_W, height: 16});
const TILES = Object.freeze([
  Object.freeze({key: 'slop', label: 'SLOP BLOCKED', caption: 'AI slop caught before review', color: C.red}),
  Object.freeze({key: 'paused', label: 'PAUSED (NEEDS VOUCH)', caption: 'Clean diff · waits for a vouch', color: C.amber}),
  Object.freeze({key: 'fast', label: 'FAST-TRACKED', caption: 'Clean diff · cleared for review', color: C.teal}),
]);

const num = value => String(Number.isInteger(value) ? value : Math.round(value * 100) / 100);
// Every attribute is a constant or a number; the only caller text is a text node's content, through scanSvgText.
function rect(x, y, width, height, fill, {rx = 0, stroke = '', strokeWidth = 1} = {}) {
  return `<rect x="${num(x)}" y="${num(y)}" width="${num(width)}" height="${num(height)}"${rx ? ` rx="${num(rx)}"` : ''}`
    + ` fill="${fill}"${stroke ? ` stroke="${stroke}" stroke-width="${num(strokeWidth)}"` : ''}/>`;
}
function line(x1, y1, x2, y2, stroke, width = 1) {
  return `<line x1="${num(x1)}" y1="${num(y1)}" x2="${num(x2)}" y2="${num(y2)}" stroke="${stroke}" stroke-width="${num(width)}"/>`;
}
function text(x, y, value, {size, fill, family = SANS, weight = 0, spacing = 0, anchor = '', textLength = 0}) {
  return `<text x="${num(x)}" y="${num(y)}" fill="${fill}" font-family="${family}" font-size="${num(size)}"`
    + (weight ? ` font-weight="${weight}"` : '') + (spacing ? ` letter-spacing="${num(spacing)}"` : '')
    + (anchor ? ` text-anchor="${anchor}"` : '') + (textLength ? ` textLength="${num(textLength)}" lengthAdjust="spacing"` : '')
    + `>${scanSvgText(value)}</text>`;
}

// Advance widths in em, on the generous side, so a fitted line stays inside its box in common fonts.
const sansEm = ch => (/[^\x20-\x7e]/.test(ch) ? 1 : /[MWmw@%]/.test(ch) ? 0.95 : /[A-Z]/.test(ch) ? 0.74
  : /[0-9]/.test(ch) ? 0.62 : /[ijlI.,:;'!|]/.test(ch) ? 0.32 : /[-/frt ]/.test(ch) ? 0.45 : 0.6);
const monoEm = ch => (/[^\x20-\x7e]/.test(ch) ? 1 : 0.62);
// A line of text at the largest size up to `size` that fits `box`; below `min` it is cut, ending in an ellipsis. A shrunk
// or cut line is also held to its estimated width (textLength), so a wider font cannot push it past the box.
function fitText(value, {box, size, min, em}) {
  const width = chars => chars.reduce((sum, ch) => sum + em(ch), 0);
  let chars = [...value];
  let fitted = Math.min(size, Math.floor(box / Math.max(width(chars), 1)));
  if (fitted < min) {
    fitted = min;
    const room = box / min - em('…');
    let used = 0;
    let keep = 0;
    while (keep < chars.length && used + em(chars[keep]) <= room) used += em(chars[keep++]);
    chars = [...chars.slice(0, keep), '…'];
  }
  return {label: chars.join(''), size: fitted, textLength: fitted < size ? Math.min(box, Math.ceil(width(chars) * fitted)) : 0};
}

// Whole pixels for parts of a whole (largest remainder, ties to the earlier part): they always sum to `width` when the
// parts sum to `total`, a part of 0 gets none, and every part is within one pixel of its exact share.
function apportion(parts, total, width) {
  if (!total) return parts.map(() => 0);
  const exact = parts.map(part => (part * width) / total);
  const out = exact.map(Math.floor);
  let left = width - out.reduce((a, b) => a + b, 0);
  const order = exact.map((value, i) => [value - Math.floor(value), i]).sort((a, b) => b[0] - a[0] || a[1] - b[1]);
  for (const [, i] of order) {
    if (left <= 0) break;
    out[i] += 1;
    left -= 1;
  }
  return out;
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
// What the card says of its own counts (W74-RT-06): set by whoever wrote the link, never checked by this server.
export const SCAN_OG_HEADER = 'PREVIEW · COUNTS FROM THIS LINK';
export const SCAN_OG_TAGLINE = 'COUNTS SET BY LINK, NOT VERIFIED · RUN LIVE SCAN';
export const SCAN_OG_LABEL_PREFIX = 'Preview (unverified counts): ';

function drawScanCard(card) {
  const {repo, total, clean, unsorted} = card;
  const gitbills = card.brand === 'gitbills';
  const name = gitbills ? 'GitBills PR Gate' : 'Valun PR Gate';
  const host = gitbills ? 'gitbills.com' : 'valun.tech';
  const title = fitText(repo, {box: COL_W, size: 58, min: 30, em: sansEm});
  const link = fitText(`${host}/gate?scan=${repo}`, {box: COL_W, size: 19, min: 12, em: monoEm});
  const summary = [`${plural(total, 'PR', 'PRs')} scanned`, plural(clean, 'clean diff', 'clean diffs')];
  if (total) summary.push(`${Math.round((100 * card.slop) / total)}% slop rate`);
  if (unsorted) summary.push(`${unsorted} not yet sorted`);
  const label = `${SCAN_OG_LABEL_PREFIX}${name} queue scorecard for ${repo}: ${plural(total, 'PR', 'PRs')} scanned, ${card.slop} slop blocked, `
    + `${card.paused} paused for a vouch, ${card.fast} fast-tracked${unsorted ? `, ${unsorted} not yet sorted` : ''}`;

  const out = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="${scanSvgText(label)}">`,
    rect(0, 0, 1200, 630, C.bg),
    rect(32, 32, 1136, 566, C.card, {rx: 24, stroke: C.edge, strokeWidth: 2}),
  ];
  // The accent strip on the card's top edge, in the tiles' colors and order.
  let x = COL_X;
  apportion([1, 1, 1], 3, COL_W).forEach((w, i) => { out.push(rect(x, 32, w, 4, TILES[i].color)); x += w; });
  out.push(
    rect(COL_X, 66, 32, 32, C.teal, {rx: 8}),
    text(COL_X + 16, 89, gitbills ? 'G' : 'V', {size: 20, fill: C.bg, weight: 800, anchor: 'middle'}),
    text(COL_X + 46, 90, name.toUpperCase(), {size: 21, fill: C.ink, weight: 700, spacing: 2.5}),
    text(COL_X + COL_W, 88, SCAN_OG_HEADER, {size: 14, fill: C.muted, family: MONO, spacing: 3, anchor: 'end'}),
    line(COL_X, 120.5, COL_X + COL_W, 120.5, C.edge),
    text(COL_X, 164, 'PULL REQUEST QUEUE · ZERO-CHECKOUT SCAN', {size: 14, fill: C.teal, family: MONO, spacing: 2.5}),
    text(COL_X, 226, title.label, {size: title.size, fill: C.ink, weight: 700, textLength: title.textLength}),
    text(COL_X, 272, summary.join(' · '), {size: 22, fill: C.soft}),
  );
  TILES.forEach((tile, i) => {
    const tx = COL_X + i * (TILE_W + TILE_GAP);
    out.push(
      rect(tx, TILE_Y, TILE_W, 144, C.tile, {rx: 16, stroke: C.tileEdge}),
      rect(tx + 24, TILE_Y + 26, 10, 10, tile.color, {rx: 2}),
      text(tx + 44, TILE_Y + 36, tile.label, {size: 13, fill: C.body, family: MONO, spacing: 1.5}),
      text(tx + 24, TILE_Y + 104, card[tile.key], {size: 64, fill: tile.color, weight: 800}),
      text(tx + TILE_W - 24, TILE_Y + 104, `of ${total}`, {size: 15, fill: C.muted, family: MONO, anchor: 'end'}),
      text(tx + 24, TILE_Y + 128, tile.caption, {size: 15, fill: C.muted}),
    );
  });
  // The stacked bar: slop, paused and fast-tracked, left to right, over a track that shows what is not yet sorted.
  out.push(rect(BAR.x, BAR.y, BAR.width, BAR.height, C.track));
  const widths = apportion([card.slop, card.paused, card.fast, unsorted], total, BAR.width);
  let bx = BAR.x;
  TILES.forEach((tile, i) => {
    if (widths[i]) out.push(rect(bx, BAR.y, widths[i], BAR.height, tile.color));
    bx += widths[i];
  });
  for (let i = 0; i <= 10; i++) {
    const tx = BAR.x + Math.round((i * BAR.width) / 10);
    out.push(line(tx, BAR.y + BAR.height + 6, tx, BAR.y + BAR.height + 12, C.tick, 2));
  }
  out.push(
    text(COL_X, 534, SCAN_OG_TAGLINE, {size: 15, fill: C.muted, family: MONO, spacing: 1.5}),
    text(COL_X, 566, link.label, {size: link.size, fill: C.teal, family: MONO, textLength: link.textLength}),
    '</svg>',
  );
  const svg = `${out.join('\n')}\n`;
  // A hard bound even if a later layout adds text.
  if (Buffer.byteLength(svg, 'utf8') >= 24 * 1024) throw new RangeError('Scan card exceeds 24 KiB');
  return svg;
}

/** The card's SVG for a query, or a PilotError invalid_query (400). */
export function renderScanOgSvg(query, {isGitBillsHost = true} = {}) {
  return drawScanCard(parseScanOgQuery(query, {isGitBillsHost}));
}

/** GET /og/scan.svg: {status, headers, body}; 200 with the card, or 400 JSON invalid_query that names no caller input. */
export function createScanOgResponse(query, {isGitBillsHost = true} = {}) {
  try {
    return {status: 200, headers: SCAN_OG_HEADERS, body: renderScanOgSvg(query, {isGitBillsHost})};
  } catch (err) {
    if (!(err instanceof PilotError) || err.status !== 400) throw err;
    return {status: 400, headers: SCAN_OG_ERROR_HEADERS,
      body: JSON.stringify({error: 'invalid_query', message: INVALID, protocol: SCAN_OG_PROTOCOL})};
  }
}

// ---------- sharing ----------
const optCount = value => {
  if (value === undefined || value === null) return undefined;
  if (typeof value === 'number') return Number.isInteger(value) && value >= 0 && value <= MAX_COUNT ? value : invalidQuery();
  return typeof value === 'string' && COUNT_RE.test(value) ? Number(value) : invalidQuery();
};
const mdText = value => value.replace(MD_RE, '\\$&');

// The origin links use (a bad one falls back to the brand's own) and the brand. isGitBillsHost picks the brand; a
// gitbills.com origin is GitBills's whatever the flag says. A GitBills card linked from another origin names its brand
// in the card's query.
function shareOrigin(origin, isGitBillsHost) {
  const m = typeof origin === 'string' ? ORIGIN_RE.exec(origin) : null;
  const base = m ? m[1].toLowerCase() : '';
  const onGitBills = GITBILLS_HOSTS.has(base.replace(SCHEME_RE, '').replace(PORT_RE, ''));
  const gitbills = Boolean(isGitBillsHost) || onGitBills;
  return {base: base || (gitbills ? 'https://gitbills.com' : 'https://valun.tech'), gitbills, brandParam: gitbills && Boolean(base) && !onGitBills};
}

/**
 * The links and Markdown that share a repo scan: {scan_url, og_svg_url, markdown_card, markdown_badge}. scan_url is
 * the live scan (/gate?scan=), og_svg_url this card, markdown_card the card linked to the scan, markdown_badge the gate
 * shield linked to the scan (as /gate offers for a README). Counts as the card takes them; a bad repo or count is a
 * PilotError invalid_query.
 */
export function buildScanShareSnippets({repo, total, slop, paused, fast, origin = 'https://gitbills.com', isGitBillsHost = true} = {}) {
  if (!validScanRepo(repo)) invalidQuery();
  const n = resolveCounts({total: optCount(total), slop: optCount(slop), paused: optCount(paused), fast: optCount(fast)});
  const {base, gitbills, brandParam} = shareOrigin(origin, isGitBillsHost);
  const name = gitbills ? 'GitBills PR Gate' : 'Valun PR Gate';
  const enc = encodeURIComponent(repo);
  const scanUrl = `${base}/gate?scan=${enc}`;
  const ogUrl = `${base}/og/scan.svg?repo=${enc}&total=${n.total}&slop=${n.slop}&paused=${n.paused}&fast=${n.fast}`
    + (brandParam ? '&brand=gitbills' : '');
  const alt = `${name} queue scorecard for ${mdText(repo)}: ${n.slop} slop blocked, ${n.paused} paused, `
    + `${n.fast} fast-tracked of ${n.total} scanned`;
  return {
    scan_url: scanUrl,
    og_svg_url: ogUrl,
    markdown_card: `[![${alt}](${ogUrl})](${scanUrl})`,
    markdown_badge: `[![${name}](${base}/badge/gate.svg?decision=pass_clean_pr_passport&score=0&repo=${enc})](${scanUrl})`,
  };
}

/** The counts of a repo scan result (POST /pilot/v1/gate/scan-repo): {repo, total, slop, paused, fast}, as /gate sorts its PRs. */
export function scanShareCounts(result) {
  const prs = result && Array.isArray(result.prs) ? result.prs : null;
  if (!prs || prs.length > MAX_COUNT || !validScanRepo(result.repo)) invalidQuery();
  const counts = {repo: result.repo, total: prs.length, slop: 0, paused: 0, fast: 0};
  for (const pr of prs) counts[pr?.slop_detected ? 'slop' : pr?.pass ? 'fast' : 'paused'] += 1;
  return counts;
}

// The same snippets as browser code (plain ES5, its regular expressions this module's own) for /gate.js:
// gitbillsScanShare(data, origin, isGitBillsHost) takes a repo scan result and gives what
// buildScanShareSnippets({...scanShareCounts(data), origin, isGitBillsHost}) gives, or null where that refuses.
const CLIENT_HELPER = String.raw`function gitbillsScanShare(data, origin, isGitBillsHost) {
  var repo = data && typeof data.repo === 'string' ? data.repo : '';
  var prs = data && Array.isArray(data.prs) ? data.prs : null;
  if (!prs || prs.length > ${MAX_COUNT} || repo.length > ${MAX_REPO} || !${REPO_RE}.test(repo)) return null;
  var parts = repo.split('/');
  if (parts[0] === '.' || parts[0] === '..' || parts[1] === '.' || parts[1] === '..') return null;
  var n = {slop: 0, paused: 0, fast: 0};
  for (var i = 0; i < prs.length; i++) {
    var p = prs[i] || {};
    n[p.slop_detected ? 'slop' : (p.pass ? 'fast' : 'paused')] += 1;
  }
  if (origin === undefined) origin = 'https://gitbills.com';
  if (isGitBillsHost === undefined) isGitBillsHost = true;
  var m = typeof origin === 'string' ? ${ORIGIN_RE}.exec(origin) : null;
  var base = m ? m[1].toLowerCase() : '';
  var host = base.replace(${SCHEME_RE}, '').replace(${PORT_RE}, '');
  var onGitBills = host === 'gitbills.com' || host === 'www.gitbills.com';
  var gitbills = Boolean(isGitBillsHost) || onGitBills;
  var brandParam = gitbills && Boolean(base) && !onGitBills;
  if (!base) base = gitbills ? 'https://gitbills.com' : 'https://valun.tech';
  var name = gitbills ? 'GitBills PR Gate' : 'Valun PR Gate';
  var enc = encodeURIComponent(repo);
  var scanUrl = base + '/gate?scan=' + enc;
  var ogUrl = base + '/og/scan.svg?repo=' + enc + '&total=' + prs.length + '&slop=' + n.slop + '&paused=' + n.paused
    + '&fast=' + n.fast + (brandParam ? '&brand=gitbills' : '');
  var alt = name + ' queue scorecard for ' + repo.replace(${MD_RE}, '\\$&') + ': ' + n.slop + ' slop blocked, '
    + n.paused + ' paused, ' + n.fast + ' fast-tracked of ' + prs.length + ' scanned';
  return {
    scan_url: scanUrl,
    og_svg_url: ogUrl,
    markdown_card: '[![' + alt + '](' + ogUrl + ')](' + scanUrl + ')',
    markdown_badge: '[![' + name + '](' + base + '/badge/gate.svg?decision=pass_clean_pr_passport&score=0&repo=' + enc + ')](' + scanUrl + ')'
  };
}`;

/** The source of gitbillsScanShare, for /gate.js to embed in its script. */
export function renderScanShareClientHelper() {
  return CLIENT_HELPER;
}
