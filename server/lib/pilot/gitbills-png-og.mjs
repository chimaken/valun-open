// GitBills' social cards as PNG (Wave 78): 1200x630 images that X, Slack, Discord, Telegram and LinkedIn all draw (none of
// them draws an SVG og:image). Node's own zlib and hashing only, nothing read from disk, the clock, the environment or the
// network: the same input gives the same bytes.
//   renderBrandOgPng()            GET /og/gitbills.png       the flagship card: A clean bill of health for pull requests
//   renderReportOgPng()           GET /og/report.png         the 100-PR blind holdout card
//   renderCreditOgPng()           GET /og/credit.png         the peer-to-peer credit and Proof-of-Work reserves card
//   renderPrReceiptPng(receipt)   GET /og/pr/<o>/<r>/<n>.png a pull request's receipt (the URL swap's receipt JSON)
//   renderRepoQueuePng(summary)   a repository's queue: ready, needs a vouch, attention, and a stacked bar
//   renderStandingPng(standing)   a contributor's standing: verified merges, scouted merges, circuit breaker; with no
//                                 verified merge and a public GitHub record (W82), GitHub's counts: external merges,
//                                 the merge rate and the tier
//
// The image: 8-bit indexed color (PNG color type 3) with one PLTE, every scanline filter None (the PNG spec's advice
// for palette images), deflated once at level 6 (level 9 when that would pass PNG_OG_MAX_BYTES). The canvas is the
// scanline buffer itself (a filter byte, then 1200 palette indices, 630 times), so encoding copies nothing. The cards
// are opaque: no tRNS chunk, so a platform that composites a transparent PNG onto white in light mode shows the same
// card as everywhere else. No tEXt, iTXt or zTXt chunk is written: the file carries no words but its pixels.
//
// The type: an original 8x14 pixel font (FONT below: printable ASCII, the ellipsis, the middle dot and a right arrow),
// proportional, drawn at integer scales 2 to 8, optionally bold (each stroke one font pixel wider). Each font pixel is a
// scale x scale block, and the diagonal steps are smoothed: the EPX rules (Eric's Pixel Expansion) pick which corner of
// a font pixel is cut or filled, and the cut or filled corner is a triangle with legs of half a font pixel whose exact
// area in each image pixel becomes one of eight coverage levels, blended in linear light into palette entries made on
// demand. Rounded rectangles get the same eight levels from their distance to the corner circle.
//
// What a card shows is bounded and cleaned before it is drawn: a non-string is no text; control, format and bidi
// characters are dropped; accents fold to ASCII and anything the font lacks is dropped; text is cut to a length, then to
// the pixels it may take, with an ellipsis; and every word of the gate's forbidden list becomes [omitted] (after each cut
// too, so no cut can make one). A repository, login, commit or number is shown only as GitHub writes it; anything else
// is shown as unknown, never guessed. Every card is under 64 KiB (PNG_OG_MAX_BYTES), or rendering throws.
//
// Wiring: lib/http.mjs serves each card with pngOgHeaders(buffer) (PNG_OG_HEADERS and a SHA-256 ETag of the bytes). A render
// deflates a 756 KB canvas synchronously (about 3 ms), so the routes keep what they render (W80-RT F-3): oncePngCard for a
// card that never changes, createPngCardCache (an LRU keyed by the card's exact input) for the rest, and
// pngOgNotModified answers a matching If-None-Match with 304 before anything is drawn or sent.
import {deflateSync} from 'node:zlib';
import {createHash} from 'node:crypto';

export const PNG_OG_PROTOCOL = 'gitbills-og-png/1';
export const PNG_OG_WIDTH = 1200;
export const PNG_OG_HEIGHT = 630;
export const PNG_OG_TYPE = 'image/png';
// The hard cap of every card's size: under 64 KiB.
export const PNG_OG_MAX_BYTES = 65535;
export const PNG_OG_HEADERS = Object.freeze({
  'Content-Type': 'image/png',
  'Content-Security-Policy': "default-src 'none'; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Access-Control-Allow-Origin': '*',
  'Cache-Control': 'public, max-age=300',
});

/** A strong validator for the exact bytes of a card. */
export function pngOgEtag(buf) {
  if (!(buf instanceof Uint8Array)) throw new TypeError('pngOgEtag requires the PNG bytes');
  return `"${createHash('sha256').update(buf).digest('hex')}"`;
}
/** The headers to send a card with: PNG_OG_HEADERS and its ETag. */
export function pngOgHeaders(buf) {
  return {...PNG_OG_HEADERS, ETag: pngOgEtag(buf)};
}
/** {status: 200, headers, body} for a rendered card. */
export function pngOgResponse(buf) {
  return {status: 200, headers: pngOgHeaders(buf), body: buf};
}

// A rendered card kept for reuse: its bytes and its headers (with the ETag), frozen, so a render and its hash are paid once.
const keptCard = body => Object.freeze({body, headers: Object.freeze(pngOgHeaders(body))});

/**
 * A card rendered at most once (W80-RT F-3): oncePngCard(render)() renders on first call and answers the same
 * {body, headers} ever after. For cards whose input never changes (a refusal, the invalid-link card).
 */
export function oncePngCard(render) {
  if (typeof render !== 'function') throw new TypeError('oncePngCard needs a render function');
  let card = null;
  return () => (card ??= keptCard(render()));
}

/**
 * A bounded LRU of rendered cards (W80-RT F-3): get(key, render) answers {body, headers} (the ETag computed once),
 * calling render() only for a key it does not hold, most recently used kept, at most `max` (256) cards. The key must
 * name everything the card is drawn from (as the cards are pure, the same input is the same bytes), so a hit is always
 * the card a new render would draw.
 */
export function createPngCardCache({max = 256} = {}) {
  if (!Number.isSafeInteger(max) || max < 1 || max > 65_536) throw new TypeError('max must be 1 to 65,536 cards');
  const cards = new Map();
  return Object.freeze({
    get(key, render) {
      if (typeof key !== 'string' || typeof render !== 'function') throw new TypeError('get needs a string key and a render function');
      const hit = cards.get(key);
      if (hit) { cards.delete(key); cards.set(key, hit); return hit; }
      const card = keptCard(render());
      cards.set(key, card);
      while (cards.size > max) cards.delete(cards.keys().next().value);
      return card;
    },
    get size() { return cards.size; },
  });
}

/**
 * Whether a request's If-None-Match names this ETag (the weak comparison RFC 9110 has for GET and HEAD, so W/"x" matches
 * "x"), or is *: then the answer is 304 Not Modified, with no body and no render.
 */
export function pngOgNotModified(ifNoneMatch, etag) {
  if (typeof ifNoneMatch !== 'string' || typeof etag !== 'string' || !ifNoneMatch || !etag || ifNoneMatch.length > 8192) return false;
  const want = etag.replace(/^W\//, '');
  return ifNoneMatch.split(',').some(tag => {
    const t = tag.trim();
    return t === '*' || t.replace(/^W\//, '') === want;
  });
}

const cp = (...codes) => String.fromCodePoint(...codes);
const ELLIPSIS = cp(0x2026), MIDDOT = cp(0xb7), ARROW = cp(0x2192);
const W = PNG_OG_WIDTH, H = PNG_OG_HEIGHT;

// The palette's named colors, added first and in this order, so their indices never change.
const COLORS = Object.freeze({
  bg: '#07090e', card: '#101520', border: '#1e293b', track: '#18202f',
  emerald: '#3ddc97', amber: '#f59e0b', crimson: '#ef4444', ink: '#f8fafc', muted: '#94a3b8',
});

// The gate's forbidden words (test FORBIDDEN_RE, with the Zcash words): none is ever drawn.
const FORBIDDEN_SOURCE = 'nanoerg|terg|ergo|test\\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\\bsats\\b|zcash|zatoshi|shielded';
const FORBIDDEN_RE = new RegExp(FORBIDDEN_SOURCE, 'i');
const FORBIDDEN_ALL = new RegExp(FORBIDDEN_SOURCE, 'gi');
const OMITTED = '[omitted]';

// ------------------------------------------------------------------------------------------------ the font
// Twelve rows a glyph: row 0 is the cap height, row 2 the x-height, row 8 the baseline row, rows 9 to 11 the
// descender (two blank rows above make the 8x14 cell). '#' is ink. "N: " starts a glyph at row N. A glyph is as wide as
// its rows (at most 7); the space is four columns.
const ROWS = 12;
const CAP_ROWS = 9;
const FONT = {
  '!': '# # # # # # # . #',
  '"': '#.# #.# #.#',
  '#': '1: .#..#. .#..#. ###### .#..#. .#..#. ###### .#..#. .#..#.',
  '$': '..#.. .#### #.#.. #.#.. .###. ..#.# ..#.# ####. ..#..',
  '%': '1: ##...# ##..#. ...#.. ...#.. ..#... ..#... .#..## #...##',
  '&': '.##... #..#.. #..#.. .##... #.#..# #..#.# #...#. #...#. .###.#',
  "'": '# # #',
  '(': '..# .#. #.. #.. #.. #.. #.. #.. .#. ..#',
  ')': '#.. .#. ..# ..# ..# ..# ..# ..# .#. #..',
  '*': '..#.. #.#.# .###. #.#.# ..#..',
  '+': '3: ..#.. ..#.. ##### ..#.. ..#..',
  ',': '7: .# .# #.',
  '-': '5: ###',
  '.': '8: #',
  '/': '....# ....# ...#. ...#. ..#.. .#... .#... #.... #....',
  '0': '.###. #...# #...# #..## #.#.# ##..# #...# #...# .###.',
  '1': '..#.. .##.. #.#.. ..#.. ..#.. ..#.. ..#.. ..#.. #####',
  '2': '.###. #...# ....# ....# ...#. ..#.. .#... #.... #####',
  '3': '.###. #...# ....# ....# ..##. ....# ....# #...# .###.',
  '4': '...#. ..##. .#.#. #..#. #..#. ##### ...#. ...#. ...#.',
  '5': '##### #.... #.... ####. ....# ....# ....# #...# .###.',
  '6': '..##. .#... #.... ####. #...# #...# #...# #...# .###.',
  '7': '##### ....# ....# ...#. ...#. ..#.. ..#.. ..#.. ..#..',
  '8': '.###. #...# #...# #...# .###. #...# #...# #...# .###.',
  '9': '.###. #...# #...# #...# .#### ....# ....# ...#. .##..',
  ':': '3: # . . . . #',
  ';': '3: .# .. .. .. .# .# #.',
  '<': '2: ...# ..#. .#.. #... .#.. ..#. ...#',
  '=': '4: ##### ..... #####',
  '>': '2: #... .#.. ..#. ...# ..#. .#.. #...',
  '?': '.###. #...# ....# ....# ...#. ..#.. ..#.. ..... ..#..',
  '@': '.#####. #.....# #.###.# #.#.#.# #.#.#.# #.#.#.# #.####. #...... .######',
  'A': '..##.. .#..#. #....# #....# #....# ###### #....# #....# #....#',
  'B': '#####. #....# #....# #....# #####. #....# #....# #....# #####.',
  'C': '.####. #....# #..... #..... #..... #..... #..... #....# .####.',
  'D': '####.. #...#. #....# #....# #....# #....# #....# #...#. ####..',
  'E': '##### #.... #.... #.... ####. #.... #.... #.... #####',
  'F': '##### #.... #.... #.... ####. #.... #.... #.... #....',
  'G': '.####. #....# #..... #..... #..### #....# #....# #....# .####.',
  'H': '#....# #....# #....# #....# ###### #....# #....# #....# #....#',
  'I': '# # # # # # # # #',
  'J': '....# ....# ....# ....# ....# ....# #...# #...# .###.',
  'K': '#....# #...#. #..#.. #.#... ##.... #.#... #..#.. #...#. #....#',
  'L': '#.... #.... #.... #.... #.... #.... #.... #.... #####',
  'M': '#.....# ##...## #.#.#.# #..#..# #.....# #.....# #.....# #.....# #.....#',
  'N': '#....# ##...# #.#..# #.#..# #..#.# #..#.# #...## #....# #....#',
  'O': '.####. #....# #....# #....# #....# #....# #....# #....# .####.',
  'P': '#####. #....# #....# #....# #####. #..... #..... #..... #.....',
  'Q': '.####. #....# #....# #....# #....# #....# #..#.# #...#. .###.#',
  'R': '#####. #....# #....# #....# #####. #..#.. #...#. #....# #....#',
  'S': '.####. #....# #..... #..... .####. .....# .....# #....# .####.',
  'T': '##### ..#.. ..#.. ..#.. ..#.. ..#.. ..#.. ..#.. ..#..',
  'U': '#....# #....# #....# #....# #....# #....# #....# #....# .####.',
  'V': '#.....# #.....# #.....# .#...#. .#...#. .#...#. ..#.#.. ..#.#.. ...#...',
  'W': '#.....# #.....# #.....# #.....# #..#..# #..#..# #.#.#.# ##...## #.....#',
  'X': '#....# #....# .#..#. .#..#. ..##.. .#..#. .#..#. #....# #....#',
  'Y': '#.....# .#...#. .#...#. ..#.#.. ...#... ...#... ...#... ...#... ...#...',
  'Z': '###### .....# ....#. ...#.. ..#... .#.... #..... #..... ######',
  '[': '### #.. #.. #.. #.. #.. #.. #.. #.. ###',
  '\\': '#.... #.... .#... .#... ..#.. ...#. ...#. ....# ....#',
  ']': '### ..# ..# ..# ..# ..# ..# ..# ..# ###',
  '^': '..#.. .#.#. #...#',
  '_': '10: ######',
  '`': '#. .#',
  'a': '2: .###. ....# ....# .#### #...# #...# .####',
  'b': '#.... #.... ####. #...# #...# #...# #...# #...# ####.',
  'c': '2: .###. #...# #.... #.... #.... #...# .###.',
  'd': '....# ....# .#### #...# #...# #...# #...# #...# .####',
  'e': '2: .###. #...# #...# ##### #.... #...# .###.',
  'f': '..## .#.. #### .#.. .#.. .#.. .#.. .#.. .#..',
  'g': '2: .#### #...# #...# #...# #...# #...# .#### ....# #...# .###.',
  'h': '#.... #.... ####. #...# #...# #...# #...# #...# #...#',
  'i': '# . # # # # # # #',
  'j': '..# ... ..# ..# ..# ..# ..# ..# ..# ..# ..# ##.',
  'k': '#.... #.... #...# #..#. #.#.. ##... #.#.. #..#. #...#',
  'l': '#. #. #. #. #. #. #. #. .#',
  'm': '2: ###.##. #..#..# #..#..# #..#..# #..#..# #..#..# #..#..#',
  'n': '2: ####. #...# #...# #...# #...# #...# #...#',
  'o': '2: .###. #...# #...# #...# #...# #...# .###.',
  'p': '2: ####. #...# #...# #...# #...# #...# ####. #.... #.... #....',
  'q': '2: .#### #...# #...# #...# #...# #...# .#### ....# ....# ....#',
  'r': '2: #.## ##.. #... #... #... #... #...',
  's': '2: .#### #.... #.... .###. ....# ....# ####.',
  't': '.#.. .#.. #### .#.. .#.. .#.. .#.. .#.. ..##',
  'u': '2: #...# #...# #...# #...# #...# #...# .####',
  'v': '2: #...# #...# #...# .#.#. .#.#. .#.#. ..#..',
  'w': '2: #.....# #.....# #..#..# #..#..# #..#..# #.#.#.# .#...#.',
  'x': '2: #...# #...# .#.#. ..#.. .#.#. #...# #...#',
  'y': '2: #...# #...# #...# #...# #...# #...# .#### ....# #...# .###.',
  'z': '2: ##### ....# ...#. ..#.. .#... #.... #####',
  '{': '..## .#.. .#.. .#.. #... .#.. .#.. .#.. .#.. ..##',
  '|': '# # # # # # # # # # #',
  '}': '##.. ..#. ..#. ..#. ...# ..#. ..#. ..#. ..#. ##..',
  '~': '4: .##..# #..##.',
  [ELLIPSIS]: '8: #.#.#',
  [MIDDOT]: '4: ## ##',
  [ARROW]: '3: ....#.. .....#. ####### .....#. ....#..',
};

function parseGlyph(spec) {
  const m = /^(\d+):\s*/.exec(spec);
  const offset = m ? Number(m[1]) : 0;
  const rows = (m ? spec.slice(m[0].length) : spec).trim().split(/\s+/);
  const w = rows[0].length;
  if (w < 1 || w > 7 || offset + rows.length > ROWS || !rows.every(r => r.length === w && /^[#.]+$/.test(r))) throw new Error(`bad glyph: ${spec}`);
  const bits = new Uint8Array(w * ROWS);
  rows.forEach((r, y) => { for (let x = 0; x < w; x++) bits[(offset + y) * w + x] = r[x] === '#' ? 1 : 0; });
  return Object.freeze({w, bits});
}
const GLYPHS = new Map(Object.entries(FONT).map(([ch, spec]) => [ch.codePointAt(0), parseGlyph(spec)]));
const SPACE = 32, QUESTION = 63;
/** The characters a card can draw: printable ASCII, the ellipsis, the middle dot and the right arrow. */
export const PNG_OG_CHARSET = Object.freeze([' ', ...[...GLYPHS.keys()].map(c => cp(c))].join(''));

// Bold: every stroke one font pixel wider, to the right. A glyph whose counters are one pixel wide would close up
// (@, %, & and $): it keeps its regular weight in bold text.
const NO_BOLD = new Set(['@', '%', '&', '$'].map(ch => ch.codePointAt(0)));
const boldFor = (code, bold) => bold && !NO_BOLD.has(code);
function boldOf(g) {
  const w = g.w + 1;
  const bits = new Uint8Array(w * ROWS);
  for (let y = 0; y < ROWS; y++) for (let x = 0; x < g.w; x++) if (g.bits[y * g.w + x]) bits[y * w + x] = bits[y * w + x + 1] = 1;
  return {w, bits};
}

// The area of a pixel on the near side of a 45-degree line, d pixels (along both axes together) past its first corner.
const LEVELS = 8;
const tri = d => (d <= 0 ? 0 : d >= 2 ? 1 : d <= 1 ? d * d / 2 : 1 - (2 - d) * (2 - d) / 2);

// A glyph at a scale as coverage levels 0..LEVELS: each font pixel a scale x scale block, its corners cut (ink) or
// filled (no ink) where the EPX rules turn a corner to its neighbours' value.
function buildTile(g, s) {
  const tw = g.w * s, th = ROWS * s;
  const out = new Uint8Array(tw * th);
  const at = (x, y) => (x < 0 || y < 0 || x >= g.w || y >= ROWS ? 0 : g.bits[y * g.w + x]);
  const half = s / 2;
  for (let cy = 0; cy < ROWS; cy++) {
    for (let cx = 0; cx < g.w; cx++) {
      const P = at(cx, cy), N = at(cx, cy - 1), S = at(cx, cy + 1), Wn = at(cx - 1, cy), E = at(cx + 1, cy);
      const tl = Wn === N && Wn !== S && N !== E ? N : P;
      const tr = N === E && N !== Wn && E !== S ? N : P;
      const bl = Wn === S && Wn !== N && S !== E ? S : P;
      const br = E === S && E !== N && S !== Wn ? S : P;
      if (!P && !tl && !tr && !bl && !br) continue;
      const sign = P ? -1 : 1;
      const mTL = tl !== P, mTR = tr !== P, mBL = bl !== P, mBR = br !== P;
      for (let j = 0; j < s; j++) {
        const row = (cy * s + j) * tw + cx * s;
        for (let i = 0; i < s; i++) {
          let c = P;
          if (mTL) c += sign * tri(half - i - j);
          if (mTR) c += sign * tri(half - (s - 1 - i) - j);
          if (mBL) c += sign * tri(half - i - (s - 1 - j));
          if (mBR) c += sign * tri(half - (s - 1 - i) - (s - 1 - j));
          const level = Math.round(Math.min(1, Math.max(0, c)) * LEVELS);
          if (level) out[row + i] = level;
        }
      }
    }
  }
  return Object.freeze({w: tw, h: th, data: out});
}
const TILES = new Map();
const TILES_MAX = 2048;
const glyphOf = code => GLYPHS.get(code) ?? GLYPHS.get(QUESTION);
function tileFor(code, scale, boldText) {
  const bold = boldFor(code, boldText);
  const key = code * 64 + scale * 2 + (bold ? 1 : 0);
  let t = TILES.get(key);
  if (!t) {
    const g = glyphOf(code);
    t = buildTile(bold ? boldOf(g) : g, scale);
    if (TILES.size >= TILES_MAX) TILES.clear();
    TILES.set(key, t);
  }
  return t;
}
// Advance and left bearing in half font pixels. A glyph has half a pixel each side; a narrow one (one or two pixels
// wide: i, l, I, punctuation) a whole pixel each side; monospace text centres each glyph in seven pixels.
function advanceOf(code, bold, mono) {
  if (code === SPACE) return mono ? [14, 0] : [8, 0];
  const g = glyphOf(code), w = g.w + (boldFor(code, bold) ? 1 : 0);
  if (mono) return [14, Math.max(0, 7 - w)];
  return g.w <= 2 ? [2 * w + 4, 2] : [2 * w + 2, 1];
}
const SCALES = new Set([2, 3, 4, 5, 6, 7, 8]);
function styleOf({scale = 2, bold = false, mono = false} = {}) {
  if (!SCALES.has(scale)) throw new RangeError('scale must be a whole number from 2 to 8');
  return {scale, bold: bold === true, mono: mono === true};
}
function measure(text, style) {
  const {scale, bold, mono} = styleOf(style);
  let half = 0;
  for (const ch of text) half += advanceOf(ch.codePointAt(0), bold, mono)[0];
  return Math.round(half * scale / 2);
}

// ------------------------------------------------------------------------------------------------ the text
// Typographic punctuation folded to ASCII before anything outside the font is dropped.
const FOLD = new Map([
  ...[0x2018, 0x2019, 0x201a, 0x201b, 0x2032, 0x2035].map(c => [cp(c), "'"]),
  ...[0x201c, 0x201d, 0x201e, 0x201f, 0x2033, 0x2036, 0xab, 0xbb].map(c => [cp(c), '"']),
  ...[0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212].map(c => [cp(c), '-']),
  ...[0x2022, 0x2219, 0x22c5].map(c => [cp(c), MIDDOT]),
]);
const KEEP = new Set(PNG_OG_CHARSET);
/**
 * Text for a card: at most `max` characters of the font, or ''. A non-string (a number excepted) is no text. Spaces and
 * line breaks become one space; control, format and bidi characters are dropped; accents fold to ASCII; what the font
 * lacks is dropped; then the forbidden words become [omitted], after the cut too.
 */
export function cleanPngText(value, max = 120) {
  let s = typeof value === 'string' ? value.slice(0, 2048) : typeof value === 'number' && Number.isFinite(value) ? String(value) : '';
  if (!s) return '';
  let out = '';
  for (const ch of s.normalize('NFKD')) {
    if (/[\p{Zs}\p{Zl}\p{Zp}\t\n\v\f\r]/u.test(ch)) out += ' ';
    else if (FOLD.has(ch)) out += FOLD.get(ch);
    else if (KEEP.has(ch)) out += ch;
  }
  s = out.replace(/ {2,}/g, ' ').trim();
  return bounded(s, Math.max(1, Math.min(2048, max | 0)));
}
// A cut to `max` characters with an ellipsis, scrubbed; repeated until nothing changes (a cut can end a word the list
// holds only as a whole word, when the cut leaves a word's first letters standing alone before the ellipsis).
function bounded(s, max) {
  for (let k = 0; k < 8; k++) {
    const chars = [...s];
    const cut = chars.length > max ? chars.slice(0, Math.max(0, max - 1)).join('').trimEnd() + ELLIPSIS : s;
    const scrubbed = cut.replace(FORBIDDEN_ALL, OMITTED);
    if (scrubbed === cut && [...cut].length <= max) return cut;
    s = scrubbed;
  }
  return FORBIDDEN_RE.test(s) ? '' : [...s].slice(0, max).join('');
}
// The longest prefix of `text` (ending in an ellipsis when cut) that fits `maxWidth` pixels in `style`, scrubbed. No
// glyph advances less than three font pixels, so what could ever fit is cut first, and the loop stays short.
function fitWidth(text, maxWidth, style) {
  const {scale} = styleOf(style);
  const room = Math.max(1, Math.floor(maxWidth / (3 * scale)) + 1);
  const all = [...text];
  let s = all.length > room ? all.slice(0, room).join('') + ELLIPSIS : text;
  for (let k = 0; k < 2 * room + 64; k++) {
    if (FORBIDDEN_RE.test(s)) { s = s.replace(FORBIDDEN_ALL, OMITTED); continue; }
    if (measure(s, style) <= maxWidth) return s;
    const chars = [...(s.endsWith(ELLIPSIS) ? s.slice(0, -1) : s)];
    if (chars.length <= 1) return '';
    s = chars.slice(0, -1).join('').trimEnd() + ELLIPSIS;
  }
  return '';
}
// Greedy word wrap into at most maxLines lines of maxWidth pixels; the last line takes the rest, cut to fit.
function wrapLines(text, maxWidth, maxLines, style) {
  if (maxLines <= 1) return [fitWidth(text, maxWidth, style)].filter(Boolean);
  const words = text.split(' ').filter(Boolean);
  const lines = [];
  let line = '';
  for (let i = 0; i < words.length; i++) {
    const next = line ? `${line} ${words[i]}` : words[i];
    if (measure(next, style) <= maxWidth || !line) { line = next; continue; }
    lines.push(line);
    line = words[i];
    if (lines.length === maxLines - 1) { line = words.slice(i).join(' '); break; }
  }
  if (line) lines.push(line);
  return lines.slice(0, maxLines).map(l => fitWidth(l, maxWidth, style)).filter(Boolean);
}
// The largest scale from max down to min at which every line fits maxWidth (min when none does).
function fitScale(lines, maxWidth, {max, min, bold = false, mono = false}) {
  for (let s = max; s > min; s--) if (lines.every(l => measure(l, {scale: s, bold, mono}) <= maxWidth)) return s;
  return min;
}

// ------------------------------------------------------------------------------------------------ the canvas
const hexRgb = hex => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16));
const toLinear = c => { const v = c / 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
const toSrgb = l => Math.max(0, Math.min(255, Math.round((l <= 0.0031308 ? 12.92 * l : 1.055 * l ** (1 / 2.4) - 0.055) * 255)));

const SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const CRC_TABLE = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c;
  }
  return t;
})();
/** CRC-32 (ISO 3309, as PNG chunks use it) of bytes. */
export function pngCrc32(buf) {
  let c = -1;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}
function chunk(type, data) {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, 'latin1');
  data.copy(out, 8);
  out.writeUInt32BE(pngCrc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}

class Canvas {
  constructor() {
    this.stride = W + 1;
    this.data = Buffer.alloc(H * this.stride);   // every filter byte 0 (None), every pixel index 0 (COLORS.bg)
    this.palette = [];
    this.blends = new Map();
    this.c = {};
    for (const [name, hex] of Object.entries(COLORS)) this.c[name] = this.add(hexRgb(hex));
  }
  add(rgb) {
    if (this.palette.length >= 256) return -1;
    this.palette.push(rgb);
    return this.palette.length - 1;
  }
  // The palette entry of fg over bg at level/LEVELS coverage, mixed in linear light; the nearer end when the palette
  // is full.
  blend(fg, bg, level) {
    if (level >= LEVELS) return fg;
    if (level <= 0 || fg === bg) return bg;
    const key = (fg << 16) | (bg << 8) | level;
    let i = this.blends.get(key);
    if (i === undefined) {
      const t = level / LEVELS, a = this.palette[fg], b = this.palette[bg];
      i = this.add([0, 1, 2].map(k => toSrgb(toLinear(b[k]) + (toLinear(a[k]) - toLinear(b[k])) * t)));
      if (i < 0) i = level * 2 >= LEVELS ? fg : bg;
      this.blends.set(key, i);
    }
    return i;
  }
  rect(x, y, w, h, idx) {
    const x0 = Math.max(0, x), x1 = Math.min(W, x + w), y0 = Math.max(0, y), y1 = Math.min(H, y + h);
    if (x1 <= x0) return;
    for (let py = y0; py < y1; py++) {
      const row = py * this.stride + 1;
      this.data.fill(idx, row + x0, row + x1);
    }
  }
  plot(px, py, idx, level) {
    if (px < 0 || py < 0 || px >= W || py >= H || level <= 0) return;
    const p = py * this.stride + 1 + px;
    this.data[p] = this.blend(idx, this.data[p], level);
  }
  // A rounded rectangle, its corners anti-aliased by their distance to the corner circle.
  round(x, y, w, h, r, idx) {
    r = Math.max(0, Math.min(r, Math.floor(Math.min(w, h) / 2)));
    for (let py = y; py < y + h; py++) {
      const cy = py + 0.5;
      const dy = cy < y + r ? y + r - cy : cy > y + h - r ? cy - (y + h - r) : 0;
      if (dy === 0) { this.rect(x, py, w, 1, idx); continue; }
      this.rect(x + r, py, w - 2 * r, 1, idx);
      for (let k = 0; k < r; k++) {
        const dx = r - (k + 0.5);
        const level = Math.round(Math.max(0, Math.min(1, r - Math.hypot(dx, dy) + 0.5)) * LEVELS);
        this.plot(x + k, py, idx, level);
        this.plot(x + w - 1 - k, py, idx, level);
      }
    }
  }
  // A panel: a rounded rectangle with a border of bw pixels.
  panel(x, y, w, h, r, fill, border, bw = 2) {
    this.round(x, y, w, h, r, border);
    this.round(x + bw, y + bw, w - 2 * bw, h - 2 * bw, Math.max(0, r - bw), fill);
  }
  // A capsule bar of segments [{px, idx}] laid left to right with gaps of the colour under them; the track colour
  // fills what the segments leave.
  bar(x, y, w, h, segments, trackIdx, gap = 4) {
    const r = h / 2;
    const spans = [];
    let at = x;
    for (const {px, idx} of segments) {
      if (px <= 0) continue;
      spans.push([at, Math.min(x + w, at + px), idx]);
      at += px;
    }
    for (let py = y; py < y + h; py++) {
      const cy = py + 0.5;
      for (let px = x; px < x + w; px++) {
        const cx = px + 0.5;
        const dx = cx < x + r ? x + r - cx : cx > x + w - r ? cx - (x + w - r) : 0;
        const dy = Math.abs(cy - (y + r));
        const level = dx === 0 ? LEVELS : Math.round(Math.max(0, Math.min(1, r - Math.hypot(dx, dy) + 0.5)) * LEVELS);
        if (!level) continue;
        let idx = trackIdx;
        for (let k = 0; k < spans.length; k++) {
          const [a, b, color] = spans[k];
          if (px >= a && px < b) {
            idx = k > 0 && px < a + gap ? -1 : color;
            break;
          }
        }
        if (idx >= 0) this.plot(px, py, idx, level);
      }
    }
  }
  tile(t, x, y, idx) {
    for (let j = 0; j < t.h; j++) {
      const py = y + j;
      if (py < 0 || py >= H) continue;
      const row = py * this.stride + 1, src = j * t.w;
      for (let i = 0; i < t.w; i++) {
        const level = t.data[src + i];
        if (!level) continue;
        const px = x + i;
        if (px < 0 || px >= W) continue;
        this.data[row + px] = level >= LEVELS ? idx : this.blend(idx, this.data[row + px], level);
      }
    }
  }
  // Text whose cap height starts at y; x is its left edge (align left), right edge (right) or centre (center).
  // Returns its width in pixels.
  text(str, x, y, color, style = {}, align = 'left') {
    const st = styleOf(style);
    const width = measure(str, st);
    const x0 = align === 'right' ? x - width : align === 'center' ? x - Math.round(width / 2) : x;
    let half = 0;
    for (const ch of str) {
      const code = ch.codePointAt(0);
      const [adv, left] = advanceOf(code, st.bold, st.mono);
      if (code !== SPACE) this.tile(tileFor(code, st.scale, st.bold), x0 + Math.round((half + left) * st.scale / 2), y, color);
      half += adv;
    }
    return width;
  }
  // Runs of text [str, colorIdx] in one style, one after another from x; returns each run's [left, right].
  runs(parts, x, y, style) {
    const st = styleOf(style);
    let half = 0;
    const out = [];
    for (const [str, color] of parts) {
      const start = x + Math.round(half * st.scale / 2);
      for (const ch of str) {
        const code = ch.codePointAt(0);
        const [adv, left] = advanceOf(code, st.bold, st.mono);
        if (code !== SPACE) this.tile(tileFor(code, st.scale, st.bold), x + Math.round((half + left) * st.scale / 2), y, color);
        half += adv;
      }
      out.push([start, x + Math.round(half * st.scale / 2)]);
    }
    return out;
  }
  png() {
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(W, 0);
    ihdr.writeUInt32BE(H, 4);
    ihdr[8] = 8;   // bit depth
    ihdr[9] = 3;   // indexed color; compression, filter and interlace methods 0
    const plte = Buffer.alloc(this.palette.length * 3);
    this.palette.forEach(([r, g, b], i) => { plte[i * 3] = r; plte[i * 3 + 1] = g; plte[i * 3 + 2] = b; });
    const encode = level => Buffer.concat([SIGNATURE, chunk('IHDR', ihdr), chunk('PLTE', plte),
      chunk('IDAT', deflateSync(this.data, {level, memLevel: 9})), chunk('IEND', Buffer.alloc(0))]);
    let out = encode(6);
    if (out.length > PNG_OG_MAX_BYTES) out = encode(9);
    if (out.length > PNG_OG_MAX_BYTES) throw new RangeError('a card would exceed 64 KiB');
    return out;
  }
}

// ------------------------------------------------------------------------------------------------ the values
const record = v => (v !== null && typeof v === 'object' && !Array.isArray(v) ? v : {});
const OWNER_SEG_RE = /^[A-Za-z0-9_.-]{1,39}$/;
const REPO_SEG_RE = /^[A-Za-z0-9_.-]{1,100}$/;
const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$/;
const SHA_RE = /^[0-9a-f]{40}$/i;
const PR_NUMBER_RE = /^[1-9][0-9]{0,6}$/;
// owner/repo exactly as GitHub writes one (never . or .., never a leading hyphen), or null.
function repoOf(value) {
  if (typeof value !== 'string' || value.length > 140) return null;
  const parts = value.split('/');
  if (parts.length !== 2) return null;
  const [owner, name] = parts;
  const ok = OWNER_SEG_RE.test(owner) && REPO_SEG_RE.test(name) && ![owner, name].some(p => p === '.' || p === '..' || p.startsWith('-'));
  return ok ? value : null;
}
const loginOf = v => (typeof v === 'string' && LOGIN_RE.test(v) ? v : null);
function prNumberOf(v) {
  if (typeof v === 'number') return Number.isSafeInteger(v) && v >= 1 && v <= 9_999_999 ? v : null;
  return typeof v === 'string' && PR_NUMBER_RE.test(v) ? Number(v) : null;
}
function countOf(v) {
  if (typeof v === 'number') return Number.isSafeInteger(v) && v >= 0 ? v : null;
  if (Array.isArray(v)) return v.length;
  return typeof v === 'string' && /^(?:0|[1-9][0-9]{0,8})$/.test(v) ? Number(v) : null;
}
const firstCount = (...vs) => { for (const v of vs) { const n = countOf(v); if (n !== null) return n; } return null; };
const commas = n => (n > 9_999_999 ? '9,999,999+' : String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','));
const shown = n => (n === null ? '-' : commas(n));
// A path or URL part with a forbidden word is not drawn: the address falls back to the site's.
const safeAddress = (text, fallback) => (FORBIDDEN_RE.test(text) ? fallback : text);

// ------------------------------------------------------------------------------------------------ the frame
const M = 56;                 // the margin
const CONTENT = W - 2 * M;    // 1088
const FOOT_Y = 578;
// Every card: the top bar in its accent, the mark and name, what the card is, two rules and the footer's address.
function frame({kind, accent = 'emerald'}) {
  const cv = new Canvas();
  const c = cv.c;
  cv.rect(0, 0, W, 8, c[accent]);
  cv.round(M, 44, 40, 40, 10, c.emerald);
  cv.text('G', M + 20, 51, c.bg, {scale: 3, bold: true}, 'center');
  cv.text('GitBills', M + 56, 51, c.ink, {scale: 3, bold: true});
  cv.text(fitWidth(kind, 560, {scale: 3}), W - M, 51, c.muted, {scale: 3}, 'right');
  cv.rect(M, 110, CONTENT, 2, c.border);
  cv.rect(M, 552, CONTENT, 2, c.border);
  return cv;
}
// The footer: the card's address (monospace, emerald) and a note at the right while both fit.
function footer(cv, address, note) {
  const c = cv.c;
  const mono = {scale: 2, mono: true};
  const noteWidth = note ? measure(note, {scale: 2}) : 0;
  const room = CONTENT - (noteWidth ? noteWidth + 40 : 0);
  if (measure(address, mono) <= room) {
    cv.text(address, M, FOOT_Y, c.emerald, mono);
    if (note) cv.text(note, W - M, FOOT_Y, c.muted, {scale: 2}, 'right');
  } else cv.text(fitWidth(address, CONTENT, mono), M, FOOT_Y, c.emerald, mono);
}
// A stat tile: a panel with a label, a value in its colour and an optional note under it.
function tile(cv, x, y, w, h, label, value, valueColor, {valueScale = 6, note = null, mono = false, regular = false} = {}) {
  const c = cv.c;
  cv.panel(x, y, w, h, 16, c.card, c.border);
  cv.text(fitWidth(label, w - 48, {scale: 2}), x + 24, y + 24, c.muted, {scale: 2});
  const bold = !mono && !regular;
  const style = {scale: valueScale, bold, mono};
  const scale = fitScale([value], w - 48, {max: valueScale, min: 2, bold, mono});
  cv.text(fitWidth(value, w - 48, {...style, scale}), x + 24, y + 62 + (valueScale - scale) * 4, valueColor, {...style, scale});
  if (note) cv.text(fitWidth(note, w - 48, {scale: 2}), x + 24, y + h - 40, c.muted, {scale: 2});
}

// ------------------------------------------------------------------------------------------------ the cards
/** GET /og/gitbills.png: the flagship card, GitBills, a clean bill of health for pull requests. Always the same bytes. */
export function renderBrandOgPng() {
  const cv = frame({kind: 'Zero-checkout PR receipts'});
  const c = cv.c;
  const lines = ['A clean bill of health', 'for pull requests.'];
  const h1 = fitScale(lines, CONTENT, {max: 7, min: 4, bold: true});
  const h1Top = 146, line2 = h1Top + h1 * 13, ledeTop = line2 + h1 * 9 + 34;
  cv.text(lines[0], M, h1Top, c.ink, {scale: h1, bold: true});
  cv.text(lines[1], M, line2, c.ink, {scale: h1, bold: true});
  cv.text(fitWidth('Diff security, AGENTS.md policy & cross-repo merge history.', CONTENT, {scale: 3}), M, ledeTop, c.muted, {scale: 3});
  // The URL swap as a diff: hub out, bills in.
  const top = ledeTop + 27 + 45;
  cv.panel(M, top, CONTENT, 112, 16, c.card, c.border);
  const mono = {scale: 3, mono: true};
  const tintOut = cv.blend(c.crimson, c.card, 2), tintIn = cv.blend(c.emerald, c.card, 2);
  const lineOut = [['- ', c.crimson], ['git', c.muted], ['hub', c.crimson], ['.com/owner/repo/pull/42', c.muted]];
  const lineIn = [['+ ', c.emerald], ['git', c.ink], ['bills', c.emerald], ['.com/owner/repo/pull/42', c.ink]];
  const x = M + 32;
  // the word highlights first, measured as the runs will lay them out
  const widthOf = parts => parts.map(([s]) => measure(s, mono));
  const [w0, w1, w2] = widthOf(lineOut), [v0, v1, v2] = widthOf(lineIn);
  cv.round(x + w0 + w1 - 3, top + 18, w2 + 6, 36, 6, tintOut);
  cv.round(x + v0 + v1 - 3, top + 60, v2 + 6, 36, 6, tintIn);
  cv.runs(lineOut, x, top + 22, mono);
  cv.runs(lineIn, x, top + 64, mono);
  cv.rect(x + w0 + w1, top + 22 + 13, w2, 3, c.crimson);
  footer(cv, 'gitbills.com', 'Free for open source');
  return cv.png();
}

/** GET /og/report.png: the 100-PR blind holdout report social card. Always the same bytes. */
export function renderReportOgPng() {
  const cv = frame({kind: '100-PR blind holdout', accent: 'emerald'});
  const c = cv.c;
  const lines = ['50 of 50 Rejected PRs', 'Passed a Diff-Only Check'];
  const h1 = fitScale(lines, CONTENT, {max: 6, min: 4, bold: true});
  const h1Top = 140, line2 = h1Top + h1 * 12, subTop = line2 + h1 * 9 + 22;
  cv.text(lines[0], M, h1Top, c.ink, {scale: h1, bold: true});
  cv.text(lines[1], M, line2, c.ink, {scale: h1, bold: true});
  cv.text(fitWidth(`Blind holdout across 25 unseen OSS repos ${MIDDOT} diff-only checks vs real merge history`, CONTENT, {scale: 3}), M, subTop, c.muted, {scale: 3});
  const top = 352, th = 166, gap = 20, tw = Math.floor((CONTENT - gap) / 2);
  tile(cv, M, top, tw, th, 'Author A (merged PR)', `18 merges ${MIDDOT} 90%`, c.emerald,
    {valueScale: 4, note: `9 external repos ${MIDDOT} clean diff`});
  tile(cv, M + tw + gap, top, CONTENT - tw - gap, th, 'Author B (rejected PR)', `1 merge ${MIDDOT} 3%`, c.crimson,
    {valueScale: 4, note: `40 PRs in 7 days ${MIDDOT} clean diff`});
  footer(cv, 'gitbills.com/report', 'Reproducible study');
  return cv.png();
}

/** GET /og/credit.png: state-free peer-to-peer agent credit and Proof-of-Work reserves social card. Always the same bytes. */
export function renderCreditOgPng() {
  const cv = frame({kind: 'Peer-to-peer agent credit', accent: 'emerald'});
  const c = cv.c;
  const lines = ['State-Free Agent Credit', '& Proof-of-Work Reserves'];
  const h1 = fitScale(lines, CONTENT, {max: 6, min: 4, bold: true});
  const h1Top = 140, line2 = h1Top + h1 * 12, subTop = line2 + h1 * 9 + 22;
  cv.text(lines[0], M, h1Top, c.ink, {scale: h1, bold: true});
  cv.text(lines[1], M, line2, c.ink, {scale: h1, bold: true});
  cv.text(fitWidth(`secp256k1 Schnorr bills ${MIDDOT} Acceptance Houses ${MIDDOT} Par loop set-off`, CONTENT, {scale: 3}), M, subTop, c.muted, {scale: 3});
  const top = 352, th = 166, gap = 16, tw = Math.floor((CONTENT - 2 * gap) / 3);
  tile(cv, M, top, tw, th, 'Layer 1: Signed Bill', '0% lock', c.emerald,
    {valueScale: 4, note: `secp256k1 ${MIDDOT} par set-off`});
  tile(cv, M + tw + gap, top, tw, th, 'Layer 2: Cover', '22% cap', c.ink,
    {valueScale: 4, note: `Acceptance Houses ${MIDDOT} FIFO`});
  tile(cv, M + 2 * (tw + gap), top, CONTENT - 2 * (tw + gap), th, 'Layer 3: Reserves', 'HTLC + AVL+', c.emerald,
    {valueScale: 4, note: 'Non-custodial PoW locks'});
  footer(cv, 'gitbills.com/credit', `No state ${MIDDOT} No custodian ${MIDDOT} No printed coin`);
  return cv.png();
}

const VERDICTS = Object.freeze({
  fast_tracked: {label: 'READY FOR REVIEW', color: 'emerald'},
  needs_vouch: {label: `CLEAN ${MIDDOT} NEEDS VOUCH`, color: 'amber'},
  blocked: {label: 'BLOCKED', color: 'crimson'},
  unknown: {label: 'NOT EVALUATED', color: 'muted'},
});
// The receipt's verdict (gitbills-pr-receipt/1, or the card's own words for it).
function verdictOf(v) {
  if (v === 'ready_for_review' || v === 'fast_tracked') return VERDICTS.fast_tracked;
  if (v === 'awaiting_maintainer_vouch' || v === 'clean_needs_vouch' || v === 'needs_vouch') return VERDICTS.needs_vouch;
  if (v === 'attention_required' || v === 'blocked') return VERDICTS.blocked;
  return VERDICTS.unknown;
}

/**
 * A pull request's receipt card. `receipt` is the URL swap's receipt as JSON (repo_display or repo, pr_number,
 * title, verdict, author, head_sha, lines_added, lines_removed, security.risk_grade, standing.decision); the card's
 * own names number, additions, deletions and security_grade are read too. The author is never shown beside a
 * repository VOUCHED.td policy block.
 */
export function renderPrReceiptPng(receipt) {
  const r = record(receipt);
  const repo = repoOf(r.repo_display) ?? repoOf(r.repo);
  const number = prNumberOf(r.pr_number) ?? prNumberOf(r.number);
  const verdict = verdictOf(r.verdict);
  const cv = frame({kind: 'PR receipt', accent: verdict.color === 'muted' ? 'border' : verdict.color});
  const c = cv.c;
  const heading = `${repo ? cleanPngText(repo, 140) : 'Repository unknown'} #${number ?? '?'}`;
  const hs = fitScale([heading], CONTENT, {max: 5, min: 3, bold: true});
  cv.text(fitWidth(heading, CONTENT, {scale: hs, bold: true}), M, 146, c.ink, {scale: hs, bold: true});
  let y = 146 + hs * 9 + 26;
  const title = cleanPngText(r.title, 300) || 'Untitled pull request';
  for (const line of wrapLines(title, CONTENT, 2, {scale: 3})) { cv.text(line, M, y, c.muted, {scale: 3}); y += 40; }
  // the verdict pill
  const pillStyle = {scale: 3, bold: true};
  const pw = measure(verdict.label, pillStyle) + 52;
  y += 8;
  cv.round(M, y, pw, 56, 28, c[verdict.color]);
  cv.text(verdict.label, M + Math.round(pw / 2), y + 15, c.bg, pillStyle, 'center');
  // the facts
  const policyBlocked = record(r.standing).decision === 'blocked_by_vouched_td_policy'
    || (Array.isArray(r.attention_reasons) && r.attention_reasons.includes('vouched_td_policy'));
  const login = policyBlocked ? null : loginOf(r.author);
  const author = login && !FORBIDDEN_RE.test(login) ? `@${login}` : 'Not shown';
  const sha = typeof r.head_sha === 'string' && SHA_RE.test(r.head_sha) ? r.head_sha.slice(0, 12).toLowerCase() : 'unknown';
  const added = firstCount(r.lines_added, r.additions), removed = firstCount(r.lines_removed, r.deletions);
  const gradeRaw = record(r.security).risk_grade ?? r.security_grade;
  const grade = typeof gradeRaw === 'string' && /^[A-F]$/.test(gradeRaw) ? gradeRaw : null;
  const gradeColor = grade === 'A' || grade === 'B' ? c.emerald : grade === 'C' ? c.amber : grade ? c.crimson : c.muted;
  const top = Math.max(y + 80, 388), th = 140, gap = 16, tw = (CONTENT - 3 * gap) / 4;
  const rawAuthorGh = !policyBlocked && author !== 'Not shown'
    ? record(r.author_github_record ?? record(r.standing).github_public_record)
    : null;
  const authorGh = rawAuthorGh ? githubCountsOf(rawAuthorGh) : null;
  const fallbackMerged = rawAuthorGh && !authorGh ? wholeCount(rawAuthorGh.external_merged_prs) : null;
  const fallbackRate = rawAuthorGh && !authorGh && typeof rawAuthorGh.external_merge_rate === 'number'
    && Number.isFinite(rawAuthorGh.external_merge_rate) && rawAuthorGh.external_merge_rate >= 0 && rawAuthorGh.external_merge_rate <= 1
    ? rawAuthorGh.external_merge_rate : null;
  const noteMerged = authorGh ? authorGh.merged : fallbackMerged;
  const noteRate = authorGh ? authorGh.rate : fallbackRate;
  const authorNote = noteMerged && noteMerged > 0
    ? `${commas(noteMerged)} merge${noteMerged === 1 ? '' : 's'}${noteRate !== null ? ` ${MIDDOT} ${Math.round(noteRate * 100)}%` : ''}`
    : null;
  tile(cv, M, top, tw, th, 'Author', author, author === 'Not shown' ? c.muted : c.ink, {valueScale: 3, regular: true, note: authorNote});
  tile(cv, M + (tw + gap), top, tw, th, 'Head commit', sha, sha === 'unknown' ? c.muted : c.ink, {valueScale: 3, mono: true});
  // the diff: + in emerald, - in crimson
  const dx = M + 2 * (tw + gap);
  cv.panel(dx, top, tw, th, 16, c.card, c.border);
  cv.text('Diff', dx + 24, top + 24, c.muted, {scale: 2});
  const diffStyle = {scale: 3, bold: true};
  const plus = `+${shown(added)}`, minus = `-${shown(removed)}`;
  const ds = fitScale([`${plus}  ${minus}`], tw - 48, {max: 3, min: 2, bold: true});
  const pwid = cv.text(plus, dx + 24, top + 62, c.emerald, {...diffStyle, scale: ds});
  cv.text(minus, dx + 24 + pwid + measure('  ', {scale: ds}), top + 62, c.crimson, {...diffStyle, scale: ds});
  tile(cv, M + 3 * (tw + gap), top, tw, th, 'Security', grade ? `Grade ${grade}` : 'Unknown', gradeColor, {valueScale: 3});
  footer(cv, repo && number ? safeAddress(`gitbills.com/${repo}/pull/${number}`, 'gitbills.com') : 'gitbills.com', 'Replace hub with bills');
  return cv.png();
}

/**
 * A repository's queue card. `summary` is a triage result ({repo or display, summary: {bucket_counts}}) or plain
 * counts ({repo, ready, needs_vouch, attention}). Needs a vouch counts newcomers and batch triage together: both are
 * clean pull requests waiting for a vouch.
 */
export function renderRepoQueuePng(summary) {
  const s = record(summary);
  const counts = {...record(s.counts), ...record(s.bucket_counts), ...record(record(s.summary).bucket_counts)};
  const repo = repoOf(s.display) ?? repoOf(s.repo_display) ?? repoOf(s.repo);
  const ready = firstCount(counts.ready_for_review, counts.ready, s.ready);
  const vouchParts = [counts.newcomers_awaiting_vouch, counts.batch_triage_bursts_and_vendors].map(countOf);
  const needs = vouchParts.some(n => n !== null) ? vouchParts.reduce((a, n) => a + (n ?? 0), 0) : firstCount(counts.needs_vouch, s.needs_vouch);
  const attention = firstCount(counts.attention_required, counts.attention, s.attention);
  const cv = frame({kind: 'Pull request queue'});
  const c = cv.c;
  const name = repo ? cleanPngText(repo, 140) : 'Repository unknown';
  const hs = fitScale([name], CONTENT, {max: 5, min: 3, bold: true});
  cv.text(fitWidth(name, CONTENT, {scale: hs, bold: true}), M, 146, c.ink, {scale: hs, bold: true});
  const known = [ready, needs, attention].filter(n => n !== null);
  const total = known.reduce((a, n) => a + n, 0);
  const top = 280, th = 150, gap = 16, tw = Math.floor((CONTENT - 2 * gap) / 3);
  if (known.length === 0) {
    cv.text('Live PR Queue Triage', M, 146 + hs * 9 + 24, c.muted, {scale: 3});
    tile(cv, M, top, tw, 165, 'Engine 1', 'Diff X-Ray', c.emerald, {valueScale: 4, note: '14 security & slop rules'});
    tile(cv, M + tw + gap, top, tw, 165, 'Engine 2', 'AGENTS.md', c.ink, {valueScale: 4, note: 'Executable repo policy'});
    tile(cv, M + 2 * (tw + gap), top, CONTENT - 2 * (tw + gap), 165, 'Engine 3', 'Merge Record', c.emerald,
      {valueScale: 4, note: 'Cross-repo GitHub history'});
    cv.text(fitWidth(`Zero checkout ${MIDDOT} deterministic <1ms checks ${MIDDOT} live GitHub API`, CONTENT, {scale: 3}), M, 478, c.muted, {scale: 3});
    footer(cv, repo ? safeAddress(`gitbills.com/${repo}`, 'gitbills.com') : 'gitbills.com', 'Replace hub with bills');
    return cv.png();
  }
  const sub = `${commas(total)} open pull request${total === 1 ? '' : 's'}, sorted by standing`;
  cv.text(sub, M, 146 + hs * 9 + 24, c.muted, {scale: 3});
  tile(cv, M, top, tw, th, 'Ready for review', shown(ready), ready === null ? c.muted : c.emerald, {valueScale: 6});
  tile(cv, M + tw + gap, top, tw, th, 'Needs a vouch', shown(needs), needs === null ? c.muted : c.amber, {valueScale: 6});
  tile(cv, M + 2 * (tw + gap), top, CONTENT - 2 * (tw + gap), th, 'Attention', shown(attention), attention === null ? c.muted : c.crimson, {valueScale: 6});
  // the stacked bar, in the same order and colours
  const segs = [];
  if (total > 0) {
    const parts = [[ready ?? 0, c.emerald], [needs ?? 0, c.amber], [attention ?? 0, c.crimson]].filter(([n]) => n > 0);
    let used = 0;
    parts.forEach(([n, idx], i) => {
      const px = i === parts.length - 1 ? CONTENT - used : Math.max(12, Math.round(CONTENT * n / total));
      segs.push({px, idx});
      used += px;
    });
  }
  cv.bar(M, 462, CONTENT, 28, segs, c.track);
  footer(cv, repo ? safeAddress(`gitbills.com/${repo}`, 'gitbills.com') : 'gitbills.com', 'Replace hub with bills');
  return cv.png();
}

// W82: a public GitHub record's tier as the card draws it.
const TIER_CARD = Object.freeze({
  proven_contributor: {value: 'Proven', note: 'contributor tier', color: 'emerald'},
  emerging_contributor: {value: 'Emerging', note: 'contributor tier', color: 'ink'},
  high_volume_low_merge: {value: 'Low merge', note: 'high volume, low merge rate', color: 'crimson'},
  newcomer: {value: 'Newcomer', note: 'no merge yet', color: 'muted'},
});
const wholeCount = v => (Number.isSafeInteger(v) && v >= 0 && v <= 1e9 ? v : null);
// The counts of a public GitHub record (gitbills-github-record/1) that show activity, or null. The rate is the counts'
// own (merged over merged and closed unmerged), never one the input states.
function githubCountsOf(value) {
  const g = record(value);
  const merged = wholeCount(g.external_merged_prs), closed = wholeCount(g.external_closed_unmerged_prs), recent = wholeCount(g.recent_7d_external_prs);
  if (merged === null || closed === null || recent === null || !Object.hasOwn(TIER_CARD, g.standing_tier) || merged + closed === 0) return null;
  const resolved = merged + closed;
  return {merged, closed, resolved, rate: merged / resolved, recent, burst: g.burst_warning === true, tier: g.standing_tier};
}
// The standing card of a login with no verified merge, from its public GitHub record: GitHub's counts, said to be so.
function renderGitHubStandingPng(login, g) {
  const cv = frame({kind: 'Contributor track record', accent: g.burst || g.tier === 'high_volume_low_merge' ? 'amber' : 'emerald'});
  const c = cv.c;
  const name = login && !FORBIDDEN_RE.test(login) ? `@${login}` : 'Contributor unknown';
  const hs = fitScale([name], CONTENT, {max: 6, min: 3, bold: true});
  cv.text(fitWidth(name, CONTENT, {scale: hs, bold: true}), M, 146, c.ink, {scale: hs, bold: true});
  cv.text(fitWidth('Public cross-repo pull request history on GitHub.', CONTENT, {scale: 3}), M, 146 + hs * 9 + 24, c.muted, {scale: 3});
  const top = 280, th = 170, gap = 16, tw = Math.floor((CONTENT - 2 * gap) / 3);
  tile(cv, M, top, tw, th, 'External merges', shown(g.merged), g.merged ? c.emerald : c.muted, {valueScale: 6, note: `${shown(g.resolved)} resolved`});
  const rateColor = g.rate >= 0.7 ? c.emerald : g.rate >= 0.25 ? c.amber : c.crimson;
  tile(cv, M + tw + gap, top, tw, th, 'Merge rate', `${Math.round(g.rate * 100)}%`, rateColor, {valueScale: 6, note: `${shown(g.closed)} closed unmerged`});
  const tier = TIER_CARD[g.tier];
  tile(cv, M + 2 * (tw + gap), top, CONTENT - 2 * (tw + gap), th, 'Standing tier', tier.value, c[tier.color],
    {valueScale: 5, note: g.burst ? `Burst: ${shown(g.recent)} PRs in 7 days` : tier.note});
  cv.text(fitWidth(`Public GitHub search ${MIDDOT} Replace hub with bills`, CONTENT, {scale: 3}), M, 482, c.muted, {scale: 3});
  footer(cv, login ? safeAddress(`gitbills.com/contributors/${login}`, 'gitbills.com') : 'gitbills.com', 'Public merge record');
  return cv.png();
}

function renderBusyStandingPng(login) {
  const cv = frame({kind: 'Contributor track record', accent: 'amber'});
  const c = cv.c;
  const name = login && !FORBIDDEN_RE.test(login) ? `@${login}` : 'Contributor';
  const hs = fitScale([name], CONTENT, {max: 6, min: 3, bold: true});
  cv.text(fitWidth(name, CONTENT, {scale: hs, bold: true}), M, 146, c.ink, {scale: hs, bold: true});
  cv.text(fitWidth('Live GitHub search is momentarily busy.', CONTENT, {scale: 3}), M, 146 + hs * 9 + 24, c.amber, {scale: 3});
  cv.panel(M, 290, CONTENT, 150, 16, c.card, c.border);
  cv.text('Reload in 15 seconds to load cross-repo PR history.', M + 32, 330, c.ink, {scale: 3, bold: true});
  cv.text('Uncached cards are never saved as zero merges while GitHub search cools down.', M + 32, 382, c.muted, {scale: 2});
  footer(cv, login ? safeAddress(`gitbills.com/contributors/${login}`, 'gitbills.com') : 'gitbills.com', 'Cache-Control: no-store');
  return cv.png();
}

/**
 * A contributor's standing card. `standing` is gitbills-standing/1's passport ({login, stats: {merged_prs,
 * scouted_merged_prs, adverse_rate}, circuit_breaker: {tripped}, vouch_line_capacity, open_avals_count}) or the same
 * counts at the top level. Counts of receipts only: no score is ever drawn. W82: with no verified merge (merged_prs 0 or
 * not given) and a github_public_record whose counts show activity (external merged or closed unmerged pull requests),
 * the card draws that record instead: external merges, the merge rate (its counts' own) and the tier.
 */
export function renderStandingPng(standing) {
  const s = record(standing), stats = record(s.stats), breaker = s.circuit_breaker;
  const login = loginOf(s.login);
  const verified = firstCount(stats.merged_prs, s.merged_prs, s.verified_merges);
  const github = verified === null || verified === 0 ? githubCountsOf(s.github_public_record) : null;
  if (github) return renderGitHubStandingPng(login, github);
  if ((verified === null || verified === 0) && s.github_search_busy === true) return renderBusyStandingPng(login);
  const cv = frame({kind: 'Contributor standing'});
  const c = cv.c;
  const name = login && !FORBIDDEN_RE.test(login) ? `@${login}` : 'Contributor unknown';
  const hs = fitScale([name], CONTENT, {max: 6, min: 3, bold: true});
  cv.text(fitWidth(name, CONTENT, {scale: hs, bold: true}), M, 146, c.ink, {scale: hs, bold: true});
  cv.text('Counts of commit-pinned receipts. No score.', M, 146 + hs * 9 + 24, c.muted, {scale: 3});
  const merges = firstCount(stats.merged_prs, s.merged_prs, s.verified_merges);
  const scouted = firstCount(stats.scouted_merged_prs, s.scouted_merged_prs, s.scouted_merges);
  const tripped = breaker === 'tripped' || record(breaker).tripped === true;
  const known = typeof breaker === 'string' ? ['tripped', 'ok', 'active'].includes(breaker) : typeof record(breaker).tripped === 'boolean';
  const rateRaw = stats.adverse_rate ?? record(breaker).adverse_rate ?? s.adverse_rate;
  const rate = typeof rateRaw === 'number' && Number.isFinite(rateRaw) && rateRaw >= 0 && rateRaw <= 1 ? rateRaw : null;
  const top = 280, th = 170, gap = 16, tw = Math.floor((CONTENT - 2 * gap) / 3);
  tile(cv, M, top, tw, th, 'Verified merges', shown(merges), merges === null ? c.muted : c.emerald, {valueScale: 6});
  tile(cv, M + tw + gap, top, tw, th, 'Scouted merges', shown(scouted), scouted === null ? c.muted : c.ink, {valueScale: 6});
  tile(cv, M + 2 * (tw + gap), top, CONTENT - 2 * (tw + gap), th, 'Circuit breaker', !known ? 'Unknown' : tripped ? 'Tripped' : 'OK',
    !known ? c.muted : tripped ? c.crimson : c.emerald,
    {valueScale: 5, note: rate === null ? 'Trips past 22% adverse' : `${Math.round(rate * 100)}% adverse ${MIDDOT} limit 22%`});
  const capacity = countOf(s.vouch_line_capacity), open = countOf(s.open_avals_count);
  if (capacity !== null) {
    cv.text(`Scout line: ${shown(open ?? 0)} of ${shown(capacity)} co-signs open`, M, 482, c.muted, {scale: 3});
  }
  footer(cv, login ? safeAddress(`gitbills.com/contributors/${login}`, 'gitbills.com') : 'gitbills.com', 'Portable standing');
  return cv.png();
}
/** The standing card under the name the W82 brief gives it (renderStandingPng). */
export const renderStandingOgPng = renderStandingPng;
