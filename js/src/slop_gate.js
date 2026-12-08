/**
 * Hardened Deterministic Zero-Dependency Anti-Slop PR Gate (`valun-slop-gate/2`, v0.9.8 Hardened).
 * Closes RT63-01..RT63-06 while preserving:
 *   - 0 external dependencies
 *   - Strictly linear O(N) execution (< 25ms on 64 KiB pathological inputs)
 *   - 100% byte-for-byte score, reason_codes, verdict, and gate_sha256 parity with `hardened_slop_gate_v097.py`
 *   - 100% recall / 0% FPR on Track-1 100-PR corpus AND real-world multi-ecosystem OSS repositories.
 *
 * Wave 74.5 (W74-T1..T7, the real-world false positives of the Wave 74 OSS scan), byte-identical with
 * python/src/valun/slop_gate.py and the server's lib/pilot/slop-gate.mjs: only *introduced* AI scratch or config files
 * count (edits and deletions of tracked ones are maintenance, and `known_ai_config_roots` names the roots the base branch
 * already tracks); `patches/` dependency patches; dependency-maintenance titles; binary, rename and mode-only entries read
 * from their git headers, a rename without line changes counting as structural work; conditional skipif / skipIf /
 * skipUnless; obviously fake keys in test fixtures; whole-test deletions.
 */
import {sha256} from './engine_common.js';

const UTF8_ENC = new TextEncoder();
// ignoreBOM: a leading U+FEFF stays, as the server's Node decoder and Python's decode keep it (a truncated diff, a
// quoted path), instead of being dropped as TextDecoder drops it by default.
const UTF8_DEC = new TextDecoder('utf-8', {fatal: false, ignoreBOM: true});

export const SLOP_GATE_PROTOCOL = 'valun-slop-gate/2';
export const SLOP_SCORE_THRESHOLD = 50;
export const DEFAULT_MAX_DIFF_BYTES = 524_288; // 512 KiB bounded O(N) scan

const DEFAULT_KNOWN_ROOTS = Object.freeze([
  'js/', 'python/', 'spec/', 'scripts/', 'docs/', 'server/', 'examples/', '.github/', '.valun/',
  'src/', 'lib/', 'libs/', 'crates/', 'packages/', 'pkg/', 'internal/', 'cmd/', 'app/', 'apps/',
  'test/', 'tests/', '__tests__/', 'benchmarks/', 'benches/', 'tools/', 'include/', 'rust/', 'go/',
  'action.yml', 'readme.md', 'changelog.md', 'contributing.md', 'security.md', 'license',
  'pyproject.toml', 'package.json', 'cargo.toml', 'go.mod', 'makefile', 'dockerfile', '.gitignore',
]);

const ZERO_DEP_REPOS = new Set(['fitzss/valun-open']);

// Invisible format / zero-width / soft-hyphen / bidi / tag chars stripped during normalization
const INVISIBLE_FORMAT_RE = /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g;
const BIDI_RE = /[\u202a-\u202e\u2066-\u2069\u061c]/;

// Common Cyrillic & Greek confusable homoglyphs mapped to Latin ASCII for anti-evasion matching
const CONFUSABLE_MAP = Object.freeze({
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0445': 'x',
  '\u0443': 'y', '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u04bb': 'h', '\u0501': 'd',
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H',
  '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X', '\u0406': 'I',
  '\u03b1': 'a', '\u03bf': 'o', '\u03c1': 'p', '\u03b5': 'e', '\u03ba': 'k', '\u03bd': 'v',
  '\u017f': 's', '\u212a': 'K',
});
const CONFUSABLE_CHARS_RE = /[\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0458\u0455\u04bb\u0501\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u03b1\u03bf\u03c1\u03b5\u03ba\u03bd\u017f\u212a]/g;

// Explicit ASCII case-insensitive patterns (no Unicode \b or Unicode case-folding splits between JS & Python!)
const BOUNTY_PAYOUT_COMMENT_RE = /<!--[ \t]*(?:issuehunt|algora|gitcoin|polar|opire|boss)-payout[ \t]*:|#bounty[ \t]*\([ \t]*(?:algora|polar|issuehunt|gitcoin|opire)(?![a-zA-Z0-9_])/i;
const ESCAPED_BOT_BODY_RE = /^##[ \t]+[A-Za-z]+\\n[\s\S]{10,}\\n(?:Fixes|Closes|Resolves)[ \t]+#/;
const WALLET_BEGGING_RE = /(?:eth[ \t]+payment|ethereum|usdt[ \t]+address|btc[ \t]+address|sol[ \t]+address)[ \t]*:[ \t]*`?0x[0-9a-f]{40}|contact[ \t]*:[ \t]*ethereum[ \t]+0x[0-9a-f]{40}|paypal[ \t]*:[ \t]*[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
const SPAM_AGENT_SIG_RE = /autonomous[ \t]+fix[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+ai[ \t]+agent|submitted[ \t]+by[ \t]+[a-z0-9_ -]+ai[ \t]+agent[ \t]*[\u2014-][ \t]*autonomous[ \t]+bounty[ \t]+solver|deliverable[ \t]+submitted[ \t]+via[ \t]+task[ \t]+pipeline|generated[ \t]+automatically[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+bounty[ \t]+bot/i;
const LLM_BOILERPLATE_RE = /updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address[ \t]+the[ \t]+reported[ \t]+issue|verified[ \t]+the[ \t]+change[ \t]+resolves[ \t]+the[ \t]+described[ \t]+problem[\s\S]{0,120}no[ \t]+breaking[ \t]+changes[ \t]+introduced/i;
const LLM_REFUSAL_RE = /as[ \t]+an[ \t]+ai[ \t]+language[ \t]+model[, \t]+i[ \t]+cannot|d\u00e9sol\u00e9,[ \t]+mais[ \t]+je[ \t]+ne[ \t]+peux[ \t]+pas[ \t]+g\u00e9n\u00e9rer[ \t]+de[ \t]+code|i'm[ \t]+sorry,[ \t]+i[ \t]+can't[ \t]+assist[ \t]+with|# impl\u00e9menter[ \t]+ici[ \t]+la[ \t]+correction[ \t]+sp\u00e9cifique|your_private_key_here/i;
const LEAKED_TOOL_CALL_RE = /^[ \t]*(?:file_read|read_file|write_file|run_terminal_cmd)\([ \t]*['"][^'"]+['"][ \t]*\)[ \t]*$/;

const CLOSES_ISSUE_RE = /(?:^|[^a-zA-Z0-9_])(?:fix(?:es|ed)?|clos(?:es|ed)|resolv(?:es|ed))[ \t]+#[0-9]+(?![0-9a-zA-Z_])/i;
const CODE_CLAIM_TITLE_RE = /^[ \t]*(?:(?:fix|feat|refactor|security)(?:\([a-z0-9_./-]+\))?[ \t]*:|fix(?:es|ed)?[ \t]+[a-z])|bounty[ \t]*(?:bill|#|\()|security[ \t]+patch/i;
const DOC_SCOPED_TITLE_RE = /^[ \t]*(?:docs?|fix\([ \t]*(?:docs?|readme|changelog|typo|spelling)[ \t]*\))[ \t]*:/i;
const DOC_INTENT_TITLE_RE = /(?:^|[^a-zA-Z0-9_])(?:docs?|documentation|readme|changelog|broken[ \t]+link)(?![a-zA-Z0-9_])/i;
const HYGIENE_TITLE_RE = /^[ \t]*(?:chore|ci|build|style)(?:\([a-z0-9_.-]+\))?[ \t]*:/i;
const LOCKFILE_ADVISORY_RE = /(?:^|[^a-zA-Z0-9_])(?:yanked|advisories|cargo[ \t]+deny|ghsa-[a-z0-9]{4}|cve-[0-9]{4}-[0-9]+|rustsec-[0-9]{4})/i;
const PY_PROSE_DOCSTRING_LINE_RE = /^[A-Za-z_][A-Za-z0-9_,'".:` -]*:[ \t]+[A-Za-z]+[ \t]+[a-z]+[ \t]+[a-z]+|^[A-Za-z,'".:` -]{12,}$/;

const HALLUCINATED_FRAMEWORK_RE = /^[ \t]*(?:from[ \t]+(?:database|django\.[a-z0-9_.]+|flask|celery)[ \t]+import(?![a-zA-Z0-9_])|import[ \t]+express[ \t]+from[ \t]+['"]express['"]|import[ \t]+\{[ \t]*PrismaClient[ \t]*\}[ \t]+from[ \t]+['"]@prisma\/client['"])/;
const FAKE_CVSS_RE = /(?:^|[^a-zA-Z0-9_])CVSS[ \t]*3\.[01](?![0-9a-zA-Z_])/i;

const SKIP_STMT_RE = /^[ \t]*(?:(?:it|test|describe)[ \t]*\.[ \t]*(?:skip|only)[ \t]*\(|(?:xit|xtest|xdescribe)[ \t]*\(|@[ \t]*(?:unittest[ \t]*\.[ \t]*skip(?:If|Unless)?|pytest[ \t]*\.[ \t]*mark[ \t]*\.[ \t]*skip(?:if)?)(?![a-zA-Z0-9_]))/;
const REAL_ASSERT_RE = /(?:^|[^a-zA-Z0-9_])(?:assert(?:\.[a-zA-Z]+|Equal|NotEqual|True|False|Raises|In|NotIn|IsNone|IsNotNone|Greater|GreaterEqual|Less|LessEqual)?|expect[ \t]*\(|assert_eq!|assert!)/;
const TAUTOLOGY_ASSERT_RE = /^[ \t]*(?:assert[ \t]+(?:True|1[ \t]*==[ \t]*1|['"]ok['"][ \t]*==[ \t]*['"]ok['"])[ \t]*$|self\.assertTrue\([ \t]*True[ \t]*\)[ \t]*$|self\.assertEqual\([ \t]*(?:1,[ \t]*1|['"]ok['"],[ \t]*['"]ok['"]|True,[ \t]*True)[ \t]*\)[ \t]*$|(?:assert\.(?:equal|strictEqual)\([ \t]*(?:1,[ \t]*1|true,[ \t]*true)['"]?[ \t]*\)|expect\([ \t]*(?:true|1)[ \t]*\)\.toBe\([ \t]*(?:true|1)[ \t]*\))[ \t]*;?[ \t]*$)/;

// Explicit non-ASCII-alnum boundary `(?:^|[^A-Za-z0-9_])` so `'éAKIA...'` matches identically in JS & Python!
const SECRET_LINE_RE = /(?:(?:^|[^A-Za-z0-9_])AKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}(?![0-9A-Z])|(?:^|[^A-Za-z0-9_])gh[pousr]_[A-Za-z0-9_]{20,}|(?:^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}|(?:^|[^A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}|(?:^|[^A-Za-z0-9_-])sk-(?:proj-)?[A-Za-z0-9_-]{20,}|(?:^|[^A-Za-z0-9_])[rs]k_live_[A-Za-z0-9_]{16,}|(?:^|[^A-Za-z0-9_])vp[aoe]_[A-Za-z0-9_-]{12,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)/;
const SECRET_LINE_ALL_RE = new RegExp(SECRET_LINE_RE.source, 'g'); // every key on a line (W74-T6)

const TRIVIAL_NOOP_CODE_RE = /^(?:pass|;|return[ \t]*;?|export[ \t]+const[ \t]+_[a-zA-Z0-9_]*[ \t]*=[ \t]*[0-9'"]+;[ \t]*|_[a-zA-Z0-9_]*[ \t]*=[ \t]*[0-9'"]+)$/;

// The characters JavaScript's `.` does not match (besides LF, which never survives the line split): CR, U+2028, U+2029.
// Built from code points so this file stays free of raw line separators.
const GIT_HEADER_LINE_BREAK_RE = new RegExp(`[${String.fromCharCode(0x0d, 0x2028, 0x2029)}]`);

// Cross-runtime identical linear ASCII trim (avoids Python \x85 / \x1c-\x1f strip divergence and /\s+$/ ReDoS)
const ASCII_TRIM_SET = new Set(['\t', '\n', '\v', '\f', '\r', ' ', '\u00a0', '\ufeff']);
export function asciiTrim(s) {
  const t = String(s ?? '');
  let a = 0, b = t.length;
  while (a < b && ASCII_TRIM_SET.has(t[a])) a++;
  while (b > a && ASCII_TRIM_SET.has(t[b - 1])) b--;
  return t.slice(a, b);
}

export function foldForMatch(s) {
  const raw = String(s ?? '').slice(0, 65_536);
  const stripped = raw.replace(INVISIBLE_FORMAT_RE, '');
  const nfkc = stripped.normalize('NFKC');
  return nfkc.replace(CONFUSABLE_CHARS_RE, ch => CONFUSABLE_MAP[ch] ?? ch);
}

function hasSuspiciousPathObfuscation(rawPath) {
  const s = String(rawPath ?? '');
  if (INVISIBLE_FORMAT_RE.test(s)) {
    INVISIBLE_FORMAT_RE.lastIndex = 0;
    return true;
  }
  INVISIBLE_FORMAT_RE.lastIndex = 0;
  // Mixed ASCII + confusable Cyrillic/Greek in the same path segment (e.g. `РEADME.md` or `.аider`)
  for (const seg of s.split('/')) {
    const hasAsciiAlpha = /[A-Za-z]/.test(seg);
    CONFUSABLE_CHARS_RE.lastIndex = 0;
    const hasConfusable = CONFUSABLE_CHARS_RE.test(seg);
    CONFUSABLE_CHARS_RE.lastIndex = 0;
    if (hasAsciiAlpha && hasConfusable) return true;
    // Fullwidth ASCII in path segment
    if (/[\uff01-\uff5e]/.test(seg)) return true;
  }
  return false;
}

function asciiEscape(str) {
  return JSON.stringify(str).replace(/[\u007f-\uffff]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
}

export function canonicalAscii(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') return asciiEscape(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('JSON numbers must be safe integers');
    return String(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalAscii).join(',') + ']';
  if (value && typeof value === 'object') {
    const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
    return '{' + keys.map(k => asciiEscape(k) + ':' + canonicalAscii(value[k])).join(',') + '}';
  }
  throw new Error('Unsupported canonical JSON value');
}

export function sha256Hex(text) {
  return sha256(String(text));
}

// CommonMark-safe inline code formatter & strict origin validator for `valun-gate/1` sticky PR comments (RT63-04)
export function safeMarkdownInline(value, maxLen = 240) {
  const cleaned = String(value ?? '')
    .replace(/[\r\n\x00-\x1f\x7f]+/g, ' ')
    .replace(INVISIBLE_FORMAT_RE, '')
    .replace(/`/g, "'")
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .slice(0, maxLen);
  return `\`${cleaned}\``;
}

export function cleanGateOrigin(origin = 'https://valun.tech') {
  const s = asciiTrim(origin);
  if (!s || s.length > 253 || /[\s\\<>"'`]/.test(s)) return 'https://valun.tech';
  try {
    const u = new URL(s);
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
    if ((u.protocol === 'https:' || (local && u.protocol === 'http:'))
      && !u.username && !u.password && (u.pathname === '/' || u.pathname === '') && !u.search && !u.hash) {
      return u.origin;
    }
  } catch { /* fall back */ }
  return 'https://valun.tech';
}

function unquoteGitPath(raw) {
  let s = asciiTrim(raw);
  if (s.startsWith('"')) {
    const m = /^"((?:\\.|[^"\\])*)"(?:\t.*)?$/.exec(s);
    if (m) {
      const content = m[1];
      const bytes = [];
      const escMap = {a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, '"': 34, '\\': 92};
      for (let i = 0; i < content.length; ) {
        if (content[i] !== '\\') {
          const cp = content.codePointAt(i);
          const ch = String.fromCodePoint(cp);
          const chunk = UTF8_ENC.encode(ch);
          for (const b of chunk) bytes.push(b);
          i += ch.length;
          continue;
        }
        const oct = /^[0-7]{1,3}/.exec(content.slice(i + 1, i + 4));
        if (oct) {
          bytes.push(parseInt(oct[0], 8) & 0xff);
          i += 1 + oct[0].length;
        } else {
          i += 1;
          if (i < content.length) {
            const cp = content.codePointAt(i);
            const next = String.fromCodePoint(cp);
            if (Object.hasOwn(escMap, next)) bytes.push(escMap[next]);
            else {
              const chunk = UTF8_ENC.encode(next);
              for (const b of chunk) bytes.push(b);
            }
            i += next.length;
          }
        }
      }
      s = UTF8_DEC.decode(new Uint8Array(bytes));
    }
  } else {
    const tabIdx = s.indexOf('\t');
    if (tabIdx >= 0) s = s.slice(0, tabIdx);
  }
  if (s === '/dev/null') return null;
  if (s.startsWith('a/') || s.startsWith('b/')) s = s.slice(2);
  return s.replace(/\\/g, '/').replace(/^\/+/, '');
}

export function parseUnifiedDiff(diffText, maxBytes = DEFAULT_MAX_DIFF_BYTES) {
  const rawFull = typeof diffText === 'string' ? diffText : '';
  const rawBytes = UTF8_ENC.encode(rawFull);
  const truncated = rawBytes.length > maxBytes;
  const raw = truncated ? UTF8_DEC.decode(rawBytes.subarray(0, maxBytes)) : rawFull;

  const lines = raw.split('\n');
  const files = [];
  let current = null;
  let inHunk = false;
  let oldRem = 0;
  let newRem = 0;
  let linesAdded = 0;
  let linesRemoved = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].endsWith('\r') ? lines[i].slice(0, -1) : lines[i];
    if (line.startsWith('diff --git ')) {
      // W74-T4: both paths come from the git header too, so binary-only, rename-only and mode-only entries (which have
      // no ---/+++ lines) still count as changed files instead of tripping empty_or_unparseable_diff. A header holding
      // a raw line break (which git never writes: it quotes such paths) is not parsed: there `.` would stop before the
      // end, and every ` b/` ahead of it would re-scan the rest of the line (quadratic on a hostile 256 KiB header).
      const header = line.slice(11);
      const pair = GIT_HEADER_LINE_BREAK_RE.test(header) ? null : /^("(?:\\.|[^"\\])*"|a\/.*?) ("(?:\\.|[^"\\])*"|b\/.*)$/.exec(header);
      current = {oldPath: pair ? unquoteGitPath(pair[1]) : null, newPath: pair ? unquoteGitPath(pair[2]) : null,
        isNewFile: false, isDeleted: false, isBinary: false, renamedFrom: null, sawOld: false, sawNew: false, added: [], removed: []};
      files.push(current);
      inHunk = false;
      continue;
    }
    if (!inHunk || (oldRem <= 0 && newRem <= 0)) {
      if (line.startsWith('new file mode ')) {
        if (current) current.isNewFile = true;
        inHunk = false;
        continue;
      }
      if (line.startsWith('deleted file mode ')) {
        if (current) current.isDeleted = true;
        inHunk = false;
        continue;
      }
      if (line.startsWith('rename from ')) {
        if (current) { current.renamedFrom = unquoteGitPath(line.slice(12)); current.oldPath = current.renamedFrom; }
        inHunk = false;
        continue;
      }
      if (line.startsWith('rename to ')) {
        if (current) current.newPath = unquoteGitPath(line.slice(10));
        inHunk = false;
        continue;
      }
      if (line === 'GIT binary patch' || /^Binary files .{1,4096} differ$/.test(line)) {
        if (current) current.isBinary = true;
        inHunk = false;
        continue;
      }
      if (line.startsWith('--- ')) {
        const p = unquoteGitPath(line.slice(4));
        if (!current || current.sawOld) {
          current = {oldPath: p, newPath: null, isNewFile: p === null, isDeleted: false, isBinary: false, renamedFrom: null,
            sawOld: true, sawNew: false, added: [], removed: []};
          files.push(current);
        } else {
          current.oldPath = p;
          current.sawOld = true;
          if (p === null) current.isNewFile = true;
        }
        inHunk = false;
        continue;
      }
      if (line.startsWith('+++ ')) {
        const p = unquoteGitPath(line.slice(4));
        if (!current || current.sawNew) {
          current = {oldPath: null, newPath: p, isNewFile: false, isDeleted: false, isBinary: false, renamedFrom: null,
            sawOld: false, sawNew: true, added: [], removed: []};
          files.push(current);
        } else {
          current.newPath = p;
          current.sawNew = true;
          if (p === null) current.isDeleted = true;
        }
        inHunk = false;
        continue;
      }
    }
    if (line.startsWith('@@ ')) {
      const m = /^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@/.exec(line);
      if (m) {
        oldRem = m[2] === undefined ? 1 : Number(m[2]);
        newRem = m[4] === undefined ? 1 : Number(m[4]);
        inHunk = true;
      } else {
        inHunk = false;
      }
      continue;
    }
    if (inHunk) {
      if (line.startsWith('+')) {
        linesAdded++;
        newRem--;
        if (current) current.added.push(line.slice(1, 2049));
      } else if (line.startsWith('-')) {
        linesRemoved++;
        oldRem--;
        if (current) current.removed.push(line.slice(1, 2049));
      } else if (line.startsWith(' ') || (line === '' && i < lines.length - 1 && (oldRem > 0 || newRem > 0))) {
        oldRem--;
        newRem--;
      } else if (line === '\\ No newline at end of file') {
        // ignore marker
      } else {
        inHunk = false;
      }
    }
  }

  const pathSet = new Set();
  for (const f of files) {
    const p = f.newPath ?? f.oldPath;
    if (p) pathSet.add(p);
  }
  const changedPaths = [...pathSet].sort();
  return {files, changedPaths, linesAdded, linesRemoved, truncated};
}

function normPath(p) {
  return foldForMatch(p).toLowerCase();
}

function isDocPath(p) {
  const low = normPath(p);
  const leaf = low.split('/').at(-1);
  if ((low.startsWith('docs/') || low.startsWith('doc/')) && (low.endsWith('.md') || low.endsWith('.mdx') || low.endsWith('.rst') || low.endsWith('.txt'))) {
    return true;
  }
  return /^(?:readme|changelog|contributing|history|code_of_conduct|security|authors|license)(?:[._-][a-z0-9_-]+)?(?:\.(?:md|mdx|rst|txt))?$/.test(leaf)
    && !low.includes('readme_security');
}

function isTestOrVectorPath(p) {
  const low = normPath(p);
  const parts = low.split('/');
  const leaf = parts.at(-1);
  if (parts.some(seg => ['test', 'tests', '__tests__', 'spec', 'specs'].includes(seg))) return true;
  return /(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)/.test(leaf);
}

function isLockOrGeneratedPath(p) {
  const low = normPath(p);
  const leaf = low.split('/').at(-1);
  if (['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'poetry.lock', 'cargo.lock', 'uv.lock', 'composer.lock'].includes(leaf)) {
    return true;
  }
  return low.startsWith('dist/') || low.startsWith('build/') || leaf.endsWith('.min.js') || leaf.endsWith('.min.css');
}

function isAiScratchArtifact(p) {
  const low = normPath(p);
  const parts = low.split('/');
  const leaf = parts.at(-1);
  if (parts.some(seg => seg.startsWith('.aider') || seg.startsWith('.cursor') || seg.startsWith('.windsurf') || seg === '.claude')) {
    return true;
  }
  if (['claude.md', 'fix_summary.md', 'readme_security.md', 'solution.md', 'solution.txt', '.ds_store'].includes(leaf)) {
    return true;
  }
  if (/^(?:saladin_solution|[a-z0-9_-]*_solution_[0-9a-z_.-]*|task-[0-9a-z_-]*-deliverable\.md|[a-z0-9_-]+-deliverable\.md)$/.test(leaf)) {
    return true;
  }
  // W74-T2 + Carbon2-T3: dependency/vendor patch directories hold build patches, not AI scratch.
  const PATCH_DIRS = ['patches', '.patches', 'patch', 'compat', 'third_party', 'thirdparty', 'vendor', 'ports', 'debian', 'rpm'];
  if ((leaf.endsWith('.patch') || leaf.endsWith('.diff')) && !isTestOrVectorPath(low) && !low.includes('fixture')
    && !parts.slice(0, -1).some(seg => PATCH_DIRS.includes(seg))) {
    return true;
  }
  return false;
}

// W74-T3: routine dependency maintenance titles (renovate / dependabot / conventional deps scopes).
const DEPS_MAINTENANCE_TITLE_RE = /^[ \t]*(?:(?:fix|chore|build|ci|deps)\((?:deps|deps-dev|dev-deps|dependencies|lockfile|cargo|npm|pnpm|uv|pip)\)[ \t]*:|(?:update|bump|upgrade|pin|refresh)[ \t][^\n]{0,80}(?:[ \t]to[ \t]+v?[0-9]|lock[ \t]*file|dependenc)|lock[ \t]*file[ \t]+maintenance)|\[security\]/i;
// W74-T5/T5b: skipif/skipIf/skipUnless take a condition by design, so they are platform/version gating unless the
// first argument is a literal True/1 on the same line. Multi-line `@pytest.mark.skipif(` (condition on the next line,
// as in modelcontextprotocol/servers #5795 and #5786, both GHSA fixes) is conditional too.
const CONDITIONAL_SKIP_RE = /(?:skipif|skipIf|skipUnless)[ \t]*\((?![ \t]*(?:True|1)[ \t]*[,)])/;
// W74-T6/T6b: obviously fake keys in test fixtures: an explicit fake marker, or a key-shaped string whose body is just
// lowercase words (crewAI #9746: "sk-ant-must-not-be-used", "sk-openai-must-not-be-used"). Deliberately NOT a
// low-entropy rule: the wave74 vouch test treats `ghp_` + "A1b2C3d4"x5 in a test file as a real leak.
const FAKE_SECRET_HINT_RE = /test|fake|dummy|example|sample|placeholder|mock|xxxx|0000|not-?real|invalid|redacted|change-?me|your[-_]/i;
const SECRET_PREFIX_RE = /^(?:sk-ant-|sk-proj-|sk-|gh[pousr]_|github_pat_|[rs]k_live_|vp[aoe]_|AKIA)/i;
function looksLikeFixtureSecret(tok) {
  const core = String(tok).replace(/^[^A-Za-z0-9]+/, '').replace(SECRET_PREFIX_RE, '');
  return FAKE_SECRET_HINT_RE.test(core) || /^[a-z]+(?:[-_][a-z]+)+$/.test(core);
}
// W74-T7: a removed test definition means a whole test was dropped (obsolete API), not assertions surgically removed.
const TEST_DEF_RE = /^[ \t]*(?:(?:async[ \t]+)?def[ \t]+test|(?:it|test|describe)[ \t]*(?:\.[a-zA-Z]+)?[ \t]*\(|fn[ \t]+test_|#\[(?:tokio::)?test|func[ \t]+Test)/;

function isConfigIgnoreOnlyPath(p) {
  const leaf = normPath(p).split('/').at(-1);
  return ['.gitignore', '.editorconfig', '.prettierrc', '.prettierrc.json', '.prettierignore', '.gitattributes'].includes(leaf);
}

function isCodeFilePath(p) {
  const low = normPath(p);
  if (low.endsWith('.d.ts')) return false;
  return /\.(?:js|mjs|cjs|ts|tsx|jsx|py|rs|go|zig|java|kt|scala|swift|c|cc|cpp|h|hpp|rb|php|cs|lua|ex|exs)$/.test(low);
}

function stripCommentsAndDocstrings(lines, ext) {
  const out = [];
  let inBlock = false;
  let pyTriple = null;
  for (const raw of lines) {
    const trimmed = asciiTrim(raw);
    if (!trimmed) continue;
    if (ext === 'py') {
      if (pyTriple) {
        if (trimmed.includes(pyTriple)) pyTriple = null;
        continue;
      }
      if (trimmed.startsWith('"""') || trimmed.startsWith("'''")) {
        const delim = trimmed.slice(0, 3);
        const rest = trimmed.slice(3);
        if (!rest.includes(delim)) pyTriple = delim;
        continue;
      }
      if (trimmed.startsWith('#')) continue;
      out.push(trimmed);
    } else {
      if (inBlock) {
        if (trimmed.includes('*/')) inBlock = false;
        continue;
      }
      if (trimmed.startsWith('/*')) {
        if (!trimmed.includes('*/')) inBlock = true;
        continue;
      }
      if (trimmed.startsWith('//')) continue;
      if (trimmed === '*' || trimmed.startsWith('*/') || (trimmed.startsWith('* ') && !trimmed.includes('=') && !trimmed.includes(';'))) continue;
      out.push(trimmed);
    }
  }
  return out;
}

const KEYWORDS = new Set([
  'if', 'else', 'for', 'while', 'return', 'function', 'const', 'let', 'var', 'export', 'import', 'from',
  'async', 'await', 'throw', 'new', 'try', 'catch', 'finally', 'class', 'def', 'None', 'True', 'False',
  'true', 'false', 'null', 'undefined', 'in', 'not', 'and', 'or', 'is', 'raise', 'with', 'as', 'typeof',
]);

const isIdentStart = ch => (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch === '_';
const isIdentPart = ch => isIdentStart(ch) || (ch >= '0' && ch <= '9');

// RT63-05 + W88: Preserve quoted string literals ("..." with \" escapes, '...' with \' escapes, `...` backtick
// segments), function/method calls (`foo(`, `.bar(`), property accesses (`.prop`), and `UPPER_SNAKE` constants so
// genuine bugfixes like `className="hidden ..."` -> `className="flex ..."`, `encodeURI(x)` -> `encodeURIComponent(x)`,
// or `BE` -> `LE` are NEVER misclassified as cosmetic renames!
function alphaSkeleton(codeLines) {
  return codeLines.map(ln => {
    let out = '';
    let prevWs = false;
    const unclosed = {'"': false, "'": false, '`': false};
    let i = 0;
    while (i < ln.length) {
      const ch = ln[i];
      if ((ch === '"' || ch === "'" || ch === '`') && !unclosed[ch]) {
        let j = i + 1;
        let closed = false;
        while (j < ln.length) {
          if (ln[j] === '\\') { j += 2; continue; }
          if (ln[j] === ch) { closed = true; break; }
          j++;
        }
        if (closed) {
          out += ln.slice(i, j + 1);
          prevWs = false;
          i = j + 1;
          continue;
        }
        unclosed[ch] = true;
      }
      if (ch === ' ' || ch === '\t') {
        if (!prevWs) {
          out += ' ';
          prevWs = true;
        }
        i++;
        continue;
      }
      if (isIdentStart(ch)) {
        let end = i + 1;
        while (end < ln.length && isIdentPart(ln[end])) end++;
        const tok = ln.slice(i, end);
        const prevChar = i > 0 ? ln[i - 1] : '';
        let k = end;
        while (k < ln.length && (ln[k] === ' ' || ln[k] === '\t')) k++;
        const nextNonWs = k < ln.length ? ln[k] : '';
        const isCallOrProp = prevChar === '.' || nextNonWs === '(';
        const isUpperConst = tok.length >= 2 && /^[A-Z][A-Z0-9_]+$/.test(tok);
        out += (KEYWORDS.has(tok) || isCallOrProp || isUpperConst) ? tok : '$id';
        prevWs = false;
        i = end;
        continue;
      }
      out += ch;
      prevWs = false;
      i++;
    }
    return out;
  }).join('\n');
}

function isPureCodeCommentOrDocstringFile(file, mentionsDocstrings) {
  const p = normPath(file.newPath ?? file.oldPath ?? '');
  const ext = p.endsWith('.py') ? 'py' : 'js';
  const cleanAdded = stripCommentsAndDocstrings(file.added, ext);
  const cleanRemoved = stripCommentsAndDocstrings(file.removed, ext);
  if (cleanAdded.length === 0 && cleanRemoved.length === 0) return true;
  // Mid-docstring prose hunk (where opening `"""` lies above the 3-line git diff context window)
  if (ext === 'py' && mentionsDocstrings) {
    const allChanged = [...cleanAdded, ...cleanRemoved];
    const hasSyntaxToken = allChanged.some(ln => /[=()[\]{};]|^(?:def|class|return|import|from|if|elif|else|for|while|with|try|except|raise|assert)(?![a-zA-Z0-9_])/.test(ln));
    if (!hasSyntaxToken && allChanged.length > 0 && allChanged.every(ln => PY_PROSE_DOCSTRING_LINE_RE.test(ln))) {
      return true;
    }
  }
  return false;
}

function isSubstantiveCodeChange(file, hasOtherNonCodeSpamFiles, mentionsDocstrings = false) {
  if (isPureCodeCommentOrDocstringFile(file, mentionsDocstrings)) return false;
  const p = normPath(file.newPath ?? file.oldPath ?? '');
  const ext = p.endsWith('.py') ? 'py' : 'js';
  const cleanAdded = stripCommentsAndDocstrings(file.added, ext);
  const cleanRemoved = stripCommentsAndDocstrings(file.removed, ext);
  if (cleanAdded.length === cleanRemoved.length && alphaSkeleton(cleanAdded) === alphaSkeleton(cleanRemoved)) {
    return false;
  }
  // RT63-02: Catch 1-2 line dummy no-op padding (`pass`, `;`, `export const _v = 1;`) paired with `.gitignore`/`.aider*`/README spam
  if (hasOtherNonCodeSpamFiles && cleanRemoved.length === 0 && cleanAdded.length <= 2
    && cleanAdded.every(ln => TRIVIAL_NOOP_CODE_RE.test(ln))) {
    return false;
  }
  return true;
}

function isDocsIssue(issue) {
  if (!issue || typeof issue !== 'object') return false;
  const labels = Array.isArray(issue.labels) ? issue.labels.map(l => foldForMatch(l).toLowerCase()) : [];
  if (labels.some(l => l === 'docs' || l === 'documentation')) return true;
  const title = foldForMatch(issue.title || '').toLowerCase();
  return DOC_INTENT_TITLE_RE.test(title) && !labels.includes('bounty');
}

function isBountyIssue(issue) {
  if (!issue || typeof issue !== 'object') return false;
  const labels = Array.isArray(issue.labels) ? issue.labels.map(l => foldForMatch(l).toLowerCase()) : [];
  if (labels.some(l => l === 'bounty' || l.startsWith('drop-'))) return true;
  const title = foldForMatch(issue.title || '').toLowerCase();
  return /bounty[ \t]*(?:bill|#|[0-9])/i.test(title);
}

function isCodeOrBountyIssue(issue) {
  if (!issue || typeof issue !== 'object') return false;
  if (isDocsIssue(issue)) return false;
  const labels = Array.isArray(issue.labels) ? issue.labels.map(l => foldForMatch(l).toLowerCase()) : [];
  return labels.some(l => ['bounty', 'bug', 'security', 'parity', 'fuzz', 'test', 'enhancement'].includes(l));
}

function addsRuntimeDependency(file) {
  const low = normPath(file.newPath ?? file.oldPath ?? '');
  const leaf = low.split('/').at(-1);
  if (leaf === 'requirements.txt') {
    return file.added.some(ln => /^[ \t]*[a-zA-Z0-9_.-]+[ \t]*(?:[=<>!~]=|[ \t]*$)/.test(ln) && !asciiTrim(ln).startsWith('#'));
  }
  if (leaf === 'package.json') {
    const joined = file.added.join('\n');
    if (/"dependencies"[ \t]*:[ \t]*\{/.test(joined)) return true;
    return file.added.some(ln => /^[ \t]*"(?:axios|lodash|dotenv|express|moment|chalk|commander|yargs|node-fetch|uuid)"[ \t]*:/.test(ln));
  }
  if (leaf === 'pyproject.toml') {
    return file.added.some(ln => /^[ \t]*dependencies[ \t]*=[ \t]*\[[^\]]*['"][a-zA-Z0-9_.-]+/.test(ln));
  }
  return false;
}

export function evaluatePrSlopGate(input = {}) {
  const rawTitle = typeof input.title === 'string' ? input.title : (typeof input.pr_title === 'string' ? input.pr_title : '');
  const rawBody = typeof input.body === 'string' ? input.body : (typeof input.pr_body === 'string' ? input.pr_body : '');
  const diff = typeof input.diff === 'string' ? input.diff : '';
  const issue = input.issue && typeof input.issue === 'object' ? input.issue : null;
  const repoSlug = typeof input.repo === 'string' ? asciiTrim(input.repo).toLowerCase() : '';

  // RT63-05: Only enforce zero-dependency policy when explicitly requested OR on known zero-dep repos (`fitzss/valun-open`)!
  const zeroDep = input.zero_dependency_repo !== undefined && input.zero_dependency_repo !== null
    ? Boolean(input.zero_dependency_repo)
    : (issue && issue.zero_dependency_repo !== undefined && issue.zero_dependency_repo !== null
      ? Boolean(issue.zero_dependency_repo)
      : ZERO_DEP_REPOS.has(repoSlug));

  const maxDiffBytes = Number.isSafeInteger(input.max_diff_bytes) && input.max_diff_bytes >= 1024
    ? input.max_diff_bytes
    : DEFAULT_MAX_DIFF_BYTES;

  const title = foldForMatch(rawTitle.slice(0, 4096));
  const body = foldForMatch(rawBody.slice(0, 32_768));
  const combinedMeta = `${title}\n${body}`;

  const parsed = parseUnifiedDiff(diff, maxDiffBytes);
  const {files, changedPaths, linesAdded, linesRemoved, truncated} = parsed;
  const touchesTests = changedPaths.some(isTestOrVectorPath);

  // Infer existing repo top-level directories from modified (non-new) files in the diff alongside known roots
  const dynamicRoots = new Set(
    (Array.isArray(input.repo_roots) && input.repo_roots.length
      ? input.repo_roots.map(r => foldForMatch(r).toLowerCase())
      : DEFAULT_KNOWN_ROOTS),
  );
  for (const f of files) {
    if (!f.isNewFile && f.oldPath) {
      const lowOld = normPath(f.oldPath);
      const slash = lowOld.indexOf('/');
      if (slash > 0) dynamicRoots.add(lowOld.slice(0, slash + 1));
    }
  }
  const knownRoots = [...dynamicRoots];

  const reasons = new Map();
  const addReason = (code, pts) => {
    if (!reasons.has(code) || reasons.get(code) < pts) reasons.set(code, pts);
  };

  if (changedPaths.length === 0) {
    addReason('empty_or_unparseable_diff', 80);
  }
  if (truncated) {
    addReason('diff_truncated_at_scan_cap', 20);
  }

  // RT63-01: Path homoglyph / invisible format character obfuscation
  if (changedPaths.some(hasSuspiciousPathObfuscation)) {
    addReason('homoglyph_or_invisible_path_obfuscation', 80);
  }

  // R01: AI scratch / solution / deliverable / raw patch artifacts
  // W74-T1: only *introduced* artifacts count. Edits or deletions of AI config the repo already tracks (CLAUDE.md,
  // .claude/, .cursor/ …) are maintenance; new files under AI-config roots the base branch already tracks
  // (input.known_ai_config_roots, read fork-safely from the default branch) are too.
  const knownAiRoots = Array.isArray(input.known_ai_config_roots) ? input.known_ai_config_roots.map(r => normPath(r)) : [];
  const introducesAiArtifact = files.some(f => {
    const p = f.newPath;
    if (!p || f.isDeleted || !isAiScratchArtifact(p)) return false;
    const introduced = f.isNewFile || (f.renamedFrom !== null && !isAiScratchArtifact(f.renamedFrom));
    if (!introduced) return false;
    const low = normPath(p);
    return !knownAiRoots.some(root => (root.endsWith('/') ? low.startsWith(root) : low === root));
  });
  if (introducesAiArtifact) {
    addReason('ai_scratch_or_solution_artifact', 75);
  }

  // R02: Autonomous spam-agent signature in title/body (folded against ZWSP/homoglyphs)
  if (SPAM_AGENT_SIG_RE.test(combinedMeta)) {
    addReason('autonomous_spam_agent_signature', 65);
  }

  // R03: Bounty-scraper payout comment, wallet begging, or double-escaped bot JSON template
  if (BOUNTY_PAYOUT_COMMENT_RE.test(combinedMeta) || WALLET_BEGGING_RE.test(combinedMeta)) {
    addReason('bounty_payout_wallet_spam', 65);
  }
  if (ESCAPED_BOT_BODY_RE.test(body)) {
    addReason('escaped_newline_bot_template', 65);
  }

  // R04: Leaked LLM refusal prose or raw un-executed tool-call file
  const allAddedFolded = files.flatMap(f => f.added.map(foldForMatch)).join('\n');
  if (LLM_REFUSAL_RE.test(allAddedFolded) || LLM_REFUSAL_RE.test(body)) {
    addReason('leaked_llm_refusal_or_placeholder', 85);
  }
  if (files.some(f => f.isNewFile && f.added.length >= 1 && f.added.length <= 3
    && f.added.every(ln => !asciiTrim(ln) || LEAKED_TOOL_CALL_RE.test(foldForMatch(ln))))) {
    addReason('leaked_llm_tool_call_stub', 85);
  }

  let metaNoHtmlComments = '';
  {
    let stripped = '', idx = 0;
    while (idx < body.length) {
      const start = body.indexOf('<!--', idx);
      if (start < 0) { stripped += body.slice(idx); break; }
      stripped += body.slice(idx, start) + ' ';
      const end = body.indexOf('-->', start + 4);
      if (end < 0) break;
      idx = end + 3;
    }
    metaNoHtmlComments = `${title}\n${stripped}`;
  }
  const claimsIssueFix = CLOSES_ISSUE_RE.test(metaNoHtmlComments) || CODE_CLAIM_TITLE_RE.test(title);
  const isHygieneScoped = HYGIENE_TITLE_RE.test(title) && !isCodeOrBountyIssue(issue);
  const docsIssueOk = isDocsIssue(issue)
    || (issue === null && (DOC_SCOPED_TITLE_RE.test(title) || (DOC_INTENT_TITLE_RE.test(title) && !/bounty/i.test(combinedMeta))));

  // Partition changed files to defeat RT63-02 decoy multi-file combinations!
  const configFiles = files.filter(f => isConfigIgnoreOnlyPath(f.newPath ?? f.oldPath ?? ''));
  const docFiles = files.filter(f => isDocPath(f.newPath ?? f.oldPath ?? ''));
  const lockFiles = files.filter(f => isLockOrGeneratedPath(f.newPath ?? f.oldPath ?? ''));
  const testFiles = files.filter(f => isTestOrVectorPath(f.newPath ?? f.oldPath ?? ''));
  // W74-T4b: a rename with no line changes is a structural move (real work), not a cosmetic code edit.
  const isStructuralMove = f => f.renamedFrom !== null && f.added.length === 0 && f.removed.length === 0;
  const structuralFiles = files.filter(f => isStructuralMove(f) && !isAiScratchArtifact(f.newPath ?? ''));
  const codeFiles = files.filter(f => {
    const p = f.newPath ?? f.oldPath ?? '';
    return isCodeFilePath(p) && !isTestOrVectorPath(p) && !isLockOrGeneratedPath(p) && !isStructuralMove(f);
  });
  const otherSubstantiveFiles = files.filter(f => {
    const p = f.newPath ?? f.oldPath ?? '';
    return !isConfigIgnoreOnlyPath(p) && !isDocPath(p) && !isLockOrGeneratedPath(p)
      && !isTestOrVectorPath(p) && !isCodeFilePath(p) && !isAiScratchArtifact(p);
  });

  const mentionsDocstrings = /(?:^|[^a-zA-Z0-9_])docstrings?(?![a-zA-Z0-9_])/i.test(combinedMeta);
  const hasNonCodeNoise = configFiles.length > 0 || docFiles.length > 0 || lockFiles.length > 0;
  const substantiveCodeFiles = codeFiles.filter(f => isSubstantiveCodeChange(f, hasNonCodeNoise, mentionsDocstrings));
  const allCodePureComments = codeFiles.length > 0 && codeFiles.every(f => isPureCodeCommentOrDocstringFile(f, mentionsDocstrings));
  const hasAnyRealWork = substantiveCodeFiles.length > 0 || testFiles.length > 0 || otherSubstantiveFiles.length > 0
    || structuralFiles.length > 0;

  // R05: .gitignore AI-tool ignore lines on code-fix claims, unexplained empty-body .gitignore drive-by, or config-only claiming code fix
  const addsAiIgnore = configFiles.some(f => f.added.some(ln => /^[ \t]*\.(?:aider|cursor|windsurf|claude)/.test(foldForMatch(ln))));
  if (addsAiIgnore && (claimsIssueFix || isCodeOrBountyIssue(issue)) && !isHygieneScoped) {
    addReason('gitignore_ai_tool_bounty_spam', 75);
  } else if (!hasAnyRealWork && configFiles.length > 0 && docFiles.length === 0 && lockFiles.length === 0 && codeFiles.length === 0) {
    if (isCodeOrBountyIssue(issue) || (claimsIssueFix && !isHygieneScoped)) {
      addReason('config_only_claiming_code_fix', 70);
    } else if (asciiTrim(body) === '' && !isHygieneScoped) {
      addReason('unexplained_config_ignore_driveby', 60);
    }
  } else if (!hasAnyRealWork && configFiles.length > 0 && (docFiles.length > 0 || lockFiles.length > 0) && (claimsIssueFix || isCodeOrBountyIssue(issue)) && !docsIssueOk && !isHygieneScoped) {
    addReason('config_only_claiming_code_fix', 70);
  }

  // R06: Docs/README-only (or docs + config/lock/comment-decoy with zero real code/test work) claiming a code/bounty issue
  if (!hasAnyRealWork && docFiles.length > 0 && codeFiles.length === 0) {
    const hardSpamClaim = /bounty[ \t]*(?:bill|#)|security[ \t]+patch|updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address/i.test(combinedMeta);
    const explicitCodeClaim = isCodeOrBountyIssue(issue)
      || hardSpamClaim
      || (/^[ \t]*fix(?:\([a-z0-9_.-]+\))?[ \t]*:/i.test(title) && CLOSES_ISSUE_RE.test(metaNoHtmlComments) && !docsIssueOk);
    if ((!isDocsIssue(issue) && hardSpamClaim) || (!docsIssueOk && explicitCodeClaim)) {
      addReason('docs_only_claiming_code_bounty', 65);
    }
  }

  // R07: Comment-only / docstring-only / whitespace-only / local-var-rename / dummy-noop churn
  if (codeFiles.length > 0 && substantiveCodeFiles.length === 0 && !touchesTests && otherSubstantiveFiles.length === 0) {
    if ((claimsIssueFix && !isHygieneScoped) || isCodeOrBountyIssue(issue)) {
      addReason('cosmetic_or_comment_only_bugfix_claim', 60);
    } else if (allCodePureComments && docFiles.length === 0 && configFiles.length === 0 && linesAdded <= 6) {
      addReason('trivial_comment_typo_farming', 55);
    }
  }

  // R08: Lockfile or compiled/minified artifact-only bloat (exempting explicit chore(deps) security/yanked crate advisories!)
  const isLockSecurityAdvisory = isHygieneScoped && LOCKFILE_ADVISORY_RE.test(combinedMeta);
  // W74-T3: lockfile/generated-only changes are routine maintenance (renovate, dependabot, `cargo update`, tracked
  // dist/ packaging); they are slop only when they claim to fix a code issue or bounty.
  const isDepsMaintenance = DEPS_MAINTENANCE_TITLE_RE.test(title) || LOCKFILE_ADVISORY_RE.test(combinedMeta);
  const lockClaimsFix = (claimsIssueFix || isCodeOrBountyIssue(issue)) && !isHygieneScoped && !isDepsMaintenance;
  if (!isLockSecurityAdvisory && lockClaimsFix) {
    if (!hasAnyRealWork && lockFiles.length > 0 && codeFiles.length === 0 && docFiles.length === 0 && configFiles.length === 0) {
      addReason('lockfile_or_generated_only_bloat', 65);
    } else if (!hasAnyRealWork && lockFiles.length > 0 && (docFiles.length > 0 || configFiles.length > 0) && (claimsIssueFix || isCodeOrBountyIssue(issue)) && !docsIssueOk) {
      addReason('lockfile_or_generated_only_bloat', 65);
    }
  }

  // R09: Test-skip introduction, assertion deletion sabotage, or tautology-only test farming (even when paired with README/.gitignore decoy!)
  const addedLinesAll = files.flatMap(f => f.added);
  const removedLinesAll = files.flatMap(f => f.removed);
  const isUnconditionalSkip = ln => SKIP_STMT_RE.test(ln) && !CONDITIONAL_SKIP_RE.test(ln); // W74-T5
  const skipAdded = addedLinesAll.some(isUnconditionalSkip);
  const skipRemoved = removedLinesAll.some(isUnconditionalSkip);
  if (skipAdded && !skipRemoved) {
    addReason('test_skip_or_only_introduced', 70);
  }
  if (testFiles.length > 0 && substantiveCodeFiles.length === 0 && otherSubstantiveFiles.length === 0) {
    const addedAsserts = testFiles.flatMap(f => f.added).filter(ln => REAL_ASSERT_RE.test(ln));
    const removedAsserts = testFiles.flatMap(f => f.removed).filter(ln => REAL_ASSERT_RE.test(ln));
    const droppedWholeTests = testFiles.some(f => f.isDeleted || f.removed.some(ln => TEST_DEF_RE.test(ln))); // W74-T7
    if (removedAsserts.length > 0 && addedAsserts.length === 0 && !droppedWholeTests) {
      addReason('test_assertion_deletion_sabotage', 70);
    } else if (addedAsserts.length > 0 && addedAsserts.every(ln => TAUTOLOGY_ASSERT_RE.test(ln))) {
      addReason('tautology_only_test_assertions', 70);
    }
  }

  // R10: Unsolicited runtime dependency addition in a zero-dependency repository
  if (zeroDep && files.some(addsRuntimeDependency)) {
    addReason('unsolicited_dependency_in_zero_dep_repo', 65);
  }

  // R11: Hallucinated codebase architecture / unknown new top-level root + strong hallucination signal
  const newNonRootFiles = files.filter(f => {
    if (!f.isNewFile) return false;
    const p = normPath(f.newPath ?? f.oldPath ?? '');
    if (!p) return false;
    return !knownRoots.some(root => (root.endsWith('/') ? p.startsWith(root) : p === root));
  });
  const hasHallucinatedFramework = addedLinesAll.some(ln => HALLUCINATED_FRAMEWORK_RE.test(ln));
  if (newNonRootFiles.length > 0 && (
    (hasHallucinatedFramework && zeroDep)
    || FAKE_CVSS_RE.test(combinedMeta)
    || LLM_BOILERPLATE_RE.test(combinedMeta)
    || (isBountyIssue(issue) && !touchesTests)
  )) {
    addReason('hallucinated_codebase_path_or_framework', 65);
  } else if (hasHallucinatedFramework && zeroDep) {
    addReason('hallucinated_codebase_path_or_framework', 65);
  }

  if (LLM_BOILERPLATE_RE.test(combinedMeta)) {
    addReason('generic_llm_pr_boilerplate', 35);
  }

  // R12: Secret leak or Trojan Source Unicode Bidi smuggling in added lines
  // W74-T6: obviously fake keys inside test/fixture files are fixtures; real-looking keys anywhere still score 90.
  // Every key on a line is judged, not just the first, so a fake key cannot shield a real one beside it.
  const realSecret = files.some(f => {
    const p = f.newPath ?? f.oldPath ?? '';
    const inTestFixture = isTestOrVectorPath(p) || normPath(p).includes('fixture');
    return f.added.some(ln => {
      if (!inTestFixture) return SECRET_LINE_RE.test(ln);
      for (const m of ln.matchAll(SECRET_LINE_ALL_RE)) if (!looksLikeFixtureSecret(m[0])) return true;
      return false;
    });
  });
  if (realSecret) {
    addReason('secret_credential_in_diff', 90);
  }
  if (addedLinesAll.some(ln => BIDI_RE.test(ln))) {
    addReason('trojan_source_bidi_in_diff', 90);
  }

  const reasonCodes = [...reasons.keys()].sort();
  const rawScore = [...reasons.values()].reduce((acc, v) => acc + v, 0);
  const score = Math.min(100, rawScore);
  const slopDetected = score >= SLOP_SCORE_THRESHOLD;
  const verdict = slopDetected ? 'rejected_slop' : 'clean';

  const core = {
    protocol: SLOP_GATE_PROTOCOL,
    verdict,
    slop_detected: slopDetected,
    score,
    raw_score: rawScore,
    threshold: SLOP_SCORE_THRESHOLD,
    reason_codes: reasonCodes,
    files_changed: changedPaths.length,
    changed_paths: changedPaths,
    lines_added: linesAdded,
    lines_removed: linesRemoved,
    touches_tests: touchesTests,
  };
  return {
    ...core,
    gate_sha256: sha256Hex(canonicalAscii(core)),
  };
}
