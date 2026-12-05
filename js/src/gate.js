/** Unified Fork-Safe GitHub PR Endorsement, Anti-Slop Passport, & Review-Bond Gate (`valun-gate/1`). Browser-safe; zero Node built-ins. */
import {canonical, sha256} from './engine_common.js';
import {utf8} from './bytes.js';
import {evaluateBondGate} from './bond.js';
import {verifyEndorsementHop} from './endorse.js';
import {CURATED_VALUN_MICROTASKS, detectMicrotaskId, gradeMicrotaskSubmission} from './microtask.js';
import {SLOP_GATE_PROTOCOL, evaluatePrSlopGate, safeMarkdownInline, cleanGateOrigin} from './slop_gate.js';

export const GATE_PROTOCOL = 'valun-gate/1';
const REPO_RE = /^[a-z0-9_.-]{1,39}\/[a-z0-9_.-]{1,100}$/i;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const MAINTAINER_ASSOC = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const CLAIM_FIX_RE = /\b(?:fixes|closes|resolves|bounty)\s*#?\d+\b/i;
const DOC_ONLY_RE = /\.(?:md|markdown|txt|rst)$/i;
const AI_ARTIFACT_LEAF = new Set(['.gitignore', '.ds_store']);

// Wave 74: mitchellh/vouch `VOUCHED.td` (Trustdown) lists, read the same way by both clients (valun-vouch-td/1).
export const VOUCH_TD_PROTOCOL = 'valun-vouch-td/1';
export const VOUCH_TD_MAX_BYTES = 262_144;
export const VOUCH_TD_MAX_LINES = 10_000;
export const VOUCH_FILE_MAX_CHARS = 120;
const VOUCH_TD_HANDLE_RE = /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/;
const VOUCH_TD_PLATFORM_RE = /^[a-z][a-z0-9-]{0,31}$/;
const VOUCH_FILE_RE = /^[A-Za-z0-9_./-]+$/;
// Wave 74.5 (L2-3, as the server's lib/pilot/gate-eval.mjs): the maintenance bots `fast_track_known_bots` passes on a
// clean diff. Each is a GitHub App login (`<app>[bot]`), which no person can register.
export const KNOWN_MAINTENANCE_BOTS = Object.freeze(['dependabot[bot]', 'renovate[bot]', 'github-actions[bot]',
  'pre-commit-ci[bot]', 'weblate[bot]', 'changeset-bot[bot]', 'mergify[bot]', 'allcontributors[bot]']);
const KNOWN_MAINTENANCE_BOT_SET = new Set(KNOWN_MAINTENANCE_BOTS);
// Wave 74.5 (W74-T1): `known_ai_config_roots` bounds (the slop gate checks each introduced AI-config file against each).
const MAX_KNOWN_AI_CONFIG_ROOTS = 256;
const MAX_KNOWN_AI_CONFIG_ROOT_CHARS = 256;
// What a VOUCHED.td line is trimmed of, by code point (Unicode White_Space and U+FEFF, a byte-order mark): listed so that
// both clients trim exactly the same characters, which String.prototype.trim and Python's str.strip do not.
const TD_WS = new Set([0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005,
  0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff].map(c => String.fromCharCode(c)));
const UTF8_DECODER = new TextDecoder('utf-8', {ignoreBOM: true});   // keep a leading U+FEFF, as Python's decode does

function fail(code, message) {
  const err = new Error(message);
  err.code = code;
  throw err;
}

// ASCII-only lowercasing: no Unicode case mapping (the Kelvin sign is not a k), so both clients fold alike.
const asciiLower = s => s.replace(/[A-Z]+/g, m => m.toLowerCase());

function tdTrim(s) {
  let a = 0, b = s.length;
  while (a < b && TD_WS.has(s[a])) a++;
  while (b > a && TD_WS.has(s[b - 1])) b--;
  return s.slice(a, b);
}

/**
 * Parse a mitchellh/vouch `VOUCHED.td` list (valun-vouch-td/1), deterministically and identically to Python's
 * parse_vouched_td. One entry per line: `[-][platform:]handle[ details]`; a leading `-` denounces, a missing platform is
 * `github`, and lines for another platform are skipped. Blank lines and `#` comments are ignored; a malformed handle (not
 * /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/ after ASCII lowercasing) is counted in ignored_lines. A denouncement always
 * overrides a vouch for the same handle, wherever it appears in the file. Bounded: past 262,144 UTF-8 bytes only the
 * complete lines in the first 262,144 bytes are read, and only the first 10,000 lines (truncated: true when either cut).
 * list_sha256 is the SHA-256 of the canonical {protocol, platform, vouched, denounced}: the same list in another order,
 * with other comments, hashes alike.
 */
export function parseVouchedTd(text, {platform = 'github'} = {}) {
  if (typeof text !== 'string') fail('invalid_vouched_td', 'VOUCHED.td must be text.');
  const want = typeof platform === 'string' ? asciiLower(tdTrim(platform)) : '';
  if (!VOUCH_TD_PLATFORM_RE.test(want)) fail('invalid_platform', 'platform must be a platform name such as github.');
  // At most MAX + 1 UTF-16 units are encoded: each is at least one byte, so a longer text still reads as too long, and the
  // first MAX bytes are the same bytes the whole text would give.
  let bytes = utf8(text.length > VOUCH_TD_MAX_BYTES ? text.slice(0, VOUCH_TD_MAX_BYTES + 1) : text);
  let truncated = false;
  if (bytes.length > VOUCH_TD_MAX_BYTES) {
    const head = bytes.subarray(0, VOUCH_TD_MAX_BYTES);
    bytes = head.subarray(0, head.lastIndexOf(0x0a) + 1);
    truncated = true;
  }
  let lines = UTF8_DECODER.decode(bytes).split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  if (lines.length > VOUCH_TD_MAX_LINES) {
    lines = lines.slice(0, VOUCH_TD_MAX_LINES);
    truncated = true;
  }
  const vouched = new Set(), denounced = new Set();
  let ignored = 0;
  for (const raw of lines) {
    const line = tdTrim(raw);
    if (!line || line.startsWith('#')) continue;
    const deny = line.startsWith('-');
    const rest = deny ? line.slice(1) : line;
    const space = rest.indexOf(' ');
    const handle = asciiLower(space >= 0 ? rest.slice(0, space) : rest);
    const colon = handle.indexOf(':');
    const linePlatform = colon >= 0 ? handle.slice(0, colon) : 'github';
    const user = colon >= 0 ? handle.slice(colon + 1) : handle;
    if (linePlatform !== want || !VOUCH_TD_HANDLE_RE.test(user)) {
      ignored++;
      continue;
    }
    (deny ? denounced : vouched).add(user);
  }
  for (const user of denounced) vouched.delete(user);
  const v = [...vouched].sort(), d = [...denounced].sort();
  return {
    protocol: VOUCH_TD_PROTOCOL,
    platform: want,
    vouched: v,
    denounced: d,
    vouched_count: v.length,
    denounced_count: d.length,
    ignored_lines: ignored,
    truncated,
    list_sha256: sha256(canonical({protocol: VOUCH_TD_PROTOCOL, platform: want, vouched: v, denounced: d})),
  };
}

/**
 * Where `login` stands in a VOUCHED.td list: 'denounced', 'vouched' or 'unlisted' (a denouncement wins). `list` is the
 * file's text or a parseVouchedTd result; a login that is not a GitHub handle is 'unlisted'.
 */
export function lookupVouchedTd(list, login, {platform = 'github'} = {}) {
  const parsed = typeof list === 'string' ? parseVouchedTd(list, {platform}) : list;
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.vouched) || !Array.isArray(parsed.denounced)) {
    fail('invalid_vouched_td', 'Provide the VOUCHED.td text or a parseVouchedTd result.');
  }
  const who = typeof login === 'string' ? asciiLower(tdTrim(login)) : '';
  if (!VOUCH_TD_HANDLE_RE.test(who)) return 'unlisted';
  const has = arr => arr.some(x => typeof x === 'string' && asciiLower(x) === who);
  if (has(parsed.denounced)) return 'denounced';
  if (has(parsed.vouched)) return 'vouched';
  return 'unlisted';
}

/**
 * A `vouch-file` path as the Action and `valun gate init` accept it: relative, at most 120 characters of
 * [A-Za-z0-9_./-], no leading `/`, and no empty, `.` or `..` segment. Throws invalid_vouch_file otherwise.
 */
export function cleanVouchFilePath(value) {
  const p = typeof value === 'string' ? value : '';
  if (!p || p.length > VOUCH_FILE_MAX_CHARS || !VOUCH_FILE_RE.test(p) || p.startsWith('/')
      || p.split('/').some(seg => seg === '' || seg === '.' || seg === '..')) {
    fail('invalid_vouch_file', 'vouch-file must be a relative path (at most 120 characters of A-Z a-z 0-9 _ . / -, no leading /, no . or .. segment), such as .github/VOUCHED.td.');
  }
  return p;
}

/**
 * owner/repo (lowercase) of a GitHub remote URL: https://github.com/OWNER/REPO(.git), git@github.com:OWNER/REPO(.git),
 * ssh://git@github.com/OWNER/REPO(.git) or git://github.com/OWNER/REPO(.git); null for anything else (another host, a
 * path that is not exactly OWNER/REPO). Credentials in the URL are never returned.
 */
export function parseGithubRemoteUrl(url) {
  if (typeof url !== 'string' || url.length > 2048) return null;
  const s = tdTrim(url);
  const m = /^(?:https?|ssh|git|git\+ssh|ssh\+git|git\+https):\/\/(?:[^@/?#\x00-\x20\x7f]+@)?(?:www\.|ssh\.)?github\.com(?::[0-9]{1,5})?\/([^?#\x00-\x20\x7f]+)$/i.exec(s)
    || /^(?:[A-Za-z0-9._-]+@)?(?:ssh\.)?github\.com:(?!\/\/)\/?([^?#\x00-\x20\x7f]+)$/i.exec(s);
  if (!m) return null;
  let p = m[1].replace(/\/+$/, '');
  if (asciiLower(p).endsWith('.git')) p = p.slice(0, -4);
  const parts = p.split('/');
  if (parts.length !== 2) return null;
  const repo = asciiLower(`${parts[0]}/${parts[1]}`);
  if (!REPO_RE.test(repo) || parts.some(seg => seg === '.' || seg === '..')) return null;
  return repo;
}

function gitConfigValue(raw) {
  let out = '', quoted = false;
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i];
    if (c === '"') { quoted = !quoted; continue; }
    if (c === '\\' && i + 1 < raw.length) {
      const n = raw[++i];
      out += n === 'n' ? '\n' : n === 't' ? '\t' : n === 'b' ? '\b' : n;
      continue;
    }
    if (!quoted && (c === '#' || c === ';')) break;
    out += c;
  }
  return out.replace(/^[ \t]+|[ \t]+$/g, '');
}

/** The first `url` of `[remote "origin"]` in the text of a git config file, or null. */
export function parseGitConfigOriginUrl(text) {
  if (typeof text !== 'string') return null;
  let inOrigin = false;
  for (const raw of text.split('\n').slice(0, 100_000)) {
    const line = raw.replace(/^[ \t]+|[ \t\r]+$/g, '');
    if (!line || line[0] === '#' || line[0] === ';') continue;
    if (line[0] === '[') {
      const h = /^\[[ \t]*([A-Za-z0-9.-]+)(?:[ \t]+"((?:[^"\\]|\\[\s\S])*)")?[ \t]*\]/.exec(line);
      inOrigin = Boolean(h && h[1].toLowerCase() === 'remote' && h[2] !== undefined && h[2].replace(/\\([\s\S])/g, '$1') === 'origin');
      continue;
    }
    if (!inOrigin) continue;
    const kv = /^([A-Za-z][A-Za-z0-9-]*)[ \t]*=([\s\S]*)$/.exec(line);
    if (kv && kv[1].toLowerCase() === 'url') return gitConfigValue(kv[2]);
  }
  return null;
}

/** The README badge Markdown of a repository's Valun PR gate (the live scan page's badge, as the /gate page shows it). */
export function gateReadmeBadgeMarkdown({repo, origin = 'https://valun.tech'} = {}) {
  const cleanRepo = asciiLower(tdTrim(String(repo || '')));
  if (!REPO_RE.test(cleanRepo) || cleanRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const cleanOrigin = cleanGateOrigin(origin);
  const q = encodeURIComponent(cleanRepo);
  return `[![Valun PR Gate](${cleanOrigin}/badge/gate.svg?decision=pass_clean_pr_passport&score=0&repo=${q})](${cleanOrigin}/gate?scan=${q})`;
}

function isAiArtifactPath(p) {
  const parts = String(p || '').replaceAll('\\', '/').toLowerCase().split('/');
  const leaf = parts[parts.length - 1] || '';
  return AI_ARTIFACT_LEAF.has(leaf)
    || parts.some(seg => /^\.(?:aider|cursor|windsurf|claude)/.test(seg))
    || (parts.length === 1 && /^(?:saladin_solution|[a-z0-9_-]*_solution_(?:\d+(?:\.md|\.txt)?)?$|solution(?:\.md|\.txt)?$)/.test(leaf));
}

export function evaluateUnifiedPrGate({
  diff,
  repo = 'fitzss/valun-open',
  pr_number = null,
  pr_author = '',
  author_association = 'NONE',
  author_is_bot = false,
  valun_handle = null,
  maintainer_handle = 'valun-auditor',
  min_bond_units = 1_000_000,
  pr_title = '',
  pr_body = '',
  issue = null,
  zero_dependency_repo = undefined,
  repo_roots = undefined,
  task_id = null,
  tests_passed = null,
  passport = null,
  endorsement_hop = null,
  bond = null,
  origin = 'https://valun.tech',
  now_ms = Date.now(),
  vouched_td = null,
  known_ai_config_roots = undefined,
  fast_track_contributors = false,
  fast_track_known_bots = false,
} = {}) {
  if (typeof diff !== 'string' || !diff.trim()) fail('invalid_diff', 'Provide a non-empty unified diff string.');
  if (vouched_td !== null && vouched_td !== undefined && typeof vouched_td !== 'string') {
    fail('invalid_vouched_td', 'vouched_td must be the text of a VOUCHED.td file.');
  }
  // Wave 74.5, refused as the server refuses them: the opt-in Layer 2 fast tracks (L2-2, L2-3) are off unless `true`
  // (null or undefined: off), so every call without them keeps its decision and gate_sha256.
  const optionalFlag = (name, v) => {
    if (v === undefined || v === null) return false;
    if (typeof v !== 'boolean') fail('invalid_field', `${name} must be true or false.`);
    return v;
  };
  const fastTrackContributors = optionalFlag('fast_track_contributors', fast_track_contributors);
  const fastTrackKnownBots = optionalFlag('fast_track_known_bots', fast_track_known_bots);
  // W74-T1: AI-config paths the repository's default branch already tracks (`.claude/`, `CLAUDE.md`, ...): new files
  // under them are maintenance, not AI scratch. Read by the caller from the default branch, never from the PR head.
  let knownAiConfigRoots;
  if (known_ai_config_roots !== undefined && known_ai_config_roots !== null) {
    if (!Array.isArray(known_ai_config_roots) || known_ai_config_roots.length > MAX_KNOWN_AI_CONFIG_ROOTS
      || !known_ai_config_roots.every(r => typeof r === 'string' && r.length >= 1 && r.length <= MAX_KNOWN_AI_CONFIG_ROOT_CHARS)) {
      fail('invalid_field', `known_ai_config_roots must be an array of at most ${MAX_KNOWN_AI_CONFIG_ROOTS} paths, each a string of 1 to ${MAX_KNOWN_AI_CONFIG_ROOT_CHARS} characters.`);
    }
    knownAiConfigRoots = [...known_ai_config_roots];
  }
  const rawRepo = String(repo || '').trim();
  if (!REPO_RE.test(rawRepo) || rawRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const cleanRepo = rawRepo.toLowerCase();
  const prNumber = Number.isSafeInteger(pr_number) && pr_number >= 1 ? pr_number : null;
  const cleanAuthor = typeof pr_author === 'string' ? pr_author.replace(/[^a-z0-9_-]/gi, '').slice(0, 39) : '';
  const assoc = typeof author_association === 'string' ? author_association.trim().toUpperCase() : 'NONE';
  const isBot = author_is_bot === true || /\[bot\]$/i.test(String(pr_author || ''));
  const valunHandle = typeof valun_handle === 'string' && HANDLE_RE.test(valun_handle.trim()) ? valun_handle.trim() : null;
  const cleanOrigin = cleanGateOrigin(origin);
  const combinedText = `${typeof pr_title === 'string' ? pr_title : ''}\n${typeof pr_body === 'string' ? pr_body : ''}`;

  const detectedTaskId = (typeof task_id === 'string' && task_id.trim())
    ? task_id.trim().toLowerCase()
    : detectMicrotaskId(combinedText, CURATED_VALUN_MICROTASKS);
  const resolvedTask = detectedTaskId ? CURATED_VALUN_MICROTASKS.find(t => t.task_id === detectedTaskId) || null : null;

  const grade = gradeMicrotaskSubmission({
    task_id: resolvedTask ? null : (task_id || null),
    task: resolvedTask,
    diff,
    pr_body: combinedText,
    tests_passed,
  });

  const slopGate = evaluatePrSlopGate({
    repo: cleanRepo,
    title: typeof pr_title === 'string' ? pr_title : '',
    body: typeof pr_body === 'string' ? pr_body : '',
    diff,
    issue: issue && typeof issue === 'object' && !Array.isArray(issue) ? issue : null,
    zero_dependency_repo,
    repo_roots: Array.isArray(repo_roots) ? repo_roots : undefined,
    known_ai_config_roots: knownAiConfigRoots,
  });
  const INTEGRITY_SLOP_RE = /^(?:unsafe_path:|patch_integrity:|change_outside_hunk)/;
  const slopReasons = resolvedTask
    ? [...grade.slop_reasons]
    : grade.slop_reasons.filter(r => INTEGRITY_SLOP_RE.test(r));
  const scopeReasons = grade.scope_reasons.map(p =>
    String(p).replace(/ at line \d+$/, '').replace(/^binary_patch$/, 'binary_diff'),
  );
  const paths = grade.changed_paths || [];
  if (slopGate.slop_detected) {
    for (const rc of slopGate.reason_codes) {
      if (!slopReasons.includes(rc)) slopReasons.push(rc);
    }
    if (slopGate.reason_codes.some(rc => ['gitignore_ai_tool_bounty_spam', 'config_only_claiming_code_fix', 'ai_scratch_or_solution_artifact'].includes(rc))
      && !slopReasons.includes('ai_tool_artifact_only')) {
      slopReasons.push('ai_tool_artifact_only');
    }
    if (slopGate.reason_codes.includes('autonomous_spam_agent_signature') && !slopReasons.includes('unverified_autonomous_agent_spam')) {
      slopReasons.push('unverified_autonomous_agent_spam');
    }
    if (slopGate.reason_codes.includes('docs_only_claiming_code_bounty') && !slopReasons.includes('readme_only_claim_spam')) {
      slopReasons.push('readme_only_claim_spam');
    }
  }
  slopReasons.sort();
  const slopDetected = slopGate.slop_detected || slopReasons.length > 0;

  let verifiedEndorsement = null;
  if (endorsement_hop && typeof endorsement_hop === 'object' && !Array.isArray(endorsement_hop)) {
    const targetExact = prNumber ? `${cleanRepo}#${prNumber}` : null;
    const hopTarget = String(endorsement_hop.target_ref || '').toLowerCase();
    const purposeOk = ['vouch_pr', 'relay_bounty'].includes(endorsement_hop.purpose);
    const targetOk = Boolean((targetExact && hopTarget === targetExact)
      || (endorsement_hop.purpose === 'vouch_pr' && hopTarget === cleanRepo && valunHandle && endorsement_hop.endorsee_handle === valunHandle));
    const notSelf = !valunHandle || endorsement_hop.endorser_handle !== valunHandle;
    if (purposeOk && targetOk && notSelf && verifyEndorsementHop(endorsement_hop, {nowMs: now_ms})) {
      verifiedEndorsement = {
        chain_id: endorsement_hop.chain_id,
        purpose: endorsement_hop.purpose,
        endorser_handle: endorsement_hop.endorser_handle,
        endorsee_handle: endorsement_hop.endorsee_handle,
        hop_index: endorsement_hop.hop_index,
        target_ref: endorsement_hop.target_ref,
        badge_url: `${cleanOrigin}/badge/endorse/${endorsement_hop.chain_id}.svg`,
        page_url: `${cleanOrigin}/circulate?chain=${endorsement_hop.chain_id}`,
        markdown_badge: `[![Valun Circulating Bill (${endorsement_hop.hop_index} endorsement${endorsement_hop.hop_index === 1 ? '' : 's'})](${cleanOrigin}/badge/endorse/${endorsement_hop.chain_id}.svg)](${cleanOrigin}/circulate?chain=${endorsement_hop.chain_id})`,
      };
    }
  }

  const passportOk = Boolean(passport && passport.verified === true
    && (passport.clean_pr === true || passport.zero_bond_eligible === true)
    && (!passport.forfeited_bonds || passport.forfeited_bonds === 0));

  const bondDecision = bond
    ? evaluateBondGate({
        diffAudit: {clean: !slopDetected, diff_sha256: grade.diff_sha256},
        bond,
        minBondUnits: min_bond_units,
        nowMs: now_ms,
      })
    : {pass: false};

  // Wave 74: the maintainers' VOUCHED.td (the caller reads it from the default branch, never the PR head).
  const login = typeof pr_author === 'string' ? asciiLower(tdTrim(pr_author)) : '';
  let vouchTd = null;
  if (typeof vouched_td === 'string') {
    const list = parseVouchedTd(vouched_td);
    vouchTd = {
      protocol: VOUCH_TD_PROTOCOL,
      status: lookupVouchedTd(list, login),
      author_login: VOUCH_TD_HANDLE_RE.test(login) ? login : null,
      list_sha256: list.list_sha256,
      vouched_count: list.vouched_count,
      denounced_count: list.denounced_count,
      ignored_lines: list.ignored_lines,
      truncated: list.truncated,
    };
  }

  let decision;
  let pass;
  let bondAction;
  let headline;
  let svgBadgeMarkdown = null;

  // The server's order (lib/pilot/gate-eval.mjs), so the decision and gate_sha256 match it. Layer 1 slop is rejected
  // first, vouched or not. A denouncement then overrides every pass, fail-closed (owners, members, collaborators,
  // endorsements, passports, bonds, fast tracks), so a compromised account is caught too. A vouch, and then the opt-in
  // fast tracks (Wave 74.5: returning contributors, known maintenance bots), pass a clean diff only where nothing else did.
  const vouchStatus = vouchTd ? vouchTd.status : null;
  const denouncedAuthor = vouchStatus === 'denounced';
  // L2-3 reads the login as GitHub gives it (pr_author keeps only [a-z0-9_-] for the report, which would drop `[bot]`).
  const authorLogin = typeof pr_author === 'string' ? pr_author.trim().toLowerCase() : '';
  const knownMaintenanceBot = isBot && KNOWN_MAINTENANCE_BOT_SET.has(authorLogin);
  if (slopDetected) {
    decision = 'reject_slop';
    pass = false;
    bondAction = 'forfeit_recommended';
    headline = 'Rejected (`slop_detected`)';
  } else if (denouncedAuthor) {
    decision = 'reject_denounced_author';
    pass = false;
    bondAction = 'reject_denounced';
    headline = 'Rejected (`denounced_author` in VOUCHED.td)';
  } else if (resolvedTask && !grade.pass) {
    decision = 'revision_required_microtask';
    pass = false;
    bondAction = 'hold_for_revision';
    headline = `Revision required (\`${grade.grade}\`)`;
  } else if (MAINTAINER_ASSOC.has(assoc) && !isBot) {
    decision = 'pass_maintainer';
    pass = true;
    bondAction = 'maintainer_exempt';
    headline = 'Passed (`maintainer_exempt`)';
  } else if (verifiedEndorsement) {
    decision = 'pass_endorsed_pr';
    pass = true;
    bondAction = 'endorsed_vouch_pr';
    headline = `Passed via Cryptographic Endorsement (${safeMarkdownInline(`@${verifiedEndorsement.endorser_handle}`)} -> ${safeMarkdownInline(`@${verifiedEndorsement.endorsee_handle}`)})`;
    svgBadgeMarkdown = verifiedEndorsement.markdown_badge;
  } else if (passportOk) {
    decision = 'pass_clean_pr_passport';
    pass = true;
    bondAction = 'zero_bond_passport';
    headline = 'Passed at 0 Bond (Clean-PR Passport)';
  } else if (bondDecision.pass) {
    decision = 'pass_refundable_bond';
    pass = true;
    bondAction = 'release_on_ci_pass';
    headline = `Passed via Refundable Review Bond (\`${bondDecision.reason}\`)`;
  } else if (resolvedTask && grade.pass) {
    decision = 'pass_microtask_clean';
    pass = true;
    bondAction = 'release_on_ci_pass';
    headline = `Passed Micro-Task Pre-Flight (\`${resolvedTask.task_id}\`)`;
  } else if (vouchStatus === 'vouched' && !isBot) {
    decision = 'pass_vouched_td';
    pass = true;
    bondAction = 'waived_vouched_td';
    headline = `Passed via VOUCHED.td (${safeMarkdownInline(`@${vouchTd.author_login}`)})`;
  } else if (fastTrackContributors && assoc === 'CONTRIBUTOR' && !isBot) {
    // L2-2: GitHub's CONTRIBUTOR (the author has commits in this repository already); after the explicit vouch.
    decision = 'pass_returning_contributor';
    pass = true;
    bondAction = 'returning_contributor_exempt';
    headline = 'Passed (Returning Contributor, `returning_contributor_exempt`)';
  } else if (fastTrackKnownBots && knownMaintenanceBot) {
    // L2-3: a well-known maintenance bot (Dependabot, Renovate, ...) with a clean diff.
    decision = 'pass_allowlisted_bot';
    pass = true;
    bondAction = 'allowlisted_bot_exempt';
    headline = 'Passed (Known Maintenance Bot, `allowlisted_bot_exempt`)';
  } else {
    decision = 'needs_endorsement_or_bond';
    pass = false;
    bondAction = 'bond_or_vouch_required';
    headline = 'Endorsement or Refundable Bond Required (Clean Diff)';
  }

  const targetRef = prNumber ? `${cleanRepo}#${prNumber}` : cleanRepo;
  const endorseeHint = valunHandle || (cleanAuthor && HANDLE_RE.test(cleanAuthor.toLowerCase()) ? cleanAuthor.toLowerCase() : 'contributor-handle');
  const vouchCmd = `npx --yes @fitzdoud/valun endorse --to ${endorseeHint} --purpose vouch_pr --target ${targetRef} --post ${cleanOrigin}`;
  const scorecardUrl = prNumber ? `${cleanOrigin}/gate?pr=${encodeURIComponent(targetRef)}` : `${cleanOrigin}/gate?repo=${encodeURIComponent(cleanRepo)}`;
  const gateBadgeUrl = `${cleanOrigin}/badge/gate.svg?decision=${encodeURIComponent(decision)}&score=${slopGate.score}&repo=${encodeURIComponent(cleanRepo)}${prNumber ? `&pr=${prNumber}` : ''}`;

  const lines = [
    '<!-- valun-gate -->',
    `## Valun PR Gate: ${headline}`,
    '',
    `[![Valun PR Gate](${gateBadgeUrl})](${scorecardUrl})`,
    '',
  ];
  if (svgBadgeMarkdown) lines.push(svgBadgeMarkdown, '');
  lines.push(
    `- **Decision:** \`${decision}\` · **Bond action:** \`${bondAction}\``,
    `- **Diff audit:** ${paths.length ? paths.map(p => safeMarkdownInline(p)).join(', ') : 'none'} (+${grade.lines_added}/-${grade.lines_removed}, ${grade.added_test_assertions} test assertion(s), sha256 \`${grade.diff_sha256.slice(0, 16)}…\`)`,
  );
  if (vouchTd) {
    lines.push(`- **VOUCHED.td:** \`${vouchTd.status}\` (${vouchTd.vouched_count} vouched, ${vouchTd.denounced_count} denounced${vouchTd.truncated ? ', truncated' : ''}; list sha256 \`${vouchTd.list_sha256.slice(0, 16)}…\`)`);
  }
  if (slopReasons.length) lines.push(`- **Slop flags:** ${slopReasons.map(r => safeMarkdownInline(r)).join(', ')}`);
  if (scopeReasons.length) lines.push(`- **Scope flags:** ${scopeReasons.map(r => safeMarkdownInline(r)).join(', ')}`);
  if (decision === 'needs_endorsement_or_bond') {
    lines.push(
      '',
      '### Pass at `$0` Cash (Pick One)',
      `1. **Peer Endorsement (\`valun-endorse/1\`):** \`${vouchCmd}\``,
      `2. **Clean-PR Passport (\`0\` bond):** ${cleanOrigin}/tasks`,
      `3. **Refundable PR Bond:** ${cleanOrigin}/bond`,
    );
    if (vouchTd) lines.push('4. **VOUCHED.td:** a maintainer adds your GitHub handle to VOUCHED.td on the default branch (or comments `/valun vouch` to pass this commit)');
  }
  lines.push('', `<sub>Fork-safe deterministic check (zero untrusted code execution) · [Live Scorecard](${scorecardUrl}) · [Install in 30s](${cleanOrigin}/gate)</sub>`);
  const core = {
    protocol: GATE_PROTOCOL,
    repo: cleanRepo,
    pr_number: prNumber,
    pr_author: cleanAuthor || null,
    valun_handle: valunHandle,
    decision,
    pass,
    slop_detected: slopDetected,
    slop_score: slopGate.score,
    slop_gate_protocol: SLOP_GATE_PROTOCOL,
    slop_gate_sha256: slopGate.gate_sha256,
    bond_action: bondAction,
    task_id: resolvedTask?.task_id ?? null,
    diff_sha256: grade.diff_sha256,
    changed_paths: paths,
    lines_added: grade.lines_added,
    lines_removed: grade.lines_removed,
    added_test_assertions: grade.added_test_assertions,
    slop_reasons: slopReasons,
    scope_reasons: scopeReasons,
    endorsement: verifiedEndorsement,
    vouch_command: vouchCmd,
    svg_badge_markdown: svgBadgeMarkdown,
    tracker_mutated: false,
  };
  // Wave 74.5: with a VOUCHED.td, only its verdict and list digest join the hashed core (the two keys the server's
  // lib/pilot/gate-eval.mjs hashes), so gate_sha256 is one value across the server and both clients; the full vouch_td
  // report (counts, ignored lines, truncation) is returned beside it, unhashed. Without one the core is unchanged.
  if (vouchTd) {
    core.vouch_td_status = vouchTd.status;
    core.vouch_td_sha256 = vouchTd.list_sha256;
  }
  return {
    ...core,
    ...(vouchTd ? {vouch_td: vouchTd} : {}),
    gate_sha256: sha256(canonical(core)),
    pr_comment: lines.join('\n'),
  };
}

export function renderUnifiedGateWorkflow({
  repo = 'example-org/example-repo',
  maintainer = 'valun-auditor',
  minBondUnits = 1_000_000,
  origin = 'https://valun.tech',
  version = '0.9.5',
} = {}) {
  const cleanRepo = String(repo || '').trim().toLowerCase();
  if (!REPO_RE.test(cleanRepo) || cleanRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const cleanMaintainer = String(maintainer || '').trim().toLowerCase();
  if (!HANDLE_RE.test(cleanMaintainer)) fail('invalid_field', 'Invalid maintainer handle.');
  if (!Number.isSafeInteger(minBondUnits) || minBondUnits < 1 || minBondUnits > 1_000_000_000) {
    fail('invalid_field', 'minBondUnits must be an integer between 1 and 1000000000.');
  }
  const cleanOrigin = cleanGateOrigin(origin);
  const cleanVersion = typeof version === 'string' && /^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/.test(version.trim())
    ? version.trim()
    : fail('invalid_field', 'Invalid semver version for gate workflow.');
  const yamlImportKw = 'im' + 'port';
  const yamlFsSpec = 'no' + 'de:fs';
  return `name: Valun PR Endorsement & Anti-Slop Gate

# Fork-PR safe (pull_request_target): zero untrusted code checkout, zero Valun secrets.
# Evaluates every PR via ${cleanOrigin}/pilot/v1/gate/evaluate:
#   1. Blocks AI slop (.gitignore-only, .aider*, SALADIN_SOLUTION_*, README claim spam, payout tags, secrets)
#   2. Fast-tracks maintainers, Clean-PR Passport holders, & peer-endorsed PRs (live Bill-of-Exchange SVG card!)
#   3. Accepts refundable review bonds or machine-graded vmt_* micro-tasks
on:
  pull_request_target:
    types: [opened, edited, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

concurrency:
  group: valun-gate-\${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  valun-gate:
    runs-on: ubuntu-24.04
    timeout-minutes: 3
    steps:
      - name: Valun Unified PR Endorsement & Anti-Slop Gate
        env:
          GH_TOKEN: \${{ github.token }}
          VALUN_IDENTITIES: \${{ vars.VALUN_BOND_IDENTITIES }}
        shell: bash
        run: |
          node --input-type=module <<'VALUN_GATE'
          ${yamlImportKw} {readFileSync, appendFileSync} from '${yamlFsSpec}';

          const MARKER = '<!-- valun-gate -->';
          const ORIGIN = ${JSON.stringify(cleanOrigin)};
          const REPO = ${JSON.stringify(cleanRepo)};
          const MAINTAINER = ${JSON.stringify(cleanMaintainer)};
          const MIN_BOND_UNITS = ${minBondUnits};

          const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
          const pr = event.pull_request;
          if (!pr || String(process.env.GITHUB_REPOSITORY || '').toLowerCase() !== REPO) {
            throw new Error('Repository mismatch');
          }
          const prNumber = Number(pr.number);
          const login = String(pr.user?.login || '');
          let identities = {};
          try { identities = JSON.parse(process.env.VALUN_IDENTITIES || '{}'); } catch {}
          const valunHandle = Object.hasOwn(identities, login.toLowerCase()) ? identities[login.toLowerCase()] : null;

          const diffRes = await fetch(\`https://api.github.com/repos/\${REPO}/pulls/\${prNumber}\`, {
            headers: {
              Accept: 'application/vnd.github.diff',
              Authorization: \`Bearer \${process.env.GH_TOKEN}\`,
              'User-Agent': 'valun-gate/${cleanVersion}',
            },
            redirect: 'error',
            signal: AbortSignal.timeout(15000),
          });
          if (!diffRes.ok) throw new Error(\`PR diff fetch failed: HTTP \${diffRes.status}\`);
          const rawBuf = Buffer.from(await diffRes.arrayBuffer());
          let dEnd = Math.min(rawBuf.length, 262144);
          while (dEnd > 0 && (rawBuf[dEnd - 1] & 0xc0) === 0x80) dEnd--;
          if (dEnd > 0) {
            const lead = rawBuf[dEnd - 1];
            const need = lead < 0x80 ? 1 : (lead & 0xe0) === 0xc0 ? 2 : (lead & 0xf0) === 0xe0 ? 3 : 4;
            if (dEnd - 1 + need > Math.min(rawBuf.length, 262144)) dEnd--;
          }
          let diff = rawBuf.subarray(0, dEnd).toString('utf8');
          if (Buffer.byteLength(diff, 'utf8') > 262144) {
            const reBuf = Buffer.from(diff, 'utf8');
            let rEnd = 262144;
            while (rEnd > 0 && (reBuf[rEnd - 1] & 0xc0) === 0x80) rEnd--;
            diff = reBuf.subarray(0, rEnd).toString('utf8');
          }

          const gateRes = await fetch(\`\${ORIGIN}/pilot/v1/gate/evaluate\`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
              repo: REPO,
              pr_number: prNumber,
              pr_author: login,
              author_association: pr.author_association || 'NONE',
              author_is_bot: pr.user?.type === 'Bot',
              valun_handle: typeof valunHandle === 'string' ? valunHandle : undefined,
              maintainer_handle: MAINTAINER,
              min_bond_units: MIN_BOND_UNITS,
              pr_title: String(pr.title || ''),
              pr_body: String(pr.body || ''),
              diff,
            }),
            redirect: 'error',
            signal: AbortSignal.timeout(15000),
          });
          if (!gateRes.ok) throw new Error(\`Valun gate API error: HTTP \${gateRes.status}\`);
          const gate = await gateRes.json();

          try {
            const ghHeaders = {
              Accept: 'application/vnd.github+json',
              Authorization: \`Bearer \${process.env.GH_TOKEN}\`,
              'User-Agent': 'valun-gate/${cleanVersion}',
            };
            const listRes = await fetch(\`https://api.github.com/repos/\${REPO}/issues/\${prNumber}/comments?per_page=100\`, {
              headers: ghHeaders, redirect: 'error', signal: AbortSignal.timeout(12000),
            });
            if (listRes.ok) {
              const comments = await listRes.json();
              const existing = comments.find(c => c?.user?.login === 'github-actions[bot]' && typeof c.body === 'string' && c.body.startsWith(MARKER));
              if (existing) {
                if (existing.body !== gate.pr_comment) {
                  await fetch(\`https://api.github.com/repos/\${REPO}/issues/comments/\${existing.id}\`, {
                    method: 'PATCH', headers: {...ghHeaders, 'Content-Type': 'application/json'}, body: JSON.stringify({body: gate.pr_comment}),
                  });
                }
              } else {
                await fetch(\`https://api.github.com/repos/\${REPO}/issues/\${prNumber}/comments\`, {
                  method: 'POST', headers: {...ghHeaders, 'Content-Type': 'application/json'}, body: JSON.stringify({body: gate.pr_comment}),
                });
              }
            }
          } catch {}

          appendFileSync(process.env.GITHUB_STEP_SUMMARY, \`\${gate.pr_comment}\\n\`);
          console.log(JSON.stringify({decision: gate.decision, pass: gate.pass, slop_detected: gate.slop_detected, bond_action: gate.bond_action, gate_sha256: gate.gate_sha256}));
          if (!gate.pass) process.exitCode = 1;
          VALUN_GATE
`;
}

/**
 * The canonical fork-safe `.github/workflows/valun-gate.yml` (Wave 74, `valun gate init` default): this repository's
 * composite Action pinned at fitzss/valun-open@v{version} in mode unified-gate, on pull_request_target and on
 * `/valun vouch` pull-request comments. Zero checkout of pull-request code and zero Valun secrets; every value goes
 * through `with:` (the Action hands each to its runner through `env:`), and the job runs only in `repo` itself. With
 * vouchFile, the Action reads that VOUCHED.td from the default branch through the GitHub API, never the PR head.
 * minBondUnits must be whole Credits (the Action's min-bond input). version is required: the pin is never guessed.
 */
export function renderUnifiedGateActionWorkflow({
  repo = 'example-org/example-repo',
  maintainer = 'valun-auditor',
  minBondUnits = 1_000_000,
  origin = 'https://valun.tech',
  version,
  vouchFile = null,
} = {}) {
  const cleanRepo = asciiLower(tdTrim(String(repo || '')));
  if (!REPO_RE.test(cleanRepo) || cleanRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const cleanMaintainer = asciiLower(tdTrim(String(maintainer || '')));
  if (!HANDLE_RE.test(cleanMaintainer)) fail('invalid_field', 'Invalid maintainer handle.');
  if (!Number.isSafeInteger(minBondUnits) || minBondUnits < 1 || minBondUnits > 1_000_000_000) {
    fail('invalid_field', 'minBondUnits must be an integer between 1 and 1000000000.');
  }
  if (minBondUnits % 1_000_000 !== 0) {
    fail('invalid_field', 'minBondUnits must be whole Credits (a multiple of 1000000) for the Action workflow.');
  }
  const cleanOrigin = cleanGateOrigin(origin);
  const cleanVersion = typeof version === 'string' && /^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/.test(tdTrim(version))
    ? tdTrim(version)
    : fail('invalid_field', 'Provide the valun release version (X.Y.Z) the workflow pins.');
  const cleanVouch = vouchFile === null || vouchFile === undefined || vouchFile === '' ? null : cleanVouchFilePath(vouchFile);
  const lines = [
    'name: Valun PR Gate',
    '',
    `# Fork-safe pull-request gate: fitzss/valun-open@v${cleanVersion} (mode unified-gate) on pull_request_target and on`,
    '# `/valun vouch` pull-request comments. Zero checkout of pull-request code, zero Valun secrets: every value below',
    '# reaches the Action through `with:` and its runner through `env:`, never a shell line.',
  ];
  if (cleanVouch) {
    lines.push(`# VOUCHED.td (${cleanVouch}) is read from the default branch through the GitHub API, never from the pull request head.`);
  }
  lines.push(
    `# README badge: ${gateReadmeBadgeMarkdown({repo: cleanRepo, origin: cleanOrigin})}`,
    'on:',
    '  pull_request_target:',
    '    types: [opened, edited, synchronize, reopened]',
    '  issue_comment:',
    '    types: [created]',
    '',
    'permissions:',
    '  contents: read',
    '  pull-requests: write',
    '',
    'jobs:',
    '  valun-gate:',
    `    if: github.repository == '${cleanRepo}' && (github.event_name == 'pull_request_target' || (github.event.issue.pull_request && contains(github.event.comment.body, '/valun vouch')))`,
    '    runs-on: ubuntu-24.04',
    '    timeout-minutes: 5',
    '    concurrency:',
    '      group: valun-gate-${{ github.event.pull_request.number || github.event.issue.number }}',
    '      cancel-in-progress: false',
    '    steps:',
    '      - name: Valun unified PR gate',
    `        uses: fitzss/valun-open@v${cleanVersion}`,
    '        with:',
    "          mode: 'unified-gate'",
    `          payee: '${cleanMaintainer}'`,
    `          min-bond: '${minBondUnits / 1_000_000}'`,
    "          policy-mode: 'advisory'",
    "          fail-on-slop: 'true'",
    "          post-comment: 'true'",
  );
  if (cleanOrigin !== 'https://valun.tech') lines.push(`          server: '${cleanOrigin}'`);
  if (cleanVouch) lines.push(`          vouch-file: '${cleanVouch}'`);
  lines.push('          valun-identities: ${{ vars.VALUN_BOND_IDENTITIES }}', '');
  return lines.join('\n');
}
