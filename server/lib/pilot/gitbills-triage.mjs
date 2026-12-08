// GET /triage, GET /triage.js and POST /pilot/v1/gate/triage-repo (gitbills-triage/1): the maintainer's PR Queue
// Triage Cockpit. https://gitbills.com/triage?repo=owner/repo reads a public repository's newest open pull requests
// through GitHub's REST API, with no checkout and no code run, puts every diff through the three engines GitBills runs
// (the PR Gate's valun-slop-gate/2 Layer 1 and standing, the 14 security and supply-chain rules, the secret and path
// audit), and sorts every pull request into one of four action buckets, with a ready-to-paste Markdown report.
//
// What one triage reads. Every request goes to https://api.github.com on a URL built from the validated owner/repo,
// with redirects refused and each response bounded in time and bytes: at most TRIAGE_MAX_GITHUB_REQUESTS in all. W82:
// unless the caller passes its own fetchImpl, through github-public-fetch.mjs's defaultPublicGitHubFetch (cached
// conditional reads, the server's public credential, never a caller's); no per-author search is added, so a triage
// reads what it read before.
//   1. The open queue: GET /repos/{owner}/{repo}/pulls?state=open&sort=updated&direction=desc&per_page={limit}, the
//      order the /gate?scan= page uses. With a server credential, every pull request in it must name its base
//      repository public before anything else is read (W73-01); an empty queue, the repository's own metadata.
//   2. In parallel with the diffs, three signals of the repository itself, each read from the default branch the list
//      names (base.repo.default_branch), never from a pull request's head, so a pull request cannot vouch for its own
//      author. Each is skipped silently when GitHub answers anything but 200:
//      a. its maintainers (L2-1). GitHub reports a private org member as CONTRIBUTOR (or NONE), so the gate would pause
//         them. Two lists name them instead: whoever merged one of the 15 most recently closed pull requests (GitHub's
//         list holds no merged_by, so up to TRIAGE_MERGED_BY_LOOKUPS merged pull requests are read one by one), and
//         every individual @handle in CODEOWNERS (.github/CODEOWNERS, CODEOWNERS, docs/CODEOWNERS: GitHub's own order;
//         @org/team slugs and emails are skipped). A bot is never a maintainer, and a VOUCHED.td denouncement wins.
//         Such an author's pull request reaches the gate as a COLLABORATOR's: it passes as pass_maintainer, with
//         maintainer_source 'merged_by' or 'codeowners' ('github_association' for GitHub's own OWNER, MEMBER and
//         COLLABORATOR);
//      b. its VOUCHED.td (L2-4), read by gate-eval.mjs fetchDefaultBranchVouchedTd exactly as the repo scan reads it;
//      c. the AI-config roots it already tracks (W74-T1): the root listing's .claude/, .cursor*, .windsurf*, .aider* and
//         CLAUDE.md become known_ai_config_roots, so a new file under one of them is maintenance, not AI scratch.
//   3. Each pull request's diff, cut at 262,144 bytes (then marked truncated_diff). GitHub answers 406 for a diff over
//      300 files: such a pull request is listed in skipped_too_large, never dropped and never a failure (M3).
//
// Each diff then goes through all three engines: evaluateUnifiedPrGate (with the repository's VOUCHED.td, the
// returning-contributor and known-bot fast tracks, and its known AI-config roots), runDeepStaticSignals (the 14 rules)
// and auditPrDiff (secret rules, sensitive paths, Trojan Source and unsafe paths). The audit's secret rules are plain
// substrings: on their own they read a dependency pin such as flask-sqlalchemy-<a 9-character suffix> as an OpenAI key
// (the `sk-` of `flask-` and 20 name characters). So a rule counts in secret_findings
// only where Layer 1's boundary-aware key pattern matches an added line too, and not as an obvious fake key in a test
// or fixture file (W74-T6); the rest are listed in secret_rules_not_confirmed. A value is never shown, only its rule.
//
// Two queue-level detectors see what no single pull request shows:
//   - micro_pr_burst (M2): one non-maintainer, non-bot author with MICRO_PR_MIN_PRS or more open pull requests in the
//     sample created within MICRO_PR_WINDOW_MS (24 hours), or that many tiny ones (MICRO_PR_MAX_LINES_ADDED added lines
//     or fewer each). Every pull request of that author is flagged, with burst_count.
//   - vendor_integration_listing (M1): a first-time author (NONE, FIRST_TIME_CONTRIBUTOR, FIRST_TIMER) whose pull
//     request did not pass on standing adds a file under a provider, integration, vendor, partner, plugin, community,
//     llms, models, tools or adapter directory (VENDOR_PATH_RE), or names such a listing in its title (VENDOR_TITLE_RE).
//
// The four buckets, first match wins (assignTriageBucket):
//   attention_required               slop; an author denounced in VOUCHED.td; a security risk score of 25 or more or
//                                    any high or critical signal; a confirmed secret; a Trojan Source, unsafe-path or
//                                    symlink audit finding; a micro-task that needs revision.
//   ready_for_review                 passed on standing (a maintainer, VOUCHED.td, an endorsement, a clean-PR record, a
//                                    returning contributor, a known maintenance bot, a refundable bond).
//   batch_triage_bursts_and_vendors  clean, not yet vouched, and flagged by a queue detector.
//   newcomers_awaiting_vouch         clean and not yet vouched.
//
// Pages: the page and its JSON (createTriageResponse) read nothing from GitHub; the page's one script (/triage.js)
// calls POST /pilot/v1/gate/triage-repo. The page has no inline script, no inline style and no event-handler attribute
// (TRIAGE_CSP is the gate's CSP: script-src 'self'). The script is triageClient's own source text, plain ASCII, and
// builds every node with createElement and textContent. The page, the script, the JSON and the Markdown report keep to
// the gate's word list (test FORBIDDEN_RE): maintainers read review evidence only. The report holds no raw HTML: every
// title, login and rule name is an inline code span (no mention, link or reference can fire from it) and every link is
// built from the validated repository and a PR number.
//
// Wiring (left to the release integrator; this module serves nothing by itself):
//   lib/http.mjs, beside /check: GET /triage.js and /gitbills/triage.js answer renderTriageClientScript() with
//   TRIAGE_SCRIPT_HEADERS; GET /triage and /gitbills/triage answer createTriageResponse(url.searchParams, {origin,
//   isGitBillsHost, client: CLIENT}) (or a pilotRoutes.triagePage that spends the read budget first) with r.status,
//   r.body and r.headers.
//   lib/pilot/http.mjs: POST /gate/triage-repo spends the read budget and a per-address budget of its own
//   (TRIAGE_PER_MINUTE: one triage reads up to TRIAGE_MAX_GITHUB_REQUESTS GitHub URLs), reads the body with
//   readJson(req, TRIAGE_REQUEST_MAX_BYTES), and answers triagePublicGithubRepo(pilot, body, {origin, fetchImpl,
//   githubToken, client: CLIENT, cache: <a Map of its own>}) with TRIAGE_RESULT_HEADERS. docs/PILOT-API.md names the
//   route. Every refusal here is a PilotError whose code PILOT-API.md already names.
import {PilotError, safeTechnicalText} from './core.mjs';
import {productNav, gitBillsNav} from './product-nav.mjs';
import {GATE_CSP, valunActionPin} from './gitbills-gate.mjs';
import {GATE_EVAL_PROTOCOL, VOUCHED_TD_PATHS, evaluateUnifiedPrGate, fetchDefaultBranchVouchedTd} from './gate-eval.mjs';
import {defaultPublicGitHubFetch, publicFetchMayAuthenticate} from './github-public-fetch.mjs';
import {DEEP_STATIC_RULE_IDS, runDeepStaticSignals} from './tab-clearing.mjs';
import {AUDIT_PROTOCOL, auditPrDiff, assertPublicGithubRepo} from './gitbills-audit.mjs';
import {VOUCH_TD_PROTOCOL, parseVouchedTd, lookupVouchedTd} from './vouch-td.mjs';
import {SLOP_GATE_PROTOCOL, cleanGateOrigin} from './slop-gate.mjs';
import {keepCodeWhole} from '../code-words.mjs';

export const TRIAGE_PROTOCOL = 'gitbills-triage/1';
export const TRIAGE_PAGE_PATH = '/triage';
export const TRIAGE_SCRIPT_PATH = '/triage.js';
export const TRIAGE_REPO_PATH = '/pilot/v1/gate/triage-repo';
export const TRIAGE_REQUEST_MAX_BYTES = 4096;
export const TRIAGE_PER_MINUTE = 3;
export const TRIAGE_DEFAULT_LIMIT = 12;
export const TRIAGE_MAX_LIMIT = 20;
export const TRIAGE_MAX_DIFF_BYTES = 262_144;
export const TRIAGE_CLOSED_SAMPLE = 15;
export const TRIAGE_MERGED_BY_LOOKUPS = 6;
export const CODEOWNERS_PATHS = Object.freeze(['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS']);
// The open list, the diffs, the closed list, the merged_by lookups, CODEOWNERS, VOUCHED.td and the root listing.
export const TRIAGE_MAX_GITHUB_REQUESTS = 1 + TRIAGE_MAX_LIMIT + 1 + TRIAGE_MERGED_BY_LOOKUPS + CODEOWNERS_PATHS.length
  + VOUCHED_TD_PATHS.length + 1;
export const MICRO_PR_MIN_PRS = 3;
export const MICRO_PR_WINDOW_MS = 24 * 3600_000;
export const MICRO_PR_MAX_LINES_ADDED = 12;
export const VENDOR_PATH_RE = /(?:^|\/)(?:providers?|integrations?|vendors?|partners?|plugins?|community|llms|models|tools|adapters?)\//i;
export const VENDOR_TITLE_RE = /\b(?:add|support|integrate)\b[^\n]{0,60}\b(?:provider|integration|gateway|llm|model|sdk|adapter)\b/i;
// One-click live queues on the page (each the subject of public AI-contribution policy or queue pain).
export const TRIAGE_PRESETS = Object.freeze(['crewAIInc/crewAI', 'fastapi/fastapi', 'ghostty-org/ghostty', 'cline/cline', 'continuedev/continue']);

const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};

export const TRIAGE_BUCKETS = deepFreeze([
  {id: 'attention_required', label: 'Attention required', short: 'need attention', next_step: 'Read these first.',
    hint: 'Read these first: AI slop, an author blocked by the repository\'s VOUCHED.td policy, a high-risk security signal or a leaked secret.'},
  {id: 'ready_for_review', label: 'Ready for review', short: 'ready for review', next_step: 'Review as usual.',
    hint: 'Standing verified (a maintainer, a vouched or returning contributor, or a known bot) and no high-risk signal: review as usual.'},
  {id: 'batch_triage_bursts_and_vendors', label: 'Batch triage: bursts and vendor listings', short: 'to triage as a batch', next_step: 'Triage them together.',
    hint: 'Clean pull requests from new authors that came as a burst or add a provider or integration listing: triage them together.'},
  {id: 'newcomers_awaiting_vouch', label: 'Newcomers awaiting a vouch', short: 'awaiting a vouch', next_step: 'Vouch for the authors you trust.',
    hint: 'Clean pull requests from first-time contributors: vouch for the authors you trust to fast-track them.'},
]);
export const TRIAGE_BUCKET_IDS = Object.freeze(TRIAGE_BUCKETS.map(b => b.id));
export const TRIAGE_QUEUE_FLAGS = deepFreeze([
  {id: 'micro_pr_burst', label: 'Micro-PR burst',
    rule: 'One author who is not a maintainer or a bot has 3 or more open pull requests created within 24 hours, or 3 or more tiny ones (12 added lines or fewer each).'},
  {id: 'vendor_integration_listing', label: 'Vendor or integration listing',
    rule: 'A first-time author adds a provider, integration, vendor, plugin, model or tool listing, by its new files or its title.'},
]);
export const TRIAGE_DECISION_LABELS = deepFreeze({
  pass_maintainer: 'Maintainer',
  pass_vouched_td: 'Vouched in VOUCHED.td',
  pass_endorsed_pr: 'Vouched by a reviewer',
  pass_maintainer_vouch: 'Vouched by a maintainer',
  pass_clean_pr_passport: 'Clean PR record',
  pass_returning_contributor: 'Returning contributor',
  pass_allowlisted_bot: 'Known maintenance bot',
  pass_refundable_bond: 'Refundable review bond',
  pass_microtask_clean: 'Clean micro-task',
  needs_endorsement_or_bond: 'Awaiting a vouch',
  reject_slop: 'AI slop',
  reject_denounced_author: 'Blocked by the repository\'s VOUCHED.td policy',
  revision_required_microtask: 'Needs revision',
});
const REASON_LABELS = deepFreeze({
  slop_detected: 'AI slop (Layer 1)',
  denounced_author: 'blocked by the repository\'s VOUCHED.td policy',
  security_signal: 'high-risk security signal',
  secret_findings: 'leaked secret pattern',
  trojan_source_bidi: 'hidden bidi characters (Trojan Source)',
  unsafe_path: 'unsafe file path',
  symlink_mode: 'symlink added',
  revision_required: 'micro-task needs revision',
  micro_pr_burst: 'micro-PR burst',
  vendor_integration_listing: 'vendor or integration listing',
});
const SOURCE_LABELS = deepFreeze({merged_by: 'merges PRs here', codeowners: 'in CODEOWNERS', github_association: 'GitHub role'});
const ROLE_LABELS = deepFreeze({maintainer: 'maintainer', returning_contributor: 'returning contributor', newcomer: 'newcomer', bot: 'bot', other: 'other'});

export const TRIAGE_CSP = GATE_CSP;
export const TRIAGE_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': TRIAGE_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
});
// The page's descriptor (?format=json): public facts, any origin may read them.
export const TRIAGE_JSON_HEADERS = Object.freeze({
  ...TRIAGE_HEADERS,
  'Content-Type': 'application/json; charset=utf-8',
  'Access-Control-Allow-Origin': '*',
});
export const TRIAGE_SCRIPT_HEADERS = Object.freeze({
  'Content-Type': 'text/javascript; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
});
// A triage result (POST /pilot/v1/gate/triage-repo) and any JSON refusal: never kept on the way, any origin may call.
export const TRIAGE_RESULT_HEADERS = Object.freeze({
  'Content-Type': 'application/json; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
  'Access-Control-Allow-Origin': '*',
});

const GITHUB_API = 'https://api.github.com';
const JSON_ACCEPT = 'application/vnd.github+json';
const DIFF_ACCEPT = 'application/vnd.github.diff';
const RAW_ACCEPT = 'application/vnd.github.raw+json';
const LIST_MAX_BYTES = 4 * 1024 * 1024;
const PR_META_MAX_BYTES = 1024 * 1024;
const ROOT_LISTING_MAX_BYTES = 1024 * 1024;
const CODEOWNERS_MAX_BYTES = 131_072;
const CODEOWNERS_MAX_LOGINS = 1000;
const MAX_AI_ROOTS = 32;
const MAX_ADDED_PATHS = 300;
const MAX_SIGNALS_SHOWN = 12;
const MAX_PATHS_SHOWN = 12;
const MAX_LOGINS_SHOWN = 100;
const DIFF_CONCURRENCY = 6;
const DEFAULT_VERSION = '0.9.32';
const CLIENT_RE = /^valun==((?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,3}))$/;
const OWNER_SEG_RE = /^[A-Za-z0-9_.-]{1,39}$/;
const REPO_SEG_RE = /^[A-Za-z0-9_.-]{1,100}$/;
const LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;
const BOT_LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\[bot\]$/;
const ROOT_NAME_RE = /^[A-Za-z0-9._-]{1,100}$/;
const MAINTAINER_ASSOC = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const NEWCOMER_ASSOC = new Set(['NONE', 'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER']);
const STANDING_PASSES = new Set(['pass_maintainer', 'pass_vouched_td', 'pass_endorsed_pr', 'pass_maintainer_vouch', 'pass_clean_pr_passport',
  'pass_returning_contributor', 'pass_allowlisted_bot', 'pass_refundable_bond', 'pass_microtask_clean']);
// The audit findings /check also blocks on security grounds (gitbills-check.mjs SECURITY_AUDIT_RULES).
const SECURITY_AUDIT_RULES = Object.freeze(['trojan_source_bidi', 'unsafe_path', 'symlink_mode']);
// Layer 1's boundary-aware key patterns (slop-gate.mjs SECRET_LINE_RE), one per audit secret rule name.
const SECRET_CONFIRM_RES = Object.freeze({
  aws_access_key: /(?:^|[^A-Za-z0-9_])AKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}(?![0-9A-Z])/g,
  github_token: /(?:^|[^A-Za-z0-9_])gh[pousr]_[A-Za-z0-9_]{20,}/g,
  github_pat: /(?:^|[^A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,}/g,
  anthropic_api_key: /(?:^|[^A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}/g,
  openai_api_key: /(?:^|[^A-Za-z0-9_-])sk-(?:proj-)?[A-Za-z0-9_-]{20,}/g,
  stripe_live_key: /(?:^|[^A-Za-z0-9_])[rs]k_live_[A-Za-z0-9_]{16,}/g,
  private_key: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
});
// W74-T6/T6b, as Layer 1 reads them: in a test or fixture file, a key-shaped string with an explicit fake marker, or one
// whose body is only lowercase words (crewAI #9746's fixture: "sk-" then "openai-must-not-be-used"), is a fixture.
const FAKE_SECRET_HINT_RE = /test|fake|dummy|example|sample|placeholder|mock|xxxx|0000|not-?real|invalid|redacted|change-?me|your[-_]/i;
const SECRET_PREFIX_RE = /^(?:sk-ant-|sk-proj-|sk-|gh[pousr]_|github_pat_|[rs]k_live_|vp[aoe]_|AKIA)/i;
const TEST_SEGMENTS = new Set(['test', 'tests', '__tests__', 'spec', 'specs']);
// Characters that hide or reorder text (controls, format and bidi characters, separators, default-ignorables, tags).
const HIDDEN_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/gu;
const ANSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;

const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const ownDataKeys = o => Reflect.ownKeys(o).every(k => typeof k === 'string' && Object.hasOwn(Object.getOwnPropertyDescriptor(o, k), 'value'));
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
// JSON for a script or a response body, in plain ASCII: <, >, & and every character past U+007E as \u escapes.
const safeJson = v => JSON.stringify(v).replace(/[<>&]|[^\x00-\x7e]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const clientVersion = client => (typeof client === 'string' && CLIENT_RE.exec(client)?.[1]) || DEFAULT_VERSION;
const initCommand = version => `npx --yes @fitzdoud/valun@${version} gate init --write`;
const WORKFLOW_PATH = '.github/workflows/valun-gate.yml';
const GITBILLS_WORKFLOW_PATH = '.github/workflows/gitbills.yml';
const STANDALONE_RELEASE = 'v0.4.1';
const STANDALONE_RELEASE_COMMIT = 'cefced26a3d629fd5de0b447acfe609e9bc14014';
const STANDALONE_APP_INSTALL_URL = 'https://github.com/apps/gitbills-pr-gate/installations/new';
const STANDALONE_GH_EXTENSION_INSTALL_COMMAND = 'gh extension install fitzss/gh-bills';
const isGitBillsOrigin = origin => {
  try {
    const h = new URL(origin).hostname.toLowerCase();
    return h === 'gitbills.com' || h.endsWith('.gitbills.com');
  } catch {
    return false;
  }
};
const gitBillsSetup = () => {
  const ver = STANDALONE_RELEASE.replace(/^v/, '');
  return {
    init_command: STANDALONE_GH_EXTENSION_INSTALL_COMMAND,
    cli_command: `uvx --from gitbills==${ver} gitbills triage`,
    app_install_url: STANDALONE_APP_INSTALL_URL,
    workflow_path: GITBILLS_WORKFLOW_PATH,
    action_ref: `fitzss/gitbills@${STANDALONE_RELEASE_COMMIT}`,
  };
};
// W76: the GitBills GitHub App's install link (gitbills-app-install.mjs githubAppStatus), taken only in its exact shape
// and only when its slug holds none of the gate's words, so the page and its JSON keep to them whatever the caller gave.
const APP_INSTALL_URL_RE = /^https:\/\/github\.com\/apps\/([a-z0-9][a-z0-9-]{0,99})\/installations\/new$/;
const APP_SLUG_WORDS_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
function appInstallUrl(app) {
  if (!plain(app)) return null;
  const d = Object.getOwnPropertyDescriptor(app, 'install_url');
  const url = d && Object.hasOwn(d, 'value') ? d.value : null;
  const m = typeof url === 'string' ? APP_INSTALL_URL_RE.exec(url) : null;
  return m && !APP_SLUG_WORDS_RE.test(m[1]) ? url : null;
}

// A pull request title as a result shows it: escape sequences, controls and every character that hides or reorders
// text become spaces; at most 200 characters.
function cleanTitle(raw) {
  const s = String(raw ?? '').replace(ANSI_RE, ' ').replace(HIDDEN_RE, ' ').replace(/\s+/g, ' ').trim();
  return [...s].slice(0, 200).join('');
}
// A GitHub login as GitHub writes it (an App's with its [bot] suffix), else only its [A-Za-z0-9_-] characters.
const displayLogin = raw => {
  const s = typeof raw === 'string' ? raw : '';
  return LOGIN_RE.test(s) || BOT_LOGIN_RE.test(s) ? s : s.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 39);
};
// A path as a result shows it: a hidden character becomes a visible [U+XXXX] mark, a secret shape is redacted, capped.
const displayPath = p => (typeof p === 'string'
  ? safeTechnicalText(p.replace(HIDDEN_RE, c => `[U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}]`), 300)
  : null);
const isoOrNull = v => (typeof v === 'string' && v.length <= 40 && Number.isFinite(Date.parse(v)) ? v : null);
const byLower = (a, b) => (a.toLowerCase() < b.toLowerCase() ? -1 : a.toLowerCase() > b.toLowerCase() ? 1 : 0);

// A default-branch name as git allows it, conservatively (gate-eval.mjs reads it the same way).
function isSafeDefaultBranch(ref) {
  return typeof ref === 'string' && ref.length >= 1 && ref.length <= 100 && /^[A-Za-z0-9._/-]+$/.test(ref)
    && !/^[./-]|[./]$|\.\.|\/\/|\/\.|\.lock$/.test(ref);
}
const validOwnerRepo = (owner, name) => typeof owner === 'string' && OWNER_SEG_RE.test(owner) && owner !== '.' && owner !== '..'
  && !owner.startsWith('-') && typeof name === 'string' && REPO_SEG_RE.test(name) && name !== '.' && name !== '..' && !name.startsWith('-');

// owner/repo, or https://github.com/owner/repo with at most one trailing slash: {owner, name, repo (lowercase),
// display (as written)}, or null.
export function parseTriageRepo(value) {
  if (typeof value !== 'string' || value.length > 200) return null;
  let s = value.trim();
  if (/^https:\/\/github\.com\//i.test(s)) s = s.slice('https://github.com/'.length);
  if (s.endsWith('/')) s = s.slice(0, -1);
  const parts = s.split('/');
  if (parts.length !== 2 || !validOwnerRepo(parts[0], parts[1])) return null;
  return {owner: parts[0], name: parts[1], repo: `${parts[0]}/${parts[1]}`.toLowerCase(), display: `${parts[0]}/${parts[1]}`};
}

function parseLimit(v) {
  if (v === undefined || v === null) return TRIAGE_DEFAULT_LIMIT;
  const n = typeof v === 'number' ? v : (typeof v === 'string' && /^[1-9][0-9]?$/.test(v.trim()) ? Number(v.trim()) : NaN);
  if (!Number.isSafeInteger(n) || n < 1 || n > TRIAGE_MAX_LIMIT) {
    throw new PilotError('invalid_query', `limit must be a whole number from 1 to ${TRIAGE_MAX_LIMIT}.`, 400);
  }
  return n;
}

const REQUEST_FIELDS = new Set(['repo', 'limit']);
// The request: a plain JSON object holding repo and, optionally, limit; nothing else.
function readTriageRequest(body) {
  if (!plain(body)) throw new PilotError('invalid_gate_request', 'Send a JSON object: {"repo": "owner/repo", "limit": 12}.', 400);
  if (!ownDataKeys(body) || Object.keys(body).some(k => !REQUEST_FIELDS.has(k))) {
    throw new PilotError('invalid_field', 'Use only the fields repo (owner/repo) and limit (1 to 20).', 400);
  }
  const parsed = parseTriageRepo(body.repo);
  if (!parsed) throw new PilotError('invalid_repo', 'Provide repo as owner/repo (or https://github.com/owner/repo).', 400);
  return {...parsed, limit: parseLimit(body.limit)};
}

// The longest valid UTF-8 prefix of a buffer cut at a byte cap (an incomplete last character is dropped).
function utf8Prefix(buf) {
  let end = buf.length;
  let i = end - 1;
  let cont = 0;
  while (i >= 0 && cont < 3 && (buf[i] & 0xc0) === 0x80) { i--; cont++; }
  if (i >= 0) {
    const lead = buf[i];
    const need = lead < 0x80 ? 1 : (lead & 0xe0) === 0xc0 ? 2 : (lead & 0xf0) === 0xe0 ? 3 : (lead & 0xf8) === 0xf0 ? 4 : 1;
    if (i + need > end) end = i;
  }
  return buf.subarray(0, end).toString('utf8');
}

// A response's text, read to at most maxBytes: {text, bytes, truncated}. A longer body is cut at the cap (whole
// characters only) and its stream cancelled, never read whole. Throws when the response has no readable body.
async function readBounded(res, maxBytes) {
  const body = res?.body;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    const chunks = [];
    let total = 0;
    let truncated = false;
    try {
      for (;;) {
        const {done, value} = await reader.read();
        if (done) break;
        const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
        if (total + chunk.length > maxBytes) {
          if (maxBytes > total) chunks.push(chunk.subarray(0, maxBytes - total));
          total = maxBytes;
          truncated = true;
          await reader.cancel().catch(() => {});
          break;
        }
        chunks.push(chunk);
        total += chunk.length;
      }
    } finally {
      try { reader.releaseLock(); } catch { /* already released */ }
    }
    const buf = Buffer.concat(chunks, total);
    return {text: truncated ? utf8Prefix(buf) : buf.toString('utf8'), bytes: total, truncated};
  }
  if (typeof res?.text !== 'function') throw new Error('unreadable response');
  const buf = Buffer.from(await res.text(), 'utf8');
  if (buf.length <= maxBytes) return {text: buf.toString('utf8'), bytes: buf.length, truncated: false};
  return {text: utf8Prefix(buf.subarray(0, maxBytes)), bytes: maxBytes, truncated: true};
}

// JSON of at most maxBytes, or undefined (too large, unreadable or not JSON).
async function readJsonBody(res, maxBytes) {
  try {
    const read = await readBounded(res, maxBytes);
    return read.truncated ? undefined : JSON.parse(read.text);
  } catch {
    return undefined;
  }
}

// A response whose body is not wanted: release it rather than leave the connection to the garbage collector.
async function discard(res) {
  try { await res?.body?.cancel?.(); } catch { /* nothing to release */ }
}

const isPublicRepo = (meta, explicit) => {
  try {
    assertPublicGithubRepo(meta, {requireExplicitPublic: explicit});
    return true;
  } catch {
    return false;
  }
};

function githubHeaders(accept, githubToken, client) {
  const token = typeof githubToken === 'string' ? githubToken.trim() : '';
  return {
    'User-Agent': `gitbills-triage/${clientVersion(client)}`,
    'X-GitHub-Api-Version': '2022-11-28',
    Accept: accept,
    ...(token ? {Authorization: `Bearer ${token}`} : {}),
  };
}

// One GET of a pinned GitHub API URL: the response, or null when the request failed or the answer is not a response.
async function githubGet(fetchImpl, url, accept, {githubToken, client, timeoutMs}) {
  try {
    const res = await fetchImpl(url, {method: 'GET', headers: githubHeaders(accept, githubToken, client), redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs)});
    return res && typeof res === 'object' && Number.isInteger(res.status) ? res : null;
  } catch {
    return null;
  }
}

// CODEOWNERS text: the individual @handles it names (lowercase-keyed, as written), the @org/team slugs and emails it
// names (counted, skipped). Comment and blank lines are skipped; an owner list ends at a token starting with #. With
// truncated, the last line (which the byte cap cut) is dropped: CODEOWNERS only adds owners, so part of it is a subset.
export function parseCodeowners(text, {truncated = false} = {}) {
  const lines = String(text ?? '').split(/\r\n|\n|\r/);
  if (truncated) lines.pop();
  const logins = new Map();
  let teams = 0;
  let emails = 0;
  for (const raw of lines.slice(0, 20_000)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const tokens = line.split(/[ \t]+/);
    for (let i = 1; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.startsWith('#')) break;
      if (tok.startsWith('@') && LOGIN_RE.test(tok.slice(1))) {
        if (logins.size < CODEOWNERS_MAX_LOGINS && !logins.has(tok.slice(1).toLowerCase())) logins.set(tok.slice(1).toLowerCase(), tok.slice(1));
      } else if (/^@[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/.test(tok)) teams++;
      else if (tok.includes('@')) emails++;
    }
  }
  return {logins: [...logins.values()].sort(byLower), team_count: teams, email_count: emails};
}

// The repository's CODEOWNERS from its default branch, through the contents API only (never a pull request's head):
// .github/CODEOWNERS, then CODEOWNERS, then docs/CODEOWNERS, each tried only when the one before answers 404.
// {path, logins, team_count, email_count}, or null for anything else. It never throws.
export async function fetchDefaultBranchCodeowners(owner, repoName, defaultBranch, {
  fetchImpl = defaultPublicGitHubFetch,
  githubToken,
  timeoutMs = 8000,
  client,
} = {}) {
  if (!validOwnerRepo(owner, repoName) || !isSafeDefaultBranch(defaultBranch) || typeof fetchImpl !== 'function') return null;
  for (const file of CODEOWNERS_PATHS) {
    const url = `${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/contents/${file}?ref=${encodeURIComponent(defaultBranch)}`;
    const res = await githubGet(fetchImpl, url, RAW_ACCEPT, {githubToken, client, timeoutMs});
    if (!res) return null;
    if (res.status === 404) {
      await discard(res);
      continue;
    }
    if (res.status !== 200) {
      await discard(res);
      return null;
    }
    try {
      const read = await readBounded(res, CODEOWNERS_MAX_BYTES);
      return {path: file, ...parseCodeowners(read.text, {truncated: read.truncated})};
    } catch {
      return null;
    }
  }
  return null;
}

// The AI-config roots the repository's default branch already tracks at its root (W74-T1): directories .claude,
// .cursor*, .windsurf* and .aider* as `name/`, and such files and CLAUDE.md by name. An array (maybe empty), or null
// when the listing cannot be read. It never throws.
export async function fetchDefaultBranchAiConfigRoots(owner, repoName, defaultBranch, {
  fetchImpl = defaultPublicGitHubFetch,
  githubToken,
  timeoutMs = 8000,
  client,
} = {}) {
  if (!validOwnerRepo(owner, repoName) || !isSafeDefaultBranch(defaultBranch) || typeof fetchImpl !== 'function') return null;
  const url = `${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/contents?ref=${encodeURIComponent(defaultBranch)}`;
  const res = await githubGet(fetchImpl, url, JSON_ACCEPT, {githubToken, client, timeoutMs});
  if (!res) return null;
  if (res.status !== 200) {
    await discard(res);
    return null;
  }
  const entries = await readJsonBody(res, ROOT_LISTING_MAX_BYTES);
  if (!Array.isArray(entries)) return null;
  const roots = new Set();
  for (const e of entries.slice(0, 1000)) {
    if (!plain(e) || typeof e.name !== 'string' || !ROOT_NAME_RE.test(e.name)) continue;
    const low = e.name.toLowerCase();
    const aiName = low === '.claude' || low.startsWith('.cursor') || low.startsWith('.windsurf') || low.startsWith('.aider');
    if (e.type === 'dir' && aiName) roots.add(`${e.name}/`);
    else if ((e.type === 'file' || e.type === 'symlink') && (aiName || low === 'claude.md')) roots.add(e.name);
  }
  return [...roots].sort().slice(0, MAX_AI_ROOTS);
}

// Who merged the repository's most recently closed pull requests (L2-1). GitHub's list holds no merged_by, so the
// merged ones without it are read one by one, at most TRIAGE_MERGED_BY_LOOKUPS. Bots are never counted. It never throws.
async function discoverMergers(get, explicitPublic) {
  const out = {logins: [], closed_prs_sampled: 0, merged_prs_sampled: 0, lookups: 0};
  const res = await get(`/pulls?state=closed&sort=updated&direction=desc&per_page=${TRIAGE_CLOSED_SAMPLE}`, JSON_ACCEPT);
  if (!res) return out;
  if (res.status !== 200) {
    await discard(res);
    return out;
  }
  const items = await readJsonBody(res, LIST_MAX_BYTES);
  if (!Array.isArray(items)) return out;
  const closed = items.slice(0, TRIAGE_CLOSED_SAMPLE).filter(p => plain(p) && Number.isSafeInteger(p.number) && p.number >= 1);
  if (!closed.every(p => isPublicRepo(p, explicitPublic))) return out;
  const merged = closed.filter(p => typeof p.merged_at === 'string' && p.merged_at !== '');
  out.closed_prs_sampled = closed.length;
  out.merged_prs_sampled = merged.length;
  const logins = new Map();
  const take = user => {
    if (!plain(user) || typeof user.login !== 'string' || !LOGIN_RE.test(user.login) || user.type === 'Bot') return;
    if (!logins.has(user.login.toLowerCase())) logins.set(user.login.toLowerCase(), user.login);
  };
  const pending = [];
  for (const p of merged) {
    if (plain(p.merged_by)) take(p.merged_by);
    else pending.push(p.number);
  }
  const lookups = pending.slice(0, TRIAGE_MERGED_BY_LOOKUPS);
  out.lookups = lookups.length;
  const details = await Promise.all(lookups.map(async number => {
    const r = await get(`/pulls/${number}`, JSON_ACCEPT);
    if (!r) return null;
    if (r.status !== 200) {
      await discard(r);
      return null;
    }
    const meta = await readJsonBody(r, PR_META_MAX_BYTES);
    return plain(meta) && meta.number === number && isPublicRepo(meta, explicitPublic) ? meta : null;
  }));
  for (const meta of details) if (meta) take(meta.merged_by);
  out.logins = [...logins.values()].sort(byLower);
  return out;
}

// One pull request's diff: {kind: 'ok', text, bytes, truncated}, or kind too_large (406), limited (403, 429) or
// failed (anything else). W77: gitbills-url-swap.mjs reads a receipt's diff with it too (readTriagePrDiff), so both
// cut a long diff at the same byte, keep whole characters only and mark it the same way.
export const readTriagePrDiff = (get, number) => readPrDiff(get, number);
async function readPrDiff(get, number) {
  const res = await get(`/pulls/${number}`, DIFF_ACCEPT);
  if (!res) return {kind: 'failed'};
  if (res.status === 403 || res.status === 429) {
    await discard(res);
    return {kind: 'limited'};
  }
  if (res.status === 406) {
    await discard(res);
    return {kind: 'too_large'};
  }
  if (res.status !== 200) {
    await discard(res);
    return {kind: 'failed'};
  }
  try {
    return {kind: 'ok', ...(await readBounded(res, TRIAGE_MAX_DIFF_BYTES))};
  } catch {
    return {kind: 'failed'};
  }
}

// fn over items with at most `width` calls in flight; results in the items' order. fn must not throw.
async function mapPool(items, width, fn) {
  const results = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({length: Math.min(width, items.length)}, worker));
  return results;
}

const isFixturePath = p => {
  const low = String(p ?? '').toLowerCase();
  const parts = low.split('/');
  return parts.some(seg => TEST_SEGMENTS.has(seg)) || /(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)/.test(parts.at(-1)) || low.includes('fixture');
};
const looksLikeFixtureSecret = tok => {
  const core = String(tok).replace(/^[^A-Za-z0-9]+/, '').replace(SECRET_PREFIX_RE, '');
  // Two or more lowercase words joined by - or _, as Layer 1 reads them.
  const words = core.split(/[-_]/);
  return FAKE_SECRET_HINT_RE.test(core) || (words.length >= 2 && words.every(w => /^[a-z]+$/.test(w)));
};
const headerPath = raw => {
  let s = raw.split('\t', 1)[0];
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) s = s.slice(1, -1);
  if (s === '/dev/null') return null;
  return s.replace(/^[ab]\//, '') || null;
};

// One pass over a diff, the walk runDeepStaticSignals takes: the paths the pull request adds (new files and rename
// targets, for M1), and which of the audit's secret rules an added line confirms (see the header).
function diffExtras(diff, auditSecretRules) {
  const added = [];
  const confirmed = new Set();
  const wanted = auditSecretRules.filter(r => Object.hasOwn(SECRET_CONFIRM_RES, r));
  const rows = diff.split('\n');
  let path = null;
  let inHunk = false;
  let oldRem = 0;
  let newRem = 0;
  const addPath = p => { if (p && added.length < MAX_ADDED_PATHS) added.push(p); };
  for (let i = 0; i < rows.length; i++) {
    const line = rows[i].endsWith('\r') ? rows[i].slice(0, -1) : rows[i];
    if (line.startsWith('diff --git ')) {
      const rest = line.slice(11);
      const quoted = rest.lastIndexOf(' "b/');
      const bare = rest.lastIndexOf(' b/');
      path = quoted >= 0 ? rest.slice(quoted + 4).replace(/"$/, '') : (bare >= 0 ? rest.slice(bare + 3) : null);
      inHunk = false;
      oldRem = 0;
      newRem = 0;
      continue;
    }
    if (!inHunk || (oldRem <= 0 && newRem <= 0)) {
      if (line.startsWith('+++ ')) { path = headerPath(line.slice(4)) ?? path; inHunk = false; continue; }
      if (line.startsWith('--- ')) { inHunk = false; continue; }
      if (line.startsWith('new file mode')) { addPath(path); continue; }
      if (line.startsWith('rename to ')) { addPath(line.slice(10)); continue; }
    }
    if (line.startsWith('@@ ')) {
      const m = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      inHunk = m !== null;
      if (m) {
        oldRem = m[2] === undefined ? 1 : Number(m[2]);
        newRem = m[4] === undefined ? 1 : Number(m[4]);
      }
      continue;
    }
    // An added line, in a hunk or (as the audit also counts it) outside one; header lines were taken above. The
    // whole line is read, as the audit reads it.
    if (line.startsWith('+')) {
      if (inHunk) newRem--;
      if (wanted.length && confirmed.size < wanted.length) {
        const text = line.slice(1);
        const fixture = isFixturePath(path);
        for (const rule of wanted) {
          if (confirmed.has(rule)) continue;
          for (const m of text.matchAll(SECRET_CONFIRM_RES[rule])) {
            if (!fixture || !looksLikeFixtureSecret(m[0])) {
              confirmed.add(rule);
              break;
            }
          }
        }
      }
      continue;
    }
    if (!inHunk) continue;
    if (line.startsWith('-')) oldRem--;
    else if (line.startsWith(' ') || (line === '' && i < rows.length - 1 && (oldRem > 0 || newRem > 0))) {
      oldRem--;
      newRem--;
    } else if (line !== '\\ No newline at end of file') inHunk = false;
  }
  // An audit rule this module has no pattern for is kept: a secret is never dropped for want of a second opinion.
  for (const r of auditSecretRules) if (!Object.hasOwn(SECRET_CONFIRM_RES, r)) confirmed.add(r);
  return {added_paths: added, secret_findings: [...confirmed].sort()};
}

// M1 and M2 over the scanned open pull requests (see the header). Sets queue_flags and burst_count on each row and
// returns {micro_pr_bursts: [{author, count, pr_numbers, within_24h, tiny_prs}], vendor_listings: [pr numbers]}.
// Each row needs pr_number, author, author_role, author_association, created_at, lines_added, title, pass and
// added_paths.
export function detectQueueFlags(rows) {
  const bursts = [];
  const vendors = [];
  for (const row of rows) {
    row.queue_flags = [];
    row.burst_count = null;
  }
  const groups = new Map();
  for (const row of rows) {
    if (row.author_role === 'maintainer' || row.author_role === 'bot' || !row.author) continue;
    const key = String(row.author).toLowerCase();
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  for (const group of groups.values()) {
    if (group.length < MICRO_PR_MIN_PRS) continue;
    const times = group.map(r => Date.parse(r.created_at)).filter(Number.isFinite).sort((a, b) => a - b);
    let within = false;
    for (let i = 0; i + MICRO_PR_MIN_PRS - 1 < times.length; i++) {
      if (times[i + MICRO_PR_MIN_PRS - 1] - times[i] <= MICRO_PR_WINDOW_MS) {
        within = true;
        break;
      }
    }
    const tiny = group.filter(r => Number.isSafeInteger(r.lines_added) && r.lines_added <= MICRO_PR_MAX_LINES_ADDED).length;
    if (!within && tiny < MICRO_PR_MIN_PRS) continue;
    for (const row of group) {
      row.queue_flags.push('micro_pr_burst');
      row.burst_count = group.length;
    }
    bursts.push({author: group[0].author, count: group.length, pr_numbers: group.map(r => r.pr_number), within_24h: within, tiny_prs: tiny});
  }
  for (const row of rows) {
    if (row.author_role !== 'newcomer' || row.pass === true || !NEWCOMER_ASSOC.has(row.author_association)) continue;
    const paths = Array.isArray(row.added_paths) ? row.added_paths : [];
    if (paths.some(p => VENDOR_PATH_RE.test(p)) || VENDOR_TITLE_RE.test(String(row.title ?? ''))) {
      row.queue_flags.push('vendor_integration_listing');
      vendors.push(row.pr_number);
    }
  }
  return {micro_pr_bursts: bursts, vendor_listings: vendors};
}

// The bucket of one scanned pull request (see the header): {bucket, reasons}.
export function assignTriageBucket(row) {
  const reasons = [];
  if (row.slop_detected) reasons.push('slop_detected');
  if (row.decision === 'reject_denounced_author') reasons.push('denounced_author');
  const sec = row.security ?? {};
  if ((sec.risk_score ?? 0) >= 25 || sec.max_severity === 'critical' || sec.max_severity === 'high') reasons.push('security_signal');
  if (Array.isArray(row.secret_findings) && row.secret_findings.length) reasons.push('secret_findings');
  for (const f of Array.isArray(row.audit_findings) ? row.audit_findings : []) if (SECURITY_AUDIT_RULES.includes(f)) reasons.push(f);
  if (row.decision === 'revision_required_microtask') reasons.push('revision_required');
  if (reasons.length) return {bucket: 'attention_required', reasons};
  if (row.truncated_diff) return {bucket: 'batch_triage_bursts_and_vendors', reasons: ['truncated_diff']};
  if (row.pass === true && STANDING_PASSES.has(row.decision)) return {bucket: 'ready_for_review', reasons: [row.decision]};
  const flags = Array.isArray(row.queue_flags) ? row.queue_flags : [];
  if (flags.length) return {bucket: 'batch_triage_bursts_and_vendors', reasons: [...flags]};
  return {bucket: 'newcomers_awaiting_vouch', reasons: [row.decision]};
}

function authorRole({isBot, source, assoc}) {
  if (isBot) return 'bot';
  if (source || MAINTAINER_ASSOC.has(assoc)) return 'maintainer';
  if (assoc === 'CONTRIBUTOR') return 'returning_contributor';
  if (NEWCOMER_ASSOC.has(assoc)) return 'newcomer';
  return 'other';
}

// One open pull request through the three engines: its row, or null when the gate refuses its input.
// W77: a PR receipt (gitbills-url-swap.mjs) evaluates its one pull request as this row (evaluateTriageRow), with a ctx
// of {repo (lowercase), display, origin, now, vouchList, vouchedText, aiRoots, mergers, codeowners}, so the receipt
// and the triage of the same pull request agree.
export const evaluateTriageRow = (pilot, ctx, pr, read) => evaluateRow(pilot, ctx, pr, read);
function evaluateRow(pilot, ctx, pr, read) {
  const login = typeof pr.user?.login === 'string' ? pr.user.login : '';
  const isBot = pr.user?.type === 'Bot' || /\[bot\]$/i.test(login);
  const assoc = typeof pr.author_association === 'string' ? pr.author_association.trim().toUpperCase() : 'NONE';
  const key = login.toLowerCase();
  const denounced = Boolean(ctx.vouchList) && lookupVouchedTd(ctx.vouchList, login) === 'denounced';
  let source = null;
  if (!isBot && !denounced) {
    if (MAINTAINER_ASSOC.has(assoc)) source = 'github_association';
    else if (ctx.mergers.has(key)) source = 'merged_by';
    else if (ctx.codeowners.has(key)) source = 'codeowners';
  }
  const rawTitle = typeof pr.title === 'string' ? pr.title : '';
  const row = {
    pr_number: pr.number,
    pr_url: `https://github.com/${ctx.display}/pull/${pr.number}`,
    title: cleanTitle(rawTitle),
    author: displayLogin(login) || null,
    author_association: assoc,
    author_role: authorRole({isBot, source, assoc}),
    maintainer_source: source,
    is_bot: isBot,
    draft: pr.draft === true,
    created_at: isoOrNull(pr.created_at),
    updated_at: isoOrNull(pr.updated_at),
    bucket: null,
    bucket_reasons: [],
    queue_flags: [],
    burst_count: null,
  };
  const gateUrl = `${ctx.origin}/gate?pr=${encodeURIComponent(`${ctx.repo}#${pr.number}`)}`;
  if (!read.text.trim()) {
    // As the repo scan answers an empty diff: nothing to review is itself a reason to look.
    return {...row, decision: 'reject_slop', pass: false, slop_detected: true, slop_score: 80, slop_reasons: ['empty_or_unparseable_diff'],
      scope_reasons: [], vouch_td_status: null,
      security: {risk_grade: 'A', risk_score: 0, max_severity: null, signal_count: 0, rules_checked: DEEP_STATIC_RULE_IDS.length, signals: []},
      secret_findings: [], secret_rules_not_confirmed: [], audit_findings: [], sensitive_paths: [], added_paths: [],
      files_changed: 0, lines_added: 0, lines_removed: 0, diff_bytes: 0, truncated_diff: false, diff_sha256: null, gate_sha256: null,
      gate_url: gateUrl};
  }
  let ev;
  try {
    ev = evaluateUnifiedPrGate(pilot, {
      repo: ctx.repo,
      pr_number: pr.number,
      pr_author: login,
      // L2-1: a maintainer the repository itself names reaches the gate as a collaborator.
      author_association: source === 'merged_by' || source === 'codeowners' ? 'COLLABORATOR' : assoc,
      author_is_bot: isBot,
      pr_title: rawTitle,
      pr_body: typeof pr.body === 'string' ? pr.body : '',
      pr_created_at: typeof pr.created_at === 'string' ? pr.created_at : undefined,
      diff: read.text,
      ...(ctx.vouchedText ? {vouched_td: ctx.vouchedText} : {}),
      ...(ctx.aiRoots.length ? {known_ai_config_roots: ctx.aiRoots} : {}),
      fast_track_contributors: true,
      fast_track_known_bots: true,
    }, {origin: ctx.origin, now: ctx.now});
  } catch {
    return null;
  }
  const deep = runDeepStaticSignals(read.text);
  const audit = auditPrDiff(read.text);
  const extras = diffExtras(read.text, audit.secret_findings);
  const scope = [...ev.scope_reasons];
  if (read.truncated && !scope.includes('truncated_diff_manual_review')) scope.push('truncated_diff_manual_review');
  return {
    ...row,
    decision: ev.decision,
    pass: ev.pass,
    slop_detected: ev.slop_detected,
    slop_score: ev.slop_score,
    slop_reasons: [...ev.slop_reasons],
    scope_reasons: scope,
    vouch_td_status: ev.vouch_td_status ?? null,
    security: {
      risk_grade: deep.risk_grade,
      risk_score: deep.risk_score,
      max_severity: deep.signals[0]?.severity ?? null,
      signal_count: deep.signal_count,
      rules_checked: deep.rules_checked,
      signals: deep.signals.slice(0, MAX_SIGNALS_SHOWN).map(s => ({rule: s.rule, severity: s.severity, file: displayPath(s.file), remediation: s.remediation})),
    },
    secret_findings: extras.secret_findings,
    secret_rules_not_confirmed: audit.secret_findings.filter(r => !extras.secret_findings.includes(r)),
    audit_findings: [...new Set(audit.hunk_problems.map(h => h.rule).filter(r => SECURITY_AUDIT_RULES.includes(r)))].sort(),
    sensitive_paths: audit.sensitive_paths.slice(0, MAX_PATHS_SHOWN).map(displayPath),
    // Every path the PR adds, for M1; trimmed to the first few (as shown) once the queue detectors ran.
    added_paths: extras.added_paths,
    files_changed: ev.changed_paths.length,
    lines_added: ev.lines_added,
    lines_removed: ev.lines_removed,
    diff_bytes: read.bytes,
    truncated_diff: read.truncated,
    diff_sha256: ev.diff_sha256,
    gate_sha256: ev.gate_sha256,
    gate_url: gateUrl,
  };
}

// The four buckets' pull request numbers, in queue order.
function bucketsOf(rows) {
  const buckets = Object.fromEntries(TRIAGE_BUCKET_IDS.map(id => [id, []]));
  for (const row of rows) buckets[row.bucket].push(row.pr_number);
  return buckets;
}

// The Markdown report (GitHub-flavored, ASCII but for what GitHub wrote): a summary table, the repository signals,
// each bucket's pull requests, how to vouch, and the pull requests too large to scan. No raw HTML: titles, logins,
// paths and rule names are inline code spans, so nothing in them can render, mention, link or reference; every link
// is built from the validated repository and a PR number.
export function buildTriageMarkdownReport(result) {
  const code = v => {
    const s = String(v ?? '').replace(HIDDEN_RE, ' ').replace(/`/g, "'").replace(/\s+/g, ' ').trim();
    return s ? `\`${s}\`` : '`-`';
  };
  // What reaches the report outside a code span is a whole number, one of this module's labels, or a link built here
  // from the validated repository, the site's validated origin and a PR number: never a value as the result gave it.
  const arr = v => (Array.isArray(v) ? v : []);
  const int = v => (Number.isSafeInteger(v) && v >= 0 ? v : 0);
  const label = (map, key) => (typeof key === 'string' && Object.hasOwn(map, key) ? map[key] : null);
  const codes = (v, max = 10) => arr(v).slice(0, max).map(code).join(', ');
  const parsedRepo = parseTriageRepo(String(result?.repo_display ?? result?.repo ?? ''));
  const repo = parsedRepo?.display ?? 'owner/repo';
  const numbered = v => plain(v) && Number.isSafeInteger(v.pr_number) && v.pr_number >= 1;
  const prs = arr(result?.prs).filter(numbered);
  const byNumber = new Map(prs.map(p => [p.pr_number, p]));
  const summary = plain(result?.summary) ? result.summary : {};
  const buckets = plain(result?.buckets) ? result.buckets : {};
  const prLink = n => `[#${n}](https://github.com/${repo}/pull/${n})`;
  const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  const scanned = typeof result?.scanned_at === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(result.scanned_at) ? result.scanned_at : null;
  const when = scanned ? `${scanned.slice(0, 16).replace('T', ' ')} UTC` : 'just now';
  const origin = siteOrigin(result?.origin, true);
  const host = new URL(origin).hostname;
  const brand = host === 'gitbills.com' || host.endsWith('.gitbills.com') ? 'GitBills' : 'Valun';
  const vouchCmd = brand === 'GitBills' ? '/gitbills vouch' : '/valun vouch';
  const lines = [`## PR queue triage: ${code(repo)}`, ''];
  const listed = int(summary.open_prs_listed ?? prs.length);
  if (!listed) {
    lines.push(`No open pull requests right now (${when}).`, '');
  } else {
    lines.push(`Read-only triage of the ${plural(listed, 'most recently updated open pull request')}, ${when}. No checkout, no code run, no LLM: `
      + 'each diff went through the PR Gate (anti-slop Layer 1 and standing), 14 security and supply-chain rules and a secret audit.', '');
    lines.push('| Bucket | PRs | Next step |', '| --- | ---: | --- |');
    for (const b of TRIAGE_BUCKETS) lines.push(`| ${b.label} | ${arr(buckets[b.id]).length} | ${b.next_step} |`);
    lines.push('');
  }
  const m = plain(result?.maintainers) ? result.maintainers : {};
  const names = list => codes(list, 8) + (list.length > 8 ? ` and ${list.length - 8} more` : '');
  const merges = arr(m.from_merges);
  const owners = arr(m.from_codeowners);
  const facts = [];
  if (merges.length || owners.length) {
    const parts = [];
    if (merges.length) parts.push(`${names(merges)} from recent merges`);
    if (owners.length) parts.push(`${names(owners)} from ${code(m.codeowners_path ?? 'CODEOWNERS')}`);
    facts.push(`- Maintainers recognized from the repository itself: ${parts.join('; ')}.`);
  }
  const v = plain(result?.vouched_td) ? result.vouched_td : {};
  facts.push(v.detected === true
    ? `- VOUCHED.td: ${code(v.path)} (${int(v.vouched_count)} vouched, ${int(v.denounced_count)} denounced).`
    : '- VOUCHED.td: none on the default branch.');
  const skipped = arr(result?.skipped_too_large).filter(numbered);
  if (skipped.length) facts.push(`- Too large to scan: ${skipped.length} (GitHub refuses diffs over 300 files; listed below).`);
  if (int(summary.failed_prs)) facts.push(`- Could not be read this time: ${int(summary.failed_prs)}.`);
  if (listed) lines.push(...facts, '');

  const head = p => `- ${prLink(p.pr_number)} ${code(p.title || '(no title)')} by ${code(p.author || 'unknown')} `
    + `(${label(ROLE_LABELS, p.author_role) ?? 'other'}${p.draft === true ? ', draft' : ''})`;
  const change = p => `+${int(p.lines_added)}/-${int(p.lines_removed)} in ${plural(int(p.files_changed), 'file')}${p.truncated_diff === true ? ', partially scanned' : ''}`;
  // A routine (medium) signal on a PR that needs no attention still shows: a tag-pinned Action, an oversized line.
  const routine = p => {
    const rules = [...new Set(arr(p.security?.signals).filter(s => plain(s) && s.severity !== 'info').map(s => s.rule))];
    const grade = typeof p.security?.risk_grade === 'string' && /^[A-F]$/.test(p.security.risk_grade) ? p.security.risk_grade : null;
    return rules.length && grade ? `; security grade ${grade} (${codes(rules, 4)})` : '';
  };
  const detail = (p, bucket) => {
    if (bucket === 'attention_required') {
      const why = [];
      for (const r of arr(p.bucket_reasons)) {
        if (r === 'slop_detected') why.push(`AI slop (${codes(p.slop_reasons, 4) || 'Layer 1'})`);
        else if (r === 'security_signal') {
          const signals = arr(p.security?.signals).filter(s => plain(s) && (s.severity === 'critical' || s.severity === 'high'));
          const rules = [...new Set(signals.map(s => s.rule))];
          const grade = typeof p.security?.risk_grade === 'string' && /^[A-F]$/.test(p.security.risk_grade) ? p.security.risk_grade : '-';
          why.push(`security grade ${grade}${rules.length ? ` (${codes(rules, 4)})` : ''}`);
        } else if (r === 'secret_findings') why.push(`leaked secret pattern ${codes(p.secret_findings)}`);
        else why.push(label(REASON_LABELS, r) ?? code(r));
      }
      return why.join('; ');
    }
    if (bucket === 'ready_for_review') {
      const decision = label(TRIAGE_DECISION_LABELS, p.decision);
      const via = p.decision === 'pass_maintainer' ? label(SOURCE_LABELS, p.maintainer_source) : null;
      return `passed: ${decision ? decision.toLowerCase() : code(p.decision)}${via ? ` (${via})` : ''}; ${change(p)}${routine(p)}`;
    }
    const flags = arr(p.queue_flags).map(f => (f === 'micro_pr_burst' ? `micro-PR burst (${int(p.burst_count)} open PRs from this author)`
      : label(REASON_LABELS, f) ?? code(f)));
    return `${flags.length ? `${flags.join(', ')}; ` : ''}${change(p)}${routine(p)}; comment ${code(vouchCmd)} to fast-track`;
  };
  let vouchable = 0;
  for (const b of TRIAGE_BUCKETS) {
    const rows = arr(buckets[b.id]).map(n => byNumber.get(n)).filter(Boolean);
    if (!rows.length) continue;
    lines.push(`### ${b.label} (${rows.length})`, '', b.hint, '');
    for (const p of rows) {
      lines.push(`${head(p)}: ${detail(p, b.id)}`);
      if (b.id === 'batch_triage_bursts_and_vendors' || b.id === 'newcomers_awaiting_vouch') vouchable++;
    }
    lines.push('');
  }
  if (vouchable) {
    lines.push('### How to vouch', '', `With the ${brand === 'GitBills' ? 'GitBills App or PR Gate workflow' : 'PR Gate workflow'} installed, a maintainer's comment on a clean pull request fast-tracks its author:`, '',
      '```text', vouchCmd, '```', '');
    if (v.detected === true) {
      const authors = [...new Set(prs.filter(p => p.bucket === 'batch_triage_bursts_and_vendors' || p.bucket === 'newcomers_awaiting_vouch')
        .map(p => p.author).filter(a => typeof a === 'string' && LOGIN_RE.test(a)))];
      lines.push(`Or add a trusted author's GitHub login on its own line to ${code(v.path)} on the default branch${authors.length ? ` (${codes(authors)})` : ''}.`, '');
    }
  }
  if (skipped.length) {
    lines.push(`### Too large to scan (${skipped.length})`, '');
    for (const s of skipped) lines.push(`- ${prLink(s.pr_number)} ${code(s.title || '(no title)')} by ${code(s.author || 'unknown')}: GitHub refuses diffs over 300 files; review it on GitHub.`);
    lines.push('');
  }
  const triageLink = parsedRepo ? `: ${origin}${TRIAGE_PAGE_PATH}?repo=${encodeURIComponent(repo).replace(/%2F/gi, '/')}` : '.';
  lines.push('---', '', `Generated by the ${brand} PR Queue Triage (${code(TRIAGE_PROTOCOL)}) from public GitHub data${triageLink}`, '');
  if (typeof result?.setup?.init_command === 'string') lines.push(`Add the PR Gate to this repository: ${code(result.setup.init_command)}`, '');
  return `${lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd()}\n`;
}

// POST /pilot/v1/gate/triage-repo: triage a public repository's open pull request queue (see the header). Options:
// origin (the site's own, for links; default https://gitbills.com), now (ms, the clock of scanned_at and the gate),
// fetchImpl, githubToken (sent to api.github.com only), client (valun==X.Y.Z, for the setup command), actionSha (the
// workflow pin; tests), cache (a Map: a result is kept cacheTtlMs and answered as a copy), timeoutMs (per request).
// Refusals: invalid_gate_request, invalid_field, invalid_repo and invalid_query (400); repo_not_found (404, also for a
// private repository with a server credential); github_rate_limited (429); github_fetch_failed (502).
export async function triagePublicGithubRepo(pilot, body, {
  origin = 'https://gitbills.com',
  now,
  fetchImpl = defaultPublicGitHubFetch,
  githubToken,
  client = 'valun==0.9.32',
  actionSha,
  cache = null,
  cacheTtlMs = 60_000,
  cacheMaxEntries = 64,
  timeoutMs = 8000,
} = {}) {
  const started = performance.now();
  const req = readTriageRequest(body);
  const cleanOrigin = siteOrigin(origin, true);
  const version = clientVersion(client);
  const nowMs = Number.isFinite(now) ? now : Date.now();
  const cacheKey = `${req.repo}|${req.limit}|${cleanOrigin}|${version}|${typeof actionSha === 'string' ? actionSha : ''}`;
  if (cache instanceof Map && cacheTtlMs > 0) {
    const hit = cache.get(cacheKey);
    if (hit && nowMs >= hit.at && nowMs - hit.at < cacheTtlMs) {
      cache.delete(cacheKey);
      cache.set(cacheKey, hit);
      return structuredClone(hit.value);
    }
    if (hit) cache.delete(cacheKey);
  }
  if (typeof fetchImpl !== 'function') throw new PilotError('github_fetch_failed', 'Could not reach the GitHub API.', 502);
  const token = typeof githubToken === 'string' ? githubToken.trim() : '';
  let requests = 0;
  const counted = (url, init) => {
    requests++;
    return fetchImpl(url, init);
  };
  const repoApi = `${GITHUB_API}/repos/${encodeURIComponent(req.owner)}/${encodeURIComponent(req.name)}`;
  const get = (path, accept) => githubGet(counted, `${repoApi}${path}`, accept, {githubToken: token, client, timeoutMs});
  const notFound = `Public repository ${req.display} was not found.`;

  const listRes = await get(`/pulls?state=open&sort=updated&direction=desc&per_page=${req.limit}`, JSON_ACCEPT);
  if (!listRes) throw new PilotError('github_fetch_failed', 'Could not reach the GitHub API to list open pull requests.', 502);
  if (listRes.status !== 200) {
    await discard(listRes);
    if (listRes.status === 404) throw new PilotError('repo_not_found', notFound, 404);
    if (listRes.status === 403 || listRes.status === 429) throw new PilotError('github_rate_limited', 'GitHub API rate limit reached; retry shortly.', 429);
    throw new PilotError('github_fetch_failed', `GitHub API returned HTTP ${listRes.status}.`, 502);
  }
  const rawPrs = await readJsonBody(listRes, LIST_MAX_BYTES);
  if (!Array.isArray(rawPrs)) throw new PilotError('github_fetch_failed', 'GitHub API returned an unexpected pull request list.', 502);
  const seen = new Set();
  const slice = rawPrs.slice(0, req.limit)
    .filter(p => plain(p) && Number.isSafeInteger(p.number) && p.number >= 1 && !seen.has(p.number) && seen.add(p.number));
  // W73-01: with a server credential, a repository is read only once every pull request names it public. An empty
  // queue names nothing, so then the repository itself must say it is public (one more read, only in that case).
  // W82-RT: the public fetch's own server credential counts (publicFetchMayAuthenticate), as the caller's token does.
  const explicitPublic = Boolean(token) || publicFetchMayAuthenticate(fetchImpl);
  for (const pr of slice) assertPublicGithubRepo(pr, {requireExplicitPublic: explicitPublic, code: 'repo_not_found', message: notFound});
  if (explicitPublic && !slice.length) {
    const metaRes = await get('', JSON_ACCEPT);
    let meta;
    if (metaRes?.status === 200) meta = await readJsonBody(metaRes, PR_META_MAX_BYTES);
    else await discard(metaRes);
    if (!plain(meta) || meta.private !== false || (meta.visibility !== undefined && meta.visibility !== 'public')) {
      throw new PilotError('repo_not_found', notFound, 404);
    }
  }
  const fullName = slice.map(p => p.base?.repo?.full_name).find(n => typeof n === 'string');
  const display = typeof fullName === 'string' && fullName.toLowerCase() === req.repo && parseTriageRepo(fullName) ? fullName : req.display;
  const defaultBranch = isSafeDefaultBranch(slice[0]?.base?.repo?.default_branch) ? slice[0].base.repo.default_branch : null;

  let rateLimited = false;
  const signalOpts = {fetchImpl: counted, githubToken: token, timeoutMs, client};
  const [reads, mergers, codeowners, vouched, aiRoots] = slice.length ? await Promise.all([
    mapPool(slice, DIFF_CONCURRENCY, async pr => {
      if (rateLimited) return {kind: 'not_read'};
      const r = await readPrDiff(get, pr.number);
      if (r.kind === 'limited') rateLimited = true;
      return r;
    }),
    discoverMergers(get, explicitPublic),
    defaultBranch ? fetchDefaultBranchCodeowners(req.owner, req.name, defaultBranch, signalOpts) : null,
    defaultBranch ? fetchDefaultBranchVouchedTd(req.owner, req.name, defaultBranch, signalOpts) : null,
    defaultBranch ? fetchDefaultBranchAiConfigRoots(req.owner, req.name, defaultBranch, signalOpts) : null,
  ]) : [[], {logins: [], closed_prs_sampled: 0, merged_prs_sampled: 0, lookups: 0}, null, null, null];
  if (rateLimited) throw new PilotError('github_rate_limited', 'GitHub API rate limit reached while reading pull request diffs; retry shortly.', 429);

  let vouchList = null;
  if (typeof vouched?.text === 'string') {
    try { vouchList = parseVouchedTd(vouched.text); } catch { vouchList = null; }
    if (vouchList?.truncated) vouchList = null;
  }
  const isDenounced = login => Boolean(vouchList) && lookupVouchedTd(vouchList, login) === 'denounced';
  const fromMerges = mergers.logins.filter(l => !isDenounced(l));
  const fromCodeowners = (codeowners?.logins ?? []).filter(l => !isDenounced(l));
  const ctx = {
    repo: req.repo,
    display,
    origin: cleanOrigin,
    now,
    vouchList,
    vouchedText: vouchList ? vouched.text : null,
    aiRoots: Array.isArray(aiRoots) ? aiRoots : [],
    mergers: new Set(fromMerges.map(l => l.toLowerCase())),
    codeowners: new Set(fromCodeowners.map(l => l.toLowerCase())),
  };

  const rows = [];
  const skipped = [];
  let failed = 0;
  for (let i = 0; i < slice.length; i++) {
    const pr = slice[i];
    const read = reads[i];
    if (read.kind === 'too_large') {
      skipped.push({
        pr_number: pr.number,
        pr_url: `https://github.com/${display}/pull/${pr.number}`,
        title: cleanTitle(pr.title),
        author: displayLogin(pr.user?.login) || null,
        reason: 'github_diff_too_large',
      });
      continue;
    }
    const row = read.kind === 'ok' ? evaluateRow(pilot, ctx, pr, read) : null;
    if (row) rows.push(row);
    else failed++;
    // Each diff takes milliseconds of CPU (up to 262,144 bytes through three engines): the server answers other
    // requests between them.
    if (read.kind === 'ok' && i + 1 < slice.length) await new Promise(resolve => setImmediate(resolve));
  }
  if (slice.length && !rows.length && !skipped.length) {
    throw new PilotError('github_fetch_failed', 'Failed to read the pull request diffs from the GitHub API.', 502);
  }

  // M1 reads every added path; the row then keeps the first few, as shown.
  const queueSignals = detectQueueFlags(rows);
  for (const row of rows) {
    row.added_paths = row.added_paths.slice(0, MAX_PATHS_SHOWN).map(displayPath);
    const {bucket, reasons} = assignTriageBucket(row);
    row.bucket = bucket;
    row.bucket_reasons = reasons;
  }
  const buckets = bucketsOf(rows);
  const verified = new Map();
  for (const l of [...fromMerges, ...fromCodeowners]) if (!verified.has(l.toLowerCase())) verified.set(l.toLowerCase(), l);
  const countRows = fn => rows.filter(fn).length;
  const repoParam = encodeURIComponent(display).replace(/%2F/gi, '/');
  const result = {
    protocol: TRIAGE_PROTOCOL,
    repo: req.repo,
    repo_display: display,
    repo_url: `https://github.com/${display}`,
    origin: cleanOrigin,
    default_branch: defaultBranch,
    limit: req.limit,
    scanned_at: new Date(nowMs).toISOString(),
    engines: {
      gate: GATE_EVAL_PROTOCOL,
      layer1: SLOP_GATE_PROTOCOL,
      security_rules: DEEP_STATIC_RULE_IDS.length,
      audit: AUDIT_PROTOCOL,
      vouch_td: VOUCH_TD_PROTOCOL,
    },
    maintainers: {
      verified: [...verified.values()].sort(byLower).slice(0, MAX_LOGINS_SHOWN),
      verified_count: verified.size,
      from_merges: fromMerges.slice(0, MAX_LOGINS_SHOWN),
      from_codeowners: fromCodeowners.slice(0, MAX_LOGINS_SHOWN),
      codeowners_path: codeowners?.path ?? null,
      codeowners_teams_skipped: codeowners?.team_count ?? 0,
      closed_prs_sampled: mergers.closed_prs_sampled,
      merged_prs_sampled: mergers.merged_prs_sampled,
      merged_by_lookups: mergers.lookups,
    },
    vouched_td: vouchList
      ? {detected: true, path: vouched.path, list_sha256: vouchList.list_sha256, vouched_count: vouchList.vouched_count, denounced_count: vouchList.denounced_count}
      : {detected: false, path: null, list_sha256: null, vouched_count: 0, denounced_count: 0},
    ai_config_roots: ctx.aiRoots,
    summary: {
      open_prs_listed: slice.length,
      total_scanned: rows.length,
      failed_prs: failed,
      skipped_too_large: skipped.length,
      partially_scanned: countRows(r => r.truncated_diff),
      bucket_counts: Object.fromEntries(TRIAGE_BUCKET_IDS.map(id => [id, buckets[id].length])),
      maintainer_prs: countRows(r => r.author_role === 'maintainer'),
      maintainer_prs_from_merges: countRows(r => r.maintainer_source === 'merged_by'),
      maintainer_prs_from_codeowners: countRows(r => r.maintainer_source === 'codeowners'),
      returning_contributor_prs: countRows(r => r.author_role === 'returning_contributor'),
      newcomer_prs: countRows(r => r.author_role === 'newcomer'),
      bot_prs: countRows(r => r.author_role === 'bot'),
      slop_flagged: countRows(r => r.slop_detected),
      security_flagged: countRows(r => r.bucket_reasons.includes('security_signal')),
      secret_flagged: countRows(r => r.secret_findings.length > 0),
      denounced_prs: countRows(r => r.decision === 'reject_denounced_author'),
      micro_pr_burst_prs: countRows(r => r.queue_flags.includes('micro_pr_burst')),
      vendor_listing_prs: countRows(r => r.queue_flags.includes('vendor_integration_listing')),
      elapsed_ms: 0,
    },
    buckets,
    queue_signals: queueSignals,
    prs: rows,
    skipped_too_large: skipped,
    markdown_report: '',
    setup: isGitBillsOrigin(cleanOrigin)
      ? gitBillsSetup()
      : {
        init_command: initCommand(version),
        workflow_path: WORKFLOW_PATH,
        action_ref: valunActionPin(version, actionSha).ref,
      },
    links: {
      triage: `${cleanOrigin}/triage?repo=${repoParam}`,
      gate_scan: `${cleanOrigin}/gate?scan=${encodeURIComponent(req.repo)}`,
      diff_xray: `${cleanOrigin}/check`,
      github_pulls: `https://github.com/${display}/pulls`,
    },
    github_requests: requests,
    tracker_mutated: false,
  };
  result.markdown_report = buildTriageMarkdownReport(result);
  result.summary.elapsed_ms = Math.max(1, Math.round(performance.now() - started));
  if (cache instanceof Map && cacheTtlMs > 0) {
    cache.set(cacheKey, {at: nowMs, value: structuredClone(result)});
    while (cache.size > cacheMaxEntries) cache.delete(cache.keys().next().value);
  }
  return result;
}

// The page's script, shipped as this function's own source text (renderTriageClientScript): plain ES5-style
// JavaScript in ASCII that builds every node with createElement and textContent and reads nothing from this module's
// scope: everything it needs arrives as config. It runs a triage on submit, on a preset button and on load for a
// ?repo= link, shows only the latest answer, and keeps the address bar at ?repo= (and ?limit=) only.
function triageClient(config) {
  var form = document.getElementById('triage-form');
  var input = document.getElementById('triage-repo');
  var limitBox = document.getElementById('triage-limit');
  var runBtn = document.getElementById('triage-run');
  var out = document.getElementById('triage-result');
  var REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
  var DOT = ' ' + String.fromCharCode(183) + ' ';
  var COPY_FAILED = 'Copy failed: select the text instead';
  var seq = 0;
  // W77: a URL-swap page (/owner/repo, gitbills-url-swap.mjs) names its repository on the form; it runs on load.
  var pageRepo = form && typeof form.getAttribute === 'function' ? cleanRepo(form.getAttribute('data-triage-repo')) : null;
  var hostName = '';
  try { hostName = String((window.location && window.location.hostname) || '').toLowerCase(); } catch (e) {}
  var isGitBills = hostName === 'gitbills.com' || hostName.slice(-13) === '.gitbills.com';
  var vouchLine = isGitBills ? '/gitbills vouch' : '/valun vouch';

  function has(obj, key) { return obj !== null && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key); }
  function el(tag, text, cls) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function list(v) { return Array.isArray(v) ? v : []; }
  function num(n) { var x = Number(n); return isFinite(x) ? x.toLocaleString('en-US') : '0'; }
  function plural(n, word) { return num(n) + ' ' + word + (Number(n) === 1 ? '' : 's'); }
  function named(map, key) { return has(map, key) ? map[key] : String(key); }
  function cleanRepo(v) {
    var s = String(v || '').trim().replace(/^https:\/\/github\.com\//i, '').replace(/\/$/, '');
    if (!REPO_RE.test(s)) return null;
    var parts = s.split('/');
    return parts[0] === '.' || parts[0] === '..' || parts[1] === '.' || parts[1] === '..' ? null : s;
  }
  function cleanLimit(v) {
    var n = Number(v);
    return n === Math.floor(n) && n >= 1 && n <= config.maxLimit ? n : config.defaultLimit;
  }
  function copyText(text, button, idle) {
    var clip = typeof navigator !== 'undefined' && navigator ? navigator.clipboard : null;
    if (!clip || typeof clip.writeText !== 'function') { button.textContent = COPY_FAILED; return; }
    clip.writeText(String(text)).then(function () {
      button.textContent = 'Copied';
      setTimeout(function () { button.textContent = idle; }, 1500);
    }, function () { button.textContent = COPY_FAILED; });
  }
  function copyButton(text, idle) {
    var b = el('button', idle, 'btn');
    b.type = 'button';
    b.addEventListener('click', function (ev) {
      if (ev && ev.preventDefault) ev.preventDefault();
      copyText(text, b, idle);
    });
    return b;
  }
  function wireCopy(b) {
    var idle = b.textContent;
    b.addEventListener('click', function (ev) {
      if (ev && ev.preventDefault) ev.preventDefault();
      copyText(b.getAttribute('data-copy') || '', b, idle);
    });
  }
  function link(text, href, external) {
    var a = el('a', text, 'btn');
    a.setAttribute('href', href);
    if (external) {
      a.setAttribute('rel', 'noopener noreferrer');
      a.setAttribute('target', '_blank');
    }
    return a;
  }
  function codes(parent, items) {
    for (var i = 0; i < items.length; i++) {
      if (i) parent.appendChild(document.createTextNode(', '));
      parent.appendChild(el('code', items[i]));
    }
  }
  function renderError(message) {
    out.textContent = '';
    out.appendChild(el('p', message, 'verdict-flagged'));
  }
  function names(items) {
    var shown = list(items).slice(0, 12);
    return shown.length ? shown.join(', ') + (list(items).length > shown.length ? ' and ' + num(list(items).length - shown.length) + ' more' : '') : 'none found';
  }
  function renderSignals(data) {
    var m = has(data, 'maintainers') ? data.maintainers : {};
    var v = has(data, 'vouched_td') ? data.vouched_td : {};
    var sum = has(data, 'summary') ? data.summary : {};
    var facts = el('ul');
    facts.appendChild(el('li', 'Maintainers recognized from recent merges: ' + names(m.from_merges) + DOT + 'from CODEOWNERS'
      + (m.codeowners_path ? ' (' + m.codeowners_path + ')' : '') + ': ' + names(m.from_codeowners)));
    facts.appendChild(el('li', v.detected ? 'VOUCHED.td: ' + v.path + ' (' + num(v.vouched_count) + ' vouched, ' + num(v.denounced_count) + ' denounced)'
      : 'VOUCHED.td: none on the default branch'));
    facts.appendChild(el('li', 'AI config the repository already tracks: ' + names(data.ai_config_roots)));
    if (sum.failed_prs) facts.appendChild(el('li', plural(sum.failed_prs, 'pull request') + ' could not be read this time.'));
    out.appendChild(facts);
  }
  function renderXray(pr) {
    var sec = has(pr, 'security') ? pr.security : {};
    var signals = list(sec.signals);
    var secrets = list(pr.secret_findings);
    var details = el('details');
    details.appendChild(el('summary', 'Diff X-Ray: security grade ' + String(sec.risk_grade || '-') + DOT + plural(sec.signal_count, 'signal')
      + DOT + plural(secrets.length, 'secret pattern') + DOT + 'slop ' + num(pr.slop_score) + '/100'));
    var items = el('ul');
    if (!signals.length) items.appendChild(el('li', 'No security signal: all ' + num(sec.rules_checked) + ' rules passed.'));
    for (var i = 0; i < signals.length; i++) {
      var row = el('li');
      row.appendChild(el('span', signals[i].severity, 'tag'));
      row.appendChild(document.createTextNode(' '));
      row.appendChild(el('code', signals[i].rule));
      row.appendChild(document.createTextNode(' ' + String(signals[i].file || 'unknown file') + ': ' + String(signals[i].remediation || '')));
      items.appendChild(row);
    }
    var groups = [
      ['Secret patterns (rule names only; values are never shown): ', secrets],
      ['Key-shaped strings read as test fixtures or parts of words (not counted): ', list(pr.secret_rules_not_confirmed)],
      ['Layer 1 slop rules: ', list(pr.slop_reasons)],
      ['Audit findings: ', list(pr.audit_findings)],
      ['Sensitive paths: ', list(pr.sensitive_paths)],
      ['New files: ', list(pr.added_paths)]
    ];
    for (var g = 0; g < groups.length; g++) {
      if (!groups[g][1].length) continue;
      var line = el('li', groups[g][0]);
      codes(line, groups[g][1]);
      items.appendChild(line);
    }
    details.appendChild(items);
    return details;
  }
  function renderPr(pr, repo, bucketId) {
    var n = Number(pr.pr_number);
    var item = el('li', null, 'index-item');
    var box = el('div');
    var meta = el('p', null, 'index-meta');
    meta.appendChild(el('span', '#' + num(n).replace(/,/g, ''), 'tag'));
    meta.appendChild(el('span', named(config.decisions, pr.decision), 'tag'));
    if (pr.maintainer_source) meta.appendChild(el('span', 'maintainer: ' + named(config.sources, pr.maintainer_source), 'tag'));
    var flags = list(pr.queue_flags);
    for (var f = 0; f < flags.length; f++) {
      meta.appendChild(el('span', named(config.flags, flags[f]) + (flags[f] === 'micro_pr_burst' && pr.burst_count ? ' x' + num(pr.burst_count) : ''), 'tag operator'));
    }
    if (pr.draft) meta.appendChild(el('span', 'draft', 'tag team'));
    box.appendChild(meta);
    box.appendChild(el('p', pr.title || '(no title)', 'index-title'));
    box.appendChild(el('p', 'by ' + String(pr.author || 'unknown') + ' (' + named(config.roles, pr.author_role) + ')' + DOT + '+' + num(pr.lines_added)
      + '/-' + num(pr.lines_removed) + ' in ' + plural(pr.files_changed, 'file') + (pr.truncated_diff ? DOT + 'partially scanned (over 256 KiB)' : ''), 'small'));
    if (bucketId === 'attention_required') {
      var why = [];
      var reasons = list(pr.bucket_reasons);
      for (var r = 0; r < reasons.length; r++) why.push(named(config.reasons, reasons[r]));
      if (why.length) box.appendChild(el('p', 'Why: ' + why.join(', '), 'small verdict-flagged'));
    }
    box.appendChild(renderXray(pr));
    var actions = el('p', null, 'cta');
    if (repo && n >= 1 && n === Math.floor(n)) {
      actions.appendChild(link('Open on GitHub', 'https://github.com/' + repo + '/pull/' + n, true));
      actions.appendChild(link(isGitBills ? 'Open PR receipt' : 'Inspect on PR Gate', isGitBills ? '/' + repo + '/pull/' + n : '/gate?pr=' + encodeURIComponent(repo + '#' + n), false));
    }
    if (bucketId === 'batch_triage_bursts_and_vendors' || bucketId === 'newcomers_awaiting_vouch') {
      actions.appendChild(copyButton(vouchLine, 'Copy ' + vouchLine));
    }
    box.appendChild(actions);
    item.appendChild(box);
    var grade = has(pr, 'security') ? String(pr.security.risk_grade || '-') : '-';
    item.appendChild(el('p', grade, 'index-amount ' + (grade === 'A' ? 'verdict-clean' : 'verdict-flagged')));
    return item;
  }
  function renderBucket(bucket, numbers, byNumber, repo) {
    var section = el('section');
    section.appendChild(el('h3', bucket.label + ' (' + num(numbers.length) + ')'));
    section.appendChild(el('p', bucket.hint, 'small'));
    if (!numbers.length) {
      section.appendChild(el('p', 'None right now.', 'small'));
      return section;
    }
    var items = el('ol', null, 'index-list');
    for (var i = 0; i < numbers.length; i++) {
      var pr = byNumber['n' + numbers[i]];
      if (pr) items.appendChild(renderPr(pr, repo, bucket.id));
    }
    section.appendChild(items);
    return section;
  }
  function renderResult(data) {
    var repo = cleanRepo(data.repo_display) || cleanRepo(data.repo);
    var sum = has(data, 'summary') ? data.summary : {};
    var buckets = has(data, 'buckets') ? data.buckets : {};
    var prs = list(data.prs);
    var byNumber = {};
    for (var i = 0; i < prs.length; i++) byNumber['n' + prs[i].pr_number] = prs[i];
    out.textContent = '';
    out.appendChild(el('p', 'Triaged ' + plural(sum.total_scanned, 'open pull request') + ' in ' + num(sum.elapsed_ms) + ' ms' + DOT
      + plural(data.github_requests, 'GitHub API read') + DOT + 'no checkout, no code run, no LLM', 'eyebrow'));
    var counts = [];
    for (var b = 0; b < config.buckets.length; b++) counts.push(num(list(buckets[config.buckets[b].id]).length) + ' ' + config.buckets[b].short);
    out.appendChild(el('h3', (repo || 'This repository') + ': ' + counts.join(DOT)));
    var badges = el('ul', null, 'badges');
    for (var k = 0; k < config.buckets.length; k++) {
      var bucket = config.buckets[k];
      var count = list(buckets[bucket.id]).length;
      var badge = el('li', null, 'badge');
      badge.appendChild(el('span', bucket.label, 'label'));
      badge.appendChild(el('span', num(count), 'amount ' + (bucket.id === 'attention_required' && count ? 'verdict-flagged' : 'verdict-clean')));
      badge.appendChild(el('span', bucket.hint, 'small'));
      badges.appendChild(badge);
    }
    out.appendChild(badges);
    renderSignals(data);
    var actions = el('p', null, 'cta');
    if (typeof data.markdown_report === 'string' && data.markdown_report) actions.appendChild(copyButton(data.markdown_report, 'Copy Markdown Triage Report'));
    if (repo) actions.appendChild(link('Open the queue on GitHub', 'https://github.com/' + repo + '/pulls', true));
    actions.appendChild(link('Paste any diff into Diff X-Ray', '/check', false));
    out.appendChild(actions);
    for (var s = 0; s < config.buckets.length; s++) out.appendChild(renderBucket(config.buckets[s], list(buckets[config.buckets[s].id]), byNumber, repo));
    var skipped = list(data.skipped_too_large);
    if (skipped.length) {
      var big = el('section');
      big.appendChild(el('h3', 'Too large to scan (' + num(skipped.length) + ')'));
      big.appendChild(el('p', 'GitHub refuses diffs over 300 files, so these were listed, not scanned: review them on GitHub.', 'small'));
      var bigList = el('ul');
      for (var t = 0; t < skipped.length; t++) {
        var sk = skipped[t];
        var entry = el('li', '#' + String(sk.pr_number) + ' ' + String(sk.title || '(no title)') + ' by ' + String(sk.author || 'unknown') + ' ');
        if (repo && Number(sk.pr_number) >= 1) entry.appendChild(link('Open on GitHub', 'https://github.com/' + repo + '/pull/' + Number(sk.pr_number), true));
        bigList.appendChild(entry);
      }
      big.appendChild(bigList);
      out.appendChild(big);
    }
    if (typeof data.markdown_report === 'string' && data.markdown_report) {
      var report = el('details');
      report.appendChild(el('summary', 'Markdown triage report (paste it into an issue or a discussion)'));
      var pre = el('pre', null, 'bill-cmd');
      pre.appendChild(el('code', data.markdown_report));
      report.appendChild(pre);
      out.appendChild(report);
    }
    var setup = has(data, 'setup') ? data.setup : {};
    if (setup.init_command) {
      var install = el('section');
      install.appendChild(el('h3', 'Gate every new pull request'));
      if (isGitBills) {
        install.appendChild(el('p', 'Install the zero-YAML GitBills GitHub App, or triage from your terminal with gh-bills and uvx:', 'small'));
        if (typeof setup.app_install_url === 'string' && /^https:\/\/github\.com\/apps\//.test(setup.app_install_url)) {
          var appActions = el('p', null, 'cta');
          appActions.appendChild(link('Install GitHub App', setup.app_install_url, true));
          install.appendChild(appActions);
        }
      } else {
        install.appendChild(el('p', 'Run this in your repository checkout: it writes ' + String(setup.workflow_path || 'the workflow') + ', pinned to the Action release commit '
          + String(setup.action_ref || '') + '. It never checks out or runs pull request code, needs no secrets and starts in advisory mode.', 'small'));
      }
      var cmd = el('pre', null, 'bill-cmd');
      cmd.appendChild(el('code', typeof setup.cli_command === 'string' && setup.cli_command
        ? setup.init_command + '\n' + setup.cli_command + (repo ? ' ' + repo : '')
        : setup.init_command));
      install.appendChild(cmd);
      install.appendChild(copyButton(setup.init_command, 'Copy setup command'));
      out.appendChild(install);
    }
  }
  // A URL-swap page keeps its own address for its own repository (with ?limit= when not the default); another
  // repository run from it opens as /triage?repo=.
  function remember(repo, limit) {
    try {
      var more = limit !== config.defaultLimit ? 'limit=' + limit : '';
      var own = pageRepo !== null && repo.toLowerCase() === pageRepo.toLowerCase();
      var query = own ? (more ? '?' + more : '') : '?repo=' + encodeURIComponent(repo).replace(/%2F/gi, '/') + (more ? '&' + more : '');
      var where = own ? window.location.pathname : pageRepo !== null ? '/triage' : window.location.pathname;
      window.history.replaceState(null, '', (where || '/triage') + query);
    } catch (e) {}
  }
  function finish(mine) {
    if (mine !== seq) return;
    if (runBtn) runBtn.disabled = false;
    out.removeAttribute('aria-busy');
  }
  // Each run takes the next number; an answer for an older run is dropped, so the page shows only the latest.
  function run(repoValue, limitValue) {
    var mine = ++seq;
    var repo = cleanRepo(repoValue);
    if (!repo) {
      renderError('Enter a public GitHub repository as owner/repo, for example fastapi/fastapi.');
      finish(mine);
      return;
    }
    var limit = cleanLimit(limitValue);
    input.value = repo;
    if (limitBox) limitBox.value = String(limit);
    remember(repo, limit);
    if (runBtn) runBtn.disabled = true;
    out.setAttribute('aria-busy', 'true');
    out.textContent = '';
    out.appendChild(el('p', 'Reading the open pull requests of ' + repo + ' through the GitHub API (zero checkout)...', 'small'));
    fetch(config.endpoint, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({repo: repo, limit: limit}),
      credentials: 'omit',
      cache: 'no-store'
    }).then(function (r) {
      return r.json().then(function (j) { return {ok: r.ok, status: r.status, body: j}; },
        function () { return {ok: false, status: r.status, body: null}; });
    }).then(function (res) {
      if (mine !== seq) return;
      if (res.ok && res.body && res.body.protocol === config.protocol) {
        try { renderResult(res.body); } catch (e) { renderError('This result could not be shown. Try again.'); }
      } else {
        renderError(res.body && res.body.message ? String(res.body.message) : 'The triage failed (HTTP ' + res.status + ').');
      }
    }, function () {
      if (mine === seq) renderError('Could not reach ' + config.endpoint + '. Try again.');
    }).then(function () { finish(mine); }, function () { finish(mine); });
  }

  var copies = document.querySelectorAll('[data-copy]');
  for (var c = 0; c < copies.length; c++) wireCopy(copies[c]);
  if (!form || !input || !out) return;
  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    run(input.value, limitBox ? limitBox.value : config.defaultLimit);
  });
  var presets = document.querySelectorAll('[data-triage-preset]');
  for (var p = 0; p < presets.length; p++) {
    presets[p].addEventListener('click', function (ev) {
      ev.preventDefault();
      run(ev.currentTarget.getAttribute('data-triage-preset'), limitBox ? limitBox.value : config.defaultLimit);
    });
  }
  var initialRepo = null;
  var initialLimit = null;
  try {
    var params = new URLSearchParams(window.location.search);
    initialRepo = params.get('repo');
    initialLimit = params.get('limit');
  } catch (e) {}
  if (initialRepo && cleanRepo(initialRepo)) run(initialRepo, initialLimit);
  else if (pageRepo) run(pageRepo, initialLimit);
}

const CLIENT_CONFIG = deepFreeze({
  protocol: TRIAGE_PROTOCOL,
  endpoint: TRIAGE_REPO_PATH,
  defaultLimit: TRIAGE_DEFAULT_LIMIT,
  maxLimit: TRIAGE_MAX_LIMIT,
  buckets: TRIAGE_BUCKETS.map(b => ({id: b.id, label: b.label, short: b.short, hint: b.hint})),
  flags: Object.fromEntries(TRIAGE_QUEUE_FLAGS.map(f => [f.id, f.label])),
  decisions: TRIAGE_DECISION_LABELS,
  reasons: REASON_LABELS,
  sources: SOURCE_LABELS,
  roles: ROLE_LABELS,
});
let clientScript = null;
// GET /triage.js: 'use strict', then triageClient called with its config (as ASCII-only JSON).
export function renderTriageClientScript() {
  clientScript ??= `'use strict';\n(${triageClient.toString()})(${safeJson(CLIENT_CONFIG)});\n`;
  return clientScript;
}

const PAGE_FIELDS = new Set(['repo', 'limit', 'format', 'installation_id', 'setup_action']);
// W74-RT-11's rule: the link-tracking parameters sharing adds by itself are ignored, their values unread.
const TRACKING_PARAM_RE = /^(?:utm_[a-z_]{1,32}|fbclid|gclid|msclkid|mc_[ce]id|ref|ref_src|s)$/;
const SETUP_ACTIONS = new Set(['install', 'update', 'request']);
const FORMATS = new Set(['html', 'json']);
const QUERY_MAX = 512;
const QUERY_HELP = 'Use only repo=owner/repo, limit= (1 to 20) and format=html or format=json, each at most once.';
const invalidQuery = () => { throw new PilotError('invalid_query', QUERY_HELP, 400); };

// The query of /triage: repo, limit and format (plus GitHub's post-install installation_id and setup_action), each at most
// once; nothing else but ignored link-tracking parameters. An empty value is no value; a value is trimmed, then must be valid.
function parseTriageQuery(query) {
  const out = {repo: null, limit: null, format: null};
  if (query === undefined || query === null || query === '') return out;
  let entries;
  if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalidQuery();
    entries = [...new URLSearchParams(query)];
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > QUERY_MAX) invalidQuery();
    entries = [...query];
  } else if (plain(query)) {
    if (!ownDataKeys(query)) invalidQuery();
    entries = Object.entries(query);
  } else invalidQuery();
  const seen = new Set();
  for (const [key, raw] of entries) {
    if (TRACKING_PARAM_RE.test(key)) continue;
    if (!PAGE_FIELDS.has(key) || seen.has(key) || typeof raw !== 'string') invalidQuery();
    seen.add(key);
    const value = raw.trim();
    if (value === '') continue;
    if (key === 'format') {
      if (!FORMATS.has(value)) invalidQuery();
      out.format = value;
    } else if (key === 'repo') {
      out.repo = parseTriageRepo(value) ?? invalidQuery();
    } else if (key === 'installation_id') {
      if (!/^[1-9][0-9]{0,18}$/.test(value)) invalidQuery();
    } else if (key === 'setup_action') {
      if (!SETUP_ACTIONS.has(value)) invalidQuery();
    } else {
      if (!/^[1-9][0-9]?$/.test(value) || Number(value) > TRIAGE_MAX_LIMIT) invalidQuery();
      out.limit = Number(value);
    }
  }
  return out;
}

// Whether a query the page refused asked for JSON (a format whose trimmed value is json), read without calling a getter.
function asksForJson(query) {
  try {
    let entries = [];
    if (typeof query === 'string') entries = new URLSearchParams(query);
    else if (query instanceof URLSearchParams) entries = query;
    else if (plain(query)) {
      const d = Object.getOwnPropertyDescriptor(query, 'format');
      entries = d && Object.hasOwn(d, 'value') ? [['format', d.value]] : [];
    }
    for (const [key, value] of entries) if (key === 'format' && typeof value === 'string' && value.trim() === 'json') return true;
  } catch { /* unreadable: not a JSON request */ }
  return false;
}

// The site's own origin for links: an https origin (http on a loopback name) with no path, else the host's default.
function siteOrigin(origin, gitBills) {
  const fallback = gitBills ? 'https://gitbills.com' : 'https://valun.tech';
  if (typeof origin !== 'string' || !origin.trim()) return fallback;
  const cleaned = cleanGateOrigin(origin);
  return cleaned === 'https://valun.tech' && !/^\s*https:\/\/valun\.tech\/?\s*$/i.test(origin) ? fallback : cleaned;
}

const nav = isGitBillsHost => (isGitBillsHost ? gitBillsNav(TRIAGE_PAGE_PATH) : productNav(TRIAGE_PAGE_PATH));
const SHORT_TITLE = 'PR Queue Triage: sort any public repo\'s open pull requests in one click';
const HEADLINE = 'Triage any public repo\'s open pull requests in one click.';
const DESCRIPTION = 'Name a public GitHub repository: its newest open pull requests are read through GitHub\'s API, checked by the PR Gate, '
  + '14 security and supply-chain rules and a secret audit, and sorted into four action buckets with a ready-to-paste Markdown report. '
  + 'Your team is recognized from its own merges, CODEOWNERS and VOUCHED.td. No checkout, no LLM.';
const OG_ALT = 'GitBills PR Queue Triage: four action buckets for any public repository\'s open pull requests: attention required, ready for review, batch triage and newcomers awaiting a vouch.';
const VALUN_OG_ALT = 'Valun: credit begins between two. Three agents clearing notes in a loop.';
const INVALID_LINK_HELP = 'The address of this page may hold only repo=owner/repo, limit= (1 to 20) and format=html or format=json, each at most '
  + 'once. Link-tracking parameters such as utm_source and fbclid are ignored.';

function renderInvalidLinkPage({isGitBillsHost}) {
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(TRIAGE_CSP)}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>Invalid PR Queue Triage link · ${brand}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(isGitBillsHost)}</nav></header>
<main id="main" class="bill">
<article aria-labelledby="triage-invalid-title">
<h1 id="triage-invalid-title">This triage link is not valid</h1>
<p class="lede">${esc(INVALID_LINK_HELP)}</p>
<p class="cta"><a class="btn primary" href="/triage">Open PR Queue Triage</a> <a class="btn" href="/gate">Open the PR Gate</a></p>
</article>
</main>
</body>
</html>`;
}

// W77 (gitbills-url-swap.mjs): a path a URL-swap page is served at, /owner/repo or /gitbills/owner/repo, as the URL
// swap builds it from a validated repository. createTriageResponse takes nothing else as canonicalPath.
const CANONICAL_PATH_RE = /^\/(?:gitbills\/)?[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
// What a URL-swap page changes on this page, for the repository `display` served at `path` (both validated): its
// titles, headline and description, a banner, the form naming the repository (/triage.js runs it on load), and its
// og:image and twitter:image, the repository's 1200x630 queue card (Wave 80: /og/repo/<owner>/<repo>.png).
function urlSwapView(display, path, origin, gitBills) {
  const brand = gitBills ? 'GitBills' : 'Valun';
  const swapUrl = `${origin}${path}`;
  const shown = swapUrl.replace(/^https?:\/\//, '');
  const githubUrl = `https://github.com/${display}`;
  return {
    repo: display,
    path,
    ogImage: `${origin}/og/repo/${display}.png`,
    title: `${display} · PR Queue Triage | ${brand}`,
    headline: `${display}: open pull requests, triaged live`,
    description: `Live PR queue triage of ${display}: its newest open pull requests are read through GitHub's API and sorted into four action buckets `
      + `by the PR Gate, ${DEEP_STATIC_RULE_IDS.length} security and supply-chain rules and a secret audit. Replace "hub" with "bills" in any GitHub URL.`,
    banner: `<p class="note" id="url-swap"><span class="label">URL swap</span><strong>Replace "hub" with "bills" in any GitHub URL.</strong> `
      + `<a href="${esc(swapUrl)}">${esc(shown)}</a> is <a href="${esc(githubUrl)}" rel="noopener noreferrer">github.com/${esc(display)}</a> with its open pull requests `
      + `read live and sorted into four action buckets. One pull request works the same way: <code>${esc(shown)}/pull/&lt;number&gt;</code> is its receipt.</p>`,
    json: {github_url: githubUrl, swap_url: swapUrl, triage_url: `${origin}${TRIAGE_PAGE_PATH}?repo=${encodeURIComponent(display).replace(/%2F/gi, '/')}`,
      pr_receipt_url: `${swapUrl}/pull/{number}`},
  };
}

function renderTriagePage(p, {isGitBillsHost, swap = null}) {
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const jsonPath = `${swap ? swap.path : TRIAGE_PAGE_PATH}?format=json`;
  const ogImage = swap ? swap.ogImage : `${p.origin}/${isGitBillsHost ? 'og/gitbills.png' : 'og.png'}`;
  const ogAlt = isGitBillsHost ? OG_ALT : VALUN_OG_ALT;
  const limits = [...new Set([6, TRIAGE_DEFAULT_LIMIT, TRIAGE_MAX_LIMIT, p.selected_limit])].sort((a, b) => a - b);
  const options = limits.map(n => `<option value="${n}"${n === p.selected_limit ? ' selected' : ''}>${n}${n === TRIAGE_DEFAULT_LIMIT ? ' (default)' : ''}</option>`).join('');
  const presetButtons = p.presets.map(r => `<button class="btn" type="submit" name="repo" value="${esc(r)}" data-triage-preset="${esc(r)}">${esc(r)}</button>`).join('\n');
  const bucketItems = TRIAGE_BUCKETS.map(b => `<li><strong>${esc(b.label)}.</strong> ${esc(b.hint)}</li>`).join('\n');
  const ruleList = DEEP_STATIC_RULE_IDS.map(r => `<code>${esc(r)}</code>`).join(' ');
  const loadingNote = swap || p.selected_repo
    ? '<p class="note">Reading newest open pull requests live from GitHub API (zero checkout)...</p>'
    : '';
  const resultBox = `<div id="triage-result" aria-live="polite">${loadingNote}</div>\n`;
  const apiExample = [
    `curl -s ${p.origin}${TRIAGE_REPO_PATH} \\`,
    "  -H 'Content-Type: application/json' \\",
    `  -d '${JSON.stringify({repo: 'fastapi/fastapi', limit: TRIAGE_DEFAULT_LIMIT})}'`,
  ].join('\n');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(TRIAGE_CSP)}">
<meta name="referrer" content="no-referrer">
<title>${swap ? esc(swap.title) : `${esc(SHORT_TITLE)} · ${brand}`}</title>
<meta name="description" content="${esc(swap?.description ?? DESCRIPTION)}">
<link rel="canonical" href="${esc(p.canonical_url)}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${brand}">
<meta property="og:url" content="${esc(p.canonical_url)}">
<meta property="og:title" content="${esc(swap?.title ?? SHORT_TITLE)}">
<meta property="og:description" content="${esc(swap?.description ?? DESCRIPTION)}">
<meta property="og:image" content="${esc(ogImage)}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(ogAlt)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@gitbills">
<meta name="twitter:creator" content="@Fitz_Doud">
<meta name="twitter:title" content="${esc(swap?.title ?? SHORT_TITLE)}">
<meta name="twitter:description" content="${esc(swap?.description ?? DESCRIPTION)}">
<meta name="twitter:image" content="${esc(ogImage)}">
<meta name="twitter:image:alt" content="${esc(ogAlt)}">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
<script src="${TRIAGE_SCRIPT_PATH}" defer></script>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(isGitBillsHost)}</nav></header>
<main id="main" class="bill">
<article aria-labelledby="triage-title">
<header>
<p class="eyebrow">${TRIAGE_PROTOCOL} · PR Queue Triage · zero checkout · no LLM</p>
<h1 id="triage-title">${esc(swap?.headline ?? HEADLINE)}</h1>
<p class="lede">${swap
  ? `Live read of up to ${TRIAGE_MAX_LIMIT} newest open pull requests in ${esc(swap.repo)}, sorted into Ready, Needs Vouch, Batch and Attention with a copy-paste Markdown report.`
  : `Name a public GitHub repository. One request reads up to ${TRIAGE_MAX_LIMIT} of its newest open pull requests and sorts every one into four action buckets: what needs your attention first, what is ready for review, which newcomer pull requests to triage as a batch, and which newcomers are waiting for a vouch. A ready-to-paste Markdown report comes with it.`}</p>
${swap ? `${swap.banner}\n` : `<p class="note" id="triage-privacy"><span class="label">Read-only</span><strong>Zero checkout · No code run · No LLM.</strong> Each diff is read through GitHub's API and checked in memory by deterministic rules. Your team is recognized from the repository itself: who merged its recent pull requests, its CODEOWNERS and its VOUCHED.td, always read from the default branch, never from a pull request. Nothing is written anywhere: a result is kept in memory for a minute at most, so a shared link opens fast.</p>\n`}</header>

<section class="launch-cta" aria-labelledby="run-head">
${swap ? resultBox : ''}<h2 id="run-head">${swap ? 'Switch repository or queue depth' : 'Triage a repository'}</h2>
<form id="triage-form" class="pr-form" method="get" action="${TRIAGE_PAGE_PATH}"${swap ? ` data-triage-repo="${esc(swap.repo)}"` : ''}>
<label for="triage-repo">Public GitHub repository (owner/repo or its github.com address)</label>
<input id="triage-repo" class="pr-input" name="repo" type="text" maxlength="200" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="owner/repo" value="${esc(p.selected_repo ?? '')}">
<label for="triage-limit">Open pull requests to read (the most recently updated)</label>
<select id="triage-limit" class="pr-input" name="limit">${options}</select>
<button id="triage-run" type="submit">Triage the open queue</button>
</form>
<form class="pr-samples" method="get" action="${TRIAGE_PAGE_PATH}" aria-label="Example repositories">
<span>Live queues:</span>
${presetButtons}
</form>
<p class="small">Queues change by the hour: every run reads GitHub at that moment.</p>
<noscript><p class="note">The live triage needs this page's own script (${TRIAGE_SCRIPT_PATH}). Without it, send {"repo": "owner/repo"} as JSON to <code>POST ${TRIAGE_REPO_PATH}</code> (see the API section below).</p></noscript>
${swap ? '' : resultBox}</section>

<section class="section" aria-labelledby="buckets-head">
<p class="eyebrow">Four action buckets</p>
<h2 id="buckets-head">Every open pull request lands in exactly one</h2>
<ol class="list">
${bucketItems}
</ol>
</section>

<section class="section" aria-labelledby="team-head">
<p class="eyebrow">Your team, from your repository</p>
<h2 id="team-head">Maintainers pass, newcomers wait, bursts are batched</h2>
<ol class="list">
<li><strong>Maintainers GitHub does not show.</strong> GitHub reports private org members as contributors, so a plain gate pauses your own team. Here anyone who merged one of the ${TRIAGE_CLOSED_SAMPLE} most recently closed pull requests, and every individual @handle in CODEOWNERS (team slugs skipped), passes as a maintainer. Bots never do.</li>
<li><strong>Your VOUCHED.td.</strong> The repository's own vouch list (<code>.github/VOUCHED.td</code> or <code>VOUCHED.td</code>): vouched authors pass, and a denouncement wins over everything, maintainers included.</li>
<li><strong>AI config you already keep.</strong> <code>.claude/</code>, <code>.cursor</code> files and <code>CLAUDE.md</code> at the root of your default branch: new files under them are maintenance, not slop.</li>
<li><strong>Patterns no single pull request shows.</strong> A micro-PR burst (one author with 3 or more open pull requests within 24 hours, or 3 or more tiny ones) and vendor or integration listings from first-time authors are flagged for batch triage.</li>
</ol>
</section>

<section class="section" aria-labelledby="engines-head">
<p class="eyebrow">What runs on every diff</p>
<h2 id="engines-head">Three deterministic engines</h2>
<ol class="list">
<li><strong>The PR Gate.</strong> <code>${isGitBillsHost ? 'diff tripwire' : SLOP_GATE_PROTOCOL}</code> Layer 1 anti-slop (a 0 to 100 score; 50 or more is slop) and Layer 2 standing: who passes without a vouch.</li>
<li><strong>${DEEP_STATIC_RULE_IDS.length} security and supply-chain rules,</strong> graded A to F: a risk score of 25 or more, or any high or critical signal, means attention required.</li>
<li><strong>The diff audit.</strong> <code>${AUDIT_PROTOCOL}</code>: secrets named by rule, never shown; Trojan Source characters, unsafe paths and sensitive files.</li>
</ol>
<p class="measure">The ${DEEP_STATIC_RULE_IDS.length} security rules: ${ruleList}.</p>
</section>

<section class="section" aria-labelledby="install-head">
<p class="eyebrow">Every new pull request, automatically</p>
<h2 id="install-head">Gate your queue in one command</h2>
${isGitBillsHost
  ? `<p class="measure">Install the zero-YAML GitBills GitHub App on the repositories you choose, or triage any queue from your terminal with the <code>gh</code> extension and PyPI CLI (<code>${esc(p.install.action_ref)}</code>). A maintainer's <code>/gitbills vouch</code> comment fast-tracks a clean newcomer.</p>
<p class="cta"><a class="btn primary" href="/app">Install GitHub App</a> <button class="btn" type="button" data-copy="${esc(p.install.init_command)}">Copy setup command</button> <a class="btn" href="/check">Open Diff X-Ray</a></p>
<pre class="bill-cmd"><code>${esc(p.install.init_command)}</code></pre>
<pre class="bill-cmd"><code>${esc(p.install.cli_command)}${p.selected_repo ? ` ${esc(p.selected_repo)}` : ''}</code></pre>
${p.github_app ? `<p class="note" id="triage-app"><span class="label">Zero YAML</span><strong>Or skip the workflow file:</strong> install the GitBills GitHub App on the repositories you choose, and every new pull request gets the same gate as one sticky comment and a check. <a href="${esc(p.github_app.install_url)}">Install GitHub App</a> &middot; <a href="${esc(p.github_app.hub_path)}">All three install paths</a></p>\n` : ''}`
  : `<p class="measure">Run this in your repository's checkout. It writes <code>${WORKFLOW_PATH}</code>, pinned to the Action's release commit (<code>${esc(p.install.action_ref)}</code>): it runs on <code>pull_request_target</code>, reads each diff through GitHub's API, never checks out or runs pull request code, needs no secrets, and starts in advisory mode. A maintainer's <code>/valun vouch</code> comment then fast-tracks a clean newcomer.</p>
<pre class="bill-cmd"><code>${esc(p.install.init_command)}</code></pre>
<p class="cta"><button class="btn" type="button" data-copy="${esc(p.install.init_command)}">Copy setup command</button> <a class="btn" href="/gate">Open the PR Gate</a> <a class="btn" href="/check">Open Diff X-Ray</a></p>
${p.github_app ? `<p class="note" id="triage-app"><span class="label">Zero YAML</span><strong>Or skip the workflow file:</strong> install the GitBills GitHub App on the repositories you choose, and every new pull request gets the same gate as one sticky comment and a check. <a href="${esc(p.github_app.install_url)}">Install GitHub App</a> &middot; <a href="${esc(p.github_app.hub_path)}">All three install paths</a></p>\n` : ''}`}</section>

<section class="section" aria-labelledby="api-head">
<p class="eyebrow">API</p>
<h2 id="api-head">Call it from a script or an agent</h2>
<p class="measure"><code>POST ${TRIAGE_REPO_PATH}</code> with a JSON object: <code>repo</code> (required, owner/repo) and <code>limit</code> (optional, 1 to ${TRIAGE_MAX_LIMIT}, default ${TRIAGE_DEFAULT_LIMIT}). The answer holds <code>buckets</code>, <code>prs</code> (each with its decision, security grade, secret findings and queue flags), <code>maintainers</code>, <code>vouched_td</code>, <code>skipped_too_large</code> and <code>markdown_report</code>.</p>
<pre class="bill-cmd"><code>${esc(apiExample)}</code></pre>
<p class="measure">This page's buckets, flags and limits as JSON: <a href="${esc(jsonPath)}">${esc(jsonPath)}</a>.</p>
</section>
</article>
</main>
<footer class="foot"><p>${TRIAGE_PROTOCOL} · Layer 1: ${isGitBillsHost ? 'diff tripwire' : SLOP_GATE_PROTOCOL} · audit: ${AUDIT_PROTOCOL} · ${DEEP_STATIC_RULE_IDS.length} security rules · <a href="${esc(jsonPath)}">Data as JSON</a>${isGitBillsHost ? '' : ' · <a href="/gate">PR Gate</a>'} · <a href="/check">Diff X-Ray</a> · <a href="/study">452-PR study</a></p></footer>
</body>
</html>`;
}

// GET /triage and GET /gitbills/triage: the page (or with format=json, its descriptor). The query's format=html|json,
// when given, decides; else the format option. repo= fills the form (the page's script then runs the triage) and
// limit= its count; link-tracking parameters are ignored. Nothing is read from GitHub here. A query the page cannot
// take answers 400 with fixed text, nothing of it echoed: a page under the page's own headers, or JSON when it asked
// for JSON. Returns {status, headers, body, payload} (payload null on a 400, with error {code, message}).
// githubApp (W76): gitbills-app-install.mjs githubAppStatus's answer. With an install link the descriptor's github_app
// names it and the install section offers it beside the workflow; without one (the default) github_app is null and the
// page is as before.
// canonicalPath and urlSwapBanner (W77, gitbills-url-swap.mjs): a URL-swap page's own path (/owner/repo or
// /gitbills/owner/repo, CANONICAL_PATH_RE; anything else is ignored) becomes canonical_url and json_url; with
// urlSwapBanner true and a repo, the page takes urlSwapView's titles, headline, banner and form attribute, and the
// descriptor a url_swap object. Left out, the page and its JSON are byte for byte as before.
export function createTriageResponse(query, {origin, isGitBillsHost = true, format = 'html', client = 'valun==0.9.32', actionSha, githubApp = null,
  canonicalPath = null, urlSwapBanner = false} = {}) {
  const gitBills = isGitBillsHost === true;
  const fallbackFormat = FORMATS.has(format) ? format : 'html';
  let q;
  try {
    q = parseTriageQuery(query);
  } catch (err) {
    if (!(err instanceof PilotError) || err.status !== 400) throw err;
    const error = {code: 'invalid_query', message: QUERY_HELP};
    if (fallbackFormat === 'json' || asksForJson(query)) {
      return {status: 400, headers: TRIAGE_RESULT_HEADERS, body: safeJson({error: error.code, message: error.message}), payload: null, error};
    }
    return {status: 400, headers: TRIAGE_HEADERS, body: renderInvalidLinkPage({isGitBillsHost: gitBills}), payload: null, error};
  }
  const fmt = q.format ?? fallbackFormat;
  const cleanOrigin = siteOrigin(origin, gitBills);
  const version = clientVersion(client);
  const swapPath = typeof canonicalPath === 'string' && CANONICAL_PATH_RE.test(canonicalPath) ? canonicalPath : null;
  const pagePath = swapPath ?? TRIAGE_PAGE_PATH;
  const installUrl = appInstallUrl(githubApp);
  const payload = {
    protocol: TRIAGE_PROTOCOL,
    origin: cleanOrigin,
    canonical_url: `${cleanOrigin}${pagePath}`,
    json_url: `${cleanOrigin}${pagePath}?format=json`,
    endpoint: `POST ${TRIAGE_REPO_PATH}`,
    script: TRIAGE_SCRIPT_PATH,
    request_fields: {
      repo: 'required: a public GitHub repository, owner/repo or https://github.com/owner/repo',
      limit: `optional: how many of the most recently updated open pull requests to read, 1 to ${TRIAGE_MAX_LIMIT} (default ${TRIAGE_DEFAULT_LIMIT})`,
    },
    default_limit: TRIAGE_DEFAULT_LIMIT,
    max_limit: TRIAGE_MAX_LIMIT,
    max_diff_bytes: TRIAGE_MAX_DIFF_BYTES,
    max_github_requests: TRIAGE_MAX_GITHUB_REQUESTS,
    buckets: TRIAGE_BUCKETS,
    queue_flags: TRIAGE_QUEUE_FLAGS,
    decision_labels: TRIAGE_DECISION_LABELS,
    signals: {
      maintainers: `merged_by of the ${TRIAGE_CLOSED_SAMPLE} most recently closed pull requests and the individual @handles of ${CODEOWNERS_PATHS.join(', ')}, read from the default branch`,
      vouched_td: `${VOUCHED_TD_PATHS.join(' or ')} from the default branch (${VOUCH_TD_PROTOCOL})`,
      ai_config_roots: '.claude/, .cursor*, .windsurf*, .aider* and CLAUDE.md at the root of the default branch',
    },
    engines: {gate: GATE_EVAL_PROTOCOL, layer1: SLOP_GATE_PROTOCOL, security_rules: DEEP_STATIC_RULE_IDS, audit: AUDIT_PROTOCOL},
    presets: TRIAGE_PRESETS,
    selected_repo: q.repo?.display ?? null,
    selected_limit: q.limit ?? TRIAGE_DEFAULT_LIMIT,
    client_version: version,
    install: gitBills
      ? gitBillsSetup()
      : {
        init_command: initCommand(version),
        workflow_path: WORKFLOW_PATH,
        action_ref: valunActionPin(version, actionSha).ref,
      },
    links: {gate: `${cleanOrigin}/gate`, check: `${cleanOrigin}/check`, study: `${cleanOrigin}/study`},
    github_app: null,
    persisted: false,
    tracker_mutated: false,
  };
  if (installUrl) payload.github_app = {install_url: installUrl, hub_path: '/app', hub_url: `${cleanOrigin}/app`};
  const swap = urlSwapBanner === true && swapPath && q.repo ? urlSwapView(q.repo.display, swapPath, cleanOrigin, gitBills) : null;
  if (swap) payload.url_swap = swap.json;
  if (fmt === 'json') return {status: 200, headers: TRIAGE_JSON_HEADERS, body: safeJson(payload), payload};
  return {status: 200, headers: TRIAGE_HEADERS, body: keepCodeWhole(renderTriagePage(payload, {isGitBillsHost: gitBills, swap})), payload};
}
