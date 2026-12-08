// GET /app and GET /gitbills/app (gitbills-app-install/1), GET /pilot/v1/gitbills/app-info (gitbills-app-info/1) and
// GET /badge/triage/{owner}/{repo}.svg: the GitBills install hub, the App's public descriptor and the live README
// shield of a repository's open pull request queue.
//
// The App's descriptor (buildGithubAppInfo). It describes the zero-YAML GitHub App this server runs
// (lib/pilot/gitbills-app-webhook.mjs): configured, its public slug and install link, its webhook URL, the events and
// permissions it asks for, the comment commands it answers and the SHA-pinned Action to fall back on. `configured` is
// true exactly when the webhook route would run as that App: an App id ([1-9][0-9]{0,18}, the route's own check), a
// webhook secret and a private key the route can sign App JWTs with (an RSA key of at least 2048 bits), each read as
// githubWebhookOptionsFromEnv reads it. Nothing of the secret or the key, nor anything derived from them (a digest, a
// length, a fingerprint), and not the App id either, is ever part of an answer: only that one boolean.
// GITBILLS_GITHUB_APP_SLUG names the App's public page (https://github.com/apps/<slug>). A slug that is not
// [a-z0-9][a-z0-9-]{0,99}, or that holds a word of the gate's forbidden list, is never published: app_slug is null.
//
// The hub (createAppInstallResponse; ?repo=owner/repo fills its forms, ?format=json gives its descriptor). The three
// adoption paths side by side, then each in full:
//   1. the GitHub App: an Install link when it is configured and has a slug, else what is pending, said as it is;
//   2. the read-only Action: a pull_request workflow with read-only permissions and comments off, pinned to the release
//      commit by full SHA (valunActionPin), and the grade the site's own Diff X-Ray gives that file (computed here, not
//      claimed);
//   3. instant triage: /triage, the CLI's `triage` command (valun 0.9.18 or later) and the README shield.
// Above them one note (W77, #app-swap) names the address swap, github.com to gitbills.com, and links /radar
// (lib/pilot/gitbills-radar.mjs); the JSON is as it was.
//
// Wave 82: on gitbills.com the hub and the descriptor name GitBills' standalone releases only, never Valun's: path 2 is
// the fitzss/gitbills Action (standaloneReadOnlyWorkflowYaml: pull_request_target, as that Action's docs ask, with
// read-only permissions and its comment off), pinned to gitbills-home.mjs's GITBILLS_RELEASE_COMMIT, which is also the
// descriptor's fallback_action there; path 3 adds the local CLI and MCP server from PyPI (`uvx gitbills preflight`,
// `uvx gitbills mcp`) and, since Wave 85, the GitHub CLI extension (`gh extension install fitzss/gh-bills`) to instant
// triage, and its terminal triage is `uvx gitbills triage`. valun.tech keeps the
// fitzss/valun-open paths. On both hosts the App's commands are the `/gitbills` ones (APP_COMMANDS); the App reads
// `/valun` as their other name. gitbills-home.mjs imports this module too, so each reads the other's bindings inside
// functions only, never while a module loads.
// The page has no script at all (APP_CSP: script-src 'none', as /study's), no inline style and no event-handler
// attribute, and its two forms are plain GETs back to /app. It wears GITBILLS_NAV on gitbills.com and PRODUCT_NAV on
// valun.tech (neither lists /app), and its words and its JSON keep to the gate's word list on both hosts. A query the
// page cannot take answers 400 with fixed text, nothing of it echoed.
//
// The shield (triageBadgeResponse). Counts only, from a triage (gitbills-triage.mjs triagePublicGithubRepo) of the 10
// most recently updated open pull requests: how many need attention, are ready for review, and need a vouch or a bond
// (newcomers awaiting a vouch and batch-triage newcomers together). Rose when any needs attention, amber when any needs
// a vouch, emerald otherwise; every fill keeps white text at 4.5:1 or more. A missing repository and a private one
// answer the same grey `unavailable` (the triage refuses both as repo_not_found), as do GitHub's rate limit and
// failures, so the shield never tells whether a private repository exists, and it never shows a title, a login, a rule
// or a denouncement. One shared cache (createTriageBadgeCache) answers every address and both hosts: counts and a
// missing repository are kept TRIAGE_BADGE_CACHE_MS (10 minutes), GitHub's rate limit and failures
// TRIAGE_BADGE_RETRY_MS, and a triage in flight is shared, so README views never multiply GitHub reads. Only a miss
// spends the caller's budgets (`admit`). The SVG is <svg>, <title>, <rect> and <text> only, every attribute value a
// constant or a number, served with TRIAGE_BADGE_HEADERS (its own CSP: default-src 'none'; style-src 'none'; sandbox).
//
// Wiring: lib/http.mjs routes GET /app, /gitbills/app and /badge/triage/{owner}/{repo}.svg to the network's routes
// (lib/pilot/http.mjs appPage and triageBadge), or without the network to createAppInstallResponse and
// triageBadgeOfflineResponse; lib/pilot/http.mjs answers GET /pilot/v1/gitbills/app-info (createAppInfoResponse).
// Nothing here writes or moves anything (tracker_mutated: false).
import {createPrivateKey} from 'node:crypto';
import {productNav, gitBillsNav} from './product-nav.mjs';
import {valunActionPin} from './gitbills-gate.mjs';
import {evaluateDiffPlayground} from './gitbills-check.mjs';
import {GITHUB_WEBHOOK_PATH, githubWebhookOptionsFromEnv} from './gitbills-app-webhook.mjs';
import {TRIAGE_PAGE_PATH, parseTriageRepo} from './gitbills-triage.mjs';
import {PilotError} from './core.mjs';
import {cleanGateOrigin} from './slop-gate.mjs';
import {keepCodeWhole} from '../code-words.mjs';
import {CLIENT} from '../a2a.mjs';
// Read inside functions only: gitbills-home.mjs imports this module (APP_SLUG_RE), so at load time one of the two is
// still unevaluated.
import {GITBILLS_RELEASE, GITBILLS_RELEASE_COMMIT, GITBILLS_UVX, GITBILLS_UVX_PREFLIGHT_COMMAND, GITBILLS_MCP_COMMAND, GITBILLS_GH_EXTENSION_INSTALL_COMMAND}
  from './gitbills-home.mjs';
// Wave 85: the GitHub CLI extension's names, gitbills-home.mjs's, from here too (a re-export reads nothing at load time).
export {GITBILLS_GH_EXTENSION_REPO, GITBILLS_GH_EXTENSION_INSTALL_COMMAND} from './gitbills-home.mjs';

export const APP_INFO_PROTOCOL = 'gitbills-app-info/1';
export const APP_PAGE_PROTOCOL = 'gitbills-app-install/1';
export const APP_INFO_PATH = '/pilot/v1/gitbills/app-info';
export const APP_PAGE_PATH = '/app';
export const TRIAGE_BADGE_PATH_PREFIX = '/badge/triage/';
export const APP_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,99}$/;
// repository (W80-RT F-10): privatized and deleted forget the repository's standing records.
export const APP_EVENTS = Object.freeze(['pull_request', 'issue_comment', 'repository']);
export const APP_PERMISSIONS = Object.freeze({metadata: 'read', contents: 'read', pull_requests: 'write', checks: 'write', issues: 'read'});
// The comment commands the App answers (gitbills-app-webhook.mjs parseVouchCommand and parseWorkBillCommand), by their
// GitBills name; `/valun` is the other name the App reads for each.
export const APP_COMMANDS = Object.freeze(['/gitbills vouch <head_sha>', '/gitbills vouch <head_sha> --scout', '/gitbills unvouch',
  '/gitbills reject-slop', '/gitbills work-bill <bill_id>']);
export const READONLY_WORKFLOW_PATH = '.github/workflows/gitbills-gate-readonly.yml';
// The repository the shield preview and the examples show when the visitor names none (one of /triage's live queues).
export const APP_EXAMPLE_REPO = 'fastapi/fastapi';
// The oldest client release whose CLI has `triage` (valun-open v0.9.18).
export const TRIAGE_CLI_MIN_VERSION = '0.9.18';
// /study's policy: no script, own styles, images from this origin only, forms back to it.
export const APP_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const APP_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': APP_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
});
export const APP_JSON_HEADERS = Object.freeze({...APP_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*'});
// A JSON refusal of the page (a query it cannot take, asking for JSON): never kept on the way.
export const APP_ERROR_HEADERS = Object.freeze({
  'Content-Type': 'application/json; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
  'Access-Control-Allow-Origin': '*',
});
// GET /pilot/v1/gitbills/app-info: public facts, any origin may read them; kept a minute (the settings may change).
export const APP_INFO_HEADERS = Object.freeze({
  'Content-Type': 'application/json; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
  'Access-Control-Allow-Origin': '*',
});
export const TRIAGE_BADGE_HEADERS = Object.freeze({
  'Content-Type': 'image/svg+xml; charset=utf-8',
  'Content-Security-Policy': "default-src 'none'; style-src 'none'; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'public, max-age=300',
});
export const TRIAGE_BADGE_LIMIT = 10;
export const TRIAGE_BADGE_CACHE_MS = 600_000;
export const TRIAGE_BADGE_RETRY_MS = 60_000;
export const TRIAGE_BADGE_CACHE_MAX = 1024;
// Tailwind's 700 shades (white text 5.0:1 or more) and slate 800 for the label.
export const TRIAGE_BADGE_COLORS = Object.freeze({
  clear: '#047857', vouch: '#b45309', attention: '#be123c', neutral: '#4b5563', label: '#1e293b',
});

// The gate's forbidden words (test FORBIDDEN_RE, gitbills.com's list): no published word of GitBills holds one.
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
const APP_ID_RE = /^[1-9][0-9]{0,18}$/;
const CLIENT_RE = /^valun==((?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,3}))$/;
const MIDDOT = String.fromCharCode(0xb7);
const NO_STORE = 'no-store';

const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const ownDataKeys = o => Reflect.ownKeys(o).every(k => typeof k === 'string' && Object.hasOwn(Object.getOwnPropertyDescriptor(o, k), 'value'));
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
// JSON for a response body, in plain ASCII: <, >, & and every character past U+007E as escapes.
const safeJson = v => JSON.stringify(v).replace(/[<>&]|[^\x00-\x7e]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};
const versionParts = v => v.split('.').map(Number);
const notOlder = (a, b) => {
  const [x, y] = [versionParts(a), versionParts(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return true;
};
// The client release named: X.Y.Z of valun==X.Y.Z; anything else is never interpolated (the server's own CLIENT then).
const clientVersion = client => (typeof client === 'string' && CLIENT_RE.exec(client)?.[1]) || CLIENT_RE.exec(CLIENT)[1];
const triageCliVersion = client => (notOlder(clientVersion(client), TRIAGE_CLI_MIN_VERSION) ? clientVersion(client) : TRIAGE_CLI_MIN_VERSION);

// The site's own origin for links: an https origin (http on a loopback name) with no path, else the host's default.
function siteOrigin(origin, gitBills) {
  const fallback = gitBills ? 'https://gitbills.com' : 'https://valun.tech';
  if (typeof origin !== 'string' || !origin.trim()) return fallback;
  const cleaned = cleanGateOrigin(origin);
  return cleaned === 'https://valun.tech' && !/^\s*https:\/\/valun\.tech\/?\s*$/i.test(origin) ? fallback : cleaned;
}

// ------------------------------------------------------------------------------------------------ the App's settings
// Whether `pem` is a key the webhook route can sign App JWTs with: an RSA private key of at least 2048 bits, as
// createGitHubAppJwt requires. The last answer is kept for the same text, so a key is parsed once, not per request.
let keyChecked = {pem: null, usable: false};
function usableAppKey(pem) {
  if (typeof pem !== 'string' || !pem.includes('PRIVATE KEY-----')) return false;
  if (keyChecked.pem === pem) return keyChecked.usable;
  let usable = false;
  try {
    const key = createPrivateKey(pem);
    usable = key.asymmetricKeyType === 'rsa' && (key.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048;
  } catch {
    usable = false;   // not a key, or one that needs a passphrase: the route could not use it either
  }
  keyChecked = {pem, usable};
  return usable;
}

const WEBHOOK_CREDENTIAL_RE = /^[\x21-\x7e]{1,1024}$/;
const WEBHOOK_BOT_LOGIN_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,38}(?:\[bot\])?$/;

/** The App's settings as the webhook route reads them (githubWebhookOptionsFromEnv: trimmed, the key's literal \n
 * escapes turned into line breaks) and its public slug (GITBILLS_GITHUB_APP_SLUG, trimmed). Server-side only: the
 * secret and the key in it never leave this process; githubAppStatus turns them into one boolean. */
export function githubAppOptionsFromEnv(env = process.env) {
  const source = env !== null && typeof env === 'object' ? env : {};
  const {secret, appId, privateKeyPem} = githubWebhookOptionsFromEnv(source);
  const raw = source.GITBILLS_GITHUB_APP_SLUG;
  return {secret, appId, privateKeyPem, appSlug: typeof raw === 'string' && raw.trim() ? raw.trim() : undefined};
}

/** {configured, app_slug, install_url} of the App settings `options` ({secret, appId, privateKeyPem, appSlug}). */
export function githubAppStatus(options = {}) {
  const o = plain(options) ? options : {};
  const id = typeof o.appId === 'string' ? o.appId : Number.isSafeInteger(o.appId) ? String(o.appId) : '';
  const secretSet = (typeof o.secret === 'string' && o.secret.length > 0) || (o.secret instanceof Uint8Array && o.secret.byteLength > 0);
  const tokenOk = o.githubToken === undefined || o.githubToken === null || o.githubToken === ''
    || (typeof o.githubToken === 'string' && WEBHOOK_CREDENTIAL_RE.test(o.githubToken));
  const botOk = o.botLogin === undefined || o.botLogin === null || o.botLogin === ''
    || (typeof o.botLogin === 'string' && WEBHOOK_BOT_LOGIN_RE.test(o.botLogin));
  const modeOk = o.policyMode === undefined || o.policyMode === 'advisory' || o.policyMode === 'enforce';
  const configured = APP_ID_RE.test(id) && secretSet && usableAppKey(o.privateKeyPem) && tokenOk && botOk && modeOk;
  const slug = typeof o.appSlug === 'string' && APP_SLUG_RE.test(o.appSlug) && !FORBIDDEN_RE.test(o.appSlug) ? o.appSlug : null;
  return {configured, app_slug: slug, install_url: configured && slug ? `https://github.com/apps/${slug}/installations/new` : null};
}

// gitbills.com's Action: the standalone fitzss/gitbills at its release commit, the release named as PyPI names it.
const standaloneVersion = () => GITBILLS_RELEASE.replace(/^v/, '');
const standaloneActionRef = () => `fitzss/gitbills@${GITBILLS_RELEASE_COMMIT}`;

/**
 * The App's public descriptor (gitbills-app-info/1), the same bytes for the same settings: {protocol, configured,
 * app_slug, install_url, webhook_url, events, permissions, commands, fallback_action: {uses, client}}. `app` holds the
 * settings (githubAppOptionsFromEnv's shape); origin and isGitBillsHost name the webhook's host. The fallback Action on
 * gitbills.com is the standalone fitzss/gitbills release (client gitbills==X.Y.Z); elsewhere client (valun==X.Y.Z) and
 * actionSha (40 lowercase hex; tests) name the fitzss/valun-open Action, which is otherwise the release's.
 */
export function buildGithubAppInfo({origin, isGitBillsHost = false, app = {}, client = CLIENT, actionSha} = {}) {
  const status = githubAppStatus(app);
  const gitBills = isGitBillsHost === true;
  const version = clientVersion(client);
  return {
    protocol: APP_INFO_PROTOCOL,
    configured: status.configured,
    app_slug: status.app_slug,
    install_url: status.install_url,
    webhook_url: `${siteOrigin(origin, gitBills)}${GITHUB_WEBHOOK_PATH}`,
    events: [...APP_EVENTS],
    permissions: {...APP_PERMISSIONS},
    commands: [...APP_COMMANDS],
    fallback_action: gitBills ? {uses: standaloneActionRef(), client: `gitbills==${standaloneVersion()}`}
      : {uses: valunActionPin(version, actionSha).ref, client: `valun==${version}`},
  };
}

/** GET /pilot/v1/gitbills/app-info: {status: 200, headers: APP_INFO_HEADERS, body (ASCII JSON), payload}. */
export function createAppInfoResponse(options = {}) {
  const payload = buildGithubAppInfo(options);
  return {status: 200, headers: APP_INFO_HEADERS, body: safeJson(payload), payload};
}

// ------------------------------------------------------------------------------------------------ the read-only Action
// The read-only workflow: pull_request (never pull_request_target), contents and pull-requests read, comments off, the
// Action pinned by full commit SHA with its version as a comment. The fork's own permissions are what GitHub gives a
// pull_request run: read only.
export function readOnlyWorkflowYaml({client = CLIENT, actionSha} = {}) {
  const pin = valunActionPin(clientVersion(client), actionSha);
  return [
    'name: GitBills PR Gate (read-only)',
    '',
    'on:',
    '  pull_request:',
    '    types: [opened, edited, synchronize, reopened]',
    '',
    'permissions:',
    '  contents: read',
    '  pull-requests: read',
    '',
    'jobs:',
    '  gate:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - name: GitBills read-only PR gate',
    `        uses: ${pin.uses}`,
    '        with:',
    "          mode: 'unified-gate'",
    "          policy-mode: 'advisory'",
    "          fail-on-slop: 'true'",
    "          post-comment: 'false'",
  ].join('\n');
}

/**
 * gitbills.com's read-only workflow (Wave 82): the standalone fitzss/gitbills Action pinned by full commit SHA with its
 * release as a comment. pull_request_target, as that Action's docs/github-action.md asks: the workflow comes from the
 * base branch, so a pull request cannot change its own check, and the Action reads the diff through the API and never
 * checks out pull request code. contents and pull-requests read only, no other permission, and its comment off.
 */
export function standaloneReadOnlyWorkflowYaml() {
  return [
    'name: GitBills PR Gate (read-only)',
    '',
    'on:',
    '  pull_request_target:',
    '    types: [opened, edited, synchronize, reopened]',
    '',
    'permissions:',
    '  contents: read',
    '  pull-requests: read',
    '',
    'jobs:',
    '  gate:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - name: GitBills read-only PR gate',
    `        uses: ${standaloneActionRef()} # ${GITBILLS_RELEASE}`,
    '        with:',
    "          comment: 'false'",
  ].join('\n');
}

// The workflow as a pull request adds it (a new file at READONLY_WORKFLOW_PATH), the diff Diff X-Ray grades.
const newFileDiff = (file, text) => {
  const rows = text.split('\n');
  return [`diff --git a/${file} b/${file}`, 'new file mode 100644', 'index 0000000..1111111', '--- /dev/null', `+++ b/${file}`,
    `@@ -0,0 +1,${rows.length} @@`, ...rows.map(r => `+${r}`)].join('\n') + '\n';
};
const GRADES = new Map();
/** Diff X-Ray's own grade of `yaml` added at READONLY_WORKFLOW_PATH: {overall_verdict, risk_grade, signal_count,
 * slop_detected}, computed once per text. */
export function gradeReadOnlyWorkflow(yaml) {
  if (GRADES.has(yaml)) return GRADES.get(yaml);
  const r = evaluateDiffPlayground({diff: newFileDiff(READONLY_WORKFLOW_PATH, yaml)});
  const grade = Object.freeze({overall_verdict: r.overall_verdict, risk_grade: r.security.risk_grade,
    signal_count: r.security.signal_count, slop_detected: r.slop_gate.slop_detected});
  GRADES.set(yaml, grade);
  while (GRADES.size > 8) GRADES.delete(GRADES.keys().next().value);
  return grade;
}

// ------------------------------------------------------------------------------------------------ the hub's query
const PAGE_FIELDS = new Set(['repo', 'format', 'installation_id', 'setup_action']);
// W74-RT-11's rule: the link-tracking parameters sharing adds by itself are ignored, their values unread.
const TRACKING_PARAM_RE = /^(?:utm_[a-z_]{1,32}|fbclid|gclid|msclkid|mc_[ce]id|ref|ref_src|s)$/;
const SETUP_ACTIONS = new Set(['install', 'update', 'request']);
const FORMATS = new Set(['html', 'json']);
const QUERY_MAX = 512;
const QUERY_HELP = 'Use only repo=owner/repo and format=html or format=json, each at most once.';
const invalidQuery = () => { throw new PilotError('invalid_query', QUERY_HELP, 400); };

// repo and format (plus GitHub's post-install installation_id and setup_action), each at most once; nothing else but ignored
// link-tracking parameters. An empty value is no value.
function parseAppQuery(query) {
  const out = {repo: null, format: null};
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
    } else if (key === 'installation_id') {
      if (!/^[1-9][0-9]{0,18}$/.test(value)) invalidQuery();
    } else if (key === 'setup_action') {
      if (!SETUP_ACTIONS.has(value)) invalidQuery();
    } else {
      out.repo = parseTriageRepo(value) ?? invalidQuery();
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

// ------------------------------------------------------------------------------------------------ the hub
const nav = isGitBillsHost => (isGitBillsHost ? gitBillsNav(APP_PAGE_PATH) : productNav(APP_PAGE_PATH));
const SHORT_TITLE = 'Install the GitBills PR Gate: GitHub App, read-only Action or instant triage';
const GITBILLS_SHORT_TITLE = 'Install GitBills: GitHub App, standalone Action, or local CLI and MCP';
const HEADLINE = 'Put the PR Gate on your pull requests. Three paths: pick the one that fits today.';
const DESCRIPTION = 'Three ways to gate pull requests with GitBills: the one-click GitHub App (no workflow file), a read-only '
  + 'pull_request workflow pinned by its commit SHA, or an instant triage of any public repository with nothing installed. '
  + 'No checkout, no pull request code run, no LLM.';
const GITBILLS_DESCRIPTION = 'Three ways to gate pull requests with GitBills: the one-click GitHub App (no workflow file), the '
  + 'standalone fitzss/gitbills Action with read-only permissions, pinned by its commit SHA, or the local CLI and MCP server from '
  + 'PyPI beside an instant triage of any public repository. No checkout, no pull request code run, no LLM.';
// The alt text describes the card image itself (public/gitbills-gate-og.png, as /study's says it).
const OG_ALT = 'GitBills PR Gate: block AI PR slop in a 0.41 ms median; 0 of 30 merged PRs flagged across 60 real PRs in 20 OSS repos; crewAI #5951 rejected as slop, astral-sh/uv #23505 clean and paused for a vouch.';
const VALUN_OG_ALT = 'Valun: credit begins between two. Three agents clearing notes in a loop.';
const INVALID_LINK_HELP = 'The address of this page may hold only repo=owner/repo and format=html or format=json, each at '
  + 'most once. Link-tracking parameters such as utm_source and fbclid are ignored.';
const PATH_STATUS = Object.freeze({live: 'live', slug_pending: 'webhook_live_slug_pending', pending: 'pending_configuration'});

function renderInvalidLinkPage({isGitBillsHost}) {
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(APP_CSP)}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>Invalid install hub link &middot; ${brand}</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(isGitBillsHost)}</nav></header>
<main id="main" class="bill">
<article aria-labelledby="app-invalid-title">
<h1 id="app-invalid-title">This install hub link is not valid</h1>
<p class="lede">${esc(INVALID_LINK_HELP)}</p>
<p class="cta"><a class="btn primary" href="${APP_PAGE_PATH}">Open the install hub</a> <a class="btn" href="${TRIAGE_PAGE_PATH}">Open PR Queue Triage</a></p>
</article>
</main>
</body>
</html>`;
}

const code = v => `<code>${esc(v)}</code>`;

function renderAppPage(p, {isGitBillsHost}) {
  const brand = isGitBillsHost ? 'GitBills' : 'Valun';
  const ogImage = `${p.origin}/${isGitBillsHost ? 'og/gitbills.png' : 'og.png'}`;
  const ogAlt = isGitBillsHost ? OG_ALT : VALUN_OG_ALT;
  const [appPath, actionPath, triagePath] = p.paths;
  const info = p.app;
  const grade = actionPath.diff_xray;
  const badge = triagePath.badge;
  const live = appPath.status === PATH_STATUS.live;
  const installButton = live ? `<a class="btn primary" href="${esc(info.install_url)}">Install GitHub App &rarr;</a>` : '';
  const appState = live
    ? `<p class="status">Live &middot; one click</p>\n<p class="cta">${installButton}</p>`
    : appPath.status === PATH_STATUS.slug_pending
      ? '<p class="status">Webhook live &middot; install link pending</p>\n<p class="small">Webhook endpoint live; official App slug pending configuration. Use Path 2 (Read-Only Action) today, or a repository webhook on a server you run.</p>'
      : '<p class="status">Pending configuration</p>\n<p class="small">The official GitBills App is pending configuration on this server. Use Path 2 (Read-Only Action) or Path 3 today, or a repository webhook on a server you run.</p>';
  const gradeLine = `Diff X-Ray: ${esc(grade.overall_verdict)} &middot; risk ${esc(grade.risk_grade)}`;
  const permissionWords = Object.entries(info.permissions).map(([k, v]) => code(`${k}: ${v}`)).join(', ');
  const repoValue = p.selected_repo ? esc(p.selected_repo) : '';
  const title = isGitBillsHost ? GITBILLS_SHORT_TITLE : SHORT_TITLE;
  const description = isGitBillsHost ? GITBILLS_DESCRIPTION : DESCRIPTION;
  const lede = isGitBillsHost
    ? 'Every path reads pull requests as data and never checks out or runs their code. The App needs no workflow file, the standalone Action needs no write access, triage needs nothing installed at all, and the CLI and the MCP server run from PyPI with uv.'
    : 'Every path reads pull requests through GitHub\'s API and never checks out or runs their code. The App needs no workflow file, the read-only Action needs no write access, and triage needs nothing installed at all.';
  const xrayLine = `<p class="measure">The site's own Diff X-Ray grades this file, added in a pull request: <strong>${esc(grade.overall_verdict)}</strong>, risk <strong>${esc(grade.risk_grade)}</strong>, ${grade.signal_count === 1 ? '1 security signal' : `${grade.signal_count} security signals`}. Check it yourself: <a href="/check">Diff X-Ray</a>.</p>`;
  const workflowBlock = `<pre class="bill-cmd" aria-label="${esc(actionPath.workflow_path)}"><code>${esc(actionPath.workflow_yaml)}</code></pre>`;
  // Paths 2 and 3, each host's: the card, then its section.
  const path2Card = isGitBillsHost
    ? `<h3 id="path-action">Standalone GitBills Action</h3>
<p>The ${code('fitzss/gitbills')} Action with read-only permissions and its comment off: no write access, no secrets, no checkout. The check fails when the gate blocks.</p>`
    : `<h3 id="path-action">Fork-safe read-only workflow</h3>
<p>A ${code('pull_request')} workflow with read-only permissions and comments off: no write access, no secrets, no checkout. The check fails on AI slop.</p>`;
  const path2Section = isGitBillsHost
    ? `<h2 id="readonly-head">The standalone Action, read-only</h2>
<p class="measure">Save this as ${code(actionPath.workflow_path)} on your default branch. It runs on ${code('pull_request_target')}, so the workflow comes from your default branch and a pull request cannot change its own check, with ${code('contents: read')} and ${code('pull-requests: read')} only. It posts nothing (${code("comment: 'false'")}), reads each diff through GitHub's API and never checks out or runs pull request code. It is pinned to ${code('fitzss/gitbills')} ${code(GITBILLS_RELEASE)} by its full commit SHA, so a moved tag never changes the code that runs. The check fails when the gate blocks a pull request; the verdict is in the job summary and the step's outputs.</p>
${workflowBlock}
${xrayLine}
<div class="note"><span class="label">Good to know</span><p>Never add a checkout of the pull request to this job: under ${code('pull_request_target')} its code would run with your repository's access. Vouch comments (${code('/gitbills vouch <head_sha>')}) and the sticky scorecard need the App (Path 1) or the full workflow in <a href="/docs#cli">the docs</a>.</p></div>`
    : `<h2 id="readonly-head">The read-only, fork-safe workflow</h2>
<p class="measure">Save this as ${code(actionPath.workflow_path)} on your default branch. It runs on ${code('pull_request')} with ${code('contents: read')} and ${code('pull-requests: read')} only, posts nothing (${code("post-comment: 'false'")}), reads each diff through GitHub's API and never checks out or runs pull request code. It is pinned to ${code('fitzss/valun-open')} ${code(`v${p.client_version}`)} by its full commit SHA, so a moved tag never changes the code that runs. In advisory mode the check fails on AI slop; the decision is in the job log and the step's outputs.</p>
${workflowBlock}
${xrayLine}
<div class="note"><span class="label">Good to know</span><p>GitHub runs a ${code('pull_request')} workflow as the pull request has it, so a pull request that edits this file changes its own check: review workflow changes like any other code. Maintainer ${code('/gitbills vouch')} comments and the sticky scorecard need the App (Path 1) or the full workflow on <a href="/gate">the PR Gate</a>.</p></div>`;
  const path3Card = isGitBillsHost
    ? `<h3 id="path-triage">Local CLI, MCP and instant triage</h3>
<p>Check your branch before you push, give your coding agent the MCP server, or sort any public queue into four action buckets in seconds, with a README shield.</p>`
    : `<h3 id="path-triage">Instant queue triage</h3>
<p>Name any public repository: its open pull requests sorted into four action buckets in seconds, with a Markdown report and a README shield.</p>`;
  const path3Intro = isGitBillsHost
    ? `<h2 id="triage-head">Local CLI, MCP and instant triage</h2>
<p class="measure">Check your branch on your machine before you push: the security, slop and AGENTS.md checks, offline, with nothing uploaded. uv runs PyPI&#39;s ${code('gitbills')} package; there is nothing else to install:</p>
<pre class="bill-cmd"><code>${esc(triagePath.preflight_command)}</code></pre>
<p class="measure">Give Claude Code, Cursor, OpenAI Codex or Windsurf GitBills as an MCP server over stdio (<a href="/docs#agents">setup for each</a>):</p>
<pre class="bill-cmd"><code>${esc(triagePath.mcp_command)}</code></pre>
<p class="measure">Use the GitHub CLI? Its ${code('gh bills')} extension triages a queue, checks a pull request and runs the same preflight in your terminal (<a href="/docs#gh-extension">its commands</a>):</p>
<pre class="bill-cmd"><code>${esc(triagePath.gh_extension_command)}</code></pre>
<p class="measure">Paste a public repository into <a href="${esc(triagePath.triage_path)}">PR Queue Triage</a>, or triage it from a terminal:</p>`
    : `<h2 id="triage-head">Instant triage and the README queue shield</h2>
<p class="measure">Paste a public repository into <a href="${esc(triagePath.triage_path)}">PR Queue Triage</a>, or run the same engines from a terminal (Node 18 or later, nothing to install or configure):</p>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(APP_CSP)}">
<meta name="referrer" content="no-referrer">
<title>${esc(title)} &middot; ${brand}</title>
<meta name="description" content="${esc(description)}">
<link rel="canonical" href="${esc(p.canonical_url)}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${brand}">
<meta property="og:url" content="${esc(p.canonical_url)}">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:image" content="${esc(ogImage)}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(ogAlt)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${esc(title)}">
<meta name="twitter:description" content="${esc(description)}">
<meta name="twitter:image" content="${esc(ogImage)}">
<meta name="twitter:image:alt" content="${esc(ogAlt)}">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">${brand}</a><nav aria-label="Main">${nav(isGitBillsHost)}</nav></header>
<main id="main" class="bill">
<article aria-labelledby="app-title">
<header>
<p class="eyebrow">${APP_PAGE_PROTOCOL} &middot; Install hub &middot; zero checkout &middot; no LLM</p>
<h1 id="app-title">${esc(HEADLINE)}</h1>
<p class="lede">${lede}</p>
<p class="note" id="app-swap"><span class="label">Replace hub with bills</span>Already on GitHub? Change <code>github.com</code> to <code>gitbills.com</code> in a public repository&#39;s or pull request&#39;s address to open its triaged queue or its receipt, with nothing installed. <a href="/radar">Open the PR weather radar</a>.</p>
</header>

<section aria-labelledby="paths-head">
<h2 id="paths-head" class="sr-only">The three paths</h2>
<ol class="paths">
<li class="path${live ? ' live' : ''}">
<p class="eyebrow">Path 1 &middot; Zero YAML</p>
<h3 id="path-app">1-Click GitHub App</h3>
<p>Install it on the repositories you choose. Each pull request gets one sticky scorecard comment and a GitBills PR Gate check, and a maintainer's ${code('/gitbills vouch')} fast-tracks a clean newcomer.</p>
${appState}
</li>
<li class="path">
<p class="eyebrow">Path 2 &middot; Read-only Action</p>
${path2Card}
<p class="status">${gradeLine}</p>
<p class="cta"><a class="btn" href="#readonly-head">Get the workflow</a></p>
</li>
<li class="path live">
<p class="eyebrow">Path 3 &middot; Zero install</p>
${path3Card}
<p class="status">Live &middot; nothing to install</p>
<p class="cta"><a class="btn" href="${esc(triagePath.triage_path)}">Triage a repository</a></p>
</li>
</ol>
</section>

<section class="section" aria-labelledby="app-head">
<p class="eyebrow">Path 1 &middot; Zero YAML</p>
<h2 id="app-head">The GitBills GitHub App</h2>
${live ? `<p class="cta">${installButton}</p>` : `<div class="note"><span class="label">Status</span>${appState.replace(/<p class="status">[^\n]*\n/, '')}</div>`}
<ol class="list">
<li>Install the App and choose the repositories it may read.</li>
<li>Open or update a pull request. The App reads its diff through GitHub's API and keeps one sticky scorecard comment on it, with a GitBills PR Gate check that fails on AI slop, a denounced author or a high or critical security signal, passes what the gate passes, and is neutral otherwise.</li>
<li>A repository owner, member or collaborator comments ${code('/gitbills vouch')} to pass a clean newcomer's current commit (or pins it: ${code('/gitbills vouch <head_sha>')}); ${code('/gitbills unvouch')} drops the vouch. A new commit needs a new vouch.</li>
<li>A contributor with standing in other repositories co-signs a clean newcomer's commit with ${code('/gitbills vouch <head_sha> --scout')}.</li>
</ol>
<p class="measure">${info.app_slug ? `App: ${code(info.app_slug)}. ` : ''}Events: ${info.events.map(code).join(', ')}. Permissions: ${permissionWords}. Webhook: ${code(info.webhook_url)}. Its descriptor as JSON: <a href="${APP_INFO_PATH}">${APP_INFO_PATH}</a>.</p>
</section>

<section class="section" aria-labelledby="readonly-head">
<p class="eyebrow">Path 2 &middot; Read-only Action</p>
${path2Section}
</section>

<section class="section" aria-labelledby="triage-head">
<p class="eyebrow">Path 3 &middot; Zero install</p>
${path3Intro}
<pre class="bill-cmd"><code>${esc(triagePath.cli_command)}</code></pre>
<h3>README queue shield</h3>
<p class="measure">Counts only, live: how many of the repository's ${TRIAGE_BADGE_LIMIT} most recently updated open pull requests need attention, are ready for review, or need a vouch, read at most once every ${TRIAGE_BADGE_CACHE_MS / 60_000} minutes. It never shows a title, an author or why a pull request needs attention, and a private or missing repository shows ${code('unavailable')}.</p>
<p class="badge-wrap"><img class="badge-preview" src="${esc(badge.svg_path)}" alt="${esc(`${badge.label} shield for ${badge.repo}`)}" height="20"></p>
<pre class="bill-cmd"><code>${esc(badge.markdown)}</code></pre>
<form method="get" action="${APP_PAGE_PATH}" class="pr-form measure">
<label for="app-repo">Your public repository (owner/repo)</label>
<input class="pr-input" id="app-repo" name="repo" type="text" maxlength="200" placeholder="owner/repo" value="${repoValue}" autocomplete="off" autocapitalize="off" spellcheck="false">
<button type="submit">Show my shield and commands</button>
</form>
</section>
</article>
</main>
<footer class="foot"><p>${APP_PAGE_PROTOCOL} &middot; ${APP_INFO_PROTOCOL} &middot; <a href="${APP_INFO_PATH}">App descriptor as JSON</a> &middot; <a href="${APP_PAGE_PATH}?format=json">This page as JSON</a> &middot; <a href="/triage">Triage</a>${isGitBillsHost ? '' : ' &middot; <a href="/gate">PR Gate</a>'} &middot; <a href="/check">Diff X-Ray</a></p></footer>
</body>
</html>`;
}

/**
 * GET /app and GET /gitbills/app: the hub (or with format=json, its descriptor). The query's format=html|json, when
 * given, decides; else the format option. repo= fills the commands, the shield and the form. Options: origin,
 * isGitBillsHost, format, client (valun==X.Y.Z), actionSha (tests), app (the App's settings, githubAppOptionsFromEnv's
 * shape: only githubAppStatus's boolean, slug and link come out of it). On gitbills.com client and actionSha change
 * nothing: every pin and command there is the standalone gitbills release's (client_version is its X.Y.Z), and path 3
 * adds preflight_command, mcp_command and gh_extension_command. Returns {status, headers, body, payload} (payload null on a 400, with error
 * {code, message}).
 */
export function createAppInstallResponse(query, {origin, isGitBillsHost = true, format = 'html', client = CLIENT, actionSha, app = {}} = {}) {
  const gitBills = isGitBillsHost === true;
  const fallbackFormat = FORMATS.has(format) ? format : 'html';
  let q;
  try {
    q = parseAppQuery(query);
  } catch (err) {
    if (!(err instanceof PilotError) || err.status !== 400) throw err;
    const error = {code: 'invalid_query', message: QUERY_HELP};
    if (fallbackFormat === 'json' || asksForJson(query)) {
      return {status: 400, headers: APP_ERROR_HEADERS, body: safeJson({error: error.code, message: error.message}), payload: null, error};
    }
    return {status: 400, headers: APP_HEADERS, body: renderInvalidLinkPage({isGitBillsHost: gitBills}), payload: null, error};
  }
  const fmt = q.format ?? fallbackFormat;
  const cleanOrigin = siteOrigin(origin, gitBills);
  const version = clientVersion(client);
  const info = buildGithubAppInfo({origin: cleanOrigin, isGitBillsHost: gitBills, app, client: `valun==${version}`, actionSha});
  const yaml = gitBills ? standaloneReadOnlyWorkflowYaml() : readOnlyWorkflowYaml({client: `valun==${version}`, actionSha});
  const repo = q.repo?.display ?? APP_EXAMPLE_REPO;
  const triagePath = q.repo ? `${TRIAGE_PAGE_PATH}?repo=${q.repo.display}` : TRIAGE_PAGE_PATH;
  const svgPath = `${TRIAGE_BADGE_PATH_PREFIX}${repo}.svg`;
  const label = gitBills ? 'GitBills triage' : 'Valun triage';
  const payload = {
    protocol: APP_PAGE_PROTOCOL,
    origin: cleanOrigin,
    canonical_url: `${cleanOrigin}${APP_PAGE_PATH}`,
    json_url: `${cleanOrigin}${APP_PAGE_PATH}?format=json`,
    client_version: gitBills ? standaloneVersion() : version,
    selected_repo: q.repo?.display ?? null,
    app: info,
    paths: [
      {
        id: 'github_app',
        title: '1-Click GitHub App',
        status: info.install_url ? PATH_STATUS.live : info.configured ? PATH_STATUS.slug_pending : PATH_STATUS.pending,
        install_url: info.install_url,
        info_url: `${cleanOrigin}${APP_INFO_PATH}`,
      },
      {
        id: 'readonly_action',
        title: gitBills ? 'Standalone GitBills Action (read-only)' : 'Read-only GitHub Action',
        trigger: gitBills ? 'pull_request_target' : 'pull_request',
        permissions: {contents: 'read', 'pull-requests': 'read'},
        posts_comments: false,
        workflow_path: READONLY_WORKFLOW_PATH,
        action_ref: gitBills ? standaloneActionRef() : valunActionPin(version, actionSha).ref,
        workflow_yaml: yaml,
        diff_xray: {...gradeReadOnlyWorkflow(yaml)},
      },
      {
        id: 'instant_triage',
        title: gitBills ? 'Local CLI, MCP and instant triage' : 'Instant queue triage',
        triage_path: triagePath,
        triage_url: `${cleanOrigin}${triagePath}`,
        cli_command: gitBills ? `${GITBILLS_UVX} triage ${repo}` : `npx --yes @fitzdoud/valun@${triageCliVersion(client)} triage ${repo}`,
        ...(gitBills ? {preflight_command: GITBILLS_UVX_PREFLIGHT_COMMAND, mcp_command: GITBILLS_MCP_COMMAND, gh_extension_command: GITBILLS_GH_EXTENSION_INSTALL_COMMAND} : {}),
        badge: {
          repo,
          label,
          svg_path: svgPath,
          svg_url: `${cleanOrigin}${svgPath}`,
          markdown: `[![${label}](${cleanOrigin}${svgPath})](${cleanOrigin}${TRIAGE_PAGE_PATH}?repo=${repo})`,
          limit: TRIAGE_BADGE_LIMIT,
          cache_seconds: TRIAGE_BADGE_CACHE_MS / 1000,
        },
      },
    ],
    persisted: false,
    tracker_mutated: false,
  };
  if (fmt === 'json') return {status: 200, headers: APP_JSON_HEADERS, body: safeJson(payload), payload};
  return {status: 200, headers: APP_HEADERS, body: keepCodeWhole(renderAppPage(payload, {isGitBillsHost: gitBills})), payload};
}

// ------------------------------------------------------------------------------------------------ the README shield
const n = v => (Number.isSafeInteger(v) && v > 0 ? v : 0);
const needs = (k, what) => `${k} ${k === 1 ? 'needs' : 'need'} ${what}`;

/**
 * What the shield says of a triage result's summary: {tone, text, color, attention_required, ready_for_review,
 * needs_vouch_or_bond}. Rose (attention) when any pull request needs attention, amber (vouch) when any needs a vouch or
 * a bond, emerald (clear) otherwise; an empty queue is clear, a queue none of whose pull requests could be read neutral.
 */
export function triageBadgeView(summary) {
  const counts = plain(summary?.bucket_counts) ? summary.bucket_counts : {};
  const attention = n(counts.attention_required), ready = n(counts.ready_for_review);
  const vouch = n(counts.newcomers_awaiting_vouch) + n(counts.batch_triage_bursts_and_vendors);
  const base = {attention_required: attention, ready_for_review: ready, needs_vouch_or_bond: vouch};
  if (!n(summary?.open_prs_listed)) return {tone: 'clear', text: 'no open PRs', color: TRIAGE_BADGE_COLORS.clear, ...base};
  if (!n(summary?.total_scanned)) return {tone: 'neutral', text: 'not scanned', color: TRIAGE_BADGE_COLORS.neutral, ...base};
  const tone = attention ? 'attention' : vouch ? 'vouch' : 'clear';
  const text = [attention ? needs(attention, 'attention') : null, `${ready} ready`, needs(vouch, 'vouch')].filter(Boolean).join(` ${MIDDOT} `);
  return {tone, text, color: TRIAGE_BADGE_COLORS[tone], ...base};
}
const UNAVAILABLE_VIEW = deepFreeze({tone: 'neutral', text: 'unavailable', color: TRIAGE_BADGE_COLORS.neutral});
const INVALID_VIEW = deepFreeze({tone: 'neutral', text: 'invalid repo', color: TRIAGE_BADGE_COLORS.neutral});

export const triageBadgeLabel = isGitBillsHost => (isGitBillsHost === false ? 'valun triage' : 'gitbills triage');
// XML text: controls, lone surrogates and the noncharacters dropped (a badge's text is one line), then the five
// markup characters escaped.
const xmlText = s => String(s ?? '').replace(/[\p{Cc}\p{Cs}\p{Noncharacter_Code_Point}]/gu, '')
  .replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;'}[c]));
// The width of a line of 11px Verdana, near enough for a badge (wide letters count more).
const textWidth = s => Math.ceil([...s].reduce((w, ch) => w + (/[mwMW@%]/.test(ch) ? 10 : /[A-Z0-9#]/.test(ch) ? 7.5 : /[il.,:;'|! ]/.test(ch) || ch === MIDDOT ? 3.6 : 6.4), 0));

/** The shield's SVG for `view` (triageBadgeView's shape, or the unavailable and invalid views): <svg>, <title>, <rect>
 * and <text> only, its fill one of TRIAGE_BADGE_COLORS. */
export function renderTriageBadgeSvg(view, {isGitBillsHost = true} = {}) {
  const left = triageBadgeLabel(isGitBillsHost);
  const right = typeof view?.text === 'string' ? view.text : UNAVAILABLE_VIEW.text;
  const fill = Object.values(TRIAGE_BADGE_COLORS).includes(view?.color) ? view.color : TRIAGE_BADGE_COLORS.neutral;
  const lw = textWidth(left) + 12, rw = textWidth(right) + 12, w = lw + rw;
  const scope = view?.tone === 'neutral' ? '' : ` (the ${TRIAGE_BADGE_LIMIT} most recently updated open pull requests)`;
  const text = (x, s) => `<text x="${x}" y="14" fill="#ffffff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">${xmlText(s)}</text>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" viewBox="0 0 ${w} 20" role="img" aria-label="${xmlText(`${left}: ${right}`)}">`
    + `<title>${xmlText(`${left}: ${right}${scope}`)}</title>`
    + `<rect width="${lw}" height="20" fill="${TRIAGE_BADGE_COLORS.label}" shape-rendering="crispEdges"/>`
    + `<rect x="${lw}" width="${rw}" height="20" fill="${fill}" shape-rendering="crispEdges"/>`
    + `${text(lw / 2, left)}${text(lw + rw / 2, right)}</svg>\n`;
}

// owner/repo exactly as parseTriageRepo keeps it, with nothing it would trim or rewrite (no space, no github.com
// address, no trailing slash): {owner, name, repo (lowercase), display}, or null.
function strictBadgeRepo(input) {
  if (typeof input !== 'string') return null;
  const parsed = parseTriageRepo(input);
  return parsed && parsed.display === input ? parsed : null;
}

/** The shared outcome cache of the shield: one entry per repository (lowercase owner/repo), most recently used last.
 * clock: the time (ms) entries are measured by. */
export function createTriageBadgeCache({ttlMs = TRIAGE_BADGE_CACHE_MS, retryMs = TRIAGE_BADGE_RETRY_MS, maxEntries = TRIAGE_BADGE_CACHE_MAX,
  maxNegativeEntries, clock = Date.now} = {}) {
  const negMax = maxNegativeEntries ?? Math.min(maxEntries, 512);
  for (const [name, v] of [['ttlMs', ttlMs], ['retryMs', retryMs], ['maxEntries', maxEntries], ['maxNegativeEntries', negMax]]) {
    if (!Number.isSafeInteger(v) || v < 1) throw new TypeError(`${name} must be a positive integer`);
  }
  if (typeof clock !== 'function') throw new TypeError('clock must be a function');
  const entries = new Map();
  const negatives = new Map();
  const inflight = new Map();
  const freshIn = (map, key, now) => {
    const e = map.get(key);
    if (!e) return null;
    if (!(now >= e.at && now - e.at < e.keepMs)) {
      map.delete(key);
      return null;
    }
    map.delete(key);
    map.set(key, e);
    return e;
  };
  return {
    ttlMs, retryMs, clock,
    /** The entry for `key` if it is in flight or still fresh (moved to most recently used), else null (a stale one is
     * dropped). Positive counts and negative refusals keep separate bounds so 404 floods never evict valid counts. */
    peek(key) {
      const pending = inflight.get(key);
      if (pending) return pending;
      const now = clock();
      return freshIn(entries, key, now) ?? freshIn(negatives, key, now);
    },
    /** Starts `run` for `key` and keeps its outcome (a promise of {kind: 'counts', view} or {kind: 'unavailable',
     * status}), kept for keepMs(outcome) from when it settled. A run that fails with anything but a PilotError leaves
     * no entry, and its promise rejects. */
    begin(key, run, keepMs) {
      const entry = {at: clock(), keepMs: ttlMs, settled: false, promise: null};
      entry.promise = Promise.resolve().then(run).then(outcome => {
        try {
          const at = clock();
          const keep = keepMs(outcome);
          entry.at = at;
          entry.keepMs = keep;
          entry.settled = true;
          if (inflight.get(key) === entry) inflight.delete(key);
          const target = outcome?.kind === 'counts' ? entries : negatives;
          const other = outcome?.kind === 'counts' ? negatives : entries;
          const bound = outcome?.kind === 'counts' ? maxEntries : negMax;
          other.delete(key);
          target.delete(key);
          target.set(key, entry);
          while (target.size > bound) target.delete(target.keys().next().value);
          return outcome;
        } catch (err) {
          if (inflight.get(key) === entry) inflight.delete(key);
          entries.delete(key);
          negatives.delete(key);
          throw err;
        }
      }, error => {
        if (inflight.get(key) === entry) inflight.delete(key);
        throw error;
      });
      inflight.set(key, entry);
      while (inflight.size > maxEntries + negMax) inflight.delete(inflight.keys().next().value);
      return entry;
    },
    get size() { return entries.size + negatives.size + inflight.size; },
  };
}

// A triage's refusal as the shield shows it: a missing or private repository (repo_not_found, 404) or anything else
// GitHub did (its rate limit, 429; a failure, 502). Nothing of the refusal's text is kept.
const outcomeOfRefusal = error => ({kind: 'unavailable',
  status: error.code === 'repo_not_found' || error.status === 404 ? 404 : error.status === 429 ? 429 : 502});

function badgeAnswer(status, view, {isGitBillsHost, cacheable, retryAfterMs = null}) {
  const headers = cacheable ? TRIAGE_BADGE_HEADERS : {...TRIAGE_BADGE_HEADERS, 'Cache-Control': NO_STORE,
    ...(status === 429 ? {'Retry-After': String(Math.max(1, Math.ceil((retryAfterMs ?? TRIAGE_BADGE_RETRY_MS) / 1000)))} : {})};
  return {status, headers, body: renderTriageBadgeSvg(view, {isGitBillsHost})};
}

/**
 * GET /badge/triage/{owner}/{repo}.svg on the network: {status, headers, body}.
 *   repoInput  'owner/repo' as the path names it (each segment decoded); anything parseTriageRepo would refuse, trim or
 *              rewrite is a 400 `invalid repo` shield, no-store, with no GitHub read.
 *   cache      createTriageBadgeCache's.
 *   admit      called once before a triage starts ({invalid: false}) and before a 400 ({invalid: true}): the caller's
 *              budgets. A PilotError rate_limited it throws is a 429 `unavailable` shield with Retry-After, no-store.
 *   triage     body => a triage result ({repo, limit: TRIAGE_BADGE_LIMIT}): gitbills-triage.mjs triagePublicGithubRepo.
 * Answers: 200 counts (TRIAGE_BADGE_HEADERS); 404 `unavailable` for a missing or private repository (cacheable: the
 * same bytes for both); 429 and 502 `unavailable` for GitHub's rate limit and failures (no-store, kept server-side
 * TRIAGE_BADGE_RETRY_MS). A fresh entry is answered with no budget spent and no read.
 */
export async function triageBadgeResponse(repoInput, {cache, admit = () => {}, triage, isGitBillsHost = true} = {}) {
  const opts = {isGitBillsHost: isGitBillsHost !== false};
  const limitedAnswer = error => {
    if (!(error instanceof PilotError) || error.status !== 429) throw error;
    return badgeAnswer(429, UNAVAILABLE_VIEW, {...opts, cacheable: false, retryAfterMs: error.extra?.retry_after_ms});
  };
  const repo = strictBadgeRepo(repoInput);
  if (!repo) {
    try { admit({invalid: true}); } catch (error) { return limitedAnswer(error); }
    return badgeAnswer(400, INVALID_VIEW, {...opts, cacheable: false});
  }
  if (!cache || typeof cache.peek !== 'function' || typeof triage !== 'function') throw new TypeError('a badge cache and a triage function are required');
  let entry = cache.peek(repo.repo);
  if (!entry) {
    try { admit({invalid: false}); } catch (error) { return limitedAnswer(error); }
    entry = cache.begin(repo.repo, async () => {
      try {
        const result = await triage({repo: repo.display, limit: TRIAGE_BADGE_LIMIT});
        return {kind: 'counts', view: triageBadgeView(result?.summary)};
      } catch (error) {
        if (!(error instanceof PilotError)) throw error;
        return outcomeOfRefusal(error);
      }
    }, outcome => (outcome.kind === 'counts' || outcome.status === 404 ? cache.ttlMs : cache.retryMs));
  }
  const outcome = await entry.promise;
  if (outcome.kind === 'counts') return badgeAnswer(200, outcome.view, {...opts, cacheable: true});
  if (outcome.status === 404) return badgeAnswer(404, UNAVAILABLE_VIEW, {...opts, cacheable: true});
  const left = entry.settled ? entry.keepMs - (cache.clock() - entry.at) : cache.retryMs;
  return badgeAnswer(outcome.status, UNAVAILABLE_VIEW, {...opts, cacheable: false, retryAfterMs: Math.max(1000, left)});
}

/** GET /badge/triage/{owner}/{repo}.svg without the network: a 400 `invalid repo` shield, or a 503 `unavailable` one
 * (no-store), with no GitHub read. */
export function triageBadgeOfflineResponse(repoInput, {isGitBillsHost = true} = {}) {
  const opts = {isGitBillsHost: isGitBillsHost !== false, cacheable: false};
  return strictBadgeRepo(repoInput) ? badgeAnswer(503, UNAVAILABLE_VIEW, opts) : badgeAnswer(400, INVALID_VIEW, opts);
}
