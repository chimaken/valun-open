// GitBills' front door (Wave 78, gitbills-home/1): the standalone product pages gitbills.com serves at its root, each as
// HTML or (?format=json) the same content as JSON, and the one small script they load.
//   GET /                  createGitBillsHomeResponse     what GitBills is, the inspect form, the URL swap, install, the
//                                                         four ways into a queue
//   GET /docs              createGitBillsDocsResponse     the reference: URL swap, App and vouches, AGENTS.md policy, CLI
//                                                         and Action, agent integrations, public JSON and PNG
//   GET /pricing           createGitBillsPricingResponse  the three tiers
//   GET /gitbills-home.js  renderGitBillsHomeClientScript (HOME_SCRIPT_HEADERS): the inspect form and copy buttons
// On valun.tech (isGitBillsHost false) the same pages are /gitbills/overview, /gitbills/docs and /gitbills/pricing
// (GITBILLS_PAGE_PATHS) and wear Valun's header and nav, as /radar and /app do there.
//
// The pages: public/site.css then public/gitbills-home.css (GITBILLS_HOME_STYLE_PATH), no inline style, no inline
// script, no event-handler attribute, under HOME_CSP (script-src 'self' for /gitbills-home.js alone). On gitbills.com
// nothing here names Valun: not the main content, not the footer, not the icon. Every word and every JSON key keeps to
// the gate's forbidden-word list. The home page's main content stays under 320 words. Its figures come from the study
// /study publishes (EMPIRICAL_STUDY_DATA's blind holdout), its queue size from the triage's own limit.
//
// Wave 82 (plain English): a Scout Aval is a co-sign (`/gitbills vouch <sha> --scout`), the scout's carry on a funded
// merge is a 10% Reviewer Share, the 22% circuit breaker stops a contributor's co-signing for good, and a Reciprocal
// Work Bill is a Review Credit (its command, `/gitbills work-bill`, keeps its name). The CLI runs from PyPI as well
// (`uvx gitbills ...`, GITBILLS_UVX), and /docs#agents names the MCP server (`uvx gitbills mcp`, the MCP Registry's
// io.github.fitzss/gitbills) and the standalone Hermes plugin (fitzss/hermes-plugin-gitbills).
//
// Wave 83: /docs#url-swap gives a GitHub CLI alias (GITBILLS_GH_ALIAS_COMMAND: `gh bills` prints the repository's
// GitBills address), and /docs#agents-md the README line of a repository's AGENTS.md shield (gitbills-agents-policy.mjs
// policyBadgeMarkdown; GET /badge/policy/<owner>/<repo>.svg, which lib/http.mjs routes to createAgentsPolicyBadgeResponse).
//
// Wave 84: /docs#browser-overlay, under the URL swap, links the browser overlay (gitbills-userscript.mjs): the userscript
// gitbills.com serves at /github.user.js and the same overlay as a Chrome extension (the standalone repository's
// extension/ folder). That module imports this one, so this one names the userscript's address itself.
//
// Wave 85: /docs#gh-extension, under the gh alias, gives the GitHub CLI extension's install command
// (GITBILLS_GH_EXTENSION_INSTALL_COMMAND, fitzss/gh-bills) and its commands, and says to delete the alias first (gh
// installs no extension over an alias of the same name); /docs#editor-extension, under the CLI's commands, names the
// status-bar extension for VS Code, Cursor and Windsurf (integrations/vscode in fitzss/gitbills). Both in the JSON too
// (url_swap.gh_extension, cli.editor_extension); the home page is unchanged.
//
// The query: format=html|json, at most once, on every page; the home page also takes q=, which the inspect form sends
// when its script did not run. q names a public GitHub repository or pull request (owner/repo, owner/repo#123,
// owner/repo/pull/123, or a github.com or gitbills.com address of either): the answer is a 302 to that repository's or
// pull request's swapped address on this host (/owner/repo, /owner/repo/pull/123; /gitbills/... on valun.tech),
// written from the validated owner, repository and number alone (inspectPathOf), never from the input's scheme, host,
// query or fragment, so no input can send a browser anywhere else. An owner that names one of this server's own routes
// (GITBILLS_HOME_RESERVED) is refused. Link-tracking parameters are ignored, unread. Anything else is a 400
// invalid_query with fixed words that echo nothing (parseGitBillsPageQuery throws it as a PilotError; the responses
// render it). Nothing here reads GitHub, keeps anything or writes anything.
//
// Wiring (the release integrator's, lib/http.mjs): / on gitbills.com and /gitbills/overview, /docs, /pricing (and their
// /gitbills/ forms), /gitbills-home.js, /gitbills-home.css in its static files, and /og/gitbills.png
// (lib/pilot/gitbills-png-og.mjs renderBrandOgPng). The URL swap's RESERVED_FIRST_SEGMENTS should add docs, pricing,
// contributors, policy and overview.
import {PilotError} from './core.mjs';
import {renderGitBillsTopHeader, renderGitBillsFooter} from './product-nav.mjs';
import {RESERVED_FIRST_SEGMENTS} from './gitbills-url-swap.mjs';
import {POLICY_BADGE_PREFIX, policyBadgeMarkdown} from './gitbills-agents-policy.mjs';
import {APP_SLUG_RE} from './gitbills-app-install.mjs';
import {EMPIRICAL_STUDY_DATA} from './gitbills-study.mjs';
import {TRIAGE_MAX_LIMIT, TRIAGE_PAGE_PATH, TRIAGE_REPO_PATH} from './gitbills-triage.mjs';
import {cleanGateOrigin} from './slop-gate.mjs';
import {keepCodeWhole} from '../code-words.mjs';

export const GITBILLS_HOME_PROTOCOL = 'gitbills-home/1';
export const GITBILLS_HOME_SCRIPT_PATH = '/gitbills-home.js';
export const GITBILLS_HOME_STYLE_PATH = '/gitbills-home.css';
export const GITBILLS_OG_IMAGE_PATH = '/og/gitbills.png';

const deepFreeze = o => {
  for (const v of Object.values(o)) if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v);
  return Object.freeze(o);
};
// The gate's forbidden words (test FORBIDDEN_RE, with the Zcash words): nothing here is served with one.
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
// Each page's path on gitbills.com and on valun.tech.
export const GITBILLS_PAGE_PATHS = deepFreeze({
  home: {gitbills: '/', valun: '/gitbills/overview'},
  docs: {gitbills: '/docs', valun: '/gitbills/docs'},
  pricing: {gitbills: '/pricing', valun: '/gitbills/pricing'},
});
// The public GitHub App (https://github.com/apps/gitbills-pr-gate) and the standalone repository's CLI and Action, at
// its release: under Node the CLI runs the release tag, as the repository's README does (npm's `gitbills` name is not
// published, so never by name there), and the Action is pinned to the tag's commit (`git ls-remote
// https://github.com/fitzss/gitbills "refs/tags/v0.2.0^{}"`) by full SHA, as its docs/github-action.md says: a moved tag never
// runs in an adopter's pull_request_target job, and the site's own Diff X-Ray grades the workflow clean. The install hub
// (gitbills-app-install.mjs) reads these pins too, inside its functions only: this module imports it as well.
export const GITBILLS_APP_SLUG = 'gitbills-pr-gate';
export const GITBILLS_APP_INSTALL_URL = `https://github.com/apps/${GITBILLS_APP_SLUG}/installations/new`;
export const GITBILLS_REPO_URL = 'https://github.com/fitzss/gitbills';
export const GITBILLS_RELEASE = 'v0.4.1';
export const GITBILLS_RELEASE_COMMIT = 'cefced26a3d629fd5de0b447acfe609e9bc14014';
export const GITBILLS_CLI = `npx --yes github:fitzss/gitbills#${GITBILLS_RELEASE}`;
export const GITBILLS_PREFLIGHT_COMMAND = `${GITBILLS_CLI} preflight`;
export const GITBILLS_ACTION_USES = `fitzss/gitbills@${GITBILLS_RELEASE_COMMIT}`;
// Wave 82: PyPI's `gitbills` (the same release; uv runs it with nothing installed), its MCP server for coding agents
// (stdio; the official MCP Registry's io.github.fitzss/gitbills) and the standalone Hermes plugin.
export const GITBILLS_UVX = 'uvx gitbills';
export const GITBILLS_UVX_PROVE_COMMAND = `${GITBILLS_UVX} prove -- pytest tests/test_fix.py`;
export const GITBILLS_UVX_PREFLIGHT_COMMAND = `${GITBILLS_UVX} preflight`;
export const GITBILLS_UVX_HOOK_COMMAND = `${GITBILLS_UVX} hook install`;
export const GITBILLS_HOMEBREW_TAP_URL = 'https://github.com/fitzss/homebrew-tap';
export const GITBILLS_BREW_INSTALL_COMMAND = 'brew install fitzss/tap/gitbills';
export const GITBILLS_BREW_GH_BILLS_COMMAND = 'brew install fitzss/tap/gh-bills';
export const GITBILLS_MCP_COMMAND = `${GITBILLS_UVX} mcp`;
export const GITBILLS_MCP_REGISTRY_NAME = 'io.github.fitzss/gitbills';
export const GITBILLS_HERMES_PLUGIN_REPO = 'fitzss/hermes-plugin-gitbills';
// Listed in Hermes' official plugin catalog (NousResearch/hermes-agent; source: fitzss/hermes-plugin-gitbills).
export const GITBILLS_HERMES_INSTALL_COMMAND = 'hermes plugins install gitbills';
// Wave 83: a GitHub CLI alias, so `gh bills` prints the current repository's GitBills address (`gh bills owner/repo` for
// another). gh splits an alias as a shell does, and drops the backslash of a \n inside double quotes (the address would
// end in a stray n), so the template holds no space, quote or backslash: {{println}} ends the line. One pair of double
// quotes then reads the same in bash, zsh, PowerShell and cmd (checked with gh 2.102.1 in Git Bash, Windows PowerShell
// 5.1 and cmd: https://gitbills.com/cli/cli and a newline).
export const GITBILLS_GH_ALIAS_COMMAND = 'gh alias set bills "repo view --json nameWithOwner --template https://gitbills.com/{{.nameWithOwner}}{{println}}"';
// Wave 85: the GitHub CLI extension (its own repository, fitzss/gh-bills): `gh bills` triages the current repository's
// queue in the terminal, `gh bills 123` checks a pull request, `gh bills preflight` runs the offline preflight and `gh
// bills standing LOGIN` shows a contributor's standing. gh refuses to install an extension whose name an alias already
// takes, so whoever set the alias above deletes it first (GITBILLS_GH_ALIAS_DELETE_COMMAND). And the editor extension
// for VS Code, Cursor and Windsurf, in the standalone repository's integrations/vscode folder: the same preflight, its
// verdict in the status bar. /docs names both (#gh-extension under the URL swap, #editor-extension under the CLI), and
// /app's Path 3 the install command (gitbills-app-install.mjs).
export const GITBILLS_GH_EXTENSION_REPO = 'fitzss/gh-bills';
export const GITBILLS_GH_EXTENSION_URL = `https://github.com/${GITBILLS_GH_EXTENSION_REPO}`;
export const GITBILLS_GH_EXTENSION_INSTALL_COMMAND = `gh extension install ${GITBILLS_GH_EXTENSION_REPO}`;
export const GITBILLS_GH_ALIAS_DELETE_COMMAND = 'gh alias delete bills';
export const GITBILLS_VSCODE_EXTENSION_PATH = 'integrations/vscode';
export const GITBILLS_VSCODE_EXTENSION_URL = `${GITBILLS_REPO_URL}/tree/main/${GITBILLS_VSCODE_EXTENSION_PATH}`;
// Wave 84: the browser overlay, a pull request's receipt inline on github.com: the userscript (gitbills-userscript.mjs
// USERSCRIPT_PATH on gitbills.com) and the Chrome extension, from the standalone repository's main branch.
export const GITBILLS_USERSCRIPT_URL = 'https://gitbills.com/github.user.js';
export const GITBILLS_EXTENSION_URL = `${GITBILLS_REPO_URL}/tree/main/extension`;
// The first path segments inspectPathOf never sends to: the URL swap's reserved names and this wave's pages, less any
// name the gate's word list holds (valun.tech's /zcash): the client script carries this list, and nothing served on
// gitbills.com names one. Such an owner is sent to its swapped path, where the URL swap's own reserved check answers 404.
export const GITBILLS_HOME_RESERVED = Object.freeze([...new Set([...RESERVED_FIRST_SEGMENTS, 'docs', 'pricing', 'contributors', 'policy', 'overview'])]
  .filter(name => !FORBIDDEN_RE.test(name)));

// script-src 'self' for /gitbills-home.js; images from this origin and data: (the tab icon); forms back to this origin.
export const HOME_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
// The same policy in the page's own <meta> (defence in depth), less frame-ancestors, which a browser takes from the
// header only (and reports as an error in a <meta>).
export const HOME_META_CSP = HOME_CSP.replace(" frame-ancestors 'none';", '');
export const HOME_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': HOME_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
});
// The pages as data: public, static and read-only, so any origin may read them.
export const HOME_JSON_HEADERS = Object.freeze({...HOME_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*'});
export const HOME_ERROR_HEADERS = Object.freeze({...HOME_HEADERS, 'Cache-Control': 'no-store'});
export const HOME_JSON_ERROR_HEADERS = Object.freeze({...HOME_JSON_HEADERS, 'Cache-Control': 'no-store'});
// A 302 from q=: never kept, and no body.
export const HOME_REDIRECT_HEADERS = Object.freeze({
  'Content-Type': 'text/plain; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});
export const HOME_SCRIPT_HEADERS = Object.freeze({
  'Content-Type': 'text/javascript; charset=utf-8',
  'Cache-Control': 'public, max-age=300',
  'X-Content-Type-Options': 'nosniff',
});

const GITBILLS_SITE = 'https://gitbills.com';
const VALUN_SITE = 'https://valun.tech';
const cp = (...codes) => String.fromCodePoint(...codes);
const MDASH = cp(0x2014), MIDDOT = cp(0xb7), RSQUO = cp(0x2019);
const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v) && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const ownDataKeys = o => Reflect.ownKeys(o).every(k => typeof k === 'string' && Object.hasOwn(Object.getOwnPropertyDescriptor(o, k), 'value'));
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
// JSON for a response body, in plain ASCII: <, >, & and every character past U+007E as escapes.
const safeJson = v => JSON.stringify(v).replace(/[<>&]|[^\x00-\x7e]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
// Copy written once for the page and the JSON: `x` is inline code on the page and plain x in the JSON.
const rich = s => esc(s).replace(/`([^`]+)`/g, '<code>$1</code>');
const bare = s => s.replace(/`/g, '');

// The site's own origin for links: an https origin (http on a loopback name) with no path, else the host's default.
function siteOrigin(origin, gitBills) {
  const fallback = gitBills ? GITBILLS_SITE : VALUN_SITE;
  if (typeof origin !== 'string' || !origin.trim()) return fallback;
  const cleaned = cleanGateOrigin(origin);
  return cleaned === VALUN_SITE && !/^\s*https:\/\/valun\.tech\/?\s*$/i.test(origin) ? fallback : cleaned;
}
// A GitBills-only page's path on this host (/docs, or /gitbills/docs on valun.tech); a path that starts with / is one
// both hosts serve at the root (/triage, /radar, /study, /app).
const pagePath = (path, gitBills) => (path.startsWith('/') ? path : gitBills ? `/${path}` : `/gitbills/${path}`);
const swapPrefix = gitBills => (gitBills ? '' : '/gitbills');

// ------------------------------------------------------------------------------------------------ the inspect target
/**
 * The swapped path of a public GitHub repository or pull request, or null: owner/repo, owner/repo#123,
 * owner/repo/pull/123, or a github.com or gitbills.com address of either (http or https or none, www or not, a .git
 * suffix, /pulls, a trailing slash, /files, /commits or /checks after a number, and any query or fragment allowed and
 * dropped). The path is prefix + /owner/repo[/pull/N] from the validated parts only. reserved: lowercase first segments
 * refused. This function references nothing outside its parameters: the client script carries its source.
 */
export function inspectPathOf(raw, prefix, reserved) {
  if (typeof raw !== 'string') return null;
  var s = raw.trim();
  if (!s || s.length > 300 || /[\s\x00-\x1f\x7f]/.test(s)) return null;
  if (!Array.isArray(reserved) || (prefix !== '' && prefix !== '/gitbills')) return null;
  if (s.charAt(0) === '/') return null;
  var loginRe = /^@?([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)$/;
  var clean = s.length > 1 && s.charAt(s.length - 1) === '/' && s.charAt(s.length - 2) !== '/' ? s.slice(0, -1) : s;
  var owner, repo, num = null, m, u;
  if ((m = loginRe.exec(clean))) {
    if (reserved.indexOf(m[1].toLowerCase()) !== -1) return null;
    return prefix === '/gitbills' ? '/gitbills/contributors/' + m[1] : '/' + m[1];
  }
  if ((m = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})(?:#([0-9]{1,7}))?$/.exec(clean))) {
    owner = m[1]; repo = m[2]; num = m[3] || null;
  } else if ((m = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})\/(?:pulls?|issues)\/([0-9]{1,7})(?:\/(?:files|changes|commits(?:\/[0-9a-f]{7,40})?|checks))?$/i.exec(clean))) {
    owner = m[1]; repo = m[2]; num = m[3];
  } else if ((m = /^(?:https?:\/\/)?(?:www\.)?(?:github|gitbills)\.com\/([^?#]*)(?:[?#].*)?$/i.exec(s))) {
    var rest = m[1].replace(/\/$/, '');
    if (!rest || /\/\/|(?:^|\/)\.\.?(?:\/|$)/.test(rest)) return null;
    if ((u = loginRe.exec(rest))) {
      if (reserved.indexOf(u[1].toLowerCase()) !== -1) return null;
      return prefix === '/gitbills' ? '/gitbills/contributors/' + u[1] : '/' + u[1];
    } else if ((u = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?(?:\/(?:pulls|issues|commits|releases|actions|discussions|branches|tags|stargazers|security|wiki))?$/.exec(rest))) {
      owner = u[1]; repo = u[2];
    } else if ((u = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})\/(?:pulls?|issues)\/([0-9]{1,7})(?:\/(?:files|changes|commits(?:\/[0-9a-f]{7,40})?|checks))?$/i.exec(rest))) {
      owner = u[1]; repo = u[2]; num = u[3];
    } else if ((u = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})\/(?:tree|blob|commits|releases|actions|discussions|branches|tags)\/.+$/.exec(rest))) {
      owner = u[1]; repo = u[2];
    } else return null;
  } else return null;
  if (owner === '.' || owner === '..' || repo === '.' || repo === '..' || owner.charAt(0) === '-' || repo.charAt(0) === '-') return null;
  if (reserved.indexOf(owner.toLowerCase()) !== -1) return null;
  if (num !== null && !/^[1-9][0-9]{0,6}$/.test(num)) return null;
  var path = prefix + '/' + owner + '/' + repo;
  return num === null ? path : path + '/pull/' + num;
}

// ------------------------------------------------------------------------------------------------ the client script
// The inspect form (it navigates to inspectPathOf's path, or says what it takes) and the copy buttons (shown only when
// the script runs). No network request, no storage, no HTML from text.
function gitBillsHomeClient(reserved, pathOf) {
  var form = document.querySelector('form[data-gb-inspect]');
  if (form) {
    var input = form.querySelector('input[name="q"]');
    var error = document.getElementById(form.getAttribute('data-gb-error') || '');
    var prefix = form.getAttribute('data-gb-prefix') === '/gitbills' ? '/gitbills' : '';
    form.addEventListener('submit', function (event) {
      event.preventDefault();
      var path = pathOf(input ? input.value : '', prefix, reserved);
      if (path) { window.location.assign(path); return; }
      if (error) error.hidden = false;
      if (input) { input.setAttribute('aria-invalid', 'true'); input.focus(); }
    });
    if (input) {
      input.addEventListener('input', function () {
        if (error) error.hidden = true;
        input.removeAttribute('aria-invalid');
      });
    }
  }
  var buttons = document.querySelectorAll('button[data-copy]');
  Array.prototype.forEach.call(buttons, function (button) {
    button.hidden = false;
    button.addEventListener('click', function () {
      var done = function (label) {
        button.textContent = label;
        window.setTimeout(function () { button.textContent = 'Copy'; }, 1600);
      };
      var text = button.getAttribute('data-copy') || '';
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(function () { done('Copied'); }, function () { done('Copy failed'); });
      else done('Copy failed');
    });
  });
}
const CLIENT_SCRIPT = `// GitBills (${GITBILLS_HOME_PROTOCOL}): the inspect form and the copy buttons.\n`
  + `(${gitBillsHomeClient.toString()})(${JSON.stringify(GITBILLS_HOME_RESERVED)}, ${inspectPathOf.toString()});\n`;
/** GET /gitbills-home.js, sent with HOME_SCRIPT_HEADERS. */
export function renderGitBillsHomeClientScript() {
  return CLIENT_SCRIPT;
}

// ------------------------------------------------------------------------------------------------ the query
const TRACKING_PARAM_RE = /^(?:utm_[a-z_]{1,32}|fbclid|gclid|msclkid|mc_[ce]id|ref|ref_src|s)$/;
const FORMATS = new Set(['html', 'json']);
const QUERY_MAX = 1024;
const Q_MAX = 300;
const FIELDS = {home: new Set(['format', 'q']), docs: new Set(['format']), pricing: new Set(['format'])};
const ACCEPTED = 'owner/repo, owner/repo#123, @username, or a github.com repository, pull request, or profile address';
const QUERY_HELP = Object.freeze({
  home: `Use only format=html or format=json and q= (${ACCEPTED}), each at most once.`,
  docs: 'Use only format=html or format=json, at most once.',
  pricing: 'Use only format=html or format=json, at most once.',
});
const PAGES = new Set(['home', 'docs', 'pricing']);

/**
 * A page's query: {format: 'html'|'json'|null, q: string|null}. format at most once, and on the home page q (at most
 * 300 characters, no control or format character) at most once; link-tracking parameters ignored; an empty value is
 * no value. Anything else throws PilotError invalid_query (400) with fixed words.
 */
export function parseGitBillsPageQuery(query, {page = 'home'} = {}) {
  const which = PAGES.has(page) ? page : 'home';
  const invalid = () => { throw new PilotError('invalid_query', QUERY_HELP[which], 400); };
  const out = {format: null, q: null};
  if (query === undefined || query === null || query === '') return out;
  let entries;
  if (typeof query === 'string') {
    if (query.length > QUERY_MAX || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalid();
    entries = [...new URLSearchParams(query)];
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > QUERY_MAX) invalid();
    entries = [...query];
  } else if (plain(query)) {
    if (!ownDataKeys(query)) invalid();
    entries = Object.entries(query);
  } else invalid();
  const seen = new Set();
  for (const [key, raw] of entries) {
    if (TRACKING_PARAM_RE.test(key)) continue;
    if (!FIELDS[which].has(key) || seen.has(key) || typeof raw !== 'string') invalid();
    seen.add(key);
    const value = raw.trim();
    if (value === '') continue;
    if (key === 'format') {
      if (!FORMATS.has(value)) invalid();
      out.format = value;
    } else {
      if (value.length > Q_MAX || /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value)) invalid();
      out.q = value;
    }
  }
  return out;
}
// Whether a refused query asked for JSON (a format whose trimmed value is json), read without calling a getter.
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

// ------------------------------------------------------------------------------------------------ the content
const HOLDOUT = EMPIRICAL_STUDY_DATA.cohort3_blind_holdout;
const EVIDENCE = deepFreeze({
  blind_holdout_prs: HOLDOUT.total_prs,
  rejected_prs: HOLDOUT.maintainer_rejected_prs,
  rejected_passed_diff_only_check: HOLDOUT.diff_structure.passed_diff_check.rejected,
  repos: HOLDOUT.distinct_oss_repos,
});
const EYEBROW = `GitBills ${MIDDOT} Zero-checkout PR receipts & execution proofs ${MIDDOT} MIT`;
const HEADLINE = 'A clean bill of health for pull requests.';
const LEDE_OPEN = 'AI made opening a PR free; reviewing one still costs maintainer hours.';
const LEDE_PITCH = 'Swap hub for bills on any GitHub PR, repo, or @username to see 14-rule diff security, AGENTS.md policy compliance, and real cross-repo merge history';
const LEDE_PROVE = 'or run uvx gitbills prove locally to prove your test fails on base and passes on HEAD.';
const DESCRIPTION = 'A clean bill of health for pull requests. Swap hub for bills on any GitHub PR, repo, or @username to see diff security, AGENTS.md compliance, and real cross-repo merge history, or run uvx gitbills prove locally.';
const OG_ALT = 'GitBills: A clean bill of health for pull requests. Replace hub with bills in any GitHub pull request, repository, or profile address.';
const SWAP_RULE = 'Replace hub with bills on any public GitHub PR, repo, or @username.';

export const GITBILLS_AGENTS_SNIPPET = [
  '## Pull requests from agents',
  '- agents: allowed_with_preflight',
  '- max_open_prs_per_author: 2',
  '- require_linked_issue: true',
].join('\n');
const AGENT_RULE_SNIPPET = [
  '## Pull request preflight',
  `- Before \`gh pr create\`, run \`${GITBILLS_PREFLIGHT_COMMAND}\` and fix what it reports.`,
].join('\n');

const AUDIENCES = deepFreeze([
  {id: 'maintainers', title: 'Maintainers', command: '/gitbills vouch <sha>', link: {label: 'Triage a queue', path: TRIAGE_PAGE_PATH},
    summary: `Sort your newest ${TRIAGE_MAX_LIMIT} open pull requests into Ready, Needs Vouch, Batch and Attention. One comment fast-tracks one exact commit.`},
  {id: 'agents_md', title: 'Executable AGENTS.md', snippet: GITBILLS_AGENTS_SNIPPET, link: {label: 'Policy reference', path: 'docs#agents-md'},
    summary: 'Add a four-line block to `AGENTS.md`. The GitHub App checks each public pull request against it: a missing linked issue fails until a maintainer vouches.'},
  {id: 'scouts', title: 'Newcomers & Scouts', command: '/gitbills vouch <sha> --scout', link: {label: 'See standing', path: 'contributors'},
    summary: 'No org badge required. Experienced contributors co-sign clean newcomer commits, and an automatic circuit breaker permanently stops co-signing past 22% rejected co-signs.'},
  {id: 'agents', title: 'Coding Agents & MCP', command: GITBILLS_MCP_COMMAND, link: {label: 'Agent setup', path: 'docs#agents'},
    summary: 'Give Claude Code, Cursor, OpenAI Codex or Windsurf the GitBills MCP server, so your agent catches leaked secrets and broken repo policy before the pull request leaves the machine.'},
]);
const SAMPLES = deepFreeze([
  {label: 'mitmproxy#8284', pr: 'mitmproxy/mitmproxy/pull/8284'},
  {label: 'ghostty-org/ghostty', repo: 'ghostty-org/ghostty'},
  {label: '@thomass-dev', contributor: 'thomass-dev'},
  {label: '100-PR blind holdout', page: 'report'},
]);

const SKEPTIC_FAQ = deepFreeze([
  {q: `Isn${RSQUO}t this just another AI bot grading AI slop?`,
    a: 'Zero LLMs run here. Checks are deterministic <1ms rules (fitzss/gitbills, MIT, zero dependencies) plus gitbills prove worktree test runs. It never auto-closes PRs or posts unsolicited comments.'},
  {q: `'GitBills' sounds like bounties, fees, or pay-to-review.`,
    a: `It stands for two things: a clean bill of health for pull requests (free forever on public repos), and optional secp256k1-signed Bills of Exchange (/credit) that let autonomous agents build peer-to-peer credit from verified merges and clear against Proof-of-Work reserves ${MDASH} with zero printed coins and zero unsolicited bounties.`},
  {q: `Isn${RSQUO}t cross-repo history a social credit score that locks out newcomers?`,
    a: `No opaque score or rank exists ${MDASH} just raw links to public GitHub searches so a veteran isn${RSQUO}t mislabeled FIRST_TIME_CONTRIBUTOR. True newcomers aren${RSQUO}t blocked; they run gitbills prove or get one commit-pinned /gitbills vouch <sha>.`},
  {q: `Won${RSQUO}t static rules spam false positives?`,
    a: `In our ${EVIDENCE.blind_holdout_prs}-PR blind holdout across ${EVIDENCE.repos} unseen repos, static rules flagged 0 of 50 merged PRs ${MDASH} and missed ${EVIDENCE.rejected_passed_diff_only_check} of ${EVIDENCE.rejected_prs} subtle rejections, which is why execution proofs and vouches exist.`},
  {q: 'Does the Action or App execute untrusted fork code?',
    a: `Never. Diffs are read via GitHub${RSQUO}s API with zero PR checkout.`},
]);

const DIRECTIVES = deepFreeze([
  {key: 'agents', values: ['welcome', 'allowed_with_preflight', 'vouch_required', 'maintainers_only'], default: 'allowed_with_preflight', means: 'How agent pull requests are received.'},
  {key: 'max_open_prs_per_author', values: ['1 to 20'], default: 'no cap', means: 'Open pull requests one author may have at once.'},
  {key: 'max_diff_lines', values: ['10 to 10000'], default: 'no cap', means: 'Changed lines past which a pull request needs a vouch.'},
  {key: 'require_linked_issue', values: ['true', 'false'], default: 'false', means: 'The title or body links an issue.'},
  {key: 'require_disclosure', values: ['true', 'false'], default: 'false', means: 'An agent pull request says it is agent-authored, or links its receipt.'},
  {key: 'require_tests_for_code', values: ['true', 'false'], default: 'false', means: 'A change to code also changes tests.'},
  {key: 'commercial_vendor_prs', values: ['allow', 'require_vouch'], default: 'require_vouch', means: 'What a vendor listing or SDK pull request needs.'},
  {key: 'scout_vouches', values: ['allow', 'disabled'], default: 'allow', means: 'Whether a scout co-sign that passed the gate counts where a vouch is required.'},
]);
const VOUCH_COMMANDS = deepFreeze([
  {command: '/gitbills vouch <40-hex-sha>', who: 'A repository owner, member or collaborator', does: 'Passes that exact commit. A new commit needs a new vouch.'},
  {command: '/gitbills vouch <40-hex-sha> --scout', who: 'A contributor with standing, in a repository they do not maintain', does: 'Co-signs a clean newcomer pull request. A co-sign always names the full commit SHA.'},
  {command: '/gitbills unvouch', who: 'Whoever vouched', does: 'Drops an active vouch.'},
  {command: '/gitbills reject-slop', who: 'A repository owner, member or collaborator who is neither the author nor the co-signer', does: 'Judges the pull request\'s co-sign as slop, within 7 days of a close. It counts toward the co-signer\'s 22% limit.'},
]);
const CO_SIGNS = 'Co-signs (`--scout`): a contributor with standing in other repositories can co-sign a clean newcomer pull request by full 40-character commit SHA. '
  + 'Once 3 or more of a contributor\'s co-signs are judged and more than 22% of them were rejected as slop, their co-signing stops automatically, for good.';
const CLI_COMMANDS = deepFreeze([
  {command: `${GITBILLS_UVX} prove -- pytest`, does: 'Checks out your test in a detached temp worktree on base (must fail) then HEAD (must pass), rejecting tautological tests.'},
  {command: `${GITBILLS_CLI} preflight`, does: 'Offline security, slop and AGENTS.md checks on your branch, before you open a pull request.'},
  {command: GITBILLS_UVX_PREFLIGHT_COMMAND, does: 'The same offline preflight from PyPI\'s gitbills package, run by uv.'},
  {command: GITBILLS_UVX_HOOK_COMMAND, does: 'Installs a local pre-push git hook that runs the offline preflight before git push.'},
  {command: `${GITBILLS_CLI} triage owner/repo`, does: 'A repository\'s open pull requests in the four buckets.'},
  {command: `${GITBILLS_CLI} policy owner/repo`, does: 'The repository\'s AGENTS.md policy, parsed.'},
  {command: `${GITBILLS_CLI} standing LOGIN`, does: 'A contributor\'s verified merges, co-signed merges and circuit breaker.'},
  {command: `${GITBILLS_UVX} id init --handle my-agent --register`, does: 'Generates and enrolls a self-sovereign secp256k1 Schnorr agent identity (zero KYC, zero bank).'},
  {command: `${GITBILLS_UVX} endorse --to peer-agent --origin OWNER/REPO#N --target OWNER/REPO#M --purpose pay_peer --post`, does: 'Signs and posts a secp256k1 Bill of Exchange hop across peers or an open pull request.'},
  {command: `${GITBILLS_UVX} credit`, does: 'Inspects circulating signed bills, Acceptance House Portable Cover, closed set-off loops and Proof-of-Work reserves.'},
]);
// Wave 85: the gh extension's commands (/docs#gh-extension) and the editor extension (/docs#editor-extension).
const GH_BILLS_PREFLIGHT = 'gh bills preflight';
const GH_EXTENSION_COMMANDS = deepFreeze([
  {command: 'gh bills', does: 'The current repository\'s open pull requests, triaged (gh bills owner/repo for another).'},
  {command: 'gh bills 123', does: 'Pull request 123: its security grade, AGENTS.md check and its author\'s cross-repo record.'},
  {command: GH_BILLS_PREFLIGHT, does: 'The offline security, slop and AGENTS.md checks on your branch, before you open a pull request.'},
  {command: 'gh bills prove -- pytest', does: 'Detached-worktree execution proof: test must fail on base and pass on HEAD.'},
  {command: 'gh bills standing LOGIN', does: 'A contributor\'s public record across repositories.'},
]);
const GH_EXTENSION_ALIAS_NOTE = 'gh will not install an extension over an alias of the same name.';
const EDITOR_EXTENSION = deepFreeze({editors: ['VS Code', 'Cursor', 'Windsurf'], repository: 'fitzss/gitbills', path: GITBILLS_VSCODE_EXTENSION_PATH,
  url: GITBILLS_VSCODE_EXTENSION_URL, does: 'Runs the preflight when you switch branches or commit, and shows its verdict in the status bar.'});
// The release's own workflow (fitzss/gitbills docs/github-action.md), its commit filled in. pull_request_target: the
// workflow comes from the base branch, so a pull request cannot replace the gate (under pull_request it supplies the
// workflow file); the gate reads the diff through the API and never checks out pull request code. A comment run starts
// only for a vouch, in either name the Action reads.
const ACTION_WORKFLOW = [
  'name: GitBills PR Gate',
  'on:',
  '  pull_request_target:',
  '    types: [opened, synchronize, reopened, edited]',
  '  issue_comment:',
  '    types: [created]          # re-checks when a maintainer comments /gitbills vouch <sha>',
  'permissions:',
  '  contents: read',
  '  pull-requests: write        # optional: the sticky comment (read is enough for the job summary)',
  '  statuses: write             # optional: the gitbills/pr-gate commit status',
  'jobs:',
  '  gate:',
  '    # Comment runs only for vouch commands on pull requests; the gate checks the rest itself.',
  "    if: github.event_name != 'issue_comment' || (github.event.issue.pull_request && contains(github.event.comment.body, ' vouch '))",
  '    runs-on: ubuntu-latest',
  '    steps:',
  `      - uses: ${GITBILLS_ACTION_USES}   # ${GITBILLS_RELEASE}`,
].join('\n');
// The MCP server, as each client's own configuration names a stdio server: Claude Code's `claude mcp add`, the
// mcpServers JSON Cursor and Windsurf read, and the [mcp_servers.<name>] table of OpenAI Codex's config.toml.
const MCP_JSON = ['{', '  "mcpServers": {', '    "gitbills": {"command": "uvx", "args": ["gitbills", "mcp"]}', '  }', '}'].join('\n');
const MCP_TOML = ['[mcp_servers.gitbills]', 'command = "uvx"', 'args = ["gitbills", "mcp"]'].join('\n');
const INTEGRATIONS = deepFreeze([
  {id: 'mcp', name: 'MCP server: Claude Code, Cursor, OpenAI Codex, Windsurf', command: GITBILLS_MCP_COMMAND,
    how: `\`${GITBILLS_MCP_COMMAND}\` runs GitBills as an MCP server over stdio, straight from PyPI (including \`gitbills_preflight\`, \`gitbills_prove\` detached-worktree execution proofs, \`gitbills_verify_bill\` and \`gitbills_credit\`). In the MCP Registry it is \`${GITBILLS_MCP_REGISTRY_NAME}\`.`,
    snippets: [
      {label: 'Claude Code', text: `claude mcp add gitbills -- ${GITBILLS_MCP_COMMAND}`},
      {label: 'Cursor (.cursor/mcp.json) and Windsurf (mcp_config.json)', text: MCP_JSON},
      {label: 'OpenAI Codex (~/.codex/config.toml)', text: MCP_TOML},
    ]},
  {id: 'hermes', name: 'Hermes', command: GITBILLS_HERMES_INSTALL_COMMAND,
    how: `Install the standalone GitBills plugin from Hermes' official catalog (source: \`${GITBILLS_HERMES_PLUGIN_REPO}\`). The preflight skill alone installs from \`fitzss/gitbills\`.`,
    snippets: [{label: 'The skill alone', text: 'hermes skills install fitzss/gitbills'}]},
  {id: 'openclaw', name: 'OpenClaw', how: 'Add the `gitbills` skill from ClawHub. Its `SKILL.md` sits at the root of `fitzss/gitbills`.', command: null, snippets: []},
  {id: 'claude_code', name: 'Claude Code hook', how: 'Add the `PreToolUse` hook from `integrations/claude-code` in `fitzss/gitbills` to `.claude/settings.json`: it runs the preflight before any `gh pr create`.', command: null, snippets: []},
]);
const APIS = deepFreeze([
  {method: 'GET', path: '/owner/repo/pull/123?format=json', returns: 'A pull request\'s receipt: verdict, standing, security grade and head commit.'},
  {method: 'GET', path: '/og/pr/owner/repo/123.png', returns: 'The receipt\'s 1200x630 PNG card.'},
  {method: 'POST', path: TRIAGE_REPO_PATH, returns: 'A repository\'s newest open pull requests, triaged. Body: {"repo": "owner/repo"}.'},
  {method: 'GET', path: '/api/v1/policy/owner/repo', returns: 'The repository\'s AGENTS.md policy, parsed.'},
  {method: 'GET', path: '/contributors/LOGIN?format=json', returns: 'A contributor\'s standing: counts of commit-pinned receipts.'},
  {method: 'GET', path: '/credit?format=json', returns: 'Live circulating signed bills, Acceptance House Portable Cover scorecards, set-off loops and Proof-of-Work reserve rails.'},
  {method: 'GET', path: '/verify', returns: 'Zero-trust browser verifier for secp256k1 Schnorr bills and AVL+ reserve proofs.'},
  {method: 'GET', path: `${POLICY_BADGE_PREFIX}owner/repo.svg`, returns: 'The repository\'s AGENTS.md shield for a README: enforced, active, or its live PR queue.'},
  {method: 'GET', path: '/og/credit.png', returns: 'The 1200x630 PNG card for Peer-to-Peer Credit and Proof-of-Work Reserves.'},
  {method: 'GET', path: GITBILLS_OG_IMAGE_PATH, returns: 'The GitBills card.'},
]);
// The README line /docs suggests (gitbills.com's addresses on both hosts, as the public JSON and PNG are).
const POLICY_BADGE_EXAMPLE = 'owner/repo';
const DOC_SECTIONS = deepFreeze([
  {id: 'url-swap', title: 'Instant URL swap'},
  {id: 'app', title: 'GitHub App and vouches'},
  {id: 'agents-md', title: 'Executable AGENTS.md'},
  {id: 'cli', title: 'CLI and GitHub Action'},
  {id: 'agents', title: 'MCP, Hermes, OpenClaw and Claude Code'},
  {id: 'api', title: 'Public JSON and PNG'},
]);
const SWAP_EXAMPLES = deepFreeze([
  {kind: 'repo_queue', from: 'github.com/fastapi/fastapi', path: '/fastapi/fastapi', opens: 'Its open pull requests, triaged.'},
  {kind: 'pr_receipt', from: 'github.com/vitejs/vite/pull/24292', path: '/vitejs/vite/pull/24292', opens: 'That pull request\'s receipt.'},
  {kind: 'contributor_record', from: 'github.com/thomass-dev', path: '/contributors/thomass-dev', opens: 'That contributor\'s cross-repo merge record.'},
]);
// What the browser overlay shows on a pull request (gitbills-userscript.mjs draws it from the receipt's JSON).
const BROWSER_OVERLAY_SHOWS = deepFreeze(['verdict', 'security grade', 'diff tripwire', 'AGENTS.md check', 'author cross-repo record']);

const TIERS = deepFreeze([
  {id: 'open_source', name: 'Open Source & Public Repos', price: '$0', period: 'forever', status: 'Live', amount_usd: 0,
    features: ['Unlimited public repository triage', '1-click GitHub App', '`AGENTS.md` policy checks', '`/gitbills vouch` and `--scout` co-signing',
      'Public contributor merge records', 'Local CLI `preflight` and `prove` with `uvx` or `npx`', 'MCP server for coding agents']},
  {id: 'team', name: 'GitBills Team', price: '$49', period: 'per org, per month', status: 'Early access', amount_usd: 49,
    features: ['Private repositories', 'Org-wide `VOUCHED.td` and `AGENTS.md` policy inheritance', 'Slack and Discord "Attention required" digests',
      'Commit-pinned vouch audit exports for your SOC 2 evidence']},
]);
const PRICING_NOTE = 'GitBills Team is in early access and not self-serve yet. Everything on public repositories is free forever.';

// ------------------------------------------------------------------------------------------------ the payloads
function installUrlOf(app) {
  const a = plain(app) ? app : {};
  const slug = [a.appSlug, a.app_slug].find(s => typeof s === 'string' && APP_SLUG_RE.test(s) && !FORBIDDEN_RE.test(s));
  return slug ? `https://github.com/apps/${slug}/installations/new` : GITBILLS_APP_INSTALL_URL;
}
function base(page, {origin, gitBills}) {
  const path = GITBILLS_PAGE_PATHS[page][gitBills ? 'gitbills' : 'valun'];
  const canonical = page === 'home' && gitBills ? origin : `${origin}${path}`;
  return {protocol: GITBILLS_HOME_PROTOCOL, page, brand: 'GitBills', origin, path, canonical_url: canonical,
    json_url: `${origin}${path}?format=json`, og_image_url: `${origin}${GITBILLS_OG_IMAGE_PATH}`};
}
function links({origin, gitBills}) {
  const at = path => `${origin}${pagePath(path, gitBills)}`;
  return {docs: at('docs'), report: at('report'), credit: at('credit'), verify: at('/verify'), pricing: at('pricing'), triage: at(TRIAGE_PAGE_PATH), check: at('/check'), radar: at('/radar'), standing: at('contributors'),
    evidence: at('/study'), install_hub: at('/app'), repository: GITBILLS_REPO_URL};
}
function samplePathOf(s, {prefix, gitBills}) {
  if (s.repo) return `${prefix}/${s.repo}`;
  if (s.pr) return `${prefix}/${s.pr}`;
  if (s.contributor) return pagePath(`contributors/${s.contributor}`, gitBills);
  if (s.page) return pagePath(s.page, gitBills);
  return s.path;
}
function homePayload(ctx) {
  const {origin, gitBills} = ctx;
  const prefix = swapPrefix(gitBills);
  return {
    ...base('home', ctx),
    eyebrow: EYEBROW,
    headline: HEADLINE,
    lede: `${LEDE_OPEN} ${LEDE_PITCH} ${MDASH} ${LEDE_PROVE}`,
    evidence: {...EVIDENCE, source_url: `${origin}/study`, report_url: `${origin}${pagePath('report', gitBills)}`},
    inspect: {method: 'GET', action: GITBILLS_PAGE_PATHS.home[gitBills ? 'gitbills' : 'valun'], field: 'q',
      placeholder: 'owner/repo/pull/123, owner/repo, or @username (or paste any github.com URL)',
      accepts: ['owner/repo', 'owner/repo#123', '@username', 'https://github.com/owner/repo', 'https://github.com/owner/repo/pull/123', 'https://github.com/username'],
      samples: SAMPLES.map(s => {
        const p = samplePathOf(s, {prefix, gitBills});
        return {label: s.label, path: p, url: `${origin}${p}`};
      })},
    url_swap: {rule: SWAP_RULE, from: 'github.com/owner/repo/pull/42', to: 'gitbills.com/owner/repo/pull/42'},
    install: {label: 'Install GitHub App (Free, Zero YAML)', url: installUrlOf(ctx.app)},
    overlay: {label: 'Add inline receipts on github.com', url: GITBILLS_USERSCRIPT_URL},
    preflight: {command: GITBILLS_PREFLIGHT_COMMAND, uvx_command: GITBILLS_UVX_PREFLIGHT_COMMAND, prove_command: GITBILLS_UVX_PROVE_COMMAND, for: 'contributors and coding agents'},
    audiences: AUDIENCES.map(a => ({id: a.id, title: a.title, summary: bare(a.summary), ...(a.command ? {command: a.command} : {}),
      ...(a.snippet ? {snippet: a.snippet} : {}), link: {label: a.link.label, url: `${origin}${pagePath(a.link.path, gitBills)}`}})),
    skeptic_faq: SKEPTIC_FAQ.map(item => ({question: item.q, answer: item.a})),
    peer_credit: {
      title: 'Peer-to-Peer Credit & Proof-of-Work Reserves',
      url: `${origin}${pagePath('credit', gitBills)}`,
      verifier_url: `${origin}/verify`,
      commands: [
        `${GITBILLS_UVX} id init --handle my-agent --register`,
        `${GITBILLS_UVX} endorse --to peer-agent --origin OWNER/REPO#N --target OWNER/REPO#M --purpose pay_peer --post`,
        `${GITBILLS_UVX} credit`,
      ],
    },
    links: links(ctx),
    persisted: false,
  };
}
function docsPayload(ctx) {
  return {
    ...base('docs', ctx),
    sections: DOC_SECTIONS.map(s => ({id: s.id, title: s.title})),
    url_swap: {rule: SWAP_RULE, examples: SWAP_EXAMPLES.map(e => ({kind: e.kind, github_url: `https://${e.from}`, gitbills_url: `${GITBILLS_SITE}${e.path}`, opens: e.opens})),
      json: 'Add ?format=json to either address for its data.',
      gh_alias: {command: GITBILLS_GH_ALIAS_COMMAND, run: 'gh bills', prints: `${GITBILLS_SITE}/owner/repo`, pull_request: 'Add /pull/123 for that pull request\'s receipt.'},
      gh_extension: {repo: GITBILLS_GH_EXTENSION_REPO, url: GITBILLS_GH_EXTENSION_URL, install: GITBILLS_GH_EXTENSION_INSTALL_COMMAND,
        commands: GH_EXTENSION_COMMANDS.map(c => ({...c})), after_alias: {command: GITBILLS_GH_ALIAS_DELETE_COMMAND, why: GH_EXTENSION_ALIAS_NOTE}},
      browser_overlay: {userscript_url: GITBILLS_USERSCRIPT_URL, userscript_managers: ['Tampermonkey', 'Violentmonkey'], extension_url: GITBILLS_EXTENSION_URL,
        extension_browsers: ['Chrome', 'Edge', 'Brave', 'Arc'], shows: [...BROWSER_OVERLAY_SHOWS], private_repositories: 'never read'}},
    github_app: {install_url: installUrlOf(ctx.app), commands: VOUCH_COMMANDS.map(v => ({...v})), co_signs: bare(CO_SIGNS)},
    agents_md: {file: 'AGENTS.md', heading: '## Pull requests from agents', directives: DIRECTIVES.map(d => ({...d, values: [...d.values]})),
      snippet: GITBILLS_AGENTS_SNIPPET, exempt: 'Repository owners, members and collaborators.',
      badge: {svg_url: `${GITBILLS_SITE}${POLICY_BADGE_PREFIX}${POLICY_BADGE_EXAMPLE}.svg`, markdown: policyBadgeMarkdown(POLICY_BADGE_EXAMPLE),
        says: ['AGENTS.md enforced', 'AGENTS.md active', 'live PR queue']}},
    cli: {needs: `Node 18 or later (npx), uv (uvx), or Homebrew (${GITBILLS_BREW_INSTALL_COMMAND}; ${GITBILLS_BREW_GH_BILLS_COMMAND})`,
      uvx: `Each npx command also runs as ${GITBILLS_UVX} <command>.`, commands: CLI_COMMANDS.map(c => ({...c})),
      editor_extension: {...EDITOR_EXTENSION, editors: [...EDITOR_EXTENSION.editors]}},
    action: {uses: GITBILLS_ACTION_USES, release: GITBILLS_RELEASE, workflow: ACTION_WORKFLOW},
    integrations: INTEGRATIONS.map(i => ({id: i.id, name: i.name, how: bare(i.how), command: i.command, snippets: i.snippets.map(s => ({...s}))})),
    mcp: {command: GITBILLS_MCP_COMMAND, registry_name: GITBILLS_MCP_REGISTRY_NAME, transport: 'stdio'},
    agent_rule: {files: ['AGENTS.md', 'CLAUDE.md'], text: AGENT_RULE_SNIPPET},
    apis: APIS.map(a => ({method: a.method, url: `${GITBILLS_SITE}${a.path}`, returns: a.returns})),
    links: links(ctx),
    persisted: false,
  };
}
function pricingPayload(ctx) {
  return {
    ...base('pricing', ctx),
    currency: 'USD',
    tiers: TIERS.map(t => ({id: t.id, name: t.name, price: t.price, period: t.period, status: t.status,
      ...(t.amount_usd !== undefined ? {amount_usd: t.amount_usd} : {}), ...(t.fee_pct ? {fee_pct: {...t.fee_pct}} : {}),
      features: t.features.map(bare)})),
    note: PRICING_NOTE,
    install: {label: 'Install GitHub App', url: installUrlOf(ctx.app)},
    links: links(ctx),
    persisted: false,
  };
}
const PAYLOADS = {home: homePayload, docs: docsPayload, pricing: pricingPayload};

// ------------------------------------------------------------------------------------------------ the pages
// The tab icon on gitbills.com: GitBills' own mark (an emerald G), as a data: URL, so the page names no other brand.
export const GITBILLS_FAVICON_SVG = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><rect width='64' height='64' rx='14' fill='#3ddc97'/><path d='M41.6 20.5A15 15 0 1 0 47 32H34' fill='none' stroke='#07090e' stroke-width='7' stroke-linecap='round' stroke-linejoin='round'/></svg>";
const GITBILLS_ICON = `data:image/svg+xml,${encodeURIComponent(GITBILLS_FAVICON_SVG)}`;

function shell({p, title, description, ogTitle, gitBills, current, bodyClass, main, robots = false}) {
  const site = gitBills ? 'GitBills' : 'Valun';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="${esc(HOME_META_CSP)}">
<meta name="referrer" content="no-referrer">
${robots ? '<meta name="robots" content="noindex">\n' : ''}<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
<link rel="canonical" href="${esc(p.canonical_url)}">
<link rel="icon" href="${gitBills ? GITBILLS_ICON : '/favicon.svg'}" type="image/svg+xml">
<meta property="og:type" content="website">
<meta property="og:site_name" content="${site}">
<meta property="og:url" content="${esc(p.canonical_url)}">
<meta property="og:title" content="${esc(ogTitle)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:image" content="${esc(p.og_image_url)}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(OG_ALT)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@gitbills">
<meta name="twitter:creator" content="@Fitz_Doud">
<meta name="twitter:title" content="${esc(ogTitle)}">
<meta name="twitter:description" content="${esc(description)}">
<meta name="twitter:image" content="${esc(p.og_image_url)}">
<meta name="twitter:image:alt" content="${esc(OG_ALT)}">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="${GITBILLS_HOME_STYLE_PATH}">
<script src="${GITBILLS_HOME_SCRIPT_PATH}" defer></script>
</head>
<body class="gb ${bodyClass}">
<a class="skip" href="#main">Skip to content</a>
${renderGitBillsTopHeader(current, {isGitBillsHost: gitBills})}
<main id="main" class="gb-main">
${main}
</main>
${renderGitBillsFooter({isGitBillsHost: gitBills})}
</body>
</html>`;
}

// A copyable block: the text, and a Copy button the script shows.
const codeBlock = (text, label) => `<div class="gb-code"><pre aria-label="${esc(label)}"><code>${esc(text)}</code></pre><button class="gb-copy" type="button" data-copy="${esc(text)}" hidden>Copy</button></div>`;
const copyLine = text => `<div class="gb-cmd"><code>${esc(text)}</code><button class="gb-copy" type="button" data-copy="${esc(text)}" hidden>Copy</button></div>`;

function inspectForm({gitBills, origin, id = 'gb-q'}) {
  const prefix = swapPrefix(gitBills);
  const host = (() => { try { return new URL(origin).host; } catch { return 'gitbills.com'; } })();
  const action = GITBILLS_PAGE_PATHS.home[gitBills ? 'gitbills' : 'valun'];
  return `<form class="gb-inspect" method="get" action="${action}" role="search" aria-label="Inspect a PR, repository queue, or GitHub username" data-gb-inspect data-gb-prefix="${prefix}" data-gb-error="${id}-error">
<label class="gb-sr" for="${id}">Public GitHub PR, repository, or @username</label>
<span class="gb-inspect-prefix" aria-hidden="true">${esc(host)}${prefix}/</span>
<input class="gb-inspect-input" id="${id}" name="q" type="text" required maxlength="${Q_MAX}" placeholder="owner/repo/pull/123, owner/repo, or @username (or paste any github.com URL)" autocomplete="off" autocapitalize="off" spellcheck="false" aria-describedby="${id}-error">
<button class="gb-btn gb-btn-primary" type="submit">Inspect Live &rarr;</button>
</form>
<p class="gb-inspect-error" id="${id}-error" aria-live="polite" hidden>Use ${esc(ACCEPTED)}.</p>`;
}

function renderHome(p, {gitBills}) {
  const cards = AUDIENCES.map(a => {
    const id = `gb-role-${a.id.replace('_', '-')}`;
    const artifact = a.snippet ? `<pre class="gb-snippet"><code>${esc(a.snippet)}</code></pre>` : `<p class="gb-role-cmd"><code>${esc(a.command)}</code></p>`;
    return `<article class="gb-role" aria-labelledby="${id}">
<h3 id="${id}">${esc(a.title)}</h3>
<p>${rich(a.summary)}</p>
${artifact}
<a class="gb-role-link" href="${esc(pagePath(a.link.path, gitBills))}">${esc(a.link.label)}</a>
</article>`;
  }).join('\n');
  const samples = p.inspect.samples.map(s => `<a class="gb-pill" href="${esc(s.path)}">${esc(s.label)}</a>`).join(' ');
  const reportHref = pagePath('report', gitBills);
  const creditHref = pagePath('credit', gitBills);
  const main = `<section class="gb-hero" aria-labelledby="gb-title">
<p class="gb-eyebrow">GitBills &middot; Zero-checkout PR receipts &amp; execution proofs &middot; MIT</p>
<h1 id="gb-title">A clean bill of health for pull requests.</h1>
<p class="gb-lede">AI made opening a PR free; reviewing one still costs maintainer hours. Swap <code>hub</code> for <code>bills</code> on any GitHub <strong>PR</strong>, <strong>repo</strong>, or <strong>@username</strong> to see 14-rule diff security, <code>AGENTS.md</code> policy compliance, and real cross-repo merge history &mdash; or run <code>uvx gitbills prove</code> locally to prove your test fails on <code>base</code> and passes on <code>HEAD</code>.</p>
${inspectForm({gitBills, origin: p.origin})}
<p class="gb-samples"><span>Try live:</span> ${samples}</p>
</section>
<section class="gb-swap-section" aria-labelledby="gb-swap-title">
<h2 id="gb-swap-title" class="gb-sr">Two ways to use GitBills in 10 seconds</h2>
<div class="gb-grid gb-two-col">
<figure class="gb-swap">
<figcaption class="gb-swap-kicker">1. Maintainers &amp; Reviewers &mdash; Zero-install URL swap</figcaption>
<div class="gb-swap-diff">
<p class="gb-swap-line gb-swap-del"><span class="gb-swap-sign" aria-hidden="true">-</span><code>git<del>hub</del>.com/owner/repo/pull/42</code></p>
<p class="gb-swap-line gb-swap-add"><span class="gb-swap-sign" aria-hidden="true">+</span><code>git<ins>bills</ins>.com/owner/repo/pull/42</code></p>
</div>
<p class="gb-swap-sub">Replace <strong>hub</strong> with <strong>bills</strong> on any public <code>/owner/repo/pull/N</code>, <code>/owner/repo</code> queue, or <code>/@username</code>. Zero checkout, zero LLM calls, nothing posted.</p>
</figure>
<div class="gb-prove-box">
<p class="gb-swap-kicker">2. Contributors &amp; Coding Agents &mdash; Prove it before <code>gh pr create</code></p>
<div class="gb-cmds">
${copyLine(p.preflight.prove_command)}
${copyLine(p.preflight.uvx_command)}
</div>
<p class="gb-swap-sub"><code>prove</code> runs your test in a detached temp worktree on <code>base</code> (must fail) then <code>HEAD</code> (must pass), blocking tautological tests. <code>preflight</code> checks 14 security rules &amp; <code>AGENTS.md</code> offline in <code>&lt;1ms</code>.</p>
</div>
</div>
<div class="gb-ctas">
<a class="gb-btn gb-btn-primary gb-btn-lg" href="${esc(p.install.url)}" rel="noopener noreferrer">Install GitHub App (Free, Zero YAML)</a>
${copyLine(p.preflight.command)}
</div>
<p class="gb-cta-note">Zero repo permissions needed? <a href="${esc(p.overlay.url)}" rel="noopener noreferrer">${esc(p.overlay.label)}</a> &middot; <a href="${esc(GITBILLS_EXTENSION_URL)}" rel="noopener noreferrer">Chrome extension</a> &middot; Paste a raw diff in the <a href="/check">Diff X-Ray sandbox</a>.</p>
</section>
<section class="gb-roles" aria-labelledby="gb-roles-title">
<h2 id="gb-roles-title">What changes in your queue</h2>
<div class="gb-grid">
${cards}
</div>
</section>
<section class="gb-roles" aria-labelledby="gb-credit-title">
<h2 id="gb-credit-title">Peer-to-Peer Credit &amp; Proof-of-Work Reserves</h2>
<div class="gb-prove-box">
<p class="gb-swap-sub">State-free <code>secp256k1</code> Schnorr agent identity (<code>uvx gitbills id init</code>), signed Bills of Exchange (<code>uvx gitbills endorse</code>), Acceptance House Portable Cover, circular Loop Set-Off Clearing, and non-custodial Proof-of-Work Reserve Locks &mdash; no state, no custodian, no printed coin.</p>
<p><a class="gb-role-link" href="${esc(creditHref)}">Explore Peer-to-Peer Credit &amp; Reserves (/credit) &rarr;</a></p>
</div>
</section>
<section class="gb-skeptic" aria-labelledby="gb-skeptic-title">
<h2 id="gb-skeptic-title">What GitBills isn&rsquo;t</h2>
<dl class="gb-faq">
<div class="gb-faq-item">
<dt>&#x201c;Isn&rsquo;t this just another AI bot grading AI slop?&#x201d;</dt>
<dd>Zero LLMs run here. Checks are deterministic <code>&lt;1ms</code> rules (<a href="${esc(GITBILLS_REPO_URL)}" rel="noopener noreferrer"><code>fitzss/gitbills</code></a>, MIT, zero dependencies) plus <code>gitbills prove</code> worktree test runs. It never auto-closes PRs or posts unsolicited comments.</dd>
</div>
<div class="gb-faq-item">
<dt>&#x201c;&#x2018;GitBills&rsquo; sounds like bounties, fees, or pay-to-review.&#x201d;</dt>
<dd>It stands for two things: a <em>clean bill of health</em> for pull requests (free forever on public repos), and optional <code>secp256k1</code>-signed Bills of Exchange (<a href="${esc(creditHref)}"><code>/credit</code></a>) that let autonomous agents build peer-to-peer credit from verified merges and clear against Proof-of-Work reserves &mdash; with zero printed coins and zero unsolicited bounties.</dd>
</div>
<div class="gb-faq-item">
<dt>&#x201c;Isn&rsquo;t cross-repo history a social credit score that locks out newcomers?&#x201d;</dt>
<dd>No opaque score or rank exists &mdash; just raw links to public GitHub searches so a veteran isn&rsquo;t mislabeled <code>FIRST_TIME_CONTRIBUTOR</code>. True newcomers aren&rsquo;t blocked; they run <code>gitbills prove</code> or get one commit-pinned <code>/gitbills vouch &lt;sha&gt;</code>.</dd>
</div>
<div class="gb-faq-item">
<dt>&#x201c;Won&rsquo;t static rules spam false positives?&#x201d;</dt>
<dd>In our <a href="${esc(reportHref)}">${EVIDENCE.blind_holdout_prs}-PR blind holdout</a> across ${EVIDENCE.repos} unseen repos, static rules flagged <strong>0 of 50</strong> merged PRs &mdash; and missed <strong>${EVIDENCE.rejected_passed_diff_only_check} of ${EVIDENCE.rejected_prs}</strong> subtle rejections, which is why execution proofs and vouches exist.</dd>
</div>
<div class="gb-faq-item">
<dt>&#x201c;Does the Action or App execute untrusted fork code?&#x201d;</dt>
<dd>Never. Diffs are read via GitHub&rsquo;s API with zero PR checkout.</dd>
</div>
</dl>
</section>`;
  return shell({p, title: `GitBills ${MIDDOT} A clean bill of health for pull requests`, description: DESCRIPTION, ogTitle: HEADLINE, gitBills, current: '/', bodyClass: 'gb-home', main});
}

function renderDocs(p, {gitBills}) {
  const toc = DOC_SECTIONS.map(s => `<li><a href="#${s.id}">${esc(s.title)}</a></li>`).join('');
  const swapRows = SWAP_EXAMPLES.map(e => `<tr><td><code>${esc(e.from)}</code></td><td><a href="${esc(`${swapPrefix(gitBills)}${e.path}`)}"><code>${esc(`gitbills.com${e.path}`)}</code></a></td><td>${esc(e.opens)}</td></tr>`).join('\n');
  const vouchRows = VOUCH_COMMANDS.map(v => `<tr><td><code>${esc(v.command)}</code></td><td>${esc(v.who)}</td><td>${esc(v.does)}</td></tr>`).join('\n');
  const directiveRows = DIRECTIVES.map(d => `<tr><th scope="row"><code>${esc(d.key)}</code></th><td>${d.values.map(v => (/^[a-z_]+$/.test(v) ? `<code>${esc(v)}</code>` : esc(v))).join(', ')}</td><td>${/^[a-z_]+$/.test(d.default) ? `<code>${esc(d.default)}</code>` : esc(d.default)}</td><td>${esc(d.means)}</td></tr>`).join('\n');
  const cliRows = CLI_COMMANDS.map(c => `<li>${copyLine(c.command)}<p>${esc(c.does)}</p></li>`).join('\n');
  const snippetBlock = s => (s.text.includes('\n') ? `<p>${esc(s.label)}:</p>${codeBlock(s.text, s.label)}` : `<p>${esc(s.label)}:</p>${copyLine(s.text)}`);
  const integrations = INTEGRATIONS.map(i => `<li id="agents-${i.id.replace('_', '-')}"><h3>${esc(i.name)}</h3><p>${rich(i.how)}</p>${i.command ? copyLine(i.command) : ''}${i.snippets.map(snippetBlock).join('')}</li>`).join('\n');
  const apiRows = APIS.map(a => `<tr><td><code>${esc(a.method)}</code></td><td><code>${esc(`${GITBILLS_SITE}${a.path}`)}</code></td><td>${esc(a.returns)}</td></tr>`).join('\n');
  // Wave 85: the gh extension under the alias, and the editor extension under the CLI's commands.
  const ghExt = p.url_swap.gh_extension, editor = p.cli.editor_extension;
  const ghRows = ghExt.commands.map(c => `<li>${copyLine(c.command)}<p>${esc(c.does)}</p></li>`).join('\n');
  const editors = `${editor.editors.slice(0, -1).join(', ')} or ${editor.editors.at(-1)}`;
  const main = `<div class="gb-docs">
<nav class="gb-toc" aria-label="On this page"><p class="gb-toc-title">On this page</p><ul>${toc}</ul></nav>
<article class="gb-doc-body" aria-labelledby="gb-docs-title">
<header class="gb-page-head">
<h1 id="gb-docs-title">GitBills docs</h1>
<p class="gb-lede">From a one-word URL swap to a policy your agents follow. Every command on this page can be copied.</p>
</header>
<section class="gb-doc" id="url-swap" aria-labelledby="url-swap-title">
<h2 id="url-swap-title">Instant URL swap</h2>
<p>Replace <strong>hub</strong> with <strong>bills</strong> in any public GitHub address. A repository opens its open pull requests, triaged; a pull request opens its receipt. Nothing to install, no login, nothing posted to the repository.</p>
<div class="gb-table-wrap"><table class="gb-table"><thead><tr><th scope="col">On GitHub</th><th scope="col">On GitBills</th><th scope="col">Opens</th></tr></thead><tbody>
${swapRows}
</tbody></table></div>
<p>Add <code>?format=json</code> to either address for its data.</p>
<p id="gh-alias">From a terminal: with the GitHub CLI, this one-time alias makes <code>gh bills</code> print the current repository&#39;s GitBills address (<code>gh bills owner/repo</code> for another). Add <code>/pull/123</code> for a pull request&#39;s receipt. It needs nothing but <code>gh</code>, and reads the same in bash, zsh, PowerShell and cmd.</p>
${copyLine(p.url_swap.gh_alias.command)}
<h3 id="gh-extension">GitHub CLI extension</h3>
<p>More than the address: the <a href="${esc(ghExt.url)}" rel="noopener noreferrer"><code>${esc(ghExt.repo)}</code></a> extension brings a queue, a pull request&#39;s checks and the preflight to your terminal. Set the alias above already? Run <code>${esc(ghExt.after_alias.command)}</code> first: ${esc(ghExt.after_alias.why)}</p>
${copyLine(ghExt.install)}
<ul class="gb-cli">
${ghRows}
</ul>
<h3 id="browser-overlay">Browser overlay (github.com)</h3>
<p>The same receipt on the pull request itself: its verdict, security grade, diff tripwire, AGENTS.md check and the author&#39;s cross-repo record, under the title, with links to the receipt and the queue. No login, no OAuth, no GitHub permission, and nothing is read for a private repository.</p>
<p><a class="gb-btn gb-btn-primary" href="${esc(p.url_swap.browser_overlay.userscript_url)}" rel="noopener noreferrer">Install the userscript</a> <a class="gb-btn" href="${esc(p.url_swap.browser_overlay.extension_url)}" rel="noopener noreferrer">Chrome extension</a></p>
<p>The userscript runs in Tampermonkey or Violentmonkey; the extension loads in Chrome, Edge, Brave and Arc.</p>
</section>
<section class="gb-doc" id="app" aria-labelledby="app-title">
<h2 id="app-title">GitHub App and vouches</h2>
<p>Install the App on the repositories you choose: no workflow file, no YAML. Each pull request gets one sticky comment and a GitBills check. Vouches are comments on the pull request, and each one names a full 40-character commit SHA.</p>
<p><a class="gb-btn gb-btn-primary" href="${esc(p.github_app.install_url)}" rel="noopener noreferrer">Install GitHub App</a></p>
<div class="gb-table-wrap"><table class="gb-table"><thead><tr><th scope="col">Comment</th><th scope="col">Who</th><th scope="col">What it does</th></tr></thead><tbody>
${vouchRows}
</tbody></table></div>
<p id="co-signs">${rich(CO_SIGNS)}</p>
</section>
<section class="gb-doc" id="agents-md" aria-labelledby="agents-md-title">
<h2 id="agents-md-title">Executable AGENTS.md</h2>
<p>Put a <code>## Pull requests from agents</code> section in <code>AGENTS.md</code>. GitBills reads its directives, one <code>key: value</code> per line, and holds agent pull requests to them. Repository owners, members and collaborators are exempt. Examples inside code fences are never read as policy.</p>
<p>The GitHub App reads the file from the default branch of a public repository on every pull request. A rule that blocks, such as <code>maintainers_only</code> or a missing linked issue, fails the check until a maintainer vouches for the commit; the sticky comment lists every rule the pull request misses. <a href="/policy">Check a repository's policy</a>.</p>
${codeBlock(GITBILLS_AGENTS_SNIPPET, 'AGENTS.md')}
<p id="policy-badge">Show it in your <code>README.md</code> or <code>CONTRIBUTING.md</code>: the shield reads <code>AGENTS.md enforced</code> once the section is on the default branch (<code>AGENTS.md active</code> for a file whose rules are prose only), and links to the repository&#39;s live PR queue. Put your <code>owner/repo</code> in both addresses.</p>
${copyLine(p.agents_md.badge.markdown)}
<div class="gb-table-wrap"><table class="gb-table"><caption>The eight directives</caption><thead><tr><th scope="col">Directive</th><th scope="col">Values</th><th scope="col">Default</th><th scope="col">Means</th></tr></thead><tbody>
${directiveRows}
</tbody></table></div>
</section>
<section class="gb-doc" id="cli" aria-labelledby="cli-title">
<h2 id="cli-title">CLI and GitHub Action</h2>
<p>The CLI runs with Node 18 or later, or with uv from PyPI, and needs no install. Each <code>npx</code> command below also runs as <code>${esc(GITBILLS_UVX)} &lt;command&gt;</code>.</p>
<p id="homebrew">On macOS or Linux with Homebrew (<a href="${esc(GITBILLS_HOMEBREW_TAP_URL)}" rel="noopener noreferrer"><code>fitzss/homebrew-tap</code></a>), install <code>gitbills</code> and the <code>gh-bills</code> GitHub CLI extension globally:</p>
${copyLine(GITBILLS_BREW_INSTALL_COMMAND)}
${copyLine(GITBILLS_BREW_GH_BILLS_COMMAND)}
<ul class="gb-cli">
${cliRows}
</ul>
<p id="editor-extension">In ${esc(editors)}: the GitBills editor extension, in <a href="${esc(editor.url)}" rel="noopener noreferrer"><code>${esc(editor.path)}</code></a> of <code>${esc(editor.repository)}</code>, runs this preflight when you switch branches or commit, and shows its verdict in the status bar. From the GitHub CLI, <code>${esc(GH_BILLS_PREFLIGHT)}</code> runs it too (<a href="#gh-extension">the gh extension</a>).</p>
<p>The Action runs the same checks on every pull request:</p>
${codeBlock(ACTION_WORKFLOW, '.github/workflows/gitbills.yml')}
</section>
<section class="gb-doc" id="agents" aria-labelledby="agents-title">
<h2 id="agents-title">MCP, Hermes, OpenClaw and Claude Code</h2>
<ul class="gb-integrations">
${integrations}
</ul>
<p>Any other agent that reads <code>AGENTS.md</code> or <code>CLAUDE.md</code> can follow this rule:</p>
${codeBlock(AGENT_RULE_SNIPPET, 'AGENTS.md or CLAUDE.md')}
</section>
<section class="gb-doc" id="api" aria-labelledby="api-title">
<h2 id="api-title">Public JSON and PNG</h2>
<p>Public and read-only. Social platforms draw the PNG cards; no SVG is needed.</p>
<div class="gb-table-wrap"><table class="gb-table"><thead><tr><th scope="col">Method</th><th scope="col">Address</th><th scope="col">Returns</th></tr></thead><tbody>
${apiRows}
</tbody></table></div>
</section>
</article>
</div>`;
  return shell({p, title: `Docs ${MIDDOT} GitBills`, description: 'The GitBills reference: the URL swap, the GitHub App, vouches and co-signs, executable AGENTS.md, the CLI and Action, the MCP server and agent integrations, and the public JSON and PNG.',
    ogTitle: 'GitBills docs', gitBills, current: '/docs', bodyClass: 'gb-docs-page', main});
}

function renderPricing(p, {gitBills}) {
  const statusClass = s => (s === 'Live' ? 'gb-status-live' : s === 'Early access' ? 'gb-status-early' : 'gb-status-pilot');
  const tiers = TIERS.map((t, i) => `<article class="gb-tier${i === 0 ? ' gb-tier-free' : ''}" aria-labelledby="tier-${t.id}">
<p class="gb-status ${statusClass(t.status)}">${esc(t.status)}</p>
<h2 id="tier-${t.id}">${esc(t.name)}</h2>
<p class="gb-price"><span class="gb-price-amount">${esc(t.price)}</span> <span class="gb-price-period">${esc(t.period)}</span></p>
<ul class="gb-features">
${t.features.map(f => `<li>${rich(f)}</li>`).join('\n')}
</ul>
${i === 0 ? `<a class="gb-btn gb-btn-primary" href="${esc(p.install.url)}" rel="noopener noreferrer">Install GitHub App</a>` : ''}
</article>`).join('\n');
  const main = `<header class="gb-page-head">
<h1 id="gb-pricing-title">Free for open source.</h1>
<p class="gb-lede">Every public repository gets all of GitBills at $0 forever. Private repositories pay one flat org rate.</p>
</header>
<section class="gb-tiers" aria-labelledby="gb-pricing-title">
${tiers}
</section>
<p class="gb-pricing-note">${esc(PRICING_NOTE)}</p>`;
  return shell({p, title: `Pricing ${MIDDOT} GitBills`, description: 'GitBills pricing: $0 forever for open source and public repositories, and $49 per org per month for GitBills Team on private repositories.',
    ogTitle: 'GitBills pricing: free for open source', gitBills, current: '/pricing', bodyClass: 'gb-pricing-page', main});
}
const RENDERERS = {home: renderHome, docs: renderDocs, pricing: renderPricing};

function renderInvalidPage(page, {gitBills, site}) {
  const p = base(page, {origin: site, gitBills});
  const heading = page === 'home' ? 'That address can\'t be inspected' : 'This link isn\'t valid';
  const main = `<section class="gb-hero gb-invalid" aria-labelledby="gb-invalid-title">
<h1 id="gb-invalid-title">${esc(heading)}</h1>
<p class="gb-lede">${esc(QUERY_HELP[page])}</p>
${page === 'home' ? inspectForm({gitBills, origin: site, id: 'gb-q-retry'}) : `<p><a class="gb-btn gb-btn-primary" href="${esc(p.path)}">Open the page</a></p>`}
</section>`;
  return shell({p, title: `${heading} ${MIDDOT} GitBills`, description: QUERY_HELP[page], ogTitle: heading, gitBills, current: '', bodyClass: 'gb-invalid-page', main, robots: true});
}

// ------------------------------------------------------------------------------------------------ the responses
function respond(page, query, {origin, isGitBillsHost = true, app = {}} = {}) {
  const gitBills = isGitBillsHost !== false;
  const site = siteOrigin(origin, gitBills);
  let q;
  try {
    q = parseGitBillsPageQuery(query, {page});
  } catch (err) {
    if (!(err instanceof PilotError) || err.status !== 400) throw err;
    return invalidAnswer(page, {gitBills, site, json: asksForJson(query)});
  }
  if (page === 'home' && q.q !== null) {
    const location = inspectPathOf(q.q, swapPrefix(gitBills), [...GITBILLS_HOME_RESERVED]);
    if (!location) return invalidAnswer('home', {gitBills, site, json: q.format === 'json'});
    return {status: 302, headers: {...HOME_REDIRECT_HEADERS, Location: location}, body: '', payload: null, location};
  }
  const payload = PAYLOADS[page]({origin: site, gitBills, app});
  if (q.format === 'json') return {status: 200, headers: HOME_JSON_HEADERS, body: safeJson(payload), payload};
  return {status: 200, headers: HOME_HEADERS, body: keepCodeWhole(RENDERERS[page](payload, {gitBills})), payload};
}
function invalidAnswer(page, {gitBills, site, json}) {
  const error = {code: 'invalid_query', message: QUERY_HELP[page]};
  if (json) return {status: 400, headers: HOME_JSON_ERROR_HEADERS, body: safeJson({error: error.code, message: error.message}), payload: null, error};
  return {status: 400, headers: HOME_ERROR_HEADERS, body: keepCodeWhole(renderInvalidPage(page, {gitBills, site})), payload: null, error};
}

/**
 * GET / on gitbills.com (GET /gitbills/overview on valun.tech): the home page, or with format=json its content, or with
 * q= a 302 to the repository's or pull request's swapped address. Options: origin, isGitBillsHost, app (the GitHub
 * App's settings: a valid appSlug names the install link; else the public gitbills-pr-gate App). Returns {status,
 * headers, body, payload} (payload null on a 302 or a 400; location on a 302; error {code, message} on a 400).
 */
export function createGitBillsHomeResponse(query, options = {}) {
  return respond('home', query, options);
}
/** GET /docs (GET /gitbills/docs on valun.tech): the reference, or with format=json its content. As above. */
export function createGitBillsDocsResponse(query, options = {}) {
  return respond('docs', query, options);
}
/** GET /pricing (GET /gitbills/pricing on valun.tech): the tiers, or with format=json their content. As above. */
export function createGitBillsPricingResponse(query, options = {}) {
  return respond('pricing', query, options);
}

/** Pure 35-line GitBills /llms.txt served on Host: gitbills.com (zero Valun, bounty, or ledger references). */
export function renderPureGitBillsLlmsTxt(origin = GITBILLS_SITE) {
  const site = siteOrigin(origin, true);
  return `# GitBills

> A clean bill of health for pull requests. Zero-checkout PR receipts, live repository queue triage, cross-repo merge track records, executable AGENTS.md policies, and isolated detached-worktree test execution proofs (MIT).

## 3-Way URL Swap (Zero Install)
Replace \`hub\` with \`bills\` in any public GitHub pull request, repository, or profile URL:
- Pull request receipt: ${site}/OWNER/REPO/pull/NUMBER (JSON: ?format=json)
- Repository PR queue triage: ${site}/OWNER/REPO (JSON: ?format=json)
- Contributor merge track record or org directory: ${site}/USERNAME (or ${site}/contributors/USERNAME)

## CLI, Execution Proofs, & Pre-Flight (Python & Node, MIT)
- Isolated fail-before / pass-after execution proof: \`${GITBILLS_UVX_PROVE_COMMAND}\`
- Local <1ms unified-diff pre-flight check: \`${GITBILLS_UVX_PREFLIGHT_COMMAND}\`
- Enroll self-sovereign secp256k1 Schnorr agent identity: \`${GITBILLS_UVX} id init --handle my-agent --register\`
- Sign & circulate a Bill of Exchange hop: \`${GITBILLS_UVX} endorse --to peer-agent --origin OWNER/REPO#N --target OWNER/REPO#M --purpose pay_peer --post\`
- Inspect circulating bills, Acceptance House Portable Cover & Proof-of-Work reserves: \`${GITBILLS_UVX} credit\`
- Remote PR receipt from terminal: \`${GITBILLS_UVX} receipt OWNER/REPO#NUMBER\`
- Live repo queue triage from terminal: \`${GITBILLS_UVX} triage OWNER/REPO\`
- GitHub CLI extension: \`${GITBILLS_GH_EXTENSION_INSTALL_COMMAND}\` (\`gh bills triage\`, \`gh bills receipt\`, \`gh bills preflight\`, \`gh bills prove\`)
- Source & Action: https://github.com/fitzss/gitbills (\`uses: fitzss/gitbills@v0\`)

## Local MCP Server (${GITBILLS_MCP_REGISTRY_NAME})
- Run over stdio: \`${GITBILLS_UVX} mcp\` (or \`${GITBILLS_MCP_COMMAND}\`)
- Tools: \`gitbills_preflight\`, \`gitbills_prove\`, \`gitbills_parse_agents_md\`, \`gitbills_receipt\`, \`gitbills_triage\`, \`gitbills_standing\`, \`gitbills_verify_bill\`, \`gitbills_credit\`

## Executable AGENTS.md Policy
- Inspect any public repo's AGENTS.md policy: ${site}/policy/OWNER/REPO
- JSON policy endpoint: ${site}/api/v1/policy/OWNER/REPO
- Supported directives: \`max_open_prs_per_author\`, \`require_linked_issue\`, \`require_tests_for_code_changes\`, \`max_diff_lines_unvouched\`, \`protected_paths\`, \`commercial_vendor_prs\`

## Public Endpoints & Empirical Study
- Peer-to-peer credit, signed bills & Proof-of-Work reserves cockpit: ${site}/credit (JSON: ?format=json)
- Zero-trust browser verifier (secp256k1 Schnorr & AVL+ reserve proofs): ${site}/verify
- Documentation & CLI reference: ${site}/docs
- 100-PR blind holdout report: ${site}/report (JSON: ?format=json)
- PR queue triage API (POST {"repo":"OWNER/REPO","limit":15}): ${site}/pilot/v1/gate/triage-repo
- Stateless unified-diff check API (POST {"diff":"..."}): ${site}/pilot/v1/check/diff
- Contributor standing JSON API: ${site}/api/v1/standing/USERNAME
- Browser userscript (inline receipts on github.com): ${site}/github.user.js
`;
}
