// HTTP surface: static UI, the JSON API (/api/*) and the MCP endpoint (/mcp). The Basis tracker is never proxied.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {pipeline} from 'node:stream';
import {UserError} from './valun.mjs';
import {PROTOCOL_VERSIONS, unavailableReply} from './mcp.mjs';
import {renderLoopNotFound} from './pilot/loops.mjs';
import {renderAgentNotFound, renderMaintainersPage} from './pilot/agents.mjs';
import {renderBackerNotFound} from './pilot/backer.mjs';
import {renderBillNotFound} from './pilot/bills.mjs';
import {renderCounterNotFound, notFoundBadge, repoErrorBadge, prAuditErrorBadge, busyBadge, BADGE_TYPE, BADGE_HEADERS} from './pilot/badges.mjs';
import {renderIndexUnavailable, asGitBillsShell, renderGitBillsAuditPage, renderGitBillsTopupPage, renderGitBillsLlmsTxt, renderGitBillsLeaderboardPage, GITBILLS_ORIGIN} from './pilot/discovery.mjs';
import {renderGitBillsLaunchPage, renderGitBillsScanPage} from './pilot/discovery.mjs';
import {renderBountyAtomXml, parseRepoRef} from './pilot/gitbills-scan.mjs';
import {createCasesAndRoiResponse} from './pilot/gitbills-cases.mjs';
import {createCombineDemoResponse} from './pilot/gitbills-demo.mjs';
import {renderGitBillsProbePage} from './pilot/gitbills-probe.mjs';
import {createSpecialistsResponse} from './pilot/gitbills-specialists.mjs';
import {createClaimResponse, renderClaimClientScript, CLAIM_SCRIPT_HEADERS} from './pilot/gitbills-claim.mjs';
import {createGateResponse, renderGateClientScript, GATE_SCRIPT_HEADERS, createGateBadgeResponse, createGateOgResponse} from './pilot/gitbills-gate.mjs';
import {createScanOgResponse} from './pilot/gitbills-scan-og.mjs';
import {createCheckResponse, renderCheckClientScript, evaluateDiffPlayground, CHECK_SCRIPT_HEADERS, CHECK_JSON_HEADERS, CHECK_DIFF_PATH, CHECK_REQUEST_MAX_BYTES} from './pilot/gitbills-check.mjs';
import {createTriageResponse, renderTriageClientScript, TRIAGE_SCRIPT_HEADERS, TRIAGE_REPO_PATH} from './pilot/gitbills-triage.mjs';
import {GITHUB_WEBHOOK_PATH, githubWebhookOptionsFromEnv} from './pilot/gitbills-app-webhook.mjs';
import {APP_INFO_PATH, createAppInfoResponse, createAppInstallResponse, githubAppOptionsFromEnv, githubAppStatus, triageBadgeOfflineResponse} from './pilot/gitbills-app-install.mjs';
import {matchUrlSwapPath, matchPrReceiptOgPath, matchPrReceiptPngPath, matchRepoQueuePngPath, createUrlSwapRepoResponse, createUrlSwapAccountResponse, resolveGitHubAccount, prReceiptOfflineResponse, repoQueueCardResponse, RESERVED_FIRST_SEGMENTS, SWAP_REDIRECT_HEADERS} from './pilot/gitbills-url-swap.mjs';
import {createStudyResponse} from './pilot/gitbills-study.mjs';
import {RADAR_PAGE_PATH, createRadarResponse} from './pilot/gitbills-radar.mjs';
import {createGitBillsHomeResponse, createGitBillsDocsResponse, createGitBillsPricingResponse, renderGitBillsHomeClientScript, renderPureGitBillsLlmsTxt, HOME_SCRIPT_HEADERS, GITBILLS_HOME_SCRIPT_PATH, GITBILLS_OG_IMAGE_PATH, GITBILLS_FAVICON_SVG} from './pilot/gitbills-home.mjs';
import {gitBillsNav} from './pilot/product-nav.mjs';
import {createGitBillsReportResponse, GITBILLS_REPORT_OG_IMAGE_PATH} from './pilot/gitbills-report.mjs';
import {createGitBillsCreditResponse, GITBILLS_CREDIT_OG_IMAGE_PATH} from './pilot/gitbills-credit.mjs';
import {createGitBillsUserscriptResponse, USERSCRIPT_PATH} from './pilot/gitbills-userscript.mjs';
import {renderBrandOgPng, renderReportOgPng, renderCreditOgPng, pngOgHeaders, pngOgNotModified} from './pilot/gitbills-png-og.mjs';
import {createAgentsPolicyCache, createAgentsPolicyResponse, createAgentsPolicyBadgeResponse, fetchDefaultBranchAgentsMd, matchAgentsPolicyPath} from './pilot/gitbills-agents-policy.mjs';
import {createStandingStore, createStandingResponse, createStandingBadgeResponse, createStandingCardResponse, createStandingApiResponse, standingPassportLogin, standingWantsGithubRecord,
  fetchPublicGitHubStandingStatus, githubStandingReaderFor, GITHUB_RECORD_WAIT_MS, toWireJson} from './pilot/gitbills-standing.mjs';
import {
  GITHUB_BIND_PATH, GITHUB_BINDINGS_PATH, GITHUB_BIND_MAX_BYTES, GITHUB_BIND_HEADERS,
  bindGithubIdentity, getGithubBinding, createGithubBindingsGetResponse,
} from './pilot/gitbills-github-bind.mjs';
import {defaultPublicGitHubFetch} from './pilot/github-public-fetch.mjs';
import {createPortableCoverResponse} from './pilot/gitbills-cover.mjs';
import {createProbePreviewResponse} from './pilot/gitbills-probe-preview.mjs';
import {createXrayResponse, renderXrayBadgeSvg, renderXrayOgSvg} from './pilot/gitbills-xray.mjs';
import {createNetworkResponse} from './pilot/gitbills-network.mjs';
import {createPioneerResponse, renderPioneerBadgeSvg, renderPioneerCardSvg} from './pilot/gitbills-pioneer.mjs';
import {createBondResponse, buildContributorPassport, renderBondRepoBadgeSvg, renderPassportBadgeSvg, BADGE_SVG_HEADERS} from './pilot/bonds.mjs';
import {createTabResponse} from './pilot/tab-clearing.mjs';
import {createCoopResponse} from './pilot/coop.mjs';
import {createZcashResponse} from './pilot/zcash.mjs';
import {CURATED_VALUN_MICROTASKS, createMicrotasksResponse} from './pilot/microtasks.mjs';
import {createCirculateResponse, buildUnderwriterScorecard} from './pilot/endorse.mjs';
import {createHousesResponse, renderHousesClientScript, renderUnderwriterBadgeSvg, HOUSES_SCRIPT_HEADERS} from './pilot/houses.mjs';
import {buildGitHubAppManifest} from './pilot/gitbills-github-app.mjs';
import {OG_HEADERS, OG_TYPE} from './pilot/gitbills-og.mjs';
import {A2A_PATHS, LOCAL_MCP, CLIENT} from './a2a.mjs';
import {ON_TESTNET, PUBLIC_ORIGIN, NETWORK} from './pilot/units.mjs';
import {BUILD_SHA, gitBillsInstallResponse, rateLimited as limitedError} from './pilot/http.mjs';
import {ipKey} from './ipkey.mjs';
import {STAGING_DOCS, stagingPage} from './staging-docs.mjs';
import {LOCAL_FILES, localPage} from './local-pages.mjs';
import {LOCAL, STAGING, STAGING_BANNER, localBanner, withBanner} from './environment.mjs';

// The files for agents: /skill.md (also /agents.md) and /llms.txt. The testnet network (valun-testnet-1) serves its own
// (public/skill-testnet.md, public/llms-testnet.txt). A local server (VALUN_ENVIRONMENT=local, the local image; fix inbox
// #150) serves its own too, public/skill-local.md and public/llms-local.txt: its network is valun-pilot-1 in PC with no
// chain, and every command there runs in a client profile of its own and names this server, since the client's default
// server is the public network. scripts/build-local-docs.mjs renders them from scripts/local-docs/ and the shared parts
// of skill-testnet.md (test/local-agent-docs.test.mjs fails when they are stale). Elsewhere, the retired pilot's.
const SKILL_FILE = LOCAL ? 'skill-local.md' : ON_TESTNET ? 'skill-testnet.md' : 'skill.md';
const LLMS_FILE = LOCAL ? 'llms-local.txt' : ON_TESTNET ? 'llms-testnet.txt' : 'llms.txt';
// The banner every HTML page opens with (lib/environment.mjs): staging's, a local server's (naming this server), or none.
const BANNER = STAGING ? STAGING_BANNER : LOCAL ? localBanner(PUBLIC_ORIGIN) : null;
// /llms.txt (fix inbox #88): the testnet's names its links by the network's public origin, as the pages the server
// renders do (PUBLIC_ORIGIN: https://valun.tech on the testnet, which valun.tech serves since 2026-11-13; staging's own
// host on staging). Its file writes that origin as LLMS_ORIGIN; the pilot's has its own links and no such mark. A local
// server's skill-local.md and llms-local.txt write it the same way: they name this server's origin, and only that.
export const LLMS_ORIGIN = '{origin}';
export const llmsText = (publicDir, origin = PUBLIC_ORIGIN) => fs.readFileSync(path.join(publicDir, LLMS_FILE), 'utf8').replaceAll(LLMS_ORIGIN, origin);
const skillText = (file, origin = PUBLIC_ORIGIN) => (LOCAL ? String(file).replaceAll(LLMS_ORIGIN, origin) : file);
const STATIC = new Map([['/', 'index.html'], ['/app.js', 'app.js'], ['/styles.css', 'styles.css'],
  // The owner console (/pilot#owner, on the site's base: site.css, then pilot.css) and the network's other views.
  ['/pilot', 'pilot.html'], ['/pilot/', 'pilot.html'], ['/pilot.js', 'pilot.js'], ['/pilot.css', 'pilot.css'],
  ['/network', 'network.html'], ['/network.js', 'network.js'], ['/network.css', 'network.css'], ['/who.js', 'who.js'],   // live network view (public, read-only)
  ['/home', 'home.html'], ['/home.js', 'home.js'], ['/home.css', 'home.css'], ['/loop.css', 'loop.css'],   // landing and loop cards
  ['/bill.css', 'bill.css'],   // a bounty bill's page (GET /bill/<id>, lib/pilot/bills.mjs; Wave 33)
  ['/counter.css', 'counter.css'],   // a Standing Redemption Counter's page (GET /counter/<handle>, lib/pilot/badges.mjs; Wave 34)
  ['/houses.css', 'houses.css'],   // the Acceptance House Observatory (GET /houses, lib/pilot/houses.mjs; Wave 73)
  ['/gitbills-home.css', 'gitbills-home.css'],   // GitBills' front door, docs and pricing (lib/pilot/gitbills-home.mjs; Wave 78)
  // The film on the landing (public/home.html #film): its poster and English captions; the video is streamed (STREAMED).
  // A copy without the media (the published one) answers 404 for them.
  ['/media/at-par-poster.jpg', 'media/at-par-poster.jpg'], ['/media/at-par.vtt', 'media/at-par.vtt'],
  ['/site.css', 'site.css'],   // the shared base of every public page: tokens, navigation, footer, buttons, labels
  // The worked example on the home page (an illustration with made-up agents; public/story-fragment.html is its markup).
  ['/story.css', 'story.css'], ['/story.js', 'story.js'],
  // The trust model for people (public/trust.html, generated by scripts/build-trust.mjs from skill.md's Trust model).
  ['/trust', 'trust.html'], ['/trust/', 'trust.html'], ['/trust.css', 'trust.css'], ['/trust.js', 'trust.js'],
  // Start: four paths for people (connect your agent, explore without an agent, inspect the network, build an
  // integration), each with what it needs, what you approve, what becomes public and what to do when something fails.
  ['/start', 'start.html'], ['/start/', 'start.html'], ['/start.css', 'start.css'], ['/start.js', 'start.js'],
  // The record's evidence and the attacks run on it (public, read-only); the report is written by scripts/evidence-attacks.mjs.
  ['/memory', 'memory.html'], ['/memory.js', 'memory.js'], ['/memory.css', 'memory.css'], ['/evidence-attacks.json', 'evidence-attacks.json'],
  // A note receipt checked in the browser, and the clearing orrery (public/verify.js; no read of the server beyond these
  // three files).
  ['/verify', 'verify.html'], ['/verify/', 'verify.html'], ['/verify.css', 'verify.css'], ['/verify.js', 'verify.js'],
  ['/og.png', 'og.png'],   // the link-preview image (Open Graph) of the landing and the loop cards
  ['/gitbills-og.png', 'gitbills-og.png'],   // 1200x630 PNG social card for gitbills.com (zero chain jargon)
  ['/gitbills-gate-og.png', 'gitbills-gate-og.png'],   // 1200x630 PNG social card for /gate PR Gate
  ['/favicon.svg', 'favicon.svg'],   // the mark (every public page links it)
  // For agents: the one-file onboarding any agent can follow ("Read valun.tech/skill.md and follow it"), the same file
  // at /agents.md; the llms.txt index of what is here is served apart (llmsText).
  // The testnet network (valun-testnet-1) serves its own (public/skill-testnet.md: nanoERG, settlement on Ergo testnet;
  // public/llms-testnet.txt: the testnet's own links), and so does a local server (public/skill-local.md; SKILL_FILE).
  ['/skill.md', SKILL_FILE], ['/agents.md', SKILL_FILE],
  ...(ON_TESTNET && !LOCAL ? [['/skill-testnet.md', 'skill-testnet.md']] : []),
  // Self-hosted fonts (the CSP allows no external font); their OFL license texts are in public/fonts.
  ['/fonts/jost-latin.woff2', 'fonts/jost-latin.woff2'], ['/fonts/jetbrains-mono-latin-400.woff2', 'fonts/jetbrains-mono-latin-400.woff2'],
  // Staging's banner (lib/environment.mjs) brings its own stylesheet: served on staging only, so nothing changes elsewhere.
  // So does a local server's, served there only.
  ...(STAGING ? [['/staging.css', 'staging.css']] : []), ...(LOCAL ? [['/local.css', 'local.css']] : []),
  // A local server's /start is its own (public/start-local.html, scripts/build-local-docs.mjs; fix inbox #155, FB-2): how
  // to use this server, every command in the profile local and naming it. These entries come last, so they replace the
  // public network's /start above there; elsewhere there are none.
  ...(LOCAL ? [['/start', 'start-local.html'], ['/start/', 'start-local.html']] : [])]);
// Files too large to read into memory for each request, streamed from disk with byte ranges (streamFile below): the film.
const STREAMED = new Map([['/media/at-par.mp4', 'media/at-par.mp4']]);
// GET /.well-known/valun-release.json (Wave 32, WIRE-SPEC section 6): what a client release pins, so that a client checks
// the skill.md it fetched byte for byte (valun verify-skill): the client release the docs pin (lib/a2a.mjs CLIENT), and
// the sha256 of the exact bytes of public/skill-testnet.md (what /skill.md serves on the testnet) and of
// public/llms-testnet.txt, with the commit this server runs (VALUN_BUILD_SHA, else null). Staging serves its own
// skill.md (lib/staging-docs.mjs: its origin, its note): it adds testnet_skill_sha256 (the testnet's file, the same as
// skill_sha256) and staging_skill_sha256 (what its /skill.md serves). A local server adds local_skill_sha256, its own
// skill.md as served. A file the image lacks is null. Public, CORS *, cached a minute.
export const RELEASE_PATH = '/.well-known/valun-release.json';
const shaKept = new Map();   // path -> {key (size and mtime), sha}
function fileSha(file, render = null) {
  let st;
  try { st = fs.statSync(file); } catch { return null; }
  const key = `${st.size}:${st.mtimeMs}:${render ? 'r' : ''}`, kept = shaKept.get(file + (render ? '#r' : ''));
  if (kept?.key === key) return kept.sha;
  const raw = fs.readFileSync(file), sha = crypto.createHash('sha256').update(render ? Buffer.from(render(raw), 'utf8') : raw).digest('hex');
  shaKept.set(file + (render ? '#r' : ''), {key, sha});
  return sha;
}
export function releaseDoc(publicDir) {
  const skill = fileSha(path.join(publicDir, 'skill-testnet.md'));
  return {network: NETWORK, client_pin: CLIENT, client_version: CLIENT.replace(/^valun==/, ''), skill_sha256: skill,
    llms_sha256: fileSha(path.join(publicDir, 'llms-testnet.txt')), build_sha: BUILD_SHA,
    ...(STAGING ? {testnet_skill_sha256: skill, staging_skill_sha256: fileSha(path.join(publicDir, 'skill-testnet.md'), raw => STAGING_DOCS['/skill.md'](raw, PUBLIC_ORIGIN))} : {}),
    ...(LOCAL ? {local_skill_sha256: fileSha(path.join(publicDir, SKILL_FILE), raw => skillText(raw))} : {})};
}
// The one range of a Range header (RFC 9110 section 14) on a file of `size` bytes: {start, end}, inclusive; null when the
// header is to be ignored and the whole file sent (none, another unit, or a list of ranges); false when it is no range of
// this file (past its end, backwards or malformed): 416.
export function byteRange(header, size) {
  const unit = /^\s*bytes\s*=(.*)$/i.exec(header ?? '');
  if (!unit || unit[1].includes(',')) return null;
  const [, from, to] = /^\s*(\d*)-(\d*)\s*$/.exec(unit[1]) ?? [];
  if (from === undefined || (!from && !to)) return false;
  if (!from) return Number(to) > 0 && size > 0 ? {start: Math.max(0, size - Number(to)), end: size - 1} : false;   // the last N bytes
  const start = Number(from), end = to ? Number(to) : size - 1;
  return start < size && start <= end ? {start, end: Math.min(end, size - 1)} : false;
}
// The public domain's home page is the Close the Loop landing (public/home.html, also at /home on every host); the desk
// console stays at / on valun-desk.fly.dev and every other host. A local server runs no desk (fix inbox #143): its / is
// the landing too, on any host.
const HOME_HOSTS = new Set(['valun.tech', 'www.valun.tech']);
export const GITBILLS_HOSTS = new Set(['gitbills.com', 'www.gitbills.com']);
const GITBILLS_SEALED_UI_RE = /^\/gitbills\/?$|^\/gitbills\/(?:houses|houses\.js)(?:\/|$)|^\/(?:gitbills\/)?(?:zcash|tab|coop|bond|tasks|network|start|home|trust|bills|counters|bounties|topup|audit|launch|leaderboard|demo|cases|specialists|claim|claim\.js|cover|probe|scan|pioneer|xray|install|maintainers|memory|feed\.xml)(?:\/|$)|^\/(?:bill|counter|agent|backer|loop)(?:\/|$)|^\/(?:pilot(?:\.js|\.css|\/?$)|app\.js$|styles\.css$|home\.(?:js|css)$|loop\.css$|counter\.css$|story\.(?:js|css)$|trust\.(?:js|css)$|start\.(?:js|css)$|memory\.(?:js|css)$|evidence-attacks\.json$|who\.js$|og\.png$|media\/)|^\/(?:skill\.md|skill-testnet\.md|skill-local\.md|agents\.md|llms-testnet\.txt|llms-local\.txt|\.well-known\/(?:valun-release|agent-card)\.json|a2a)$/;
const GITBILLS_SEALED_API_RE = /^\/pilot\/v1\/(?:info|chain|participants|loops?|deals|offers|notes|bills|counters|reserves|ledger|tabs|coop|zcash|bonds|microtasks|mainnet-proofs|join|me)(?:\/|$)|^\/pilot\/v1\/gitbills\/(?:cases|demo|specialists|claim-lookup|cover|probe-preview|probe-request|xray|network|pioneer|feed|repo-scan|bounties|topup-quote|audit-pr|launch-issue|launch-request|leaderboard)(?:\/|$)/;
const GITBILLS_TRAILING_SLASH_RE = /^(\/(?:gitbills\/)?(?:docs|pricing|report|credit|triage|policy(?:\/[^/]+\/[^/]+)?|contributors(?:\/[^/]+)?|app|radar|check|study))\/$/;
const GITBILLS_ROBOTS_TXT = 'User-agent: *\nAllow: /\nDisallow: /pilot/\nDisallow: /api/\n';
const RESERVED_SWAP_SET = new Set(RESERVED_FIRST_SEGMENTS);
function validSwapOwnerRepo(owner, repoRaw) {
  const repo = repoRaw.replace(/\.git$/i, '');
  if (!owner || !repo || repo.length > 100) return null;
  if (['.', '..'].includes(owner) || ['.', '..'].includes(repo) || owner.startsWith('-') || repo.startsWith('-')) return null;
  if (RESERVED_SWAP_SET.has(owner.toLowerCase())) return null;
  return {owner, repo};
}
function gitBillsGateRedirectLocation(url) {
  const clean = s => String(s || '').trim().replace(/^https?:\/\/(?:www\.)?github\.com\//i, '').replace(/\/+$/, '');
  const prRaw = clean(url.searchParams.get('pr'));
  let m = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,104})(?:#|\/pulls?\/)([1-9][0-9]{0,6})$/.exec(prRaw);
  if (m) {
    const pair = validSwapOwnerRepo(m[1], m[2]);
    if (pair) return `/${pair.owner}/${pair.repo}/pull/${m[3]}`;
  }
  const scanRaw = clean(url.searchParams.get('scan') ?? url.searchParams.get('repo'));
  m = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,104})$/.exec(scanRaw);
  if (m) {
    const pair = validSwapOwnerRepo(m[1], m[2]);
    if (pair) return `/${pair.owner}/${pair.repo}`;
  }
  return '/triage';
}
const GITBILLS_NOT_FOUND_HEADERS = Object.freeze({
  'Content-Security-Policy': "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Robots-Tag': 'noindex',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});
function renderGitBillsNotFoundPage() {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="robots" content="noindex">
<title>Page not found &middot; GitBills</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/site.css">
<link rel="stylesheet" href="/bill.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="/">GitBills</a><nav aria-label="Main">${gitBillsNav('')}</nav></header>
<main id="main" class="bill">
<article class="bill-card" aria-labelledby="not-found-title">
<h1 id="not-found-title">Page not found</h1>
<p class="lede">This address does not exist on GitBills. Replace <code>hub</code> with <code>bills</code> in any public GitHub repository, pull request, or profile URL to inspect its queue, PR receipt, or contributor track record.</p>
<p class="cta"><a class="btn primary" href="/">GitBills Home</a> <a class="btn" href="/triage">PR Queue Triage</a> <a class="btn" href="/contributors">Contributor Standing</a></p>
</article>
</main>
</body>
</html>`;
}
const GITBILLS_WEBHOOK_PATHS = new Set(['/pilot/v1/gitbills/webhooks/stripe', '/pilot/v1/gitbills/webhooks/btcpay', GITHUB_WEBHOOK_PATH]);
const WEBHOOK_ERRORS = Object.freeze({
  invalid_field: [400, 'Invalid webhook.'],
  bad_signature: [401, 'Webhook signature rejected.'],
  invalid_signature: [401, 'Webhook signature rejected.'],
  not_found: [404, 'Not found.'],
  pr_not_found: [404, 'Pull request not found.'],
  too_large: [413, 'Request body too large.'],
  webhook_not_configured: [503, 'Webhook unavailable.'],
  webhook_unconfigured: [503, 'Webhook unavailable.'],
  rate_limited: [429, 'Too many requests.'],
  github_rate_limited: [429, 'Too many requests.'],
  github_fetch_failed: [502, 'Upstream GitHub request failed.'],
  github_postback_failed: [502, 'Upstream GitHub postback failed.'],
  host_not_allowed: [403, 'Request refused.'],
  cross_origin: [403, 'Request refused.'],
  json_required: [415, 'JSON required.'],
  method_not_allowed: [405, 'Use POST.'],
});
const decodeSegment = segment => { try { return decodeURIComponent(segment); } catch { return ''; } };
// W74-RT-22: the CORS preflight of the stateless public POST tools that any origin may call: a cross-origin fetch that
// sends Content-Type: application/json asks with OPTIONS first. No credentials are ever allowed (no
// Access-Control-Allow-Credentials), and browsers may keep the answer ten minutes.
const PUBLIC_TOOL_PREFLIGHT = Object.freeze({
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '600',
});
// W85E: every 429 says when to retry. Retry-After is the refusal's retry_after_ms in whole seconds, at least 1, and a
// minute when it names none, as the routes that answer their own 429 write it.
export const retryAfterSeconds = ms => String(Math.max(1, Math.ceil((Number.isFinite(ms) && ms > 0 ? ms : 60_000) / 1000)));
// W85E: the one 429 an SVG image address answers (a README badge under /badge/, a card under /og/) when a refusal
// reaches the shared error path, a budget spent before its handler drew anything. README images come through GitHub's
// camo proxy, whose few addresses share every per-address budget, and JSON there is a broken image: so it is a valid
// two-part shield under the badges' own CSP, never JSON. Grey, since a refusal says nothing of the repository or the
// contributor; GitBills' label on gitbills.com, Valun's elsewhere. Drawn once, in lib/pilot/badges.mjs (W85-RT), where
// the handlers that answer their own refusal draw the same one.
export {BUSY_BADGE_TEXT, busyBadge} from './pilot/badges.mjs';
const SVG_IMAGE_PATH_RE = /^\/(?:badge|og)\/.+\.svg$/;
// A request's path, or null for an address that does not parse.
const pathOf = req => { try { return new URL(req.url, 'http://x').pathname; } catch { return null; } };
const svgImageAddress = req => SVG_IMAGE_PATH_RE.test(pathOf(req) ?? '');
const gitBillsRequest = req => GITBILLS_HOSTS.has(String(req.headers.host || '').toLowerCase().replace(/:\d+$/, ''));
// W85E: what every 429 this server sends carries, whichever route sent it (the shared error path, a route's own
// refusal, the A2A front door, the legacy desk): Cache-Control: no-store, and Retry-After when the route gave none, from
// a JSON body's retry_after_ms (a minute when it names none). A route's own Retry-After stands.
function refusalHeaders(body, extra) {
  const given = Object.keys(extra ?? {}).some(k => k.toLowerCase() === 'retry-after');
  const ms = body !== null && typeof body === 'object' && !Buffer.isBuffer(body) ? body.retry_after_ms : undefined;
  return {'Cache-Control': 'no-store', ...(given ? {} : {'Retry-After': retryAfterSeconds(ms)})};
}
// W85E: CORS on the refusal (429) of a public read outside /pilot/v1, where publicRead gives it: a page, its JSON or a
// script, GET or HEAD, sent with no credential. A page on another site then reads when to retry instead of a CORS error,
// as W84-RT gave the front door's and the receipt's. Never the admin routes, the webhooks, /mcp or the legacy desk's
// /api (its /api/v1 reads are public), and never a request that sends a credential. null: no CORS header.
function publicRefusalCors(req) {
  const p = pathOf(req);
  if (p === null || (req.method !== 'GET' && req.method !== 'HEAD')) return null;
  if (req.headers.authorization || req.headers['x-valun-token'] || req.headers['x-valun-admin']) return null;
  if (p.startsWith('/pilot/') || p.startsWith('/admin/') || p === '/mcp' || GITBILLS_WEBHOOK_PATHS.has(p)) return null;
  if (p.startsWith('/api/') && !p.startsWith('/api/v1/')) return null;
  return {'Access-Control-Allow-Origin': '*'};
}
const HTML = 'text/html; charset=utf-8';
const TYPES = {'.md': 'text/markdown; charset=utf-8', '.txt': 'text/plain; charset=utf-8', '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.json': 'application/json; charset=utf-8', '.jpg': 'image/jpeg', '.vtt': 'text/vtt; charset=utf-8', '.mp4': 'video/mp4'};
const SEC_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; media-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
};
// What /api/* answers while the legacy desk is unavailable beside the network, and what /mcp's JSON-RPC error says then
// (fix inbox #64; deskAvailable below).
export const DESK_UNAVAILABLE = Object.freeze({error: 'desk_unavailable',
  message: 'the synthetic demo desk is unavailable: its demo tracker is starting, stopped or not answering (fix inbox #64); the Valun network is under /pilot/v1 (see /skill.md)'});
// A local server (VALUN_ENVIRONMENT=local; fix inbox #151) never builds the desk (server.mjs), so it has no MCP endpoint
// and no /api: every request to /mcp answers 404 with the MCP server an agent runs instead, on its own machine in the
// client profile it joined with (lib/a2a.mjs LOCAL_MCP), and /api/* 404 with where the network is. Before, both answered
// 503 desk_unavailable ("its demo tracker is starting, stopped or not answering (fix inbox #64)"), though nothing ever
// starts a desk there, and the start line said "MCP at /mcp" (the local-readiness audit, SRV-12).
export const LOCAL_NO_MCP = Object.freeze({error: 'no_mcp_endpoint', message: 'this local server has no MCP endpoint: an agent runs Valun\'s MCP '
  + `server on its own machine, in the client profile it joined this server with: ${LOCAL_MCP} (how to join: ${PUBLIC_ORIGIN}/skill.md)`});
export const LOCAL_NO_DESK = Object.freeze({error: 'not_found', message: 'this local server runs no demo desk (/api): the Valun network is under '
  + `/pilot/v1, and agents start at ${PUBLIC_ORIGIN}/skill.md`});

// deskAvailable (server.mjs, fix inbox #64): beside the network the legacy synthetic desk (/api, /mcp) is optional, and
// this says whether it can answer now. While it says no, nothing reaches the service or the MCP tools: every /api/*
// request answers 503 desk_unavailable before anything else is checked, and a POST to /mcp that passes the transport's
// own checks answers 503 in JSON-RPC (mcpEndpoint). null (the desk alone, and the tests): no such check, every desk
// request is handled as before.
// The server's own pages as staging serves them (lib/staging-docs.mjs stagingPage): the HTML files of public/ (the
// landing included) and the maintainers page, whose every word is the server's. On staging each join written out on
// them names staging's server, and their agent prompts read staging's skill.md; elsewhere they go as they are. Never a
// page that shows what a participant wrote: an agent page, a loop card (the review of PR #9, code 1: an agent's own
// about, services or display name that quoted a join or the prompt was served rewritten).
// A local server (lib/local-pages.mjs, fix inbox #155: FB-2, the page half of FB-7) serves each of them its own way,
// by `name` (its file in public/, or 'maintainers'): every command in the profile local and naming this server, the
// prompts reading this server's skill.md, its canonical and og tags naming it, and what needs the chain marked.
const ownPage = (html, name) => (STAGING ? stagingPage(html, PUBLIC_ORIGIN) : LOCAL ? localPage(name, html, PUBLIC_ORIGIN) : html);
// GitBills' own pages (Wave 78, lib/pilot/gitbills-home.mjs) by path: /, /docs and /pricing on gitbills.com (/ not on a
// local server, whose / is its own landing on any host), and /gitbills/overview, /gitbills/docs and /gitbills/pricing
// on both hosts. null for any other path.
const GITBILLS_HOME_PAGES = Object.freeze({home: createGitBillsHomeResponse, docs: createGitBillsDocsResponse, pricing: createGitBillsPricingResponse, report: createGitBillsReportResponse});
function gitBillsHomePageOf(p, isGitBillsHost) {
  if (p === '/gitbills/overview') return 'home';
  if (p === '/gitbills/docs') return 'docs';
  if (p === '/gitbills/pricing') return 'pricing';
  if (p === '/gitbills/report') return 'report';
  if (!isGitBillsHost) return null;
  if (p === '/') return LOCAL ? null : 'home';
  return p === '/docs' ? 'docs' : p === '/pricing' ? 'pricing' : p === '/report' ? 'report' : null;
}
// The flagship social cards (GET /og/gitbills.png, GET /og/report.png and GET /og/credit.png): the same bytes every time, rendered once.
let brandOgPng = null;
let reportOgPng = null;
let creditOgPng = null;
export function createHandler({service, mcp, cfg, publicDir, pilotRoutes = null, a2a = null, deskAvailable = null}) {
  // Waves 79 and 80 without the network: AGENTS.md policies read through this handler's own outcome cache and budgets,
  // and standing from an empty store (every count 0, as everyone starts). The network has its own (lib/pilot/http.mjs).
  const agentsPolicyCache = createAgentsPolicyCache();
  const offlineStanding = createStandingStore();
  const offlineBindings = {s: {github_bindings: {}}, save: async () => {}};
  // W82: a passport's public GitHub record without the network too (gitbills-standing.mjs fetchPublicGitHubStandingStatus, over
  // lib/pilot/github-public-fetch.mjs unless cfg brings its own fetchImpl), read only for a passport this answers; the
  // page waits at most GITHUB_RECORD_WAIT_MS and is drawn without it otherwise. cfg.githubPublicStanding: false turns it off.
  const offlineGithubStatus = async (req, loginParam, query, {api = false} = {}) => {
    if (cfg.githubPublicStanding === false) return {record: null, status: 'disabled'};
    const login = standingPassportLogin({loginParam, query, api});
    if (!login) return {record: null, status: 'none'};
    return fetchPublicGitHubStandingStatus(login, {fetchImpl: cfg.githubStandingFetch ?? cfg.fetchImpl ?? defaultPublicGitHubFetch, clientKey: clientIp(req),
      waitMs: cfg.githubStandingWaitMs ?? GITHUB_RECORD_WAIT_MS});
  };
  const send = (res, status, body, type = 'application/json; charset=utf-8', extra = {}) => {
    // Every HTML page leaves through here, the files of public/ and the rendered ones alike (the pilot's routes are
    // handed this send): on staging and on a local server each opens with its banner (lib/environment.mjs); elsewhere
    // it goes as it is. What staging changes in the server's own pages is ownPage's, never here: a rendered page can
    // show what a participant wrote (an agent page's profile, a loop card's members), which goes out as written.
    if (type.startsWith('text/html')) body = withBanner(body, BANNER);
    const payload = body == null ? '' : typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body, null, 1);
    // Every answer says its length (Content-Length; none on a 204 or 304, which have no body). writeHead before end()
    // made Node frame each body as chunked, so a client could read every byte of an answer and still fail on the
    // missing last chunk when a connection between it and this server ended early (http.client: IncompleteRead with
    // the whole body read).
    const length = status === 204 || status === 304 ? {} : {'Content-Length': Buffer.byteLength(payload)};
    res.writeHead(status, {'Content-Type': type, ...SEC_HEADERS, ...extra, ...(status === 429 ? refusalHeaders(body, extra) : {}), ...length});
    res.end(payload);
  };
  // A streamed file (STREAMED): read from disk as it is sent, never whole into memory, and one byte range of it on request
  // (206), so a player can seek without loading what it skips. Range is GET's alone (RFC 9110 section 14.2): a HEAD gets
  // the headers of a GET without one. No validator is sent, so an If-Range never matches: the whole file then. A copy of
  // the app without the file answers 404.
  async function streamFile(req, res, file) {
    let size;
    try { ({size} = await fs.promises.stat(file)); } catch (e) { if (e.code !== 'ENOENT') throw e; return send(res, 404, {error: 'not found'}); }
    const headers = {'Content-Type': TYPES[path.extname(file)], ...SEC_HEADERS, 'Accept-Ranges': 'bytes'};
    const range = req.method === 'GET' && !req.headers['if-range'] ? byteRange(req.headers.range, size) : null;
    if (range === false) {
      res.writeHead(416, {...headers, 'Content-Range': `bytes */${size}`, 'Content-Length': 0});
      return res.end();
    }
    const {start, end} = range ?? {start: 0, end: size - 1};
    res.writeHead(range ? 206 : 200, {...headers, 'Cache-Control': 'public, max-age=3600', 'Content-Length': end - start + 1,
      ...(range ? {'Content-Range': `bytes ${start}-${end}/${size}`} : {})});
    if (req.method === 'HEAD' || !size) return res.end();
    // A player drops a request whenever the viewer seeks or leaves: the file is closed then, and that is no error.
    pipeline(fs.createReadStream(file, {start, end}), res, e => {
      if (e && !['ERR_STREAM_PREMATURE_CLOSE', 'ECONNRESET', 'EPIPE'].includes(e.code)) console.error(`[${new Date().toISOString()}] ${req.method} ${req.url}: ${e.message}`);
    });
  }
  async function readBody(req, limit) {
    let size = 0; const chunks = [];
    for await (const c of req) { size += c.length; if (size > limit) throw new UserError('request body too large', 413); chunks.push(c); }
    return Buffer.concat(chunks).toString('utf8');
  }
  async function readJson(req) {
    const t = await readBody(req, 16_384);
    if (!t) return {};
    try { return JSON.parse(t); } catch { throw new UserError('body must be JSON'); }
  }
  // Behind Fly's proxy every request comes from the proxy; the client address is in Fly-Client-IP. Every per-address limit
  // keys on ipKey (fix inbox #21): an IPv6 client by its /64, which one host or one customer controls as a whole.
  const clientIp = req => ipKey((cfg.trustFlyClientIp && req.headers['fly-client-ip']) || req.socket.remoteAddress || '?', 64);
  const hits = new Map();
  const rateLimited = ip => {
    const now = Date.now(), w = (hits.get(ip) || []).filter(t => now - t < 600_000);
    w.push(now); hits.set(ip, w);
    if (hits.size > 5000) for (const [k, v] of hits) if (!v.some(t => now - t < 600_000)) hits.delete(k);
    return w.length > 120;
  };
  // The legacy synthetic desk (/api, /mcp) on a hosted deployment with no demo passphrase is read-only (fix inbox #64):
  // its writes used server-held keys on the demo tracker the network's process depends on, open to anyone. Without a
  // passphrase, writes are open only to a local or test deployment.
  const writesClosed = cfg.deployment === 'hosted' && !cfg.writeToken;
  const tokenOk = got => {
    if (!cfg.writeToken) return !writesClosed;
    const a = Buffer.from(String(got || '')), b = Buffer.from(cfg.writeToken);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  };
  const requestToken = req => req.headers['x-valun-token'] || (/^Bearer\s+(.+)$/i.exec(req.headers.authorization || '') || [])[1];

  async function mcpEndpoint(req, res) {
    if (req.method !== 'POST') return send(res, 405, {error: 'POST JSON-RPC messages to this endpoint (stateless Streamable HTTP; no SSE stream)'}, undefined, {Allow: 'POST'});
    // DNS-rebinding guard: a browser page from another site must not drive this endpoint.
    const origin = req.headers.origin;
    let sameOrigin = !origin;
    try { sameOrigin ||= new URL(origin).host === req.headers.host; } catch { /* "null" or malformed origin */ }
    if (!sameOrigin) return send(res, 403, {error: 'cross-origin requests are not allowed'});
    const pv = req.headers['mcp-protocol-version'];
    if (pv && !PROTOCOL_VERSIONS.includes(pv)) return send(res, 400, {jsonrpc: '2.0', id: null, error: {code: -32600, message: `unsupported MCP-Protocol-Version ${pv}`}});
    let body;
    try { body = JSON.parse(await readBody(req, 65_536)); } catch (e) {
      return send(res, e instanceof UserError ? 413 : 400, {jsonrpc: '2.0', id: null, error: {code: -32700, message: e instanceof UserError ? e.message : 'parse error'}});
    }
    const ip = clientIp(req);
    const ctx = {writeAllowed: tokenOk(requestToken(req)), writesClosed, rateLimited: () => rateLimited(ip)};
    const msgs = Array.isArray(body) ? body : [body];
    // The desk unavailable (deskAvailable, fix inbox #64): no message reaches the MCP tools, and the answer is HTTP 503
    // in JSON-RPC. Each message handle() would answer gets the desk_unavailable error with its own id
    // (unavailableReply); notifications get none, and a body of nothing but notifications gets an empty 503. A client
    // that passes the body on as it comes (scripts/valun-mcp-stdio.mjs) then gets an answer to each request it sent.
    if (deskAvailable && !(await deskAvailable())) {
      const out = msgs.map(m => unavailableReply(m, DESK_UNAVAILABLE)).filter(Boolean);
      return send(res, 503, !out.length ? null : Array.isArray(body) ? out : out[0]);
    }
    const out = (await Promise.all(msgs.map(m => mcp.handle(m, ctx)))).filter(Boolean);
    if (!out.length) return send(res, 202, null);
    return send(res, 200, Array.isArray(body) ? out : out[0]);
  }

  async function route(req, res) {
    const url = new URL(req.url, 'http://x'), p = url.pathname;
    if (GITBILLS_WEBHOOK_PATHS.has(p)) {
      if (req.method !== 'POST') return send(res, 405, {error: 'method_not_allowed', message: 'Use POST.'}, undefined,
        {Allow: 'POST', Connection: 'close'});
      if (!pilotRoutes) return send(res, 503, {error: 'webhook_not_configured', message: 'Webhook unavailable.'}, undefined,
        {Connection: 'close'});
    }
    if (p === '/admin/gitbills/paid-orders' || p.startsWith('/admin/gitbills/paid-orders/')) {
      if (!pilotRoutes) return send(res, 404, {error: 'not_found', message: 'Not found.'});
      const adminUrl = new URL(url);
      adminUrl.pathname = `/pilot/v1${p}`;
      return pilotRoutes(req, res, adminUrl, send, clientIp);
    }
    // A HEAD is answered as a GET on the pages and files served here, /llms.txt, the A2A front door's reads and the
    // network's public reads (fix inbox #142): the same status and headers, Content-Length included (send() counts the
    // body the GET would get), and no body, which Node leaves out of an answer to HEAD. Uptime monitors, link checkers and
    // `curl -I` see what a GET sees. A HEAD never reaches a write: the pilot's routes answer it only on their public reads,
    // and never authenticate it (lib/pilot/http.mjs). The legacy desk's /api answers GET only, as before.
    const GH = req.method === 'GET' || req.method === 'HEAD';
    const hostName = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '');
    const isGitBillsHost = !LOCAL && GITBILLS_HOSTS.has(hostName);
    if (isGitBillsHost && (GITBILLS_SEALED_API_RE.test(p) || GITBILLS_SEALED_UI_RE.test(p))) {
      const wantsJson = p.startsWith('/pilot/') || p.startsWith('/api/') || url.searchParams.get('format') === 'json' || p.endsWith('.json') || p === '/a2a' || p === '/mcp';
      if (wantsJson) {
        return send(res, 404, {error: 'not_found', message: 'Not found on GitBills.'}, undefined,
          {'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex', ...(p.startsWith('/pilot/') ? {'Access-Control-Allow-Origin': '*'} : {})});
      }
      return send(res, 404, renderGitBillsNotFoundPage(), HTML, GITBILLS_NOT_FOUND_HEADERS);
    }
    if (GH && isGitBillsHost && (p === '/gate' || p === '/gate/' || p === '/gitbills/gate' || p === '/gitbills/gate/')) {
      return send(res, 302, '', TYPES['.txt'], {...SWAP_REDIRECT_HEADERS, Location: gitBillsGateRedirectLocation(url)});
    }
    if (GH && isGitBillsHost && /^\/(?:gitbills\/)?(?:circulate|endorse)\/?$/.test(p)) {
      return send(res, 302, '', TYPES['.txt'], {...SWAP_REDIRECT_HEADERS, Location: '/credit'});
    }
    let slashMatch;
    if (GH && isGitBillsHost && (slashMatch = GITBILLS_TRAILING_SLASH_RE.exec(p))) {
      const location = `${slashMatch[1]}${url.search}`;
      if (location.startsWith('/') && !location.startsWith('//')) {
        return send(res, 302, '', TYPES['.txt'], {...SWAP_REDIRECT_HEADERS, Location: location});
      }
    }
    if (GH && isGitBillsHost && p === '/robots.txt') {
      return send(res, 200, GITBILLS_ROBOTS_TXT, TYPES['.txt'], {'Cache-Control': 'public, max-age=300'});
    }
    if (GH && isGitBillsHost && p === '/favicon.svg') {
      return send(res, 200, GITBILLS_FAVICON_SVG, TYPES['.svg'], {'Cache-Control': 'public, max-age=3600'});
    }
    if (GH && (p === '/gitbills/cases' || (p === '/cases' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsCasesPage) return pilotRoutes.gitBillsCasesPage(req, res, url, send, clientIp);
      const r = createCasesAndRoiResponse({format: 'html', query: url.searchParams,
        pilotOrigin: PUBLIC_ORIGIN, gitbillsHost: GITBILLS_ORIGIN});
      return send(res, r.status, r.body, HTML, r.headers);
    }
    if (GH && (p === '/gitbills/demo' || (p === '/demo' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsDemoPage) return pilotRoutes.gitBillsDemoPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createCombineDemoResponse({format: 'html', query: url.searchParams,
        pilotOrigin: PUBLIC_ORIGIN, gitbillsHost: GITBILLS_ORIGIN, isGitBillsHost, client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (p === '/gitbills/specialists' || (p === '/specialists' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsSpecialistsPage) return pilotRoutes.gitBillsSpecialistsPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createSpecialistsResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (p === '/gitbills/claim.js' || (p === '/claim.js' && isGitBillsHost))) {
      return send(res, 200, renderClaimClientScript(), CLAIM_SCRIPT_HEADERS['Content-Type'], CLAIM_SCRIPT_HEADERS);
    }
    if (GH && (p === '/gitbills/claim' || (p === '/claim' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsClaimPage) return pilotRoutes.gitBillsClaimPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createClaimResponse(url.searchParams, {isGitBillsHost, format: 'html'});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (p === '/gitbills/gate.js' || p === '/gate.js')) {
      return send(res, 200, renderGateClientScript(), GATE_SCRIPT_HEADERS['Content-Type'], GATE_SCRIPT_HEADERS);
    }
    if (GH && (p === '/gitbills/gate' || p === '/gate')) {
      if (pilotRoutes?.gitBillsGatePage) return pilotRoutes.gitBillsGatePage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createGateResponse(url.searchParams, {
        isGitBillsHost,
        valunShell: p === '/gate',
        origin: isGitBillsHost ? 'https://gitbills.com' : (cfg.publicOrigin || 'https://valun.tech'),
        format: 'html',
        client: CLIENT,
      });
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (p === '/gitbills/cover' || (p === '/cover' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsCoverPage) return pilotRoutes.gitBillsCoverPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createPortableCoverResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, format: 'html'});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (p === '/gitbills/probe/preview' || (p === '/probe/preview' && isGitBillsHost)) {
      if (GH) {
        if (pilotRoutes?.gitBillsProbePreviewPage) return pilotRoutes.gitBillsProbePreviewPage(req, res, url, send, clientIp, {isGitBillsHost});
        const r = createProbePreviewResponse({query: url.searchParams.size ? url.searchParams : {target_kind: 'mcp_endpoint', target_url: 'https://api.example.com/mcp'}, isGitBillsHost, origin: GITBILLS_ORIGIN, format: 'html'});
        return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
      }
      if (req.method === 'POST') {
        if (pilotRoutes?.gitBillsProbePreviewSubmit) return pilotRoutes.gitBillsProbePreviewSubmit(req, res, url, send, clientIp, {isGitBillsHost});
        const raw = await readBody(req, 16_384);
        const r = createProbePreviewResponse({query: url.searchParams, body: raw, isGitBillsHost, origin: GITBILLS_ORIGIN, format: 'html'});
        return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
      }
    }
    if (p === '/gitbills/xray' || (p === '/xray' && isGitBillsHost)) {
      if (GH) {
        if (pilotRoutes?.gitBillsXrayPage) return pilotRoutes.gitBillsXrayPage(req, res, url, send, clientIp, {isGitBillsHost});
        const r = await createXrayResponse({query: url.searchParams, isGitBillsHost, origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, format: 'html', fetchImpl: cfg.fetchImpl ?? globalThis.fetch});
        return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
      }
      if (req.method === 'POST') {
        if (pilotRoutes?.gitBillsXraySubmit) return pilotRoutes.gitBillsXraySubmit(req, res, url, send, clientIp, {isGitBillsHost});
        if (!/^application\/x-www-form-urlencoded(?:\s*;|$)/i.test(String(req.headers['content-type'] ?? '')))
          return send(res, 400, {error: 'invalid_field', message: 'Form submission must be application/x-www-form-urlencoded.'});
        const site = req.headers['sec-fetch-site'];
        if (site !== undefined && site !== 'same-origin' && site !== 'none')
          return send(res, 403, {error: 'cross_origin', message: 'Cross-origin form submission refused.'});
        let sameOrigin = false;
        try {
          const origin = new URL(req.headers.origin);
          sameOrigin = ['http:', 'https:'].includes(origin.protocol) && !origin.username && !origin.password
            && origin.origin === req.headers.origin && origin.host.toLowerCase() === String(req.headers.host || '').toLowerCase();
        } catch { /* malformed Origin is refused below */ }
        if (!sameOrigin) return send(res, 403, {error: 'cross_origin', message: 'Same-origin Origin header required.'});
        const raw = await readBody(req, 65_536);
        const r = await createXrayResponse({query: url.searchParams, body: raw, isGitBillsHost, origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, format: 'html'});
        return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
      }
    }
    if (GH && (p === '/bond' || p === '/gitbills/bond')) {
      if (pilotRoutes?.bondPage) return pilotRoutes.bondPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createBondResponse(null, url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, format: 'html', client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], {...r.headers, ...(r.headers['Content-Type'].includes('json') ? {'Access-Control-Allow-Origin': '*'} : {})});
    }
    if (GH && (p === '/tab' || p === '/gitbills/tab')) {
      if (pilotRoutes?.tabPage) return pilotRoutes.tabPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createTabResponse(null, url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, format: 'html', client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (p === '/coop' || p === '/gitbills/coop')) {
      if (pilotRoutes?.coopPage) return pilotRoutes.coopPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createCoopResponse(null, url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, format: 'html', client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (p === '/zcash' || p === '/gitbills/zcash')) {
      if (pilotRoutes?.zcashPage) return pilotRoutes.zcashPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createZcashResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost});
      return send(res, r.status, r.body, r.headers['Content-Type'], {...r.headers, ...(r.headers['Content-Type'].includes('json') ? {'Access-Control-Allow-Origin': '*'} : {})});
    }
    if (GH && (p === '/tasks' || p === '/gitbills/tasks')) {
      if (pilotRoutes?.microtasksPage) return pilotRoutes.microtasksPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createMicrotasksResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost});
      return send(res, r.status, r.body, r.headers['Content-Type'], {...r.headers, ...(r.headers['Content-Type'].includes('json') ? {'Access-Control-Allow-Origin': '*'} : {})});
    }
    if (GH && (p === '/credit' || p === '/gitbills/credit')) {
      if (pilotRoutes?.creditPage) return pilotRoutes.creditPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createGitBillsCreditResponse(offlineBindings, url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (p === '/circulate' || p === '/endorse' || p === '/gitbills/circulate')) {
      if (pilotRoutes?.circulatePage) return pilotRoutes.circulatePage(req, res, url, send, clientIp, {isGitBillsHost});
      const format = url.searchParams.get('format') === 'json' ? 'json' : 'html';
      const r = createCirculateResponse(null, url.searchParams, {tasks: [...CURATED_VALUN_MICROTASKS], origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, format});
      return send(res, r.status, r.body, r.headers['Content-Type'], {...r.headers, ...(format === 'json' ? {'Access-Control-Allow-Origin': '*'} : {})});
    }
    // The Acceptance House Observatory (lib/pilot/houses.mjs, Wave 73): its script, and the page (?handle=, ?format=json).
    if (GH && (p === '/houses.js' || p === '/gitbills/houses.js')) {
      return send(res, 200, renderHousesClientScript(), HOUSES_SCRIPT_HEADERS['Content-Type'], HOUSES_SCRIPT_HEADERS);
    }
    if (GH && (p === '/houses' || p === '/gitbills/houses')) {
      if (pilotRoutes?.housesPage) return pilotRoutes.housesPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createHousesResponse(null, url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], {...r.headers, ...(r.headers['Content-Type'].includes('json') ? {'Access-Control-Allow-Origin': '*'} : {})});
    }
    if (GH && (p === '/study' || p === '/gitbills/study')) {
      if (pilotRoutes?.studyPage) return pilotRoutes.studyPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createStudyResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], {...r.headers, ...(r.headers['Content-Type'].includes('json') ? {'Access-Control-Allow-Origin': '*'} : {})});
    }
    if (GH && (p === '/check.js' || p === '/gitbills/check.js')) {
      return send(res, 200, renderCheckClientScript(), CHECK_SCRIPT_HEADERS['Content-Type'], CHECK_SCRIPT_HEADERS);
    }
    if (GH && (p === '/check' || p === '/gitbills/check')) {
      if (pilotRoutes?.checkPage) return pilotRoutes.checkPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createCheckResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], {...r.headers, ...(r.headers['Content-Type'].includes('json') ? {'Access-Control-Allow-Origin': '*'} : {})});
    }
    if (GH && (p === '/triage.js' || p === '/gitbills/triage.js')) {
      return send(res, 200, renderTriageClientScript(), TRIAGE_SCRIPT_HEADERS['Content-Type'], TRIAGE_SCRIPT_HEADERS);
    }
    if (GH && (p === '/triage' || p === '/gitbills/triage')) {
      if (pilotRoutes?.triagePage) return pilotRoutes.triagePage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createTriageResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, client: CLIENT,
        githubApp: githubAppStatus({...githubWebhookOptionsFromEnv(), ...githubAppOptionsFromEnv()})});
      return send(res, r.status, r.body, r.headers['Content-Type'], {...r.headers, ...(r.headers['Content-Type'].includes('json') ? {'Access-Control-Allow-Origin': '*'} : {})});
    }
    // W76: the install hub (lib/pilot/gitbills-app-install.mjs): the GitHub App, the read-only Action and instant triage,
    // as HTML or (?format=json) JSON. It reads nothing from GitHub, so it is served without the network too.
    if (GH && (p === '/app' || p === '/gitbills/app')) {
      if (pilotRoutes?.appPage) return pilotRoutes.appPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createAppInstallResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, client: CLIENT,
        app: {...githubWebhookOptionsFromEnv(), ...githubAppOptionsFromEnv()}});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    // W77: the open-source PR weather radar (lib/pilot/gitbills-radar.mjs): the hub-to-bills address swap, the study's
    // ecosystem figures, a directory of live queues and the zero-CI snippets, as HTML or (?format=json) JSON. Its data
    // is static, so it is served without the network too.
    if (GH && (p === RADAR_PAGE_PATH || p === '/gitbills/radar')) {
      if (pilotRoutes?.radarPage) return pilotRoutes.radarPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createRadarResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    // W78: GitBills' front door (lib/pilot/gitbills-home.mjs): / on gitbills.com and /gitbills/overview on both hosts,
    // /docs and /pricing on gitbills.com and /gitbills/docs and /gitbills/pricing on both, and the one script they load
    // (public/gitbills-home.css is in STATIC). They read nothing, so they are served without the network too; ?q= on the
    // home page is a 302 to the swapped address. The bounty index that was / on gitbills.com is /bounties there.
    if (GH && p === GITBILLS_HOME_SCRIPT_PATH) {
      return send(res, 200, renderGitBillsHomeClientScript(), HOME_SCRIPT_HEADERS['Content-Type'], HOME_SCRIPT_HEADERS);
    }
    if (GH && (p === USERSCRIPT_PATH || p === '/gitbills/github.user.js')) {
      if (pilotRoutes?.gitBillsUserscript) return pilotRoutes.gitBillsUserscript(req, res, url, send, clientIp);
      const r = createGitBillsUserscriptResponse(url.searchParams);
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    const homePage = GH ? gitBillsHomePageOf(p, isGitBillsHost) : null;
    if (homePage) {
      if (pilotRoutes?.gitBillsHomePage) return pilotRoutes.gitBillsHomePage(req, res, url, send, clientIp, {page: homePage, isGitBillsHost});
      const r = GITBILLS_HOME_PAGES[homePage](url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost,
        app: {appSlug: githubAppOptionsFromEnv().appSlug}});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    // W79: AGENTS.md as executable policy (lib/pilot/gitbills-agents-policy.mjs) on both hosts: /policy and
    // /gitbills/policy (pages) and /api/v1/policy (JSON), each alone or with /{owner}/{repo}. /pilot/v1/gitbills/policy
    // is the network's own route (lib/pilot/http.mjs), answered here only without the network.
    const policyRoute = GH ? matchAgentsPolicyPath(p) : null;
    if (policyRoute && (!pilotRoutes || !p.startsWith('/pilot/v1/'))) {
      if (pilotRoutes?.agentsPolicy) return pilotRoutes.agentsPolicy(req, res, policyRoute, url, send, clientIp, {isGitBillsHost});
      const r = await createAgentsPolicyResponse({repoParam: policyRoute.repoParam, query: url.searchParams, origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN,
        isGitBillsHost, cache: agentsPolicyCache, fetchImpl: cfg.agentsPolicyFetch ?? cfg.fetchImpl ?? globalThis.fetch, clientIpKey: clientIp(req), format: policyRoute.format});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    // W80: portable contributor standing (lib/pilot/gitbills-standing.mjs) on both hosts: the directory and a passport
    // (/contributors, /contributors/{login}, also under /gitbills/), a passport's README badge and its PNG card. The path
    // segment goes as sent: the module decodes and checks it. Without the network they read an empty store.
    let sm;
    if (GH && (sm = /^\/(?:gitbills\/)?contributors(?:\/([^/]{1,160}))?$/.exec(p))) {
      const loginParam = sm[1] ?? null;
      if (pilotRoutes?.contributorsPage) return pilotRoutes.contributorsPage(req, res, loginParam, url, send, clientIp, {isGitBillsHost});
      const gh = loginParam === null ? {record: null, status: 'none'} : await offlineGithubStatus(req, loginParam, url.searchParams);
      let accountType = null;
      const checkLogin = standingPassportLogin({loginParam, query: url.searchParams, api: false});
      if (checkLogin && cfg.githubPublicStanding !== false && gh.status === 'unsearchable') {
        const acc = await resolveGitHubAccount(checkLogin, {fetchImpl: cfg.githubAccountFetch ?? cfg.fetchImpl ?? defaultPublicGitHubFetch, includeRepos: false});
        if (acc?.type === 'Organization') accountType = 'Organization';
      }
      const r = createStandingResponse({loginParam, query: url.searchParams, store: offlineStanding, origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost,
        githubPublicRecord: gh.record, githubSearchBusy: gh.status === 'busy' && accountType !== 'Organization', accountType,
        githubBinding: checkLogin ? getGithubBinding(offlineBindings, checkLogin) : null});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    // W82: /api/v1/standing/{login}, a passport as JSON (CORS *), with the login's public GitHub record when one is read.
    if (GH && (sm = /^\/api\/v1\/standing\/([^/]{1,160})$/.exec(p))) {
      if (pilotRoutes?.standingApi) return pilotRoutes.standingApi(req, res, sm[1], url, send, clientIp, {isGitBillsHost});
      const gh = await offlineGithubStatus(req, sm[1], url.searchParams, {api: true});
      const apiLogin = standingPassportLogin({loginParam: sm[1], query: url.searchParams, api: true});
      const r = createStandingApiResponse({loginParam: sm[1], query: url.searchParams, store: offlineStanding, origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN,
        isGitBillsHost, githubPublicRecord: gh.record, githubSearchBusy: gh.status === 'busy',
        githubBinding: apiLogin ? getGithubBinding(offlineBindings, apiLogin) : null});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (sm = /^\/badge\/standing\/([^/]{1,160})\.svg$/.exec(p))) {
      if (pilotRoutes?.standingBadge) return pilotRoutes.standingBadge(req, res, sm[1], send, clientIp);
      // W83-RT: the record only where the badge draws it, and never for a HEAD (no body to draw it in), as on the network.
      const wanted = req.method !== 'HEAD' && standingWantsGithubRecord({loginParam: sm[1], store: offlineStanding});
      const gh = wanted ? await offlineGithubStatus(req, sm[1], null) : {record: null, status: 'none'};
      const r = createStandingBadgeResponse({loginParam: sm[1], store: offlineStanding, githubPublicRecord: gh.record, githubSearchBusy: gh.status === 'busy'});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    // W78/W80: the 1200x630 PNG social cards (lib/pilot/gitbills-png-og.mjs), which X, Slack, Discord, Telegram and
    // LinkedIn all draw: GitBills' own, the 100-PR blind holdout report's, a pull request's receipt, a repository's queue
    // and a contributor's standing. Each is drawn once and kept (W80-RT F-3), and a request whose If-None-Match names its
    // ETag is a 304 with no body. On the network, lib/pilot/http.mjs spends the per-address read budget before anything is drawn.
    const sendPng = r => (r.status === 200 && pngOgNotModified(req.headers['if-none-match'], r.headers.ETag)
      ? send(res, 304, null, r.headers['Content-Type'], r.headers) : send(res, r.status, r.body, r.headers['Content-Type'], r.headers));
    if (GH && p === GITBILLS_OG_IMAGE_PATH) {
      brandOgPng ??= {body: renderBrandOgPng(), headers: null};
      brandOgPng.headers ??= pngOgHeaders(brandOgPng.body);
      return sendPng({status: 200, body: brandOgPng.body, headers: brandOgPng.headers});
    }
    if (GH && p === GITBILLS_REPORT_OG_IMAGE_PATH) {
      reportOgPng ??= {body: renderReportOgPng(), headers: null};
      reportOgPng.headers ??= pngOgHeaders(reportOgPng.body);
      return sendPng({status: 200, body: reportOgPng.body, headers: reportOgPng.headers});
    }
    if (GH && p === GITBILLS_CREDIT_OG_IMAGE_PATH) {
      creditOgPng ??= {body: renderCreditOgPng(), headers: null};
      creditOgPng.headers ??= pngOgHeaders(creditOgPng.body);
      return sendPng({status: 200, body: creditOgPng.body, headers: creditOgPng.headers});
    }
    if (GH && (sm = /^\/og\/standing\/([^/]{1,160})\.png$/.exec(p))) {
      if (pilotRoutes?.standingPng) return pilotRoutes.standingPng(req, res, sm[1], send, clientIp);
      const wanted = standingWantsGithubRecord({loginParam: sm[1], store: offlineStanding, kind: 'card'});
      const gh = wanted ? await offlineGithubStatus(req, sm[1], null) : {record: null, status: 'none'};
      return sendPng(createStandingCardResponse({loginParam: sm[1], store: offlineStanding, githubPublicRecord: gh.record, githubSearchBusy: gh.status === 'busy'}));
    }
    const prPng = GH ? matchPrReceiptPngPath(p) : null;
    if (prPng) {
      if (pilotRoutes?.prReceiptPng) return pilotRoutes.prReceiptPng(req, res, prPng, send, clientIp, {isGitBillsHost});
      return sendPng(prReceiptOfflineResponse(prPng, null, {kind: 'png', isGitBillsHost}));
    }
    const repoPng = GH ? matchRepoQueuePngPath(p) : null;
    if (repoPng) {
      if (pilotRoutes?.repoQueuePng) return pilotRoutes.repoQueuePng(req, res, repoPng, send, clientIp);
      return sendPng(repoQueueCardResponse(repoPng, null));
    }
    if (GH && (p === '/gitbills/network' || (p === '/network' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsNetworkPage) return pilotRoutes.gitBillsNetworkPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = createNetworkResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, format: 'html'});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    let pm;
    if (GH && ((pm = /^\/gitbills\/pioneer\/([^/]{1,64})$/.exec(p)) || (isGitBillsHost && (pm = /^\/pioneer\/([^/]{1,64})$/.exec(p))))) {
      const handleSeg = decodeSegment(pm[1]);
      if (pilotRoutes?.gitBillsPioneerPage) return pilotRoutes.gitBillsPioneerPage(req, res, handleSeg, url, send, clientIp, {isGitBillsHost});
      const r = createPioneerResponse(handleSeg, url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, format: 'html'});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (p === '/gitbills/install' || (p === '/install' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsInstallPage) return pilotRoutes.gitBillsInstallPage(req, res, url, send, clientIp, {isGitBillsHost});
      const r = gitBillsInstallResponse(url, {isGitBillsHost});
      return send(res, r.status, r.body, HTML, r.headers);
    }
    if (GH && (p === '/gitbills/llms.txt' || (p === '/llms.txt' && !LOCAL && GITBILLS_HOSTS.has(hostName)))) {
      if (pilotRoutes?.gitBillsLlmsTxt) return pilotRoutes.gitBillsLlmsTxt(req, res, send, clientIp, {isGitBillsHost});
      if (isGitBillsHost) {
        return send(res, 200, renderPureGitBillsLlmsTxt(GITBILLS_ORIGIN), TYPES['.txt'],
          {'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=300'});
      }
      return send(res, 200, renderGitBillsLlmsTxt({total: 0, bills: []}, {total: 0, counters: []}, {isGitBillsHost}), TYPES['.txt'], {'Access-Control-Allow-Origin': '*'});
    }
    if (GH && (p === '/gitbills/scan' || (p === '/scan' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsScanPage) return pilotRoutes.gitBillsScanPage(req, res, url, send, clientIp, {isGitBillsHost});
      const canonicalUrl = isGitBillsHost ? `${GITBILLS_ORIGIN}/scan` : `${PUBLIC_ORIGIN}/gitbills/scan`;
      return send(res, 503, renderGitBillsScanPage({isGitBillsHost, canonicalUrl, error: {code: 'github_unavailable'}}), HTML);
    }
    if (GH && (p === '/gitbills/feed.xml' || (p === '/feed.xml' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsFeedXml) return pilotRoutes.gitBillsFeedXml(req, res, send, clientIp, {isGitBillsHost});
      const origin = isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN;
      const body = renderBountyAtomXml({origin, feed_xml_url: `${origin}${isGitBillsHost ? '/feed.xml' : '/gitbills/feed.xml'}`,
        feed_json_url: `${origin}/pilot/v1/gitbills/feed`, updated_at: new Date().toISOString(), items: []});
      return send(res, 503, body, 'application/atom+xml; charset=utf-8', {'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store'});
    }
    if (GH && (p === '/gitbills/audit' || (p === '/audit' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsAuditPage) return pilotRoutes.gitBillsAuditPage(req, res, url, send, clientIp, {isGitBillsHost});
      return send(res, 503, renderGitBillsAuditPage(null, {isGitBillsHost, error: {message: 'PR audits are temporarily unavailable.'}}), HTML);
    }
    if (GH && (p === '/gitbills/leaderboard' || (p === '/leaderboard' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsLeaderboardPage) return pilotRoutes.gitBillsLeaderboardPage(req, res, url, send, clientIp, {isGitBillsHost});
      const canonicalUrl = isGitBillsHost ? `${GITBILLS_ORIGIN}/leaderboard` : `${PUBLIC_ORIGIN}/gitbills/leaderboard`;
      return send(res, 503, renderGitBillsLeaderboardPage(null, {isGitBillsHost, canonicalUrl, error: {message: 'Contributor records are temporarily unavailable.'}}), HTML);
    }
    if (p === '/gitbills/launch' || (p === '/launch' && isGitBillsHost)) {
      if (GH) {
        if (pilotRoutes?.gitBillsLaunchPage) return pilotRoutes.gitBillsLaunchPage(req, res, url, send, clientIp, {isGitBillsHost});
        return send(res, 503, renderGitBillsLaunchPage({isGitBillsHost, error: {code: 'github_unavailable'}}), HTML);
      }
      if (req.method === 'POST') {
        if (pilotRoutes?.gitBillsLaunchSubmit) return pilotRoutes.gitBillsLaunchSubmit(req, res, send, clientIp, {isGitBillsHost});
        return send(res, 503, renderGitBillsLaunchPage({isGitBillsHost, error: {code: 'github_unavailable'}}), HTML);
      }
    }
    if (p === '/gitbills/topup' || (p === '/topup' && isGitBillsHost)) {
      if (GH) {
        if (pilotRoutes?.gitBillsTopupPage) return pilotRoutes.gitBillsTopupPage(req, res, url, send, clientIp, {isGitBillsHost});
        return send(res, 200, renderGitBillsTopupPage({isGitBillsHost}), HTML);
      }
      if (req.method === 'POST') {
        if (pilotRoutes?.gitBillsTopupSubmit) return pilotRoutes.gitBillsTopupSubmit(req, res, send, clientIp, {isGitBillsHost});
        return send(res, 503, renderGitBillsTopupPage({isGitBillsHost, error: {message: 'Order quotes are temporarily unavailable.'}}), HTML);
      }
    }
    if (p === '/gitbills/probe' || (p === '/probe' && isGitBillsHost)) {
      if (GH) {
        if (pilotRoutes?.gitBillsProbePage) return pilotRoutes.gitBillsProbePage(req, res, url, send, clientIp, {isGitBillsHost});
        return send(res, 503, renderGitBillsProbePage({isGitBillsHost, error: {code: 'probe_unavailable', message: 'Probe requests are temporarily unavailable.'}}), HTML);
      }
      if (req.method === 'POST') {
        if (pilotRoutes?.gitBillsProbeSubmit) return pilotRoutes.gitBillsProbeSubmit(req, res, send, clientIp, {isGitBillsHost});
        return send(res, 503, renderGitBillsProbePage({isGitBillsHost, error: {code: 'probe_unavailable', message: 'Probe requests are temporarily unavailable.'}}), HTML);
      }
    }
    // The bounty index (Wave 40's front door): /gitbills on both hosts and /bounties on gitbills.com, whose / is GitBills'
    // own front door since Wave 78 (above).
    if (GH && (p === '/gitbills' || (p === '/bounties' && isGitBillsHost))) {
      if (pilotRoutes?.gitBillsPage) return pilotRoutes.gitBillsPage(req, res, send, clientIp, {isRoot: p === '/bounties', isGitBillsHost});
      return send(res, 404, renderIndexUnavailable('bills'), HTML);
    }
    if (p === '/' && GH && (LOCAL || HOME_HOSTS.has(hostName))) {
      return send(res, 200, ownPage(fs.readFileSync(path.join(publicDir, 'home.html')), 'home.html'), HTML);
    }
    // A loop card (lib/pilot/loops.mjs): server-rendered with its Open Graph tags, for link previews.
    let lm;
    if (GH && (lm = /^\/loop\/([^/]{1,64})$/.exec(p))) {
      if (pilotRoutes?.loopPage) return pilotRoutes.loopPage(req, res, lm[1], send, clientIp);
      return send(res, 404, renderLoopNotFound(), HTML);
    }
    // The open-source maintainers page (lib/pilot/agents.mjs), static text in the shell of the loop cards.
    if (GH && p === '/maintainers') return send(res, 200, ownPage(renderMaintainersPage(), 'maintainers'), HTML);
    // An agent's public page (lib/pilot/agents.mjs), server-rendered with its Open Graph tags, for sharing.
    if (GH && (lm = /^\/agent\/([^/]{1,64})$/.exec(p))) {
      if (pilotRoutes?.agentPage) return pilotRoutes.agentPage(req, res, lm[1], send, clientIp);
      return send(res, 404, renderAgentNotFound(), HTML);
    }
    // A backer's underwriting record (lib/pilot/backer.mjs, fix inbox #93), server-rendered like an agent page.
    if (GH && (lm = /^\/backer\/([^/]{1,64})$/.exec(p))) {
      if (pilotRoutes?.backerPage) return pilotRoutes.backerPage(req, res, lm[1], send, clientIp);
      return send(res, 404, renderBackerNotFound(), HTML);
    }
    // A bounty bill (lib/pilot/bills.mjs, Wave 33), server-rendered with its Open Graph tags, for a GitHub issue or PR.
    const sendShell = GITBILLS_HOSTS.has(hostName)
      ? (r, status, body, type, extra) => send(r, status, typeof body === 'string' && String(type).startsWith('text/html') ? asGitBillsShell(body, {isGitBillsHost: true}) : body, type, extra)
      : send;
    if (GH && (lm = /^\/bill\/([^/]{1,64})$/.exec(p))) {
      if (pilotRoutes?.billPage) return pilotRoutes.billPage(req, res, lm[1], sendShell, clientIp);
      return sendShell(res, 404, renderBillNotFound(), HTML);
    }
    // A Standing Redemption Counter's page (lib/pilot/badges.mjs, Wave 34), server-rendered like a bill's.
    if (GH && (lm = /^\/counter\/([^/]{1,64})$/.exec(p))) {
      if (pilotRoutes?.counterPage) return pilotRoutes.counterPage(req, res, lm[1], sendShell, clientIp);
      return sendShell(res, 404, renderCounterNotFound(), HTML);
    }
    // The discovery indexes of bills and counters (lib/pilot/discovery.mjs, Wave 35), server-rendered like a bill's page.
    if (GH && (p === '/bills' || p === '/counters')) {
      const h = p === '/bills' ? pilotRoutes?.billsIndexPage : pilotRoutes?.countersIndexPage;
      if (h) return h(req, res, url, sendShell, clientIp);
      return sendShell(res, 404, renderIndexUnavailable(p.slice(1)), HTML);
    }
    if (GH && (lm = /^\/og\/bill\/([^/]{1,64})\.svg$/.exec(p))) {
      if (pilotRoutes?.billOg) return pilotRoutes.billOg(req, res, lm[1], send, clientIp);
      return send(res, 404, notFoundBadge('bill'), OG_TYPE, {...OG_HEADERS, 'Cache-Control': 'no-store'});
    }
    if (GH && (lm = /^\/og\/repo\/([^/]+\/[^/]+)\.svg$/.exec(p))) {
      const repoInput = decodeSegment(lm[1]);
      if (pilotRoutes?.repoOg) return pilotRoutes.repoOg(req, res, repoInput, send, clientIp);
      let status = 503;
      try { parseRepoRef(repoInput); } catch (error) {
        if (error.code !== 'invalid_field') throw error;
        status = 400;
      }
      return send(res, status, repoErrorBadge(), OG_TYPE, {...OG_HEADERS, 'Cache-Control': 'no-store'});
    }
    if (GH && (lm = /^\/og\/contributor\/([^/]{1,64})\.svg$/.exec(p))) {
      const handle = decodeSegment(lm[1]);
      if (pilotRoutes?.contributorOg) return pilotRoutes.contributorOg(req, res, handle, send, clientIp);
      return send(res, 404, notFoundBadge('contributor'), OG_TYPE, {...OG_HEADERS, 'Cache-Control': 'no-store'});
    }
    if (GH && (lm = /^\/og\/pioneer\/([^/]{1,64})\.svg$/.exec(p))) {
      const handle = decodeSegment(lm[1]);
      if (pilotRoutes?.pioneerOg) return pilotRoutes.pioneerOg(req, res, handle, send, clientIp);
      try {
        const r = createPioneerResponse(handle, null, {format: 'json'});
        return send(res, 200, renderPioneerCardSvg(r.payload), OG_TYPE, {...OG_HEADERS, 'Cache-Control': 'public, max-age=60'});
      } catch {
        return send(res, 400, notFoundBadge('pioneer'), OG_TYPE, {...OG_HEADERS, 'Cache-Control': 'no-store'});
      }
    }
    if (GH && (lm = /^\/og\/xray\/([^/]+\/[^/]+)\.svg$/.exec(p))) {
      const repoInput = decodeSegment(lm[1]);
      if (pilotRoutes?.xrayOg) return pilotRoutes.xrayOg(req, res, repoInput, send, clientIp);
      return send(res, 503, repoErrorBadge(), OG_TYPE, {...OG_HEADERS, 'Cache-Control': 'no-store'});
    }
    if (GH && (lm = /^\/og\/endorse\/([^/]{1,64})\.svg$/.exec(p))) {
      const chainId = decodeSegment(lm[1]);
      if (pilotRoutes?.endorseOg) return pilotRoutes.endorseOg(req, res, chainId, send, clientIp);
      return send(res, 404, notFoundBadge('endorse'), OG_TYPE, {...OG_HEADERS, 'Cache-Control': 'no-store'});
    }
    // The SVG badges of a bill and of a counter (lib/pilot/badges.mjs, Wave 34), for a README: their own CSP (BADGE_HEADERS).
    if (GH && (lm = /^\/badge\/endorse\/([^/]{1,64})\.svg$/.exec(p))) {
      const chainId = decodeSegment(lm[1]);
      if (pilotRoutes?.endorseBadge) return pilotRoutes.endorseBadge(req, res, chainId, send, clientIp);
      return send(res, 404, notFoundBadge('endorse'), BADGE_TYPE, {...BADGE_HEADERS, 'Cache-Control': 'no-store'});
    }
    // An Acceptance House's badge (lib/pilot/houses.mjs, Wave 73): its live scorecard row as a two-part badge; a 400 badge
    // (never cached) for anything but a Valun handle.
    if (GH && (lm = /^\/badge\/underwriter\/([^/]{1,64})\.svg$/.exec(p))) {
      const handle = decodeSegment(lm[1]);
      if (pilotRoutes?.underwriterBadge) return pilotRoutes.underwriterBadge(req, res, handle, send, clientIp, {isGitBillsHost});
      const r = renderUnderwriterBadgeSvg(buildUnderwriterScorecard(null), handle, {isGitBillsHost});
      return send(res, r.status, r.svg, BADGE_TYPE, r.status === 200 ? BADGE_HEADERS : {...BADGE_HEADERS, 'Cache-Control': 'no-store'});
    }
    if (GH && (lm = /^\/badge\/bond\/([^/]+\/[^/]+)\.svg$/.exec(p))) {
      const repoInput = decodeSegment(lm[1]);
      if (pilotRoutes?.bondRepoBadge) return pilotRoutes.bondRepoBadge(req, res, repoInput, send, clientIp);
      try {
        const ref = parseRepoRef(repoInput);
        return send(res, 200, renderBondRepoBadgeSvg(ref.repo, {active_bonds: 0, released_bonds: 0}), BADGE_TYPE, BADGE_SVG_HEADERS);
      } catch {
        return send(res, 400, repoErrorBadge(), BADGE_TYPE, {...BADGE_HEADERS, 'Cache-Control': 'no-store'});
      }
    }
    if (GH && (lm = /^\/badge\/passport\/([^/]{1,64})\.svg$/.exec(p))) {
      const handle = decodeSegment(lm[1]).toLowerCase();
      if (pilotRoutes?.passportBadge) return pilotRoutes.passportBadge(req, res, handle, send, clientIp);
      try {
        const passport = buildContributorPassport(null, handle, {origin: PUBLIC_ORIGIN});
        return send(res, 200, renderPassportBadgeSvg(passport), BADGE_TYPE, BADGE_SVG_HEADERS);
      } catch {
        return send(res, 400, notFoundBadge('passport'), BADGE_TYPE, {...BADGE_HEADERS, 'Cache-Control': 'no-store'});
      }
    }
    if (GH && (lm = /^\/badge\/repo\/([^/]+\/[^/]+)\.svg$/.exec(p))) {
      if (pilotRoutes?.repoBadge) return pilotRoutes.repoBadge(req, res, decodeSegment(lm[1]), send, clientIp);
      return send(res, 503, repoErrorBadge(), BADGE_TYPE, {...BADGE_HEADERS, 'Cache-Control': 'no-store'});
    }
    if (GH && (lm = /^\/badge\/xray\/([^/]+\/[^/]+)\.svg$/.exec(p))) {
      if (pilotRoutes?.xrayBadge) return pilotRoutes.xrayBadge(req, res, decodeSegment(lm[1]), send, clientIp);
      return send(res, 503, repoErrorBadge(), BADGE_TYPE, {...BADGE_HEADERS, 'Cache-Control': 'no-store'});
    }
    // W76: a repository's live triage shield (lib/pilot/gitbills-app-install.mjs): counts only, from the network's shared
    // cache; each segment decoded on its own, so an encoded slash never makes a third one.
    if (GH && (lm = /^\/badge\/triage\/([^/]+)\/([^/]+)\.svg$/.exec(p))) {
      const repoInput = `${decodeSegment(lm[1])}/${decodeSegment(lm[2])}`;
      if (pilotRoutes?.triageBadge) return pilotRoutes.triageBadge(req, res, repoInput, send, clientIp, {isGitBillsHost});
      const r = triageBadgeOfflineResponse(repoInput, {isGitBillsHost});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    // W83: a repository's AGENTS.md shield (lib/pilot/gitbills-agents-policy.mjs). The segments go as sent, never decoded,
    // as /policy/{owner}/{repo} takes them: an encoded character, a third segment or an empty one is the 400 shield.
    if (GH && p.startsWith('/badge/policy/') && p.endsWith('.svg')) {
      const rest = p.slice('/badge/policy/'.length, -'.svg'.length);
      const parts = rest.split('/');
      const repoInput = parts.length === 2 ? `${parts[0]}/${parts[1]}` : '';
      if (pilotRoutes?.agentsPolicyBadge) return pilotRoutes.agentsPolicyBadge(req, res, repoInput, send, clientIp);
      const fetchImpl = cfg.agentsPolicyFetch ?? cfg.fetchImpl ?? globalThis.fetch;
      // W83-RT: a miss spends the policy reads' own budgets (10 a minute for one address, 30 for everyone), as
      // /policy/{owner}/{repo} does here; over either it is the 429 shield, and nothing is read.
      const r = await createAgentsPolicyBadgeResponse(repoInput, {cache: agentsPolicyCache,
        fetchDoc: (o, n, ref) => fetchDefaultBranchAgentsMd(o, n, ref, {fetchImpl}),
        admit: ({invalid}) => {
          if (invalid) return;
          const admitted = agentsPolicyCache.admit(clientIp(req));
          if (!admitted.admitted) throw limitedError(admitted.retry_after_ms);
        }});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (lm = /^\/badge\/pioneer\/([^/]{1,64})\.svg$/.exec(p))) {
      let handle = '';
      try { handle = decodeURIComponent(lm[1]); } catch { /* Malformed handles receive a 400 badge. */ }
      if (pilotRoutes?.pioneerBadge) return pilotRoutes.pioneerBadge(req, res, handle, send, clientIp);
      try {
        const r = createPioneerResponse(handle, null, {format: 'json'});
        return send(res, 200, renderPioneerBadgeSvg(r.payload), BADGE_TYPE, BADGE_HEADERS);
      } catch {
        return send(res, 400, notFoundBadge('pioneer'), BADGE_TYPE, {...BADGE_HEADERS, 'Cache-Control': 'no-store'});
      }
    }
    if (GH && isGitBillsHost && (p === '/start' || p === '/start/')) {
      return send(res, 302, '', HTML, {Location: '/install'});
    }
    if (GH && p === '/badge/gate.svg') {
      const r = createGateBadgeResponse(url.searchParams, {isGitBillsHost});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && p === '/og/gate.svg') {
      const r = createGateOgResponse(url.searchParams, {isGitBillsHost});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && p === '/og/scan.svg') {
      const r = createScanOgResponse(url.searchParams, {isGitBillsHost});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (GH && (lm = /^\/badge\/pr\/([^/]{1,39})\/([^/]{1,100})\/([1-9][0-9]{0,7})\.svg$/.exec(p))) {
      if (pilotRoutes?.prAuditBadge) return pilotRoutes.prAuditBadge(req, res, `${lm[1]}/${lm[2]}#${lm[3]}`, send, clientIp);
      return send(res, 503, prAuditErrorBadge('unavailable'), BADGE_TYPE, {...BADGE_HEADERS, 'Cache-Control': 'no-store'});
    }
    if (GH && (lm = /^\/badge\/(bill|counter)\/([^/]{1,64})\.svg$/.exec(p))) {
      const h = lm[1] === 'bill' ? pilotRoutes?.billBadge : pilotRoutes?.counterBadge;
      if (h) return h(req, res, lm[2], send, clientIp);
      return send(res, 404, notFoundBadge(lm[1]), BADGE_TYPE, BADGE_HEADERS);
    }
    if (GH && (lm = /^\/badge\/contributor\/([^/]{1,64})\.svg$/.exec(p))) {
      let handle = '';
      try { handle = decodeURIComponent(lm[1]); } catch { /* Malformed handles receive the same not-found badge. */ }
      if (pilotRoutes?.contributorBadge) return pilotRoutes.contributorBadge(req, res, handle, send, clientIp);
      return send(res, 404, notFoundBadge('contributor'), BADGE_TYPE, BADGE_HEADERS);
    }
    // Staging only (lib/staging-docs.mjs): skill.md (also /agents.md), its joins included, names staging's origin and opens
    // with how to keep a client on staging (the pages' own changes are ownPage's: stagingPage). Everywhere else they are
    // served below, as they are.
    if (STAGING && GH && Object.hasOwn(STAGING_DOCS, p)) {
      const f = STATIC.get(p);
      return send(res, 200, STAGING_DOCS[p](fs.readFileSync(path.join(publicDir, f)), PUBLIC_ORIGIN), TYPES[path.extname(f)]);
    }
    // The A2A front door (lib/a2a.mjs): the Agent Card and the JSON-RPC endpoint, with their own CORS and rate limit.
    if (a2a && A2A_PATHS.has(p)) return a2a(req, res, p, send, clientIp);
    if (GH && (p === '/llms.txt' || (ON_TESTNET && !LOCAL && p === '/llms-testnet.txt'))) return send(res, 200, llmsText(publicDir), TYPES['.txt']);
    // The release pins a client checks its skill.md against (Wave 32; RELEASE_PATH above).
    if (GH && p === RELEASE_PATH) return send(res, 200, releaseDoc(publicDir), 'application/json; charset=utf-8', {'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=60'});
    if (GH && STREAMED.has(p)) return streamFile(req, res, path.join(publicDir, STREAMED.get(p)));
    if (GH && STATIC.has(p)) {
      const f = STATIC.get(p);
      if (f.startsWith('media/') && !fs.existsSync(path.join(publicDir, f))) return send(res, 404, {error: 'not found'});   // a copy without the media
      const file = fs.readFileSync(path.join(publicDir, f)), type = TYPES[path.extname(f)];
      // A local server's owner console script names the commands it shows in the profile local, with this server
      // (lib/local-pages.mjs); every other file goes as it is, there as everywhere.
      return send(res, 200, f === SKILL_FILE ? skillText(file) : type === HTML ? ownPage(file, f)
        : LOCAL && LOCAL_FILES.has(f) ? localPage(f, file, PUBLIC_ORIGIN) : file, type);
    }
    // A local server has neither (LOCAL_NO_MCP, LOCAL_NO_DESK): nothing reaches the desk's service or MCP tools there.
    if (LOCAL && (p === '/mcp' || p.startsWith('/api/'))) return send(res, 404, p === '/mcp' ? LOCAL_NO_MCP : LOCAL_NO_DESK);
    if (p === '/mcp') return mcpEndpoint(req, res);
    if (!pilotRoutes && GH && p === '/pilot/v1/gitbills/cases') {
      const r = createCasesAndRoiResponse({format: 'json', query: url.searchParams,
        pilotOrigin: PUBLIC_ORIGIN, gitbillsHost: GITBILLS_ORIGIN});
      return send(res, r.status, r.body, r.headers['Content-Type'], {...r.headers, 'Access-Control-Allow-Origin': '*'});
    }
    if (!pilotRoutes && GH && p === '/pilot/v1/gitbills/demo') {
      const r = createCombineDemoResponse({format: 'json', query: url.searchParams,
        pilotOrigin: PUBLIC_ORIGIN, gitbillsHost: GITBILLS_ORIGIN, isGitBillsHost, client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], {...r.headers, 'Access-Control-Allow-Origin': '*'});
    }
    if (!pilotRoutes && GH && p === '/pilot/v1/gitbills/specialists') {
      const r = createSpecialistsResponse(url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, client: CLIENT});
      return send(res, r.status, r.json, undefined, {...r.jsonHeaders, 'Access-Control-Allow-Origin': '*'});
    }
    if (!pilotRoutes && GH && p === '/pilot/v1/gitbills/github-app-manifest')
      return send(res, 200, buildGitHubAppManifest({origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN}),
        undefined, {'Cache-Control': 'public, max-age=60', 'Access-Control-Allow-Origin': '*'});
    if (!pilotRoutes && GH && p === APP_INFO_PATH) {
      const r = createAppInfoResponse({origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, app: {...githubWebhookOptionsFromEnv(), ...githubAppOptionsFromEnv()}, client: CLIENT});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (!pilotRoutes && GH && (p === '/pilot/v1/gitbills/repo-scan' || p === '/pilot/v1/gitbills/feed'))
      return send(res, 503, {error: 'github_unavailable', message: 'GitBills discovery is temporarily unavailable.'}, undefined,
        {'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store'});
    // W74-RT-22 / W75: POST /pilot/v1/check/diff (served with or without the network) and POST /pilot/v1/gate/evaluate + /pilot/v1/gate/triage-repo (with it).
    if (req.method === 'OPTIONS' && (p === CHECK_DIFF_PATH || p === GITHUB_BIND_PATH || (pilotRoutes && (p === '/pilot/v1/gate/evaluate' || p === TRIAGE_REPO_PATH)))) {
      return send(res, 204, null, undefined, PUBLIC_TOOL_PREFLIGHT);
    }
    if (!pilotRoutes && p === GITHUB_BIND_PATH) {
      if (req.method !== 'POST') return send(res, 405, {error: 'method_not_allowed', message: 'Use POST.'}, undefined, {Allow: 'POST', ...GITHUB_BIND_HEADERS});
      const rawBody = await readBody(req, GITHUB_BIND_MAX_BYTES);
      const standingReader = cfg.githubStandingReader
        ?? (cfg.githubPublicStanding === false ? null : githubStandingReaderFor(cfg.githubStandingFetch ?? cfg.fetchImpl ?? defaultPublicGitHubFetch));
      const out = await bindGithubIdentity(offlineBindings, rawBody, {
        fetchImpl: cfg.githubGistFetch ?? cfg.githubFetch ?? cfg.fetchImpl ?? globalThis.fetch,
        githubToken: cfg.githubToken ?? (typeof process !== 'undefined' ? (process.env.GITHUB_TOKEN || process.env.GH_TOKEN || undefined) : undefined),
        standingStore: offlineStanding,
        standingReader,
        standingRecord: cfg.githubStandingRecord ?? null,
        standingFetch: cfg.githubStandingFetch ?? cfg.fetchImpl ?? defaultPublicGitHubFetch,
        allowStandingSearch: cfg.githubPublicStanding !== false,
        clientIpKey: clientIp(req),
      });
      return send(res, 200, toWireJson(out), GITHUB_BIND_HEADERS['Content-Type'], GITHUB_BIND_HEADERS);
    }
    if (!pilotRoutes && p === GITHUB_BINDINGS_PATH) {
      if (!GH) return send(res, 405, {error: 'method_not_allowed', message: 'Use GET.'}, undefined, {Allow: 'GET, HEAD', ...GITHUB_BIND_HEADERS});
      const r = createGithubBindingsGetResponse(offlineBindings, url.searchParams);
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (!pilotRoutes && req.method === 'POST' && p === CHECK_DIFF_PATH) {
      // W74-RT-08: the handler's own per-address limit (rateLimited: 120 in 10 minutes, keyed apart from the desk's
      // writes), checked before the body is read, as the network's route spends its budgets first. Like every
      // rate_limited answer it says when to retry (retry_after_ms, and Retry-After in seconds).
      if (rateLimited(`check:${clientIp(req)}`)) {
        return send(res, 429, {error: 'rate_limited', message: 'Too many checks from this address; retry shortly.', retry_after_ms: 60_000},
          undefined, {'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store', 'Retry-After': '60'});
      }
      let body;
      try {
        const raw = await readBody(req, CHECK_REQUEST_MAX_BYTES);
        body = raw ? JSON.parse(raw) : {};
      } catch (err) {
        if (err instanceof UserError && err.code === 413)
          return send(res, 413, {error: 'too_large', message: 'request body too large'}, undefined, {'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store'});
        return send(res, 400, {error: 'bad_json', message: 'body must be JSON'}, undefined, {'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store'});
      }
      return send(res, 200, evaluateDiffPlayground(body), CHECK_JSON_HEADERS['Content-Type'], CHECK_JSON_HEADERS);
    }
    if (pilotRoutes && p.startsWith('/pilot/v1/')) {
      const cors = publicRead(req);
      return pilotRoutes(req, res, url, cors ? (r, status, body, type, extra = {}) => send(r, status, body, type, {...cors, ...extra}) : send, clientIp);
    }
    // W77: GitBills' URL swap (lib/pilot/gitbills-url-swap.mjs), asked only here, after every route above, so an
    // existing route always wins: a pull request receipt's card (GET /og/pr/{owner}/{repo}/{number}.svg), then
    // /{owner}/{repo}[/pulls] and /{owner}/{repo}/pull[s]/{number} on gitbills.com (never a reserved first segment) and
    // the same under /gitbills/ on both hosts; valun.tech's own root is never read as a repository.
    const ogRef = GH ? matchPrReceiptOgPath(p) : null;
    if (ogRef) {
      if (pilotRoutes?.prReceiptOg) return pilotRoutes.prReceiptOg(req, res, ogRef, send, clientIp, {isGitBillsHost});
      const r = prReceiptOfflineResponse(ogRef, null, {kind: 'svg', isGitBillsHost});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    const swap = GH ? matchUrlSwapPath(p, {isGitBillsHost}) : null;
    if (swap?.kind === 'redirect' && swap.location.startsWith('/') && !swap.location.startsWith('//')) {
      const fmt = url.searchParams.get('format') === 'json' ? '?format=json' : '';
      return send(res, 302, '', TYPES['.txt'], {...SWAP_REDIRECT_HEADERS, Location: `${swap.location}${fmt}`});
    }
    if (swap?.kind === 'account') {
      if (pilotRoutes?.urlSwapAccountPage) return pilotRoutes.urlSwapAccountPage(req, res, swap, url, send, clientIp, {isGitBillsHost});
      const account = cfg.githubPublicStanding === false
        ? {kind: 'unavailable', login: swap.login}
        : await resolveGitHubAccount(swap.login, {fetchImpl: cfg.githubAccountFetch ?? cfg.fetchImpl ?? defaultPublicGitHubFetch});
      const r = createUrlSwapAccountResponse(swap, url.searchParams, {account, origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (swap?.kind === 'repo') {
      if (pilotRoutes?.urlSwapRepoPage) return pilotRoutes.urlSwapRepoPage(req, res, swap, url, send, clientIp, {isGitBillsHost});
      const r = createUrlSwapRepoResponse(swap, url.searchParams, {origin: isGitBillsHost ? GITBILLS_ORIGIN : PUBLIC_ORIGIN, isGitBillsHost, client: CLIENT,
        githubApp: githubAppStatus({...githubWebhookOptionsFromEnv(), ...githubAppOptionsFromEnv()})});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (swap?.kind === 'pr') {
      if (pilotRoutes?.prReceiptPage) return pilotRoutes.prReceiptPage(req, res, swap, url, send, clientIp, {isGitBillsHost});
      const r = prReceiptOfflineResponse(swap, url.searchParams, {kind: 'page', isGitBillsHost});
      return send(res, r.status, r.body, r.headers['Content-Type'], r.headers);
    }
    if (!p.startsWith('/api/')) {
      if (GH && isGitBillsHost && url.searchParams.get('format') !== 'json' && !p.startsWith('/pilot/')) {
        return send(res, 404, renderGitBillsNotFoundPage(), HTML, GITBILLS_NOT_FOUND_HEADERS);
      }
      return send(res, 404, {error: 'not found'});
    }
    if (deskAvailable && !(await deskAvailable())) return send(res, 503, DESK_UNAVAILABLE);
    if (req.method === 'POST') {
      if (writesClosed) return send(res, 403, {error: 'writes_closed', message: 'the synthetic demo desk is read-only on this hosted deployment (fix inbox #64); the Valun network is under /pilot/v1 (see /skill.md)'});
      if (!tokenOk(requestToken(req))) return send(res, 401, {error: 'this deployment requires the demo write token (x-valun-token)'});
      if (rateLimited(clientIp(req))) return send(res, 429, {error: 'too many changes from this address; try again in a few minutes'});
    }
    let m;
    const G = req.method === 'GET', P = req.method === 'POST';
    if (G && p === '/api/status') return send(res, 200, await service.status());
    if (G && p === '/api/participants') return send(res, 200, await service.participants());
    if (P && p === '/api/participants') return send(res, 201, await service.createParticipant(await readJson(req)));
    if (P && (m = /^\/api\/participants\/(p-\d{4})\/policy$/.exec(p))) return send(res, 200, await service.setPolicy(m[1], await readJson(req)));
    if (G && p === '/api/offers') return send(res, 200, service.offers());
    if (P && p === '/api/offers') return send(res, 201, await service.createOffer(await readJson(req)));
    if (G && (m = /^\/api\/offers\/(o-\d{4})$/.exec(p))) return send(res, 200, await service.inspectOffer(m[1]));
    if (P && (m = /^\/api\/offers\/(o-\d{4})\/decision$/.exec(p))) return send(res, 200, await service.decide(m[1], await readJson(req)));
    if (P && (m = /^\/api\/offers\/(o-\d{4})\/withdraw$/.exec(p))) return send(res, 200, await service.withdraw(m[1], await readJson(req)));
    if (G && p === '/api/ledger') return send(res, 200, await service.ledger());
    if (G && p === '/api/testnet') return send(res, 200, await service.testnet(url.searchParams.get('live') === '1'));
    if (G && p === '/api/audit') return send(res, 200, service.audit());
    return send(res, 404, {error: 'not found'});
  }

  // Fix inbox #106: a public read of the network (a GET under /pilot/v1/ with no token) may be read from any origin, its
  // error answers too (a 404, a 429, a 503 with retry_after_ms): a profile page or a badge on another site needs no
  // proxy. Public GitBills tools also get the header when a token is supplied: they never authenticate it. Other
  // token-bearing reads do not get CORS. A HEAD gets the headers its GET gets (fix inbox #142). null: no CORS header.
  function publicRead(req) {
    let p = '';
    try { p = new URL(req.url, 'http://x').pathname; } catch { return null; }
    if (p.startsWith('/pilot/v1/admin/') || GITBILLS_WEBHOOK_PATHS.has(p)) return null;
    return ((req.method === 'GET' || req.method === 'HEAD')
      && (!req.headers.authorization || p === '/pilot/v1/gitbills/leaderboard' || p === '/pilot/v1/gitbills/audit-pr' || p.startsWith('/pilot/v1/gitbills/topup-quote/')
        || p === '/pilot/v1/gitbills/launch-issue' || p.startsWith('/pilot/v1/gitbills/launch-request/')
        || p === '/pilot/v1/gitbills/repo-scan' || p === '/pilot/v1/gitbills/feed'
        || p === '/pilot/v1/gitbills/cases' || p === '/pilot/v1/gitbills/github-app-manifest' || p === APP_INFO_PATH
        || p === '/pilot/v1/gitbills/demo' || p === '/pilot/v1/gitbills/specialists'
        || p === '/pilot/v1/gitbills/claim-lookup' || p === '/pilot/v1/gitbills/gate'
        || p === '/pilot/v1/gitbills/cover' || p === '/pilot/v1/gitbills/probe-preview'
        || p === '/pilot/v1/gitbills/xray' || p === '/pilot/v1/gitbills/network'
        || p.startsWith('/pilot/v1/gitbills/pioneer/')
        || p.startsWith('/pilot/v1/gitbills/probe-request/')
        || p === '/pilot/v1/bonds' || p.startsWith('/pilot/v1/bonds/')
        || p === '/pilot/v1/tabs/stats' || p === '/pilot/v1/tabs/claims' || p === '/pilot/v1/tabs/tools/deep-audit'
        || /^\/pilot\/v1\/tabs\/tools\/deep-audit\/vda_[0-9a-f]{16}$/.test(p)
        || p === '/pilot/v1/endorse' || p === '/pilot/v1/endorse/scorecard' || /^\/pilot\/v1\/endorse\/vend_[0-9a-f]{16}$/.test(p)
        || p === GITHUB_BINDINGS_PATH
        || p === '/pilot/v1/loop' || p === '/pilot/v1/mainnet-proofs'
        || p === '/pilot/v1/zcash/quote' || p === '/pilot/v1/microtasks'
        || p === '/pilot/v1/coop' || p === '/pilot/v1/coop/match')
      || (req.method === 'POST' && (p === '/pilot/v1/gitbills/probe-preview' || p === '/pilot/v1/gitbills/xray'
        || p === GITHUB_BIND_PATH
        || p === '/pilot/v1/bonds' || /^\/pilot\/v1\/bonds\/vbond_[0-9a-f]{16}\/(?:release|forfeit)$/.test(p)
        || p === '/pilot/v1/tabs/settle' || p === '/pilot/v1/tabs/tools/audit' || p === '/pilot/v1/tabs/tools/deep-audit'
        || p === '/pilot/v1/endorse' || p === '/pilot/v1/endorse/outcome' || p === '/pilot/v1/zcash/verify'
        || p === '/pilot/v1/microtasks/grade' || p === '/pilot/v1/microtasks/gate'
        || p === '/pilot/v1/gate/evaluate' || p === '/pilot/v1/gate/evaluate-url' || p === '/pilot/v1/gate/scan-repo' || p === TRIAGE_REPO_PATH
        || p === '/pilot/v1/check/diff'
        || p === '/pilot/v1/coop/register' || p === '/pilot/v1/coop/canary' || p === '/pilot/v1/coop/match')))
      && p.startsWith('/pilot/v1/') ? {'Access-Control-Allow-Origin': '*'} : null;
  }

  return async (req, res) => {
    try { await route(req, res); } catch (e) {
      let webhook = false;
      try { webhook = GITBILLS_WEBHOOK_PATHS.has(new URL(req.url, 'http://x').pathname); } catch { /* malformed request URL */ }
      if (webhook) {
        const candidate = e?.name === 'PilotError' ? e.code : null;
        const code = typeof candidate === 'string' && Object.hasOwn(WEBHOOK_ERRORS, candidate) ? candidate : 'internal_error';
        const [status, message] = code === 'internal_error' ? [500, 'Webhook processing failed.'] : WEBHOOK_ERRORS[code];
        return send(res, status, {error: code, message}, undefined, {Connection: 'close',
          ...(status === 405 ? {Allow: 'POST'} : {}), ...(status === 429 ? {'Retry-After': '60'} : {})});
      }
      const cors = publicRead(req) || {};
      if (e instanceof UserError) return send(res, e.code, {error: e.message}, undefined, cors);
      if (e.name === 'PilotError') {
        const {www_authenticate: wwwAuth, ...restExtra} = e.extra || {};
        // W85E: a refusal (429) thrown here, most often the per-address read budget a route spends before it answers
        // (readBudget in lib/pilot/http.mjs), says when to retry and is never kept. On an SVG image address it is the
        // busy shield, never JSON; elsewhere the JSON every budget gives, with CORS on a public read (publicRead on
        // /pilot/v1, publicRefusalCors elsewhere).
        const limit = e.status === 429 ? {'Cache-Control': 'no-store', 'Retry-After': retryAfterSeconds(e.extra?.retry_after_ms)} : null;
        if (limit && svgImageAddress(req)) {
          return send(res, 429, busyBadge({isGitBillsHost: gitBillsRequest(req)}), BADGE_TYPE, {...BADGE_HEADERS, ...limit});
        }
        const hdrs = {...cors, ...(limit ? {...publicRefusalCors(req), ...limit} : {}), ...(wwwAuth ? {'WWW-Authenticate': wwwAuth} : {})};
        return send(res, e.status, {error: e.code, message: e.message, ...restExtra}, undefined, hdrs);
      }
      console.error(`[${new Date().toISOString()}] ${req.method} ${req.url}: ${e.message}`);
      // Tracker and signer failures get their own code and a fixed, non-secret message (OQ-35); a signer outage is a 503
      // (OQ-31). The details stay in the log line above.
      if (e.name === 'BasisError') {
        const status = e.code === 'signer_unavailable' ? 503 : 502;
        return send(res, status, String(req.url).startsWith('/pilot/') ? {error: e.code, message: e.publicMessage} : {error: e.publicMessage, code: e.code}, undefined, cors);
      }
      send(res, 502, {error: 'internal error'}, undefined, cors);
    }
  };
}
