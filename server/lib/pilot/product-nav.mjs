// The one main nav of Valun's product pages (valun.tech/gate, /triage, /study, /check, /circulate, /houses, /tasks, /bond, /tab, /coop, /zcash):
// the same links in the same order, aria-current on the page's own. Its words stay clear of the gate's forbidden words
// (test FORBIDDEN_RE) but for its link to valun.tech's own Zcash page, so valun.tech/gate can use it; gitbills.com's
// pages use GITBILLS_NAV, which has no such exception.
export const PRODUCT_NAV = Object.freeze([
  ['/', 'Home'], ['/gate', 'PR Gate'], ['/triage', 'Triage'], ['/study', 'Study'], ['/check', 'Diff X-Ray'], ['/circulate', 'Circulate'], ['/houses', 'Houses'], ['/tasks', 'Micro-Tasks'], ['/bond', 'Bonded PRs'],
  ['/tab', 'Agent Tabs'], ['/coop', 'Compute Co-op'], ['/zcash', 'Zcash'], ['/network', 'Network'], ['/start', 'Start'],
].map(Object.freeze));

// The main nav of GitBills' pages on gitbills.com: six routes since Wave 91 (Wave 83 had five), Home first and the
// install hub last, with /credit unifying state-free agent credit and Proof-of-Work reserves.
// /radar, /study and /pricing left the nav, not the site: they are served as before, and renderGitBillsFooter (below)
// still links them. /docs is lib/pilot/gitbills-home.mjs's, /contributors the standing pages'. Its words stay clear of
// every one of the gate's forbidden words, with no exception.
export const GITBILLS_NAV = Object.freeze([
  ['/', 'Home'],
  ['/triage', 'Triage'],
  ['/contributors', 'Standing'],
  ['/credit', 'Credit'],
  ['/docs', 'Docs'],
  ['/app', 'Install'],
].map(Object.freeze));

// The separator between links, built from its code point so this file stays plain ASCII.
const MIDDOT = String.fromCharCode(0xb7);
const navLinks = (items, current) => items
  .map(([href, label]) => `<a href="${href}"${href === current ? ' aria-current="page"' : ''}>${label}</a>`).join(` ${MIDDOT} `);

export const productNav = current => navLinks(PRODUCT_NAV, current);
export const gitBillsNav = current => navLinks(GITBILLS_NAV, current);

// The header every GitBills page wears: the GitBills name (public/gitbills-home.css draws its mark before it) and
// GITBILLS_NAV, with aria-current on `current`. On valun.tech (isGitBillsHost false) the same pages wear Valun's name
// and PRODUCT_NAV, as /radar, /app and /study do there. The nav is exactly `<nav aria-label="Main">` around
// gitBillsNav(current), the markup the older GitBills pages and their tests use.
export function renderGitBillsTopHeader(current = '', {isGitBillsHost = true} = {}) {
  const gitBills = isGitBillsHost !== false;
  const nav = gitBills ? gitBillsNav(current) : productNav(current);
  const brand = gitBills ? '<a class="brand gb-brand" href="/">GitBills</a>' : '<a class="brand" href="/">Valun</a>';
  return `<header class="top gb-top">${brand}<nav aria-label="Main">${nav}</nav></header>`;
}

// The footer of the same pages: the product's own links and one line. On gitbills.com it names GitBills alone and links
// pure GitBills pages; on valun.tech it adds where the signed receipts come from. GitBills-only pages are /gitbills/<name>
// on valun.tech.
const GITBILLS_FOOTER_LINKS = Object.freeze([
  ['docs', 'Docs'], ['report', 'Report'], ['pricing', 'Pricing'], ['/triage', 'Triage'], ['/check', 'Diff X-Ray'], ['/policy', 'AGENTS.md'], ['contributors', 'Standing'], ['credit', 'Credit'], ['/verify', 'Verify'], ['/app', 'Install'],
].map(Object.freeze));
const VALUN_FOOTER_LINKS = Object.freeze([
  ['docs', 'Docs'], ['report', 'Report'], ['pricing', 'Pricing'], ['/radar', 'Radar'], ['/study', 'Evidence'], ['contributors', 'Standing'], ['/app', 'Install'],
].map(Object.freeze));
export function renderGitBillsFooter({isGitBillsHost = true} = {}) {
  const gitBills = isGitBillsHost !== false;
  const href = path => (path.startsWith('/') ? path : gitBills ? `/${path}` : `/gitbills/${path}`);
  const items = gitBills ? GITBILLS_FOOTER_LINKS : VALUN_FOOTER_LINKS;
  const links = items.map(([path, label]) => `<li><a href="${href(path)}">${label}</a></li>`).join('');
  const repo = '<li><a href="https://github.com/fitzss/gitbills" rel="noopener noreferrer">GitHub</a></li>';
  const xLink = '<li><a href="https://x.com/gitbills" rel="noopener noreferrer">@gitbills</a></li>';
  const line = gitBills
    ? `<p>GitBills ${MIDDOT} Standing for pull requests. Free for open source.</p>`
    : `<p>GitBills ${MIDDOT} Standing for pull requests. Signed receipts follow the open Valun specification.</p>`;
  return `<footer class="foot gb-foot">${line}<nav aria-label="Footer"><ul>${links}${repo}${xLink}</ul></nav></footer>`;
}
