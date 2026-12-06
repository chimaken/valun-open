// The one main nav of Valun's product pages (valun.tech/gate, /triage, /study, /check, /circulate, /houses, /tasks, /bond, /tab, /coop, /zcash):
// the same links in the same order, aria-current on the page's own. Its words stay clear of the gate's forbidden words
// (test FORBIDDEN_RE) but for its link to valun.tech's own Zcash page, so valun.tech/gate can use it; gitbills.com's
// pages use GITBILLS_NAV, which has no such exception.
export const PRODUCT_NAV = Object.freeze([
  ['/', 'Home'], ['/gate', 'PR Gate'], ['/triage', 'Triage'], ['/study', 'Study'], ['/check', 'Diff X-Ray'], ['/circulate', 'Circulate'], ['/houses', 'Houses'], ['/tasks', 'Micro-Tasks'], ['/bond', 'Bonded PRs'],
  ['/tab', 'Agent Tabs'], ['/coop', 'Compute Co-op'], ['/zcash', 'Zcash'], ['/network', 'Network'], ['/start', 'Start'],
].map(Object.freeze));

// The main nav of GitBills' pages on gitbills.com (Wave 78): the standalone product's eight routes, Home first and the
// install hub last, so a maintainer on gitbills.com never lands on Valun's network, agent or payment pages from it.
// Each path is one gitbills.com serves at its root once lib/http.mjs wires Waves 78 to 80 (/docs and /pricing are
// lib/pilot/gitbills-home.mjs's, /contributors the standing pages'; /triage, /radar, /study and /app are served today).
// Its words stay clear of the forbidden words, Zcash's included.
export const GITBILLS_NAV = Object.freeze([
  ['/', 'Home'],
  ['/triage', 'Triage'],
  ['/radar', 'Radar'],
  ['/contributors', 'Standing'],
  ['/study', 'Evidence'],
  ['/docs', 'Docs'],
  ['/pricing', 'Pricing'],
  ['/app', 'Install'],
].map(Object.freeze));

const navLinks = (items, current) => items
  .map(([href, label]) => `<a href="${href}"${href === current ? ' aria-current="page"' : ''}>${label}</a>`).join(' · ');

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

// The footer of the same pages: the product's own links and one line. On gitbills.com it names GitBills alone; on
// valun.tech it adds where the signed receipts come from. GitBills-only pages are /gitbills/<name> on valun.tech.
const FOOTER_LINKS = Object.freeze([
  ['docs', 'Docs'], ['pricing', 'Pricing'], ['/radar', 'Radar'], ['/study', 'Evidence'], ['contributors', 'Standing'], ['/app', 'Install'],
].map(Object.freeze));
export function renderGitBillsFooter({isGitBillsHost = true} = {}) {
  const gitBills = isGitBillsHost !== false;
  const href = path => (path.startsWith('/') ? path : gitBills ? `/${path}` : `/gitbills/${path}`);
  const links = FOOTER_LINKS.map(([path, label]) => `<li><a href="${href(path)}">${label}</a></li>`).join('');
  const repo = '<li><a href="https://github.com/fitzss/gitbills" rel="noopener noreferrer">GitHub</a></li>';
  const line = gitBills
    ? '<p>GitBills · Standing for pull requests. Free for open source.</p>'
    : '<p>GitBills · Standing for pull requests. Signed receipts follow the open Valun specification.</p>';
  return `<footer class="foot gb-foot">${line}<nav aria-label="Footer"><ul>${links}${repo}</ul></nav></footer>`;
}
