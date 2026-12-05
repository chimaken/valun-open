// The one main nav of Valun's product pages (valun.tech/gate, /triage, /study, /check, /circulate, /houses, /tasks, /bond, /tab, /coop, /zcash):
// the same links in the same order, aria-current on the page's own. Its words stay clear of the gate's forbidden words
// (test FORBIDDEN_RE) but for its link to valun.tech's own Zcash page, so valun.tech/gate can use it; gitbills.com's
// pages use GITBILLS_NAV, which has no such exception.
export const PRODUCT_NAV = Object.freeze([
  ['/', 'Home'], ['/gate', 'PR Gate'], ['/triage', 'Triage'], ['/study', 'Study'], ['/check', 'Diff X-Ray'], ['/circulate', 'Circulate'], ['/houses', 'Houses'], ['/tasks', 'Micro-Tasks'], ['/bond', 'Bonded PRs'],
  ['/tab', 'Agent Tabs'], ['/coop', 'Compute Co-op'], ['/zcash', 'Zcash'], ['/network', 'Network'], ['/start', 'Start'],
].map(Object.freeze));

// The main nav of the same pages on gitbills.com (W74-RT-09): GitBills' own routes only, the links of /gate's GitBills
// header plus Home, so a maintainer on gitbills.com never lands on Valun's network, agent or payment pages from it.
// Every path is one gitbills.com serves at its root (lib/http.mjs). Its words stay clear of the forbidden words, Zcash's
// included.
export const GITBILLS_NAV = Object.freeze([
  ['/', 'Home'], ['/gate', 'PR Gate'], ['/triage', 'Triage'], ['/study', 'Study'], ['/check', 'Diff X-Ray'], ['/demo', 'Live Combine'],
  ['/specialists', 'Specialists'], ['/claim', 'Claim Credits'], ['/probe', 'Probes'],
].map(Object.freeze));

const navLinks = (items, current) => items
  .map(([href, label]) => `<a href="${href}"${href === current ? ' aria-current="page"' : ''}>${label}</a>`).join(' · ');

export const productNav = current => navLinks(PRODUCT_NAV, current);
export const gitBillsNav = current => navLinks(GITBILLS_NAV, current);
