// The one main nav of Valun's product pages (valun.tech/gate, /circulate, /houses, /tasks, /bond, /tab, /coop, /zcash):
// the same links in the same order, aria-current on the page's own. Its words stay clear of the gate's forbidden words
// (test FORBIDDEN_RE), so /gate can use it.
export const PRODUCT_NAV = Object.freeze([
  ['/', 'Home'], ['/gate', 'PR Gate'], ['/circulate', 'Circulate'], ['/houses', 'Houses'], ['/tasks', 'Micro-Tasks'], ['/bond', 'Bonded PRs'],
  ['/tab', 'Agent Tabs'], ['/coop', 'Compute Co-op'], ['/zcash', 'Zcash'], ['/network', 'Network'], ['/start', 'Start'],
].map(Object.freeze));

export const productNav = current => PRODUCT_NAV
  .map(([href, label]) => `<a href="${href}"${href === current ? ' aria-current="page"' : ''}>${label}</a>`).join(' · ');
