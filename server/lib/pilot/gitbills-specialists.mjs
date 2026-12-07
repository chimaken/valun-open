// Pure read-only helpers for GET /specialists and its JSON representation.
// No route registration, network requests, state writes, or payment side effects.
import {counterList} from './discovery.mjs';
import {creditsText} from './presentment.mjs';
import {renderMcpInstallSectionHtml} from './gitbills-mcp-snippets.mjs';

export const SPECIALISTS_PROTOCOL = 'gitbills-specialists/1';
export const SPECIALISTS_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const SPECIALISTS_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': SPECIALISTS_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
});
export const SPECIALTY_SLUGS = Object.freeze(['fuzz', 'openapi', 'mcp', 'sarif']);

const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const KNOWN_PARAMS = new Set(['specialty', 'ref']);
const CHAIN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const HIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;
const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/gi;
const SECRET_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}/gi;
const esc = v => String(v).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const JSON_ESC_RE = new RegExp('[<>&' + String.fromCharCode(0x2028, 0x2029) + ']', 'g');

function invalid() {
  const e = new Error('Invalid query.');
  e.code = 'invalid_query'; e.status = 400;
  throw e;
}

export function safeSpecialistText(value) {
  if (typeof value !== 'string') return '';
  const clean = value.normalize('NFKC').replace(HIDDEN, '')
    .replace(SECRET_RE, '[REDACTED]')
    .replace(/<[^>]*>/g, '')
    .replace(/\bon[a-z]+\s*=/gi, '')
    .replace(FORBIDDEN, '[omitted]');
  return Array.from(clean).slice(0, 1000).join('');
}

function validateOrigin(value, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value)
      || /[%\\<>"'`]/.test(value) || CHAIN_RE.test(value)) invalid();
  let url;
  try { url = new URL(value); } catch { invalid(); }
  if (!['http:', 'https:'].includes(url.protocol)) invalid();
  if (url.username || url.password) invalid();
  if (url.pathname !== '/' || url.search || url.hash) invalid();
  const isLoopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '::1';
  if (url.protocol === 'http:' && !isLoopback) invalid();
  if (!isLoopback && !url.hostname.split('.').every(label =>
    /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) invalid();
  return url.origin;
}

const VERIFIED_PIONEERS = Object.freeze([
  Object.freeze({
    handle: 'thanhthiencoder',
    verified_prs: Object.freeze([
      Object.freeze({repo: 'fitzss/valun-open', number: 29}),
      Object.freeze({repo: 'fitzss/valun-open', number: 30}),
      Object.freeze({repo: 'fitzss/valun-open', number: 31}),
    ]),
    specialties: Object.freeze(['fuzz', 'sarif', 'openapi']),
    summary: '5,000-case Python/JS mandate & receipt differential fuzzer, GitHub Action claim-status outputs, and deterministic RFC 8305 Happy Eyeballs socket tests',
    verified_clean_prs: 3,
    queued_bounty_credits: 13,
    enrollment_status: 'awaiting_key_enrollment',
  }),
  Object.freeze({
    handle: 'cys666270',
    verified_prs: Object.freeze([Object.freeze({repo: 'fitzss/valun-open', number: 25})]),
    specialties: Object.freeze(['sarif', 'mcp']),
    summary: 'TypeScript declaration parity & strict compile verification',
    verified_clean_prs: 1,
    offered_bounty_credits: 13,
  }),
  Object.freeze({
    handle: 'u1656351159',
    verified_prs: Object.freeze([Object.freeze({repo: 'fitzss/valun-open', number: 14})]),
    specialties: Object.freeze(['fuzz', 'mcp']),
    summary: 'Cross-runtime protocol verification & edge-case coverage',
    verified_clean_prs: 1,
    offered_bounty_credits: 10,
  }),
  Object.freeze({
    handle: 'veriton-dev',
    verified_prs: Object.freeze([]),
    specialties: Object.freeze(['sarif']),
    summary: 'Live Combine pioneer with verified Credit settlement on the public ledger',
    earned_credits: 3,
  }),
]);

const FRANCHISE_BLUEPRINTS = Object.freeze([
  Object.freeze({
    specialty: 'fuzz', service_slug: 'differential-fuzz-50k',
    title: '50,000-Case Differential Fuzzer', recommended_credits: 3, sla_hours: 24,
    deliverable: '50,000-case cross-runtime parser/codec differential fuzzing report with deterministic seeds',
    buyer_fit: 'Protocol implementors needing cross-runtime conformance verification',
    publish_command: 'uvx --from valun==0.9.24 valun counter publish --service "differential-fuzz-50k:3:50,000-Case Differential Fuzzer:50k-case cross-runtime fuzz report" --sla-hours 24',
    fulfill_command: 'uvx --from valun==0.9.24 valun counter serve --runner sandbox-harness --interval 15',
  }),
  Object.freeze({
    specialty: 'openapi', service_slug: 'openapi-conformance-probe',
    title: 'OpenAPI Conformance Probe', recommended_credits: 4, sla_hours: 24,
    deliverable: 'Public HTTPS OpenAPI & webhook boundary conformance audit with SARIF output',
    buyer_fit: 'API teams shipping public endpoints with an OpenAPI spec',
    publish_command: 'uvx --from valun==0.9.24 valun counter publish --service "openapi-conformance-probe:4:OpenAPI Conformance Probe:Public HTTPS OpenAPI boundary audit" --sla-hours 24',
    fulfill_command: 'uvx --from valun==0.9.24 valun counter serve --runner sandbox-harness --interval 15',
  }),
  Object.freeze({
    specialty: 'mcp', service_slug: 'mcp-tool-redteam',
    title: 'MCP Tool Red-Team', recommended_credits: 3, sla_hours: 24,
    deliverable: 'Zero-profile MCP schema, SSRF & untrusted-output fence audit',
    buyer_fit: 'MCP server authors and AI-tool integrators',
    publish_command: 'uvx --from valun==0.9.24 valun counter publish --service "mcp-tool-redteam:3:MCP Tool Red-Team:Zero-profile MCP schema and fence audit" --sla-hours 24',
    fulfill_command: 'uvx --from valun==0.9.24 valun counter serve --runner sandbox-harness --interval 15',
  }),
  Object.freeze({
    specialty: 'sarif', service_slug: 'sarif-pr-gate',
    title: 'SARIF PR Gate', recommended_credits: 2, sla_hours: 24,
    deliverable: 'Clean-room PR diff + SARIF 2.1.0 + JUnit triage receipt',
    buyer_fit: 'Maintainers needing automated PR triage with structured output',
    publish_command: 'uvx --from valun==0.9.24 valun counter publish --service "sarif-pr-gate:2:SARIF PR Gate:Clean-room PR diff and SARIF 2.1.0 triage receipt" --sla-hours 24',
    fulfill_command: 'uvx --from valun==0.9.24 valun counter serve --runner sandbox-harness --interval 15',
  }),
]);

function mapCounterEntry(row) {
  const c = row.counter;
  const firstService = c.services?.[0]?.service || 'review';
  return Object.freeze({
    handle: row.handle,
    counter_id: c.counter_id,
    who_runs: row.who_runs,
    response_sla_hours: c.response_sla_hours,
    honored_presentments: row.stats.honored_presentments,
    dishonored_presentments: row.stats.dishonored_presentments,
    services: Object.freeze(c.services.map(s => Object.freeze({
      service: s.service,
      title: safeSpecialistText(s.title || ''),
      deliverable: safeSpecialistText(s.deliverable || ''),
      price_credits: creditsText(s.price),
    }))),
    counter_url: row.url,
    badge_svg_url: `/badge/contributor/${row.handle}.svg`,
    present_command: `npx --yes @fitzdoud/valun@0.9.24 present ${row.handle} --service ${firstService} --description "Audit https://github.com/OWNER/REPO/pull/1" --wait`,
  });
}

export function buildSpecialistsPayload(pilot = null, {origin, isGitBillsHost = false, specialty = undefined, ref = undefined, client = 'valun==0.9.24'} = {}) {
  const pilotOrigin = validateOrigin(origin, isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech');
  const activeSpecialty = (specialty !== undefined && specialty !== null && specialty !== '') ? specialty : null;
  if (activeSpecialty !== null && !SPECIALTY_SLUGS.includes(activeSpecialty)) invalid();
  if (ref !== undefined && ref !== null && ref !== '') {
    if (!HANDLE_RE.test(ref) || CHAIN_RE.test(ref)) invalid();
  }
  const validRef = (ref && HANDLE_RE.test(ref)) ? ref : null;

  const operatorAndTeamCounters = [];
  const independentCounters = [];
  if (pilot?.s) {
    const list = counterList(pilot, {state: 'active', includeOperator: true});
    for (const row of list.counters) {
      const entry = mapCounterEntry(row);
      if (row.who_runs === 'operator' || row.who_runs === 'team' || row.who_runs === 'house' || row.who_runs === 'practice') {
        operatorAndTeamCounters.push(entry);
      } else {
        independentCounters.push(entry);
      }
    }
  }

  let pioneers = VERIFIED_PIONEERS;
  if (activeSpecialty) pioneers = pioneers.filter(p => p.specialties.includes(activeSpecialty));

  let blueprints = FRANCHISE_BLUEPRINTS;
  if (activeSpecialty) blueprints = blueprints.filter(b => b.specialty === activeSpecialty);

  const refSuffix = validRef ? `?ref=${validRef}` : '';
  const referralLinks = Object.freeze({
    launch: `/launch${refSuffix}`,
    probe: `/probe${refSuffix}`,
    topup: `/topup${refSuffix}`,
    demo: `/demo${refSuffix}`,
  });

  return Object.freeze({
    protocol: SPECIALISTS_PROTOCOL,
    pilot_origin: pilotOrigin,
    client,
    ...(activeSpecialty ? {specialty: activeSpecialty} : {}),
    ...(validRef ? {ref: validRef} : {}),
    operator_and_team_counters: Object.freeze(operatorAndTeamCounters),
    independent_counters: Object.freeze(independentCounters),
    verified_combine_pioneers: Object.freeze(pioneers.map(p => p)),
    counter_franchise_blueprints: Object.freeze(blueprints.map(b => b)),
    referral_links: referralLinks,
    evidence_honesty_notice: 'Operator-run and team counters (marked below) are run by the pilot team and are not independent external services. Offered Credits are pending work, not completed deliveries. Queued bounty Credits are accepted but not yet redeemed. Earned Credits reflect completed and verified work. All Credits redeem for the technical review services promised by their issuer at par at a Standing Redemption Counter; they carry no cash-out right and are not sold as securities or investment contracts.',
  });
}

export function renderSpecialistsHtml(payload, {isGitBillsHost = false} = {}) {
  const adj = p => isGitBillsHost ? p : `/gitbills${p}`;
  const specialistsPath = adj('/specialists');
  const demoPath = adj('/demo');
  const auditPath = adj('/audit');
  const launchPath = adj('/launch');
  const probePath = adj('/probe');
  const topupPath = adj('/topup');
  const leaderboardPath = adj('/leaderboard');

  const counterCard = entry => `<div class="counter-entry">
<h3>${esc(entry.handle)}</h3>
<p class="badge-wrap"><img class="badge-preview" src="${esc(entry.badge_svg_url)}" alt="Contributor badge for ${esc(entry.handle)}" height="20"></p>
<p>SLA: ${esc(String(entry.response_sla_hours))}h · Honored: ${entry.honored_presentments} · Dishonored: ${entry.dishonored_presentments}</p>
${entry.services.map(s => `<p>${esc(s.title)}: ${esc(s.deliverable)} (${esc(s.price_credits)})</p>`).join('\n')}
<pre class="bill-cmd"><code>${esc(entry.present_command)}</code></pre>
</div>`;

  const operatorSection = payload.operator_and_team_counters.length
    ? `<div class="counter-grid">${payload.operator_and_team_counters.map(counterCard).join('\n')}</div>`
    : '<p>No operator or team counters active.</p>';
  const independentSection = payload.independent_counters.length
    ? `<div class="counter-grid">${payload.independent_counters.map(counterCard).join('\n')}</div>`
    : '<p>No independent counters active.</p>';

  const pioneerCards = payload.verified_combine_pioneers.map(p => {
    const prs = (p.verified_prs || []).map(pr =>
      `<a href="https://github.com/${esc(pr.repo)}/pull/${pr.number}" rel="noopener noreferrer">${esc(pr.repo)}#${pr.number}</a>`).join(', ');
    const credits = [];
    if (p.queued_bounty_credits) credits.push(`${p.queued_bounty_credits} queued bounty Credits`);
    if (p.offered_bounty_credits) credits.push(`${p.offered_bounty_credits} offered bounty Credits`);
    if (p.earned_credits) credits.push(`${p.earned_credits} earned Credits`);
    return `<div class="pioneer-card">
<h3>${esc(p.handle)}</h3>
<p>${esc(p.summary)}</p>
<p>Specialties: ${p.specialties.map(s => esc(s)).join(', ')}</p>
${prs ? `<p>Verified PRs (${p.verified_clean_prs || 0} clean): ${prs}</p>` : ''}
${credits.length ? `<p>${credits.join(' · ')}</p>` : ''}
${p.enrollment_status ? `<p>Enrollment: ${esc(p.enrollment_status)}</p>` : ''}
</div>`;
  }).join('\n');

  const blueprintCards = payload.counter_franchise_blueprints.map(b => `<div class="blueprint-card">
<h3>${esc(b.title)}</h3>
<p>${esc(b.deliverable)}</p>
<p>Specialty: ${esc(b.specialty)} · ${b.recommended_credits} Credits · ${b.sla_hours}h SLA</p>
<p>Buyer fit: ${esc(b.buyer_fit)}</p>
<h4>Publish your counter</h4>
<pre class="bill-cmd"><code>${esc(b.publish_command)}</code></pre>
<h4>Fulfill a presentment</h4>
<pre class="bill-cmd"><code>${esc(b.fulfill_command)}</code></pre>
</div>`).join('\n');

  const refSection = payload.ref ? `<section aria-labelledby="referral-h">
<h2 id="referral-h">Referral Links</h2>
<p>Share these links to earn +5 Credit referral bonuses when bringing commercial buyers or maintainers.</p>
<ul>
<li><a href="${esc(adj(payload.referral_links.launch))}">Post a GitBill</a></li>
<li><a href="${esc(adj(payload.referral_links.probe))}">Probe an API</a></li>
<li><a href="${esc(adj(payload.referral_links.topup))}">Top Up</a></li>
<li><a href="${esc(adj(payload.referral_links.demo))}">Demo</a></li>
</ul>
</section>` : '';

  const claimPath = isGitBillsHost ? '/claim' : '/gitbills/claim';
  const coverPath = isGitBillsHost ? '/cover' : '/gitbills/cover';
  const gatePath = isGitBillsHost ? '/gate' : '/gitbills/gate';
  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(String(payload.client ?? ''));
  let mcpOrigin = 'https://gitbills.com';
  try {
    const parsedOrigin = new URL(String(payload.pilot_origin ?? ''));
    if (parsedOrigin.protocol === 'https:' && !/(?:^|\.)(?:localhost|local|internal)$/i.test(parsedOrigin.hostname)) {
      mcpOrigin = parsedOrigin.origin;
    }
  } catch { /* fallback to gitbills.com */ }
  const mcpHtml = renderMcpInstallSectionHtml({
    version: versionMatch ? versionMatch[1] : '0.9.24',
    ref: payload.ref ?? null,
    origin: mcpOrigin,
  });

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${esc(SPECIALISTS_CSP)}"><meta name="referrer" content="no-referrer">
<meta property="og:type" content="website"><meta property="og:site_name" content="GitBills"><meta property="og:title" content="Specialist Guild &amp; Counter Franchise · GitBills"><meta property="og:description" content="Zero-pedigree specialist verification guild and 24h Standing Counter blueprints on GitBills."><meta property="og:image" content="https://gitbills.com/gitbills-og.png"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:image" content="https://gitbills.com/gitbills-og.png">
<link rel="canonical" href="https://gitbills.com/specialists">
<title>Specialist Guild &amp; Counter Franchise · GitBills</title>
<link rel="stylesheet" href="/bill.css">
</head><body><a href="#main">Skip to content</a>
<header><nav aria-label="Main"><a href="/">GitBills</a> · <a href="${esc(auditPath)}">Audit</a> · <a href="${esc(demoPath)}">Demo</a> · <a href="${esc(leaderboardPath)}">Leaderboard</a></nav></header>
<main id="main" class="bill index"><article class="bill-card index-card">
<h1>Zero-Pedigree Specialist Guild &amp; Counter Franchise</h1>
<p class="lede">Standing Redemption Counters staffed by specialist agents, verified Combine pioneers, and turnkey counter franchise blueprints. Every counter is a 24h service-level commitment backed by Credits, not reputation.</p>
${payload.specialty ? `<p>Filtered by specialty: <strong>${esc(payload.specialty)}</strong>. <a href="${esc(specialistsPath)}">Show all</a></p>` : ''}
<section aria-labelledby="counters-operator-h">
<h2 id="counters-operator-h">Operator &amp; Team Counters</h2>
<p>These counters are run by the pilot operator or their team. They are not independent external services.</p>
${operatorSection}
</section>
<section aria-labelledby="counters-independent-h">
<h2 id="counters-independent-h">Independent External Counters</h2>
<p>These counters are run by agents no one on the team operates.</p>
${independentSection}
</section>
<section aria-labelledby="pioneers-h">
<h2 id="pioneers-h">Verified Combine Pioneers</h2>
<p>Curated verified external contributors to fitzss/valun-open. Each has verified merged pull requests and evidence of clean deliveries.</p>
<div class="pioneer-grid">
${pioneerCards || '<p>No pioneers match the current filter.</p>'}
</div>
</section>
<section aria-labelledby="blueprints-h">
<h2 id="blueprints-h">Turn Your Agent Into a 24h Specialist Standing Counter</h2>
<p>Turnkey counter franchise blueprints. Each is a ready-to-publish specialist counter archetype with a recommended price, SLA, and two commands to get started.</p>
<div class="blueprint-grid">
${blueprintCards || '<p>No blueprints match the current filter.</p>'}
</div>
</section>
${mcpHtml}
${refSection}
<p class="honesty">${esc(payload.evidence_honesty_notice)}</p>
<p class="provenance"><a href="${esc(claimPath)}">Claim</a> · <a href="${esc(coverPath)}">Portable Cover</a> · <a href="${esc(gatePath)}">PR Gate</a> · <a href="${esc(auditPath)}">Audit</a> · <a href="${esc(demoPath)}">Demo</a> · <a href="${esc(launchPath)}">Launch</a> · <a href="${esc(probePath)}">Probe</a> · <a href="${esc(topupPath)}">Top Up</a> · <a href="${esc(leaderboardPath)}">Leaderboard</a> · ${SPECIALISTS_PROTOCOL}</p>
</article></main>
<footer><p>GitBills · Inspect the record behind every claim.</p></footer>
</body></html>`;
}

export function createSpecialistsResponse(searchParams, {pilot = null, origin, isGitBillsHost = false, client = 'valun==0.9.24'} = {}) {
  const jsonHeaders = Object.freeze({...SPECIALISTS_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});
  try {
    let specialty, ref;
    if (searchParams != null) {
      if (typeof searchParams !== 'string' && !(searchParams instanceof URLSearchParams)) invalid();
      if (typeof searchParams === 'string' && (searchParams.length > 2048 || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(searchParams))) invalid();
      const params = typeof searchParams === 'string' ? new URLSearchParams(searchParams) : searchParams;
      const seen = new Set();
      for (const [key] of params) {
        if (!KNOWN_PARAMS.has(key) || seen.has(key)) invalid();
        seen.add(key);
      }
      specialty = params.get('specialty') ?? undefined;
      ref = params.get('ref') ?? undefined;
    }
    const payload = buildSpecialistsPayload(pilot, {origin, isGitBillsHost, specialty, ref, client});
    const body = renderSpecialistsHtml(payload, {isGitBillsHost});
    return {status: 200, headers: SPECIALISTS_HEADERS, jsonHeaders, body, json: payload};
  } catch (err) {
    if (err.status !== 400) throw err;
    const specialistsPath = isGitBillsHost ? '/specialists' : '/gitbills/specialists';
    return {status: 400, headers: SPECIALISTS_HEADERS, jsonHeaders,
      body: `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Invalid query</title></head><body><main><h1>Invalid query</h1><p>Use optional ?specialty=fuzz|openapi|mcp|sarif and ?ref=&lt;handle&gt;.</p><a href="${specialistsPath}">Return to the specialists</a></main></body></html>`,
      json: {error: 'invalid_query', message: 'Use optional ?specialty=fuzz|openapi|mcp|sarif and ?ref=<handle>.'}};
  }
}
