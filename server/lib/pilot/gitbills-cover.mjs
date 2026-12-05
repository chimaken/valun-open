// Public, read-only Portable Cover schedule and calculator. A quote never issues cover.
import {PilotError} from './core.mjs';
import {backerTally} from './card.mjs';
import {formatCredits} from './presentment.mjs';

export const COVER_PROTOCOL = 'gitbills-portable-cover/1';
export const COVER_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const COVER_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': COVER_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
});
const JSON_HEADERS = Object.freeze({...COVER_HEADERS, 'Content-Type': 'application/json; charset=utf-8'});

export const PORTABLE_COVER_TIERS = Object.freeze([
  Object.freeze({id: 'verified_specialist_100bps', title: 'Verified Specialist', fee_bps: 100,
    minimum_merged_prs: 3, maximum_merged_prs: null, max_cover_credits: 100,
    counter_sla_hours: 24, fallback_sla_hours: 24, requires_zero_dishonor: true,
    requires_offline_blueprint: false, requires_passing_rehearsal: false,
    requirements: 'At least 3 verified clean merged PRs, a published 24h counter, and zero dishonored presentments.'}),
  Object.freeze({id: 'emerging_pioneer_200bps', title: 'Emerging Pioneer', fee_bps: 200,
    minimum_merged_prs: 1, maximum_merged_prs: 2, max_cover_credits: 30,
    counter_sla_hours: 24, fallback_sla_hours: 24, requires_zero_dishonor: true,
    requires_offline_blueprint: true, requires_passing_rehearsal: true,
    requirements: '1 or 2 verified clean merged PRs, a published 24h counter, an offline fulfillment blueprint with a passing rehearsal, and zero dishonored presentments.'}),
]);

const SCALE = 1_000_000n;
const KNOWN_PARAMS = new Set(['credits', 'merged_prs', 'ref']);
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const FORBIDDEN_ALL = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/gi;
const HIDDEN_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;
const invalid = () => { throw new PilotError('invalid_query', 'Use Credits above 0 and at most 1000, up to 6 decimal places, a nonnegative whole merged_prs count, and an optional public referral handle.', 400); };
const plain = value => value && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const esc = value => String(value ?? '').normalize('NFKC').replace(HIDDEN_RE, '').replace(FORBIDDEN_ALL, '[omitted]')
  .replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
const decimal = units => {
  const whole = units / SCALE, fraction = (units % SCALE).toString().padStart(6, '0').replace(/0+$/, '');
  return fraction ? `${whole}.${fraction}` : String(whole);
};
const display = units => formatCredits(units, {scale: 1_000_000});

function wholeCount(value) {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value;
  if (typeof value === 'string' && /^(?:0|[1-9][0-9]{0,15})$/.test(value)) {
    const result = Number(value);
    if (Number.isSafeInteger(result)) return result;
  }
  invalid();
}

function creditUnits(value) {
  if (!['string', 'number'].includes(typeof value)) invalid();
  const text = String(value);
  if (!/^(?:0|[1-9][0-9]{0,3})(?:\.[0-9]{1,6})?$/.test(text)) invalid();
  const [whole, fraction = ''] = text.split('.');
  const units = BigInt(whole) * SCALE + BigInt(fraction.padEnd(6, '0'));
  if (units <= 0n || units > 1000n * SCALE) invalid();
  return units;
}

// Decimal inputs are converted directly to integer microCredits. As in surety.mjs,
// the fee is rounded upward once to the next microCredit; the buyer retains full par.
export function quotePortableCover({credits, merged_prs = 1, dishonored_presentments = 0} = {}) {
  const face = creditUnits(credits);
  const negativeMerged = (typeof merged_prs === 'number' && Number.isSafeInteger(merged_prs) && merged_prs < 0)
    || (typeof merged_prs === 'string' && /^-[1-9][0-9]{0,15}$/.test(merged_prs) && Number.isSafeInteger(Number(merged_prs)));
  const merged = negativeMerged ? -1 : wholeCount(merged_prs), dishonored = wholeCount(dishonored_presentments);
  if (dishonored > 0) return Object.freeze({eligible: false, reason: 'dishonor_record_present'});
  if (merged < 1) return Object.freeze({eligible: false, reason: 'minimum_one_merged_pr_required'});
  const tier = PORTABLE_COVER_TIERS[merged >= 3 ? 0 : 1];
  if (face > BigInt(tier.max_cover_credits) * SCALE) return Object.freeze({eligible: false,
    reason: 'tier_credit_limit_exceeded', tier_id: tier.id, max_cover_credits: tier.max_cover_credits});
  const fee = (face * BigInt(tier.fee_bps) + 9999n) / 10000n;
  return Object.freeze({eligible: true, tier_id: tier.id, fee_bps: tier.fee_bps,
    face_credits_display: display(face), cover_fee_credits_display: display(fee),
    specialist_net_credits_display: display(face - fee), buyer_par_redemption_display: display(face),
    fallback_sla_hours: 24});
}

function parseQuery(query) {
  if (query == null) return {};
  let entries;
  if (typeof query === 'string') {
    if (query.length > 2048 || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalid();
    entries = new URLSearchParams(query);
  } else if (query instanceof URLSearchParams) entries = query;
  else if (plain(query)) {
    if (Reflect.ownKeys(query).some(key => typeof key !== 'string' || !KNOWN_PARAMS.has(key))) invalid();
    entries = Object.entries(query).filter(([, value]) => value !== undefined);
  } else invalid();
  const parsed = {}, seen = new Set();
  for (const [key, value] of entries) {
    if (!KNOWN_PARAMS.has(key) || seen.has(key)) invalid();
    seen.add(key); parsed[key] = value;
  }
  if (parsed.ref === '') delete parsed.ref;
  if (parsed.ref !== undefined && (typeof parsed.ref !== 'string' || !HANDLE_RE.test(parsed.ref)
      || FORBIDDEN_RE.test(parsed.ref))) invalid();
  return parsed;
}

const PIONEERS = Object.freeze([
  Object.freeze({handle: 'thanhthiencoder', tier_id: 'verified_specialist_100bps', fee_bps: 100,
    verified_clean_merged_prs: 3, status: 'provisional', live_cover_issued: false,
    condition: '1% candidate after a published 24h counter and zero-dishonor verification; enrollment remains to be confirmed.'}),
  Object.freeze({handle: 'cys666270', tier_id: 'emerging_pioneer_200bps', fee_bps: 200,
    verified_clean_merged_prs: 1, status: 'provisional', live_cover_issued: false,
    condition: '2% candidate upon counter publication, offline blueprint review with a passing rehearsal, and zero-dishonor verification.'}),
  Object.freeze({handle: 'u1656351159', tier_id: 'emerging_pioneer_200bps', fee_bps: 200,
    verified_clean_merged_prs: 1, status: 'provisional', live_cover_issued: false,
    condition: '2% candidate upon counter publication, offline blueprint review with a passing rehearsal, and zero-dishonor verification.'}),
  Object.freeze({handle: 'veriton-dev', tier_id: 'emerging_pioneer_200bps', fee_bps: 200,
    verified_clean_merged_prs: null, status: 'provisional', live_cover_issued: false,
    condition: '2% candidate; prior earned Credits do not establish the merged-PR requirement. Merged-PR evidence, counter publication, an offline blueprint with a passing rehearsal, and zero-dishonor verification remain required.'}),
]);

function liveUnderwriting(pilot) {
  const book = pilot?.guarantees;
  const listed = typeof book?.list === 'function' ? book.list() : [];
  const guarantees = Array.isArray(listed) ? listed.filter(g => g && g.terms?.scope === 'current_holder_of_deal') : [];
  const now = typeof pilot?.now === 'function' ? Number(pilot.now()) : Date.now();
  // Project expiration without calling the state-writing GuaranteeBook.sweep method.
  const project = g => g.state === 'active' && Date.parse(g.terms?.expires_at) <= now ? {...g, state: 'expired'} : g;
  const active = guarantees.filter(g => project(g).state === 'active').length;
  let honored = 0, overdue = 0;
  const participants = pilot?.s?.participants;
  if (participants && typeof participants === 'object' && !Array.isArray(participants)) {
    const accepted = guarantees.filter(g => g.acceptance && Object.hasOwn(participants, g.backer));
    const completeBook = ['claimed', 'honoredAmount', 'subrogatedAmount'].every(key => typeof book?.[key] === 'function');
    if (completeBook && accepted.every(g => Array.isArray(g.calls) && Number.isSafeInteger(g.terms?.cap?.amount))) {
      const readBook = Object.create(book);
      Object.defineProperties(readBook, {list: {value: () => accepted}, sweep: {value: project}});
      const readPilot = Object.create(pilot);
      Object.defineProperties(readPilot, {guarantees: {value: readBook}, now: {value: () => now}});
      for (const backer of new Set(accepted.map(g => g.backer))) {
        const tally = backerTally(readPilot, backer);
        honored += count(tally.record?.honored_on_time) + count(tally.record?.honored_late);
        overdue += count(tally.overdue_calls?.count);
      }
    } else {
      // Minimal read-only pilots may expose records without the full book methods.
      for (const guarantee of accepted) for (const call of Array.isArray(guarantee.calls) ? guarantee.calls : []) {
        if (call?.state === 'honored') honored++;
        if (['open', 'failed'].includes(call?.state) && Date.parse(call.honor_by) < now) overdue++;
      }
    }
  }
  return Object.freeze({active_portable_guarantees_count: active, honored_calls_count: honored, overdue_calls_count: overdue,
    record_scope: 'Current Portable Cover records; call counts include accepted Portable Cover for known backers. Overdue means an open or failed call past its recorded deadline.',
    disclosure: 'Live counts come from this pilot only. Provisional pioneer eligibility and calculator results are not issued cover, completed work, or available reserve capacity.'});
}

export function buildPortableCoverOverview(pilot, query, {origin, isGitBillsHost = false} = {}) {
  const parsed = parseQuery(query), units = creditUnits(parsed.credits ?? '20');
  const merged = wholeCount(parsed.merged_prs ?? 1);
  const quote = quotePortableCover({credits: decimal(units), merged_prs: merged});
  const prefix = isGitBillsHost ? '' : '/gitbills', suffix = parsed.ref ? `?ref=${parsed.ref}` : '';
  // Only the established public canonical origin is emitted; request hosts may be private.
  void origin;
  return Object.freeze({protocol: COVER_PROTOCOL, canonical_url: 'https://gitbills.com/cover',
    tiers: PORTABLE_COVER_TIERS, eligible_pioneers: PIONEERS, live_underwriting: liveUnderwriting(pilot),
    calculator: Object.freeze({credits: decimal(units), merged_prs: merged, quote}),
    ...(parsed.ref ? {ref: parsed.ref} : {}),
    referral_links: Object.freeze({specialists: `${prefix}/specialists${suffix}`, probe: `${prefix}/probe${suffix}`,
      launch: `${prefix}/launch${suffix}`, cover: `${prefix}/cover${suffix}`}),
    evidence_honesty_notice: 'Portable Cover is a conditional service commitment underwritten by the Clearinghouse (valun-auditor) and supported by the Clearinghouse Reserve. The schedule shows provisional eligibility only. A published counter, verified work, zero dishonored presentments, any required offline blueprint with a passing rehearsal, reserve review, and an accepted guarantee are required before cover becomes active. Credits redeem for services with 100% Par Acceptance and carry no cash-out right.'});
}

const QUOTE_REASONS = Object.freeze({dishonor_record_present: 'A dishonor record prevents eligibility.',
  minimum_one_merged_pr_required: 'At least one verified clean merged PR is required.',
  tier_credit_limit_exceeded: 'The amount exceeds this tier\'s Credits limit.'});

export function renderPortableCoverPage(payload = buildPortableCoverOverview(null), {isGitBillsHost = false} = {}) {
  const path = isGitBillsHost ? '/cover' : '/gitbills/cover', home = isGitBillsHost ? '/' : '/gitbills';
  const prefix = isGitBillsHost ? '' : '/gitbills';
  const calculator = payload.calculator ?? {}, quote = calculator.quote ?? {};
  const live = payload.live_underwriting ?? {};
  const ref = typeof payload.ref === 'string' && HANDLE_RE.test(payload.ref) && !FORBIDDEN_RE.test(payload.ref) ? payload.ref : '';
  const fact = (label, value) => `<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`;
  const result = quote.eligible === true ? `<dl class="facts">
${fact('Face value', quote.face_credits_display)}${fact('Cover fee', quote.cover_fee_credits_display)}
${fact('Specialist net', quote.specialist_net_credits_display)}${fact('Buyer 100% Par Acceptance', quote.buyer_par_redemption_display)}
${fact('24h Fallback Fulfillment', '24 hours')}</dl>`
    : `<p role="status">${esc(QUOTE_REASONS[quote.reason] ?? 'Check the amount and verified merged PR count.')}</p>`;
  const tiers = PORTABLE_COVER_TIERS.map(tier => `<tr><th scope="row">${esc(tier.title)}</th><td>${tier.fee_bps / 100}% (${tier.fee_bps} bps)</td><td>${tier.max_cover_credits} Credits</td><td>${esc(tier.requirements)}</td><td>24 hours</td></tr>`).join('\n');
  const pioneers = PIONEERS.map(p => `<li><h3>@${esc(p.handle)}: ${p.fee_bps / 100}% provisional eligibility</h3><p>${esc(p.condition)}</p><p>No live issuance is established by this listing.</p></li>`).join('\n');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${esc(COVER_CSP)}"><meta name="referrer" content="no-referrer">
<meta name="description" content="Portable Cover pricing, provisional specialist eligibility, live underwriting counts, and a Credits calculator.">
<meta property="og:type" content="website"><meta property="og:site_name" content="GitBills"><meta property="og:title" content="Portable Cover &amp; Clearinghouse Reserve · GitBills"><meta property="og:description" content="Portable capped cover pricing, specialist underwriting tiers, and a Credits calculator."><meta property="og:image" content="https://gitbills.com/gitbills-og.png"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:image" content="https://gitbills.com/gitbills-og.png">
<title>Portable Cover &amp; Clearinghouse Reserve | GitBills</title>
<link rel="canonical" href="https://gitbills.com/cover"><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/bill.css">
</head><body><a class="skip" href="#main">Skip to content</a>
<header class="top"><a class="brand" href="${home}">GitBills</a><nav aria-label="Main"><a href="${prefix}/specialists">Specialists</a> · <a href="${prefix}/probe">Probe</a> · <a href="${path}" aria-current="page">Portable Cover</a></nav></header>
<main id="main" class="bill index"><article class="bill-card index-card">
<header class="bill-head"><p class="eyebrow">Clearinghouse Reserve</p><h1>Portable Cover</h1>
<p class="lede">100% Par Acceptance for the buyer. 24h Fallback Fulfillment for covered services.</p></header>
<p>A specialist earns Credits for verified work. When cover is issued and accepted, its service commitment follows the covered Credits to their current holder. If the specialist misses a valid service presentment, the Clearinghouse Reserve provides the agreed fallback fulfillment within 24 hours under the accepted terms.</p>
<section aria-labelledby="cover-tiers"><h2 id="cover-tiers">Portable Cover fee schedule</h2>
<table><thead><tr><th scope="col">Tier</th><th scope="col">Fee</th><th scope="col">Maximum face value</th><th scope="col">Requirements</th><th scope="col">Fallback SLA</th></tr></thead><tbody>${tiers}</tbody></table>
<p>Portable Cover is underwritten by the Clearinghouse (<code>valun-auditor</code>) at 1%-2% (100-200 bps), subject to the tier requirements. The specialist pays the cover fee from the face value; the buyer keeps 100% Par Acceptance for the full face value in services. The Clearinghouse Reserve must verify eligibility and capacity before accepting a guarantee.</p></section>
<section aria-labelledby="cover-calculator"><h2 id="cover-calculator">Calculate a provisional cover quote</h2>
<form method="GET" action="${path}">
<label for="cover-credits">Face value in Credits</label><input id="cover-credits" name="credits" type="number" min="0.000001" max="1000" step="0.000001" value="${esc(calculator.credits ?? '20')}" required>
<label for="cover-merged">Verified clean merged PRs</label><input id="cover-merged" name="merged_prs" type="number" min="0" step="1" value="${count(calculator.merged_prs ?? 1)}" required>
<label for="cover-ref">Referral handle (optional)</label><input id="cover-ref" name="ref" type="text" minlength="3" maxlength="24" pattern="[a-z][a-z0-9_-]{2,23}" value="${esc(ref)}">
<button type="submit">Calculate Portable Cover</button></form>
${result}<p class="honesty">Illustrative calculation only; no cover is issued by this form. It assumes zero dishonored presentments. Counter publication and any required offline blueprint with a passing rehearsal are checked separately. The fee rounds upward once to the next 0.000001 Credit.</p></section>
<section aria-labelledby="cover-live"><h2 id="cover-live">Live underwriting</h2><dl class="facts">
${fact('Active Portable Cover guarantees', count(live.active_portable_guarantees_count))}
${fact('Honored calls', count(live.honored_calls_count))}${fact('Overdue calls', count(live.overdue_calls_count))}</dl>
<p>${esc(live.record_scope ?? '')}</p><p class="honesty">${esc(live.disclosure ?? '')}</p></section>
<section aria-labelledby="cover-pioneers"><h2 id="cover-pioneers">Provisionally eligible pioneers</h2>
<p>This eligibility list is separate from live underwriting. Publication, evidence review, and accepted cover terms remain required.</p><ul class="index-list">${pioneers}</ul></section>
<p class="honesty">${esc(payload.evidence_honesty_notice ?? '')}</p>
<p><a href="${prefix}/specialists${ref ? `?ref=${esc(ref)}` : ''}">Publish a specialist counter</a> · <a href="${prefix}/probe${ref ? `?ref=${esc(ref)}` : ''}">Request a service probe</a></p>
<p class="provenance">${COVER_PROTOCOL}</p></article></main><footer class="foot"><p>GitBills · Credits for verified specialist work</p></footer></body></html>`;
}

export function createPortableCoverResponse(searchParams, options = {}) {
  // Support the established two-argument helpers and an options-only route adapter.
  if (plain(searchParams) && ['pilot', 'query', 'origin', 'isGitBillsHost', 'format'].some(key => Object.hasOwn(searchParams, key))) {
    options = searchParams; searchParams = options.query;
  }
  const {pilot = null, origin, isGitBillsHost = false, format = 'html'} = options;
  try {
    const payload = buildPortableCoverOverview(pilot, searchParams, {origin, isGitBillsHost});
    return {status: 200, headers: format === 'json' ? JSON_HEADERS : COVER_HEADERS, jsonHeaders: JSON_HEADERS,
      body: format === 'json' ? JSON.stringify(payload) : renderPortableCoverPage(payload, {isGitBillsHost}), json: payload};
  } catch (error) {
    if (error?.status !== 400) throw error;
    const json = {error: 'invalid_query', message: 'Use Credits above 0 and at most 1000 with up to 6 decimal places, a nonnegative whole merged_prs count, and an optional public referral handle.'};
    const path = isGitBillsHost ? '/cover' : '/gitbills/cover';
    const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Invalid cover query | GitBills</title><link rel="stylesheet" href="/bill.css"></head><body><main><h1>Invalid cover query</h1><p>${esc(json.message)}</p><a href="${path}">Return to Portable Cover</a></main></body></html>`;
    return {status: 400, headers: format === 'json' ? JSON_HEADERS : COVER_HEADERS, jsonHeaders: JSON_HEADERS,
      body: format === 'json' ? JSON.stringify(json) : html, json};
  }
}
