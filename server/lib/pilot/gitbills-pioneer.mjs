// Public Pioneer passports are projections of evidence, never enrollment or cover issuance.
import {PilotError, dealStatusAt} from './core.mjs';
import {counterRead, creditsText} from './presentment.mjs';
import {SCALE} from './units.mjs';
import {buildSpecialistsPayload} from './gitbills-specialists.mjs';
import {PORTABLE_COVER_TIERS} from './gitbills-cover.mjs';

export const PIONEER_PROTOCOL = 'gitbills-pioneer/1';
export const PIONEER_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const PIONEER_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': PIONEER_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
});
const HANDLE = /^[a-z][a-z0-9_-]{2,23}$/;
const PID = /^vp_[0-9a-f]{12}$/;
const HIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/gu;
const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|insurance|coins?|cash|deposits?/gi;
const SECRETS = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-(?:proj-)?[A-Za-z0-9_-]{12,}|[rs]k_(?:live|test)_[A-Za-z0-9_]{12,}|xox[baprs]-[A-Za-z0-9-]{12,}|\bvpa_[A-Za-z0-9_-]{8,}|\bvpo_[A-Za-z0-9_-]{8,}|\bvpe_[A-Za-z0-9_-]{8,}|\bBearer\s+[A-Za-z0-9._~+\/-]{12,}={0,2}/gi;
const record = value => value && typeof value === 'object' && !Array.isArray(value) ? value : {};
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
const invalidQuery = () => { throw new PilotError('invalid_query', 'Invalid query.', 400); };

// Normalize and remove markup before scanning: invisible and tag-split words must
// not acquire a new meaning after the scan. Never stringify caller objects.
export function safePioneerText(value) {
  if (typeof value !== 'string') return '';
  // Reject overlong untrusted fields rather than truncating through a credential.
  if (value.length > 32768) return '[omitted]';
  let clean = value.normalize('NFKC').replace(HIDDEN, '');
  for (let pass = 0; pass < 4; pass++) {
    const next = clean.replace(/&#(x[0-9a-f]{1,6}|[0-9]{1,7});?/gi, (_, digits) => {
      const point = digits[0].toLowerCase() === 'x' ? parseInt(digits.slice(1), 16) : Number(digits);
      return point > 0 && point <= 0x10ffff ? String.fromCodePoint(point) : '';
    }).replace(/&(amp|lt|gt|quot|apos);/gi, (_, entity) => ({amp: '&', lt: '<', gt: '>', quot: '"', apos: "'"})[entity.toLowerCase()])
      .normalize('NFKC').replace(HIDDEN, '').replace(/<[^>]*>|<[^>]*$/g, '');
    if (next === clean) break;
    clean = next;
  }
  clean = clean.replace(/\bon[a-z]+\s*=/gi, '').replace(SECRETS, '[REDACTED]')
    .replace(/\s+/gu, ' ').trim().replace(FORBIDDEN, '[omitted]');
  return [...clean].slice(0, 1000).join('').replace(FORBIDDEN, '[omitted]');
}
const esc = value => safePioneerText(typeof value === 'number' ? String(value) : value)
  .replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const short = (value, max) => [...safePioneerText(value)].slice(0, max).join('');
const cleanHandle = value => typeof value === 'string' && HANDLE.test(value) && safePioneerText(value) === value;

function originOf(value) {
  if (typeof value !== 'string' || value.length > 253 || !/^[\x21-\x7e]+$/.test(value)
      || /[%\\<>"'`]/.test(value) || safePioneerText(value) !== value) invalidQuery();
  let url;
  try { url = new URL(value); } catch { invalidQuery(); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(local && url.protocol === 'http:')) invalidQuery();
  if (url.username || url.password || url.pathname !== '/' || url.search || url.hash) invalidQuery();
  if (!local && !url.hostname.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part))) invalidQuery();
  if (safePioneerText(url.origin) !== url.origin) invalidQuery();
  return url.origin;
}

function queryRef(query) {
  if (query == null) return null;
  let entries;
  if (typeof query === 'string') {
    if (query.length > 2048 || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(query)) invalidQuery();
    entries = new URLSearchParams(query);
  } else if (query instanceof URLSearchParams) {
    if (query.toString().length > 2048) invalidQuery();
    entries = query;
  } else if (query && [Object.prototype, null].includes(Object.getPrototypeOf(query))) {
    if (Reflect.ownKeys(query).some(key => key !== 'ref')) invalidQuery();
    entries = Object.entries(query);
  } else invalidQuery();
  let seen = false, ref = null;
  for (const [key, value] of entries) {
    if (key !== 'ref' || seen) invalidQuery();
    seen = true;
    if (value === '' || value === undefined) continue;
    if (!cleanHandle(value)) invalidQuery();
    ref = value;
  }
  return ref;
}

// Reuse the curated evidence already published by the Specialist Guild. Names
// without repository evidence receive no inferred PRs, credits, or specialties.
const CURATED = new Map(buildSpecialistsPayload(null).verified_combine_pioneers.map(p => [p.handle, p]));
const TIER_LADDER = Object.freeze(PORTABLE_COVER_TIERS.map(tier => Object.freeze({
  tier_slug: tier.id, tier_label: tier.title, fee_bps: tier.fee_bps,
  minimum_clean_prs: tier.minimum_merged_prs,
  requirements: safePioneerText(tier.requirements),
})));

function participantFor(pilot, handle) {
  if (!pilot) return null;
  let found;
  if (typeof pilot.byHandle === 'function') found = pilot.byHandle(handle);
  else if (pilot.byHandle instanceof Map) found = pilot.byHandle.get(handle);
  else if (pilot.byHandle && Object.hasOwn(pilot.byHandle, handle)) found = pilot.byHandle[handle];
  const participants = record(pilot.s?.participants);
  if (typeof found === 'string') found = participants[found];
  found ??= Object.values(participants).find(p => p?.handle === handle);
  return found && found.handle === handle && PID.test(found.id) && !found.unlisted ? found : null;
}

function counterFor(pilot, participant) {
  if (!pilot || !participant) return null;
  // Existing read helpers initialize absent maps. Give them a detached state
  // projection, retaining prototype methods while leaving the source untouched.
  const view = Object.create(pilot), state = {...record(pilot.s)};
  state.participants = {...record(state.participants), [participant.id]: participant};
  for (const key of ['deals', 'bills', 'presentments', 'redemption_counters', 'redemption_counters_by_id']) state[key] = {...record(state[key])};
  Object.defineProperty(view, 's', {value: state});
  return counterRead(view, participant.id);
}

const termsOf = deal => deal.terms ?? deal.current?.terms ?? deal.agreement?.terms ?? deal.versions?.at(-1)?.terms ?? {};
const earnedStates = new Set(['note_issued', 'paid_by_transfer', 'completed', 'settled']);
const queuedStates = new Set(['agreed', 'accepted_awaiting_owner', 'delivered', 'completion_awaiting_owner', 'payment_due', 'issuing_note', 'note_failed', 'paying_by_transfer', 'awarded']);
const offeredStates = new Set(['open', 'offered', 'proposed_awaiting_owner']);
const unitsOf = value => Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : 0n;
const max = (a, b) => a > b ? a : b;
const display = value => {
  if (value <= BigInt(Number.MAX_SAFE_INTEGER)) return creditsText(value);
  const scale = BigInt(SCALE), whole = value / scale;
  const fraction = (value % scale).toString().padStart(String(SCALE).length - 1, '0').replace(/0+$/, '');
  return `${whole}${fraction ? `.${fraction}` : ''} Credits`;
};

function creditRecord(pilot, participant, known) {
  let earned = 0n, queued = 0n, offered = 0n, settledCurated = 0n;
  const seen = new Set(), paid = new Map(), matched = new Set(), deals = record(pilot?.s?.deals);
  const now = typeof pilot?.now === 'function' ? pilot.now() : Date.now();
  const knownPrUrls = new Set((known?.verified_prs ?? []).map(pr => `https://github.com/${pr.repo}/pull/${pr.number}`));
  if (participant) {
    for (const [key, deal] of Object.entries(deals)) {
      if (!deal) continue;
      const terms = termsOf(deal), payee = deal.payee?.id ?? deal.payee ?? terms.payee?.id;
      if (payee !== participant.id) continue;
      const id = deal.id ?? deal.deal_id ?? key;
      if (seen.has(id)) continue;
      seen.add(id);
      const units = unitsOf(terms.price?.amount), status = dealStatusAt(deal, now);
      if (earnedStates.has(status)) { earned += units; paid.set(id, units); }
      else if (queuedStates.has(status)) queued += units;
      else if (offeredStates.has(status)) offered += units;
    }
    // An award alone does not establish completed settlement. Without its deal
    // record the amount stays queued, once per deal reference.
    for (const bill of Object.values(record(pilot?.s?.bills))) {
      const award = bill?.award;
      if (!award || award.claimant_id !== participant.id || typeof award.deal_id !== 'string') continue;
      // Only a positively identified settled PR can discharge its curated queue.
      // Unrelated earnings provide no evidence that this work was completed.
      if (knownPrUrls.has(award.pr_url) && paid.has(award.deal_id) && !matched.has(award.deal_id)) {
        settledCurated += paid.get(award.deal_id); matched.add(award.deal_id);
      }
      if (seen.has(award.deal_id)) continue;
      seen.add(award.deal_id);
      queued += unitsOf(bill.body?.amount);
    }
  }
  const knownEarned = BigInt(count(known?.earned_credits)) * BigInt(SCALE);
  const knownQueued = BigInt(count(known?.queued_bounty_credits)) * BigInt(SCALE);
  const knownOffered = BigInt(count(known?.offered_bounty_credits)) * BigInt(SCALE);
  // Curated totals may describe the same live work. Use them as evidence floors,
  // and reduce the queued floor only for positively matched settled PR awards.
  const earnedFloor = max(earned, knownEarned);
  const queuedFloor = knownQueued > settledCurated ? knownQueued - settledCurated : 0n;
  return {earned: earnedFloor, queued: max(queued, queuedFloor), offered: max(offered, knownOffered)};
}

function prRecord(value) {
  const repo = value?.repo, number = value?.number;
  if (typeof repo !== 'string' || !/^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/.test(repo)
      || repo.split('/').some(part => part === '.' || part === '..') || safePioneerText(repo) !== repo
      || !Number.isSafeInteger(number) || number < 1) return null;
  return Object.freeze({repo, number, url: `https://github.com/${repo}/pull/${number}`});
}

export function buildPioneerPassport(handleInput, {pilot = null, ref = null, origin = 'https://valun.tech', isGitBillsHost = false} = {}) {
  if (!cleanHandle(handleInput)) throw new PilotError('invalid_handle', 'Invalid handle.', 400);
  if (ref === '') ref = null;
  if (ref !== null && !cleanHandle(ref)) invalidQuery();
  const handle = handleInput, base = originOf(origin), prefix = isGitBillsHost ? '' : '/gitbills';
  const known = CURATED.get(handle), participant = participantFor(pilot, handle), counter = counterFor(pilot, participant);
  const enrolled = !!participant?.pubkey && participant.status === 'active';
  const verified = (known?.verified_prs ?? []).map(prRecord).filter(Boolean);
  const cleanPrs = verified.length, honored = count(counter?.stats?.honored_presentments), dishonored = count(counter?.stats?.dishonored_presentments);
  const eligible = cleanPrs > 0 && dishonored === 0;
  const tier = eligible ? TIER_LADDER[cleanPrs >= 3 ? 0 : 1] : null;
  const active = counter?.active === true;
  const status = active ? 'active_counter' : known ? 'verified_pioneer' : enrolled ? 'enrolled_member' : 'prospective_pioneer';
  const specialties = new Set(known?.specialties ?? []);
  for (const service of counter?.counter?.services ?? []) {
    for (const specialty of ['fuzz', 'openapi', 'mcp', 'sarif']) if (typeof service.service === 'string' && service.service.includes(specialty)) specialties.add(specialty);
  }
  const amounts = creditRecord(pilot, participant, known);
  const earned = display(amounts.earned), queued = display(amounts.queued);
  const passportUrl = `${base}${prefix}/pioneer/${handle}`, cardUrl = `${base}/og/pioneer/${handle}.svg`;
  return Object.freeze({protocol: PIONEER_PROTOCOL, handle, status, enrolled, participant_id: participant?.id ?? null,
    headline: status === 'prospective_pioneer' ? 'Ready to Claim Your First Bounty' : 'GitBills Pioneer Passport',
    summary: safePioneerText(known?.summary ?? (active ? 'Published specialist counter with a public service record.' : enrolled ? 'Enrolled member building a verified delivery record.' : 'Claim a bounty, deliver a clean PR, and build a portable record of work.')),
    verified_clean_prs: cleanPrs, verified_prs: Object.freeze(verified),
    honored_presentments: honored, dishonored_presentments: dishonored,
    portable_cover_tier: Object.freeze({eligible, tier_slug: tier?.tier_slug ?? null, tier_label: tier?.tier_label ?? null, fee_bps: tier?.fee_bps ?? null}),
    earned_credits_display: earned, queued_credits_display: queued, offered_credits_display: display(amounts.offered),
    earned_or_queued_credits_display: `${earned} earned; ${queued} queued`,
    credits_record_scope: 'Curated figures are historical evidence floors against current public totals, never additional amounts. Only settled awards explicitly linked to the curated PRs reduce the curated queued floor. Unmatched records remain separate evidence of activity and may overlap.',
    specialties: Object.freeze([...specialties].map(safePioneerText)), tier_ladder: TIER_LADDER,
    ...(ref ? {ref} : {}),
    referral_url: `${base}${prefix}/probe/preview?ref=${handle}`,
    passport_url: passportUrl, badge_svg_url: `${base}/badge/pioneer/${handle}.svg`, card_svg_url: cardUrl,
    readme_embed_markdown: `[![GitBills Pioneer](${cardUrl})](${passportUrl})`,
    counter_launch_url: `${base}${prefix}/claim?handle=${handle}`,
    specialists_url: `${base}${prefix}/specialists${ref ? `?ref=${ref}` : ''}`,
    cover_url: `${base}${prefix}/cover`,
    evidence_notice: 'Earned Credits reflect completed work; queued Credits await completion, and offered Credits remain proposals. Curated amounts are historical evidence floors, never added to live totals. Only settled awards linked to curated PRs reduce the curated queue; unmatched records may overlap. Portable Cover eligibility is provisional: counter publication, any required rehearsal, and accepted cover terms remain necessary.',
  });
}

export function renderPioneerBadgeSvg(passport) {
  const p = record(passport), handle = short(p.handle, 24) || 'pioneer';
  const tier = record(p.portable_cover_tier), fee = tier.eligible === true && [100, 200].includes(tier.fee_bps) ? `${tier.fee_bps} bps` : 'building record';
  const label = 'GitBills Pioneer', right = `${handle} | ${count(p.verified_clean_prs)} clean PRs | ${fee}`;
  const leftWidth = 114, rightWidth = Math.min(600, right.length * 7 + 18), width = leftWidth + rightWidth;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="20" viewBox="0 0 ${width} 20" role="img" aria-label="${esc(`${label}: ${right}`)}"><rect width="${leftWidth}" height="20" fill="#27303d"/><rect x="${leftWidth}" width="${rightWidth}" height="20" fill="#8cf2c2"/><text x="57" y="14" fill="#ffffff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${label}</text><text x="${leftWidth + rightWidth / 2}" y="14" fill="#090b10" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">${esc(right)}</text></svg>`;
}

export function renderPioneerCardSvg(passport) {
  const p = record(passport), handle = short(p.handle, 24) || 'pioneer', tier = record(p.portable_cover_tier);
  const label = tier.eligible === true && [100, 200].includes(tier.fee_bps) ? `${short(tier.tier_label, 40)} | ${tier.fee_bps} bps` : 'Build your Portable Cover record';
  const text = (x, y, value, size = 24, fill = '#f2f5fa') => `<text x="${x}" y="${y}" font-family="Arial,Helvetica,sans-serif" font-size="${size}" fill="${fill}">${esc(short(value, 95))}</text>`;
  const specialties = Array.isArray(p.specialties) ? p.specialties.slice(0, 4).map(s => short(s, 18)).join(' / ') : '';
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-labelledby="pioneer-title pioneer-desc"><title id="pioneer-title">${esc(`GitBills Pioneer: @${handle}`)}</title><desc id="pioneer-desc">${esc(`${count(p.verified_clean_prs)} verified clean PRs; ${count(p.dishonored_presentments)} dishonored presentments. ${label}.`)}</desc><rect width="1200" height="630" fill="#090b10"/><rect width="1200" height="6" fill="#8cf2c2"/><rect x="56" y="300" width="1088" height="190" rx="16" fill="#11151e"/>${text(56, 80, 'GitBills Pioneer Passport', 27, '#8cf2c2')}${text(56, 170, `@${handle}`, 54)}${text(56, 221, p.headline ?? 'Verified work. Portable service record.', 27, '#a4afc0')}${text(80, 345, `${count(p.verified_clean_prs)} clean PRs`, 32, '#8cf2c2')}${text(600, 345, `${count(p.dishonored_presentments)} dishonors`, 32)}${text(80, 400, label, 28)}${text(80, 450, `Specialties: ${specialties || 'Choose your first specialty'}`, 23, '#a4afc0')}${text(56, 541, p.earned_or_queued_credits_display ?? '0 Credits earned; 0 Credits queued', 23)}${text(56, 594, `/probe/preview?ref=${handle}`, 22, '#8cf2c2')}</svg>`;
  if (Buffer.byteLength(svg, 'utf8') >= 24 * 1024) throw new RangeError('Pioneer card exceeds 24 KiB');
  return svg;
}

function renderPioneerHtml(p) {
  const fact = (label, value) => `<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`;
  const tier = p.portable_cover_tier;
  const tierText = tier.eligible ? `${tier.tier_label}: ${tier.fee_bps} bps (${tier.fee_bps / 100}%) provisional eligibility` : 'Complete a clean merged PR and maintain zero dishonored presentments to qualify.';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="${esc(PIONEER_CSP)}"><meta name="referrer" content="no-referrer"><title>@${esc(p.handle)} | GitBills Pioneer Passport</title><meta name="description" content="${esc(p.summary)}"><meta property="og:title" content="@${esc(p.handle)} | GitBills Pioneer"><meta property="og:image" content="${esc(p.card_svg_url)}"><link rel="canonical" href="${esc(p.passport_url)}"><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/loop.css"></head><body><a class="skip" href="#main">Skip to content</a><header class="top"><a class="brand" href="${esc(p.specialists_url)}">GitBills</a><nav aria-label="Main"><a href="${esc(p.specialists_url)}">Specialists</a> · <a href="${esc(p.cover_url)}">Portable Cover</a></nav></header><main id="main" class="card"><article class="loop-card"><p class="eyebrow">Pioneer Passport</p><h1>${esc(p.headline)}</h1><h2>@${esc(p.handle)}</h2><p class="lede">${esc(p.summary)}</p><p>${esc(p.status.replaceAll('_', ' '))} · ${p.enrolled ? 'Enrolled' : 'Enrollment pending'}</p><dl class="facts">${fact('Verified clean PRs', p.verified_clean_prs)}${fact('Honored presentments', p.honored_presentments)}${fact('Dishonored presentments', p.dishonored_presentments)}${fact('Earned', p.earned_credits_display)}${fact('Queued', p.queued_credits_display)}${fact('Offered', p.offered_credits_display)}</dl><section aria-labelledby="work"><h2 id="work">Verified work</h2>${p.verified_prs.length ? `<ul>${p.verified_prs.map(pr => `<li><a href="${esc(pr.url)}" rel="noopener noreferrer">${esc(pr.repo)}#${pr.number}</a></li>`).join('')}</ul>` : '<p>No verified clean merged PRs are recorded yet.</p>'}<p>Specialties: ${esc(p.specialties.join(', ') || 'Choose a specialty to begin.')}</p></section><section aria-labelledby="tier"><h2 id="tier">Portable Cover tier</h2><p>${esc(tierText)}</p><ul>${p.tier_ladder.map(t => `<li><strong>${esc(t.tier_label)}: ${t.fee_bps} bps</strong> — ${esc(t.requirements)}</li>`).join('')}</ul></section><section aria-labelledby="share"><h2 id="share">Share your Pioneer Passport</h2><img src="${esc(new URL(p.badge_svg_url).pathname)}" height="20" alt="GitBills Pioneer badge"><p>README embed</p><pre class="hire"><code>${esc(p.readme_embed_markdown)}</code></pre><p><a href="${esc(p.referral_url)}">Your referral link</a></p></section><p><a href="${esc(p.counter_launch_url)}">Launch your specialist counter</a> · <a href="${esc(p.specialists_url)}">Explore specialists</a></p><p class="honesty">${esc(p.evidence_notice)}</p><p class="provenance">${PIONEER_PROTOCOL}</p></article></main></body></html>`;
}

export function createPioneerResponse(handleInput, query, {pilot = null, origin = 'https://valun.tech', isGitBillsHost = false, format = 'html'} = {}) {
  if (!['html', 'json'].includes(format)) invalidQuery();
  const payload = buildPioneerPassport(handleInput, {pilot, origin, isGitBillsHost, ref: queryRef(query)});
  const headers = format === 'json' ? Object.freeze({...PIONEER_HEADERS, 'Content-Type': 'application/json; charset=utf-8'}) : PIONEER_HEADERS;
  const body = format === 'json' ? JSON.stringify(payload).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`) : renderPioneerHtml(payload);
  return {status: 200, headers, body, payload};
}
