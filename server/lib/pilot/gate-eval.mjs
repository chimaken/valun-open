// Unified Fork-Safe GitHub PR Endorsement, Anti-Slop Passport, & Review-Bond Gate (valun-gate/1).
// Evaluates a PR diff + metadata + live Valun endorsements/passports/bonds without checking out
// or executing untrusted PR code. Returns a deterministic decision, ASCII-canonical gate_sha256,
// live SVG Bill-of-Exchange card (when endorsed), and sanitized sticky PR comment.
// W82: GitHub is read through lib/pilot/github-public-fetch.mjs's defaultPublicGitHubFetch unless a caller passes its own
// fetchImpl: cached conditional reads (ETag and 304), the server's public credential, never a caller's.
import {PilotError, canonical, sha256, NETWORK} from './core.mjs';
import {defaultPublicGitHubFetch, publicFetchMayAuthenticate} from './github-public-fetch.mjs';
import {auditPrDiff, assertPublicGithubRepo} from './gitbills-audit.mjs';
import {buildContributorPassport, listPrBonds} from './bonds.mjs';
import {buildEndorsementStats, getUnderwriterCircuitStatus} from './endorse.mjs';
import {CURATED_VALUN_MICROTASKS, detectMicrotaskId, gradeMicrotaskSubmission} from './microtasks.mjs';
import {SLOP_GATE_PROTOCOL, evaluatePrSlopGate, safeMarkdownInline, cleanGateOrigin} from './slop-gate.mjs';
import {VOUCH_TD_PROTOCOL, MAX_VOUCH_TD_BYTES, MAX_VOUCH_TD_LINES, parseVouchedTd, lookupVouchedTd} from './vouch-td.mjs';
import {valunActionPin} from './gitbills-gate.mjs';

export const GATE_EVAL_PROTOCOL = 'valun-gate/1';
export const GATE_REPO_SCAN_PROTOCOL = 'valun-gate-repo-scan/1';
const MAX_DIFF_BYTES = 262_144;
const REPO_RE = /^[a-z0-9_.-]{1,39}\/[a-z0-9_.-]{1,100}$/i;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const MAINTAINER_ASSOC = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const CLAIM_FIX_RE = /\b(?:fixes|closes|resolves|bounty)\s*#?\d+\b/i;
const DOC_ONLY_RE = /\.(?:md|markdown|txt|rst)$/i;
// Wave 74.5 (L2-3): repository maintenance bots that `fast_track_known_bots` passes on a clean diff. Each is a GitHub
// App login (`<app>[bot]`), which no person can register.
export const KNOWN_MAINTENANCE_BOTS = Object.freeze([
  'dependabot[bot]', 'renovate[bot]', 'github-actions[bot]', 'pre-commit-ci[bot]', 'weblate[bot]', 'changeset-bot[bot]',
  'mergify[bot]', 'allcontributors[bot]',
]);
const KNOWN_MAINTENANCE_BOT_SET = new Set(KNOWN_MAINTENANCE_BOTS);
// Wave 74.5 (W74-T1): `known_ai_config_roots` bounds (the slop gate checks each introduced AI-config file against each).
const MAX_KNOWN_AI_CONFIG_ROOTS = 256;
const MAX_KNOWN_AI_CONFIG_ROOT_CHARS = 256;
// W74-RT-16: with a VOUCHED.td list, the login the list is searched for must be the login the result reports
// (`pr_author` keeps only [A-Za-z0-9_-]). A character that would be dropped silently is refused instead: a hidden or
// control one (zero-width, bidi, tag, line break, filler), named as such, and anything else outside a GitHub login as
// GitHub writes it (an optional leading @, letters, digits, `_` and `-`, an optional `[bot]` suffix).
const PR_AUTHOR_HIDDEN_RE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/u;
const PR_AUTHOR_LOGIN_RE = /^@?[A-Za-z0-9_-]{1,39}(?:\[bot\])?$/;

const fail = (code, message, status = 400) => { throw new PilotError(code, message, status); };
const plain = v => v !== null && typeof v === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const canonicalAscii = v => canonical(v).replace(/[\x7f-\uffff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

function findMatchingEndorsement(pilot, {repo, prNumber, prCreatedMs = NaN, valunHandle, nowMs, origin}) {
  const stats = buildEndorsementStats(pilot, {origin});
  const allChains = [
    ...(stats.independent.chains || []),
    ...(stats.operator_and_team.chains || []),
    ...(stats.unknown.chains || []),
  ];
  const rawMap = pilot?.s?.endorse_chains ?? {};
  const targetExact = prNumber ? `${repo}#${prNumber}`.toLowerCase() : null;
  const targetRepo = repo.toLowerCase();
  const circuitBrokenUnderwriters = [];
  const cbCache = new Map();

  for (const chain of allChains) {
    const raw = Object.hasOwn(rawMap, chain.chain_id) ? rawMap[chain.chain_id] : null;
    const rawHops = Array.isArray(raw?.hops) ? raw.hops : [];
    const lastRaw = rawHops[rawHops.length - 1];
    if (!lastRaw) continue;
    const expMs = Date.parse(lastRaw.expires_at);
    if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
    // H1: Only vouch_pr hops may fast-track PR gate evaluation (blocks relay_bounty circuit-breaker bypass).
    if (lastRaw.purpose !== 'vouch_pr') continue;
    if (valunHandle && lastRaw.endorser_handle === valunHandle) continue; // No self-vouching.
    const hopTarget = String(lastRaw.target_ref || '').toLowerCase();
    const matchesExactPr = Boolean(targetExact && hopTarget === targetExact);
    const matchesRepoAndHolder = Boolean(
      hopTarget === targetRepo
      && valunHandle
      && lastRaw.endorsee_handle === valunHandle,
    );
    if (matchesExactPr || matchesRepoAndHolder) {
      // Wave 71 (H1 + M3 + CPU cache): Enforce automatic circuit breaker on all PR vouches.
      // Only exact-PR vouches recorded before suspension for an already-existing PR keep in-flight exemption.
      let cb = cbCache.get(lastRaw.endorser_handle);
      if (!cb) {
        cb = getUnderwriterCircuitStatus(pilot, lastRaw.endorser_handle, {now: nowMs});
        cbCache.set(lastRaw.endorser_handle, cb);
      }
      if (cb.circuit_breaker_status === 'suspended_circuit_breaker') {
        const hopRecMs = Date.parse(lastRaw.recorded_at || '');
        const suspMs = Date.parse(cb.suspended_at || '');
        const prExistedWhenVouched = !Number.isFinite(prCreatedMs) || prCreatedMs <= hopRecMs;
        const signedBeforeSuspension = matchesExactPr
          && Number.isFinite(hopRecMs)
          && Number.isFinite(suspMs)
          && hopRecMs < suspMs
          && prExistedWhenVouched;
        if (!signedBeforeSuspension) {
          if (!circuitBrokenUnderwriters.includes(lastRaw.endorser_handle)) {
            circuitBrokenUnderwriters.push(lastRaw.endorser_handle);
          }
          continue;
        }
      }
      return {
        endorsement: {
          chain_id: chain.chain_id,
          purpose: lastRaw.purpose,
          endorser_handle: lastRaw.endorser_handle,
          endorsee_handle: lastRaw.endorsee_handle,
          hop_count: chain.hop_count,
          velocity_multiplier: chain.velocity_multiplier,
          current_display: chain.current_display,
          target_ref: chain.latest_target,
          evidence_group: chain.evidence_group,
          circuit_breaker_status: cb.circuit_breaker_status,
          vouch_capacity_multiplier: cb.vouch_capacity_multiplier,
          badge_url: chain.badge_url,
          page_url: chain.page_url,
          markdown_badge: chain.markdown_badge,
        },
        circuitBrokenUnderwriters,
      };
    }
  }
  return {endorsement: null, circuitBrokenUnderwriters};
}

function findMatchingBond(pilot, {repo, prNumber, diffSha, valunHandle, maintainerHandle, minBondUnits, nowMs}) {
  if (!valunHandle || !prNumber) return null;
  let listed;
  try {
    listed = listPrBonds(pilot, {repo, contributor_handle: valunHandle, state: 'active'}).bonds || [];
  } catch {
    return null;
  }
  for (const b of listed) {
    if (b.state !== 'active') continue;
    if (b.pr_number !== prNumber || b.diff_sha256 !== diffSha) continue;
    if (maintainerHandle && b.maintainer_handle !== maintainerHandle) continue;
    if (b.identity_verified !== true) continue;
    if (Date.parse(b.expires_at) <= nowMs) continue;
    const effectiveAmount = b.backer_handle !== 'self' && Number.isSafeInteger(b.cap_amount)
      ? Math.max(b.amount, b.cap_amount)
      : b.amount;
    if (effectiveAmount >= minBondUnits) {
      return {
        bond_id: b.bond_id,
        contributor_handle: b.contributor_handle,
        backer_handle: b.backer_handle,
        amount: b.amount,
        amount_display: b.amount_display,
        who_runs: b.who_runs,
      };
    }
  }
  return null;
}

export function evaluateUnifiedPrGate(pilot, input = {}, {origin = 'https://valun.tech', now} = {}) {
  if (!plain(input)) fail('invalid_gate_request', 'Gate evaluation input must be a JSON object.');
  if (typeof input.diff !== 'string' || !input.diff.trim()) {
    fail('invalid_diff', 'Provide a non-empty unified diff string in `diff`.');
  }
  if (Buffer.byteLength(input.diff, 'utf8') > MAX_DIFF_BYTES) {
    fail('diff_too_large', `Diff exceeds ${MAX_DIFF_BYTES} bytes.`);
  }
  const rawRepo = typeof input.repo === 'string' ? input.repo.trim() : 'fitzss/valun-open';
  if (!REPO_RE.test(rawRepo) || rawRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const repo = rawRepo.toLowerCase();
  const prNumber = Number.isSafeInteger(input.pr_number) && input.pr_number >= 1 ? input.pr_number : null;
  const prAuthor = typeof input.pr_author === 'string' ? input.pr_author.replace(/[^a-z0-9_-]/gi, '').slice(0, 39) : '';
  const assoc = typeof input.author_association === 'string' ? input.author_association.trim().toUpperCase() : 'NONE';
  const isBot = input.author_is_bot === true || /\[bot\]$/i.test(String(input.pr_author || ''));
  // Wave 74 (valun-vouch-td/1): an optional mitchellh/vouch `VOUCHED.td` trust list, looked up by the GitHub login in
  // `pr_author`. Absent or null, every field and gate_sha256 stay byte-identical to the gate without it.
  let vouchTd = null;
  if (input.vouched_td !== undefined && input.vouched_td !== null) {
    if (typeof input.vouched_td !== 'string') {
      fail('invalid_gate_request', 'vouched_td must be the text of a VOUCHED.td file (a string).');
    }
    if (input.vouched_td.length > MAX_VOUCH_TD_BYTES || Buffer.byteLength(input.vouched_td, 'utf8') > MAX_VOUCH_TD_BYTES) {
      fail('invalid_gate_request', `vouched_td exceeds ${MAX_VOUCH_TD_BYTES} bytes.`);
    }
    // W74-RT-16: `mal<U+200B>lory` must never be reported as `mallory` with vouch_td_status `unlisted`.
    if (typeof input.pr_author === 'string' && input.pr_author !== '') {
      if (PR_AUTHOR_HIDDEN_RE.test(input.pr_author)) {
        fail('invalid_gate_request', 'pr_author holds a hidden or control character (zero-width, bidi, tag, line break or filler): with vouched_td it is refused, never stripped.');
      }
      const login = input.pr_author.trim();
      if (login && !PR_AUTHOR_LOGIN_RE.test(login)) {
        fail('invalid_gate_request', 'With vouched_td, pr_author must be a GitHub login as GitHub writes it (letters, digits, - and _, an optional leading @ and [bot] suffix).');
      }
    }
    const list = parseVouchedTd(input.vouched_td);
    // Fail closed: never judge an author against part of a list, since a denouncement may sit past the cut.
    if (list.truncated) fail('invalid_gate_request', `vouched_td exceeds ${MAX_VOUCH_TD_LINES} lines.`);
    vouchTd = {list, status: lookupVouchedTd(list, input.pr_author)};
  }
  // Wave 74.5: opt-in Layer 2 fast tracks (L2-2, L2-3), both off unless `true`, so every call without them keeps its
  // decision and gate_sha256. The live repo scan and the PR URL evaluator turn both on.
  const optionalFlag = name => {
    const v = input[name];
    if (v === undefined || v === null) return false;
    if (typeof v !== 'boolean') fail('invalid_gate_request', `${name} must be true or false.`);
    return v;
  };
  const fastTrackContributors = optionalFlag('fast_track_contributors');
  const fastTrackKnownBots = optionalFlag('fast_track_known_bots');
  // W74-T1: AI-config paths the repository's default branch already tracks (`.claude/`, `CLAUDE.md`, ...): new files
  // under them are maintenance, not AI scratch. Read by the caller from the default branch, never from the PR head.
  let knownAiConfigRoots;
  if (input.known_ai_config_roots !== undefined && input.known_ai_config_roots !== null) {
    const roots = input.known_ai_config_roots;
    if (!Array.isArray(roots) || roots.length > MAX_KNOWN_AI_CONFIG_ROOTS
      || !roots.every(r => typeof r === 'string' && r.length >= 1 && r.length <= MAX_KNOWN_AI_CONFIG_ROOT_CHARS)) {
      fail('invalid_gate_request', `known_ai_config_roots must be an array of at most ${MAX_KNOWN_AI_CONFIG_ROOTS} paths, each a string of 1 to ${MAX_KNOWN_AI_CONFIG_ROOT_CHARS} characters.`);
    }
    knownAiConfigRoots = [...roots];
  }
  const valunHandle = typeof input.valun_handle === 'string' && HANDLE_RE.test(input.valun_handle.trim())
    ? input.valun_handle.trim()
    : null;
  const maintainerHandle = typeof input.maintainer_handle === 'string' && HANDLE_RE.test(input.maintainer_handle.trim())
    ? input.maintainer_handle.trim()
    : 'valun-auditor';
  const minBondUnits = Number.isSafeInteger(input.min_bond_units) && input.min_bond_units >= 1 && input.min_bond_units <= 1_000_000_000
    ? input.min_bond_units
    : 1_000_000;
  const prTitle = typeof input.pr_title === 'string' ? input.pr_title.slice(0, 1000) : '';
  const prBody = typeof input.pr_body === 'string' ? input.pr_body.slice(0, 16_384) : '';
  const combinedText = `${prTitle}\n${prBody}`;
  const cleanOrigin = cleanGateOrigin(origin);
  const nowMs = now ?? (typeof pilot?.now === 'function' ? pilot.now() : Date.now());

  const detectedTaskId = (typeof input.task_id === 'string' && input.task_id.trim())
    ? input.task_id.trim().toLowerCase()
    : detectMicrotaskId(combinedText, CURATED_VALUN_MICROTASKS);
  const resolvedTask = detectedTaskId
    ? CURATED_VALUN_MICROTASKS.find(t => t.task_id === detectedTaskId
      && (!repo || String(t.repo || '').toLowerCase() === repo.toLowerCase())) || null
    : null;

  const grade = gradeMicrotaskSubmission({
    task_id: resolvedTask ? null : (input.task_id || null),
    task: resolvedTask,
    diff: input.diff,
    pr_body: combinedText,
    tests_passed: input.tests_passed ?? null,
  });
  const rawAudit = auditPrDiff(input.diff, prNumber ? {repo, pull_number: prNumber} : {});

  const slopGate = evaluatePrSlopGate({
    repo,
    title: prTitle,
    body: prBody,
    diff: input.diff,
    issue: input.issue && plain(input.issue) ? input.issue : null,
    zero_dependency_repo: input.zero_dependency_repo,
    repo_roots: Array.isArray(input.repo_roots) ? input.repo_roots : undefined,
    known_ai_config_roots: knownAiConfigRoots,
  });

  const INTEGRITY_SLOP_RE = /^(?:unsafe_path:|patch_integrity:|change_outside_hunk)/;
  const slopReasons = resolvedTask
    ? [...grade.slop_reasons]
    : grade.slop_reasons.filter(r => INTEGRITY_SLOP_RE.test(r));
  const scopeReasons = [...grade.scope_reasons];
  const paths = grade.changed_paths || [];
  if (slopGate.slop_detected) {
    for (const rc of slopGate.reason_codes) {
      if (!slopReasons.includes(rc)) slopReasons.push(rc);
    }
    if (slopGate.reason_codes.some(rc => ['gitignore_ai_tool_bounty_spam', 'config_only_claiming_code_fix', 'ai_scratch_or_solution_artifact'].includes(rc))
      && !slopReasons.includes('ai_tool_artifact_only')) {
      slopReasons.push('ai_tool_artifact_only');
    }
    if (slopGate.reason_codes.includes('autonomous_spam_agent_signature') && !slopReasons.includes('unverified_autonomous_agent_spam')) {
      slopReasons.push('unverified_autonomous_agent_spam');
    }
    if (slopGate.reason_codes.includes('docs_only_claiming_code_bounty') && !slopReasons.includes('readme_only_claim_spam')) {
      slopReasons.push('readme_only_claim_spam');
    }
  }
  slopReasons.sort();
  const slopDetected = slopGate.slop_detected || slopReasons.length > 0;

  let passport = null;
  if (valunHandle && pilot) {
    try {
      const p = buildContributorPassport(pilot, valunHandle, {origin: cleanOrigin});
      if (p.zero_bond_eligible === true && p.clean_prs >= 1 && p.forfeited_bonds === 0) {
        passport = p;
      }
    } catch { /* no passport */ }
  }
  const prCreatedMs = typeof input.pr_created_at === 'string' ? Date.parse(input.pr_created_at) : NaN;
  const endorseLookup = pilot
    ? findMatchingEndorsement(pilot, {repo, prNumber, prCreatedMs, valunHandle, nowMs, origin: cleanOrigin})
    : {endorsement: null, circuitBrokenUnderwriters: []};
  const endorsement = endorseLookup.endorsement;
  if (endorseLookup.circuitBrokenUnderwriters.length > 0 && !endorsement && !scopeReasons.includes('underwriter_circuit_broken')) {
    scopeReasons.push('underwriter_circuit_broken');
  }
  const bond = pilot
    ? findMatchingBond(pilot, {repo, prNumber, diffSha: grade.diff_sha256, valunHandle, maintainerHandle, minBondUnits, nowMs})
    : null;

  let decision;
  let pass;
  let bondAction;
  let headline;
  let svgBadgeMarkdown = null;
  // Layer 1 (valun-slop-gate/2) still runs first: a vouched author's slop, secrets or bidi are rejected all the same.
  // A denouncement then overrides every pass, fail-closed (owners, members, collaborators, endorsements, passports,
  // bonds, fast tracks), so a compromised account is caught too: the same rule as valun-open's JS and Python gates.
  const vouchStatus = vouchTd?.status ?? null;
  const denouncedAuthor = vouchStatus === 'denounced';
  // L2-3 reads the login as GitHub gives it (`pr_author` keeps only [a-z0-9_-], which would drop the `[bot]`).
  const authorLogin = typeof input.pr_author === 'string' ? input.pr_author.trim().toLowerCase() : '';
  const knownMaintenanceBot = isBot && KNOWN_MAINTENANCE_BOT_SET.has(authorLogin);

  if (slopDetected) {
    decision = 'reject_slop';
    pass = false;
    bondAction = 'forfeit_recommended';
    headline = 'Rejected (`slop_detected`)';
  } else if (denouncedAuthor) {
    decision = 'reject_denounced_author';
    pass = false;
    bondAction = 'reject_denounced';
    headline = 'Rejected (Author Denounced in `VOUCHED.td`)';
  } else if (resolvedTask && !grade.pass) {
    decision = 'revision_required_microtask';
    pass = false;
    bondAction = 'hold_for_revision';
    headline = `Revision required (\`${grade.grade}\`)`;
  } else if (MAINTAINER_ASSOC.has(assoc) && !isBot) {
    decision = 'pass_maintainer';
    pass = true;
    bondAction = 'maintainer_exempt';
    headline = 'Passed (`maintainer_exempt`)';
  } else if (endorsement) {
    decision = 'pass_endorsed_pr';
    pass = true;
    bondAction = 'endorsed_vouch_pr';
    headline = `Passed via Cryptographic Endorsement (${safeMarkdownInline(`@${endorsement.endorser_handle}`)} -> ${safeMarkdownInline(`@${endorsement.endorsee_handle}`)}, ${endorsement.hop_count} hop${endorsement.hop_count === 1 ? '' : 's'})`;
    svgBadgeMarkdown = endorsement.markdown_badge;
  } else if (passport) {
    decision = 'pass_clean_pr_passport';
    pass = true;
    bondAction = 'zero_bond_passport';
    headline = `Passed at 0 Bond (Clean-PR Passport: ${safeMarkdownInline(`@${passport.handle}`)}, ${passport.clean_prs} clean PR${passport.clean_prs === 1 ? '' : 's'})`;
    svgBadgeMarkdown = `[![Valun Clean-PR Passport](${passport.badge_svg_url})](${cleanOrigin}/bond)`;
  } else if (bond) {
    decision = 'pass_refundable_bond';
    pass = true;
    bondAction = 'release_on_ci_pass';
    headline = `Passed via Refundable Review Bond (\`${bond.amount_display}\`)`;
  } else if (resolvedTask && grade.pass) {
    decision = 'pass_microtask_clean';
    pass = true;
    bondAction = 'release_on_ci_pass';
    headline = `Passed Micro-Task Pre-Flight (\`${resolvedTask.task_id}\`, ${resolvedTask.reward_credits_display})`;
  } else if (vouchStatus === 'vouched' && !isBot) {
    // A maintainer's vouch waives the bond only where nothing else passed: it changes no other decision.
    decision = 'pass_vouched_td';
    pass = true;
    bondAction = 'waived_vouched_td';
    headline = 'Passed (Author Vouched in `VOUCHED.td`)';
  } else if (fastTrackContributors && assoc === 'CONTRIBUTOR' && !isBot) {
    // L2-2: GitHub's CONTRIBUTOR (the author has commits in this repository already). After the explicit vouch, so a
    // VOUCHED.td vouch still shows as pass_vouched_td.
    decision = 'pass_returning_contributor';
    pass = true;
    bondAction = 'returning_contributor_exempt';
    headline = 'Passed (Returning Contributor, `returning_contributor_exempt`)';
  } else if (fastTrackKnownBots && knownMaintenanceBot) {
    // L2-3: a well-known maintenance bot (Dependabot, Renovate, ...) with a clean diff.
    decision = 'pass_allowlisted_bot';
    pass = true;
    bondAction = 'allowlisted_bot_exempt';
    headline = 'Passed (Known Maintenance Bot, `allowlisted_bot_exempt`)';
  } else {
    decision = 'needs_endorsement_or_bond';
    pass = false;
    bondAction = 'bond_or_vouch_required';
    headline = 'Endorsement or Refundable Bond Required (Clean Diff)';
  }

  const targetRef = prNumber ? `${repo}#${prNumber}` : repo;
  const endorseeHint = valunHandle || (prAuthor && HANDLE_RE.test(prAuthor.toLowerCase()) ? prAuthor.toLowerCase() : 'contributor-handle');
  const vouchCmd = `npx --yes @fitzdoud/valun endorse --to ${endorseeHint} --purpose vouch_pr --target ${targetRef} --post ${cleanOrigin}`;
  const scorecardUrl = prNumber ? `${cleanOrigin}/gate?pr=${encodeURIComponent(targetRef)}` : `${cleanOrigin}/gate?repo=${encodeURIComponent(repo)}`;
  // /badge/gate.svg draws each decision this gate returns under its own name (gitbills-gate.mjs GATE_DECISIONS), except a
  // denouncement (W74-RT-06): a denounced author's comment carries no gate badge, so no red shield is ever published on a
  // contributor's own pull request, and /badge/gate.svg refuses to draw one for anyone.
  const gateBadgeUrl = `${cleanOrigin}/badge/gate.svg?decision=${encodeURIComponent(decision)}&score=${slopGate.score}&repo=${encodeURIComponent(repo)}${prNumber ? `&pr=${prNumber}` : ''}`;

  const lines = [
    '<!-- valun-gate -->',
    `## Valun PR Gate: ${headline}`,
    '',
    ...(decision === 'reject_denounced_author' ? [] : [`[![Valun PR Gate](${gateBadgeUrl})](${scorecardUrl})`, '']),
  ];
  if (svgBadgeMarkdown) {
    lines.push(svgBadgeMarkdown, '');
  }
  lines.push(
    `- **Decision:** \`${decision}\` · **Bond action:** \`${bondAction}\``,
    `- **Diff audit:** ${paths.length ? paths.map(p => safeMarkdownInline(p)).join(', ') : 'none'} (+${grade.lines_added}/-${grade.lines_removed}, ${grade.added_test_assertions} test assertion(s), sha256 \`${grade.diff_sha256.slice(0, 16)}…\`)`,
  );
  if (vouchTd) {
    // Counts and digests only: no text from the list (details, reasons) ever reaches the comment.
    const v = vouchTd.list;
    const hidden = v.unsafe_lines ? `, ${v.unsafe_lines} with hidden characters` : '';
    lines.push(`- **VOUCHED.td:** \`${vouchTd.status}\` (\`${VOUCH_TD_PROTOCOL}\`: ${v.vouched_count} vouched, ${v.denounced_count} denounced, ${v.ignored_lines} line(s) ignored${hidden}, list sha256 \`${v.list_sha256.slice(0, 16)}…\`)`);
  }
  if (resolvedTask) {
    lines.push(`- **Micro-task:** \`${resolvedTask.task_id}\` (${resolvedTask.reward_credits_display} ready on merge + CI green)`);
  }
  if (slopReasons.length) {
    lines.push(`- **Slop flags:** ${slopReasons.map(r => safeMarkdownInline(r)).join(', ')}`);
  }
  if (scopeReasons.length) {
    lines.push(`- **Scope flags:** ${scopeReasons.map(r => safeMarkdownInline(r)).join(', ')}`);
  }
  if (decision === 'needs_endorsement_or_bond') {
    lines.push(
      '',
      '### Pass at `$0` Cash (Pick One)',
      `1. **Get a Peer Endorsement (\`valun-endorse/1\`):** Any trusted peer can vouch this PR in 1 command:`,
      '   ```sh',
      `   ${vouchCmd}`,
      '   ```',
      `2. **Earn a Permanent \`0\`-Bond Clean-PR Passport:** Ship a clean micro-task at ${cleanOrigin}/tasks`,
      `3. **Post a Refundable PR Bond:** 100% released on merge or good-faith close at ${cleanOrigin}/bond`,
    );
    if (vouchTd) {
      lines.push('4. **Get Vouched in `VOUCHED.td`:** a maintainer adds your GitHub login to this repository\'s `VOUCHED.td`');
    }
  }
  lines.push('', `<sub>Fork-safe deterministic check (zero untrusted code execution) · [Live Scorecard](${scorecardUrl}) · [Endorse & Circulate](${cleanOrigin}/circulate) · [Install on your repo in 30s](${cleanOrigin}/gate)</sub>`);
  const prComment = lines.join('\n');

  // RT63-04: Canonical `core` matches `valun-open/js/src/gate.js` and `valun-open/python/src/valun/gate.py`
  // key-for-key so `gate_sha256` is 3-way byte-identical across server, JS SDK, and Python SDK.
  // Wave 74: `vouch_td_status` and `vouch_td_sha256` join it only when `vouched_td` was supplied, so every call
  // without a list keeps that parity.
  const core = {
    protocol: GATE_EVAL_PROTOCOL,
    repo,
    pr_number: prNumber,
    pr_author: prAuthor || null,
    valun_handle: valunHandle,
    decision,
    pass,
    slop_detected: slopDetected,
    slop_score: slopGate.score,
    slop_gate_protocol: SLOP_GATE_PROTOCOL,
    slop_gate_sha256: slopGate.gate_sha256,
    bond_action: bondAction,
    task_id: resolvedTask?.task_id ?? null,
    diff_sha256: grade.diff_sha256,
    changed_paths: paths,
    lines_added: grade.lines_added,
    lines_removed: grade.lines_removed,
    added_test_assertions: grade.added_test_assertions,
    slop_reasons: slopReasons,
    scope_reasons: scopeReasons,
    endorsement,
    vouch_command: vouchCmd,
    svg_badge_markdown: svgBadgeMarkdown,
    tracker_mutated: false,
    ...(vouchTd ? {vouch_td_status: vouchTd.status, vouch_td_sha256: vouchTd.list.list_sha256} : {}),
  };
  return {
    ...core,
    network: pilot?.network ?? NETWORK,
    passport: passport ? {handle: passport.handle, clean_prs: passport.clean_prs, forfeited_bonds: passport.forfeited_bonds, badge_svg_url: passport.badge_svg_url} : null,
    bond,
    ...(vouchTd ? {
      vouch_td: {
        protocol: VOUCH_TD_PROTOCOL,
        status: vouchTd.status,
        list_sha256: vouchTd.list.list_sha256,
        vouched_count: vouchTd.list.vouched_count,
        denounced_count: vouchTd.list.denounced_count,
        ignored_lines: vouchTd.list.ignored_lines,
        other_platform_lines: vouchTd.list.other_platform_lines,
        unsafe_lines: vouchTd.list.unsafe_lines,
      },
    } : {}),
    gate_sha256: sha256(canonicalAscii(core)),
    pr_comment: prComment,
  };
}

const OWNER_SEG_RE = /^[A-Za-z0-9_.-]{1,39}$/;
const REPO_SEG_RE = /^[A-Za-z0-9_.-]{1,100}$/;
const MAX_PR_META_BYTES = 131_072;
const GITHUB_API_ORIGIN = 'https://api.github.com';

export function parseGithubPrUrl(input) {
  let owner = null;
  let repoName = null;
  let prNumber = null;

  if (plain(input) && typeof input.repo === 'string' && input.pr_number !== undefined && !input.pr_url) {
    const parts = input.repo.trim().split('/');
    if (parts.length !== 2) fail('invalid_pr_url', 'Provide repo as owner/repo and pr_number as a positive integer.');
    [owner, repoName] = parts;
    prNumber = Number(input.pr_number);
  } else {
    const raw = typeof input === 'string'
      ? input.trim()
      : (plain(input) && typeof input.pr_url === 'string' ? input.pr_url.trim() : '');
    if (!raw || raw.length > 320 || /[\x00-\x1f\x7f\s]/.test(raw)) {
      fail('invalid_pr_url', 'Provide a public GitHub PR URL (https://github.com/owner/repo/pull/123) or owner/repo#123.');
    }
    const shortHash = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})#([1-9][0-9]{0,7})$/.exec(raw);
    const shortPull = /^([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})\/pull\/([1-9][0-9]{0,7})(?:\/(?:files|commits|checks))?$/.exec(raw);
    if (shortHash) {
      owner = shortHash[1];
      repoName = shortHash[2];
      prNumber = Number(shortHash[3]);
    } else if (shortPull) {
      owner = shortPull[1];
      repoName = shortPull[2];
      prNumber = Number(shortPull[3]);
    } else {
      let parsedUrl;
      try {
        parsedUrl = new URL(raw);
      } catch {
        fail('invalid_pr_url', 'Provide a valid https://github.com/owner/repo/pull/123 URL or owner/repo#123.');
      }
      if (parsedUrl.protocol !== 'https:'
        || parsedUrl.hostname.toLowerCase() !== 'github.com'
        || parsedUrl.port
        || parsedUrl.username
        || parsedUrl.password) {
        fail('invalid_pr_url', 'Only public https://github.com/owner/repo/pull/N URLs are accepted.');
      }
      const m = /^\/([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})\/pull\/([1-9][0-9]{0,7})(?:\/(?:files|commits|checks))?\/?$/.exec(parsedUrl.pathname);
      if (!m) {
        fail('invalid_pr_url', 'URL path must match /owner/repo/pull/<number>.');
      }
      owner = m[1];
      repoName = m[2];
      prNumber = Number(m[3]);
    }
  }

  if (!OWNER_SEG_RE.test(owner) || owner === '.' || owner === '..'
    || !REPO_SEG_RE.test(repoName) || repoName === '.' || repoName === '..'
    || !Number.isSafeInteger(prNumber) || prNumber < 1 || prNumber > 10_000_000) {
    fail('invalid_pr_url', 'Invalid GitHub owner/repo or pull request number.');
  }
  const repo = `${owner}/${repoName}`.toLowerCase();
  return {
    owner,
    repo_name: repoName,
    repo,
    pr_number: prNumber,
    pr_url: `https://github.com/${owner}/${repoName}/pull/${prNumber}`,
  };
}

async function readBoundedResponseText(res, maxBytes, {truncateOnLimit = false} = {}) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const cl = Number(res.headers?.get?.('content-length'));
    if (Number.isFinite(cl) && cl > maxBytes) {
      fail('github_fetch_failed', 'Upstream GitHub payload exceeded byte cap.', 502);
    }
    const raw = await res.text();
    const buf = Buffer.from(raw, 'utf8');
    if (buf.length <= maxBytes) return {text: raw, bytes: buf.length, truncated: false};
    if (!truncateOnLimit) fail('github_fetch_failed', 'Upstream GitHub payload exceeded byte cap.', 502);
    return {text: trimUtf8Buffer(buf, maxBytes), bytes: maxBytes, truncated: true};
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
      if (total + chunk.length > maxBytes) {
        if (!truncateOnLimit) {
          await reader.cancel().catch(() => {});
          fail('github_fetch_failed', 'Upstream GitHub payload exceeded byte cap.', 502);
        }
        const remain = maxBytes - total;
        if (remain > 0) chunks.push(chunk.subarray(0, remain));
        total = maxBytes;
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(chunk);
      total += chunk.length;
    }
  } finally {
    reader.releaseLock();
  }
  const joined = Buffer.concat(chunks);
  const decoded = truncated ? trimUtf8Buffer(joined, maxBytes) : joined.toString('utf8');
  if (!truncated && Buffer.byteLength(decoded, 'utf8') > maxBytes) {
    if (!truncateOnLimit) fail('github_fetch_failed', 'Upstream GitHub payload exceeded byte cap.', 502);
    return {text: trimUtf8Buffer(Buffer.from(decoded, 'utf8'), maxBytes), bytes: joined.length, truncated: true};
  }
  return {
    text: decoded,
    bytes: joined.length,
    truncated,
  };
}

function trimUtf8Buffer(buf, maxBytes) {
  let end = Math.min(buf.length, maxBytes);
  while (end > 0 && (buf[end - 1] & 0xc0) === 0x80) end--;
  if (end > 0) {
    const lead = buf[end - 1];
    const needed = lead < 0x80 ? 1 : (lead & 0xe0) === 0xc0 ? 2 : (lead & 0xf0) === 0xe0 ? 3 : 4;
    if (end - 1 + needed > Math.min(buf.length, maxBytes)) end--;
  }
  const decoded = buf.subarray(0, end).toString('utf8');
  if (Buffer.byteLength(decoded, 'utf8') <= maxBytes) return decoded;
  const rebuf = Buffer.from(decoded, 'utf8');
  let rEnd = Math.min(rebuf.length, maxBytes);
  while (rEnd > 0 && (rebuf[rEnd - 1] & 0xc0) === 0x80) rEnd--;
  if (rEnd > 0) {
    const lead = rebuf[rEnd - 1];
    const needed = lead < 0x80 ? 1 : (lead & 0xe0) === 0xc0 ? 2 : (lead & 0xf0) === 0xe0 ? 3 : 4;
    if (rEnd - 1 + needed > Math.min(rebuf.length, maxBytes)) rEnd--;
  }
  return rebuf.subarray(0, rEnd).toString('utf8');
}

function sanitizePrTitle(raw) {
  return String(raw ?? '')
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|[\x00-\x1f\x7f-\x9f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 200);
}

// A response whose body is not wanted: release it rather than leave the connection to the garbage collector.
async function discardBody(res) {
  try { await res?.body?.cancel?.(); } catch { /* nothing to release */ }
}

// A default-branch name as git allows it, conservatively (ASCII letters, digits, `.`, `_`, `/`, `-`; no `..`, `//`,
// leading `.`, `/` or `-`, trailing `.` or `/`, `/.` or `.lock` ending), at most 100 characters.
function isSafeDefaultBranch(ref) {
  return typeof ref === 'string' && ref.length >= 1 && ref.length <= 100 && /^[A-Za-z0-9._/-]+$/.test(ref)
    && !/^[./-]|[./]$|\.\.|\/\/|\/\.|\.lock$/.test(ref);
}

// Wave 74.5 (L2-4): where a repository keeps its mitchellh/vouch list, in the order they are tried.
export const VOUCHED_TD_PATHS = Object.freeze(['.github/VOUCHED.td', 'VOUCHED.td']);

// The repository's own VOUCHED.td, read from its default branch through the GitHub contents API only
// (`https://api.github.com/repos/{owner}/{repo}/contents/{path}?ref={default branch}`, redirects refused), never from a
// pull request's head, so a pull request cannot vouch for its own author or drop a denouncement. `.github/VOUCHED.td`
// is tried first; the root `VOUCHED.td` only when that answers 404. Returns {text, path, list_sha256}, or null for
// anything else: an unsafe branch name, a network error, a timeout, a status other than 200, a file over 262,144 bytes
// or 10,000 lines, or an empty file. It never throws, so a scan or an evaluation goes on without a list.
export async function fetchDefaultBranchVouchedTd(owner, repoName, defaultBranch, {
  fetchImpl = defaultPublicGitHubFetch,
  githubToken,
  timeoutMs = 8000,
  client = 'valun==0.9.25',
} = {}) {
  if (typeof owner !== 'string' || !OWNER_SEG_RE.test(owner) || owner === '.' || owner === '..'
    || typeof repoName !== 'string' || !REPO_SEG_RE.test(repoName) || repoName === '.' || repoName === '..'
    || !isSafeDefaultBranch(defaultBranch) || typeof fetchImpl !== 'function') {
    return null;
  }
  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(String(client || ''));
  const hasToken = typeof githubToken === 'string' && githubToken.trim().length > 0;
  const headers = {
    'User-Agent': `valun-gate/${versionMatch ? versionMatch[1] : '0.9.25'}`,
    'X-GitHub-Api-Version': '2022-11-28',
    Accept: 'application/vnd.github.raw+json',
    ...(hasToken ? {Authorization: `Bearer ${githubToken.trim()}`} : {}),
  };
  for (const file of VOUCHED_TD_PATHS) {
    const url = `${GITHUB_API_ORIGIN}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/contents/${file}?ref=${encodeURIComponent(defaultBranch)}`;
    let res;
    try {
      res = await fetchImpl(url, {headers, redirect: 'error', signal: AbortSignal.timeout(timeoutMs)});
    } catch {
      return null;
    }
    if (!res || typeof res !== 'object') return null;
    if (res.status === 404) {
      await discardBody(res);
      continue;
    }
    if (res.status !== 200) {
      await discardBody(res);
      return null;
    }
    try {
      const read = await readBoundedResponseText(res, MAX_VOUCH_TD_BYTES, {truncateOnLimit: true});
      if (read.truncated || !read.text.trim()) return null;
      // The gate refuses a list past MAX_VOUCH_TD_LINES lines rather than judge an author against part of it: such a
      // list is no list here, so it can never fail every pull request of a scan.
      const list = parseVouchedTd(read.text);
      if (list.truncated) return null;
      return {text: read.text, path: file, list_sha256: list.list_sha256};
    } catch {
      return null;
    }
  }
  return null;
}

export async function fetchPublicGithubPr(parsed, {
  fetchImpl = defaultPublicGitHubFetch,
  githubToken,
  maxDiffBytes = MAX_DIFF_BYTES,
  maxMetaBytes = MAX_PR_META_BYTES,
  timeoutMs = 8000,
  client = 'valun==0.9.25',
} = {}) {
  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(String(client || ''));
  const version = versionMatch ? versionMatch[1] : '0.9.25';
  const apiUrl = `${GITHUB_API_ORIGIN}/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo_name)}/pulls/${parsed.pr_number}`;
  const hasToken = typeof githubToken === 'string' && githubToken.trim().length > 0;
  const baseHeaders = {
    'User-Agent': `valun-gate/${version}`,
    'X-GitHub-Api-Version': '2022-11-28',
    ...(hasToken ? {Authorization: `Bearer ${githubToken.trim()}`} : {}),
  };
  // W82-RT: the public fetch's own server credential (publicFetchMayAuthenticate) is held to W73-01 as a token of the
  // caller's is: the metadata must name the repository public before any diff byte is asked for.
  const metaFirst = hasToken || publicFetchMayAuthenticate(fetchImpl);

  let metaRes;
  let diffRes;
  let meta;
  try {
    if (metaFirst) {
      // W73-01: When using an authenticated GitHub token, check public repo visibility BEFORE requesting any diff bytes.
      metaRes = await fetchImpl(apiUrl, {
        headers: {...baseHeaders, Accept: 'application/vnd.github+json'},
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (metaRes.status === 404) fail('pr_not_found', `Public pull request ${parsed.repo}#${parsed.pr_number} was not found.`, 404);
      if (metaRes.status === 403 || metaRes.status === 429) fail('github_rate_limited', 'GitHub API rate limit reached; retry shortly or evaluate offline via CLI.', 429);
      if (!metaRes.ok) fail('github_fetch_failed', `GitHub API returned HTTP ${metaRes.status}.`, 502);
      const metaReadEarly = await readBoundedResponseText(metaRes, maxMetaBytes, {truncateOnLimit: false});
      try { meta = JSON.parse(metaReadEarly.text); } catch { fail('github_fetch_failed', 'GitHub API returned malformed JSON metadata.', 502); }
      if (!plain(meta)) fail('github_fetch_failed', 'GitHub API returned invalid pull request metadata.', 502);
      assertPublicGithubRepo(meta, {requireExplicitPublic: true, code: 'pr_not_found', message: `Public pull request ${parsed.repo}#${parsed.pr_number} was not found.`});
      diffRes = await fetchImpl(apiUrl, {
        headers: {...baseHeaders, Accept: 'application/vnd.github.diff'},
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } else {
      [metaRes, diffRes] = await Promise.all([
        fetchImpl(apiUrl, {
          headers: {...baseHeaders, Accept: 'application/vnd.github+json'},
          redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs),
        }),
        fetchImpl(apiUrl, {
          headers: {...baseHeaders, Accept: 'application/vnd.github.diff'},
          redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs),
        }),
      ]);
    }
  } catch (err) {
    if (err instanceof PilotError) throw err;
    fail('github_fetch_failed', 'Could not reach GitHub API to read this public pull request.', 502);
  }

  for (const r of (meta ? [diffRes] : [metaRes, diffRes])) {
    if (r.status === 404) fail('pr_not_found', `Public pull request ${parsed.repo}#${parsed.pr_number} was not found.`, 404);
    if (r.status === 403 || r.status === 429) fail('github_rate_limited', 'GitHub API rate limit reached; retry shortly or evaluate offline via CLI.', 429);
    if (!r.ok) fail('github_fetch_failed', `GitHub API returned HTTP ${r.status}.`, 502);
  }

  let diffRead;
  if (meta) {
    diffRead = await readBoundedResponseText(diffRes, maxDiffBytes, {truncateOnLimit: true});
  } else {
    const [metaRead, dRead] = await Promise.all([
      readBoundedResponseText(metaRes, maxMetaBytes, {truncateOnLimit: false}),
      readBoundedResponseText(diffRes, maxDiffBytes, {truncateOnLimit: true}),
    ]);
    diffRead = dRead;
    try {
      meta = JSON.parse(metaRead.text);
    } catch {
      fail('github_fetch_failed', 'GitHub API returned malformed JSON metadata.', 502);
    }
    if (!plain(meta)) fail('github_fetch_failed', 'GitHub API returned invalid pull request metadata.', 502);
    assertPublicGithubRepo(meta, {requireExplicitPublic: false, code: 'pr_not_found', message: `Public pull request ${parsed.repo}#${parsed.pr_number} was not found.`});
  }
  return {
    repo: parsed.repo,
    pr_number: parsed.pr_number,
    pr_url: parsed.pr_url,
    state: typeof meta.state === 'string' ? meta.state : 'unknown',
    merged: meta.merged === true || Boolean(meta.merged_at),
    pr_author: typeof meta.user?.login === 'string' ? meta.user.login : '',
    author_is_bot: meta.user?.type === 'Bot',
    author_association: typeof meta.author_association === 'string' ? meta.author_association : 'NONE',
    pr_title: typeof meta.title === 'string' ? meta.title : '',
    pr_body: typeof meta.body === 'string' ? meta.body : '',
    pr_created_at: typeof meta.created_at === 'string' ? meta.created_at : undefined,
    // The base repository's default branch, as GitHub names it in the pull request itself (Wave 74.5 L2-4).
    default_branch: typeof meta.base?.repo?.default_branch === 'string' ? meta.base.repo.default_branch : null,
    diff: diffRead.text,
    diff_bytes: diffRead.bytes,
    truncated_diff: diffRead.truncated,
  };
}

export async function evaluatePublicGithubPrUrl(pilot, input = {}, {
  origin = 'https://valun.tech',
  now,
  fetchImpl = defaultPublicGitHubFetch,
  githubToken,
  client = 'valun==0.9.25',
  cache = null,
  cacheTtlMs = 60_000,
  cacheMaxEntries = 256,
  actionSha,   // overrides the SHA the workflow pins (tests); left out, the release's (valunActionPin)
} = {}) {
  if (!plain(input)) fail('invalid_gate_request', 'URL gate evaluation input must be a JSON object.');
  const parsed = parseGithubPrUrl(input);
  const cacheKey = `${parsed.repo}#${parsed.pr_number}`;
  const nowMs = now ?? Date.now();
  let fetched = null;
  if (cache instanceof Map && cacheTtlMs > 0) {
    const hit = cache.get(cacheKey);
    if (hit && nowMs >= hit.at && (nowMs - hit.at) < cacheTtlMs) {
      // LRU refresh: move hit to tail of Map iteration order
      cache.delete(cacheKey);
      cache.set(cacheKey, hit);
      fetched = hit.value;
    } else if (hit) {
      cache.delete(cacheKey);
    }
  }
  if (!fetched) {
    fetched = await fetchPublicGithubPr(parsed, {fetchImpl, githubToken, client});
    // L2-4: the repository's VOUCHED.td from the default branch the pull request names (base.repo.default_branch),
    // never from its head; cached with the pull request.
    const vouchedTd = fetched.diff && fetched.diff.trim()
      ? await fetchDefaultBranchVouchedTd(parsed.owner, parsed.repo_name, fetched.default_branch, {fetchImpl, githubToken, client})
      : null;
    fetched = {...fetched, vouched_td: vouchedTd?.text ?? null, vouched_td_path: vouchedTd?.path ?? null};
    if (cache instanceof Map && cacheTtlMs > 0) {
      cache.set(cacheKey, {at: nowMs, value: fetched});
      while (cache.size > cacheMaxEntries) {
        const oldestKey = cache.keys().next().value;
        cache.delete(oldestKey);
      }
    }
  }
  if (!fetched.diff || !fetched.diff.trim()) {
    fail('empty_pr_diff', `Pull request ${parsed.repo}#${parsed.pr_number} has an empty diff.`, 422);
  }
  const evaluated = evaluateUnifiedPrGate(pilot, {
    repo: fetched.repo,
    pr_number: fetched.pr_number,
    pr_author: fetched.pr_author,
    author_association: fetched.author_association,
    author_is_bot: fetched.author_is_bot,
    valun_handle: input.valun_handle,
    maintainer_handle: input.maintainer_handle,
    min_bond_units: input.min_bond_units,
    pr_title: fetched.pr_title,
    pr_body: fetched.pr_body,
    pr_created_at: fetched.pr_created_at,
    diff: fetched.diff,
    task_id: input.task_id,
    tests_passed: input.tests_passed,
    // Wave 74.5: the same Layer 2 policy as the repo scan, so a scanned PR and its "Inspect PR" agree.
    ...(fetched.vouched_td ? {vouched_td: fetched.vouched_td} : {}),
    fast_track_contributors: true,
    fast_track_known_bots: true,
  }, {origin, now});

  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(String(client || ''));
  const version = versionMatch ? versionMatch[1] : '0.9.25';
  const maint = typeof input.maintainer_handle === 'string' && HANDLE_RE.test(input.maintainer_handle.trim())
    ? input.maintainer_handle.trim()
    : 'valun-auditor';
  const workflowYaml = [
    'name: Valun Anti-Slop & Endorsement Gate',
    'on:',
    '  pull_request_target:',
    '    types: [opened, edited, synchronize, reopened]',
    '  issue_comment:',
    '    types: [created]',
    'permissions:',
    '  contents: read',
    '  pull-requests: write',
    'jobs:',
    '  valun-gate:',
    "    if: github.event_name != 'issue_comment' || (github.event.issue.pull_request && (contains(github.event.comment.body, '/valun vouch') || contains(github.event.comment.body, '/gitbills vouch')))",
    '    runs-on: ubuntu-24.04',
    '    timeout-minutes: 2',
    '    steps:',
    `      - name: Evaluate PR (${fetched.repo})`,
    `        uses: ${valunActionPin(version, actionSha).uses}`,
    '        with:',
    "          mode: 'unified-gate'",
    `          payee: '${maint}'`,
    "          policy-mode: 'advisory'",
    "          fail-on-slop: 'true'",
    "          post-comment: 'true'",
  ].join('\n');

  const scopeReasons = [...evaluated.scope_reasons];
  if (fetched.truncated_diff && !scopeReasons.includes('truncated_diff_manual_review')) {
    scopeReasons.push('truncated_diff_manual_review');
  }

  return {
    ...evaluated,
    scope_reasons: scopeReasons,
    truncated_diff: fetched.truncated_diff,
    source: {
      pr_url: fetched.pr_url,
      repo: fetched.repo,
      pr_number: fetched.pr_number,
      state: fetched.state,
      merged: fetched.merged,
      author: fetched.pr_author || null,
      author_association: fetched.author_association,
      title: sanitizePrTitle(fetched.pr_title),
      diff_bytes: fetched.diff_bytes,
      truncated_diff: fetched.truncated_diff,
      vouched_td_detected: Boolean(fetched.vouched_td),
      vouched_td_path: fetched.vouched_td ? fetched.vouched_td_path : null,
    },
    workflow_yaml: workflowYaml,
  };
}

export async function scanPublicGithubRepoQueue(pilot, input = {}, {
  origin = 'https://valun.tech',
  now,
  fetchImpl = defaultPublicGitHubFetch,
  githubToken,
  client = 'valun==0.9.25',
  timeoutMs = 8000,
  cache = null,
  cacheTtlMs = 60_000,
  cacheMaxEntries = 128,
  actionSha,   // overrides the SHA the workflow pins (tests); left out, the release's (valunActionPin)
} = {}) {
  if (!plain(input)) fail('invalid_gate_request', 'Repo scan input must be a JSON object.');
  const rawRepo = typeof input.repo === 'string' ? input.repo.trim() : '';
  const cleanedRepo = rawRepo.replace(/^https?:\/\/github\.com\//i, '').replace(/\/+$/, '');
  const parts = cleanedRepo.split('/');
  if (parts.length !== 2 || !OWNER_SEG_RE.test(parts[0]) || !REPO_SEG_RE.test(parts[1])
    || parts[0] === '.' || parts[0] === '..' || parts[1] === '.' || parts[1] === '..') {
    fail('invalid_repo', 'Provide repo as owner/repo (or https://github.com/owner/repo).');
  }
  const [owner, repoName] = parts;
  const repo = `${owner}/${repoName}`.toLowerCase();
  const rawLimit = input.limit === undefined ? 8 : Number(input.limit);
  if (!Number.isSafeInteger(rawLimit) || rawLimit < 1 || rawLimit > 10) {
    fail('invalid_query', 'limit must be an integer between 1 and 10.');
  }
  const state = typeof input.state === 'string' ? input.state.trim().toLowerCase() : 'open';
  if (!['open', 'closed', 'all'].includes(state)) {
    fail('invalid_query', 'state must be one of: open, closed, all.');
  }

  const cleanOrigin = cleanGateOrigin(origin);
  const maint = typeof input.maintainer_handle === 'string' && HANDLE_RE.test(input.maintainer_handle.trim())
    ? input.maintainer_handle.trim()
    : 'valun-auditor';
  const nowMs = now ?? Date.now();
  const scanCacheKey = `${repo}|${state}|${rawLimit}|${cleanOrigin}|${maint}`;
  if (cache instanceof Map && cacheTtlMs > 0) {
    const hit = cache.get(scanCacheKey);
    if (hit && nowMs >= hit.at && (nowMs - hit.at) < cacheTtlMs) {
      cache.delete(scanCacheKey);
      cache.set(scanCacheKey, hit);
      return structuredClone(hit.value);
    } else if (hit) {
      cache.delete(scanCacheKey);
    }
  }
  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(String(client || ''));
  const version = versionMatch ? versionMatch[1] : '0.9.25';
  const hasToken = typeof githubToken === 'string' && githubToken.trim().length > 0;
  const baseHeaders = {
    'User-Agent': `valun-gate/${version}`,
    'X-GitHub-Api-Version': '2022-11-28',
    ...(hasToken ? {Authorization: `Bearer ${githubToken.trim()}`} : {}),
  };

  const t0 = Date.now();
  const listUrl = `${GITHUB_API_ORIGIN}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/pulls?state=${state}&per_page=${rawLimit}&sort=updated&direction=desc`;
  let listRes;
  try {
    listRes = await fetchImpl(listUrl, {
      headers: {...baseHeaders, Accept: 'application/vnd.github+json'},
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    if (err instanceof PilotError) throw err;
    fail('github_fetch_failed', 'Could not reach GitHub API to list public pull requests.', 502);
  }
  if (listRes.status === 404) fail('repo_not_found', `Public repository ${repo} was not found.`, 404);
  if (listRes.status === 403 || listRes.status === 429) fail('github_rate_limited', 'GitHub API rate limit reached; retry shortly or run valun gate scan locally.', 429);
  if (!listRes.ok) fail('github_fetch_failed', `GitHub API returned HTTP ${listRes.status}.`, 502);

  const listRead = await readBoundedResponseText(listRes, 262_144, {truncateOnLimit: false});
  let rawPrs;
  try { rawPrs = JSON.parse(listRead.text); } catch { fail('github_fetch_failed', 'GitHub API returned malformed PR list JSON.', 502); }
  if (!Array.isArray(rawPrs)) fail('github_fetch_failed', 'GitHub API returned unexpected PR list shape.', 502);

  const slice = rawPrs.slice(0, rawLimit).filter(p => plain(p) && Number.isSafeInteger(p.number) && p.number >= 1);
  // W73-01: Refuse private repos fail-closed before reading any PR diffs when a token is configured. W82-RT: or when the
  // public fetch may send the server's own credential (publicFetchMayAuthenticate). An empty list names no repository,
  // so then the repository itself must say it is public (one more read, only then), as /triage asks: else a private
  // repository with no pull request in the list would be told from a missing one.
  const explicitPublic = hasToken || publicFetchMayAuthenticate(fetchImpl);
  const notFound = `Public repository ${repo} was not found.`;
  for (const pr of slice) {
    assertPublicGithubRepo(pr, {requireExplicitPublic: explicitPublic, code: 'repo_not_found', message: notFound});
  }
  if (explicitPublic && !slice.length) {
    let meta;
    try {
      const metaRes = await fetchImpl(`${GITHUB_API_ORIGIN}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}`, {
        headers: {...baseHeaders, Accept: 'application/vnd.github+json'},
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (metaRes?.status === 200) meta = JSON.parse((await readBoundedResponseText(metaRes, 262_144, {truncateOnLimit: false})).text);
      else await discardBody(metaRes);
    } catch {
      meta = undefined;
    }
    if (!plain(meta) || meta.private !== false || (meta.visibility !== undefined && meta.visibility !== 'public')) fail('repo_not_found', notFound, 404);
  }
  // Wave 74.5 (L2-4): the repository's VOUCHED.td, read once per scan from the default branch GitHub names in the list
  // itself (base.repo.default_branch: no extra request for it), never from a pull request's head. No list, or one that
  // cannot be read, leaves the scan as it was.
  const vouchedTd = slice.length
    ? await fetchDefaultBranchVouchedTd(owner, repoName, slice[0].base?.repo?.default_branch, {fetchImpl, githubToken, timeoutMs, client})
    : null;
  const vouchedTdText = vouchedTd?.text ?? null;
  const scored = [];
  const skippedTooLarge = [];
  let failedPrs = 0;
  const batchSize = 4;
  for (let i = 0; i < slice.length; i += batchSize) {
    const chunk = slice.slice(i, i + batchSize);
    const batchResults = await Promise.all(chunk.map(async pr => {
      const diffUrl = `${GITHUB_API_ORIGIN}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/pulls/${pr.number}`;
      let diffRes;
      try {
        diffRes = await fetchImpl(diffUrl, {
          headers: {...baseHeaders, Accept: 'application/vnd.github.diff'},
          redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch {
        return {pr_number: pr.number, error: 'github_fetch_failed'};
      }
      if (diffRes.status === 403 || diffRes.status === 429) return {pr_number: pr.number, error: 'github_rate_limited'};
      if (diffRes.status === 406) {
        // M3: GitHub answers 406 for a diff past its limits (300 files or 20,000 lines). Report the PR, never drop it.
        await discardBody(diffRes);
        return {
          pr_number: pr.number,
          skipped: {
            pr_number: pr.number,
            title: sanitizePrTitle(typeof pr.title === 'string' ? pr.title : ''),
            author: (typeof pr.user?.login === 'string' ? pr.user.login.replace(/[^a-z0-9_-]/gi, '').slice(0, 39) : '') || null,
            reason: 'github_diff_too_large',
          },
        };
      }
      if (!diffRes.ok) return {pr_number: pr.number, error: `http_${diffRes.status}`};
      try {
        const diffRead = await readBoundedResponseText(diffRes, MAX_DIFF_BYTES, {truncateOnLimit: true});
        const prAuthor = typeof pr.user?.login === 'string' ? pr.user.login : '';
        const authorAssoc = typeof pr.author_association === 'string' ? pr.author_association : 'NONE';
        const authorIsBot = pr.user?.type === 'Bot';
        const prTitle = typeof pr.title === 'string' ? pr.title : '';
        const safeTitle = sanitizePrTitle(prTitle);
        const prBody = typeof pr.body === 'string' ? pr.body : '';
        if (!diffRead.text || !diffRead.text.trim()) {
          return {
            pr_number: pr.number,
            pr_url: `https://github.com/${owner}/${repoName}/pull/${pr.number}`,
            title: safeTitle,
            author: prAuthor || null,
            author_association: authorAssoc,
            state: typeof pr.state === 'string' ? pr.state : 'unknown',
            merged: Boolean(pr.merged_at),
            decision: 'reject_slop',
            pass: false,
            slop_detected: true,
            slop_score: 80,
            slop_reasons: ['empty_or_unparseable_diff'],
            scope_reasons: [],
            files_changed: 0,
            lines_added: 0,
            lines_removed: 0,
            diff_bytes: 0,
            truncated_diff: false,
            diff_sha256: null,
            gate_sha256: null,
            permalink_url: `${cleanOrigin}/gate?pr=${encodeURIComponent(`${repo}#${pr.number}`)}`,
            badge_svg_url: `${cleanOrigin}/badge/gate.svg?decision=reject_slop&score=80&repo=${encodeURIComponent(repo)}&pr=${pr.number}`,
          };
        }
        const ev = evaluateUnifiedPrGate(pilot, {
          repo,
          pr_number: pr.number,
          pr_author: prAuthor,
          author_association: authorAssoc,
          author_is_bot: authorIsBot,
          pr_title: prTitle,
          pr_body: prBody,
          pr_created_at: typeof pr.created_at === 'string' ? pr.created_at : undefined,
          diff: diffRead.text,
          // Wave 74.5: the repository's VOUCHED.td (L2-4), returning contributors (L2-2) and known bots (L2-3).
          ...(vouchedTdText ? {vouched_td: vouchedTdText} : {}),
          fast_track_contributors: true,
          fast_track_known_bots: true,
        }, {origin: cleanOrigin, now});
        const scopeReasons = [...ev.scope_reasons];
        if (diffRead.truncated && !scopeReasons.includes('truncated_diff_manual_review')) {
          scopeReasons.push('truncated_diff_manual_review');
        }
        return {
          pr_number: pr.number,
          pr_url: `https://github.com/${owner}/${repoName}/pull/${pr.number}`,
          title: safeTitle,
          author: ev.pr_author,
          author_association: authorAssoc,
          state: typeof pr.state === 'string' ? pr.state : 'unknown',
          merged: Boolean(pr.merged_at),
          decision: ev.decision,
          pass: ev.pass,
          slop_detected: ev.slop_detected,
          slop_score: ev.slop_score,
          slop_reasons: ev.slop_reasons,
          scope_reasons: scopeReasons,
          files_changed: ev.changed_paths.length,
          lines_added: ev.lines_added,
          lines_removed: ev.lines_removed,
          diff_bytes: diffRead.bytes,
          truncated_diff: diffRead.truncated,
          diff_sha256: ev.diff_sha256,
          gate_sha256: ev.gate_sha256,
          permalink_url: `${cleanOrigin}/gate?pr=${encodeURIComponent(`${repo}#${pr.number}`)}`,
          // W74-RT-06: no gate badge for a denounced author (/badge/gate.svg draws none).
          badge_svg_url: ev.decision === 'reject_denounced_author'
            ? null
            : `${cleanOrigin}/badge/gate.svg?decision=${encodeURIComponent(ev.decision)}&score=${ev.slop_score}&repo=${encodeURIComponent(repo)}&pr=${pr.number}`,
        };
      } catch {
        return {pr_number: pr.number, error: 'diff_read_failed'};
      }
    }));
    for (const item of batchResults) {
      if (item.error === 'github_rate_limited') {
        fail('github_rate_limited', 'GitHub API rate limit reached while fetching PR diffs; retry shortly or run valun gate scan locally.', 429);
      }
      if (item.error) failedPrs++;
      else if (item.skipped) skippedTooLarge.push(item.skipped);
      else scored.push(item);
    }
  }
  if (slice.length > 0 && scored.length === 0 && skippedTooLarge.length === 0) {
    fail('github_fetch_failed', 'Failed to fetch pull request diffs from GitHub API.', 502);
  }

  const maintainerPrs = scored.filter(p => MAINTAINER_ASSOC.has(String(p.author_association || '').toUpperCase())).length;
  const externalPrs = scored.length - maintainerPrs;
  const slopFlagged = scored.filter(p => p.slop_detected).length;
  const cleanDiffs = scored.length - slopFlagged;
  const avgSlopScore = scored.length ? Math.round(scored.reduce((a, p) => a + (p.slop_score || 0), 0) / scored.length) : 0;
  const workflowYaml = [
    'name: Valun Anti-Slop & Endorsement Gate',
    'on:',
    '  pull_request_target:',
    '    types: [opened, edited, synchronize, reopened]',
    '  issue_comment:',
    '    types: [created]',
    'permissions:',
    '  contents: read',
    '  pull-requests: write',
    'jobs:',
    '  valun-gate:',
    "    if: github.event_name != 'issue_comment' || (github.event.issue.pull_request && (contains(github.event.comment.body, '/valun vouch') || contains(github.event.comment.body, '/gitbills vouch')))",
    '    runs-on: ubuntu-24.04',
    '    timeout-minutes: 2',
    '    steps:',
    `      - name: Evaluate PR (${repo})`,
    `        uses: ${valunActionPin(version, actionSha).uses}`,
    '        with:',
    "          mode: 'unified-gate'",
    `          payee: '${maint}'`,
    "          policy-mode: 'advisory'",
    "          fail-on-slop: 'true'",
    "          post-comment: 'true'",
  ].join('\n');

  const result = {
    protocol: GATE_REPO_SCAN_PROTOCOL,
    repo,
    state,
    limit: rawLimit,
    scanned_at: new Date(nowMs).toISOString(),
    summary: {
      total_scanned: scored.length,
      failed_prs: failedPrs,
      external_prs: externalPrs,
      maintainer_prs: maintainerPrs,
      slop_flagged: slopFlagged,
      clean_diffs: cleanDiffs,
      avg_slop_score: avgSlopScore,
      skipped_too_large: skippedTooLarge.length,
      vouched_td_detected: Boolean(vouchedTdText),
      vouched_td_path: vouchedTdText ? vouchedTd.path : null,
      vouched_td_sha256: vouchedTdText ? vouchedTd.list_sha256 : null,
      elapsed_ms: Math.max(1, Date.now() - t0),
    },
    prs: scored,
    skipped_too_large: skippedTooLarge,
    shareable_url: `${cleanOrigin}/gate?scan=${encodeURIComponent(repo)}`,
    workflow_yaml: workflowYaml,
    tracker_mutated: false,
  };
  if (cache instanceof Map && cacheTtlMs > 0) {
    cache.set(scanCacheKey, {at: nowMs, value: result});
    while (cache.size > cacheMaxEntries) {
      const oldestKey = cache.keys().next().value;
      cache.delete(oldestKey);
    }
  }
  return result;
}
