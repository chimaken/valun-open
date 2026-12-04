// Unified Fork-Safe GitHub PR Endorsement, Anti-Slop Passport, & Review-Bond Gate (valun-gate/1).
// Evaluates a PR diff + metadata + live Valun endorsements/passports/bonds without checking out
// or executing untrusted PR code. Returns a deterministic decision, ASCII-canonical gate_sha256,
// live SVG Bill-of-Exchange card (when endorsed), and sanitized sticky PR comment.
import {PilotError, canonical, sha256, NETWORK} from './core.mjs';
import {auditPrDiff} from './gitbills-audit.mjs';
import {buildContributorPassport, listPrBonds} from './bonds.mjs';
import {buildEndorsementStats} from './endorse.mjs';
import {CURATED_VALUN_MICROTASKS, detectMicrotaskId, gradeMicrotaskSubmission} from './microtasks.mjs';
import {SLOP_GATE_PROTOCOL, evaluatePrSlopGate} from './slop-gate.mjs';

export const GATE_EVAL_PROTOCOL = 'valun-gate/1';
const MAX_DIFF_BYTES = 65_536;
const REPO_RE = /^[a-z0-9_.-]{1,39}\/[a-z0-9_.-]{1,100}$/i;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const MAINTAINER_ASSOC = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const CLAIM_FIX_RE = /\b(?:fixes|closes|resolves|bounty)\s*#?\d+\b/i;
const DOC_ONLY_RE = /\.(?:md|markdown|txt|rst)$/i;

const fail = (code, message, status = 400) => { throw new PilotError(code, message, status); };
const plain = v => v !== null && typeof v === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(v));
const canonicalAscii = v => canonical(v).replace(/[\x7f-\uffff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const mdSafe = v => String(v ?? '').replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').replaceAll('`', '\\`').replaceAll('**', '\\*\\*');

function cleanOriginOf(origin = 'https://valun.tech') {
  try {
    const u = new URL(origin);
    if (u.protocol === 'https:' || (u.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname))) {
      return u.origin;
    }
  } catch { /* fall back */ }
  return 'https://valun.tech';
}

function findMatchingEndorsement(pilot, {repo, prNumber, valunHandle, nowMs, origin}) {
  const stats = buildEndorsementStats(pilot, {origin});
  const allChains = [
    ...(stats.independent.chains || []),
    ...(stats.operator_and_team.chains || []),
    ...(stats.unknown.chains || []),
  ];
  const rawMap = pilot?.s?.endorse_chains ?? {};
  const targetExact = prNumber ? `${repo}#${prNumber}`.toLowerCase() : null;
  const targetRepo = repo.toLowerCase();

  for (const chain of allChains) {
    const raw = Object.hasOwn(rawMap, chain.chain_id) ? rawMap[chain.chain_id] : null;
    const rawHops = Array.isArray(raw?.hops) ? raw.hops : [];
    const lastRaw = rawHops[rawHops.length - 1];
    if (!lastRaw) continue;
    const expMs = Date.parse(lastRaw.expires_at);
    if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
    if (!['vouch_pr', 'relay_bounty'].includes(lastRaw.purpose)) continue;
    if (valunHandle && lastRaw.endorser_handle === valunHandle) continue; // No self-vouching.
    const hopTarget = String(lastRaw.target_ref || '').toLowerCase();
    const matchesExactPr = Boolean(targetExact && hopTarget === targetExact);
    const matchesRepoAndHolder = Boolean(
      lastRaw.purpose === 'vouch_pr'
      && hopTarget === targetRepo
      && valunHandle
      && lastRaw.endorsee_handle === valunHandle,
    );
    if (matchesExactPr || matchesRepoAndHolder) {
      return {
        chain_id: chain.chain_id,
        purpose: lastRaw.purpose,
        endorser_handle: lastRaw.endorser_handle,
        endorsee_handle: lastRaw.endorsee_handle,
        hop_count: chain.hop_count,
        velocity_multiplier: chain.velocity_multiplier,
        current_display: chain.current_display,
        target_ref: chain.latest_target,
        evidence_group: chain.evidence_group,
        badge_url: chain.badge_url,
        page_url: chain.page_url,
        markdown_badge: chain.markdown_badge,
      };
    }
  }
  return null;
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
  const cleanOrigin = cleanOriginOf(origin);
  const nowMs = now ?? (typeof pilot?.now === 'function' ? pilot.now() : Date.now());

  const detectedTaskId = (typeof input.task_id === 'string' && input.task_id.trim())
    ? input.task_id.trim().toLowerCase()
    : detectMicrotaskId(combinedText, CURATED_VALUN_MICROTASKS);
  const resolvedTask = detectedTaskId
    ? CURATED_VALUN_MICROTASKS.find(t => t.task_id === detectedTaskId) || null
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
    title: prTitle,
    body: prBody,
    diff: input.diff,
    issue: input.issue && plain(input.issue) ? input.issue : null,
    zero_dependency_repo: input.zero_dependency_repo,
    repo_roots: Array.isArray(input.repo_roots) ? input.repo_roots : undefined,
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
  const endorsement = pilot
    ? findMatchingEndorsement(pilot, {repo, prNumber, valunHandle, nowMs, origin: cleanOrigin})
    : null;
  const bond = pilot
    ? findMatchingBond(pilot, {repo, prNumber, diffSha: grade.diff_sha256, valunHandle, maintainerHandle, minBondUnits, nowMs})
    : null;

  let decision;
  let pass;
  let bondAction;
  let headline;
  let svgBadgeMarkdown = null;

  if (slopDetected) {
    decision = 'reject_slop';
    pass = false;
    bondAction = 'forfeit_recommended';
    headline = 'Rejected (`slop_detected`)';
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
    headline = `Passed via Cryptographic Endorsement (\`@${mdSafe(endorsement.endorser_handle)}\` -> \`@${mdSafe(endorsement.endorsee_handle)}\`, ${endorsement.hop_count} hop${endorsement.hop_count === 1 ? '' : 's'})`;
    svgBadgeMarkdown = endorsement.markdown_badge;
  } else if (passport) {
    decision = 'pass_clean_pr_passport';
    pass = true;
    bondAction = 'zero_bond_passport';
    headline = `Passed at 0 Bond (Clean-PR Passport: \`@${mdSafe(passport.handle)}\`, ${passport.clean_prs} clean PR${passport.clean_prs === 1 ? '' : 's'})`;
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
  } else {
    decision = 'needs_endorsement_or_bond';
    pass = false;
    bondAction = 'bond_or_vouch_required';
    headline = 'Endorsement or Refundable Bond Required (Clean Diff)';
  }

  const targetRef = prNumber ? `${repo}#${prNumber}` : repo;
  const endorseeHint = valunHandle || (prAuthor && HANDLE_RE.test(prAuthor.toLowerCase()) ? prAuthor.toLowerCase() : 'contributor-handle');
  const vouchCmd = `npx --yes @fitzdoud/valun endorse --to ${endorseeHint} --purpose vouch_pr --target ${targetRef} --post ${cleanOrigin}`;

  const lines = [
    '<!-- valun-gate -->',
    `## Valun PR Gate: ${headline}`,
    '',
  ];
  if (svgBadgeMarkdown) {
    lines.push(svgBadgeMarkdown, '');
  }
  lines.push(
    `- **Decision:** \`${decision}\` · **Bond action:** \`${bondAction}\``,
    `- **Diff audit:** ${paths.length ? paths.map(p => `\`${mdSafe(p)}\``).join(', ') : 'none'} (+${rawAudit.lines_added}/-${rawAudit.lines_removed}, ${grade.added_test_assertions} test assertion(s), sha256 \`${grade.diff_sha256.slice(0, 16)}…\`)`,
  );
  if (resolvedTask) {
    lines.push(`- **Micro-task:** \`${resolvedTask.task_id}\` (${resolvedTask.reward_credits_display} ready on merge + CI green)`);
  }
  if (slopReasons.length) {
    lines.push(`- **Slop flags:** ${slopReasons.map(r => `\`${mdSafe(r)}\``).join(', ')}`);
  }
  if (scopeReasons.length) {
    lines.push(`- **Scope flags:** ${scopeReasons.map(r => `\`${mdSafe(r)}\``).join(', ')}`);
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
  }
  lines.push('', `<sub>Fork-safe deterministic check (zero untrusted code execution) · [Endorse & Circulate](${cleanOrigin}/circulate) · [Install on your repo in 30s](${cleanOrigin}/gate)</sub>`);
  const prComment = lines.join('\n');

  const core = {
    protocol: GATE_EVAL_PROTOCOL,
    network: pilot?.network ?? NETWORK,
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
    lines_added: rawAudit.lines_added,
    lines_removed: rawAudit.lines_removed,
    added_test_assertions: grade.added_test_assertions,
    slop_reasons: slopReasons,
    scope_reasons: scopeReasons,
    endorsement,
    passport: passport ? {handle: passport.handle, clean_prs: passport.clean_prs, forfeited_bonds: passport.forfeited_bonds, badge_svg_url: passport.badge_svg_url} : null,
    bond,
    vouch_command: vouchCmd,
    svg_badge_markdown: svgBadgeMarkdown,
    tracker_mutated: false,
  };
  return {
    ...core,
    gate_sha256: sha256(canonicalAscii(core)),
    pr_comment: prComment,
  };
}
