// Unified Fork-Safe GitHub PR Endorsement, Anti-Slop Passport, & Review-Bond Gate (valun-gate/1).
// Evaluates a PR diff + metadata + live Valun endorsements/passports/bonds without checking out
// or executing untrusted PR code. Returns a deterministic decision, ASCII-canonical gate_sha256,
// live SVG Bill-of-Exchange card (when endorsed), and sanitized sticky PR comment.
import {PilotError, canonical, sha256, NETWORK} from './core.mjs';
import {auditPrDiff, assertPublicGithubRepo} from './gitbills-audit.mjs';
import {buildContributorPassport, listPrBonds} from './bonds.mjs';
import {buildEndorsementStats, getUnderwriterCircuitStatus} from './endorse.mjs';
import {CURATED_VALUN_MICROTASKS, detectMicrotaskId, gradeMicrotaskSubmission} from './microtasks.mjs';
import {SLOP_GATE_PROTOCOL, evaluatePrSlopGate, safeMarkdownInline, cleanGateOrigin} from './slop-gate.mjs';

export const GATE_EVAL_PROTOCOL = 'valun-gate/1';
export const GATE_REPO_SCAN_PROTOCOL = 'valun-gate-repo-scan/1';
const MAX_DIFF_BYTES = 262_144;
const REPO_RE = /^[a-z0-9_.-]{1,39}\/[a-z0-9_.-]{1,100}$/i;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const MAINTAINER_ASSOC = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const CLAIM_FIX_RE = /\b(?:fixes|closes|resolves|bounty)\s*#?\d+\b/i;
const DOC_ONLY_RE = /\.(?:md|markdown|txt|rst)$/i;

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
    repo,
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
  const gateBadgeUrl = `${cleanOrigin}/badge/gate.svg?decision=${encodeURIComponent(decision)}&score=${slopGate.score}&repo=${encodeURIComponent(repo)}${prNumber ? `&pr=${prNumber}` : ''}`;

  const lines = [
    '<!-- valun-gate -->',
    `## Valun PR Gate: ${headline}`,
    '',
    `[![Valun PR Gate](${gateBadgeUrl})](${scorecardUrl})`,
    '',
  ];
  if (svgBadgeMarkdown) {
    lines.push(svgBadgeMarkdown, '');
  }
  lines.push(
    `- **Decision:** \`${decision}\` · **Bond action:** \`${bondAction}\``,
    `- **Diff audit:** ${paths.length ? paths.map(p => safeMarkdownInline(p)).join(', ') : 'none'} (+${grade.lines_added}/-${grade.lines_removed}, ${grade.added_test_assertions} test assertion(s), sha256 \`${grade.diff_sha256.slice(0, 16)}…\`)`,
  );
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
  }
  lines.push('', `<sub>Fork-safe deterministic check (zero untrusted code execution) · [Live Scorecard](${scorecardUrl}) · [Endorse & Circulate](${cleanOrigin}/circulate) · [Install on your repo in 30s](${cleanOrigin}/gate)</sub>`);
  const prComment = lines.join('\n');

  // RT63-04: Canonical `core` matches `valun-open/js/src/gate.js` and `valun-open/python/src/valun/gate.py`
  // key-for-key so `gate_sha256` is 3-way byte-identical across server, JS SDK, and Python SDK.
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
  };
  return {
    ...core,
    network: pilot?.network ?? NETWORK,
    passport: passport ? {handle: passport.handle, clean_prs: passport.clean_prs, forfeited_bonds: passport.forfeited_bonds, badge_svg_url: passport.badge_svg_url} : null,
    bond,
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

export async function fetchPublicGithubPr(parsed, {
  fetchImpl = globalThis.fetch,
  githubToken,
  maxDiffBytes = MAX_DIFF_BYTES,
  maxMetaBytes = MAX_PR_META_BYTES,
  timeoutMs = 8000,
  client = 'valun==0.9.16',
} = {}) {
  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(String(client || ''));
  const version = versionMatch ? versionMatch[1] : '0.9.16';
  const apiUrl = `${GITHUB_API_ORIGIN}/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo_name)}/pulls/${parsed.pr_number}`;
  const hasToken = typeof githubToken === 'string' && githubToken.trim().length > 0;
  const baseHeaders = {
    'User-Agent': `valun-gate/${version}`,
    'X-GitHub-Api-Version': '2022-11-28',
    ...(hasToken ? {Authorization: `Bearer ${githubToken.trim()}`} : {}),
  };

  let metaRes;
  let diffRes;
  let meta;
  try {
    if (hasToken) {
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
    diff: diffRead.text,
    diff_bytes: diffRead.bytes,
    truncated_diff: diffRead.truncated,
  };
}

export async function evaluatePublicGithubPrUrl(pilot, input = {}, {
  origin = 'https://valun.tech',
  now,
  fetchImpl = globalThis.fetch,
  githubToken,
  client = 'valun==0.9.16',
  cache = null,
  cacheTtlMs = 60_000,
  cacheMaxEntries = 256,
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
  }, {origin, now});

  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(String(client || ''));
  const version = versionMatch ? versionMatch[1] : '0.9.16';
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
    "    if: github.event_name != 'issue_comment' || (github.event.issue.pull_request && contains(github.event.comment.body, '/valun vouch'))",
    '    runs-on: ubuntu-24.04',
    '    timeout-minutes: 2',
    '    steps:',
    `      - name: Evaluate PR (${fetched.repo})`,
    `        uses: fitzss/valun-open@v${version}`,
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
    },
    workflow_yaml: workflowYaml,
  };
}

export async function scanPublicGithubRepoQueue(pilot, input = {}, {
  origin = 'https://valun.tech',
  now,
  fetchImpl = globalThis.fetch,
  githubToken,
  client = 'valun==0.9.16',
  timeoutMs = 8000,
  cache = null,
  cacheTtlMs = 60_000,
  cacheMaxEntries = 128,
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
  const version = versionMatch ? versionMatch[1] : '0.9.16';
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
  // W73-01: Refuse private repos fail-closed before reading any PR diffs when a token is configured.
  for (const pr of slice) {
    assertPublicGithubRepo(pr, {requireExplicitPublic: hasToken, code: 'repo_not_found', message: `Public repository ${repo} was not found.`});
  }
  const scored = [];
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
          badge_svg_url: `${cleanOrigin}/badge/gate.svg?decision=${encodeURIComponent(ev.decision)}&score=${ev.slop_score}&repo=${encodeURIComponent(repo)}&pr=${pr.number}`,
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
      else scored.push(item);
    }
  }
  if (slice.length > 0 && scored.length === 0) {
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
    "    if: github.event_name != 'issue_comment' || (github.event.issue.pull_request && contains(github.event.comment.body, '/valun vouch'))",
    '    runs-on: ubuntu-24.04',
    '    timeout-minutes: 2',
    '    steps:',
    `      - name: Evaluate PR (${repo})`,
    `        uses: fitzss/valun-open@v${version}`,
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
      elapsed_ms: Math.max(1, Date.now() - t0),
    },
    prs: scored,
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
