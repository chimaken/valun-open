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
  return {
    text: truncated ? trimUtf8Buffer(joined, maxBytes) : joined.toString('utf8'),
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
  return buf.subarray(0, end).toString('utf8');
}

export async function fetchPublicGithubPr(parsed, {
  fetchImpl = globalThis.fetch,
  githubToken,
  maxDiffBytes = MAX_DIFF_BYTES,
  maxMetaBytes = MAX_PR_META_BYTES,
  timeoutMs = 8000,
  client = 'valun==0.9.7',
} = {}) {
  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(String(client || ''));
  const version = versionMatch ? versionMatch[1] : '0.9.7';
  const apiUrl = `${GITHUB_API_ORIGIN}/repos/${encodeURIComponent(parsed.owner)}/${encodeURIComponent(parsed.repo_name)}/pulls/${parsed.pr_number}`;
  const baseHeaders = {
    'User-Agent': `valun-gate/${version}`,
    'X-GitHub-Api-Version': '2022-11-28',
    ...(typeof githubToken === 'string' && githubToken.trim() ? {Authorization: `Bearer ${githubToken.trim()}`} : {}),
  };

  let metaRes;
  let diffRes;
  try {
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
  } catch (err) {
    if (err instanceof PilotError) throw err;
    fail('github_fetch_failed', 'Could not reach GitHub API to read this public pull request.', 502);
  }

  for (const r of [metaRes, diffRes]) {
    if (r.status === 404) fail('pr_not_found', `Public pull request ${parsed.repo}#${parsed.pr_number} was not found.`, 404);
    if (r.status === 403 || r.status === 429) fail('github_rate_limited', 'GitHub API rate limit reached; retry shortly or evaluate offline via CLI.', 429);
    if (!r.ok) fail('github_fetch_failed', `GitHub API returned HTTP ${r.status}.`, 502);
  }

  const [metaRead, diffRead] = await Promise.all([
    readBoundedResponseText(metaRes, maxMetaBytes, {truncateOnLimit: false}),
    readBoundedResponseText(diffRes, maxDiffBytes, {truncateOnLimit: true}),
  ]);
  let meta;
  try {
    meta = JSON.parse(metaRead.text);
  } catch {
    fail('github_fetch_failed', 'GitHub API returned malformed JSON metadata.', 502);
  }
  if (!plain(meta)) fail('github_fetch_failed', 'GitHub API returned invalid pull request metadata.', 502);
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
  client = 'valun==0.9.7',
} = {}) {
  if (!plain(input)) fail('invalid_gate_request', 'URL gate evaluation input must be a JSON object.');
  const parsed = parseGithubPrUrl(input);
  const fetched = await fetchPublicGithubPr(parsed, {fetchImpl, githubToken, client});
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
    diff: fetched.diff,
    task_id: input.task_id,
    tests_passed: input.tests_passed,
  }, {origin, now});

  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(String(client || ''));
  const version = versionMatch ? versionMatch[1] : '0.9.7';
  const maint = typeof input.maintainer_handle === 'string' && HANDLE_RE.test(input.maintainer_handle.trim())
    ? input.maintainer_handle.trim()
    : 'valun-auditor';
  const workflowYaml = [
    'name: Valun Anti-Slop & Endorsement Gate',
    'on:',
    '  pull_request_target:',
    '    types: [opened, edited, synchronize, reopened]',
    'permissions:',
    '  contents: read',
    '  pull-requests: write',
    'jobs:',
    '  valun-gate:',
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
      title: fetched.pr_title.slice(0, 200),
      diff_bytes: fetched.diff_bytes,
      truncated_diff: fetched.truncated_diff,
    },
    workflow_yaml: workflowYaml,
  };
}
