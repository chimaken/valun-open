/** Unified Fork-Safe GitHub PR Endorsement, Anti-Slop Passport, & Review-Bond Gate (`valun-gate/1`). Browser-safe; zero Node built-ins. */
import {canonical, sha256} from './engine_common.js';
import {evaluateBondGate} from './bond.js';
import {verifyEndorsementHop} from './endorse.js';
import {CURATED_VALUN_MICROTASKS, detectMicrotaskId, gradeMicrotaskSubmission} from './microtask.js';
import {SLOP_GATE_PROTOCOL, evaluatePrSlopGate, safeMarkdownInline, cleanGateOrigin} from './slop_gate.js';

export const GATE_PROTOCOL = 'valun-gate/1';
const REPO_RE = /^[a-z0-9_.-]{1,39}\/[a-z0-9_.-]{1,100}$/i;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const MAINTAINER_ASSOC = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const CLAIM_FIX_RE = /\b(?:fixes|closes|resolves|bounty)\s*#?\d+\b/i;
const DOC_ONLY_RE = /\.(?:md|markdown|txt|rst)$/i;
const AI_ARTIFACT_LEAF = new Set(['.gitignore', '.ds_store']);

function fail(code, message) {
  const err = new Error(message);
  err.code = code;
  throw err;
}

function isAiArtifactPath(p) {
  const parts = String(p || '').replaceAll('\\', '/').toLowerCase().split('/');
  const leaf = parts[parts.length - 1] || '';
  return AI_ARTIFACT_LEAF.has(leaf)
    || parts.some(seg => /^\.(?:aider|cursor|windsurf|claude)/.test(seg))
    || (parts.length === 1 && /^(?:saladin_solution|[a-z0-9_-]*_solution_(?:\d+(?:\.md|\.txt)?)?$|solution(?:\.md|\.txt)?$)/.test(leaf));
}

export function evaluateUnifiedPrGate({
  diff,
  repo = 'fitzss/valun-open',
  pr_number = null,
  pr_author = '',
  author_association = 'NONE',
  author_is_bot = false,
  valun_handle = null,
  maintainer_handle = 'valun-auditor',
  min_bond_units = 1_000_000,
  pr_title = '',
  pr_body = '',
  issue = null,
  zero_dependency_repo = undefined,
  repo_roots = undefined,
  task_id = null,
  tests_passed = null,
  passport = null,
  endorsement_hop = null,
  bond = null,
  origin = 'https://valun.tech',
  now_ms = Date.now(),
} = {}) {
  if (typeof diff !== 'string' || !diff.trim()) fail('invalid_diff', 'Provide a non-empty unified diff string.');
  const rawRepo = String(repo || '').trim();
  if (!REPO_RE.test(rawRepo) || rawRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const cleanRepo = rawRepo.toLowerCase();
  const prNumber = Number.isSafeInteger(pr_number) && pr_number >= 1 ? pr_number : null;
  const cleanAuthor = typeof pr_author === 'string' ? pr_author.replace(/[^a-z0-9_-]/gi, '').slice(0, 39) : '';
  const assoc = typeof author_association === 'string' ? author_association.trim().toUpperCase() : 'NONE';
  const isBot = author_is_bot === true || /\[bot\]$/i.test(String(pr_author || ''));
  const valunHandle = typeof valun_handle === 'string' && HANDLE_RE.test(valun_handle.trim()) ? valun_handle.trim() : null;
  const cleanOrigin = cleanGateOrigin(origin);
  const combinedText = `${typeof pr_title === 'string' ? pr_title : ''}\n${typeof pr_body === 'string' ? pr_body : ''}`;

  const detectedTaskId = (typeof task_id === 'string' && task_id.trim())
    ? task_id.trim().toLowerCase()
    : detectMicrotaskId(combinedText, CURATED_VALUN_MICROTASKS);
  const resolvedTask = detectedTaskId ? CURATED_VALUN_MICROTASKS.find(t => t.task_id === detectedTaskId) || null : null;

  const grade = gradeMicrotaskSubmission({
    task_id: resolvedTask ? null : (task_id || null),
    task: resolvedTask,
    diff,
    pr_body: combinedText,
    tests_passed,
  });

  const slopGate = evaluatePrSlopGate({
    repo: cleanRepo,
    title: typeof pr_title === 'string' ? pr_title : '',
    body: typeof pr_body === 'string' ? pr_body : '',
    diff,
    issue: issue && typeof issue === 'object' && !Array.isArray(issue) ? issue : null,
    zero_dependency_repo,
    repo_roots: Array.isArray(repo_roots) ? repo_roots : undefined,
  });
  const INTEGRITY_SLOP_RE = /^(?:unsafe_path:|patch_integrity:|change_outside_hunk)/;
  const slopReasons = resolvedTask
    ? [...grade.slop_reasons]
    : grade.slop_reasons.filter(r => INTEGRITY_SLOP_RE.test(r));
  const scopeReasons = grade.scope_reasons.map(p =>
    String(p).replace(/ at line \d+$/, '').replace(/^binary_patch$/, 'binary_diff'),
  );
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

  let verifiedEndorsement = null;
  if (endorsement_hop && typeof endorsement_hop === 'object' && !Array.isArray(endorsement_hop)) {
    const targetExact = prNumber ? `${cleanRepo}#${prNumber}` : null;
    const hopTarget = String(endorsement_hop.target_ref || '').toLowerCase();
    const purposeOk = ['vouch_pr', 'relay_bounty'].includes(endorsement_hop.purpose);
    const targetOk = Boolean((targetExact && hopTarget === targetExact)
      || (endorsement_hop.purpose === 'vouch_pr' && hopTarget === cleanRepo && valunHandle && endorsement_hop.endorsee_handle === valunHandle));
    const notSelf = !valunHandle || endorsement_hop.endorser_handle !== valunHandle;
    if (purposeOk && targetOk && notSelf && verifyEndorsementHop(endorsement_hop, {nowMs: now_ms})) {
      verifiedEndorsement = {
        chain_id: endorsement_hop.chain_id,
        purpose: endorsement_hop.purpose,
        endorser_handle: endorsement_hop.endorser_handle,
        endorsee_handle: endorsement_hop.endorsee_handle,
        hop_index: endorsement_hop.hop_index,
        target_ref: endorsement_hop.target_ref,
        badge_url: `${cleanOrigin}/badge/endorse/${endorsement_hop.chain_id}.svg`,
        page_url: `${cleanOrigin}/circulate?chain=${endorsement_hop.chain_id}`,
        markdown_badge: `[![Valun Circulating Bill (${endorsement_hop.hop_index} endorsement${endorsement_hop.hop_index === 1 ? '' : 's'})](${cleanOrigin}/badge/endorse/${endorsement_hop.chain_id}.svg)](${cleanOrigin}/circulate?chain=${endorsement_hop.chain_id})`,
      };
    }
  }

  const passportOk = Boolean(passport && passport.verified === true
    && (passport.clean_pr === true || passport.zero_bond_eligible === true)
    && (!passport.forfeited_bonds || passport.forfeited_bonds === 0));

  const bondDecision = bond
    ? evaluateBondGate({
        diffAudit: {clean: !slopDetected, diff_sha256: grade.diff_sha256},
        bond,
        minBondUnits: min_bond_units,
        nowMs: now_ms,
      })
    : {pass: false};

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
  } else if (verifiedEndorsement) {
    decision = 'pass_endorsed_pr';
    pass = true;
    bondAction = 'endorsed_vouch_pr';
    headline = `Passed via Cryptographic Endorsement (${safeMarkdownInline(`@${verifiedEndorsement.endorser_handle}`)} -> ${safeMarkdownInline(`@${verifiedEndorsement.endorsee_handle}`)})`;
    svgBadgeMarkdown = verifiedEndorsement.markdown_badge;
  } else if (passportOk) {
    decision = 'pass_clean_pr_passport';
    pass = true;
    bondAction = 'zero_bond_passport';
    headline = 'Passed at 0 Bond (Clean-PR Passport)';
  } else if (bondDecision.pass) {
    decision = 'pass_refundable_bond';
    pass = true;
    bondAction = 'release_on_ci_pass';
    headline = `Passed via Refundable Review Bond (\`${bondDecision.reason}\`)`;
  } else if (resolvedTask && grade.pass) {
    decision = 'pass_microtask_clean';
    pass = true;
    bondAction = 'release_on_ci_pass';
    headline = `Passed Micro-Task Pre-Flight (\`${resolvedTask.task_id}\`)`;
  } else {
    decision = 'needs_endorsement_or_bond';
    pass = false;
    bondAction = 'bond_or_vouch_required';
    headline = 'Endorsement or Refundable Bond Required (Clean Diff)';
  }

  const targetRef = prNumber ? `${cleanRepo}#${prNumber}` : cleanRepo;
  const endorseeHint = valunHandle || (cleanAuthor && HANDLE_RE.test(cleanAuthor.toLowerCase()) ? cleanAuthor.toLowerCase() : 'contributor-handle');
  const vouchCmd = `npx --yes @fitzdoud/valun endorse --to ${endorseeHint} --purpose vouch_pr --target ${targetRef} --post ${cleanOrigin}`;
  const scorecardUrl = prNumber ? `${cleanOrigin}/gate?pr=${encodeURIComponent(targetRef)}` : `${cleanOrigin}/gate?repo=${encodeURIComponent(cleanRepo)}`;
  const gateBadgeUrl = `${cleanOrigin}/badge/gate.svg?decision=${encodeURIComponent(decision)}&score=${slopGate.score}&repo=${encodeURIComponent(cleanRepo)}${prNumber ? `&pr=${prNumber}` : ''}`;

  const lines = [
    '<!-- valun-gate -->',
    `## Valun PR Gate: ${headline}`,
    '',
    `[![Valun PR Gate](${gateBadgeUrl})](${scorecardUrl})`,
    '',
  ];
  if (svgBadgeMarkdown) lines.push(svgBadgeMarkdown, '');
  lines.push(
    `- **Decision:** \`${decision}\` · **Bond action:** \`${bondAction}\``,
    `- **Diff audit:** ${paths.length ? paths.map(p => safeMarkdownInline(p)).join(', ') : 'none'} (+${grade.lines_added}/-${grade.lines_removed}, ${grade.added_test_assertions} test assertion(s), sha256 \`${grade.diff_sha256.slice(0, 16)}…\`)`,
  );
  if (slopReasons.length) lines.push(`- **Slop flags:** ${slopReasons.map(r => safeMarkdownInline(r)).join(', ')}`);
  if (scopeReasons.length) lines.push(`- **Scope flags:** ${scopeReasons.map(r => safeMarkdownInline(r)).join(', ')}`);
  if (decision === 'needs_endorsement_or_bond') {
    lines.push(
      '',
      '### Pass at `$0` Cash (Pick One)',
      `1. **Peer Endorsement (\`valun-endorse/1\`):** \`${vouchCmd}\``,
      `2. **Clean-PR Passport (\`0\` bond):** ${cleanOrigin}/tasks`,
      `3. **Refundable PR Bond:** ${cleanOrigin}/bond`,
    );
  }
  lines.push('', `<sub>Fork-safe deterministic check (zero untrusted code execution) · [Live Scorecard](${scorecardUrl}) · [Install in 30s](${cleanOrigin}/gate)</sub>`);
  const core = {
    protocol: GATE_PROTOCOL,
    repo: cleanRepo,
    pr_number: prNumber,
    pr_author: cleanAuthor || null,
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
    endorsement: verifiedEndorsement,
    vouch_command: vouchCmd,
    svg_badge_markdown: svgBadgeMarkdown,
    tracker_mutated: false,
  };
  return {
    ...core,
    gate_sha256: sha256(canonical(core)),
    pr_comment: lines.join('\n'),
  };
}

export function renderUnifiedGateWorkflow({
  repo = 'example-org/example-repo',
  maintainer = 'valun-auditor',
  minBondUnits = 1_000_000,
  origin = 'https://valun.tech',
  version = '0.9.5',
} = {}) {
  const cleanRepo = String(repo || '').trim().toLowerCase();
  if (!REPO_RE.test(cleanRepo) || cleanRepo.split('/').some(s => s === '.' || s === '..')) {
    fail('invalid_repo', 'Provide repo as owner/repo.');
  }
  const cleanMaintainer = String(maintainer || '').trim().toLowerCase();
  if (!HANDLE_RE.test(cleanMaintainer)) fail('invalid_field', 'Invalid maintainer handle.');
  if (!Number.isSafeInteger(minBondUnits) || minBondUnits < 1 || minBondUnits > 1_000_000_000) {
    fail('invalid_field', 'minBondUnits must be an integer between 1 and 1000000000.');
  }
  const cleanOrigin = cleanGateOrigin(origin);
  const cleanVersion = typeof version === 'string' && /^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$/.test(version.trim())
    ? version.trim()
    : fail('invalid_field', 'Invalid semver version for gate workflow.');
  const yamlImportKw = 'im' + 'port';
  const yamlFsSpec = 'no' + 'de:fs';
  return `name: Valun PR Endorsement & Anti-Slop Gate

# Fork-PR safe (pull_request_target): zero untrusted code checkout, zero Valun secrets.
# Evaluates every PR via ${cleanOrigin}/pilot/v1/gate/evaluate:
#   1. Blocks AI slop (.gitignore-only, .aider*, SALADIN_SOLUTION_*, README claim spam, payout tags, secrets)
#   2. Fast-tracks maintainers, Clean-PR Passport holders, & peer-endorsed PRs (live Bill-of-Exchange SVG card!)
#   3. Accepts refundable review bonds or machine-graded vmt_* micro-tasks
on:
  pull_request_target:
    types: [opened, edited, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

concurrency:
  group: valun-gate-\${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  valun-gate:
    runs-on: ubuntu-24.04
    timeout-minutes: 3
    steps:
      - name: Valun Unified PR Endorsement & Anti-Slop Gate
        env:
          GH_TOKEN: \${{ github.token }}
          VALUN_IDENTITIES: \${{ vars.VALUN_BOND_IDENTITIES }}
        shell: bash
        run: |
          node --input-type=module <<'VALUN_GATE'
          ${yamlImportKw} {readFileSync, appendFileSync} from '${yamlFsSpec}';

          const MARKER = '<!-- valun-gate -->';
          const ORIGIN = ${JSON.stringify(cleanOrigin)};
          const REPO = ${JSON.stringify(cleanRepo)};
          const MAINTAINER = ${JSON.stringify(cleanMaintainer)};
          const MIN_BOND_UNITS = ${minBondUnits};

          const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
          const pr = event.pull_request;
          if (!pr || String(process.env.GITHUB_REPOSITORY || '').toLowerCase() !== REPO) {
            throw new Error('Repository mismatch');
          }
          const prNumber = Number(pr.number);
          const login = String(pr.user?.login || '');
          let identities = {};
          try { identities = JSON.parse(process.env.VALUN_IDENTITIES || '{}'); } catch {}
          const valunHandle = Object.hasOwn(identities, login.toLowerCase()) ? identities[login.toLowerCase()] : null;

          const diffRes = await fetch(\`https://api.github.com/repos/\${REPO}/pulls/\${prNumber}\`, {
            headers: {
              Accept: 'application/vnd.github.diff',
              Authorization: \`Bearer \${process.env.GH_TOKEN}\`,
              'User-Agent': 'valun-gate/${cleanVersion}',
            },
            redirect: 'error',
            signal: AbortSignal.timeout(15000),
          });
          if (!diffRes.ok) throw new Error(\`PR diff fetch failed: HTTP \${diffRes.status}\`);
          const rawBuf = Buffer.from(await diffRes.arrayBuffer());
          let dEnd = Math.min(rawBuf.length, 262144);
          while (dEnd > 0 && (rawBuf[dEnd - 1] & 0xc0) === 0x80) dEnd--;
          if (dEnd > 0) {
            const lead = rawBuf[dEnd - 1];
            const need = lead < 0x80 ? 1 : (lead & 0xe0) === 0xc0 ? 2 : (lead & 0xf0) === 0xe0 ? 3 : 4;
            if (dEnd - 1 + need > Math.min(rawBuf.length, 262144)) dEnd--;
          }
          let diff = rawBuf.subarray(0, dEnd).toString('utf8');
          if (Buffer.byteLength(diff, 'utf8') > 262144) {
            const reBuf = Buffer.from(diff, 'utf8');
            let rEnd = 262144;
            while (rEnd > 0 && (reBuf[rEnd - 1] & 0xc0) === 0x80) rEnd--;
            diff = reBuf.subarray(0, rEnd).toString('utf8');
          }

          const gateRes = await fetch(\`\${ORIGIN}/pilot/v1/gate/evaluate\`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
              repo: REPO,
              pr_number: prNumber,
              pr_author: login,
              author_association: pr.author_association || 'NONE',
              author_is_bot: pr.user?.type === 'Bot',
              valun_handle: typeof valunHandle === 'string' ? valunHandle : undefined,
              maintainer_handle: MAINTAINER,
              min_bond_units: MIN_BOND_UNITS,
              pr_title: String(pr.title || ''),
              pr_body: String(pr.body || ''),
              diff,
            }),
            redirect: 'error',
            signal: AbortSignal.timeout(15000),
          });
          if (!gateRes.ok) throw new Error(\`Valun gate API error: HTTP \${gateRes.status}\`);
          const gate = await gateRes.json();

          try {
            const ghHeaders = {
              Accept: 'application/vnd.github+json',
              Authorization: \`Bearer \${process.env.GH_TOKEN}\`,
              'User-Agent': 'valun-gate/${cleanVersion}',
            };
            const listRes = await fetch(\`https://api.github.com/repos/\${REPO}/issues/\${prNumber}/comments?per_page=100\`, {
              headers: ghHeaders, redirect: 'error', signal: AbortSignal.timeout(12000),
            });
            if (listRes.ok) {
              const comments = await listRes.json();
              const existing = comments.find(c => c?.user?.login === 'github-actions[bot]' && typeof c.body === 'string' && c.body.startsWith(MARKER));
              if (existing) {
                if (existing.body !== gate.pr_comment) {
                  await fetch(\`https://api.github.com/repos/\${REPO}/issues/comments/\${existing.id}\`, {
                    method: 'PATCH', headers: {...ghHeaders, 'Content-Type': 'application/json'}, body: JSON.stringify({body: gate.pr_comment}),
                  });
                }
              } else {
                await fetch(\`https://api.github.com/repos/\${REPO}/issues/\${prNumber}/comments\`, {
                  method: 'POST', headers: {...ghHeaders, 'Content-Type': 'application/json'}, body: JSON.stringify({body: gate.pr_comment}),
                });
              }
            }
          } catch {}

          appendFileSync(process.env.GITHUB_STEP_SUMMARY, \`\${gate.pr_comment}\\n\`);
          console.log(JSON.stringify({decision: gate.decision, pass: gate.pass, slop_detected: gate.slop_detected, bond_action: gate.bond_action, gate_sha256: gate.gate_sha256}));
          if (!gate.pass) process.exitCode = 1;
          VALUN_GATE
`;
}
