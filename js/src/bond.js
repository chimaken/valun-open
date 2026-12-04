/** Offline signed PR review bonds (`valun-bond/1`). A signature is a promise, not escrow. */
import {text, integer, hex, expiry, statement, signed, verified, sha256} from './engine_common.js';

export const BOND_PROTOCOL = 'valun-bond/1';
export const AGENT_HARNESSES = Object.freeze(['human', 'claude-code', 'codex', 'hermes', 'cursor', 'devin', 'openhands', 'custom']);
export const FORFEIT_REASONS = Object.freeze(['scratch_artifact_committed', 'bot_solution_placeholder_committed', 'untested_spam_diff', 'duplicate_farm_pr', 'secret_leak_attempt']);
export const RELEASE_OUTCOMES = Object.freeze(['merged', 'good_faith_closed']);

export function bondCreateStatement(b) {
  expiry(b.expires_at);
  const contributor = text(b.contributor_handle, 'contributor_handle');
  const maintainer = text(b.maintainer_handle, 'maintainer_handle');
  if (contributor === maintainer) throw new Error('contributor_handle cannot equal maintainer_handle');
  const backer = text(b.backer_handle || 'self', 'backer_handle');
  if (backer !== 'self' && (backer === contributor || backer === maintainer)) {
    throw new Error('backer_handle cannot equal contributor_handle or maintainer_handle');
  }
  const harness = text(b.agent_harness || 'human', 'agent_harness');
  if (!AGENT_HARNESSES.includes(harness)) throw new Error('invalid agent_harness');
  return statement(BOND_PROTOCOL, [
    text(b.network), text(b.repo).toLowerCase(), integer(b.pr_number, 'pr_number', 1),
    hex(b.diff_sha256), contributor, maintainer, integer(b.amount, 'amount', 1),
    backer, harness, b.expires_at,
  ]);
}
export function bondVouchStatement(b) {
  expiry(b.expires_at);
  return statement('valun-bond/vouch/1', [text(b.network), hex(b.bond_digest), text(b.backer_handle), integer(b.cap_amount, 'cap_amount', 1), b.expires_at]);
}
export const bondReleaseStatement = b => statement('valun-bond/release/1', [text(b.network), text(b.bond_id), text(b.outcome)]);
export const bondForfeitStatement = b => statement('valun-bond/forfeit/1', [text(b.network), text(b.bond_id), text(b.reason_code), hex(b.audit_sha256)]);

export const signPrBond = (b, secret) => signed(b, secret, bondCreateStatement, {keyField: 'contributor_pubkey', sigField: 'contributor_signature'});
export const verifyPrBond = (b, options = {}) => verified(b, bondCreateStatement, {...options, keyField: 'contributor_pubkey', sigField: 'contributor_signature'});
export const signBondVouch = (b, secret) => signed(b, secret, bondVouchStatement, {keyField: 'backer_pubkey', sigField: 'backer_signature'});
export const verifyBondVouch = (b, options = {}) => verified(b, bondVouchStatement, {...options, keyField: 'backer_pubkey', sigField: 'backer_signature'});
export const signBondRelease = (b, secret) => signed(b, secret, bondReleaseStatement, {keyField: 'maintainer_pubkey', sigField: 'maintainer_signature'});
export const signBondForfeit = (b, secret) => signed(b, secret, bondForfeitStatement, {keyField: 'maintainer_pubkey', sigField: 'maintainer_signature'});

/** passport.verified and diffAudit are trusted local verifier outputs, never PR-supplied claims. */
export function evaluateBondGate({passport = null, diffAudit = null, bond = null, minBondUnits = 1, nowMs = Date.now(), trustedBackers = null} = {}) {
  integer(minBondUnits, 'minBondUnits', 1);
  const answer = (pass, reason, required) => ({protocol: 'valun-bond-gate/1', pass, reason, required_bond_units: required});
  if (!diffAudit || diffAudit.slop === true || diffAudit.pass === false || diffAudit.clean !== true)
    return answer(false, 'diff_audit_required_or_slop', minBondUnits);
  if (passport?.verified === true && (passport?.clean_pr === true || passport?.zero_bond_eligible === true))
    return answer(true, 'clean_pr_passport', 0);
  const auditSha = typeof diffAudit.diff_sha256 === 'string' && /^[0-9a-f]{64}$/.test(diffAudit.diff_sha256) ? diffAudit.diff_sha256 : null;
  const bondActive = bond && (bond.state === undefined || bond.state === 'active');
  if (bondActive && auditSha && bond.diff_sha256 === auditSha && verifyPrBond(bond, {nowMs})) {
    if (bond.amount >= minBondUnits) return answer(true, 'refundable_bond', minBondUnits);
    const v = bond.vouch;
    const backer = bond.backer_handle || 'self';
    const distinctBacker = backer !== 'self' && backer !== bond.contributor_handle && backer !== bond.maintainer_handle
      && v?.backer_pubkey !== bond.contributor_pubkey && (!bond.maintainer_pubkey || v?.backer_pubkey !== bond.maintainer_pubkey);
    const backerTrusted = !Array.isArray(trustedBackers) || trustedBackers.includes(backer);
    if (v && distinctBacker && backerTrusted && verifyBondVouch(v, {nowMs}) && v.network === bond.network
        && v.backer_handle === backer && v.bond_digest === sha256(bondCreateStatement(bond))
        && v.cap_amount >= minBondUnits)
      return answer(true, 'backer_vouch', minBondUnits);
  }
  return answer(false, 'bond_or_vouch_required', minBondUnits);
}

export function renderBondWorkflowYaml({repo = 'example-org/example-repo', maintainer = 'valun-auditor', minBondUnits = 1_000_000} = {}) {
  text(repo, 'repo');
  text(maintainer, 'maintainer');
  integer(minBondUnits, 'minBondUnits', 1);
  const cleanRepo = repo.toLowerCase();
  if (!/^[a-z0-9_.-]{1,39}\/[a-z0-9_.-]{1,100}$/.test(cleanRepo) || cleanRepo.split('/').some(s => s === '.' || s === '..'))
    throw new Error('invalid repo');
  if (!/^[a-z][a-z0-9_-]{2,23}$/.test(maintainer)) throw new Error('invalid maintainer');
  const nodeImp = (what, mod) => ['import', what, 'from', `'${['node', mod].join(':')}';`].join(' ');
  return [
    'name: Valun Bond Gate',
    '# Fork-safe pull_request_target gate: never checks out or executes untrusted PR code.',
    '# Set repository variable VALUN_BOND_IDENTITIES to {"github-login":"valun-handle"}.',
    'on:',
    '  pull_request_target:',
    '    types: [opened, edited, synchronize, reopened]',
    'permissions:',
    '  contents: read',
    '  pull-requests: read',
    'jobs:',
    '  bond:',
    '    runs-on: ubuntu-24.04',
    '    timeout-minutes: 3',
    '    steps:',
    '      - name: Check review bond or Clean-PR Passport',
    '        env:',
    '          GH_TOKEN: ${{ github.token }}',
    '          VALUN_IDENTITIES: ${{ vars.VALUN_BOND_IDENTITIES }}',
    '        shell: bash',
    '        run: |',
    `          node --input-type=module <<'VALUN_BOND_GATE'`,
    `          ${nodeImp('{readFileSync, appendFileSync}', 'fs')}`,
    `          ${nodeImp('{createHash}', 'crypto')}`,
    `          const event = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));`,
    `          const pr = event.pull_request;`,
    `          const repo = '${cleanRepo}', maintainer = '${maintainer}', minimum = ${minBondUnits};`,
    `          if (!pr || process.env.GITHUB_REPOSITORY.toLowerCase() !== repo) throw new Error('Repository mismatch');`,
    `          let verdict = 'Review Bond', accepted = false;`,
    `          if (['OWNER', 'MEMBER', 'COLLABORATOR'].includes(pr.author_association) && pr.user.type !== 'Bot') {`,
    `            verdict = 'Known Contributor'; accepted = true;`,
    `          } else {`,
    `            const identities = JSON.parse(process.env.VALUN_IDENTITIES || '{}');`,
    `            const handle = Object.hasOwn(identities, pr.user.login.toLowerCase()) ? identities[pr.user.login.toLowerCase()] : null;`,
    `            if (typeof handle === 'string' && /^[a-z][a-z0-9_-]{2,23}$/.test(handle)) {`,
    `              const url = new URL('https://valun.tech/bond');`,
    `              url.search = new URLSearchParams({format: 'json', repo, handle}).toString();`,
    `              const r = await fetch(url, {redirect: 'error', signal: AbortSignal.timeout(15000)});`,
    `              if (!r.ok) throw new Error('Bond service unavailable');`,
    `              const data = await r.json();`,
    `              const bonds = (data.bonds || []).filter(b => b.repo === repo && b.contributor_handle === handle && b.maintainer_handle === maintainer && b.identity_verified === true);`,
    `              if (data.passport?.zero_bond_eligible === true && data.passport?.clean_prs >= 1 && data.passport?.forfeited_bonds === 0 && bonds.some(b => b.state === 'released' && b.outcome === 'merged')) {`,
    `                verdict = 'Clean Passport'; accepted = true;`,
    `              } else {`,
    `                const diff = await fetch(\`https://api.github.com/repos/\${repo}/pulls/\${pr.number}\`, {headers: {Accept: 'application/vnd.github.diff', Authorization: \`Bearer \${process.env.GH_TOKEN}\`}, redirect: 'error', signal: AbortSignal.timeout(15000)});`,
    `                if (!diff.ok) throw new Error('PR diff unavailable');`,
    `                const digest = createHash('sha256').update(new Uint8Array(await diff.arrayBuffer())).digest('hex');`,
    `                accepted = bonds.some(b => b.state === 'active' && b.pr_number === pr.number && b.diff_sha256 === digest && b.amount >= minimum && Date.parse(b.expires_at) > Date.now());`,
    `                if (accepted) verdict = 'Bond Recorded';`,
    `              }`,
    `            }`,
    `          }`,
    `          appendFileSync(process.env.GITHUB_STEP_SUMMARY, (accepted ? verdict + ': passed.' : 'Review Bond required: see https://valun.tech/bond') + '\\n');`,
    `          if (!accepted) process.exitCode = 1;`,
    `          VALUN_BOND_GATE`,
    '',
  ].join('\n');
}
