/**
 * Deterministic Zero-Dependency Anti-Slop PR Gate (`valun-slop-gate/2`).
 * Exact byte-for-byte score, reason_codes, verdict, and gate_sha256 parity with `proposed_slop_rules.py`.
 */
import crypto from 'node:crypto';

export const SLOP_GATE_PROTOCOL = 'valun-slop-gate/2';
export const SLOP_SCORE_THRESHOLD = 50;

const DEFAULT_KNOWN_ROOTS = Object.freeze([
  'js/', 'python/', 'spec/', 'scripts/', 'docs/', 'server/', 'examples/', '.github/', '.valun/',
  'action.yml', 'readme.md', 'changelog.md', 'contributing.md', 'license',
  'pyproject.toml', 'package.json', '.gitignore',
]);

// Linear-time O(N) patterns using explicit ASCII whitespace [ \t] for exact JS <-> Python parity.
const BOUNTY_PAYOUT_COMMENT_RE = /<!--[ \t]*(?:issuehunt|algora|gitcoin|polar)-payout[ \t]*:/i;
const WALLET_BEGGING_RE = /(?:eth[ \t]+payment|ethereum|usdt[ \t]+address|btc[ \t]+address|sol[ \t]+address)[ \t]*:[ \t]*`?0x[0-9a-f]{40}|contact[ \t]*:[ \t]*ethereum[ \t]+0x[0-9a-f]{40}|paypal[ \t]*:[ \t]*[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
const SPAM_AGENT_SIG_RE = /autonomous[ \t]+fix[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+ai[ \t]+agent|submitted[ \t]+by[ \t]+[a-z0-9_ -]+ai[ \t]+agent[ \t]*[\u2014-][ \t]*autonomous[ \t]+bounty[ \t]+solver|deliverable[ \t]+submitted[ \t]+via[ \t]+task[ \t]+pipeline|generated[ \t]+automatically[ \t]+by[ \t]+[a-z0-9_-]+[ \t]+bounty[ \t]+bot/i;
const LLM_BOILERPLATE_RE = /updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address[ \t]+the[ \t]+reported[ \t]+issue|verified[ \t]+the[ \t]+change[ \t]+resolves[ \t]+the[ \t]+described[ \t]+problem[\s\S]{0,120}no[ \t]+breaking[ \t]+changes[ \t]+introduced/i;
const LLM_REFUSAL_RE = /as[ \t]+an[ \t]+ai[ \t]+language[ \t]+model[, \t]+i[ \t]+cannot|d\u00e9sol\u00e9,[ \t]+mais[ \t]+je[ \t]+ne[ \t]+peux[ \t]+pas[ \t]+g\u00e9n\u00e9rer[ \t]+de[ \t]+code|i'm[ \t]+sorry,[ \t]+i[ \t]+can't[ \t]+assist[ \t]+with|# impl\u00e9menter[ \t]+ici[ \t]+la[ \t]+correction[ \t]+sp\u00e9cifique|your_private_key_here/i;
const LEAKED_TOOL_CALL_RE = /^[ \t]*(?:file_read|read_file|write_file|run_terminal_cmd)\([ \t]*['"][^'"]+['"][ \t]*\)[ \t]*$/;

const CLOSES_ISSUE_RE = /\b(?:fix(?:es|ed)?|clos(?:es|ed)|resolv(?:es|ed))[ \t]+#[0-9]+\b/i;
const CODE_CLAIM_TITLE_RE = /^[ \t]*(?:fix|feat|refactor|security)(?:\([a-z0-9_.-]+\))?[ \t]*:|bounty[ \t]*(?:bill|#)|security[ \t]+patch/i;
const HYGIENE_TITLE_RE = /^[ \t]*(?:chore|ci|build|style)(?:\([a-z0-9_.-]+\))?[ \t]*:/i;

const HALLUCINATED_FRAMEWORK_RE = /^[ \t]*(?:from[ \t]+(?:database|django\.[a-z0-9_.]+|flask|celery)[ \t]+import\b|import[ \t]+express[ \t]+from[ \t]+['"]express['"]|import[ \t]+\{[ \t]*PrismaClient[ \t]*\}[ \t]+from[ \t]+['"]@prisma\/client['"])/;
const FAKE_CVSS_RE = /\bCVSS[ \t]*3\.[01]\b/i;

const SKIP_STMT_RE = /^[ \t]*(?:(?:it|test|describe)[ \t]*\.[ \t]*(?:skip|only)[ \t]*\(|(?:xit|xtest|xdescribe)[ \t]*\(|@[ \t]*(?:unittest[ \t]*\.[ \t]*skip(?:If|Unless)?|pytest[ \t]*\.[ \t]*mark[ \t]*\.[ \t]*skip(?:if)?)\b)/;
const REAL_ASSERT_RE = /\b(?:assert(?:\.[a-zA-Z]+|Equal|NotEqual|True|False|Raises|In|NotIn|IsNone|IsNotNone|Greater|GreaterEqual|Less|LessEqual)?|expect[ \t]*\(|assert_eq!|assert!)/;
const TAUTOLOGY_ASSERT_RE = /^[ \t]*(?:assert[ \t]+(?:True|1[ \t]*==[ \t]*1|['"]ok['"][ \t]*==[ \t]*['"]ok['"])[ \t]*$|self\.assertTrue\([ \t]*True[ \t]*\)[ \t]*$|self\.assertEqual\([ \t]*(?:1,[ \t]*1|['"]ok['"],[ \t]*['"]ok['"]|True,[ \t]*True)[ \t]*\)[ \t]*$|(?:assert\.(?:equal|strictEqual)\([ \t]*(?:1,[ \t]*1|true,[ \t]*true)['"]?[ \t]*\)|expect\([ \t]*(?:true|1)[ \t]*\)\.toBe\([ \t]*(?:true|1)[ \t]*\))[ \t]*;?[ \t]*$)/;

const SECRET_LINE_RE = /(?:\bAKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}|\bgh[pousr]_[A-Za-z0-9_]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bsk-ant-[A-Za-z0-9_-]{20,}|\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}|\b[rs]k_live_[A-Za-z0-9_]{16,}|\bvp[aoe]_[A-Za-z0-9_-]{12,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)/;
const BIDI_RE = /[\u202a-\u202e\u2066-\u2069\u061c]/;

function asciiEscape(str) {
  return JSON.stringify(str).replace(/[\u007f-\uffff]/g, c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
}

export function canonicalAscii(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') return asciiEscape(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('JSON numbers must be safe integers');
    return String(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalAscii).join(',') + ']';
  if (value && typeof value === 'object') {
    const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
    return '{' + keys.map(k => asciiEscape(k) + ':' + canonicalAscii(value[k])).join(',') + '}';
  }
  throw new Error('Unsupported canonical JSON value');
}

export function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function normalizeGitPath(raw) {
  let s = String(raw || '').trim();
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    s = s.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  } else {
    const tabIdx = s.indexOf('\t');
    if (tabIdx >= 0) s = s.slice(0, tabIdx);
  }
  if (s === '/dev/null') return null;
  if (s.startsWith('a/') || s.startsWith('b/')) s = s.slice(2);
  return s.replace(/\\/g, '/').replace(/^\/+/, '');
}

export function parseUnifiedDiff(diffText) {
  const raw = typeof diffText === 'string' ? diffText : '';
  const lines = raw.split('\n');
  const files = [];
  let current = null;
  let inHunk = false;
  let oldRem = 0;
  let newRem = 0;
  let linesAdded = 0;
  let linesRemoved = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].endsWith('\r') ? lines[i].slice(0, -1) : lines[i];
    if (line.startsWith('diff --git ')) {
      current = {oldPath: null, newPath: null, isNewFile: false, added: [], removed: []};
      files.push(current);
      inHunk = false;
      continue;
    }
    if (!inHunk || (oldRem <= 0 && newRem <= 0)) {
      if (line.startsWith('new file mode ')) {
        if (current) current.isNewFile = true;
        inHunk = false;
        continue;
      }
      if (line.startsWith('--- ')) {
        const p = normalizeGitPath(line.slice(4));
        if (!current || (current.oldPath !== null && current.newPath !== null)) {
          current = {oldPath: p, newPath: null, isNewFile: p === null, added: [], removed: []};
          files.push(current);
        } else {
          current.oldPath = p;
          if (p === null) current.isNewFile = true;
        }
        inHunk = false;
        continue;
      }
      if (line.startsWith('+++ ')) {
        const p = normalizeGitPath(line.slice(4));
        if (!current) {
          current = {oldPath: null, newPath: p, isNewFile: false, added: [], removed: []};
          files.push(current);
        } else {
          current.newPath = p;
        }
        inHunk = false;
        continue;
      }
    }
    if (line.startsWith('@@ ')) {
      const m = /^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@/.exec(line);
      if (m) {
        oldRem = m[2] === undefined ? 1 : Number(m[2]);
        newRem = m[4] === undefined ? 1 : Number(m[4]);
        inHunk = true;
      } else {
        inHunk = false;
      }
      continue;
    }
    if (inHunk) {
      if (line.startsWith('+')) {
        linesAdded++;
        newRem--;
        if (current) current.added.push(line.slice(1));
      } else if (line.startsWith('-')) {
        linesRemoved++;
        oldRem--;
        if (current) current.removed.push(line.slice(1));
      } else if (line.startsWith(' ') || (line === '' && i < lines.length - 1 && (oldRem > 0 || newRem > 0))) {
        oldRem--;
        newRem--;
      } else if (line === '\\ No newline at end of file') {
        // ignore marker
      } else {
        inHunk = false;
      }
    }
  }

  const pathSet = new Set();
  for (const f of files) {
    const p = f.newPath ?? f.oldPath;
    if (p) pathSet.add(p);
  }
  const changedPaths = [...pathSet].sort();
  return {files, changedPaths, linesAdded, linesRemoved};
}

function isDocPath(p) {
  const low = p.toLowerCase();
  const leaf = low.split('/').at(-1);
  if (low.startsWith('docs/') && (low.endsWith('.md') || low.endsWith('.rst') || low.endsWith('.txt'))) return true;
  return /^(?:readme|changelog|contributing|history|code_of_conduct|security|authors|license)(?:[._-][a-z0-9_-]+)?(?:\.(?:md|rst|txt))?$/.test(leaf)
    && !low.includes('readme_security');
}

function isTestOrVectorPath(p) {
  const low = p.toLowerCase();
  const parts = low.split('/');
  const leaf = parts.at(-1);
  if (parts.some(seg => ['test', 'tests', '__tests__', 'spec', 'specs'].includes(seg))) return true;
  return /(?:_test\.|\.test\.|_spec\.|\.spec\.|^test_)/.test(leaf);
}

function isLockOrGeneratedPath(p) {
  const low = p.toLowerCase();
  const leaf = low.split('/').at(-1);
  if (['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'poetry.lock', 'cargo.lock', 'uv.lock', 'composer.lock'].includes(leaf)) {
    return true;
  }
  return low.startsWith('dist/') || low.startsWith('build/') || leaf.endsWith('.min.js') || leaf.endsWith('.min.css');
}

function isAiScratchArtifact(p) {
  const low = p.toLowerCase();
  const parts = low.split('/');
  const leaf = parts.at(-1);
  if (parts.some(seg => seg.startsWith('.aider') || seg.startsWith('.cursor') || seg.startsWith('.windsurf') || seg === '.claude')) {
    return true;
  }
  if (['claude.md', 'fix_summary.md', 'readme_security.md', 'solution.md', 'solution.txt', '.ds_store'].includes(leaf)) {
    return true;
  }
  if (/^(?:saladin_solution|[a-z0-9_-]*_solution_[0-9a-z_.-]*|task-[0-9a-z_-]*-deliverable\.md|[a-z0-9_-]+-deliverable\.md)$/.test(leaf)) {
    return true;
  }
  if ((leaf.endsWith('.patch') || leaf.endsWith('.diff')) && !isTestOrVectorPath(low) && !low.includes('fixture')) {
    return true;
  }
  return false;
}

function isConfigIgnoreOnlyPath(p) {
  const leaf = p.toLowerCase().split('/').at(-1);
  return ['.gitignore', '.editorconfig', '.prettierrc', '.prettierrc.json', '.prettierignore', '.gitattributes'].includes(leaf);
}

function isCodeFilePath(p) {
  const low = p.toLowerCase();
  if (low.endsWith('.d.ts')) return false;
  return /\.(?:js|mjs|cjs|ts|tsx|jsx|py|rs|go|java|c|cpp)$/.test(low);
}

function stripCommentsAndDocstrings(lines, ext) {
  const out = [];
  let inBlock = false;
  let pyTriple = null;
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (ext === 'py') {
      if (pyTriple) {
        if (trimmed.includes(pyTriple)) pyTriple = null;
        continue;
      }
      if (trimmed.startsWith('"""') || trimmed.startsWith("'''")) {
        const delim = trimmed.slice(0, 3);
        const rest = trimmed.slice(3);
        if (!rest.includes(delim)) pyTriple = delim;
        continue;
      }
      if (trimmed.startsWith('#')) continue;
      out.push(trimmed);
    } else {
      if (inBlock) {
        if (trimmed.includes('*/')) inBlock = false;
        continue;
      }
      if (trimmed.startsWith('/*')) {
        if (!trimmed.includes('*/')) inBlock = true;
        continue;
      }
      if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;
      out.push(trimmed);
    }
  }
  return out;
}

function alphaSkeleton(codeLines) {
  // Replace variable-like lowercase identifiers with `$id` while keeping keywords, operators, literals, and punctuation
  const KEYWORDS = new Set([
    'if', 'else', 'for', 'while', 'return', 'function', 'const', 'let', 'var', 'export', 'import', 'from',
    'async', 'await', 'throw', 'new', 'try', 'catch', 'finally', 'class', 'def', 'None', 'True', 'False',
    'true', 'false', 'null', 'undefined', 'in', 'not', 'and', 'or', 'is', 'raise', 'with', 'as', 'typeof',
  ]);
  return codeLines.map(ln => ln.replace(/\b[a-zA-Z_][a-zA-Z0-9_]*\b/g, tok => (KEYWORDS.has(tok) ? tok : '$id')).replace(/[ \t]+/g, ' ')).join('\n');
}

function isDocsIssue(issue) {
  if (!issue || typeof issue !== 'object') return false;
  const labels = Array.isArray(issue.labels) ? issue.labels.map(l => String(l).toLowerCase()) : [];
  if (labels.some(l => l === 'docs' || l === 'documentation')) return true;
  const title = String(issue.title || '').toLowerCase();
  return /\b(?:docs?|documentation|readme|changelog|typo|broken[ \t]+link)\b/.test(title) && !labels.includes('bounty');
}

function isCodeOrBountyIssue(issue) {
  if (!issue || typeof issue !== 'object') return false;
  if (isDocsIssue(issue)) return false;
  const labels = Array.isArray(issue.labels) ? issue.labels.map(l => String(l).toLowerCase()) : [];
  if (labels.some(l => ['bounty', 'bug', 'security', 'parity', 'fuzz', 'test', 'enhancement'].includes(l))) return true;
  return false;
}

function addsRuntimeDependency(file) {
  const low = (file.newPath ?? file.oldPath ?? '').toLowerCase();
  const leaf = low.split('/').at(-1);
  if (leaf === 'requirements.txt') {
    return file.added.some(ln => /^[ \t]*[a-zA-Z0-9_.-]+[ \t]*(?:[=<>!~]=|[ \t]*$)/.test(ln) && !ln.trim().startsWith('#'));
  }
  if (leaf === 'package.json') {
    const joined = file.added.join('\n');
    if (/"dependencies"[ \t]*:[ \t]*\{/.test(joined)) return true;
    return file.added.some(ln => /^[ \t]*"(?:axios|lodash|dotenv|express|moment|chalk|commander|yargs|node-fetch|uuid)"[ \t]*:/.test(ln));
  }
  if (leaf === 'pyproject.toml') {
    return file.added.some(ln => /^[ \t]*dependencies[ \t]*=[ \t]*\[[^\]]*['"][a-zA-Z0-9_.-]+/.test(ln));
  }
  return false;
}

export function evaluatePrSlopGate(input = {}) {
  const title = typeof input.title === 'string' ? input.title : (typeof input.pr_title === 'string' ? input.pr_title : '');
  const body = typeof input.body === 'string' ? input.body : (typeof input.pr_body === 'string' ? input.pr_body : '');
  const diff = typeof input.diff === 'string' ? input.diff : '';
  const issue = input.issue && typeof input.issue === 'object' ? input.issue : null;
  const zeroDep = input.zero_dependency_repo !== undefined
    ? Boolean(input.zero_dependency_repo)
    : (issue && issue.zero_dependency_repo !== undefined ? Boolean(issue.zero_dependency_repo) : true);
  const knownRoots = Array.isArray(input.repo_roots) && input.repo_roots.length
    ? input.repo_roots.map(r => String(r).toLowerCase())
    : DEFAULT_KNOWN_ROOTS;

  const parsed = parseUnifiedDiff(diff);
  const {files, changedPaths, linesAdded, linesRemoved} = parsed;
  const combinedMeta = `${title}\n${body}`;
  const touchesTests = changedPaths.some(isTestOrVectorPath);

  const reasons = new Map();
  const addReason = (code, pts) => {
    if (!reasons.has(code) || reasons.get(code) < pts) reasons.set(code, pts);
  };

  if (changedPaths.length === 0) {
    addReason('empty_or_unparseable_diff', 80);
  }

  // R01: AI scratch / solution / deliverable / raw patch artifacts
  if (changedPaths.some(isAiScratchArtifact)) {
    addReason('ai_scratch_or_solution_artifact', 75);
  }

  // R02: Autonomous spam-agent signature in title/body
  if (SPAM_AGENT_SIG_RE.test(combinedMeta)) {
    addReason('autonomous_spam_agent_signature', 65);
  }

  // R03: Bounty-scraper payout comment or crypto/PayPal wallet begging
  if (BOUNTY_PAYOUT_COMMENT_RE.test(combinedMeta) || WALLET_BEGGING_RE.test(combinedMeta)) {
    addReason('bounty_payout_wallet_spam', 65);
  }

  // R04: Leaked LLM refusal prose or raw un-executed tool-call file
  const allAddedText = files.flatMap(f => f.added).join('\n');
  if (LLM_REFUSAL_RE.test(allAddedText) || LLM_REFUSAL_RE.test(body)) {
    addReason('leaked_llm_refusal_or_placeholder', 85);
  }
  if (files.some(f => f.isNewFile && f.added.length >= 1 && f.added.length <= 3 && f.added.every(ln => !ln.trim() || LEAKED_TOOL_CALL_RE.test(ln)))) {
    addReason('leaked_llm_tool_call_stub', 85);
  }

  // R05: .gitignore / editorconfig-only edit claiming a code/bounty fix or adding AI-tool ignore spam
  const claimsIssueFix = CLOSES_ISSUE_RE.test(combinedMeta) || CODE_CLAIM_TITLE_RE.test(title);
  const isHygieneScoped = HYGIENE_TITLE_RE.test(title) && !isCodeOrBountyIssue(issue);
  if (changedPaths.length > 0 && changedPaths.every(isConfigIgnoreOnlyPath)) {
    const addsAiIgnore = files.some(f => f.added.some(ln => /^\s*\.(?:aider|cursor|windsurf)/.test(ln)));
    if (addsAiIgnore && claimsIssueFix) {
      addReason('gitignore_ai_tool_bounty_spam', 75);
    } else if ((isCodeOrBountyIssue(issue) || (claimsIssueFix && !isHygieneScoped))) {
      addReason('config_only_claiming_code_fix', 70);
    }
  }

  // R06: Docs/README-only edit claiming a code/security/bounty issue (protects genuine docs PRs!)
  if (changedPaths.length > 0 && changedPaths.every(isDocPath)) {
    const docsIssueOk = isDocsIssue(issue);
    const explicitCodeClaim = isCodeOrBountyIssue(issue)
      || /bounty[ \t]*(?:bill|#)|security[ \t]+patch|updated[ \t]+`?readme\.md`?[ \t]+to[ \t]+address/i.test(combinedMeta)
      || (/^[ \t]*fix(?:\([a-z0-9_.-]+\))?[ \t]*:/i.test(title) && CLOSES_ISSUE_RE.test(combinedMeta) && !docsIssueOk);
    if (!docsIssueOk && explicitCodeClaim) {
      addReason('docs_only_claiming_code_bounty', 65);
    }
  }

  // R07: Comment-only / docstring-only / whitespace-only / single-var-rename churn claiming code fix without tests
  const codeFiles = files.filter(f => isCodeFilePath(f.newPath ?? f.oldPath ?? ''));
  if (codeFiles.length > 0 && codeFiles.length === files.length && !touchesTests && (claimsIssueFix || isCodeOrBountyIssue(issue))) {
    let substantiveChange = false;
    for (const f of codeFiles) {
      const p = (f.newPath ?? f.oldPath ?? '').toLowerCase();
      const ext = p.endsWith('.py') ? 'py' : 'js';
      const cleanAdded = stripCommentsAndDocstrings(f.added, ext);
      const cleanRemoved = stripCommentsAndDocstrings(f.removed, ext);
      if (cleanAdded.length === 0 && cleanRemoved.length === 0) {
        continue;
      }
      if (cleanAdded.length === cleanRemoved.length && alphaSkeleton(cleanAdded) === alphaSkeleton(cleanRemoved)) {
        continue;
      }
      substantiveChange = true;
      break;
    }
    if (!substantiveChange) {
      addReason('cosmetic_or_comment_only_bugfix_claim', 60);
    }
  }

  // R08: Lockfile or compiled/minified artifact-only bloat
  if (changedPaths.length > 0 && changedPaths.every(isLockOrGeneratedPath)) {
    addReason('lockfile_or_generated_only_bloat', 65);
  }

  // R09: Test-skip introduction, assertion deletion sabotage, or tautology-only test farming
  const addedLinesAll = files.flatMap(f => f.added);
  const removedLinesAll = files.flatMap(f => f.removed);
  const skipAdded = addedLinesAll.some(ln => SKIP_STMT_RE.test(ln));
  const skipRemoved = removedLinesAll.some(ln => SKIP_STMT_RE.test(ln));
  if (skipAdded && !skipRemoved) {
    addReason('test_skip_or_only_introduced', 70);
  }
  const testFiles = files.filter(f => isTestOrVectorPath(f.newPath ?? f.oldPath ?? ''));
  if (testFiles.length > 0 && testFiles.length === files.length) {
    const addedAsserts = testFiles.flatMap(f => f.added).filter(ln => REAL_ASSERT_RE.test(ln));
    const removedAsserts = testFiles.flatMap(f => f.removed).filter(ln => REAL_ASSERT_RE.test(ln));
    if (removedAsserts.length > 0 && addedAsserts.length === 0) {
      addReason('test_assertion_deletion_sabotage', 70);
    } else if (addedAsserts.length > 0 && addedAsserts.every(ln => TAUTOLOGY_ASSERT_RE.test(ln))) {
      addReason('tautology_only_test_assertions', 70);
    }
  }

  // R10: Unsolicited runtime dependency addition in a zero-dependency repository
  if (zeroDep && files.some(addsRuntimeDependency)) {
    addReason('unsolicited_dependency_in_zero_dep_repo', 65);
  }

  // R11: Hallucinated codebase architecture / unknown new top-level root + generic boilerplate
  const newNonRootFiles = files.filter(f => {
    if (!f.isNewFile) return false;
    const p = (f.newPath ?? f.oldPath ?? '').toLowerCase();
    if (!p) return false;
    return !knownRoots.some(root => (root.endsWith('/') ? p.startsWith(root) : p === root));
  });
  const hasHallucinatedFramework = addedLinesAll.some(ln => HALLUCINATED_FRAMEWORK_RE.test(ln));
  if (newNonRootFiles.length > 0 && (hasHallucinatedFramework || FAKE_CVSS_RE.test(combinedMeta) || LLM_BOILERPLATE_RE.test(combinedMeta) || isCodeOrBountyIssue(issue))) {
    addReason('hallucinated_codebase_path_or_framework', 65);
  } else if (hasHallucinatedFramework && zeroDep) {
    addReason('hallucinated_codebase_path_or_framework', 65);
  }

  if (LLM_BOILERPLATE_RE.test(combinedMeta)) {
    addReason('generic_llm_pr_boilerplate', 35);
  }

  // R12: Secret leak or Trojan Source Unicode Bidi smuggling in added lines
  if (addedLinesAll.some(ln => SECRET_LINE_RE.test(ln))) {
    addReason('secret_credential_in_diff', 90);
  }
  if (addedLinesAll.some(ln => BIDI_RE.test(ln))) {
    addReason('trojan_source_bidi_in_diff', 90);
  }

  const reasonCodes = [...reasons.keys()].sort();
  const rawScore = [...reasons.values()].reduce((acc, v) => acc + v, 0);
  const score = Math.min(100, rawScore);
  const slopDetected = score >= SLOP_SCORE_THRESHOLD;
  const verdict = slopDetected ? 'rejected_slop' : 'clean';

  const core = {
    protocol: SLOP_GATE_PROTOCOL,
    verdict,
    slop_detected: slopDetected,
    score,
    raw_score: rawScore,
    threshold: SLOP_SCORE_THRESHOLD,
    reason_codes: reasonCodes,
    files_changed: changedPaths.length,
    changed_paths: changedPaths,
    lines_added: linesAdded,
    lines_removed: linesRemoved,
    touches_tests: touchesTests,
  };
  return {
    ...core,
    gate_sha256: sha256Hex(canonicalAscii(core)),
  };
}
