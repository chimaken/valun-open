// Pure 30-second "Block AI PR Slop in <1.2ms" maintainer setup & fork-safe workflow generator.
import {PilotError} from './core.mjs';
import {productNav} from './product-nav.mjs';
import {renderScanShareClientHelper} from './gitbills-scan-og.mjs';
import {ACTION_COMMIT_SHA} from '../a2a.mjs';

export const GATE_PROTOCOL = 'gitbills-gate/1';
export const GATE_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const GATE_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': GATE_CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=60',
});
export const GATE_JSON_HEADERS = Object.freeze({
  ...GATE_HEADERS,
  'Content-Type': 'application/json; charset=utf-8',
});
export const GATE_SCRIPT_HEADERS = Object.freeze({
  'Content-Type': 'text/javascript; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'public, max-age=300',
});
export const GATE_SVG_HEADERS = Object.freeze({
  'Content-Type': 'image/svg+xml; charset=utf-8',
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Access-Control-Allow-Origin': '*',
  'Cache-Control': 'public, max-age=300',
});

const REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
const PAYEE_RE = /^(?:vp_[0-9a-f]{12}|[a-z][a-z0-9_-]{2,23})$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const KNOWN_PARAMS = new Set(['repo', 'payee', 'ref', 'pr', 'scan']);
// The decisions /badge/gate.svg and /og/gate.svg draw. reject_denounced_author is not one (W74-RT-06): these images are
// drawn from their query alone, so anyone could otherwise mint a red DENOUNCED shield, hosted here, for any repository
// or pull request. A denounced author's PR comment and repo-scan row carry no gate badge (gate-eval.mjs).
const GATE_DECISIONS = Object.freeze({
  reject_slop: {label: 'SLOP BLOCKED', color: '#dc2626', accent: '#991b1b'},
  pass_endorsed_pr: {label: 'ENDORSED PR', color: '#059669', accent: '#047857'},
  pass_maintainer_vouch: {label: 'ENDORSED PR', color: '#059669', accent: '#047857'},
  pass_vouched_td: {label: 'VOUCHED PR', color: '#059669', accent: '#047857'},
  pass_clean_pr_passport: {label: 'CLEAN PASSPORT', color: '#059669', accent: '#047857'},
  pass_refundable_bond: {label: 'BONDED PR', color: '#0284c7', accent: '#0369a1'},
  pass_maintainer: {label: 'MAINTAINER', color: '#0284c7', accent: '#0369a1'},
  pass_microtask_clean: {label: 'CLEAN TASK', color: '#059669', accent: '#047857'},
  pass_returning_contributor: {label: 'RETURNING DEV', color: '#059669', accent: '#047857'},
  pass_allowlisted_bot: {label: 'KNOWN BOT', color: '#0284c7', accent: '#0369a1'},
  needs_endorsement_or_bond: {label: 'CLEAN · VOUCH/BOND', color: '#d97706', accent: '#b45309'},
  revision_required_microtask: {label: 'NEEDS REVISION', color: '#d97706', accent: '#b45309'},
});
const PR_SHORT_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}#[1-9][0-9]{0,7}$/;
const PR_URL_RE = /^https:\/\/github\.com\/([A-Za-z0-9_.-]{1,39})\/([A-Za-z0-9_.-]{1,100})\/pull\/([1-9][0-9]{0,7})(?:\/(?:files|commits|checks))?\/?$/;
const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b|zcash|zatoshi|shielded/i;
const ACTION_SHA_RE = /^[0-9a-f]{40}$/;

const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));

// W74-RT-05: the fitzss/valun-open Action as every workflow the site recommends uses it: pinned to a full 40-hex commit
// SHA (ACTION_COMMIT_SHA, the commit of the client release's tag) with the version in a comment, never to a tag that can
// move. `actionSha` overrides the SHA (tests); anything but 40 lowercase hex digits never reaches the YAML, the
// release's own SHA is used instead. {sha, ref (what follows `uses:`), uses (the whole value, comment included)}.
export function valunActionPin(version, actionSha = ACTION_COMMIT_SHA) {
  const sha = typeof actionSha === 'string' && ACTION_SHA_RE.test(actionSha) ? actionSha : ACTION_COMMIT_SHA;
  const ref = `fitzss/valun-open@${sha}`;
  return {sha, ref, uses: `${ref} # v${version}`};
}

function invalidQuery() {
  throw new PilotError('invalid_query', 'Use owner/repo, a valid payee handle or participant ID, an optional referral handle, and an optional public GitHub PR reference.', 400);
}

function validRepo(v) {
  if (typeof v !== 'string' || !REPO_RE.test(v)) return false;
  return v.split('/').every(seg => seg !== '.' && seg !== '..');
}

function normalizePrQuery(v) {
  if (typeof v !== 'string' || v.length > 320 || /[\x00-\x1f\x7f\s]/.test(v)) return null;
  if (PR_SHORT_RE.test(v)) {
    const [repoPart] = v.split('#');
    return repoPart.split('/').every(seg => seg !== '.' && seg !== '..') ? v : null;
  }
  const m = PR_URL_RE.exec(v);
  if (m && m[1] !== '.' && m[1] !== '..' && m[2] !== '.' && m[2] !== '..') {
    return `${m[1]}/${m[2]}#${m[3]}`;
  }
  return null;
}

const WILD_EXHIBITS = Object.freeze([
  Object.freeze({
    id: 'rizq_ai_pr52',
    label: 'PR #52 · RIZQ AI Autonomous Bot (2026-12-03)',
    verdict: 'flagged',
    score: 20,
    rule: 'ai_tool_artifact_only + unverified_autonomous_agent_spam',
    detail: 'Claimed "Fixes #9 — Autonomous fix by RIZQ AI agent" with +1/-0 touching only .gitignore and 0 tests — blocked cold.',
  }),
  Object.freeze({
    id: 'rizq_ai_pr28',
    label: 'PR #28 · RIZQ AI Autonomous Bot',
    verdict: 'flagged',
    score: 60,
    rule: 'scratch_artifact_committed',
    detail: 'Bundled 3 issues and committed 109 lines of .aider.chat.history.md — caught cold.',
  }),
  Object.freeze({
    id: 'saladin_ai_pr32',
    label: 'PRs #32-#36 · Saladin AI (@Lacrib)',
    verdict: 'flagged',
    score: 55,
    rule: 'bot_solution_placeholder_committed',
    detail: 'Opened 5 rapid-fire PRs touching zero source files, dropping root SALADIN_SOLUTION_15.md stub.',
  }),
  Object.freeze({
    id: 'pioneer_pr29_31',
    label: 'PRs #29-#31 · @thanhthiencoder',
    verdict: 'clean',
    score: 100,
    rule: 'verified_clean_diff',
    detail: 'Unknown pioneer shipped 5,000-case fuzzers & 255-test Python/JS parity suites — all 3 merged cleanly.',
  }),
]);

function parseGateQuery(query) {
  let entries = [];
  if (!query) entries = [];
  else if (query instanceof URLSearchParams) entries = [...query.entries()];
  else if (typeof query === 'string') {
    if (query.length > 512) invalidQuery();
    entries = [...new URLSearchParams(query).entries()];
  } else if (typeof query === 'object' && !Array.isArray(query) && [Object.prototype, null].includes(Object.getPrototypeOf(query))) {
    entries = Object.entries(query).filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => [k, String(v)]);
  } else invalidQuery();

  const seen = new Set();
  let repo = null, payee = null, ref = null, pr = null, scan = null;
  for (const [k, raw] of entries) {
    if (!KNOWN_PARAMS.has(k) || seen.has(k)) invalidQuery();
    seen.add(k);
    const val = String(raw).trim();
    if (!val) continue;
    if (k === 'repo') { if (!validRepo(val)) invalidQuery(); repo = val; }
    if (k === 'payee') { if (!PAYEE_RE.test(val)) invalidQuery(); payee = val; }
    if (k === 'ref') { if (!HANDLE_RE.test(val)) invalidQuery(); ref = val; }
    if (k === 'pr') { const norm = normalizePrQuery(val); if (!norm) invalidQuery(); pr = norm; }
    if (k === 'scan') { if (!validRepo(val)) invalidQuery(); scan = val; }
  }
  return {repo, payee, ref, pr, scan};
}

export function buildGatePayload({query, client = 'valun==0.9.30', origin, isGitBillsHost = false, actionSha = ACTION_COMMIT_SHA} = {}) {
  const {repo, payee, ref, pr, scan} = parseGateQuery(query);
  const versionMatch = /^valun==([0-9]+\.[0-9]+\.[0-9]+)$/.exec(client);
  const version = versionMatch ? versionMatch[1] : '0.9.30';
  const action = valunActionPin(version, actionSha);
  const effectiveRepo = repo ?? 'example-org/example-repo';
  const effectivePayee = payee ?? 'valun-auditor';
  const cleanOrigin = (typeof origin === 'string' && /^https?:\/\/[^\s/]+$/i.test(origin.trim().replace(/\/+$/, '')))
    ? origin.trim().replace(/\/+$/, '')
    : (isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech');
  const brandLabel = isGitBillsHost ? 'GitBills PR Gate' : 'Valun PR Gate';

  const workflowYaml = [
    'name: Valun PR Gate',
    '',
    'on:',
    '  pull_request_target:',
    '    types: [opened, edited, synchronize, reopened]',
    '  issue_comment:',
    '    types: [created]',
    '',
    'permissions:',
    '  contents: read',
    '  pull-requests: write',
    '',
    'jobs:',
    '  gate:',
    "    if: github.event_name != 'issue_comment' || (github.event.issue.pull_request && (contains(github.event.comment.body, '/valun vouch') || contains(github.event.comment.body, '/gitbills vouch')))",
    '    runs-on: ubuntu-latest',
    '    steps:',
    `      - name: GitBills Deterministic Pre-Flight (${effectiveRepo})`,
    `        uses: ${action.uses}`,
    '        with:',
    "          mode: 'unified-gate'",
    `          payee: '${effectivePayee}'`,
    "          policy-mode: 'advisory'",
    "          fail-on-slop: 'true'",
    "          post-comment: 'true'",
  ].join('\n');

  // W74-RT-03: --repo only when the visitor named a repository. Without one, `gate init` reads the repository's own git
  // origin; the placeholder baked into the workflow's repository guard would skip the gate on every PR, and GitHub
  // reports a skipped job as a success.
  const initCommand = `npx --yes @fitzdoud/valun@${version} gate init${repo ? ` --repo ${repo}` : ''} --maintainer ${effectivePayee} --write`;
  const vouchCommand = `npx --yes @fitzdoud/valun@${version} endorse --to contributor-handle --purpose vouch_pr --target ${effectiveRepo}#1 --post ${cleanOrigin}`;
  const readmeBadgeMarkdown = `[![${brandLabel}](${cleanOrigin}/badge/gate.svg?decision=pass_clean_pr_passport&score=0&repo=${encodeURIComponent(effectiveRepo)})](${cleanOrigin}/gate?scan=${encodeURIComponent(effectiveRepo)})`;

  return {
    protocol: GATE_PROTOCOL,
    customized: Boolean(repo || payee),
    repo: effectiveRepo,
    payee: effectivePayee,
    referral: ref,
    initial_pr: pr,
    initial_scan: scan,
    client_version: version,
    action_ref: action.ref,
    fork_safe: true,
    executes_untrusted_pr_code: false,
    latency_target_ms: 50,
    init_command: initCommand,
    vouch_command: vouchCommand,
    readme_badge_markdown: readmeBadgeMarkdown,
    evaluate_endpoint: 'POST /pilot/v1/gate/evaluate',
    evaluate_url_endpoint: 'POST /pilot/v1/gate/evaluate-url',
    scan_repo_endpoint: 'POST /pilot/v1/gate/scan-repo',
    badge_svg_endpoint: 'GET /badge/gate.svg',
    og_svg_endpoint: 'GET /og/gate.svg',
    workflow_path: '.github/workflows/valun-pr-gate.yml',
    workflow_yaml: workflowYaml,
    caught_in_the_wild: WILD_EXHIBITS,
  };
}

export function renderGateClientScript() {
  return `'use strict';
(function () {
${renderScanShareClientHelper()}
  var form = document.getElementById('pr-url-form');
  var input = document.getElementById('pr-url-input');
  var btn = document.getElementById('pr-url-btn');
  var out = document.getElementById('gate-live-result');
  if (!form || !input || !out) return;

  function el(tag, text, cls) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function addCopyBlock(parent, heading, content) {
    parent.appendChild(el('h3', heading));
    var pre = document.createElement('pre');
    pre.appendChild(el('code', content));
    parent.appendChild(pre);
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      var cbtn = el('button', 'Copy', 'btn');
      cbtn.type = 'button';
      cbtn.addEventListener('click', function () {
        navigator.clipboard.writeText(content).then(function () {
          cbtn.textContent = 'Copied';
          setTimeout(function () { cbtn.textContent = 'Copy'; }, 1500);
        }).catch(function () {});
      });
      parent.appendChild(cbtn);
    }
  }

  function renderError(msg) {
    out.textContent = '';
    out.appendChild(el('p', msg, 'err'));
  }

  function renderResult(data) {
    out.textContent = '';
    var src = data.source || {};
    var verdict = data.slop_detected
      ? 'BLOCKED (AI Slop Detected)'
      : (data.pass ? 'FAST-TRACKED (' + data.decision + ')' : 'CLEAN DIFF (Needs Vouch or Bond)');
    out.appendChild(el('h3', verdict + ' — Score: ' + String(data.slop_score ?? 0) + '/100'));
    var ul = document.createElement('ul');
    if (src.repo && src.pr_number) {
      ul.appendChild(el('li', 'Pull request: ' + src.repo + '#' + src.pr_number + (src.author ? ' by @' + src.author : '') + (src.state ? ' (' + src.state + ')' : '')));
    }
    if (src.title) ul.appendChild(el('li', 'Title: ' + src.title));
    ul.appendChild(el('li', 'Decision: ' + String(data.decision) + ' · Action: ' + String(data.bond_action)));
    var paths = Array.isArray(data.changed_paths) && data.changed_paths.length ? data.changed_paths.join(', ') : 'none';
    ul.appendChild(el('li', 'Files: ' + paths + ' (+' + String(data.lines_added ?? 0) + '/-' + String(data.lines_removed ?? 0) + ', ' + String(data.added_test_assertions ?? 0) + ' test assertion(s))'));
    if (Array.isArray(data.slop_reasons) && data.slop_reasons.length) {
      ul.appendChild(el('li', 'Matched anti-slop rules: ' + data.slop_reasons.join(', ')));
    }
    if (Array.isArray(data.scope_reasons) && data.scope_reasons.length) {
      ul.appendChild(el('li', 'Scope notes: ' + data.scope_reasons.join(', ')));
    }
    if (data.endorsement && data.endorsement.chain_id) {
      ul.appendChild(el('li', 'Peer endorsement: ' + data.endorsement.chain_id + ' (@' + data.endorsement.endorser_handle + ' -> @' + data.endorsement.endorsee_handle + ')'));
    }
    ul.appendChild(el('li', 'Digests: diff ' + String(data.diff_sha256 || '').slice(0, 16) + '... · gate ' + String(data.gate_sha256 || '').slice(0, 16) + '... (' + String(data.slop_gate_protocol || 'valun-slop-gate/2') + ')'));
    out.appendChild(ul);
    if (src.repo && src.pr_number) {
      var shareSlug = src.repo + '#' + String(src.pr_number);
      var shareUrl = '';
      try {
        var u = new URL(window.location.href);
        u.searchParams.delete('scan');
        u.searchParams.set('pr', shareSlug);
        shareUrl = u.toString();
        if (window.history && typeof window.history.replaceState === 'function') {
          window.history.replaceState(null, '', u.pathname + u.search);
        }
      } catch (e) {}
      if (shareUrl && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        var sbtn = el('button', 'Copy Shareable Scorecard Link', 'btn');
        sbtn.type = 'button';
        sbtn.addEventListener('click', function () {
          navigator.clipboard.writeText(shareUrl).then(function () {
            sbtn.textContent = 'Copied Link';
            setTimeout(function () { sbtn.textContent = 'Copy Shareable Scorecard Link'; }, 1500);
          }).catch(function () {});
        });
        out.appendChild(sbtn);
      }
      if (!data.slop_detected && !data.pass) {
        var cleanAuthorHandle = String(src.author || '').toLowerCase().replace(/[^a-z0-9_-]/g, '');
        var vouchHref = '/circulate?purpose=vouch_pr&target=' + encodeURIComponent(shareSlug)
          + (/^[a-z][a-z0-9_-]{2,23}$/.test(cleanAuthorHandle) ? '&to=' + encodeURIComponent(cleanAuthorHandle) : '');
        var vlink = el('a', 'Vouch This PR ($0)', 'btn');
        vlink.setAttribute('href', vouchHref);
        out.appendChild(document.createTextNode(' '));
        out.appendChild(vlink);
      }
      var siteOrigin = (window.location && window.location.origin && /^https?:\\/\\//i.test(window.location.origin)) ? window.location.origin : 'https://valun.tech';
      var siteBrand = /(?:^|\\.)gitbills\\.com$/i.test((window.location && window.location.hostname) || '') ? 'GitBills PR Gate' : 'Valun PR Gate';
      // W74-RT-06: /badge/gate.svg draws no badge for a denounced author, so none is offered.
      if (String(data.decision || '') !== 'reject_denounced_author') {
        var prBadgeMd = '[![' + siteBrand + '](' + siteOrigin + '/badge/gate.svg?decision=' + encodeURIComponent(String(data.decision || 'needs_endorsement_or_bond'))
          + '&score=' + String(data.slop_score ?? 0) + '&repo=' + encodeURIComponent(String(src.repo)) + '&pr=' + String(src.pr_number)
          + ')](' + siteOrigin + '/gate?pr=' + encodeURIComponent(shareSlug) + ')';
        addCopyBlock(out, 'Embeddable PR Gate Badge Markdown', prBadgeMd);
      }
    }
    if (data.pr_comment) addCopyBlock(out, 'Ready-to-Post PR Scorecard Comment', data.pr_comment);
    if (data.workflow_yaml) addCopyBlock(out, 'Tailored .github/workflows/valun-gate.yml (Zero Checkout)', data.workflow_yaml);
  }

  function runCheck(prRef) {
    var val = String(prRef || '').trim();
    if (!val) {
      renderError('Enter a public GitHub PR URL (https://github.com/owner/repo/pull/123) or owner/repo#123.');
      return;
    }
    input.value = val;
    if (btn) btn.disabled = true;
    out.textContent = 'Reading public pull request diff (zero checkout)...';
    fetch('/pilot/v1/gate/evaluate-url', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({pr_url: val}),
    }).then(function (r) {
      return r.json().then(function (j) { return {ok: r.ok, status: r.status, body: j}; });
    }).then(function (res) {
      if (!res.ok) {
        renderError((res.body && res.body.message) ? res.body.message : ('Evaluation failed (HTTP ' + res.status + ').'));
      } else {
        renderResult(res.body);
      }
    }).catch(function () {
      renderError('Could not reach /pilot/v1/gate/evaluate-url.');
    }).finally(function () {
      if (btn) btn.disabled = false;
    });
  }

  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    runCheck(input.value);
  });

  var presets = document.querySelectorAll('[data-pr-preset]');
  for (var i = 0; i < presets.length; i++) {
    presets[i].addEventListener('click', function (ev) {
      runCheck(ev.currentTarget.getAttribute('data-pr-preset'));
    });
  }

  try {
    var initPr = new URLSearchParams(window.location.search).get('pr');
    if (initPr && initPr.trim()) {
      runCheck(initPr.trim());
    }
  } catch (e) {}

  var scanForm = document.getElementById('repo-scan-form');
  var scanInput = document.getElementById('repo-scan-input');
  var scanBtn = document.getElementById('repo-scan-btn');
  var scanOut = document.getElementById('gate-scan-result');

  function renderScanError(msg) {
    if (!scanOut) return;
    scanOut.textContent = '';
    scanOut.appendChild(el('p', msg, 'err'));
  }

  function renderScanResult(data) {
    if (!scanOut) return;
    scanOut.textContent = '';
    var sum = data.summary || {};
    scanOut.appendChild(el(
      'h3',
      String(data.repo || '') + ' — Scanned ' + String(sum.total_scanned ?? 0) + ' PR(s): '
        + String(sum.slop_flagged ?? 0) + ' Slop Flagged · ' + String(sum.clean_diffs ?? 0)
        + ' Clean (' + String(sum.external_prs ?? 0) + ' External) in ' + String(sum.elapsed_ms ?? 0) + 'ms',
    ));
    var shareUrl = '';
    try {
      var u = new URL(window.location.href);
      u.searchParams.delete('pr');
      u.searchParams.set('scan', String(data.repo || ''));
      shareUrl = u.toString();
      if (window.history && typeof window.history.replaceState === 'function') {
        window.history.replaceState(null, '', u.pathname + u.search);
      }
    } catch (e) {}
    if (shareUrl && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      var cbtn = el('button', 'Copy Shareable Queue Report Link', 'btn');
      cbtn.type = 'button';
      cbtn.addEventListener('click', function () {
        navigator.clipboard.writeText(shareUrl).then(function () {
          cbtn.textContent = 'Copied Queue Link';
          setTimeout(function () { cbtn.textContent = 'Copy Shareable Queue Report Link'; }, 1500);
        }).catch(function () {});
      });
      scanOut.appendChild(cbtn);
    }
    var prs = Array.isArray(data.prs) ? data.prs : [];
    if (!prs.length) {
      scanOut.appendChild(el('p', 'No matching pull requests found in this queue.'));
    } else {
      var list = document.createElement('ul');
      for (var k = 0; k < prs.length; k++) {
        (function (item) {
          var li = document.createElement('li');
          var statusText = item.slop_detected ? 'SLOP BLOCKED' : (item.pass ? 'FAST-TRACK' : 'CLEAN');
          li.appendChild(el('strong', '#' + String(item.pr_number) + ' · ' + statusText + ' (' + String(item.slop_score ?? 0) + '/100)'));
          li.appendChild(document.createTextNode(' — ' + String(item.title || '') + (item.author ? ' (@' + item.author + ')' : '') + ' · +' + String(item.lines_added ?? 0) + '/-' + String(item.lines_removed ?? 0) + ' '));
          if (Array.isArray(item.slop_reasons) && item.slop_reasons.length) {
            li.appendChild(el('code', item.slop_reasons.join(', ')));
            li.appendChild(document.createTextNode(' '));
          }
          var inspectBtn = el('button', 'Inspect PR', 'btn');
          inspectBtn.type = 'button';
          inspectBtn.addEventListener('click', function () {
            runCheck(String(data.repo || '') + '#' + String(item.pr_number));
            if (form && typeof form.scrollIntoView === 'function') form.scrollIntoView({behavior: 'smooth'});
          });
          li.appendChild(inspectBtn);
          if (!item.slop_detected && !item.pass && data.repo && item.pr_number) {
            var qAuthor = String(item.author || '').toLowerCase().replace(/[^a-z0-9_-]/g, '');
            var qTarget = String(data.repo) + '#' + String(item.pr_number);
            var qHref = '/circulate?purpose=vouch_pr&target=' + encodeURIComponent(qTarget)
              + (/^[a-z][a-z0-9_-]{2,23}$/.test(qAuthor) ? '&to=' + encodeURIComponent(qAuthor) : '');
            var qLink = el('a', 'Vouch ($0)', 'btn');
            qLink.setAttribute('href', qHref);
            li.appendChild(document.createTextNode(' '));
            li.appendChild(qLink);
          }
          list.appendChild(li);
        })(prs[k]);
      }
      scanOut.appendChild(list);
    }
    if (data.repo) {
      var scanOrigin = (window.location && window.location.origin && /^https?:\\/\\//i.test(window.location.origin)) ? window.location.origin : 'https://valun.tech';
      var scanBrand = /(?:^|\\.)gitbills\\.com$/i.test((window.location && window.location.hostname) || '') ? 'GitBills PR Gate' : 'Valun PR Gate';
      var shieldMd = '[![' + scanBrand + '](' + scanOrigin + '/badge/gate.svg?decision=pass_clean_pr_passport&score=0&repo='
        + encodeURIComponent(String(data.repo)) + ')](' + scanOrigin + '/gate?scan=' + encodeURIComponent(String(data.repo)) + ')';
      addCopyBlock(scanOut, 'Embeddable README.md / CONTRIBUTING.md Gate Shield', shieldMd);
      var share = gitbillsScanShare(data, scanOrigin, scanBrand === 'GitBills PR Gate');
      if (share) addCopyBlock(scanOut, 'Shareable Queue Scorecard (Markdown)', share.markdown_card);
    }
    if (data.workflow_yaml) addCopyBlock(scanOut, 'Tailored .github/workflows/valun-gate.yml for ' + String(data.repo || ''), data.workflow_yaml);
  }

  function runRepoScan(repoRef) {
    if (!scanForm || !scanInput || !scanOut) return;
    var val = String(repoRef || '').trim();
    if (!val) {
      renderScanError('Enter a public GitHub repository (owner/repo).');
      return;
    }
    scanInput.value = val;
    if (scanBtn) scanBtn.disabled = true;
    scanOut.textContent = 'Scanning recent public pull requests (zero checkout)...';
    fetch('/pilot/v1/gate/scan-repo', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({repo: val, limit: 8, state: 'open'}),
    }).then(function (r) {
      return r.json().then(function (j) { return {ok: r.ok, status: r.status, body: j}; });
    }).then(function (res) {
      if (!res.ok) {
        renderScanError((res.body && res.body.message) ? res.body.message : ('Repo scan failed (HTTP ' + res.status + ').'));
      } else {
        renderScanResult(res.body);
      }
    }).catch(function () {
      renderScanError('Could not reach /pilot/v1/gate/scan-repo.');
    }).finally(function () {
      if (scanBtn) scanBtn.disabled = false;
    });
  }

  if (scanForm && scanInput) {
    scanForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      runRepoScan(scanInput.value);
    });
    var scanPresets = document.querySelectorAll('[data-repo-scan-preset]');
    for (var j = 0; j < scanPresets.length; j++) {
      scanPresets[j].addEventListener('click', function (ev) {
        runRepoScan(ev.currentTarget.getAttribute('data-repo-scan-preset'));
      });
    }
    try {
      var initScan = new URLSearchParams(window.location.search).get('scan');
      if (initScan && initScan.trim()) {
        runRepoScan(initScan.trim());
      }
    } catch (e) {}
  }
})();
`;
}

export function renderGatePage(payload, {isGitBillsHost = false, valunShell = false, origin, underwriterScorecard = null} = {}) {
  // valun.tech/gate wears Valun's chrome and same-origin paths; /gitbills/gate and every GitBills host keep GitBills'.
  const valun = valunShell === true && !isGitBillsHost;
  const prefix = isGitBillsHost || valun ? '' : '/gitbills';
  const pagePath = `${prefix}/gate`;
  const scriptPath = `${prefix}/gate.js`;
  const home = isGitBillsHost || valun ? '/' : '/gitbills';
  const header = valun
    ? `<header class="top">
    <a class="brand" href="/">Valun</a>
    <nav aria-label="Main">${productNav('/gate')}</nav>
  </header>`
    : `<header class="top">
    <a class="brand" href="${home}">GitBills</a>
    <nav aria-label="Main">
      <a href="${prefix}/triage">Triage</a> ·
      <a href="${prefix}/study">Study</a> ·
      <a href="${prefix}/check">Diff X-Ray</a> ·
      <a href="${prefix}/demo">Live Combine</a> ·
      <a href="${prefix}/specialists">Specialists</a> ·
      <a href="${prefix}/claim">Claim Credits</a> ·
      <a href="${prefix}/probe">Probes</a> ·
      <a href="${pagePath}" aria-current="page">PR Gate</a>
    </nav>
  </header>`;
  const cleanOrigin = (typeof origin === 'string' && /^https?:\/\/[^\s/]+$/i.test(origin.trim().replace(/\/+$/, '')))
    ? origin.trim().replace(/\/+$/, '')
    : (isGitBillsHost ? 'https://gitbills.com' : 'https://valun.tech');
  const ogParams = new URLSearchParams();
  if (payload.initial_pr) {
    const [prRepo, prNum] = payload.initial_pr.split('#');
    if (prRepo) ogParams.set('repo', prRepo);
    if (prNum) ogParams.set('pr', prNum);
  } else if (payload.initial_scan) {
    ogParams.set('repo', payload.initial_scan);
  } else if (payload.repo && payload.repo !== 'example-org/example-repo') {
    ogParams.set('repo', payload.repo);
  }
  const ogImageUrl = isGitBillsHost
    ? `${cleanOrigin}/og/gitbills.png`
    : `${cleanOrigin}/og/gate.svg${ogParams.toString() ? `?${ogParams.toString()}` : ''}`;
  const twitterImageUrl = `${cleanOrigin}/${isGitBillsHost ? 'og/gitbills.png' : 'gitbills-gate-og.png'}`;
  const brandName = valun ? 'Valun' : 'GitBills';
  const canonicalUrl = `${cleanOrigin}${pagePath}`;
  const ogTitle = `${brandName} PR Gate — Block AI PR Slop in 0.41ms Median (0 of 30 Merged PRs Flagged)`;
  const ogDesc = 'Fork-safe zero-checkout PR gate benchmarked on 60 real PRs across 20 OSS repos: 0 of 30 merged PRs flagged, 0.41ms median, commit-pinned /valun vouch, and closed-loop underwriter scorecards.';

  const exhibitsHtml = payload.caught_in_the_wild.map(ex => `
    <li>
      <strong>${esc(ex.label)}</strong> · Score: <code>${ex.score}/100</code> (${esc(ex.verdict.toUpperCase())} · <code>${esc(ex.rule)}</code>)
      <br><span>${esc(ex.detail)}</span>
    </li>`).join('\n');

  const scorecardRows = underwriterScorecard
    ? [
      ...(underwriterScorecard.independent?.underwriters || []),
      ...(underwriterScorecard.operator_and_team?.underwriters || []),
      ...(underwriterScorecard.unknown?.underwriters || []),
    ].filter(u => !FORBIDDEN.test(String(u?.underwriter_handle || ''))).slice(0, 10)
    : [];
  const scorecardSummary = underwriterScorecard?.summary
    ? `${underwriterScorecard.summary.underwriter_count} underwriters · ${underwriterScorecard.summary.total_vouches} vouches · ${underwriterScorecard.summary.total_merged}/${underwriterScorecard.summary.total_resolved} merged · ${underwriterScorecard.summary.total_verified_slop_defaults} verified slop defaults`
    : 'Live JSON scorecard at /pilot/v1/endorse/scorecard';
  const scorecardRowsHtml = scorecardRows.length
    ? scorecardRows.map(u => `<tr><td><code>@${esc(u.underwriter_handle)}</code></td><td>${esc(u.evidence_group)}</td><td>${u.vouch_count} (${u.active_vouch_count} active)</td><td>${u.merge_rate_pct === null ? 'unrated' : `${esc(u.merge_rate_pct)}% (${u.outcomes.merged}/${u.outcomes.resolved} · ${u.distinct_repos ?? 0} repos)`}</td><td>${u.verified_default_rate_pct === null ? 'unrated' : `${esc(u.verified_default_rate_pct)}% (${u.realized_default_bps ?? 0} bps)`}</td><td><code>${esc(u.circuit_breaker_status || 'active')}</code> (${esc(u.vouch_capacity_multiplier ?? 1)}x)</td>${valun ? `<td>${u.par_pricing?.face_weighted_pct_display ? `${esc(u.par_pricing.face_weighted_pct_display)} (${esc(u.par_pricing.par_status)})` : 'unpriced'}</td>` : ''}</tr>`).join('')
    : `<tr><td colspan="${valun ? 7 : 6}">No PR underwriters recorded yet. Every signed vouch closes the loop when a PR merges, closes neutrally, or fails a verified diff check.</td></tr>`;
  const scorecardHtml = `
    <section class="card" aria-labelledby="underwriter-scorecard-head">
      <h2 id="underwriter-scorecard-head">${valun ? 'Closed-Loop PR Underwriter Scorecards (Agent Acceptance Houses)' : 'Closed-Loop PR Underwriter Scorecards (Reviewer Track Record)'}</h2>
      <p>Every signed PR vouch tracks its live outcome (<code>merged</code>, <code>closed_unmerged</code>, verified <code>slop_rejected</code>, or 14-day <code>post_merge_reverted</code>). Self-attestation of merged outcomes is refused, and an automatic circuit breaker suspends underwriters exceeding <code>2,200 bps</code> faults at <code>&gt;= 25</code> resolved PRs. ${esc(scorecardSummary)}.</p>
      <div class="table-wrap"><table class="plain"><thead><tr><th scope="col">Underwriter</th><th scope="col">Group</th><th scope="col">Vouches</th><th scope="col">Merge Rate</th><th scope="col">Fault Rate (bps)</th><th scope="col">Circuit Breaker</th>${valun ? '<th scope="col">Par Pricing</th>' : ''}</tr></thead><tbody>${scorecardRowsHtml}</tbody></table></div>
      <p>Live JSON API: <a href="/pilot/v1/endorse/scorecard"><code>/pilot/v1/endorse/scorecard</code></a> · Record signed outcome: <code>POST /pilot/v1/endorse/outcome</code>${valun ? ' · Full ledger at <a href="/circulate">/circulate</a>' : ''}.</p>
    </section>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="${esc(GATE_CSP)}">
  <meta name="referrer" content="no-referrer">
  <meta name="description" content="${esc(ogDesc)}">
  <link rel="canonical" href="${esc(canonicalUrl)}">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="${brandName}">
  <meta property="og:url" content="${esc(canonicalUrl)}">
  <meta property="og:title" content="${esc(ogTitle)}">
  <meta property="og:description" content="${esc(ogDesc)}">
  <meta property="og:image" content="${esc(ogImageUrl)}">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="${esc(brandName)} PR Gate: deterministic anti-slop pre-flight, commit-pinned /valun vouch, and live underwriter scorecards.">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="${esc(ogTitle)}">
  <meta name="twitter:description" content="${esc(ogDesc)}">
  <meta name="twitter:image" content="${esc(twitterImageUrl)}">
  <title>Block AI PR Slop in &lt;1.2ms · ${brandName} PR Gate</title>
  <link rel="stylesheet" href="/site.css">
  <link rel="stylesheet" href="/loop.css">
</head>
<body>
  <a class="skip" href="#main">Skip to content</a>
  ${header}
  <main id="main" class="wrap">
    <p class="eyebrow">Fork-Safe GitHub Action · Zero Untrusted Code Execution · Commit-Pinned Vouching</p>
    <h1>Block AI PR Slop in &lt;1.2ms. Fast-Track Vouched Newcomers.</h1>
    <p class="lede">Flag <code>.gitignore +1</code> bot PRs, <code>.aider*</code> history dumps, and root stub files without running untrusted code — while letting collaborators fast-track clean newcomers with a 1-click <strong>Vouch This PR ($0)</strong> link or commit-pinned <code>/valun vouch</code> comment.</p>

    <section class="card" aria-labelledby="live-try-head">
      <h2 id="live-try-head">Test Any Public GitHub PR Live (&lt;1s, Zero Checkout)</h2>
      <p>Paste any public pull request URL or <code>owner/repo#number</code> below (or link via <code>?pr=owner/repo#123</code>) to run deterministic <code>valun-slop-gate/2</code> scoring. Benchmarked read-only on 60 real PRs across 20 OSS repos: <strong>0 of 30 merged PRs flagged</strong>, <strong>0.41ms median</strong>, <strong>160/160</strong> byte-identical <code>gate_sha256</code> across server, JS, and Python.</p>
      <form id="pr-url-form" method="GET" action="${pagePath}">
        <label for="pr-url-input">Public GitHub Pull Request URL or owner/repo#number</label>
        <input id="pr-url-input" name="pr_url" type="text" maxlength="320" placeholder="https://github.com/owner/repo/pull/123 or owner/repo#123" value="${esc(payload.initial_pr ?? '')}">
        <button id="pr-url-btn" class="btn" type="submit">Run Live Anti-Slop Check</button>
      </form>
      <p>Instant live examples:
        <button class="btn" type="button" data-pr-preset="crewAIInc/crewAI#5951">crewAI #5951 (CLAUDE md Slop)</button>
        <button class="btn" type="button" data-pr-preset="astral-sh/uv#23505">astral-sh/uv #23505 (Outside Newcomer · Clean)</button>
        <button class="btn" type="button" data-pr-preset="modelcontextprotocol/typescript-sdk#3065">MCP TS SDK #3065 (69.6 KiB · Clean)</button>
        <button class="btn" type="button" data-pr-preset="fitzss/valun-open#52">valun-open #52 (Wild Bot Slop)</button>
      </p>
      <div id="gate-live-result" aria-live="polite"></div>
    </section>

    <section class="card" aria-labelledby="scan-queue-head">
      <h2 id="scan-queue-head">Scan Any Public Repo's Open PR Queue (Last 8 PRs, Zero Checkout)</h2>
      <p>Enter any public <code>owner/repo</code> (or share <code>?scan=owner/repo</code>) to score its latest open pull requests in parallel with zero fork code execution and zero login.</p>
      <form id="repo-scan-form" method="GET" action="${pagePath}">
        <label for="repo-scan-input">Public GitHub Repository (owner/repo)</label>
        <input id="repo-scan-input" name="scan" type="text" maxlength="140" placeholder="owner/repo" value="${esc(payload.initial_scan ?? '')}">
        <button id="repo-scan-btn" class="btn" type="submit">Scan Open PR Queue</button>
      </form>
      <p>Instant live queues:
        <button class="btn" type="button" data-repo-scan-preset="continuedev/continue">continuedev/continue</button>
        <button class="btn" type="button" data-repo-scan-preset="biomejs/biome">biomejs/biome</button>
        <button class="btn" type="button" data-repo-scan-preset="astral-sh/uv">astral-sh/uv</button>
        <button class="btn" type="button" data-repo-scan-preset="fitzss/valun-open">fitzss/valun-open</button>
      </p>
      <div id="gate-scan-result" aria-live="polite"></div>
    </section>

    <section class="card" aria-labelledby="gen-head">
      <h2 id="gen-head">Add the PR Gate to Your Repo in 30 Seconds</h2>
      <form method="GET" action="${pagePath}">
        <label for="gate-repo">GitHub Repository (owner/repo)</label>
        <input id="gate-repo" name="repo" type="text" maxlength="140" value="${esc(payload.repo)}" required>
        <label for="gate-payee">Maintainer Handle</label>
        <input id="gate-payee" name="payee" type="text" maxlength="24" value="${esc(payload.payee)}" required>
        ${payload.referral ? `<input type="hidden" name="ref" value="${esc(payload.referral)}">` : ''}
        <button class="btn" type="submit">Customize Workflow</button>
      </form>
      <h3>One-Line Repo Init (Unified Endorsement + Anti-Slop Gate)</h3>
      <pre><code>${esc(payload.init_command)}</code></pre>
      <h3>Peer PR Endorsement (Zero-Cash Vouch or Native <code>/valun vouch</code> PR Comment)</h3>
      <pre><code>${esc(payload.vouch_command)}</code></pre>
      <h3>Embeddable <code>README.md</code> / <code>CONTRIBUTING.md</code> Shield</h3>
      <pre><code>${esc(payload.readme_badge_markdown)}</code></pre>
      <h3>Generated <code>${esc(payload.workflow_path)}</code></h3>
      <pre><code>${esc(payload.workflow_yaml)}</code></pre>
      <p>Live evaluation API: <code>${esc(payload.evaluate_endpoint)}</code> · <code>${esc(payload.evaluate_url_endpoint)}</code> · <code>${esc(payload.scan_repo_endpoint)}</code> · <code>${esc(payload.badge_svg_endpoint)}</code>${valun ? ' · <a href="/circulate">Endorse &amp; Circulate</a> · <a href="/bond">Bonded PRs</a> · <a href="/tasks">Micro-Tasks</a>' : ''}</p>
    </section>
${scorecardHtml}

    <section class="card" aria-labelledby="wild-head">
      <h2 id="wild-head">Caught Live on fitzss/valun-open</h2>
      <ul>${exhibitsHtml}</ul>
    </section>
    <p class="provenance">${GATE_PROTOCOL}</p>
  </main>
  <script src="${scriptPath}" defer></script>
</body>
</html>`;
}

export function createGateResponse(query, {isGitBillsHost = false, valunShell = false, origin, format = 'html', client = 'valun==0.9.30', underwriterScorecard = null, actionSha = ACTION_COMMIT_SHA} = {}) {
  try {
    if (!['html', 'json'].includes(format)) invalidQuery();
    const payload = buildGatePayload({query, client, origin, isGitBillsHost, actionSha});
    if (underwriterScorecard) payload.underwriter_scorecard = underwriterScorecard;
    return {
      status: 200,
      headers: format === 'json' ? GATE_JSON_HEADERS : GATE_HEADERS,
      json: payload,
      body: format === 'json' ? JSON.stringify(payload) : renderGatePage(payload, {isGitBillsHost, valunShell, origin, underwriterScorecard}),
    };
  } catch (err) {
    if (err?.status !== 400) throw err;
    const json = {error: 'invalid_query', message: 'Provide a valid owner/repo, maintainer handle, and optional referral handle.'};
    return {
      status: 400,
      headers: format === 'json' ? GATE_JSON_HEADERS : GATE_HEADERS,
      json,
      body: format === 'json'
        ? JSON.stringify(json)
        : `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Invalid gate query</title></head><body><main><h1>Invalid gate query</h1><p>${esc(json.message)}</p></main></body></html>`,
    };
  }
}

const BADGE_PARAMS = new Set(['decision', 'score', 'repo', 'pr']);

function parseGateBadgeParams(query) {
  let entries = [];
  if (!query) entries = [];
  else if (query instanceof URLSearchParams) entries = [...query.entries()];
  else if (typeof query === 'string') {
    if (query.length > 512) invalidQuery();
    entries = [...new URLSearchParams(query).entries()];
  } else invalidQuery();

  const seen = new Set();
  let decision = 'pass_clean_pr_passport';
  let hasScore = false;
  let scoreNum = 0;
  let repo = 'public/repo';
  let pr = null;

  for (const [k, raw] of entries) {
    if (!BADGE_PARAMS.has(k) || seen.has(k)) invalidQuery();
    seen.add(k);
    const val = String(raw).trim();
    if (!val) continue;
    if (k === 'decision') {
      if (!Object.hasOwn(GATE_DECISIONS, val)) invalidQuery();
      decision = val;
    } else if (k === 'score') {
      if (!/^[0-9]{1,3}$/.test(val)) invalidQuery();
      const n = Number(val);
      if (n < 0 || n > 100) invalidQuery();
      scoreNum = n;
      hasScore = true;
    } else if (k === 'repo') {
      if (!validRepo(val)) invalidQuery();
      repo = val;
    } else if (k === 'pr') {
      if (!/^[1-9][0-9]{0,7}$/.test(val)) invalidQuery();
      pr = val;
    }
  }
  if (!hasScore) scoreNum = decision === 'reject_slop' ? 80 : 0;
  if (decision === 'reject_slop' && scoreNum < 50) invalidQuery();
  if (decision !== 'reject_slop' && scoreNum >= 50) invalidQuery();
  const meta = GATE_DECISIONS[decision];
  const target = pr ? `${repo}#${pr}` : repo;
  return {decision, meta, score: scoreNum, repo, pr, target};
}

export function renderGateBadgeSvg(query, {isGitBillsHost = false} = {}) {
  const {meta, score} = parseGateBadgeParams(query);
  const left = isGitBillsHost ? 'gitbills gate preview' : 'valun gate preview';
  const right = `${meta.label} · ${score}/100`;
  const leftW = isGitBillsHost ? 124 : 114;
  const rightW = Math.max(96, right.length * 7 + 16);
  const totalW = leftW + rightW;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="20" role="img" aria-label="${esc(left)}: ${esc(right)}">`
    + `<title>${esc(left)}: ${esc(right)}</title>`
    + `<linearGradient id="g" x2="0" y2="100%"><stop offset="0" stop-color="#fff" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>`
    + `<clipPath id="r"><rect width="${totalW}" height="20" rx="3" fill="#fff"/></clipPath>`
    + `<g clip-path="url(#r)"><rect width="${leftW}" height="20" fill="#1e293b"/><rect x="${leftW}" width="${rightW}" height="20" fill="${meta.color}"/><rect width="${totalW}" height="20" fill="url(#g)"/></g>`
    + `<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">`
    + `<text x="${Math.round(leftW / 2)}" y="14">${esc(left)}</text>`
    + `<text x="${leftW + Math.round(rightW / 2)}" y="14" font-weight="bold">${esc(right)}</text>`
    + `</g></svg>`;
}

export function renderGateOgSvg(query, {isGitBillsHost = false} = {}) {
  const {meta, score, target} = parseGateBadgeParams(query);
  const clippedTarget = target.length > 52 ? `${target.slice(0, 49)}...` : target;
  const brandUpper = isGitBillsHost ? 'GITBILLS PR GATE' : 'VALUN PR GATE';
  const ariaBrand = isGitBillsHost ? 'GitBills PR Gate' : 'Valun PR Gate';
  const footerHost = isGitBillsHost ? 'gitbills.com/gate' : 'valun.tech/gate';
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="${ariaBrand} Preview Scorecard">`
    + `<rect width="1200" height="630" fill="#0f172a"/>`
    + `<rect x="48" y="48" width="1104" height="534" rx="24" fill="#1e293b" stroke="${meta.color}" stroke-width="4"/>`
    + `<text x="96" y="132" fill="#94a3b8" font-family="system-ui,-apple-system,sans-serif" font-size="28" font-weight="600">${brandUpper} · PREVIEW SCORECARD (ZERO-CHECKOUT)</text>`
    + `<text x="96" y="232" fill="#f8fafc" font-family="system-ui,-apple-system,sans-serif" font-size="54" font-weight="700">${esc(clippedTarget)}</text>`
    + `<rect x="96" y="276" width="440" height="72" rx="14" fill="${meta.color}"/>`
    + `<text x="316" y="323" text-anchor="middle" fill="#ffffff" font-family="system-ui,-apple-system,sans-serif" font-size="34" font-weight="700">${esc(meta.label)} · ${score}/100</text>`
    + `<text x="96" y="424" fill="#cbd5e1" font-family="system-ui,-apple-system,sans-serif" font-size="28">Benchmarked on 60 real PRs across 20 OSS repos: 0 of 30 merged PRs flagged · 0.41ms median</text>`
    + `<text x="96" y="518" fill="#64748b" font-family="monospace" font-size="24">${footerHost} · valun-slop-gate/2 + valun-gate/1 · Zero untrusted code execution</text>`
    + `</svg>`;
}

const BADGE_ERR_HEADERS = Object.freeze({
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Access-Control-Allow-Origin': '*',
});

export function createGateBadgeResponse(query, {isGitBillsHost = false} = {}) {
  try {
    return {status: 200, headers: GATE_SVG_HEADERS, body: renderGateBadgeSvg(query, {isGitBillsHost})};
  } catch (err) {
    if (err?.status !== 400) throw err;
    return {status: 400, headers: BADGE_ERR_HEADERS, body: JSON.stringify({error: 'invalid_query', message: 'Invalid or contradictory badge preview parameters.'})};
  }
}

export function createGateOgResponse(query, {isGitBillsHost = false} = {}) {
  try {
    return {status: 200, headers: GATE_SVG_HEADERS, body: renderGateOgSvg(query, {isGitBillsHost})};
  } catch (err) {
    if (err?.status !== 400) throw err;
    return {status: 400, headers: BADGE_ERR_HEADERS, body: JSON.stringify({error: 'invalid_query', message: 'Invalid or contradictory preview card parameters.'})};
  }
}
