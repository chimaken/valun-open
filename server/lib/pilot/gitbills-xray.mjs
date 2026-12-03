// Static, bounded manifest inspection. No installs, command execution or state writes.
import {PilotError} from './core.mjs';
import {billList} from './bills.mjs';
import {counterList} from './discovery.mjs';

export const XRAY_PROTOCOL = 'gitbills-xray/1';
export const XRAY_CSP = "default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
export const XRAY_HEADERS = Object.freeze({
  'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': XRAY_CSP,
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
});
export const MANIFEST_KINDS = Object.freeze(['package_json', 'pyproject_toml', 'requirements_txt', 'cargo_toml', 'mcp_config']);
export const SEAM_CATEGORIES = Object.freeze(['mcp_and_agent', 'parser_and_schema', 'http_and_transport', 'auth_and_signing', 'core_and_runtime']);
export const MAX_MANIFEST_CHARS = 32_768;
export const MAX_DEPS = 60;
export const REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
export const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
export const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const FORBIDDEN_ALL = new RegExp(FORBIDDEN_RE.source, 'gi');
const INERT = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/gu;
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const invalid = () => { throw new PilotError('invalid_field', 'Use a supported manifest, a bounded snippet, an owner/repository name and an optional public referral handle.', 400); };
const failFetch = () => { throw new PilotError('repo_unavailable', 'Repository manifests could not be read. Paste a manifest to continue.', 502); };

// Each scanner advances monotonically. In particular, unmatched '<' characters
// and incomplete key blocks cannot cause repeated scans of the remaining input.
function stripTags(text) {
  const out = [];
  let start = 0;
  while (start < text.length) {
    const left = text.indexOf('<', start);
    if (left < 0) { out.push(text.slice(start)); break; }
    out.push(text.slice(start, left));
    const right = text.indexOf('>', left + 1);
    if (right < 0) break;
    start = right + 1;
  }
  return out.join('');
}

/** Display-only text: never use a redacted value as a request destination. */
export function safeXrayText(value) {
  if (typeof value !== 'string') return '';
  let text = stripTags(value.slice(0, MAX_MANIFEST_CHARS).normalize('NFKC').replace(INERT, ''));
  const pem = /-----BEGIN [A-Z0-9 ]{0,64}KEY-----/gi;
  const pieces = [];
  let start = 0, match;
  while ((match = pem.exec(text))) {
    pieces.push(text.slice(start, match.index), '[REDACTED]');
    const end = text.indexOf('-----END ', pem.lastIndex);
    const close = end < 0 ? -1 : text.indexOf('-----', end + 9);
    start = close < 0 ? text.length : close + 5;
    pem.lastIndex = start;
  }
  pieces.push(text.slice(start));
  text = pieces.join('')
    .replace(/(?:sk_live_|gh[pousr]_|github_pat_|vpa_|vpo_|vpe_|sk-ant-|sk-proj-|sk-)[A-Za-z0-9_-]+/gi, '[REDACTED]')
    .replace(/AKIA[A-Z0-9]+/gi, '[REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]');
  // Also remove values assigned to conventional credential fields, even when
  // their value has no recognizable provider prefix.
  const fields = /\b(?:api[_-]?key|access[_-]?key|secret|password|authorization|access_token|token)["']?\s*[:=]\s*/gi;
  const cleaned = [];
  start = 0;
  while ((match = fields.exec(text))) {
    const from = fields.lastIndex, quote = text[from];
    let end = from;
    if (quote === '"' || quote === "'") {
      end++;
      while (end < text.length) {
        if (text[end] === '\\') { end += 2; continue; }
        if (text[end++] === quote) break;
      }
    } else {
      while (end < text.length && !/[\s,;&}]/.test(text[end])) end++;
    }
    cleaned.push(text.slice(start, from), '"[REDACTED]"');
    start = Math.min(end, text.length);
    fields.lastIndex = start;
  }
  cleaned.push(text.slice(start));
  return cleaned.join('').replace(FORBIDDEN_ALL, '[omitted]').slice(0, MAX_MANIFEST_CHARS);
}
const xml = value => safeXrayText(value).replace(/[&<>"']/g,
  c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;'}[c]));
const lineText = (value, max = 180) => safeXrayText(value).slice(0, max);
const md = value => lineText(value).replace(/[\\`*_[\]{}|]/g, '\\$&');

function validRepo(repo) {
  if (repo === null || repo === undefined) return null;
  if (typeof repo !== 'string' || repo.length > 140 || !REPO_RE.test(repo)
      || repo.split('/').some(part => part === '.' || part === '..')) invalid();
  return repo;
}
function validRef(ref) {
  if (ref === null || ref === undefined) return null;
  if (typeof ref !== 'string' || !HANDLE_RE.test(ref) || safeXrayText(ref) !== ref) invalid();
  return ref;
}
function validOrigin(origin) {
  if (typeof origin !== 'string' || origin.length > 256 || safeXrayText(origin) !== origin) invalid();
  let url;
  try { url = new URL(origin); } catch { invalid(); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash
      || url.pathname !== '/' || (origin !== url.origin && origin !== url.origin + '/')
      || !/^[a-z0-9.-]+$/i.test(url.hostname)) invalid();
  return url.origin;
}

const BOUNDARIES = Object.freeze({
  mcp_and_agent: Object.freeze({label: 'MCP & Agents', priority: 'high', specialty: 'mcp', target: 'mcp_endpoint',
    hazard: 'Untrusted tool results or prompt content can cross an instruction boundary.',
    names: ['@modelcontextprotocol/sdk', 'mcp', 'fastmcp', 'langchain', 'openai', 'anthropic', 'ai', 'autogen', 'crewai']}),
  parser_and_schema: Object.freeze({label: 'Parsers & Schemas', priority: 'high', specialty: 'fuzz', target: 'parser_spec',
    hazard: 'Parsers can disagree across runtimes on numbers, duplicate keys and unexpected fields.',
    names: ['zod', 'ajv', 'pydantic', 'yaml', 'pyyaml', 'toml', 'tomli', 'xml2js', 'lxml', 'marked', 'cheerio', 'serde', 'serde_json', 'openapi', 'jsonschema']}),
  http_and_transport: Object.freeze({label: 'HTTP & Transport', priority: 'high', specialty: 'openapi', target: 'openapi_url',
    hazard: 'Redirects can leak credentials or cross an approved host boundary into internal services.',
    names: ['axios', 'node-fetch', 'undici', 'httpx', 'requests', 'aiohttp', 'ws', 'express', 'fastify', 'fastapi', 'reqwest', 'hyper']}),
  auth_and_signing: Object.freeze({label: 'Auth & Signing', priority: 'medium', specialty: 'fuzz', target: 'webhook_contract',
    hazard: 'Signature canonicalization and replay handling can disagree between sender and receiver.',
    names: ['jose', 'jsonwebtoken', 'pyjwt', 'oauth', 'passport', 'secp256k1', 'noble', 'ed25519', 'hmac', 'stripe', 'svix']}),
  core_and_runtime: Object.freeze({label: 'Core & Runtime', priority: 'standard', specialty: 'sarif', target: 'parser_spec',
    hazard: 'Dependency changes can alter runtime assumptions; review changes and pin regression cases.', names: []}),
});
function categoryFor(name, ecosystem) {
  if (ecosystem === 'mcp') return 'mcp_and_agent';
  const normalized = name.toLowerCase().replaceAll('_', '-');
  for (const key of SEAM_CATEGORIES) {
    for (const name of BOUNDARIES[key].names) {
      const candidate = name.replaceAll('_', '-');
      if (normalized === candidate || normalized.startsWith(candidate + '-')
          || normalized.startsWith('@' + candidate + '/') || normalized.startsWith('@' + candidate + '-')
          || (candidate === '@modelcontextprotocol/sdk' && normalized.startsWith('@modelcontextprotocol/'))) return key;
    }
  }
  return 'core_and_runtime';
}

const manifest = (manifest_kind, manifest_text) => Object.freeze({manifest_kind, manifest_text});
const preset = (title, description, manifests) => Object.freeze({title, description, manifests: Object.freeze(manifests)});
export const PRESETS = Object.freeze({
  mcp_agent_stack: preset('MCP agent stack', 'An assistant service with tools, structured output and external requests.', [
    manifest('package_json', JSON.stringify({dependencies: {'@modelcontextprotocol/sdk': '^1.0', openai: '^4.0', zod: '^3.0', undici: '^6.0', jose: '^5.0', pino: '^9.0'}})),
    manifest('mcp_config', JSON.stringify({mcpServers: {docs: {command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', './docs']}}})),
  ]),
  dual_runtime_sdk: preset('Dual runtime SDK', 'A Python client and Rust service sharing structured data and HTTP contracts.', [
    manifest('pyproject_toml', '[project]\nname = "client-sdk"\ndependencies = ["pydantic>=2", "httpx>=0.27", "pyyaml>=6", "openai>=1", "tenacity>=8"]\n'),
    manifest('cargo_toml', '[dependencies]\nserde = { version = "1", features = ["derive"] }\nserde_json = "1"\nreqwest = "0.12"\ntokio = "1"\n'),
  ]),
  webhook_api_service: preset('Webhook API service', 'An API receiving signed events, validating payloads and delivering follow-up requests.', [
    manifest('package_json', JSON.stringify({dependencies: {fastify: '^5', stripe: '^17', svix: '^1', ajv: '^8', axios: '^1', pino: '^9'}, devDependencies: {vitest: '^2'}})),
  ]),
});

function jsonObject(text) {
  let value;
  try { value = JSON.parse(text); } catch { invalid(); }
  if (!plain(value)) invalid();
  return value;
}

// A deliberately small TOML reader: comments, quoted strings, sections and
// balanced multi-line arrays/inline tables. It never evaluates expressions.
function tomlStatements(text) {
  const statements = [], parts = [];
  let quote = '', depth = 0, braces = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (quote[0] === '"' && c === '\\') { parts.push(c, text[++i] ?? ''); continue; }
      if (text.startsWith(quote, i)) { parts.push(quote); i += quote.length - 1; quote = ''; }
      else parts.push(c);
      continue;
    }
    if (c === '#' ) { while (i < text.length && text[i] !== '\n') i++; }
    else if (c === '"' || c === "'") {
      quote = text.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
      parts.push(quote); i += quote.length - 1; continue;
    } else if (c === '[') depth++;
    else if (c === ']') depth--;
    else if (c === '{') braces++;
    else if (c === '}') braces--;
    if (depth < 0 || braces < 0) invalid();
    if ((text[i] === '\n' || i === text.length) && depth === 0 && braces === 0) {
      const statement = parts.join('').trim();
      if (statement) statements.push(statement);
      parts.length = 0;
    } else parts.push(text[i] ?? '');
  }
  if (quote || depth || braces) invalid();
  if (parts.length) statements.push(parts.join('').trim());
  return statements;
}
function unquote(text) {
  const value = text.trim();
  if (value[0] === '"') { try { return JSON.parse(value); } catch { return value.slice(1, -1); } }
  return value[0] === "'" ? value.slice(1, -1) : value;
}
function sectionParts(text) {
  const parts = [];
  let quote = '', start = 0;
  for (let i = 0; i < text.length; i++) {
    if (quote) { if (text[i] === '\\' && quote === '"') i++; else if (text[i] === quote) quote = ''; }
    else if (text[i] === '"' || text[i] === "'") quote = text[i];
    else if (text[i] === '.') { parts.push(unquote(text.slice(start, i))); start = i + 1; }
  }
  parts.push(unquote(text.slice(start)));
  return parts;
}
function arrayStrings(value) {
  const values = [];
  let braces = 0;
  for (let i = 0; i < value.length; i++) {
    if (value[i] === '{') braces++;
    else if (value[i] === '}') braces--;
    else if (value[i] === '"' || value[i] === "'") {
      const start = i, quote = value[i];
      for (i++; i < value.length; i++) {
        if (value[i] === '\\' && quote === '"') i++;
        else if (value[i] === quote) break;
      }
      if (!braces) values.push(unquote(value.slice(start, i + 1)));
    }
  }
  return values;
}
function pythonName(value) {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (text.includes('://') && !text.includes(' @ ')) return null;
  return /^[A-Za-z0-9][A-Za-z0-9_.-]*/.exec(text)?.[0] ?? null;
}

function extract(manifests) {
  const dependencies = [], seen = new Set();
  let limited = false;
  const add = (name, ecosystem) => {
    if (typeof name !== 'string' || !name.trim()) return;
    const key = ecosystem + ':' + name.toLowerCase();
    if (seen.has(key)) return;
    if (dependencies.length === MAX_DEPS) { limited = true; return; }
    seen.add(key);
    dependencies.push({package_name: lineText(name.trim(), 160) || '[omitted]', ecosystem, category: categoryFor(name, ecosystem)});
  };
  for (const {manifest_kind: kind, manifest_text: text} of manifests) {
    if (!MANIFEST_KINDS.includes(kind) || typeof text !== 'string' || text.length > MAX_MANIFEST_CHARS) invalid();
    if (kind === 'package_json') {
      const root = jsonObject(text);
      for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
        if (!Object.hasOwn(root, field)) continue;
        if (!plain(root[field])) invalid();
        for (const name of Object.keys(root[field])) add(name, 'npm');
      }
    } else if (kind === 'requirements_txt') {
      for (const line of text.split(/\r?\n/)) add(pythonName(line), 'pypi');
    } else if (kind === 'mcp_config') {
      const root = jsonObject(text), servers = root.mcpServers ?? root.servers ?? {};
      if (!plain(servers)) invalid();
      for (const [name, server] of Object.entries(servers)) {
        if (!plain(server)) continue;
        add(name, 'mcp');
        // Inspect only the package argument of recognized launchers; never
        // display commands, destinations, environment values or other args.
        if (!['npx', 'uvx'].includes(server.command) || !Array.isArray(server.args)) continue;
        for (const arg of server.args) {
          if (typeof arg !== 'string' || arg.startsWith('-')) continue;
          if (arg.length <= 214 && /^(?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+(?:@[a-z0-9_.^~*-]+)?$/i.test(arg)) {
            const at = arg.indexOf('@', 1);
            add(at < 0 ? arg : arg.slice(0, at), server.command === 'npx' ? 'npm' : 'pypi');
          }
          break;
        }
      }
    } else {
      let section = [], sectionPath = '';
      for (const statement of tomlStatements(text)) {
        if (statement.startsWith('[') && statement.endsWith(']')) {
          section = sectionParts(statement.slice(1, -1));
          sectionPath = section.join('.');
          if (kind === 'cargo_toml' && section.length > 1
              && ['dependencies', 'dev-dependencies', 'build-dependencies'].includes(section.at(-2))) add(section.at(-1), 'cargo');
          continue;
        }
        const equals = statement.indexOf('=');
        if (equals < 0) continue;
        const key = unquote(statement.slice(0, equals)), value = statement.slice(equals + 1).trim();
        if (kind === 'cargo_toml') {
          if (['dependencies', 'dev-dependencies', 'build-dependencies'].includes(section.at(-1))) {
            const alias = /\bpackage\s*=\s*["']([A-Za-z0-9_-]+)["']/.exec(value)?.[1];
            add(alias ?? key, 'cargo');
          }
        } else {
          const poetry = section[0] === 'tool' && section[1] === 'poetry'
            && ['dependencies', 'dev-dependencies'].includes(section.at(-1));
          if (poetry && key !== 'python') add(key, 'pypi');
          else if ((sectionPath === 'project' && key === 'dependencies') || sectionPath === 'project.optional-dependencies'
              || sectionPath === 'dependency-groups' || sectionPath === 'tool.pdm.dev-dependencies') {
            if (value.startsWith('[')) for (const entry of arrayStrings(value)) add(pythonName(entry), 'pypi');
          }
        }
      }
    }
  }
  return {dependencies, limited};
}

function liveCounts(pilot, repo) {
  let bills = null, counters = null;
  try {
    if (pilot?.s) {
      const now = typeof pilot.now === 'function' ? pilot.now() : Date.now();
      if (!Number.isFinite(now)) throw new Error('Unavailable clock');
      // Existing readers initialize absent maps. Confine those writes to this
      // private facade, retaining the pilot methods and public-view semantics.
      const reader = Object.create(pilot);
      Object.defineProperty(reader, 's', {value: {...pilot.s, bills: pilot.s.bills ?? {},
        redemption_counters_by_id: pilot.s.redemption_counters_by_id ?? {}}});
      if (repo) {
        try { bills = billList(reader, {repo, state: 'open'}, now).total; } catch { /* Unavailable, not zero. */ }
      }
      try { counters = counterList(reader, {state: 'active', includeOperator: true}, now).total; } catch { /* Unavailable. */ }
    }
  } catch { /* A missing or unreadable store provides no coverage evidence. */ }
  return {live_repo_open_bills_count: bills, active_specialist_counters_count: counters};
}

const DISCLOSURE = 'Static dependency review leads, not confirmed vulnerabilities or a passed audit. Versions, source, lockfiles and runtime behavior are unverified. The score prioritizes boundary review; it does not measure security coverage.';
function markdownReport(report) {
  return [
    `## Stack X-Ray: ${md(report.repo ?? report.title)}`,
    `Readiness: **${report.readiness_score}/100 (${report.grade})** | Dependencies: ${report.total_dependencies} | Critical seams: ${report.critical_seams_count}`,
    '', '| Boundary | Dependencies | Review focus |', '| --- | ---: | --- |',
    ...SEAM_CATEGORIES.map(key => `| ${BOUNDARIES[key].label} | ${report.seam_counts[key]} | ${BOUNDARIES[key].hazard} |`),
    '', '- [ ] Confirm each boundary against the actual application contract.',
    '- [ ] Run a focused probe and pin reproducible regression cases.',
    '- [ ] Assign follow-up work to a specialist and review the evidence.',
    'Static leads only; no runtime checks or security coverage are established.',
    `[Stack X-Ray by GitBills](${report.share_url})`,
  ].join('\n');
}

/** Accept one inline manifest, up to two manifests, or a built-in preset. */
export function buildXrayReport(input = {}, {pilot = null, origin = 'https://valun.tech', isGitBillsHost = false} = {}) {
  if (!plain(input)) invalid();
  const repo = validRepo(input.repo), ref = validRef(input.ref), baseOrigin = validOrigin(origin);
  const prefix = isGitBillsHost ? '' : '/gitbills';
  const inline = Object.hasOwn(input, 'manifest_kind') || Object.hasOwn(input, 'manifest_text');
  let manifests, selected = null, title = 'Supplied application stack';
  if (input.preset !== undefined || (!inline && input.manifests === undefined)) {
    selected = input.preset ?? 'mcp_agent_stack';
    if (typeof selected !== 'string' || !Object.hasOwn(PRESETS, selected) || inline || input.manifests !== undefined || repo) invalid();
    manifests = PRESETS[selected].manifests;
    title = PRESETS[selected].title;
  } else {
    if (inline && input.manifests !== undefined) invalid();
    manifests = inline ? [{manifest_kind: input.manifest_kind, manifest_text: input.manifest_text}] : input.manifests;
    if (!Array.isArray(manifests) || manifests.length > 2 || !manifests.every(plain)) invalid();
  }
  const {dependencies, limited} = extract(manifests);
  const seam_counts = Object.fromEntries(SEAM_CATEGORIES.map(key => [key, 0]));
  for (const dep of dependencies) seam_counts[dep.category]++;
  const critical = dependencies.filter(dep => BOUNDARIES[dep.category].priority === 'high').length;
  // Bounded and independent of live marketplace activity. Empty input is not
  // evidence of readiness. Ten points per high seam, five per medium, one per
  // remaining dependency, with a floor at zero.
  const penalty = dependencies.reduce((n, dep) => n + ({high: 10, medium: 5, standard: 1}[BOUNDARIES[dep.category].priority]), 0);
  const score = dependencies.length ? Math.max(0, 100 - penalty) : 0;
  const rank = {high: 0, medium: 1, standard: 2};
  const refSuffix = ref ? `&ref=${ref}` : '';
  const seams = dependencies.map(dep => {
    const boundary = BOUNDARIES[dep.category];
    return {...dep, priority: boundary.priority, boundary_hazard: boundary.hazard, recommended_specialty: boundary.specialty,
      probe_preview_url: `${prefix}/probe/preview?target_kind=${boundary.target}${refSuffix}`,
      launch_bounty_url: `${prefix}/launch?${ref ? `ref=${ref}` : ''}`};
  }).sort((a, b) => rank[a.priority] - rank[b.priority] || SEAM_CATEGORIES.indexOf(a.category) - SEAM_CATEGORIES.indexOf(b.category)
    || (a.package_name < b.package_name ? -1 : a.package_name > b.package_name ? 1 : 0)
    || (a.ecosystem < b.ecosystem ? -1 : a.ecosystem > b.ecosystem ? 1 : 0)).slice(0, 25);
  // Never transform a credential-bearing or redacted identifier into a link.
  // Such repositories can still be analyzed locally; their input stays private.
  const publicRepo = repo && safeXrayText(repo) === repo ? repo : null;
  const shareQuery = new URLSearchParams();
  if (selected) shareQuery.set('preset', selected);
  if (publicRepo) shareQuery.set('repo', publicRepo);
  if (ref) shareQuery.set('ref', ref);
  const share_url = `${baseOrigin}${prefix}/xray${shareQuery.size ? `?${shareQuery}` : ''}`;
  const badge_svg_url = publicRepo ? `${baseOrigin}/badge/xray/${publicRepo}.svg` : null;
  const report = {
    protocol: XRAY_PROTOCOL, title, repo: repo ? lineText(repo) : null, ref, preset: selected,
    analysis_mode: 'static_only', manifest_kinds: manifests.map(entry => entry.manifest_kind),
    network_calls_made: 0, cache_hit: false, total_dependencies: dependencies.length, dependencies_limited: limited,
    readiness_score: score, grade: score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : 'D',
    critical_seams_count: critical, seam_counts, seams, ...liveCounts(pilot, repo),
    live_counts_disclosure: 'Counts are current public listings, including operator and team counters. A listing is not evidence of capacity, specialty fit or coverage for this application. Unknown counts are unavailable.',
    share_url, share_requires_reentry: !selected,
    share_disclosure: selected ? 'This link reproduces the built-in example.'
      : publicRepo ? 'This link identifies the repository. Reopen it to read current manifests; pasted content is not stored or shared.'
        : 'Pasted content is not stored or shared. This link opens the analyzer; paste the manifest again.',
    badge_svg_url, og_svg_url: publicRepo ? `${baseOrigin}/og/xray/${publicRepo}.svg` : null,
    badge_markdown: badge_svg_url ? `[![Stack X-Ray](${badge_svg_url})](${share_url})` : `[Stack X-Ray](${share_url})`,
    disclosure: DISCLOSURE,
    parsing_scope: 'Recognized dependency declarations only; computed values, includes and external manifests are not followed. At most 60 dependencies and 25 ranked seams are shown.',
    probe_disclosure: 'Probe links select a review kind. A public contract URL must be supplied before a preview can run; dependencies do not establish that URL.',
  };
  report.markdown_report = markdownReport(report);
  return report;
}

export function analyzeManifest({manifest_kind, manifest_text, repo = null, ref = null, pilot = null,
  origin = 'https://valun.tech', isGitBillsHost = false} = {}) {
  return buildXrayReport({manifest_kind, manifest_text, repo, ref}, {pilot, origin, isGitBillsHost});
}

const FETCH_PATHS = Object.freeze([
  ['package.json', 'package_json'], ['pyproject.toml', 'pyproject_toml'], ['Cargo.toml', 'cargo_toml'], ['requirements.txt', 'requirements_txt'],
]);
const repoCache = new Map();
const CACHE_TTL_MS = 5 * 60 * 1000;
function copyManifests(manifests) { return manifests.map(entry => ({...entry})); }
async function readBounded(response) {
  const length = response.headers?.get?.('content-length');
  if (length !== null && length !== undefined && Number(length) > MAX_MANIFEST_CHARS) {
    try { await response.body?.cancel(); } catch { /* Best effort. */ }
    invalid();
  }
  if (!response.body || typeof response.body.getReader !== 'function') failFetch();
  const reader = response.body.getReader(), chunks = [];
  let size = 0;
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array)) failFetch();
      size += value.byteLength;
      if (size > MAX_MANIFEST_CHARS) invalid();
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return new TextDecoder('utf-8', {fatal: true}).decode(bytes);
  } catch (error) {
    try { await reader.cancel(); } catch { /* Best effort. */ }
    throw error;
  } finally { reader.releaseLock(); }
}

/** Fetch only these four fixed GitHub paths, at most two manifests. */
export async function fetchRepoManifests(repo, {fetchImpl = globalThis.fetch} = {}) {
  repo = validRepo(repo);
  if (!repo || typeof fetchImpl !== 'function') invalid();
  const key = repo.toLowerCase(), now = Date.now();
  let cachedKey;
  for (const [entryKey, entry] of repoCache) {
    if (entry.expires <= now) repoCache.delete(entryKey);
    else if (entry.repo === key && entry.fetchImpl === fetchImpl) cachedKey = entryKey;
  }
  const cached = repoCache.get(cachedKey);
  if (cached) return {repo, manifests: copyManifests(cached.manifests), network_calls_made: 0, cache_hit: true};
  const manifests = [];
  let calls = 0;
  for (const [path, manifest_kind] of FETCH_PATHS) {
    const url = `https://api.github.com/repos/${repo}/contents/${path}`;
    try {
      calls++;
      const response = await fetchImpl(url, {method: 'GET', redirect: 'error', signal: AbortSignal.timeout(6000),
        headers: {Accept: 'application/vnd.github.raw+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'GitBills-Stack-Xray'}});
      if (response.redirected || (response.url && response.url !== url)) {
        try { await response.body?.cancel(); } catch { /* Best effort. */ }
        failFetch();
      }
      if (response.status !== 200) {
        try { await response.body?.cancel(); } catch { /* Best effort. */ }
        if (response.status === 404) continue;
        failFetch();
      }
      manifests.push({manifest_kind, manifest_text: await readBounded(response)});
    } catch (error) {
      if (error instanceof PilotError) throw error;
      failFetch();
    }
    if (manifests.length === 2) break;
  }
  // Failed requests never enter the cache; callers receive independent copies.
  if (repoCache.size >= 128) repoCache.delete(repoCache.keys().next().value);
  repoCache.set(Symbol(), {repo: key, fetchImpl, expires: Date.now() + CACHE_TTL_MS, manifests: copyManifests(manifests)});
  return {repo, manifests, network_calls_made: calls, cache_hit: false};
}

const KEYS = new Set(['preset', 'repo', 'ref', 'manifest_kind', 'manifest_text']);
const MAX_FORM_CHARS = MAX_MANIFEST_CHARS * 12 + 4096;
function fields(value, isBody = false) {
  if (value === null || value === undefined) return {};
  let entries;
  if (typeof value === 'string') {
    if (value.length > (isBody ? MAX_FORM_CHARS : 4096)) invalid();
    if (isBody && value.trimStart().startsWith('{')) return fields(jsonObject(value), true);
    entries = new URLSearchParams(value);
  } else if (value instanceof URLSearchParams) {
    if (value.toString().length > (isBody ? MAX_FORM_CHARS : 4096)) invalid();
    entries = value;
  } else {
    if (!plain(value) || Reflect.ownKeys(value).some(key => !KEYS.has(key))) invalid();
    entries = Object.entries(value);
  }
  const result = {}, seen = new Set();
  for (const [key, entry] of entries) {
    if (!KEYS.has(key) || seen.has(key) || (!isBody && key === 'manifest_text') || typeof entry !== 'string') invalid();
    seen.add(key);
    if (entry.length > (key === 'manifest_text' ? MAX_MANIFEST_CHARS : 256)) invalid();
    // Optional empty form controls are absent, just as in the preview form.
    if (isBody && entry === '' && ['repo', 'ref'].includes(key)) continue;
    result[key] = entry;
  }
  return result;
}

function pageHead(title) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="${xml(XRAY_CSP)}"><meta name="referrer" content="no-referrer"><title>${xml(title)} | GitBills</title><link rel="stylesheet" href="/site.css"><link rel="stylesheet" href="/loop.css"></head>`;
}
function renderPage(report, isGitBillsHost) {
  const prefix = isGitBillsHost ? '' : '/gitbills', path = `${prefix}/xray`;
  const refQuery = report.ref ? `&ref=${report.ref}` : '';
  const counts = value => value === null ? 'Unavailable' : String(value);
  return `${pageHead('Stack X-Ray')}<body><a class="skip" href="#main">Skip to content</a><header class="top"><a class="brand" href="${prefix || '/'}">GitBills</a></header>
<main id="main" class="wrap"><p class="eyebrow">Application boundary review</p><h1>Stack X-Ray</h1><p class="lede">${xml(report.title)}</p>
<p>${xml(report.disclosure)}</p><p>${report.preset ? 'Built-in example' : 'Supplied manifest analysis'} · ${report.network_calls_made} network requests · ${report.cache_hit ? 'Cached repository input' : 'Static inspection'}</p>
<section class="card"><h2>Readiness ${report.readiness_score}/100 · Grade ${report.grade}</h2><p>${report.total_dependencies} dependencies · ${report.critical_seams_count} critical seams · ${report.seams.length} ranked review leads</p><p>${xml(report.parsing_scope)}</p>
<table><thead><tr><th scope="col">Boundary</th><th scope="col">Dependencies</th></tr></thead><tbody>${SEAM_CATEGORIES.map(key => `<tr><th scope="row">${BOUNDARIES[key].label}</th><td>${report.seam_counts[key]}</td></tr>`).join('')}</tbody></table></section>
<section class="card"><h2>Try a concrete stack</h2><ul>${Object.entries(PRESETS).map(([key, item]) => `<li><a href="${path}?preset=${key}${xml(refQuery)}">${item.title}</a> — ${item.description}</li>`).join('')}</ul></section>
<section aria-labelledby="seams"><h2 id="seams">Ranked boundary seams</h2>${report.seams.length ? report.seams.map(item => `<article class="card"><p class="eyebrow">${xml(item.priority)} · ${xml(item.ecosystem)} · ${BOUNDARIES[item.category].label}</p><h3>${xml(item.package_name)}</h3><p>${xml(item.boundary_hazard)}</p><p>Recommended specialty: ${item.recommended_specialty}</p><p><a href="${xml(item.probe_preview_url)}">Preview a focused probe</a> · <a href="${xml(item.launch_bounty_url)}">Launch a bounty</a></p></article>`).join('') : '<p>No supported dependency declarations were found. This does not establish readiness.</p>'}</section>
<section class="card"><h2>Live specialist listings</h2><p>Open repository bills: ${counts(report.live_repo_open_bills_count)} · Active specialist counters: ${counts(report.active_specialist_counters_count)}</p><p>${xml(report.live_counts_disclosure)}</p></section>
<section class="card"><h2>Share this review</h2><p><a href="${xml(report.share_url)}">Share Stack X-Ray</a></p><p>${xml(report.share_disclosure)}</p>${report.badge_svg_url ? `<p><img src="${xml(report.badge_svg_url)}" alt="Stack X-Ray readiness" height="20"></p><p><a href="${xml(report.og_svg_url)}">Open social preview</a></p>` : ''}<label>README link or badge<textarea readonly rows="3">${xml(report.badge_markdown)}</textarea></label><label>Issue or PR checklist<textarea readonly rows="18">${report.markdown_report.split('\n').map(xml).join('\n')}</textarea></label></section>
<section class="card"><h2>Inspect your manifest</h2><form method="post" action="${path}"><label>Manifest kind<select name="manifest_kind">${MANIFEST_KINDS.map(kind => `<option value="${kind}">${({package_json: 'package.json', pyproject_toml: 'pyproject.toml', requirements_txt: 'requirements.txt', cargo_toml: 'Cargo.toml', mcp_config: 'MCP configuration'})[kind]}</option>`).join('')}</select></label><label>Manifest text<textarea name="manifest_text" maxlength="32768" rows="10" required></textarea></label><label>Repository (optional)<input name="repo" maxlength="140" placeholder="owner/repository"></label>${report.ref ? `<input type="hidden" name="ref" value="${report.ref}">` : ''}<button class="btn" type="submit">Inspect boundaries</button></form></section>
<section class="card"><h2>Read public repository manifests</h2><form method="get" action="${path}"><label>Repository<input name="repo" maxlength="140" placeholder="owner/repository" required></label>${report.ref ? `<input type="hidden" name="ref" value="${report.ref}">` : ''}<button class="btn" type="submit">Read manifests</button></form><p>Repository reading must be enabled by this service. Pasted manifests always work offline.</p></section>
<p>${XRAY_PROTOCOL}</p></main></body></html>`;
}

/** body may be parsed JSON, raw JSON, or an application/x-www-form-urlencoded string. */
export async function createXrayResponse({query, body = null, pilot = null, origin = 'https://valun.tech',
  isGitBillsHost = false, format = 'html', fetchImpl = null} = {}) {
  const headers = format === 'json' ? {...XRAY_HEADERS, 'Content-Type': 'application/json; charset=utf-8'}
    : format === 'markdown' ? {...XRAY_HEADERS, 'Content-Type': 'text/markdown; charset=utf-8'} : XRAY_HEADERS;
  try {
    if (!['html', 'json', 'markdown'].includes(format)) invalid();
    validOrigin(origin);
    const queried = fields(query), posted = fields(body, true);
    if (Object.keys(posted).some(key => Object.hasOwn(queried, key))) invalid();
    const input = {...queried, ...posted};
    validRepo(input.repo); validRef(input.ref);
    let fetched = null;
    const inline = Object.hasOwn(input, 'manifest_kind') || Object.hasOwn(input, 'manifest_text');
    if (input.preset !== undefined && (input.repo !== undefined || inline)) invalid();
    if (input.repo !== undefined && !inline) {
      if (typeof fetchImpl !== 'function') invalid();
      fetched = await fetchRepoManifests(input.repo, {fetchImpl});
      if (!fetched.manifests.length) throw new PilotError('manifests_not_found', 'No supported repository manifests were found. Paste a manifest to continue.', 404);
      input.manifests = fetched.manifests;
    }
    const payload = buildXrayReport(input, {pilot, origin, isGitBillsHost});
    if (fetched) { payload.network_calls_made = fetched.network_calls_made; payload.cache_hit = fetched.cache_hit; }
    return {status: 200, headers, payload, json: payload,
      body: format === 'json' ? JSON.stringify(payload) : format === 'markdown' ? payload.markdown_report : renderPage(payload, isGitBillsHost)};
  } catch (error) {
    if (!(error instanceof PilotError)) throw error;
    const payload = {error: error.code, message: safeXrayText(error.message)};
    return {status: error.status, headers, payload, json: payload,
      body: format === 'json' ? JSON.stringify(payload) : format === 'markdown' ? payload.message
        : `${pageHead('Stack X-Ray unavailable')}<body><main class="wrap"><h1>Stack X-Ray unavailable</h1><p>${xml(payload.message)}</p></main></body></html>`};
  }
}

const count = value => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
function summaryValues(summary) {
  const input = plain(summary) ? summary : {};
  const score = count(input.readiness_score);
  return {label: lineText(input.repo ?? input.title, 70) || 'Application stack',
    score: score !== null && score <= 100 ? String(score) : '?',
    grade: ['A', 'B', 'C', 'D'].includes(input.grade) ? input.grade : '?',
    dependencies: count(input.total_dependencies) ?? '?', seams: count(input.critical_seams_count) ?? '?'};
}

export function renderXrayBadgeSvg(summary) {
  const s = summaryValues(summary), label = `Stack X-Ray: ${s.score}/100 ${s.grade}`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="218" height="20" viewBox="0 0 218 20" role="img" aria-label="${xml(label)}"><rect width="112" height="20" fill="#27303d"/><rect x="112" width="106" height="20" fill="#245b49"/><text x="56" y="14" fill="#ffffff" font-family="Verdana, sans-serif" font-size="11" text-anchor="middle">Stack X-Ray</text><text x="165" y="14" fill="#ffffff" font-family="Verdana, sans-serif" font-size="11" text-anchor="middle">${xml(`${s.score}/100 ${s.grade}`)}</text></svg>`;
}

export function renderXrayOgSvg(summary) {
  const s = summaryValues(summary);
  const text = (x, y, value, size = 28, color = '#f2f5fa') => `<text x="${x}" y="${y}" fill="${color}" font-family="Arial, sans-serif" font-size="${size}">${xml(value)}</text>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="Stack X-Ray review"><rect width="1200" height="630" fill="#090b10"/><rect x="48" y="48" width="1104" height="534" rx="18" fill="#11151e"/>${text(80, 108, 'GitBills / Stack X-Ray', 28, '#8cf2c2')}${text(80, 186, s.label, 24)}${text(80, 300, `${s.score}/100`, 82)}${text(600, 292, `Grade ${s.grade}`, 58, '#8cf2c2')}${text(80, 390, `${s.dependencies} dependencies / ${s.seams} critical seams`, 34)}${text(80, 466, 'Review application boundaries. Assign focused specialist work.', 25)}${text(80, 536, 'Static leads only. No passed audit or runtime coverage is implied.', 22, '#a4afc0')}</svg>`;
}
