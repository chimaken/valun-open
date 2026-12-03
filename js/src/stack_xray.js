/** Deterministic, zero-execution Stack & Agent-Boundary X-Ray (`gitbills-xray/1`).
 *
 * Byte-for-byte parity with `python/src/valun/stack_xray.py`. Browser-safe:
 * zero host built-in imports and pure Web standard UTF-8 primitives only.
 */

export const STACK_XRAY_PROTOCOL = 'gitbills-xray/1';
export const MANIFEST_KINDS = Object.freeze(['package_json', 'pyproject_toml', 'requirements_txt', 'cargo_toml', 'mcp_config']);
export const SEAM_CATEGORIES = Object.freeze(['mcp_and_agent', 'parser_and_schema', 'http_and_transport', 'auth_and_signing', 'core_and_runtime']);
export const MAX_MANIFEST_CHARS = 32768;
export const MAX_DEPENDENCIES = 60;
export const MAX_RETURNED_SEAMS = 25;
export const DEFAULT_XRAY_ORIGIN = 'https://valun.tech';

const REPO_RE = /^[A-Za-z0-9_.-]{1,39}\/[A-Za-z0-9_.-]{1,100}$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const ORIGIN_RE = /^https:\/\/[A-Za-z0-9.-]+(?::[1-9][0-9]{0,4})?\/?$/;
const PKG_NAME_RE = /^(@[A-Za-z0-9_.-]{1,64}\/[A-Za-z0-9_.-]{1,80}|[A-Za-z0-9][A-Za-z0-9_.-]{0,99})$/;
const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;
const SECRET_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9_]{16,}|\bvpa_[A-Za-z0-9_-]{12,}|\bvpo_[A-Za-z0-9_-]{12,}|\bvpe_[A-Za-z0-9_-]{12,}/gi;
const FORBIDDEN_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/gi;
const FORBIDDEN_TEST_RE = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;

const MCP_KEYWORDS = [
  'modelcontextprotocol', 'fastmcp', 'mcp', 'langchain', 'langgraph', 'llamaindex',
  'openai', 'anthropic', 'autogen', 'crewai', 'smolagents', 'pydantic-ai', 'ai-sdk',
];
const PARSER_KEYWORDS = [
  'zod', 'ajv', 'valibot', 'yup', 'joi', 'pydantic', 'marshmallow', 'jsonschema',
  'yaml', 'pyyaml', 'ruamel', 'toml', 'tomli', 'xml', 'lxml', 'defusedxml',
  'marked', 'markdown', 'cheerio', 'beautifulsoup', 'bs4', 'html5lib',
  'openapi', 'swagger', 'serde', 'nom', 'pest', 'protobuf', 'msgpack', 'cbor', 'sarif',
];
const HTTP_KEYWORDS = [
  'axios', 'node-fetch', 'undici', 'got', 'ky', 'superagent', 'httpx', 'requests',
  'aiohttp', 'urllib3', 'reqwest', 'hyper', 'axum', 'actix', 'express', 'fastify',
  'hono', 'koa', 'fastapi', 'starlette', 'flask', 'django', 'ws', 'websockets', 'socket.io',
];
const AUTH_KEYWORDS = [
  'jose', 'jwt', 'jsonwebtoken', 'pyjwt', 'oauth', 'authlib', 'passport', 'next-auth',
  'better-auth', 'clerk', 'secp256k1', 'ed25519', 'noble', 'nacl', 'libsodium',
  'ring', 'rustls', 'openssl', 'stripe', 'svix', 'hmac', 'argon2', 'bcrypt',
];

const CATEGORY_INFO = Object.freeze({
  mcp_and_agent: [
    'high',
    'mcp',
    'mcp_endpoint',
    'Untrusted tool inputs and external responses cross prompt and execution boundaries without fencing.',
  ],
  parser_and_schema: [
    'high',
    'fuzz',
    'parser_spec',
    'Cross-runtime number precision, duplicate keys, deep nesting, and malformed UTF-8 trigger parser drift.',
  ],
  http_and_transport: [
    'medium',
    'openapi',
    'openapi_url',
    'Cross-origin HTTP redirects, host-header ambiguity, and unbounded response streams expose SSRF seams.',
  ],
  auth_and_signing: [
    'high',
    'sarif',
    'webhook_contract',
    'Canonicalization mismatches, replay windows, and signature verification edge cases risk auth bypass.',
  ],
  core_and_runtime: [
    'standard',
    'sarif',
    'openapi_url',
    'Shared runtime dependency; pin deterministic versions and gate untrusted pull-request diffs.',
  ],
});

const PRIORITY_RANK = {high: 0, medium: 1, standard: 2};
const CATEGORY_RANK = Object.fromEntries(SEAM_CATEGORIES.map((name, idx) => [name, idx]));

export class StackXrayError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StackXrayError';
    this.code = code;
    this.message = message;
  }
}

const pyCodePointCmp = (a, b) => {
  const ax = Array.from(a, c => c.codePointAt(0));
  const bx = Array.from(b, c => c.codePointAt(0));
  const n = Math.min(ax.length, bx.length);
  for (let i = 0; i < n; i++) if (ax[i] !== bx[i]) return ax[i] - bx[i];
  return ax.length - bx.length;
};

export function safeXrayText(value, limit = 240) {
  const raw = value == null ? '' : String(value).replace(LONE_SURROGATE_RE, '');
  let out = '';
  for (const ch of raw) {
    const cp = ch.codePointAt(0);
    if (cp < 0x20 && ch !== '\n' && ch !== '\t') continue;
    if ((cp >= 0x7f && cp <= 0x9f) || cp === 0x2028 || cp === 0x2029 || cp === 0xfeff) continue;
    if ((cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x206f)) continue;
    out += ch;
  }
  out = out.replace(SECRET_RE, '[REDACTED]').replace(FORBIDDEN_RE, '[omitted]');
  return Array.from(out).slice(0, limit).join('');
}

function validateRepo(repo) {
  if (repo === null || repo === undefined) return null;
  if (typeof repo !== 'string' || LONE_SURROGATE_RE.test(repo) || repo !== repo.trim()
      || !REPO_RE.test(repo)
      || repo.split('/').some(p => p === '.' || p === '..')
      || FORBIDDEN_TEST_RE.test(repo)) {
    throw new StackXrayError('bad_arguments', 'repo must match owner/repo without forbidden terms');
  }
  return repo.toLowerCase();
}

function validateRef(ref) {
  if (ref === null || ref === undefined) return null;
  if (typeof ref !== 'string' || LONE_SURROGATE_RE.test(ref)
      || !HANDLE_RE.test(ref) || FORBIDDEN_TEST_RE.test(ref)) {
    throw new StackXrayError('bad_arguments', 'ref must match [a-z][a-z0-9_-]{2,23}');
  }
  return ref;
}

function classifyPackage(rawName, ecosystem) {
  const lower = rawName.toLowerCase();
  if (ecosystem === 'mcp' || MCP_KEYWORDS.some(k => lower.includes(k))) return 'mcp_and_agent';
  if (AUTH_KEYWORDS.some(k => lower.includes(k))) return 'auth_and_signing';
  if (PARSER_KEYWORDS.some(k => lower.includes(k))) return 'parser_and_schema';
  if (HTTP_KEYWORDS.some(k => lower.includes(k))) return 'http_and_transport';
  return 'core_and_runtime';
}

function stripQuotes(s) {
  let out = s.trim();
  while (out.length > 0 && (out.startsWith('"') || out.startsWith("'"))) out = out.slice(1);
  while (out.length > 0 && (out.endsWith('"') || out.endsWith("'"))) out = out.slice(0, -1);
  return out;
}

function cleanPkgToken(raw) {
  const token = stripQuotes(String(raw));
  if (!token || token.length > 160) return null;
  let base = token.split(';', 1)[0].trim();
  for (const sep of ['===', '~=', '==', '!=', '<=', '>=', '<', '>', '@', ' ']) {
    if (sep === '@' && base.startsWith('@')) {
      const slash = base.indexOf('/');
      if (slash !== -1) {
        const at2 = base.indexOf('@', slash + 1);
        if (at2 !== -1) base = base.slice(0, at2);
      }
      continue;
    }
    const idx = base.indexOf(sep);
    if (idx !== -1) base = base.slice(0, idx).trim();
  }
  const br = base.indexOf('[');
  if (br !== -1) base = base.slice(0, br).trim();
  if (!PKG_NAME_RE.test(base)) return null;
  return base;
}

function splitLines(text) {
  const norm = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (!norm) return [];
  const lines = norm.split('\n');
  if (norm.endsWith('\n')) lines.pop();
  return lines;
}

function parsePackageJson(text) {
  let doc;
  try { doc = JSON.parse(text); } catch {
    throw new StackXrayError('invalid_manifest', 'package_json must be valid JSON object text');
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new StackXrayError('invalid_manifest', 'package_json root must be a JSON object');
  }
  const deps = [];
  const seen = new Set();
  for (const section of ['dependencies', 'peerDependencies', 'optionalDependencies', 'devDependencies']) {
    const block = doc[section];
    if (block && typeof block === 'object' && !Array.isArray(block)) {
      for (const name of Object.keys(block).sort(pyCodePointCmp)) {
        const cleaned = cleanPkgToken(name);
        if (cleaned && !seen.has(cleaned.toLowerCase())) {
          seen.add(cleaned.toLowerCase());
          deps.push([cleaned, 'npm']);
          if (deps.length >= MAX_DEPENDENCIES) return deps;
        }
      }
    }
  }
  return deps;
}

function parseMcpConfig(text) {
  let doc;
  try { doc = JSON.parse(text); } catch {
    throw new StackXrayError('invalid_manifest', 'mcp_config must be valid JSON object text');
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new StackXrayError('invalid_manifest', 'mcp_config root must be a JSON object');
  }
  let servers = doc.mcpServers;
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) {
    servers = doc.servers && typeof doc.servers === 'object' && !Array.isArray(doc.servers) ? doc.servers : {};
  }
  const deps = [];
  const seen = new Set();
  for (const name of Object.keys(servers).sort(pyCodePointCmp)) {
    const entry = servers[name];
    const cleaned = cleanPkgToken(name);
    if (cleaned && !seen.has(cleaned.toLowerCase())) {
      seen.add(cleaned.toLowerCase());
      deps.push([cleaned, 'mcp']);
    }
    if (entry && typeof entry === 'object' && !Array.isArray(entry) && Array.isArray(entry.args)) {
      for (const arg of entry.args.slice(0, 12)) {
        if (typeof arg === 'string' && !arg.startsWith('-')) {
          const pkg = cleanPkgToken(arg);
          if (pkg && !['y', 'npx', 'uvx', 'python', 'node'].includes(pkg) && !seen.has(pkg.toLowerCase())) {
            seen.add(pkg.toLowerCase());
            deps.push([pkg, 'mcp']);
          }
        }
      }
    }
    if (deps.length >= MAX_DEPENDENCIES) break;
  }
  return deps.slice(0, MAX_DEPENDENCIES);
}

function parseRequirementsTxt(text) {
  const deps = [];
  const seen = new Set();
  for (const rawLine of splitLines(text).slice(0, 400)) {
    const line = rawLine.split('#', 1)[0].trim();
    if (!line || line.startsWith('-')) continue;
    const cleaned = cleanPkgToken(line);
    if (cleaned && !seen.has(cleaned.toLowerCase())) {
      seen.add(cleaned.toLowerCase());
      deps.push([cleaned, 'pypi']);
      if (deps.length >= MAX_DEPENDENCIES) break;
    }
  }
  return deps;
}

function parsePyprojectToml(text) {
  const deps = [];
  const seen = new Set();
  let inArray = false;
  let inPoetryDeps = false;
  for (const rawLine of splitLines(text).slice(0, 600)) {
    let line = rawLine.split('#', 1)[0].trim();
    if (!line) continue;
    if (line.startsWith('[') && line.endsWith(']')) {
      inArray = false;
      const header = line.slice(1, -1).trim().toLowerCase();
      inPoetryDeps = header === 'tool.poetry.dependencies' || header === 'project.dependencies';
      continue;
    }
    if (!inArray && line.includes('=')) {
      const eq = line.indexOf('=');
      const key = line.slice(0, eq).trim();
      const rhs = line.slice(eq + 1).trim();
      const keyClean = stripQuotes(key).toLowerCase();
      if (inPoetryDeps && keyClean !== 'python') {
        const pkg = cleanPkgToken(keyClean);
        if (pkg && !seen.has(pkg.toLowerCase())) {
          seen.add(pkg.toLowerCase());
          deps.push([pkg, 'pypi']);
        }
      } else if (rhs.includes('[')) {
        const after = rhs.slice(rhs.indexOf('[') + 1);
        if (after.includes(']')) {
          const itemsPart = after.slice(0, after.indexOf(']'));
          for (const item of itemsPart.split(',')) {
            const pkg = cleanPkgToken(item);
            if (pkg && !seen.has(pkg.toLowerCase())) {
              seen.add(pkg.toLowerCase());
              deps.push([pkg, 'pypi']);
            }
          }
        } else {
          inArray = true;
          for (const item of after.split(',')) {
            const pkg = cleanPkgToken(item);
            if (pkg && !seen.has(pkg.toLowerCase())) {
              seen.add(pkg.toLowerCase());
              deps.push([pkg, 'pypi']);
            }
          }
        }
      }
    } else if (inArray) {
      if (line.includes(']')) {
        inArray = false;
        line = line.slice(0, line.indexOf(']'));
      }
      for (const item of line.split(',')) {
        const pkg = cleanPkgToken(item);
        if (pkg && !seen.has(pkg.toLowerCase())) {
          seen.add(pkg.toLowerCase());
          deps.push([pkg, 'pypi']);
        }
      }
    }
    if (deps.length >= MAX_DEPENDENCIES) break;
  }
  return deps.slice(0, MAX_DEPENDENCIES);
}

function parseCargoToml(text) {
  const deps = [];
  const seen = new Set();
  let inDeps = false;
  for (const rawLine of splitLines(text).slice(0, 600)) {
    const line = rawLine.split('#', 1)[0].trim();
    if (!line) continue;
    if (line.startsWith('[') && line.endsWith(']')) {
      const header = line.slice(1, -1).trim().toLowerCase();
      inDeps = header === 'dependencies' || header === 'dev-dependencies' || header === 'build-dependencies' || header.endsWith('.dependencies');
      continue;
    }
    if (inDeps && line.includes('=')) {
      const key = stripQuotes(line.slice(0, line.indexOf('=')).trim());
      const pkg = cleanPkgToken(key);
      if (pkg && !seen.has(pkg.toLowerCase())) {
        seen.add(pkg.toLowerCase());
        deps.push([pkg, 'cargo']);
        if (deps.length >= MAX_DEPENDENCIES) break;
      }
    }
  }
  return deps;
}

export function detectManifestKind(filename) {
  const raw = String(filename || '').trim().toLowerCase();
  const base = raw.includes('/') ? raw.slice(raw.lastIndexOf('/') + 1) : raw;
  if (base === 'package.json') return 'package_json';
  if (base === 'pyproject.toml') return 'pyproject_toml';
  if (base === 'requirements.txt' || base === 'requirements-dev.txt') return 'requirements_txt';
  if (base === 'cargo.toml') return 'cargo_toml';
  if (['mcp.json', '.mcp.json', 'server.json', 'claude_desktop_config.json'].includes(base)) return 'mcp_config';
  return null;
}

function pyUrlEncode(pairs) {
  const pyQuote = str => Array.from(new TextEncoder().encode(str), b => {
    const ch = String.fromCharCode(b);
    if (b === 0x20) return '+';
    if (/^[A-Za-z0-9._~-]$/.test(ch)) return ch;
    return '%' + b.toString(16).toUpperCase().padStart(2, '0');
  }).join('');
  return pairs.map(([k, v]) => `${pyQuote(k)}=${pyQuote(v)}`).join('&');
}

export function analyzeStackXray({
  manifest_kind = 'package_json',
  manifest_text = '',
  repo = null,
  ref = null,
  has_pr_gate = false,
  has_workflows = false,
  base_url = DEFAULT_XRAY_ORIGIN,
} = {}) {
  if (typeof manifest_kind !== 'string' || !MANIFEST_KINDS.includes(manifest_kind)) {
    throw new StackXrayError('bad_arguments', 'manifest_kind must be one of ' + MANIFEST_KINDS.join(', '));
  }
  if (typeof manifest_text !== 'string' || LONE_SURROGATE_RE.test(manifest_text)
      || manifest_text.trim().length === 0 || manifest_text.length > MAX_MANIFEST_CHARS) {
    throw new StackXrayError('bad_arguments', `manifest_text must be nonempty UTF-8 text up to ${MAX_MANIFEST_CHARS} characters`);
  }
  const normRepo = validateRepo(repo);
  const normRef = validateRef(ref);
  if (typeof base_url !== 'string' || !ORIGIN_RE.test(base_url) || FORBIDDEN_TEST_RE.test(base_url)) {
    throw new StackXrayError('bad_arguments', 'base_url must be a clean https:// origin');
  }
  const origin = base_url.replace(/\/+$/, '');

  const parsers = {
    package_json: parsePackageJson,
    pyproject_toml: parsePyprojectToml,
    requirements_txt: parseRequirementsTxt,
    cargo_toml: parseCargoToml,
    mcp_config: parseMcpConfig,
  };
  const extracted = parsers[manifest_kind](manifest_text);
  const seamCounts = Object.fromEntries(SEAM_CATEGORIES.map(c => [c, 0]));
  const rawSeams = [];
  for (const [rawPkg, ecosystem] of extracted) {
    const category = classifyPackage(rawPkg, ecosystem);
    seamCounts[category] += 1;
    const [priority, specialty, probeKind, hazard] = CATEGORY_INFO[category];
    const safePkg = safeXrayText(rawPkg, 100);
    const previewPairs = [['target_kind', probeKind], ['target_url', 'https://api.example.com/v1']];
    if (normRef) previewPairs.push(['ref', normRef]);
    const launchPairs = normRef ? [['ref', normRef]] : [];
    rawSeams.push({
      package_name: safePkg,
      ecosystem,
      category,
      priority,
      recommended_specialty: specialty,
      boundary_hazard: hazard,
      probe_preview_url: `${origin}/gitbills/probe/preview?${pyUrlEncode(previewPairs)}`,
      launch_bounty_url: `${origin}/gitbills/launch` + (launchPairs.length ? `?${pyUrlEncode(launchPairs)}` : ''),
      _sortKey: [PRIORITY_RANK[priority], CATEGORY_RANK[category], safePkg.toLowerCase(), safePkg],
    });
  }

  rawSeams.sort((a, b) => {
    if (a._sortKey[0] !== b._sortKey[0]) return a._sortKey[0] - b._sortKey[0];
    if (a._sortKey[1] !== b._sortKey[1]) return a._sortKey[1] - b._sortKey[1];
    const lowerCmp = pyCodePointCmp(a._sortKey[2], b._sortKey[2]);
    if (lowerCmp !== 0) return lowerCmp;
    return pyCodePointCmp(a._sortKey[3], b._sortKey[3]);
  });

  const seams = rawSeams.slice(0, MAX_RETURNED_SEAMS).map(({_sortKey, ...rest}) => rest);
  const highCount = rawSeams.filter(i => i.priority === 'high').length;
  const mediumCount = rawSeams.filter(i => i.priority === 'medium').length;
  const criticalSeamsCount = highCount + mediumCount;

  let score = 88 - Math.min(48, highCount * 9 + mediumCount * 4);
  if (Boolean(has_pr_gate)) score += 10;
  else if (Boolean(has_workflows)) score -= 6;
  score = Math.max(12, Math.min(99, score));
  const grade = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : 'D';

  const sharePairs = [];
  if (normRepo) sharePairs.push(['repo', normRepo]);
  else sharePairs.push(['kind', manifest_kind]);
  if (normRef) sharePairs.push(['ref', normRef]);
  const shareUrl = `${origin}/gitbills/xray?${pyUrlEncode(sharePairs)}`;
  const networkUrl = `${origin}/gitbills/network` + (normRef ? `?ref=${normRef}` : '');
  const gatePairs = normRepo ? [['repo', normRepo]] : [];
  const gateUrl = `${origin}/gitbills/gate` + (gatePairs.length ? `?${pyUrlEncode(gatePairs)}` : '');

  const badgeSvgUrl = normRepo ? `${origin}/badge/xray/${normRepo}.svg` : null;
  const ogSvgUrl = normRepo ? `${origin}/og/xray/${normRepo}.svg` : null;
  const badgeMarkdown = badgeSvgUrl
    ? `[![GitBills Stack X-Ray](${badgeSvgUrl})](${shareUrl})`
    : `[GitBills Stack X-Ray (Grade ${grade} · ${score}/100)](${shareUrl})`;

  const targetLabel = normRepo || `inline:${manifest_kind}`;
  const mdLines = [
    `### GitBills Stack X-Ray — \`${targetLabel}\` (Grade ${grade} · ${score}/100)`,
    '',
    `- **Dependencies Analyzed:** ${extracted.length} (\`${criticalSeamsCount}\` critical boundary seams across \`${manifest_kind}\`)`,
    `- **Fork-Safe PR Gate:** ${has_pr_gate ? 'Installed' : 'Missing — add via ' + gateUrl}`,
    '',
    '| Package | Boundary Seam | Priority | Recommended Audit |',
    '| :--- | :--- | :--- | :--- |',
  ];
  for (const item of seams.slice(0, 8)) {
    mdLines.push(`| \`${item.package_name}\` | \`${item.category}\` | **${item.priority.toUpperCase()}** | \`${item.recommended_specialty}\` |`);
  }
  if (!seams.length) {
    mdLines.push('| *(no external packages)* | `core_and_runtime` | **STANDARD** | `sarif` |');
  }
  mdLines.push('', `Run live X-Ray or sponsor a 24h boundary probe: ${shareUrl}`);

  return {
    protocol: STACK_XRAY_PROTOCOL,
    network_calls_made: 0,
    repo: normRepo,
    manifest_kind: manifest_kind,
    ref: normRef,
    readiness_score: score,
    grade,
    has_pr_gate: Boolean(has_pr_gate),
    total_dependencies: extracted.length,
    critical_seams_count: criticalSeamsCount,
    seam_counts: seamCounts,
    seams,
    share_url: shareUrl,
    network_atlas_url: networkUrl,
    gate_url: gateUrl,
    badge_svg_url: badgeSvgUrl,
    og_svg_url: ogSvgUrl,
    badge_markdown: badgeMarkdown,
    markdown_report: mdLines.join('\n'),
  };
}
