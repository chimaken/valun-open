// Pure public install helpers: no route registration, subprocesses, network access, or state writes.
import {PilotError} from './core.mjs';

export const MCP_SNIPPETS_PROTOCOL = 'gitbills-mcp-snippets/1';

const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const HANDLE_RE = /^[a-z][a-z0-9_-]{2,23}$/;
const FORBIDDEN = /nanoerg|terg|ergo|test\s*coins|blockchain|on-chain|bitcoin|lightning|crypto|wallet|gas fees|tokens?|mainnet|testnet|satoshis?|\bsats\b/i;
const TOOLS = Object.freeze([
  'gitbills_hunt',
  'gitbills_audit_pr',
  'gitbills_repo_scan',
  'gitbills_leaderboard',
  'gitbills_scout',
  'gitbills_combine',
  'gitbills_specialists',
  'gitbills_probe_preview',
  'gitbills_xray',
]);
const SETUP = 'No account required. No credentials. Zero setup beyond adding the MCP entry.';
const invalid = message => { throw new PilotError('invalid_field', message, 400); };
const exact = (value, re) => typeof value === 'string' && value === value.trim() && re.test(value);
const esc = value => String(value).replace(/[&<>"']/g,
  char => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[char]));

function publicOrigin(value) {
  const bad = () => invalid('origin must be a public HTTPS origin without a path, query, fragment, or credentials');
  // Refuse escapes and non-ASCII input before URL normalization can conceal them.
  if (typeof value !== 'string' || value.length > 300 || !/^[\x21-\x7e]+$/.test(value)
      || /[%\\<>"'`]/.test(value) || FORBIDDEN.test(value)) return bad();
  const authority = /^https:\/\/([^/?#]+)\/?$/i.exec(value)?.[1];
  if (!authority || authority.includes('@')) return bad();
  let url;
  try { url = new URL(value); } catch { return bad(); }
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash) return bad();
  const host = url.hostname, labels = host.split('.');
  // DNS names with a public-looking suffix only; no IP spellings or local machine names.
  if (host.length > 253 || labels.length < 2 || !/^[a-z]{2,24}$/.test(labels.at(-1))
      || labels.some(label => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
      || /(?:^|\.)(?:localhost|local|internal|lan|home|invalid|test)$/.test(host)
      || FORBIDDEN.test(url.origin)) return bad();
  return url.origin;
}

const server = (command, args) => Object.freeze({command, args: Object.freeze(args)});
const agent = (label, format, snippet, config, extra = {}) => Object.freeze({label, format, snippet, ...config, ...extra});

export function buildMcpInstallSnippets({version = '0.9.11', ref = null, origin = 'https://gitbills.com'} = {}) {
  if (!exact(version, VERSION_RE)) invalid('version must use three numeric components separated by periods');
  if (ref !== null && (!exact(ref, HANDLE_RE) || FORBIDDEN.test(ref)))
    invalid('ref must be a public handle of 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter');
  const base = publicOrigin(origin);
  const npx = server('npx', ['-y', `@fitzdoud/valun@${version}`, '--gitbills-mcp']);
  const uvx = server('uvx', ['--from', `valun==${version}`, 'valun-mcp', '--gitbills-only']);
  const commands = Object.freeze({npx: [npx.command, ...npx.args].join(' '), uvx: [uvx.command, ...uvx.args].join(' ')});
  const jsonConfig = Object.freeze({mcpServers: Object.freeze({gitbills: npx})});
  const jsonSnippet = JSON.stringify(jsonConfig, null, 2);
  const agents = Object.freeze({
    claude_code: agent('Claude Code', 'shell', `claude mcp add --transport stdio gitbills -- ${commands.npx}`, npx),
    cursor: agent('Cursor', 'json', jsonSnippet, npx, {config: jsonConfig}),
    windsurf: agent('Windsurf', 'json', jsonSnippet, npx, {config: jsonConfig}),
    hermes: agent('Hermes', 'yaml', `mcp_servers:\n  gitbills:\n    command: "uvx"\n    args: ${JSON.stringify(uvx.args)}`, uvx),
    codex: agent('Codex', 'toml', `[mcp_servers.gitbills]\ncommand = "npx"\nargs = ${JSON.stringify(npx.args)}`, npx,
      {install_command: `codex mcp add gitbills -- ${commands.npx}`}),
  });
  return Object.freeze({
    protocol: MCP_SNIPPETS_PROTOCOL,
    version,
    ref,
    origin: base,
    read_only: true,
    zero_profile: true,
    no_account_required: true,
    credentials_required: false,
    setup: SETUP,
    discovery_url: `${base}/llms.txt${ref ? `?ref=${ref}` : ''}`,
    tools: TOOLS,
    commands,
    agents,
  });
}

// Fragment for pages that load /site.css and /loop.css; no script or inline styles.
export function renderMcpInstallSectionHtml(opts = {}) {
  const payload = buildMcpInstallSnippets(opts);
  const instructions = {
    claude_code: 'Run this command in your terminal, then open Claude Code.',
    cursor: 'Merge this entry into the MCP configuration in Cursor settings.',
    windsurf: 'Merge this entry into the MCP configuration in Windsurf settings.',
    hermes: 'Merge this entry into your Hermes configuration, then restart Hermes.',
    codex: 'Merge this entry into your Codex configuration, then restart Codex.',
  };
  const entries = Object.entries(payload.agents).map(([id, entry]) => `<details>
<summary><span>${esc(entry.label)}</span></summary>
<p class="small">${esc(instructions[id])}</p>
<pre class="hire"><code>${esc(entry.snippet)}</code></pre>
</details>`).join('\n');
  return `<section class="card mcp-install-strip">
<h2>Add GitBills to your agent</h2>
<p>Nine read-only tools with zero-profile access.</p>
<p class="small">${esc(payload.setup)}</p>
${entries}
<details>
<summary><span>Available read-only tools</span></summary>
<ul class="rows">${payload.tools.map(tool => `<li><code>${esc(tool)}</code></li>`).join('')}</ul>
</details>
<p class="small"><a href="${esc(payload.discovery_url)}" rel="noopener noreferrer">Read the GitBills discovery guide</a></p>
</section>`;
}
