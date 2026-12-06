// Executable AGENTS.md policy (gitbills-agents-policy/1, Wave 78): js/src/agents_policy.js. Browser-safe. Its answers
// equal the GitBills server's (valun-app lib/pilot/gitbills-agents-policy.mjs) byte for byte as JSON.

export type AgentsPolicyAgents = 'welcome' | 'allowed_with_preflight' | 'vouch_required' | 'maintainers_only';
export type AgentsPolicyVendorPrs = 'allow' | 'require_vouch' | 'require_bond';
export type AgentsPolicyScoutVouches = 'allow' | 'disabled';
export type AgentsPolicyRuleKey =
  | 'agents' | 'max_open_prs_per_author' | 'max_diff_lines' | 'require_linked_issue' | 'require_disclosure'
  | 'require_tests_for_code' | 'commercial_vendor_prs' | 'scout_vouches';
export type AgentsPolicyHint = 'single_open_pr' | 'link_issue' | 'disclose_ai' | 'run_tests' | 'maintainers_only_prose';
export type AgentsPolicySource = 'default' | 'prose_only' | 'inferred_prose' | 'explicit_section';
export type AgentsPolicyStatus = 'pass' | 'needs_vouch' | 'needs_bond' | 'blocked_policy';
export type AgentsPolicyWarningReason =
  | 'unknown_key' | 'empty_value' | 'invalid_choice' | 'not_a_boolean' | 'not_an_integer' | 'out_of_range' | 'duplicate_key'
  | 'value_too_long' | 'indented_too_deep' | 'too_many_warnings';
export type AgentsPolicyViolationCode =
  | 'agents_maintainers_only' | 'vouch_required_by_policy' | 'max_open_prs_exceeded' | 'max_diff_lines_exceeded'
  | 'missing_linked_issue' | 'missing_agent_disclosure' | 'missing_tests_for_code' | 'vendor_pr_requires_bond'
  | 'vendor_pr_requires_vouch';
export type AgentsPolicyErrorCode =
  | 'invalid_options' | 'invalid_markdown' | 'invalid_path' | 'invalid_policy' | 'invalid_pr' | 'invalid_overrides' | 'invalid_diff';

export interface AgentsPolicyRules {
  agents: AgentsPolicyAgents;
  /** 1 to 20, or null for no limit. */
  max_open_prs_per_author: number | null;
  /** 10 to 10,000, or null for no limit. */
  max_diff_lines: number | null;
  require_linked_issue: boolean;
  require_disclosure: boolean;
  require_tests_for_code: boolean;
  commercial_vendor_prs: AgentsPolicyVendorPrs;
  scout_vouches: AgentsPolicyScoutVouches;
}

export interface AgentsPolicyWarning {
  /** The directive's key (null only for too_many_warnings). */
  key: string | null;
  /** At most 80 code points, control, format and surrogate characters removed (null only for too_many_warnings). */
  value: string | null;
  reason: AgentsPolicyWarningReason;
  /** The line of AGENTS.md, from 1 (null only for too_many_warnings). */
  line: number | null;
}

/** parseAgentsMdPolicy's result (frozen). */
export interface AgentsPolicy {
  protocol: 'gitbills-agents-policy/1';
  present: boolean;
  path: string;
  source: AgentsPolicySource;
  truncated: boolean;
  rules: AgentsPolicyRules;
  /** The rules a directive of a policy section sets, in rule order. */
  explicit_keys: AgentsPolicyRuleKey[];
  /** Prose hints (advice only, never enforced), in hint order. */
  inferred_hints: AgentsPolicyHint[];
  /** At most 50, the last then too_many_warnings. */
  parse_warnings: AgentsPolicyWarning[];
  /** SHA-256 (lowercase hex) of JSON.stringify({protocol, rules}), the rules in protocol order. */
  policy_sha256: string;
}

/**
 * A pull request's facts, camelCase (the server's names) or snake_case (camelCase first). A fact of another type reads
 * as its default: a flag counts only when it is true, a count only as a whole number of 0 or more.
 */
export interface AgentsPolicyPullRequest {
  authorAssociation?: string | null;
  author_association?: string | null;
  authorIsBot?: boolean | null;
  author_is_bot?: boolean | null;
  hasMaintainerVouch?: boolean | null;
  has_maintainer_vouch?: boolean | null;
  hasScoutAval?: boolean | null;
  has_scout_aval?: boolean | null;
  hasReviewBond?: boolean | null;
  has_review_bond?: boolean | null;
  /** A GitBills preflight receipt: counts as a disclosure. */
  hasPreflightReceipt?: boolean | null;
  has_preflight_receipt?: boolean | null;
  /** The author's open pull requests in the repository, this one included (null: unknown). */
  openPrsByAuthor?: number | null;
  open_prs_by_author?: number | null;
  /** Added plus removed lines (null: unknown). */
  diffLines?: number | null;
  diff_lines?: number | null;
  touchesCode?: boolean | null;
  touches_code?: boolean | null;
  touchesTests?: boolean | null;
  touches_tests?: boolean | null;
  isVendorPr?: boolean | null;
  is_vendor_pr?: boolean | null;
  /** Read up to 1,024 characters. */
  title?: string | null;
  /** Read up to 65,536 characters. */
  body?: string | null;
}

export interface AgentsPolicyViolation {
  code: AgentsPolicyViolationCode;
  rule: AgentsPolicyRuleKey;
  severity: 'high' | 'medium';
  status: Exclude<AgentsPolicyStatus, 'pass'>;
  message: string;
}

export interface AgentsPolicyEvaluation {
  protocol: 'gitbills-agents-policy/1';
  compliant: boolean;
  status: AgentsPolicyStatus;
  exempt: 'maintainer' | null;
  violations: AgentsPolicyViolation[];
  inferred_hints: AgentsPolicyHint[];
  policy_sha256: string;
}

export interface AgentsPolicyDiffSummary {
  diff_lines: number;
  touches_code: boolean;
  touches_tests: boolean;
  changed_files: number;
}

/** Rule values for renderAgentsMdSnippet: a value as a line gives it (a string), or a boolean, a whole number or null. */
export type AgentsPolicyOverrides = Partial<Record<AgentsPolicyRuleKey | 'maxOpenPrsPerAuthor' | 'maxDiffLines' | 'requireLinkedIssue'
  | 'requireDisclosure' | 'requireTestsForCode' | 'commercialVendorPrs' | 'scoutVouches', string | number | boolean | null>>;

export const AGENTS_POLICY_PROTOCOL: 'gitbills-agents-policy/1';
export const AGENTS_POLICY_MAX_BYTES: 262144;
export const AGENTS_POLICY_MAX_WARNINGS: 50;
export const AGENTS_POLICY_MAX_VALUE_CHARS: 200;
export const AGENTS_POLICY_WARNING_VALUE_CHARS: 80;
export const AGENTS_POLICY_MAX_TITLE_CHARS: 1024;
export const AGENTS_POLICY_MAX_BODY_CHARS: 65536;
export const AGENTS_POLICY_FILE_PATHS: readonly ['AGENTS.md', '.github/AGENTS.md'];
export const AGENTS_POLICY_PATH_PATTERN: string;
export const AGENTS_POLICY_MAX_PATH_CHARS: 504;
export const AGENTS_POLICY_HEADINGS: readonly ['pull requests from agents', 'agent pull requests', 'gitbills', 'gitbills policy'];
export const AGENTS_POLICY_RULE_KEYS: readonly AgentsPolicyRuleKey[];
export const AGENTS_POLICY_AGENTS_VALUES: readonly AgentsPolicyAgents[];
export const AGENTS_POLICY_VENDOR_VALUES: readonly AgentsPolicyVendorPrs[];
export const AGENTS_POLICY_SCOUT_VALUES: readonly AgentsPolicyScoutVouches[];
export const AGENTS_POLICY_DEFAULT_RULES: Readonly<AgentsPolicyRules>;
export const AGENTS_POLICY_LIMITS: Readonly<{max_open_prs_per_author: readonly [1, 20]; max_diff_lines: readonly [10, 10000]}>;
export const AGENTS_POLICY_NULL_WORDS: readonly ['null', 'none', 'unlimited', '~'];
export const AGENTS_POLICY_HINTS: readonly AgentsPolicyHint[];
export const AGENTS_POLICY_SOURCES: readonly AgentsPolicySource[];
export const AGENTS_POLICY_STATUSES: readonly AgentsPolicyStatus[];
export const AGENTS_POLICY_WARNING_REASONS: readonly AgentsPolicyWarningReason[];
export const AGENTS_POLICY_MAINTAINER_ASSOCIATIONS: readonly ['OWNER', 'MEMBER', 'COLLABORATOR'];
export const AGENTS_POLICY_VIOLATIONS: Readonly<Record<AgentsPolicyViolationCode, Readonly<Omit<AgentsPolicyViolation, 'code'>>>>;
export const AGENTS_POLICY_VIOLATION_CODES: readonly AgentsPolicyViolationCode[];
export const AGENTS_POLICY_SNIPPET_STARTER: Readonly<Partial<AgentsPolicyRules>>;
export const AGENTS_POLICY_SNIPPET_HEADING: '## Pull requests from agents';

export class AgentsPolicyError extends Error {
  code: AgentsPolicyErrorCode;
  constructor(code: AgentsPolicyErrorCode, message: string);
}

/** The gitbills-agents-policy/1 policy of an AGENTS.md text (null, undefined or '': no file, the default rules). */
export function parseAgentsMdPolicy(markdownText: string | null | undefined,
  options?: {path?: string | null; truncated?: boolean} | null): AgentsPolicy;
/** One pull request against a policy (null: the default policy). */
export function evaluatePrAgainstAgentsPolicy(policy: AgentsPolicy | Partial<AgentsPolicy> | Record<string, unknown> | null | undefined,
  pr?: AgentsPolicyPullRequest | Record<string, unknown> | null): AgentsPolicyEvaluation;
/** The six-line "## Pull requests from agents" block for AGENTS.md, overrides applied (no trailing newline). */
export function renderAgentsMdSnippet(overrides?: AgentsPolicyOverrides | null): string;
/** The rule values a policy's prose hints suggest, as overrides for renderAgentsMdSnippet. */
export function agentsPolicyOverridesFromHints(hints: readonly string[] | unknown): Partial<AgentsPolicyRules>;
/** The diff facts a CLI checks: added plus removed lines, and whether code or tests change. */
export function summarizeDiffForAgentsPolicy(diff: string): AgentsPolicyDiffSummary;
/** A policy (and its check of a pull request) as sanitized terminal lines. */
export function formatAgentsPolicyTerminal(policy: AgentsPolicy | unknown, evaluation?: AgentsPolicyEvaluation | unknown | null,
  options?: {command?: 'valun' | 'gitbills'; brief?: boolean}): string;
/** One Markdown line for a pull request description: the check's status, its violation count and the policy digest. */
export function agentsPolicyMarkdownLine(policy: AgentsPolicy | unknown, evaluation: AgentsPolicyEvaluation | unknown): string;
