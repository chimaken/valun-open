/** Contributor and coding-agent pre-flight (valun-preflight/1, Wave 77); see preflight.js. */
export const PREFLIGHT_PROTOCOL: 'valun-preflight/1';
export const PREFLIGHT_DEFAULT_ORIGIN: 'https://gitbills.com';
export const PREFLIGHT_NPM_PACKAGE: '@fitzdoud/valun';
export const PREFLIGHT_MAX_DIFF_BYTES: 262144;
export const PREFLIGHT_MAX_TITLE_CHARS: 1000;
export const PREFLIGHT_MAX_BODY_CHARS: 65536;
export const PREFLIGHT_MAX_PR_NUMBER: 9999999;
export const PREFLIGHT_MAX_SIGNALS: 64;
export const PREFLIGHT_MAX_KNOWN_ROOTS: 256;
export const PREFLIGHT_MAX_KNOWN_ROOT_CHARS: 256;
/** ok is false exactly for blocked_slop and blocked_security; empty_diff only with allowEmpty. */
export type PreflightVerdict = 'ready' | 'review_recommended' | 'blocked_slop' | 'blocked_security' | 'empty_diff';
export const PREFLIGHT_VERDICTS: readonly PreflightVerdict[];
export type PreflightSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export const PREFLIGHT_SEVERITIES: readonly PreflightSeverity[];
export type PreflightErrorCode =
  | 'invalid_options' | 'invalid_diff' | 'diff_too_large' | 'invalid_field' | 'invalid_repo' | 'invalid_pr_number';
export class PreflightError extends Error {
  code: PreflightErrorCode;
  constructor(code: PreflightErrorCode, message: string);
}
export interface PreflightOptions {
  /** A unified diff of at most 262,144 UTF-8 bytes; required (non-blank) unless allowEmpty. */
  diff?: string | null;
  /** At most 1,000 UTF-16 units. */
  title?: string | null;
  /** At most 65,536 UTF-16 units. */
  body?: string | null;
  /** OWNER/REPO (or https://github.com/OWNER/REPO): ASCII letters, digits, ., _ and -, no part starting with - or being . or ... */
  repo?: string | null;
  /** 1 to 9,999,999. */
  prNumber?: number | null;
  /** AI-config files and folders the base branch already tracks (CLAUDE.md, .claude): at most 256 printable ASCII paths. */
  knownAiConfigRoots?: readonly string[] | null;
  /** The receipt URLs' origin: a clean https origin (http on loopback), else https://gitbills.com. */
  origin?: string | null;
  /** A blank diff answers verdict empty_diff (ok) instead of throwing invalid_diff. */
  allowEmpty?: boolean | null;
}
export interface PreflightSignal {
  source: 'security' | 'audit' | 'slop';
  rule: string;
  severity: PreflightSeverity;
  /** A line of the new file, or null. */
  line: number | null;
  /** The Diff X-Ray's display path (hidden characters as [U+XXXX], key shapes redacted), or null. */
  path: string | null;
  remediation: string;
}
export interface PreflightReport {
  protocol: 'valun-preflight/1';
  ok: boolean;
  verdict: PreflightVerdict;
  risk_grade: 'A' | 'B' | 'C' | 'D' | 'F';
  /** Security and audit findings: 35 a critical, 25 a high, 10 a medium one; at most 100. */
  risk_score: number;
  slop_score: number;
  slop_reasons: string[];
  security_signal_count: number;
  /** Audit secret patterns an added line confirms by key shape (not obvious fixtures or parts of words). */
  secret_finding_count: number;
  /** Critical first, then high, medium, low and info; security, audit, slop; at most 64. */
  signals: PreflightSignal[];
  /** SHA-256 of the diff's UTF-8 with each CRLF read as LF; '' for an empty diff. */
  diff_sha256: string;
  /** Layer 1's gate_sha256 (valun-slop-gate/2); '' for an empty diff. */
  slop_gate_sha256: string;
  repo: string | null;
  pr_number: number | null;
  urls: {repo_triage_url: string | null; pr_receipt_url: string | null};
  /** Two lines for a pull request description: values in code spans, no HTML. */
  markdown_receipt: string;
}
/** The pre-flight report of one unified diff; throws PreflightError for arguments it cannot read. */
export function evaluatePrPreflight(options?: PreflightOptions): PreflightReport;
/** The report as sanitized terminal lines, ending with the "replace hub with bills" URL when the repository is known. */
export function formatPreflightTerminal(report: PreflightReport | unknown, options?: {command?: 'valun' | 'gitbills'} | null): string;
/** The four-line CLAUDE.md / AGENTS.md rule (version X.Y.Z, or unpinned when null). */
export function renderClaudePreflightRule(options?: {version?: string | null; repo?: string | null}): string;
/** owner/repo, ASCII-lowercased; null for none; throws PreflightError invalid_repo. */
export function cleanPreflightRepo(repo: string | null | undefined): string | null;
/** origin when it is a clean https origin (http on loopback), else https://gitbills.com. */
export function cleanPreflightOrigin(origin: unknown): string;
