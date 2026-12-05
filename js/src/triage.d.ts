/** Standalone GitHub pull-request queue triage (valun-triage/1, Wave 75); see triage.js. */
import type {DeepStaticSignal, DeepStaticSeverity} from './security_scan.js';

export const TRIAGE_PROTOCOL: 'valun-triage/1';
export const TRIAGE_GITHUB_API: 'https://api.github.com';
export const TRIAGE_DEFAULT_LIMIT: 15;
export const TRIAGE_MAX_LIMIT: 50;
export const TRIAGE_MCP_MAX_LIMIT: 20;
export const TRIAGE_MAX_DIFF_BYTES: 262144;
export const TRIAGE_RECENT_CLOSED: 15;
export type TriageBucket = 'attention_required' | 'ready_for_review' | 'batch_triage_bursts_and_vendors' | 'newcomers_awaiting_vouch';
export const TRIAGE_BUCKETS: readonly TriageBucket[];
export const VOUCHED_TD_PATHS: readonly ['.github/VOUCHED.td', 'VOUCHED.td'];
export const CODEOWNERS_PATHS: readonly ['.github/CODEOWNERS', 'CODEOWNERS', 'docs/CODEOWNERS'];
export const VENDOR_DIRECTORIES: readonly string[];
export type TriageErrorCode =
  | 'invalid_repo' | 'invalid_limit' | 'invalid_token' | 'repo_not_found' | 'private_repo_refused' | 'github_unauthorized'
  | 'github_rate_limited' | 'github_forbidden' | 'github_fetch_failed' | 'redirect_refused' | 'network_error' | 'too_large'
  | 'bad_response';
export class TriageError extends Error {
  code: TriageErrorCode;
  constructor(code: TriageErrorCode, message?: string);
}
export interface TriageOptions {
  /** OWNER/REPO or https://github.com/OWNER/REPO. */
  repo: string;
  /** 1 to 50 (or maxLimit); 15 when left out. */
  limit?: number | null;
  /** Else GITHUB_TOKEN, then GH_TOKEN of env. Sent to https://api.github.com only. */
  token?: string | null;
  fetchImpl?: typeof fetch;
  /** Where GITHUB_TOKEN and GH_TOKEN are read (process.env where there is one). */
  env?: Record<string, string | undefined>;
  /** Refuse a private repository (private_repo_refused): the MCP tool sets it. */
  publicOnly?: boolean;
  maxLimit?: number;
  timeoutMs?: number;
}
export interface TriagePr {
  pr_number: number;
  pr_url: string;
  /** Sanitized: one line, hidden and bidi characters as [U+XXXX], at most 200 code points. */
  title: string;
  author: string | null;
  author_association: string;
  /** COLLABORATOR when L2-1 recognized the author (maintainer_source). */
  effective_association: string;
  maintainer_source: 'merged_by' | 'codeowners' | null;
  author_is_bot: boolean;
  draft: boolean;
  created_at: string | null;
  bucket: TriageBucket;
  reasons: string[];
  queue_flags: Array<'micro_pr_burst' | 'vendor_integration_listing'>;
  decision: string;
  pass: boolean;
  bond_action: string;
  slop_detected: boolean;
  slop_score: number;
  slop_reasons: string[];
  scope_reasons: string[];
  vouch_td_status: 'vouched' | 'denounced' | 'unlisted' | null;
  security: {risk_grade: 'A' | 'B' | 'C' | 'D' | 'F'; risk_score: number; signal_count: number; signals: DeepStaticSignal[]};
  files_changed: number;
  lines_added: number;
  lines_removed: number;
  diff_bytes: number;
  truncated_diff: boolean;
  diff_sha256: string | null;
  gate_sha256: string | null;
}
export interface TriageResult {
  protocol: 'valun-triage/1';
  repo: string;
  full_name: string | null;
  default_branch: string | null;
  private: boolean;
  limit: number;
  authenticated: boolean;
  github_requests: number;
  summary: {
    open_prs: number; evaluated: number; skipped_too_large: number; failed: number;
    attention_required: number; ready_for_review: number; batch_triage_bursts_and_vendors: number; newcomers_awaiting_vouch: number;
    slop_flagged: number; security_flagged: number; micro_pr_bursts: number; vendor_integration_listings: number;
    maintainers_recognized: number; recent_merges_checked: number; codeowners_path: string | null;
    vouched_td_path: string | null; vouched_td_sha256: string | null;
  };
  buckets: Record<TriageBucket, number[]>;
  prs: TriagePr[];
  skipped_too_large: Array<{pr_number: number; title: string; author: string | null; reason: 'github_diff_too_large'}>;
  failed: Array<{pr_number: number; error: string}>;
  micro_pr_bursts: Array<{author: string | null; pr_numbers: number[]; within_24h: number; micro_prs: number}>;
  tracker_mutated: false;
}
export type {DeepStaticSeverity};
/** Read a repository's open pull requests from https://api.github.com and sort the queue. Throws TriageError. */
export function triageGithubRepo(options: TriageOptions): Promise<TriageResult>;
export function formatTriageTerminal(result: TriageResult): string;
export function formatTriageMarkdown(result: TriageResult): string;
export function parseCodeownersLogins(text: string): string[];
export function triageDisplayText(value: unknown, max?: number): string;
export function resolveGithubToken(token?: string | null, env?: Record<string, string | undefined>): string | null;
