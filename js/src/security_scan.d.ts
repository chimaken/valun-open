/** Standalone 14-rule static security scan and local Diff X-Ray (Wave 75); see security_scan.js. */
export type DeepStaticRuleId =
  | 'dangerous_eval_or_exec'
  | 'shell_command_interpolation'
  | 'prototype_pollution_sink'
  | 'unsafe_sql_interpolation'
  | 'unpinned_github_action'
  | 'insecure_http_fetch_or_redirect'
  | 'hardcoded_secret_or_jwt'
  | 'redos_nested_quantifier'
  | 'curl_pipe_shell'
  | 'supply_chain_install_hook'
  | 'tls_verification_disabled'
  | 'unsafe_deserialization'
  | 'cors_wildcard_credentials'
  | 'agent_prompt_injection_smuggling';
/** `info`: a code-sink rule inside a test file (W74-D3): listed, 0 points. */
export type DeepStaticSeverity = 'critical' | 'high' | 'medium' | 'info';
export interface DeepStaticSignal {
  rule: DeepStaticRuleId | 'line_truncated_unscanned';
  severity: DeepStaticSeverity;
  /** The `+++ b/<path>` of the file (at most 200 UTF-16 units), or null. */
  file: string | null;
  /** 1-based line of the diff the signal was raised on. */
  diff_line: number;
  remediation: string;
}
/** The server's runDeepStaticSignals answer, key for key. */
export interface DeepStaticResult {
  signal_count: number;
  /** critical 35, high 25, medium 10, info 0 per signal, capped at 100. */
  risk_score: number;
  risk_grade: 'A' | 'B' | 'C' | 'D' | 'F';
  rules_checked: 14;
  /** Critical first, then high, medium and info, each in diff order; at most 64. */
  signals: DeepStaticSignal[];
}
export const DEEP_STATIC_RULE_IDS: readonly DeepStaticRuleId[];
export const DEEP_STATIC_RULE_SEVERITIES: Readonly<Record<DeepStaticRuleId, 'critical' | 'high' | 'medium'>>;
export const DEEP_STATIC_RULE_REMEDIATIONS: Readonly<Record<DeepStaticRuleId | 'line_truncated_unscanned', string>>;
export const DEEP_STATIC_SEVERITY_SCORE: Readonly<{critical: 35; high: 25; medium: 10; info: 0}>;
/** The 14 rules over a unified diff's added lines: the server's answer byte for byte. Never throws. */
export function runDeepStaticSignals(diffText: string | null | undefined): DeepStaticResult;

export const AUDIT_PROTOCOL: 'gitbills-pr-audit/1';
export const CHECK_PROTOCOL: 'gitbills-diff-check/1';
export type DiffCheckVerdict = 'blocked_security' | 'blocked_slop' | 'clean';
export const CHECK_VERDICTS: readonly ['blocked_security', 'blocked_slop', 'clean'];
export const CHECK_LOCAL_MAX_DIFF_BYTES: 262144;
export const CHECK_LOCAL_MAX_TITLE_CHARS: 1000;
export const CHECK_LOCAL_MAX_BODY_CHARS: 65536;
/** The server's /check (gitbills-diff-check/1) answer, computed locally; elapsed_ms is this machine's. */
export interface DiffCheckResult {
  protocol: 'gitbills-diff-check/1';
  elapsed_ms: number;
  diff_bytes: number;
  diff_sha256: string;
  overall_verdict: DiffCheckVerdict;
  /** security_signals, secret_findings, trojan_source_bidi, unsafe_path, symlink_mode, slop_detected. */
  verdict_reasons: string[];
  security: {
    risk_grade: 'A' | 'B' | 'C' | 'D' | 'F';
    risk_score: number;
    signal_count: number;
    rules_checked: 14;
    signals: Array<{rule: DeepStaticSignal['rule']; severity: DeepStaticSeverity; file: string | null; line: number | null; diff_line: number; remediation: string}>;
  };
  audit: {
    protocol: 'gitbills-pr-audit/1';
    verdict: 'clean' | 'flagged';
    files_changed: number;
    lines_added: number;
    lines_removed: number;
    touches_tests: boolean;
    sensitive_paths: string[];
    /** Rule names (aws_access_key, github_token, ...), never the secret. */
    secret_findings: string[];
    hunk_problems: Array<{rule: string; path: string | null; line: number}>;
  };
  slop_gate: {
    protocol: 'valun-slop-gate/2';
    slop_detected: boolean;
    slop_score: number;
    threshold: number;
    slop_reasons: string[];
    added_test_assertions: number;
    gate_sha256: string;
  };
  persisted: false;
  tracker_mutated: false;
}
/**
 * The server's Diff X-Ray (/check) on this machine. diff: at most 262,144 UTF-8 bytes; title at most 1,000 characters;
 * body at most 65,536. Throws an Error with code invalid_field, invalid_diff or diff_too_large.
 */
export function checkDiffLocal(input: {diff: string; title?: string | null; body?: string | null}): DiffCheckResult;
/** A check as terminal lines (`valun gate check --security`). */
export function formatDiffCheckTerminal(check: DiffCheckResult): string;
