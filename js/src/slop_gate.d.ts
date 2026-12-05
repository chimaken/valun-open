export const SLOP_GATE_PROTOCOL: 'valun-slop-gate/2';
export const SLOP_SCORE_THRESHOLD: 50;
export const DEFAULT_MAX_DIFF_BYTES: 524288;
export function asciiTrim(s: unknown): string;
export function foldForMatch(s: unknown): string;
export function canonicalAscii(value: unknown): string;
export function sha256Hex(text: string): string;
export function safeMarkdownInline(value: unknown, maxLen?: number): string;
export function cleanGateOrigin(origin?: string): string;
/** One file of a parsed diff. Wave 74.5 (W74-T4): paths also come from the `diff --git` header, so binary, rename and
 * mode-only entries count; renamedFrom is the `rename from` path; sawOld / sawNew record the ---/+++ lines read. */
export interface UnifiedDiffFile {
  oldPath: string | null;
  newPath: string | null;
  isNewFile: boolean;
  isDeleted: boolean;
  isBinary: boolean;
  renamedFrom: string | null;
  sawOld: boolean;
  sawNew: boolean;
  added: string[];
  removed: string[];
}
export function parseUnifiedDiff(diffText: string, maxBytes?: number): {
  files: UnifiedDiffFile[];
  changedPaths: string[];
  linesAdded: number;
  linesRemoved: number;
  truncated: boolean;
};
export function evaluatePrSlopGate(input?: {
  repo?: string;
  title?: string;
  pr_title?: string;
  body?: string;
  pr_body?: string;
  diff?: string;
  issue?: Record<string, any> | null;
  zero_dependency_repo?: boolean;
  repo_roots?: string[];
  /** Wave 74.5 (W74-T1): AI-config roots the base branch already tracks (`CLAUDE.md`, `.claude/`, ...): a new file under
   * one is maintenance, not an introduced AI artifact. Read them from the default branch, never the PR head. */
  known_ai_config_roots?: string[];
  max_diff_bytes?: number;
}): {
  protocol: 'valun-slop-gate/2';
  verdict: 'rejected_slop' | 'clean';
  slop_detected: boolean;
  score: number;
  raw_score: number;
  threshold: number;
  reason_codes: string[];
  files_changed: number;
  changed_paths: string[];
  lines_added: number;
  lines_removed: number;
  touches_tests: boolean;
  gate_sha256: string;
};
