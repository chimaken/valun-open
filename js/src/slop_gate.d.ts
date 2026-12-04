export const SLOP_GATE_PROTOCOL: 'valun-slop-gate/2';
export const SLOP_SCORE_THRESHOLD: 50;
export function canonicalAscii(value: unknown): string;
export function sha256Hex(text: string): string;
export function parseUnifiedDiff(diffText: string): {
  files: Array<{oldPath: string | null; newPath: string | null; isNewFile: boolean; added: string[]; removed: string[]}>;
  changedPaths: string[];
  linesAdded: number;
  linesRemoved: number;
};
export function evaluatePrSlopGate(input?: {
  title?: string;
  pr_title?: string;
  body?: string;
  pr_body?: string;
  diff?: string;
  issue?: Record<string, any> | null;
  zero_dependency_repo?: boolean;
  repo_roots?: string[];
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
