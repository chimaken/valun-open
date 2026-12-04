export const MICROTASK_PROTOCOL: 'valun-microtask/1';
export const MICROTASK_GRADE_PROTOCOL: 'valun-microtask-grade/1';
export const MICROTASK_GATE_PROTOCOL: 'valun-microtask-gate/1';
export const MICROTASK_CLASSES: readonly ['parity_vector', 'coverage_sniper', 'fuzz_counterexample', 'security_guard', 'doc_verifier', 'eval_canary'];
export const MAX_MICROTASK_DIFF_BYTES: 262144;
export const CURATED_VALUN_MICROTASKS: readonly MicrotaskSpec[];

export type MicrotaskClass = (typeof MICROTASK_CLASSES)[number];

export interface MicrotaskSpec {
  task_id: string;
  repo: string;
  task_class: MicrotaskClass;
  title: string;
  reward_micro_credits: number;
  reward_credits_display: string;
  allowed_paths: readonly string[];
  forbidden_paths: readonly string[];
  min_test_assertions: number;
  max_diff_lines: number;
  verify_cmd: string;
  acceptance_criteria?: string;
}

export interface ReputationTier {
  tier: 'tier_0_unverified' | 'tier_1_passport' | 'tier_2_underwriter' | 'tier_3_counter';
  label: string;
  clean_pr_passport: boolean;
  bond_required: boolean;
  vouch_capacity: number;
  clean_rate_bps: number;
  verified_tasks: number;
  slop_forfeits: number;
}

export interface MicrotaskEconomySimulation {
  illustrative: true;
  reserve_usd: number;
  avg_task_cents: number;
  credit_velocity: number;
  cash_only_commits: number;
  loop_cleared_commits: number;
  gross_work_usd: number;
  net_residual_settled_usd: number;
}

export interface MicrotaskGradeResult {
  protocol: 'valun-microtask-grade/1';
  task_id: string | null;
  pass: boolean;
  grade: 'verified_pass' | 'preflight_clean_awaiting_ci' | 'rejected_slop' | 'rejected_scope' | 'rejected_tests_failed';
  slop_detected: boolean;
  bond_action: 'forfeit_recommended' | 'release_on_ci_pass' | 'hold_for_revision';
  changed_paths: string[];
  lines_added: number;
  lines_removed: number;
  added_test_assertions: number;
  slop_reasons: string[];
  scope_reasons: string[];
  diff_sha256: string;
  verify_cmd: string | null;
  tracker_mutated: false;
  grade_sha256: string;
}

export function evaluateReputationTier(input?: {verified_tasks?: number; slop_forfeits?: number}): ReputationTier;
export function simulateMicrotaskEconomy(input?: {reserve_usd?: number; task_cents?: number; velocity?: number}): MicrotaskEconomySimulation;
export function gradeMicrotaskSubmission(input: {
  task_id?: string | null;
  task?: MicrotaskSpec | null;
  diff: string;
  pr_body?: string;
  tests_passed?: boolean | null;
}): MicrotaskGradeResult;
export function buildRepoMicrotaskStarter(input?: {repo?: string; reserve_usd?: number}): Record<string, any>;
export function detectMicrotaskId(text: string, tasks?: readonly MicrotaskSpec[]): string | null;
export function evaluateMicrotaskPrGate(input: {
  diff: string;
  task_id?: string | null;
  task?: MicrotaskSpec | null;
  tasks?: readonly MicrotaskSpec[];
  pr_title?: string;
  pr_body?: string;
  pr_author?: string;
  pr_number?: number | null;
  repo?: string;
  tests_passed?: boolean | null;
  passport_verified?: boolean;
  issuer_handle?: string;
}): Record<string, any>;
export function renderMicrotaskGateWorkflow(input?: {repo?: string; issuer?: string; version?: string}): string;
