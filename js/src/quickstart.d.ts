/** Wave 75 Track 4: `valun quickstart` (valun-quickstart/1). Python twin: python/src/valun/quickstart.py. */
import type {SignedEndorsementHop} from './endorse.js';

export const QUICKSTART_PROTOCOL: 'valun-quickstart/1';
export const QUICKSTART_DEFAULT_SERVER: 'https://gitbills.com';
export const QUICKSTART_ALLOWED_ORIGINS: readonly ['https://gitbills.com', 'https://valun.tech'];
export const QUICKSTART_DEFAULT_PR: 'crewAIInc/crewAI#5951';
export const QUICKSTART_AUDIT_PATH: '/pilot/v1/tabs/tools/audit';
export const QUICKSTART_LIVE_TIMEOUT_MS: 4000;
export const QUICKSTART_LIVE_MAX_BYTES: 65536;
export const QUICKSTART_MAX_UNIT_PRICE: 1000000;
export const QUICKSTART_NETWORK: 'valun-testnet-1';
export const QUICKSTART_MAINTAINER: 'alice-maint';
export const QUICKSTART_CONTRIBUTOR: 'bob-dev';
export const QUICKSTART_AUDIT_TERMS: Readonly<{payee_handle: 'valun-auditor'; unit_price: 50000; mandate_cap: 5000000}>;
export const QUICKSTART_NEXT_STEPS: readonly Readonly<{label: string; command: string}>[];
export const QUICKSTART_USAGE: string;

export interface QuickstartSpecimen {
  readonly id: 'hostile' | 'clean';
  readonly label: string;
  readonly repo: string;
  readonly pr_number: number;
  readonly pr_author: string;
  readonly author_association: string;
  readonly pr_title: string;
  readonly pr_body: string;
  readonly diff: string;
}
/** The two built-in pull requests stage 1 judges: [hostile, clean]. */
export const QUICKSTART_SPECIMENS: readonly [QuickstartSpecimen, QuickstartSpecimen];

/** Thrown for a bad option only (code 'bad_arguments'); every other failure is reported, never thrown. */
export class QuickstartError extends Error {
  code: 'bad_arguments';
  constructor(code: 'bad_arguments', message: string);
}

export interface QuickstartOptions {
  /** No network call at all (default false). */
  offline?: boolean;
  /** https://gitbills.com (default) or https://valun.tech, or a loopback origin (http(s)://localhost, 127.0.0.1, [::1]). */
  server?: string | null;
  /** The pull request the audit voucher pays for: owner/repo#N or its github.com URL (default crewAIInc/crewAI#5951). */
  pr?: string | null;
  /** With out: print the JSON report instead of the text receipt. */
  json?: boolean;
  /** The transport of the one live POST (default globalThis.fetch). */
  fetchImpl?: (url: string, init: Record<string, unknown>) => Promise<unknown>;
  /** The live probe's whole budget, 1 to 4000 ms (default 4000). */
  timeoutMs?: number;
  /** The clock in milliseconds (default Date.now()), for tests. */
  nowMs?: number;
  /** When given, the report is printed through it: JSON (json: true) or the receipt, one line per call. */
  out?: (line: string) => void;
}

export type QuickstartLiveError =
  | 'fetch_unavailable' | 'network_error' | 'timeout' | 'redirect_refused' | 'unexpected_status' | 'too_large'
  | 'bad_response' | 'bad_challenge' | 'request_binding_mismatch' | 'verify_failed';

export interface QuickstartSpecimenResult {
  id: 'hostile' | 'clean';
  label: string;
  repo: string;
  pr_number: number;
  pr_author: string | null;
  changed_paths: string[];
  slop_verdict: 'rejected_slop' | 'clean';
  slop_score: number;
  reason_codes: string[];
  slop_gate_sha256: string;
  decision: string;
  pass: boolean;
  bond_action: string;
  gate_sha256: string;
  diff_sha256: string;
  elapsed_ms: number;
}

export interface QuickstartTabChallenge {
  protocol: 'valun-tab-challenge/1';
  network: string;
  tab_id: string;
  payee_handle: string;
  unit_price: number;
  mandate_cap: number;
  expires_at: string;
}

export interface QuickstartTabVoucher {
  network: string;
  tab_id: string;
  payer_handle: string;
  payee_handle: string;
  call_seq: number;
  cumulative_amount: number;
  unit_price: number;
  mandate_cap: number;
  deliverable_sha256: string;
  backer_handle: string;
  expires_at: string;
  payer_pubkey: string;
  signature: string;
}

export interface QuickstartLive402 {
  attempted: boolean;
  probed: boolean;
  url: string;
  status: number | null;
  error: QuickstartLiveError | null;
  challenge: QuickstartTabChallenge | null;
  claim_challenge: {
    protocol: 'valun-claim-spend/1';
    payee_handle: string;
    min_amount_micro_credits: number;
    accepted_claim_modes: string[];
    header: 'X-Valun-Claim';
  } | null;
  request_sha256: string | null;
  request_binding_matches: boolean | null;
  voucher: QuickstartTabVoucher | null;
  voucher_sha256: string | null;
  verified: boolean | null;
  elapsed_ms: number;
}

export interface QuickstartReport {
  protocol: 'valun-quickstart/1';
  /** Every check below is true (null: not applicable). */
  ok: boolean;
  offline: boolean;
  server: string;
  pr_ref: string;
  live_402_probed: boolean;
  network_calls: 0 | 1;
  files_written: 0;
  checks: {
    hostile_rejected: boolean;
    clean_paused_at_layer2: boolean;
    layer1_consistent: boolean;
    vouch_verified: boolean;
    vouch_commit_pinned: boolean;
    vouch_passes_gate: boolean;
    voucher_verified: boolean;
    voucher_request_bound: boolean;
    live_voucher_verified: boolean | null;
  };
  layer1: {
    protocol: 'valun-slop-gate/2';
    gate_protocol: 'valun-gate/1';
    specimens: [QuickstartSpecimenResult, QuickstartSpecimenResult];
  };
  endorsement: {
    protocol: 'valun-endorse/1';
    maintainer_handle: 'alice-maint';
    maintainer_pubkey: string;
    contributor_handle: 'bob-dev';
    contributor_pubkey: string;
    purpose: 'vouch_pr';
    target_ref: string;
    /** 40 hex: the pinned head commit (the specimen's diff_sha256[:40]). */
    commit_sha: string;
    /** `<repo>/commit/<commit_sha>`, signed with the hop. */
    origin_ref: string;
    chain_id: string;
    hop_sha256: string;
    verified: boolean;
    other_commit_rejected: boolean;
    decision_before: string;
    decision_after: string;
    pass_after: boolean;
    bond_action_after: string;
    gate_sha256_after: string;
    cash_cost_usd: 0;
    hop: SignedEndorsementHop;
    elapsed_ms: number;
  };
  tab_voucher: {
    protocol: 'valun-tab-voucher/1';
    payer_handle: 'bob-dev';
    payer_pubkey: string;
    pr_ref: string;
    tier: 'fast';
    request_sha256: string;
    challenge: QuickstartTabChallenge;
    voucher: QuickstartTabVoucher;
    voucher_sha256: string;
    verified: boolean;
    other_request_rejected: boolean;
    live_402: QuickstartLive402;
    elapsed_ms: number;
  };
  digests: {
    gate_sha256: string;
    endorsement_chain_id: string;
    voucher_sha256: string;
    voucher_bound_to: 'live_402' | 'local_challenge';
  };
  next_steps: {label: string; command: string}[];
  elapsed_ms: number;
}

/** The live probe's origin (trailing slashes removed); throws QuickstartError for anything not allowlisted. */
export function quickstartServerOrigin(server?: string): string;
/** Runs the four stages; throws QuickstartError('bad_arguments') for a bad option, and nothing else. */
export function runQuickstart(options?: QuickstartOptions): Promise<QuickstartReport>;
/** The report as one line of JSON, every character outside printable ASCII a \u escape. */
export function quickstartJson(report: QuickstartReport): string;
/** The <= 25-line printable-ASCII receipt. */
export function formatQuickstartText(report: unknown): string;
/** `valun quickstart [--offline] [--json] [--pr REF] [--server URL] [--help]`: 0 all checks passed, 1 one failed, 2 bad argument. */
export function runQuickstartCli(
  argv?: string[],
  options?: {
    out?: (line: string) => void;
    err?: (line: string) => void;
    fetchImpl?: QuickstartOptions['fetchImpl'];
    timeoutMs?: number;
    nowMs?: number;
  },
): Promise<0 | 1 | 2>;
