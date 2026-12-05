export const GATE_PROTOCOL: 'valun-gate/1';
export const VOUCH_TD_PROTOCOL: 'valun-vouch-td/1';
export const VOUCH_TD_MAX_BYTES: 262144;
export const VOUCH_TD_MAX_LINES: 10000;
export const VOUCH_FILE_MAX_CHARS: 120;
/** Wave 74.5: the maintenance bots `fast_track_known_bots` passes (GitHub logins). */
export const KNOWN_MAINTENANCE_BOTS: readonly ['dependabot[bot]', 'renovate[bot]', 'github-actions[bot]', 'pre-commit-ci[bot]',
  'weblate[bot]', 'changeset-bot[bot]', 'mergify[bot]', 'allcontributors[bot]'];
export type VouchTdStatus = 'denounced' | 'vouched' | 'unlisted';
export interface VouchedTdList {
  protocol: 'valun-vouch-td/1';
  platform: string;
  vouched: string[];
  denounced: string[];
  vouched_count: number;
  denounced_count: number;
  ignored_lines: number;
  truncated: boolean;
  list_sha256: string;
}
export function parseVouchedTd(text: string, options?: {platform?: string}): VouchedTdList;
export function lookupVouchedTd(
  list: string | Pick<VouchedTdList, 'vouched' | 'denounced'>,
  login: string,
  options?: {platform?: string},
): VouchTdStatus;
export function cleanVouchFilePath(path: string): string;
export function parseGithubRemoteUrl(url: string): string | null;
export function parseGitConfigOriginUrl(text: string | null): string | null;
export function gateReadmeBadgeMarkdown(input: {repo: string; origin?: string}): string;
/**
 * The unified valun-gate/1 PR gate, decision for decision and gate_sha256 for gate_sha256 the server's. Besides the 0.9.16
 * inputs: `vouched_td` (a VOUCHED.td text; adds vouch_td_status and vouch_td_sha256 to the hashed core and the full
 * vouch_td report beside it; a denounced author is rejected whatever else passes), `known_ai_config_roots` (at most 256
 * strings of 1 to 256 characters, forwarded to evaluatePrSlopGate), and the opt-in fast tracks `fast_track_contributors`
 * (a non-bot CONTRIBUTOR passes a clean diff as pass_returning_contributor) and `fast_track_known_bots` (a
 * KNOWN_MAINTENANCE_BOTS bot passes a clean diff as pass_allowlisted_bot): booleans, false by default, below every other
 * pass. Anything else for those three throws invalid_field.
 */
export function evaluateUnifiedPrGate(input: Record<string, any>): Record<string, any>;
export function renderUnifiedGateWorkflow(input?: {
  repo?: string;
  maintainer?: string;
  minBondUnits?: number;
  origin?: string;
  version?: string;
}): string;
export function renderUnifiedGateActionWorkflow(input: {
  repo?: string;
  maintainer?: string;
  minBondUnits?: number;
  origin?: string;
  version: string;
  vouchFile?: string | null;
}): string;
