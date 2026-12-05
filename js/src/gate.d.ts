export const GATE_PROTOCOL: 'valun-gate/1';
export const VOUCH_TD_PROTOCOL: 'valun-vouch-td/1';
export const VOUCH_TD_MAX_BYTES: 262144;
export const VOUCH_TD_MAX_LINES: 10000;
export const VOUCH_FILE_MAX_CHARS: 120;
/** Wave 74.5: the maintenance bots `fast_track_known_bots` passes (GitHub logins). */
export const KNOWN_MAINTENANCE_BOTS: readonly ['dependabot[bot]', 'renovate[bot]', 'github-actions[bot]', 'pre-commit-ci[bot]',
  'weblate[bot]', 'changeset-bot[bot]', 'mergify[bot]', 'allcontributors[bot]'];
export type VouchTdStatus = 'denounced' | 'vouched' | 'unlisted';
/** A parsed `VOUCHED.td` (valun-vouch-td/1): the server's lib/pilot/vouch-td.mjs result, key for key. */
export interface VouchedTdList {
  protocol: 'valun-vouch-td/1';
  platform: 'github';
  vouched: string[];
  denounced: string[];
  vouched_count: number;
  denounced_count: number;
  /** Lines that neither vouch nor denounce (a malformed handle, or a hidden-character line that reads as no denouncement). */
  ignored_lines: number;
  /** Entries for another platform (`gitlab:bob`). */
  other_platform_lines: number;
  /** Lines with control, bidi or invisible characters: never a vouch, still a denouncement where one reads. */
  unsafe_lines: number;
  /** Past 262,144 UTF-8 bytes or 10,000 lines; evaluateUnifiedPrGate refuses such a list (invalid_vouched_td). */
  truncated: boolean;
  list_sha256: string;
}
/** Only `platform: 'github'` is read (letter case and surrounding spaces aside); anything else throws invalid_platform. */
export function parseVouchedTd(text: string, options?: {platform?: string}): VouchedTdList;
/** The login is read as the server reads it: trimmed, one optional leading `@`, case-insensitive. */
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
 * pass. Anything else for those three throws invalid_field. A `vouched_td` past 262,144 UTF-8 bytes or 10,000 lines throws
 * invalid_vouched_td (W74-RT-02, as the server answers 400). `vouch_file` (a client-side input the server does not take)
 * names the path the list was read from: a diff that changes it adds scope reason touches_vouch_list and is never
 * pass_vouched_td (W74-RT-15); a bad path throws invalid_vouch_file. A bot is never pass_vouched_td, and a denounced
 * author's pr_comment carries no gate badge.
 */
export function evaluateUnifiedPrGate(input: Record<string, any>): Record<string, any>;
export function renderUnifiedGateWorkflow(input?: {
  repo?: string;
  maintainer?: string;
  minBondUnits?: number;
  origin?: string;
  version?: string;
}): string;
/**
 * Wave 76: readOnly writes the read-only flavor (pull_request only, contents: read and pull-requests: read, post-comment
 * 'false'); actionSha (40 hex, the commit of the v{version} tag) pins fitzss/valun-open by full commit SHA. Without
 * either the output is the Wave 74 workflow, byte for byte.
 */
export function renderUnifiedGateActionWorkflow(input: {
  repo?: string;
  maintainer?: string;
  minBondUnits?: number;
  origin?: string;
  version: string;
  vouchFile?: string | null;
  readOnly?: boolean;
  actionSha?: string | null;
}): string;
/** Wave 76: the commit each fitzss/valun-open release tag names (`git rev-parse vX.Y.Z^{commit}`), by version. */
export const GATE_ACTION_RELEASE_COMMITS: Readonly<Record<string, string>>;
/** The newest GATE_ACTION_RELEASE_COMMITS release at or below `version` (X.Y.Z), or null. */
export function gateActionReleasePin(version: string): {version: string; sha: string} | null;
/** The release whose tag GATE_ACTION_RELEASE_COMMITS records at commit `sha`, or null. */
export function gateActionReleaseOf(sha: string): string | null;
