export const GATE_PROTOCOL: 'valun-gate/1';
export const VOUCH_TD_PROTOCOL: 'valun-vouch-td/1';
export const VOUCH_TD_MAX_BYTES: 262144;
export const VOUCH_TD_MAX_LINES: 10000;
export const VOUCH_FILE_MAX_CHARS: 120;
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
