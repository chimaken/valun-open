export const ENDORSE_PROTOCOL: 'valun-endorse/1';
export const PR_OUTCOME_PROTOCOL: 'valun-pr-outcome/1';
export const ENDORSE_PURPOSES: readonly ['relay_bounty', 'vouch_pr', 'pay_peer', 'redeem_compute'];
export const PR_OUTCOMES: readonly ['merged', 'closed_unmerged', 'slop_rejected', 'post_merge_reverted'];
export const ENDORSE_ID_RE: RegExp;

export type EndorsePurpose = 'relay_bounty' | 'vouch_pr' | 'pay_peer' | 'redeem_compute';
export type PrOutcome = 'merged' | 'closed_unmerged' | 'slop_rejected' | 'post_merge_reverted';

export interface EndorsementHopFields {
  network?: string;
  chain_id?: string;
  hop_index?: number;
  prev_hop_sha256?: string;
  origin_ref: string;
  endorser_handle: string;
  endorsee_handle: string;
  amount_micro_credits?: number;
  purpose?: EndorsePurpose;
  target_ref: string;
  expires_at?: string;
}

export interface SignedEndorsementHop extends Required<EndorsementHopFields> {
  endorser_pubkey: string;
  signature: string;
}

export function createEndorseChainId(): string;
export function endorseStatement(hop: SignedEndorsementHop | EndorsementHopFields): string;
export function signEndorsementHop(fields: EndorsementHopFields, secretKey: string | Uint8Array): SignedEndorsementHop;
export function verifyEndorsementHop(hop: SignedEndorsementHop, options?: {publicKey?: string; nowMs?: number}): boolean;
export function endorseHopDigest(hop: SignedEndorsementHop | EndorsementHopFields): string;
export function verifyEndorsementChain(hops: SignedEndorsementHop[], options?: {nowMs?: number}): Record<string, unknown>;
export function prOutcomeStatement(outcome: Record<string, unknown>): string;
export function signPrOutcome(fields: Record<string, unknown>, secretKey: string | Uint8Array): Record<string, unknown>;
export function verifyPrOutcome(outcome: Record<string, unknown>, options?: {publicKey?: string; nowMs?: number}): boolean;
export function prOutcomeDigest(outcome: Record<string, unknown>): string;

/** Wave 73: Acceptance House observatory helpers (pure; the network read is flagship_mcp.js fetchHousesScorecard). */
export const HOUSES_DEFAULT_SERVER: 'https://gitbills.com';
export const SCORECARD_PROTOCOL: 'valun-underwriter-scorecard/1';
export const SCORECARD_GROUPS: readonly ['independent', 'operator_and_team', 'unknown'];
/** The server's origin without trailing slashes; throws unless https:// (http:// only for localhost, 127.0.0.1, [::1]). */
export function housesServerOrigin(server?: string): string;
/** {origin}/pilot/v1/endorse/scorecard, with ?handle= for one underwriter. */
export function housesScorecardUrl(options?: {server?: string; handle?: string | null}): string;
/** `[![GitBills Underwriter](<server>/badge/underwriter/<handle>.svg)](<server>/houses?handle=<handle>)` */
export function underwriterBadgeMarkdown(handle: string, options?: {server?: string}): string;
/** The concise printable-ASCII Acceptance House table `valun houses` prints for a scorecard body. */
export function formatScorecardSummary(scorecard: unknown): string;
