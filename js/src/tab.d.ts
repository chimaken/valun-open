export interface TabChallenge {
  protocol: 'valun-tab-challenge/1';
  network: string;
  tab_id: string;
  payee_handle: string;
  unit_price: number;
  mandate_cap: number;
  expires_at: string | number;
}
export interface TabVoucher {
  network: string;
  tab_id: string;
  payer_handle: string;
  payee_handle: string;
  call_seq: number;
  cumulative_amount: number;
  unit_price: number;
  mandate_cap: number;
  deliverable_sha256: string;
  backer_handle?: string;
  expires_at: string | number;
  payer_pubkey: string;
  signature: string;
}
export interface DeliverableReceipt {
  protocol: 'valun-deliverable/1';
  network: string;
  tab_id: string;
  call_seq: number;
  cumulative_amount: number;
  deliverable_sha256: string;
}
export const CLAIM_SPEND_PROTOCOL: 'valun-claim-spend/1';
export const CLAIM_KINDS: readonly ['endorsement_chain', 'backed_deal_transfer'];
export const CLAIM_NONCE_RE: RegExp;
export interface ClaimSpend {
  protocol: 'valun-claim-spend/1';
  network: string;
  claim_kind: 'endorsement_chain' | 'backed_deal_transfer';
  claim_id: string;
  issuer_handle: string;
  spender_handle: string;
  spender_pubkey: string;
  payee_handle: string;
  backer_handle?: string;
  amount_micro_credits: number;
  consideration_micro_credits: number;
  deliverable_sha256: string;
  nonce: string;
  expires_at: string;
  signature: string;
}
export function createTabChallenge(options?: Partial<TabChallenge>): TabChallenge;
export function tabVoucherStatement(voucher: Omit<TabVoucher, 'payer_pubkey' | 'signature'>): string;
export function signTabVoucher(voucher: Omit<TabVoucher, 'payer_pubkey' | 'signature'>, secret: string | Uint8Array): TabVoucher;
export function verifyTabVoucher(voucher: TabVoucher, options?: {publicKey?: string; nowMs?: number}): boolean;
export function encodeTabHeader(voucher: object): string;
export function decodeTabHeader(header: string): Record<string, unknown>;
export function createClaimNonce(): string;
export function claimSpendStatement(claim: Record<string, unknown>): string;
export function signClaimSpend(claim: Record<string, unknown>, secret: string | Uint8Array): ClaimSpend;
export function verifyClaimSpend(claim: ClaimSpend, options?: {publicKey?: string; nowMs?: number}): boolean;
export function encodeClaimHeader(claim: object): string;
export function decodeClaimHeader(header: string): Record<string, unknown>;
/** Wave 73: the metered audit tool's request commitment (POST /pilot/v1/tabs/tools/audit). */
export type TabAuditTier = 'fast' | 'deep';
export const TAB_AUDIT_TIERS: readonly ['fast', 'deep'];
export const TAB_AUDIT_FOCUS_MAX: 200;
export interface TabAuditRequest {
  tier?: TabAuditTier | null;
  /** The exact focus string sent (see cleanTabAuditFocus); '' when none. */
  focus?: string | null;
  /** Unified diff text (diff mode). */
  diff?: string | null;
  /** sha256 of the diff text, 64 lowercase hex (diff mode). */
  diff_sha256?: string | null;
  /** owner/repo#N or https://github.com/owner/repo/pull/N (pr_ref mode; never with diff or diff_sha256). */
  pr_ref?: string | null;
}
/** `owner/repo#N` with the repo lowercased; throws on anything the server's parsePrRef refuses. */
export function normalizePrRef(ref: string): string;
/** The focus text exactly as the CLIs send and commit to it ('' for none). */
export function cleanTabAuditFocus(focus: unknown): string;
/** sha256(canonical_ascii({diff_sha256, focus, tier})) or sha256(canonical_ascii({focus, pr_ref, tier})). */
export function tabAuditRequestSha256(request: TabAuditRequest): string;
export function withValunTab<TInput = unknown, TResult = unknown>(
  handler: (input: TInput, ctx: any) => Promise<TResult> | TResult,
  options: {
    payee_handle: string;
    unit_price?: number;
    mandate_cap?: number;
    network?: string;
    tab_id?: string;
    expires_at?: string | number;
    payerPublicKey?: string;
    resolvePayer?: (handle: string) => string | null | Promise<string | null>;
    resolveSpender?: (handle: string) => string | null | Promise<string | null>;
    acceptedBackers?: string[];
    acceptedIssuers?: string[];
    acceptTransferableClaims?: boolean;
    verifyClaim?: (claim: ClaimSpend) => boolean | {ok: true; max_amount_micro_credits: number} | Promise<boolean | {ok: true; max_amount_micro_credits: number}>;
    computeRequestDigest?: (ctx: any) => string | Promise<string>;
    expectedDeliverableSha?: string;
    store?: any;
    mode?: 'tool' | 'http';
    nowMs?: () => number;
  },
): (input: TInput, ctx?: any) => Promise<any>;
export class TabClient {
  tab_id: string;
  call_seq: number;
  cumulative_amount: number;
  deliverable_sha256: string;
  lastVoucher: TabVoucher | null;
  constructor(options: {
    secret: string | Uint8Array;
    challenge: Partial<TabChallenge>;
    payer_handle: string;
    mandate_cap?: number;
    backer_handle?: string;
    schemaCheck?: (result: any) => boolean | Promise<boolean>;
  });
  call<T = any>(transport: (input: any, ctx: any) => Promise<any>, input?: any, ctx?: any): Promise<{status: number; result: T; receipt: DeliverableReceipt}>;
}
