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
    verifyClaim?: (claim: ClaimSpend) => boolean | Promise<boolean>;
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
