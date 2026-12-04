export const ZCASH_PROTOCOL: 'valun-zcash-settlement/1';
export const ZCASH_VERIFY_PROTOCOL: 'valun-zcash-verify/2';
export const ZCASH_VERIFY_PROTOCOL_V3: 'valun-zcash-verify/3';
export const CHAIN_WITNESS_PROTOCOL: 'valun-zcash-chain-witness/1';
export const CHAIN_WITNESS_UNSIGNED_FIELDS: readonly string[];
export const CHAIN_WITNESS_ALL_FIELDS: readonly string[];
export const ZCASH_MEMO_PROTOCOL: 'valun-zcash-memo/1';
export const ZCASH_RAIL_MAINNET: 'zcash-shielded';
export const ZCASH_RAIL_TESTNET: 'zcash-testnet';
export const ZCASH_MEMO_MAX_BYTES: 512;
export const ZATOSHI_PER_ZEC: 100000000;
export const MAX_ZATOSHI: 2100000000000000;
export const ZCASH_KINDS: readonly ['tab_settlement', 'bounty_redemption', 'counter_redemption', 'bond_settlement', 'loop_residual'];
export const ILLUSTRATIVE_TESTNET_UA: string;
export const ILLUSTRATIVE_TESTNET_UIVK: string;

export type ZcashKind = (typeof ZCASH_KINDS)[number];

export interface ZcashAddressInfo {
  address: string;
  pool: 'unified' | 'sapling';
  network_kind: 'mainnet' | 'testnet';
  hrp: string;
  encoding: 'bech32' | 'bech32m';
}

export interface ZcashMemoEncoded {
  protocol: 'valun-zcash-memo/1';
  text: string;
  byte_length: number;
  max_bytes: number;
  memo_base64url: string;
  memo_sha256: string;
}

export interface ZcashMemoDecoded {
  protocol: 'valun-zcash-memo/1';
  network: string;
  kind: ZcashKind;
  ref_id: string;
  amount_zatoshi: number;
  commitment_sha256: string;
  byte_length: number;
  memo_base64url: string;
  memo_sha256: string;
}

export interface ZcashZip321Request {
  protocol: 'valun-zcash-settlement/1';
  rail: 'zcash-shielded' | 'zcash-testnet';
  status: 'zip321_request_ready';
  settlement_verified: false;
  tracker_mutated: false;
  address: string;
  pool: 'unified' | 'sapling';
  network_kind: 'mainnet' | 'testnet';
  amount_zatoshi: number;
  amount_zec: string;
  memo: ZcashMemoEncoded;
  zip321_uri: string;
  evidence_notice: string;
}

export interface ZcashZip321Parsed {
  protocol: 'valun-zcash-settlement/1';
  rail: 'zcash-shielded' | 'zcash-testnet';
  address: string;
  pool: 'unified' | 'sapling';
  network_kind: 'mainnet' | 'testnet';
  amount_zatoshi: number;
  amount_zec: string;
  memo: ZcashMemoDecoded;
  label: string;
}

export interface ZcashViewingKeyAttestation {
  verifier_mode: 'viewing_key_or_zip311';
  txid: string;
  address: string;
  observed_zatoshi: number;
  observed_memo_sha256: string;
  confirmations: number;
}

export interface ZcashSettlementEvaluation {
  protocol: 'valun-zcash-settlement/1';
  status: 'zip321_request_ready' | 'txid_declared_unverified' | 'verified_by_viewing_key';
  settlement_verified: boolean;
  tracker_mutated: false;
  txid?: string;
  address: string;
  reason: string;
}

export function encodeBech32Address(hrp: string, data5: number[], encoding?: 'bech32' | 'bech32m'): string;
export function encodeZip316UnifiedAddress(hrp: string, receivers?: Array<{typecode: number; bytes: Uint8Array | number[]}>): string;
export function decodeBech32Address(addr: string): {hrp: string; encoding: 'bech32' | 'bech32m'; data5: number[]} | null;
export function validateZcashShieldedAddress(address: string, options?: {allowTestnet?: boolean}): ZcashAddressInfo;
export function formatZatoshiToZec(zatoshi: number): string;
export function parseZecToZatoshi(zecStr: string): number;
export function encodeValunZcashMemo(input: {
  network?: string;
  kind?: ZcashKind;
  ref_id: string;
  amount_zatoshi: number;
  commitment_sha256: string;
}): ZcashMemoEncoded;
export function decodeValunZcashMemo(memoBase64Url: string): ZcashMemoDecoded;
export function buildZcashZip321Uri(input: {
  address: string;
  amount_zatoshi: number;
  network?: string;
  kind?: ZcashKind;
  ref_id: string;
  commitment_sha256: string;
  label?: string;
  allowTestnet?: boolean;
}): ZcashZip321Request;
export function parseZcashZip321Uri(uri: string, options?: {allowTestnet?: boolean}): ZcashZip321Parsed;
export function evaluateZcashSettlementReceipt(receipt: {
  address: string;
  required_zatoshi: number;
  expected_memo_sha256: string;
  txid?: string | null;
  viewing_key_attestation?: ZcashViewingKeyAttestation | null;
}): ZcashSettlementEvaluation;

export interface ZcashViewingKeyInfo {
  pool: 'unified' | 'sapling';
  key_kind: 'ufvk' | 'uivk' | 'sapling_fvk' | 'sapling_ivk';
  network_kind: 'mainnet' | 'testnet';
  hrp: string;
  encoding: 'bech32' | 'bech32m';
  key_sha256: string;
}

export function validateZcashViewingKey(key: string, options?: {allowTestnet?: boolean; allowUfvk?: boolean}): ZcashViewingKeyInfo;
export function chainWitnessSigningStatement(unsignedBody: Record<string, any>): string;
export function signZcashChainWitnessEnvelope(fields: Record<string, any>, witnessSecret: Uint8Array | string): Record<string, any>;
export function verifyZcashChainWitnessEnvelope(envelope: Record<string, any>, options?: {trustedWitnessPubkeys?: string[]; now?: number | null}): Record<string, any>;
export function verifyZcashShieldedSettlement(input: {
  address: string;
  txid: string;
  expected_zatoshi: number;
  expected_ref_id: string;
  expected_commitment_sha256: string;
  expected_network?: string;
  expected_kind?: ZcashKind;
  min_confirmations?: number;
  allow_ufvk?: boolean;
  require_signed_witness?: boolean;
  trusted_witness_pubkeys?: string[] | null;
  now?: number | null;
  viewing_key?: string | null;
  payment_disclosure?: string | null;
  decrypted_memo?: string | null;
  chain_witness?: Record<string, any> | null;
}): Record<string, any>;
export function evaluateRpcViewTransactionFixture(input?: {
  rail?: 'zcash-shielded' | 'zcash-testnet';
  fixture?: Record<string, any>;
  observe?: Record<string, any>;
}): Record<string, any>;
