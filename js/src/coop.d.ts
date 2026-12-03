export const COOP_PROTOCOL: 'valun-coop/1';
export const COOP_CAPABILITIES: readonly string[];
export const OFF_PEAK_WINDOWS: readonly string[];
export function coopRegisterStatement(reg: Record<string, any>): string;
export function signCoopRegistration(reg: Record<string, any>, secret: string | Uint8Array): Record<string, any>;
export function verifyCoopRegistration(reg: Record<string, any>, options?: {publicKey?: string; nowMs?: number}): boolean;
export function coopCanaryStatement(canary: Record<string, any>): string;
export function verifyCanaryResult(canary: Record<string, any>, options?: {publicKey?: string; nowMs?: number}): boolean;
export function matchCoopCycles(
  members: Array<{handle: string; offers: string[]; wants: string[]}>,
  options?: {offer?: string; want?: string; handle?: string},
): {protocol: 'valun-coop-match/1'; cycles: Array<{type: 'two_way' | 'three_way'; handles: string[]; legs: Array<{from: string; to: string; capabilities: string[]}>}>};
