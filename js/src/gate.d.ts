export const GATE_PROTOCOL: 'valun-gate/1';
export function evaluateUnifiedPrGate(input: Record<string, any>): Record<string, any>;
export function renderUnifiedGateWorkflow(input?: {
  repo?: string;
  maintainer?: string;
  minBondUnits?: number;
  origin?: string;
  version?: string;
}): string;
