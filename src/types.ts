// ── Signal Status Constants ──────────────────────────────────────────

export const PASS = "PASS" as const;
export const WARN = "WARN" as const;
export const FAIL = "FAIL" as const;
export const UNKNOWN = "UNKNOWN" as const;

export type SignalStatus = typeof PASS | typeof WARN | typeof FAIL | typeof UNKNOWN;

// ── Trust Levels (Perplexity) ────────────────────────────────────────

export type TrustLevel = "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

// ── Chain Identifiers ────────────────────────────────────────────────

export type ChainId = "base" | "ethereum" | "bsc" | "arbitrum" | "polygon";

// ── Service Return Types ─────────────────────────────────────────────

export interface GoPlusResult {
  available: true;
  isHoneypot: boolean;
  isOpenSource: boolean;
  hasProxy: boolean;
  canMint: boolean;
  hasBlacklist: boolean;
  ownerCanChangeBalance: boolean;
  buyTax: number;
  sellTax: number;
  holderCount: number;
  lpHolderCount: number;
  raw: Record<string, unknown>;
}

export interface GoPlusUnavailable {
  available: false;
  raw?: unknown;
}

export type GoPlusResponse = GoPlusResult | GoPlusUnavailable;

export interface DexScreenerResult {
  available: true;
  pairCount: number;
  totalLiquidityUsd: number;
  primaryLiquidityUsd: number;
  volume24h: number;
  priceChangePercent24h: number;
  pairAgeHours: number | null;
  pairCreatedAt: Date | null;
  hasBoosts: boolean;
  dexId: string;
  chainId: string;
  raw: Record<string, unknown>;
}

export interface DexScreenerUnavailable {
  available: false;
  raw?: unknown;
}

export type DexScreenerResponse = DexScreenerResult | DexScreenerUnavailable;

export interface HoneypotResult {
  available: true;
  isHoneypot: boolean;
  honeypotReason: string | null;
  simulatedBuyTax: number;
  simulatedSellTax: number;
  buyGas: number | null;
  sellGas: number | null;
  tokenName: string | null;
  tokenSymbol: string | null;
  holderAnalysis: unknown;
  raw: unknown;
}

export interface HoneypotUnavailable {
  available: false;
  raw?: unknown;
}

export type HoneypotResponse = HoneypotResult | HoneypotUnavailable;

export interface PerplexityResult {
  available: true;
  summary: string;
  trustLevel: TrustLevel;
  citations: string[];
}

export interface PerplexityUnavailable {
  available: false;
  reason?: string;
}

export type PerplexityResponse = PerplexityResult | PerplexityUnavailable;

// ── Scoring Engine Types ─────────────────────────────────────────────

export interface RawSourceData {
  goplus: GoPlusResponse;
  dexscreener: DexScreenerResponse;
  honeypot: HoneypotResponse;
  perplexity: PerplexityResponse;
}

export type SignalType = "contract" | "market" | "execution" | "social";

export interface Signal {
  type: SignalType;
  label: string;
  status: SignalStatus;
  insight: string;
}

export interface MapperResult {
  score: number | null;
  signal: Signal;
}

export interface AuditResult {
  riskScore: number | null;
  recommendation: string;
  signals: Signal[];
  audit_trail: {
    sources_consulted: string[];
    timestamp: string;
  };
}

export type CategoryKey = "contract" | "execution" | "social";

export interface CategoryWeight {
  key: CategoryKey;
  weight: number;
}

// ── Express Request Augmentation ─────────────────────────────────────

declare global {
  namespace Express {
    interface Request {
      freeTier?: boolean;
      freeTierRemaining?: number;
    }
  }
}
