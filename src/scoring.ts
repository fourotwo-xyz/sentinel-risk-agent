/**
 * Risk-Score Aggregation Engine  ·  Abstracted Signal Pattern
 *
 * ── Philosophy ──────────────────────────────────────────────────────────
 *
 *   Raw API payloads never leave this module.  Every data source is
 *   reduced to an "insight" — a short, human/agent-readable sentence
 *   that captures what the data *means* without leaking vendor-specific
 *   fields, revert reasons, or internal identifiers.
 *
 *   0 = no risk detected  ·  100 = almost certainly malicious
 *
 *   ┌────────────────────────┬────────┬────────────────────────────────┐
 *   │ Category               │ Weight │ Sources                        │
 *   ├────────────────────────┼────────┼────────────────────────────────┤
 *   │ Smart Contract         │  40 %  │ GoPlus                         │
 *   │ Liquidity / Simulation │  40 %  │ DexScreener + Honeypot.is      │
 *   │ Social Sentiment       │  20 %  │ Perplexity Sonar               │
 *   └────────────────────────┴────────┴────────────────────────────────┘
 */

import {
  PASS, WARN, FAIL, UNKNOWN,
  type SignalStatus,
  type GoPlusResponse,
  type DexScreenerResponse,
  type HoneypotResponse,
  type PerplexityResponse,
  type RawSourceData,
  type MapperResult,
  type AuditResult,
  type CategoryWeight,
  type CategoryKey,
  type TrustLevel,
} from "./types.js";

// ── Status helpers ─────────────────────────────────────────────────────

function statusFromScore(score: number): SignalStatus {
  if (score <= 20) return PASS;
  if (score <= 55) return WARN;
  return FAIL;
}

// ═══════════════════════════════════════════════════════════════════════
//  SIGNAL MAPPERS
//
//  Each mapper receives the raw service result and returns:
//    { score: 0-100 | null, signal: { type, label, status, insight } }
//
//  A null score means the source was unavailable — its weight will be
//  redistributed across the remaining categories.
// ═══════════════════════════════════════════════════════════════════════

// ── 1. Contract Signal  (GoPlus → "Smart Contract") ───────────────────

function mapContractSignal(gp: GoPlusResponse): MapperResult {
  if (!gp?.available) {
    return {
      score: null,
      signal: {
        type: "contract",
        label: "Security Audit",
        status: UNKNOWN,
        insight: "Contract analysis unavailable — GoPlus did not respond.",
      },
    };
  }

  const flags: string[] = [];
  let risk = 0;

  if (gp.isHoneypot) {
    risk += 40;
    flags.push("detected as honeypot");
  }
  if (!gp.isOpenSource) {
    risk += 10;
    flags.push("source code not verified");
  }
  if (gp.hasProxy) {
    risk += 8;
    flags.push("upgradeable proxy contract");
  }
  if (gp.canMint) {
    risk += 10;
    flags.push("owner can mint tokens");
  }
  if (gp.hasBlacklist) {
    risk += 5;
    flags.push("blacklist function present");
  }
  if (gp.ownerCanChangeBalance) {
    risk += 12;
    flags.push("owner can modify balances");
  }
  if (gp.buyTax > 0.1) {
    risk += Math.min((gp.buyTax - 0.1) * 50, 10);
    flags.push(`buy tax ${(gp.buyTax * 100).toFixed(1)}%`);
  }
  if (gp.sellTax > 0.1) {
    risk += Math.min((gp.sellTax - 0.1) * 50, 15);
    flags.push(`sell tax ${(gp.sellTax * 100).toFixed(1)}%`);
  }
  if (gp.holderCount < 50) {
    risk += 5;
    flags.push(`very few holders (${gp.holderCount})`);
  }

  risk = Math.min(risk, 100);
  const status = statusFromScore(risk);

  let insight: string;
  if (flags.length === 0) {
    insight = "No contract-level red flags detected. Code is verified and owner privileges are limited.";
  } else {
    insight = `Flagged issues: ${flags.join("; ")}.`;
  }

  return { score: risk, signal: { type: "contract", label: "Security Audit", status, insight } };
}

// ── 2. Market Signal  (DexScreener → "Liquidity & Volume") ────────────

function mapMarketSignal(ds: DexScreenerResponse): MapperResult {
  if (!ds?.available) {
    return {
      score: null,
      signal: {
        type: "market",
        label: "Liquidity & Volume",
        status: UNKNOWN,
        insight: "Market data unavailable — no trading pairs found or DexScreener did not respond.",
      },
    };
  }

  const flags: string[] = [];
  let risk = 0;

  // MARKET_FRAGILITY trigger
  const fragileLiquidity = ds.totalLiquidityUsd < 5_000;
  const freshPair = ds.pairAgeHours !== null && ds.pairAgeHours < 1;

  if (fragileLiquidity || freshPair) {
    flags.push("MARKET_FRAGILITY");
  }

  if (ds.totalLiquidityUsd < 1_000) {
    risk += 35;
    flags.push(`critically low liquidity ($${fmt(ds.totalLiquidityUsd)})`);
  } else if (ds.totalLiquidityUsd < 5_000) {
    risk += 22;
    flags.push(`thin liquidity ($${fmt(ds.totalLiquidityUsd)})`);
  } else if (ds.totalLiquidityUsd < 50_000) {
    risk += 10;
  }

  if (ds.pairAgeHours !== null) {
    if (ds.pairAgeHours < 1) {
      risk += 30;
      flags.push("pair created less than 1 hour ago");
    } else if (ds.pairAgeHours < 24) {
      risk += 15;
      flags.push("pair is less than 24 hours old");
    } else if (ds.pairAgeHours < 168) {
      risk += 5;
    }
  }

  if (ds.volume24h < 500) {
    risk += 10;
    flags.push("negligible 24 h trading volume");
  }

  if (ds.pairCount <= 1) risk += 5;

  // PROMOTED_CONTENT flag
  if (ds.hasBoosts) {
    flags.push("PROMOTED_CONTENT — token has active paid boosts on DexScreener");
  }

  risk = Math.min(risk, 100);
  const status = statusFromScore(risk);

  let insight: string;
  if (flags.length === 0) {
    insight = `Healthy market structure: $${fmt(ds.totalLiquidityUsd)} liquidity across ${ds.pairCount} pair(s) with $${fmt(ds.volume24h)} 24 h volume.`;
  } else {
    insight = flags.join(". ") + ".";
  }

  return { score: risk, signal: { type: "market", label: "Liquidity & Volume", status, insight } };
}

// ── 3. Execution Signal  (Honeypot.is + DexScreener → "Execution Risk") ─
//
//    This is the proprietary cross-source signal: it fuses the on-chain
//    sell simulation from Honeypot.is with market structure data from
//    DexScreener to answer "can I actually exit this position?"

function mapExecutionSignal(hp: HoneypotResponse, ds: DexScreenerResponse): MapperResult {
  if (!hp?.available) {
    return {
      score: null,
      signal: {
        type: "execution",
        label: "Transaction Simulation",
        status: UNKNOWN,
        insight: "Sell simulation unavailable — Honeypot.is did not respond.",
      },
    };
  }

  const flags: string[] = [];
  let risk = 0;

  if (hp.isHoneypot) {
    risk += 55;
    flags.push("token failed sell simulation — likely unsellable");
  }

  if (hp.simulatedSellTax > 0.5) {
    risk += 20;
    flags.push(`extreme sell tax (${(hp.simulatedSellTax * 100).toFixed(1)}%)`);
  } else if (hp.simulatedSellTax > 0.1) {
    risk += 8;
    flags.push(`elevated sell tax (${(hp.simulatedSellTax * 100).toFixed(1)}%)`);
  }

  if (hp.simulatedBuyTax > 0.1) {
    risk += 5;
    flags.push(`elevated buy tax (${(hp.simulatedBuyTax * 100).toFixed(1)}%)`);
  }

  // Cross-source: if the market is also fragile, exiting is even harder
  if (ds?.available && ds.totalLiquidityUsd < 5_000) {
    risk += 10;
    flags.push("low liquidity compounds exit difficulty");
  }

  risk = Math.min(risk, 100);
  const status = statusFromScore(risk);

  let insight: string;
  if (flags.length === 0) {
    insight = "Buy and sell simulation passed. Token appears freely tradeable with acceptable tax levels.";
  } else {
    insight = flags.join(". ") + ".";
  }

  return { score: risk, signal: { type: "execution", label: "Transaction Simulation", status, insight } };
}

// ── 4. Social Signal  (Perplexity → "Community Trust") ────────────────

function mapSocialSignal(px: PerplexityResponse): MapperResult {
  if (!px?.available) {
    return {
      score: null,
      signal: {
        type: "social",
        label: "Community Trust",
        status: UNKNOWN,
        insight: (px as { reason?: string })?.reason
          ? "Social analysis skipped — Perplexity API key not configured."
          : "Social analysis unavailable — Perplexity did not respond.",
      },
    };
  }

  const riskMap: Record<TrustLevel, number> = { HIGH: 10, MEDIUM: 35, LOW: 70, UNKNOWN: 50 };
  const risk = riskMap[px.trustLevel] ?? 50;
  const status = px.trustLevel === "UNKNOWN" ? UNKNOWN : statusFromScore(risk);

  const insight =
    px.summary?.length > 0
      ? px.summary
      : `Community trust level assessed as ${px.trustLevel}.`;

  return { score: risk, signal: { type: "social", label: "Community Trust", status, insight } };
}

// ═══════════════════════════════════════════════════════════════════════
//  AGGREGATOR
// ═══════════════════════════════════════════════════════════════════════

const CATEGORIES: readonly CategoryWeight[] = [
  { key: "contract", weight: 0.4 },
  { key: "execution", weight: 0.4 },   // execution absorbs both honeypot + dex
  { key: "social", weight: 0.2 },
];

export function computeRiskScore(raw: RawSourceData): AuditResult {
  const timestamp = new Date().toISOString();

  // Run all mappers
  const contractResult = mapContractSignal(raw.goplus);
  const marketResult = mapMarketSignal(raw.dexscreener);
  const executionResult = mapExecutionSignal(raw.honeypot, raw.dexscreener);
  const socialResult = mapSocialSignal(raw.perplexity);

  const signals = [
    contractResult.signal,
    marketResult.signal,
    executionResult.signal,
    socialResult.signal,
  ];

  // Build sources list for audit trail
  const sourcesConsulted: string[] = [];
  if (raw.goplus?.available) sourcesConsulted.push("GoPlus");
  if (raw.dexscreener?.available) sourcesConsulted.push("DexScreener");
  if (raw.honeypot?.available) sourcesConsulted.push("Honeypot.is");
  if (raw.perplexity?.available) sourcesConsulted.push("Perplexity");

  // Map category keys to their sub-scores
  const scoreMap: Record<CategoryKey, number | null> = {
    contract: contractResult.score,
    execution: executionResult.score,
    social: socialResult.score,
  };

  // For the "execution" category, blend honeypot + dex if both exist.
  // Market signal enriches the execution score but isn't double-counted.
  // If execution is null but market is available, fall back to market score.
  if (scoreMap.execution === null && marketResult.score !== null) {
    scoreMap.execution = marketResult.score;
  }

  const active = CATEGORIES.filter((c) => scoreMap[c.key] !== null);

  if (active.length === 0) {
    return {
      riskScore: null,
      recommendation: "INSUFFICIENT_DATA — none of the data sources responded.",
      signals,
      audit_trail: { sources_consulted: sourcesConsulted, timestamp },
    };
  }

  const totalWeight = active.reduce((sum, c) => sum + c.weight, 0);
  const weighted = active.reduce(
    (sum, c) => sum + (scoreMap[c.key]! * c.weight) / totalWeight,
    0,
  );
  const riskScore = Math.round(Math.min(Math.max(weighted, 0), 100));

  return {
    riskScore,
    recommendation: recommend(riskScore),
    signals,
    audit_trail: { sources_consulted: sourcesConsulted, timestamp },
  };
}

// ── Recommendation buckets ─────────────────────────────────────────────

function recommend(score: number): string {
  if (score <= 15) return "LOW_RISK — Token appears safe based on available data.";
  if (score <= 35) return "MODERATE_RISK — Some yellow flags. Proceed with caution and limit exposure.";
  if (score <= 60) return "HIGH_RISK — Multiple warning signals detected. Avoid large positions.";
  if (score <= 80) return "VERY_HIGH_RISK — Strong scam indicators present. Trading is not recommended.";
  return "CRITICAL_RISK — Almost certainly malicious. Do NOT interact with this contract.";
}

// ── Formatting helper ──────────────────────────────────────────────────

function fmt(n: number | null | undefined): string {
  if (n == null) return "0";
  return Number(n).toLocaleString("en-US", { maximumFractionDigits: 0 });
}
