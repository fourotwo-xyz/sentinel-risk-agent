/**
 * DexScreener API Service
 *
 * Pulls DEX pair data for a token to evaluate:
 *   - Liquidity depth (USD)
 *   - Pair age (how long the token has been trading)
 *   - 24 h volume and price change
 *   - Number of active trading pairs
 *
 * Docs: https://docs.dexscreener.com/api/reference
 */

import axios from "axios";
import type { DexScreenerResponse } from "../types.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
interface DexPair {
  liquidity?: { usd?: number };
  volume?: { h24?: number };
  priceChange?: { h24?: number };
  pairCreatedAt?: number;
  boosts?: { active?: number };
  dexId: string;
  chainId: string;
}

export async function fetchDexScreenerData(
  address: string,
): Promise<DexScreenerResponse> {
  const url = `https://api.dexscreener.com/latest/dex/tokens/${address}`;

  const { data } = await axios.get(url, { timeout: 10_000 });

  const pairs: DexPair[] | undefined = data?.pairs;
  if (!pairs || pairs.length === 0) {
    return { available: false, raw: data };
  }

  const primary = pairs[0];
  const totalLiquidityUsd = pairs.reduce(
    (sum, p) => sum + (p.liquidity?.usd ?? 0),
    0,
  );

  const pairCreatedAt = primary.pairCreatedAt
    ? new Date(primary.pairCreatedAt)
    : null;
  const pairAgeHours = pairCreatedAt
    ? (Date.now() - pairCreatedAt.getTime()) / 3_600_000
    : null;

  const hasBoosts = pairs.some((p) => p.boosts && (p.boosts.active ?? 0) > 0);

  return {
    available: true,
    pairCount: pairs.length,
    totalLiquidityUsd,
    primaryLiquidityUsd: primary.liquidity?.usd ?? 0,
    volume24h: primary.volume?.h24 ?? 0,
    priceChangePercent24h: primary.priceChange?.h24 ?? 0,
    pairAgeHours,
    pairCreatedAt,
    hasBoosts,
    dexId: primary.dexId,
    chainId: primary.chainId,
    raw: primary as unknown as Record<string, unknown>,
  };
}
