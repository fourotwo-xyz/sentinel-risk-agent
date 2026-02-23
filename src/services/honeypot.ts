/**
 * Honeypot.is API Service
 *
 * Simulates a buy → sell to prove or disprove
 * that a token can actually be sold after purchase.
 *
 * Key signals:
 *   - isHoneypot  (boolean)
 *   - simulatedBuyTax / simulatedSellTax
 *   - buyGas / sellGas estimates
 *
 * Docs: https://docs.honeypot.is/ishoneypot
 */

import axios from "axios";
import type { HoneypotResponse } from "../types.js";

const CHAIN_IDS: Record<string, string> = {
  base: "8453",
  ethereum: "1",
  bsc: "56",
  arbitrum: "42161",
};

export async function fetchHoneypotCheck(
  address: string,
  chainId: string = "base",
): Promise<HoneypotResponse> {
  const numericChain = CHAIN_IDS[chainId] ?? chainId;
  const url = "https://api.honeypot.is/v2/IsHoneypot";

  const { data } = await axios.get(url, {
    params: { address, chainID: numericChain },
    timeout: 12_000,
  });

  if (!data) return { available: false, raw: data };

  const hp = data.honeypotResult ?? {};
  const sim = data.simulationResult ?? {};

  return {
    available: true,
    isHoneypot: hp.isHoneypot ?? false,
    honeypotReason: hp.honeypotReason ?? null,
    simulatedBuyTax: sim.buyTax ?? 0,
    simulatedSellTax: sim.sellTax ?? 0,
    buyGas: sim.buyGas ?? null,
    sellGas: sim.sellGas ?? null,
    tokenName: data.token?.name ?? null,
    tokenSymbol: data.token?.symbol ?? null,
    holderAnalysis: data.holderAnalysis ?? null,
    raw: data,
  };
}
