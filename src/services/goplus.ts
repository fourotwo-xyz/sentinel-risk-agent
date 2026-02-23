/**
 * GoPlus Security API Service
 *
 * Checks a token contract for on-chain red flags:
 *   - Honeypot mechanics (buy/sell disabled)
 *   - Hidden owner privileges (minting, blacklisting)
 *   - Excessive buy/sell taxes
 *
 * Docs: https://docs.gopluslabs.io/reference/token-security-api
 */

import axios from "axios";
import type { GoPlusResponse } from "../types.js";

const CHAIN_IDS: Record<string, string> = {
  base: "8453",
  ethereum: "1",
  bsc: "56",
  arbitrum: "42161",
  polygon: "137",
};

export async function fetchGoPlusSecurity(
  address: string,
  chainId: string = "base",
): Promise<GoPlusResponse> {
  const numericChain = CHAIN_IDS[chainId] ?? chainId;
  const url = `https://api.gopluslabs.io/api/v1/token_security/${numericChain}`;

  const headers: Record<string, string> = {};
  if (process.env.GOPLUS_API_KEY) {
    headers.Authorization = `Bearer ${process.env.GOPLUS_API_KEY}`;
  }

  const { data } = await axios.get(url, {
    params: { contract_addresses: address.toLowerCase() },
    headers,
    timeout: 10_000,
  });

  const info = data?.result?.[address.toLowerCase()];
  if (!info) return { available: false, raw: data };

  return {
    available: true,
    isHoneypot: info.is_honeypot === "1",
    isOpenSource: info.is_open_source === "1",
    hasProxy: info.is_proxy === "1",
    canMint: info.is_mintable === "1",
    hasBlacklist: info.is_blacklisted === "1",
    ownerCanChangeBalance: info.owner_change_balance === "1",
    buyTax: parseFloat(info.buy_tax ?? "0"),
    sellTax: parseFloat(info.sell_tax ?? "0"),
    holderCount: parseInt(info.holder_count ?? "0", 10),
    lpHolderCount: parseInt(info.lp_holder_count ?? "0", 10),
    raw: info,
  };
}
