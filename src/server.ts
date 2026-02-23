/**
 * Sentinel-Risk-Agent  —  Express Server
 *
 * ── Architecture overview ───────────────────────────────────────────────
 *
 *   ┌────────────┐      ┌──────────────┐      ┌─────────────────────┐
 *   │  AI Agent  │─────▸│ Freemium Gate │─────▸│ x402 Payment Layer  │
 *   │  (caller)  │      │  (2 free)     │      │  ($0.15 USDC/Base)  │
 *   └────────────┘      └──────────────┘      └─────────┬───────────┘
 *                                                        │ paid / free
 *                                                        ▼
 *                                              ┌─────────────────────┐
 *                                              │   /audit-token      │
 *                                              │   Route Handler     │
 *                                              └─────────┬───────────┘
 *                                                        │
 *                             ┌───────────┬──────────────┼──────────────┬────────────┐
 *                             ▼           ▼              ▼              ▼            │
 *                          GoPlus    DexScreener    Honeypot.is    Perplexity        │
 *                             │           │              │              │            │
 *                             └───────────┴──────────────┴──────────────┘            │
 *                                                        │                          │
 *                                              Promise.allSettled                   │
 *                                                        │                          │
 *                                                        ▼                          │
 *                                              ┌─────────────────────┐              │
 *                                              │ Scoring Engine      │──────────────┘
 *                                              │ → Risk Score 1-100  │
 *                                              │ → Recommendation    │
 *                                              └─────────────────────┘
 *
 * ── x402 Payment Flow ──────────────────────────────────────────────────
 *
 *   1. Client sends GET /audit-token?address=0x...
 *   2. Freemium gate checks the x-wallet-address header:
 *      - If wallet has < 2 prior calls → skip payment, serve for free.
 *      - Otherwise → delegate to x402 paymentMiddleware.
 *   3. x402 paymentMiddleware inspects the request:
 *      - If a valid X-PAYMENT header with a signed USDC transfer is
 *        present, it verifies the payment on-chain via the facilitator
 *        and lets the request through.
 *      - If missing/invalid, it returns HTTP 402 with a JSON body that
 *        tells the caller exactly how to pay (amount, token, network,
 *        payTo address).  x402-enabled clients handle this automatically.
 *   4. The route handler fires all four API calls in parallel, aggregates
 *      the results through the scoring engine, and returns the audit.
 */

import "dotenv/config";
import express from "express";
import { paymentMiddleware } from "@x402/express";
import { x402ResourceServer, HTTPFacilitatorClient } from "@x402/core/server";
import { registerExactEvmScheme } from "@x402/evm/exact/server";
import { createPaywall } from "@x402/paywall";
import { evmPaywall } from "@x402/paywall/evm";
import { hashMessage } from "viem";
import { mnemonicToAccount } from "viem/accounts";

import { freemiumGate } from "./middleware/freemium.js";
import { fetchGoPlusSecurity } from "./services/goplus.js";
import { fetchDexScreenerData } from "./services/dexscreener.js";
import { fetchHoneypotCheck } from "./services/honeypot.js";
import { fetchPerplexityInsight } from "./services/perplexity.js";
import { computeRiskScore } from "./scoring.js";
import type { RawSourceData } from "./types.js";

const PORT = process.env.PORT || 8080;
const RECEIVER = process.env.PAYMENT_RECEIVER_ADDRESS || "0xYourWalletAddressHere";

// ── Attestation wallet (EigenCloud signed responses) ─────────────────
//
//    Derives a signing account from a BIP-39 mnemonic so every audit
//    response is cryptographically attested by this application instance.

const MNEMONIC = process.env.MNEMONIC;
let attestationAccount: Awaited<ReturnType<typeof mnemonicToAccount>> | null = null;

if (MNEMONIC) {
  try {
    attestationAccount = mnemonicToAccount(MNEMONIC);
    console.log(`  🔏 Attestation signer: ${attestationAccount.address}`);
  } catch (err) {
    console.error("Failed to derive attestation account from MNEMONIC:", err);
    process.exit(1);
  }
} else {
  console.warn("  ⚠  MNEMONIC not set — audit responses will NOT be attested.");
}

// ── Network configuration ─────────────────────────────────────────────
//
//    x402.org/facilitator is TESTNET-ONLY (Base Sepolia).
//    For mainnet, switch to a production facilitator:
//      - Coinbase CDP:  https://api.developer.coinbase.com/x402/facilitator
//      - OpenX402:      https://facilitator.openx402.ai
//      - Infra402:      https://facilitator.infra402.com

const FACILITATOR_URL =
  process.env.X402_FACILITATOR_URL || "https://x402.org/facilitator";

const X402_NETWORK = (process.env.X402_NETWORK || "eip155:84532") as `${string}:${string}`;

// ── x402 resource server setup ────────────────────────────────────────

const facilitatorClient = new HTTPFacilitatorClient({
  url: FACILITATOR_URL,
});

const resourceServer = new x402ResourceServer(facilitatorClient);
registerExactEvmScheme(resourceServer);

// ── Express app ───────────────────────────────────────────────────────

const app = express();
app.use(express.json());

// ── Health check (free, no payment) ───────────────────────────────────

app.get("/health", (_req, res) => {
  res.json({
    status: "ok",
    agent: "sentinel-risk-agent",
    version: "1.0.0",
    attested: !!attestationAccount,
    ...(attestationAccount && { signer: attestationAccount.address }),
  });
});

// ── x402 payment config for the audit route ───────────────────────────
//
//    Default: eip155:84532 (Base Sepolia) — works with the free x402.org
//    testnet facilitator.  Set X402_NETWORK=eip155:8453 and point
//    X402_FACILITATOR_URL to a mainnet facilitator for production.
//
//    The "exact" scheme means the caller must transfer the exact USDC
//    amount via ERC-3009 TransferWithAuthorization (gasless for the caller
//    when used with a facilitator).

const auditPaymentConfig = {
  "GET /audit-token": {
    accepts: [
      {
        scheme: "exact",
        price: "$0.15",
        network: X402_NETWORK,
        payTo: RECEIVER,
      },
    ],
    description:
      "Comprehensive token security audit with risk scoring across 4 data sources",
    mimeType: "application/json",
  },
};

const paywall = createPaywall()
  .withNetwork(evmPaywall)
  .withConfig({
    appName: "Sentinel Risk Agent",
    testnet: X402_NETWORK.includes("84532"),
  })
  .build();

const x402Middleware = paymentMiddleware(auditPaymentConfig, resourceServer, undefined, paywall);

// ── Wrap x402 inside the freemium gate ────────────────────────────────
//
//    The freemiumGate receives the x402 middleware function.  If the
//    caller still has free credits it calls next() directly; otherwise
//    it delegates to x402 which will demand payment.

// ── Audit route ───────────────────────────────────────────────────────

app.get("/audit-token", freemiumGate(x402Middleware), async (req, res) => {
  const address = req.query.address as string | undefined;
  const chainId = (req.query.chainId as string) ?? "base";

  if (!address || !/^0x[a-fA-F0-9]{40}$/.test(address)) {
    res.status(400).json({
      error: "Invalid or missing `address` query parameter. Expected a 0x-prefixed, 40-hex-char contract address.",
    });
    return;
  }

  try {
    // Fire all four data sources in parallel.
    // Promise.allSettled ensures one failure doesn't tank the whole audit.
    const [goplusResult, dexResult, honeypotResult, perplexityResult] =
      await Promise.allSettled([
        fetchGoPlusSecurity(address, chainId),
        fetchDexScreenerData(address),
        fetchHoneypotCheck(address, chainId),
        fetchPerplexityInsight(address, chainId),
      ]);

    const raw: RawSourceData = {
      goplus: goplusResult.status === "fulfilled" ? goplusResult.value : { available: false },
      dexscreener: dexResult.status === "fulfilled" ? dexResult.value : { available: false },
      honeypot: honeypotResult.status === "fulfilled" ? honeypotResult.value : { available: false },
      perplexity: perplexityResult.status === "fulfilled" ? perplexityResult.value : { available: false },
    };

    const { riskScore, recommendation, signals, audit_trail } =
      computeRiskScore(raw);

    // ── Attestation: sign the audit result ──────────────────────────
    //    Creates a deterministic message from the core audit output and
    //    signs it with the application wallet.  Consumers can verify
    //    the signature to prove this specific application instance
    //    produced this exact result at this timestamp.

    let attestation: {
      timestamp: string;
      message: string;
      messageHash: `0x${string}`;
      signature: `0x${string}`;
      signer: `0x${string}`;
    } | undefined;

    if (attestationAccount) {
      const timestamp = new Date().toISOString();
      const message = `SentinelAudit|${address}|${chainId}|${riskScore}|${recommendation}|${timestamp}`;
      const messageHash = hashMessage(message);
      const signature = await attestationAccount.signMessage({ message });

      attestation = {
        timestamp,
        message,
        messageHash,
        signature,
        signer: attestationAccount.address,
      };
    }

    res.json({
      agent: "sentinel-risk-agent",
      riskScore,
      recommendation,
      signals,
      audit_trail,
      ...(attestation && { attestation }),
    });
  } catch (err) {
    console.error("[audit-token] unexpected error:", err);
    res.status(500).json({ error: "Internal server error during audit." });
  }
});

// ── Agent card discovery endpoint (OASF) ──────────────────────────────

app.get("/.well-known/agent.json", (_req, res) => {
  res.json({
    schema: "oasf/1.0",
    name: "Sentinel-Risk-Agent",
    description:
      "Paid Insight Wrapper that audits the security of ERC-20 tokens on Base. Returns a 1-100 risk score with actionable recommendations.",
    capabilities: ["token-security", "risk-assessment", "real-time-fraud-detection"],
    endpoints: [
      {
        method: "GET",
        path: "/audit-token",
        description: "Run a full security audit on a token contract",
        params: {
          address: { type: "string", required: true, description: "0x-prefixed token contract address" },
          chainId: { type: "string", required: false, default: "base", description: "Chain identifier" },
        },
        payment: {
          protocol: "x402",
          price: "$0.15",
          currency: "USDC",
          network: `Base (${X402_NETWORK})`,
          payTo: RECEIVER,
          freeTier: "First 2 calls per wallet are free",
        },
      },
    ],
    contact: { type: "url", value: "https://github.com/sentinel-risk-agent" },
  });
});

// ── Start ─────────────────────────────────────────────────────────────

app.listen(PORT, () => {
  console.log(`\n  ⛨  Sentinel-Risk-Agent listening on http://localhost:${PORT}`);
  console.log(`  💳 x402 payment: $0.15 USDC → ${RECEIVER}`);
  console.log(`  🌐 Network: ${X402_NETWORK}  Facilitator: ${FACILITATOR_URL}`);
  console.log(`  🆓 Free tier: 2 calls per wallet`);
  console.log(`  🔏 Attestation: ${attestationAccount ? attestationAccount.address : "disabled (no MNEMONIC)"}\n`);
});
