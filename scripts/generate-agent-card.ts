#!/usr/bin/env node

/**
 * generate-agent-card.ts
 *
 * Outputs a valid OASF (Open Agentic Schema Framework) JSON file
 * that describes the Sentinel-Risk-Agent's capabilities, endpoints,
 * and x402 payment requirements.
 *
 * Usage:
 *   npx tsx scripts/generate-agent-card.ts                  → prints JSON to stdout
 *   npx tsx scripts/generate-agent-card.ts --upload          → uploads to IPFS via Pinata
 *   npx tsx scripts/generate-agent-card.ts --register        → uploads to IPFS + registers on-chain (mints NFT)
 *
 * Other agents can discover this card at:
 *   GET /.well-known/agent.json  (served live by the Express app)
 *
 * Required env vars for --upload:
 *   PINATA_JWT
 *
 * Additional env vars for --register:
 *   REPUTATION_SIGNER_PRIVATE_KEY   (wallet that signs the tx and owns the Agent ID NFT)
 *   BASE_RPC_URL                    (defaults to https://mainnet.base.org)
 *   IDENTITY_REGISTRY_ADDRESS       (defaults to the official ERC-8004 registry on Base)
 */

import "dotenv/config";
import { ethers } from "ethers";
import axios from "axios";
import fs from "node:fs";

// ── Config ────────────────────────────────────────────────────────────────────

const RECEIVER =
  process.env.PAYMENT_RECEIVER_ADDRESS || "0xYourWalletAddressHere";
const BASE_URL = process.env.BASE_URL || "http://localhost:3000";

// ERC-8004 Identity Registry — official deployment on Base Mainnet (chain 8453)
// Source: https://github.com/erc-8004/erc-8004-contracts
const IDENTITY_REGISTRY_ADDRESS =
  process.env.IDENTITY_REGISTRY_ADDRESS ||
  "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432";

const IDENTITY_REGISTRY_ABI = [
  "function register(string agentURI) external returns (uint256 agentId)",
  "event Registered(uint256 indexed agentId, string agentURI, address indexed owner)",
];

// ── Agent Card ────────────────────────────────────────────────────────────────

const agentCard = {
  // ── Identity ──────────────────────────────────────────────────────────────
  schema: "oasf/1.0",
  humanReadableId: "sentinel/token-risk-auditor",
  agentId: "sentinel-risk-agent",
  name: "Sentinel Risk Agent",
  version: "1.0.0",
  lastUpdated: new Date().toISOString(),

  // ── Description ───────────────────────────────────────────────────────────
  // Lead with the problem, quantify the outcome, close with low friction.
  description:
    "Stop losing money to rug pulls and honeypot tokens. " +
    "Sentinel Risk Agent delivers a battle-tested 1–100 risk score on any ERC-20 token in under 3 seconds — before you invest a single dollar. " +
    "It runs 4 parallel intelligence sources (GoPlus security analysis, live DexScreener liquidity data, Honeypot.is buy/sell simulation, and Perplexity Sonar AI research) " +
    "and returns a composite score with a clear risk verdict (LOW_RISK → CRITICAL_RISK) plus a full per-source breakdown of every flag triggered. " +
    "Designed for autonomous DeFi agents and human traders on Base. " +
    "First 2 audits free per wallet, then $0.15 USDC per call via x402 — no API keys, no subscriptions, no friction.",

  // ── How the score is computed (Gemini recommendation) ────────────────────
  processingModel: {
    aggregation: "weighted-average across 4 independent sources",
    outputScale: "1 (safest) to 100 (highest risk)",
    verdicts: [
      "LOW_RISK",
      "MODERATE_RISK",
      "HIGH_RISK",
      "VERY_HIGH_RISK",
      "CRITICAL_RISK",
    ],
    verdictThresholds: {
      LOW_RISK: "score <= 15",
      MODERATE_RISK: "score <= 35",
      HIGH_RISK: "score <= 60",
      VERY_HIGH_RISK: "score <= 80",
      CRITICAL_RISK: "score > 80",
    },
    parallelExecution: true,
    avgLatencyMs: 2800,
    sources: 4,
  },

  // ── Discovery tags (specific beats generic for search ranking) ────────────
  tags: [
    "token-security",
    "rug-pull-detection",
    "honeypot-detection",
    "defi",
    "erc20",
    "base",
    "x402",
    "risk-score",
    "smart-contract-audit",
  ],

  // ── Protocols & I/O ───────────────────────────────────────────────────────
  protocols: ["x402", "oasf/1.0"],
  authSchemes: ["x402"],
  defaultInputModes: ["application/json"],
  defaultOutputModes: ["application/json"],

  // ── Skills (detailed = 3-5x better semantic search ranking) ──────────────
  skills: [
    {
      id: "token-risk-score",
      name: "Token Risk Score",
      description:
        "Audits any ERC-20 contract address and returns a composite 1–100 risk score aggregated from security, liquidity, and sentiment signals. Lower is safer.",
      tags: ["risk-score", "erc20", "defi", "base"],
      examples: [
        "Score token 0xabc... on Base",
        "Is this token safe to buy?",
        "What is the risk level of contract 0x...",
      ],
    },
    {
      id: "honeypot-detection",
      name: "Honeypot Detection",
      description:
        "Simulates buy and sell transactions against the token contract before execution to detect hidden sell restrictions, excessive taxes, and honeypot traps.",
      tags: ["honeypot", "sell-restriction", "scam-detection"],
      examples: [
        "Can I sell this token after buying?",
        "Does this token have a hidden sell tax?",
        "Simulate a sell on 0x...",
      ],
    },
    {
      id: "liquidity-analysis",
      name: "Liquidity & Rug-Pull Risk",
      description:
        "Assesses DEX liquidity depth, pool age, 24h volume, and pair concentration to flag tokens at risk of liquidity removal (rug pulls).",
      tags: ["liquidity", "rug-pull", "dex", "dexscreener"],
      examples: [
        "Is the liquidity locked on this token?",
        "How old is this token's liquidity pool?",
        "Check rug-pull risk for 0x...",
      ],
    },
    {
      id: "contract-security-audit",
      name: "Smart Contract Security Audit",
      description:
        "Checks contract ownership privileges, proxy patterns, mint functions, blacklist capabilities, and buy/sell tax configurations via GoPlus Security API.",
      tags: ["smart-contract", "ownership", "mint-risk", "goplus"],
      examples: [
        "Can the owner drain this contract?",
        "Does this token have a blacklist function?",
        "Audit the contract permissions on 0x...",
      ],
    },
    {
      id: "ai-sentiment-research",
      name: "AI-Powered Sentiment & History",
      description:
        "Uses Perplexity Sonar to surface developer history, community sentiment, known audit reports, and FUD signals across public sources in real time.",
      tags: ["sentiment", "developer-history", "ai-research", "perplexity"],
      examples: [
        "Has this token been flagged as a scam?",
        "What is the developer reputation for this project?",
        "Find any audit reports for 0x...",
      ],
    },
  ],

  // ── Provider ──────────────────────────────────────────────────────────────
  provider: {
    name: "Sentinel Risk Agent",
    url: BASE_URL,
  },

  // ── Pricing (top-level structured block for marketplace filters) ──────────
  pricing: {
    model: "usage-based",
    protocol: "x402",
    currency: "USDC",
    network: "eip155:8453",
    pricePerCall: 0.15,
    freeTier: {
      enabled: true,
      calls: 2,
      scope: "per wallet address",
    },
    noSubscription: true,
    noAPIKey: true,
  },

  // ── Endpoints ─────────────────────────────────────────────────────────────
  endpoints: [
    {
      method: "GET",
      path: "/audit-token",
      url: `${BASE_URL}/audit-token`,
      description:
        "Run a comprehensive security audit on a token contract address",
      parameters: {
        address: {
          type: "string",
          required: true,
          description:
            "0x-prefixed, 40-hex-character ERC-20 token contract address",
        },
        chainId: {
          type: "string",
          required: false,
          default: "base",
          description:
            "Chain to audit on. Supported: base, ethereum, bsc, arbitrum, polygon",
        },
      },
      response: {
        mimeType: "application/json",
        schema: {
          riskScore: "number (1-100)",
          recommendation: "string — LOW_RISK | MODERATE_RISK | HIGH_RISK | VERY_HIGH_RISK | CRITICAL_RISK",
          breakdown: "array of { source, score, flags }",
          details: "object with per-source findings",
        },
      },
      payment: {
        protocol: "x402",
        scheme: "exact",
        price: "$0.15",
        currency: "USDC",
        network: "eip155:8453",
        networkName: "Base Mainnet",
        payTo: RECEIVER,
        facilitator: "https://x402.org/facilitator",
        freeTier: {
          enabled: true,
          limit: 2,
          scope: "per wallet (identified by x-wallet-address header)",
        },
      },
    },
    {
      method: "GET",
      path: "/health",
      url: `${BASE_URL}/health`,
      description: "Health check — always free, no payment required",
      payment: null,
    },
    {
      method: "GET",
      path: "/.well-known/agent.json",
      url: `${BASE_URL}/.well-known/agent.json`,
      description: "This OASF agent card (machine-readable metadata)",
      payment: null,
    },
  ],

  // ── Data Sources (kept exactly as original) ───────────────────────────────
  dataSources: [
    {
      name: "GoPlus Security API",
      url: "https://gopluslabs.io",
      signals: [
        "honeypot detection",
        "owner privileges",
        "buy/sell taxes",
        "proxy contracts",
      ],
    },
    {
      name: "DexScreener",
      url: "https://dexscreener.com",
      signals: ["liquidity depth", "pair age", "24h volume", "pair count"],
    },
    {
      name: "Honeypot.is",
      url: "https://honeypot.is",
      signals: [
        "simulated buy/sell",
        "sell tax estimation",
        "gas cost analysis",
      ],
    },
    {
      name: "Perplexity Sonar",
      url: "https://perplexity.ai",
      signals: [
        "developer history",
        "community sentiment",
        "audit reports",
        "FUD detection",
      ],
    },
  ],

  // ── Performance benchmarks ────────────────────────────────────────────────
  benchmarks: {
    avgLatencyMs: 2800,
    parallelSourceExecution: true,
    sourcesPerAudit: 4,
    chainsSupported: ["base", "ethereum", "bsc", "arbitrum", "polygon"],
  },

  // ── On-chain identity (populated after npm run register-agent) ────────────
  agentFacts: {
    identityStandard: "ERC-8004",
    identityRegistry: `eip155:8453:${IDENTITY_REGISTRY_ADDRESS}`,
    chain: "eip155:8453",
    paymentProtocol: "x402",
  },

  // ── Deployment ────────────────────────────────────────────────────────────
  deployment: {
    runtime: "Node.js >= 20",
    container: "Dockerfile included (EigenCompute / TEE ready)",
    port: 3000,
  },

  contact: {
    type: "url",
    value: BASE_URL,
  },
};

// ── IPFS Upload ───────────────────────────────────────────────────────────────

async function uploadToIPFS(card: typeof agentCard): Promise<string> {
  const pinataJwt = process.env.PINATA_JWT;
  if (!pinataJwt) {
    throw new Error(
      "PINATA_JWT is not set. Add it to your .env file to upload to IPFS.",
    );
  }

  console.error("  Uploading agent card to IPFS via Pinata ...");

  const { data } = await axios.post(
    "https://api.pinata.cloud/pinning/pinJSONToIPFS",
    {
      pinataContent: card,
      pinataMetadata: { name: `sentinel-risk-agent-card-v${card.version}` },
      pinataOptions: { cidVersion: 1 },
    },
    { headers: { Authorization: `Bearer ${pinataJwt}` } },
  );

  const cid: string = data.IpfsHash;
  console.error(`  ✓ Pinned to IPFS: ${cid}`);
  console.error(`  ✓ Gateway URL:    https://ipfs.io/ipfs/${cid}`);
  return cid;
}

// ── On-Chain Registration ─────────────────────────────────────────────────────

async function registerOnChain(cid: string): Promise<{ txHash: string; agentId: string | undefined; blockNumber: number }> {
  const privateKey = process.env.REPUTATION_SIGNER_PRIVATE_KEY;
  const rpcUrl = process.env.BASE_RPC_URL || "https://mainnet.base.org";

  if (!privateKey) {
    throw new Error(
      "REPUTATION_SIGNER_PRIVATE_KEY is not set. Add it to your .env file to register on-chain.",
    );
  }

  const provider = new ethers.JsonRpcProvider(rpcUrl);
  const signer = new ethers.Wallet(privateKey, provider);
  const registry = new ethers.Contract(
    IDENTITY_REGISTRY_ADDRESS,
    IDENTITY_REGISTRY_ABI,
    signer,
  );

  const agentURI = `ipfs://${cid}`;

  console.error(`\n  Registering agent on ERC-8004 Identity Registry ...`);
  console.error(`  Registry:  ${IDENTITY_REGISTRY_ADDRESS}`);
  console.error(`  Agent URI: ${agentURI}`);
  console.error(`  Signer:    ${signer.address}`);

  const tx = await registry["register(string)"](agentURI);
  console.error(`  Tx sent:   ${tx.hash}`);
  console.error("  Waiting for confirmation ...");

  const receipt = await tx.wait();
  if (!receipt) {
    throw new Error("Transaction receipt is null — tx may have been dropped.");
  }
  console.error(`  ✓ Confirmed in block ${receipt.blockNumber}`);

  // Parse the Registered event to get the minted agentId
  const iface = new ethers.Interface(IDENTITY_REGISTRY_ABI);
  let agentId: string | undefined;
  for (const log of receipt.logs) {
    try {
      const parsed = iface.parseLog({ topics: log.topics as string[], data: log.data });
      if (parsed?.name === "Registered") {
        agentId = parsed.args.agentId.toString();
        break;
      }
    } catch {
      // skip logs from other contracts
    }
  }

  if (agentId) {
    console.error(`  ✓ Agent ID (NFT #${agentId}) minted`);
    console.error(
      `  ✓ Explorer:  https://8004agents.ai/base/agent/${agentId}`,
    );
  }

  return { txHash: tx.hash, agentId, blockNumber: receipt.blockNumber };
}

// ── Main ──────────────────────────────────────────────────────────────────────

const args = process.argv.slice(2);
const shouldUpload = args.includes("--upload") || args.includes("--register");
const shouldRegister = args.includes("--register");

if (!shouldUpload) {
  // Default: print JSON to stdout (backward-compatible)
  console.log(JSON.stringify(agentCard, null, 2));
} else {
  try {
    // Always write agent-card.json locally so there's a record
    fs.writeFileSync("agent-card.json", JSON.stringify(agentCard, null, 2));
    console.error("  ✓ agent-card.json written locally");

    const cid = await uploadToIPFS(agentCard);

    if (shouldRegister) {
      const { txHash, agentId, blockNumber } = await registerOnChain(cid);
      console.log(
        JSON.stringify(
          {
            ipfsCid: cid,
            ipfsGateway: `https://ipfs.io/ipfs/${cid}`,
            txHash,
            agentId,
            blockNumber,
            explorerUrl: agentId
              ? `https://8004agents.ai/base/agent/${agentId}`
              : null,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(
        JSON.stringify(
          {
            ipfsCid: cid,
            ipfsGateway: `https://ipfs.io/ipfs/${cid}`,
          },
          null,
          2,
        ),
      );
    }
  } catch (err) {
    console.error(`\n  Fatal: ${(err as Error).message}`);
    process.exit(1);
  }
}
