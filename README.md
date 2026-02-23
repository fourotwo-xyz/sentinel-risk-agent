# Sentinel-Risk-Agent

A paid **Insight Wrapper** for AI agents that audits the security of ERC-20 tokens on **Base**.
Powered by **x402 micropayments** ($0.15 USDC per call) with a 2-call free tier per caller.

## Architecture

```
AI Agent → Freemium Gate → x402 Payment Layer → /audit-token
                                                      │
              ┌──────────────┬──────────────┬──────────┤
              ▼              ▼              ▼          ▼
           GoPlus      DexScreener    Honeypot.is  Perplexity
              │              │              │          │
              └──────────────┴──────────────┴──────────┘
                                    │
                          Promise.allSettled
                                    │
                           Scoring Engine
                         Risk Score (1-100)
                          Recommendation
```

## Data Sources & Scoring

Risk scores are computed as a weighted average across three categories:

| Category | Weight | Sources | Signals |
|---|---|---|---|
| Contract Security | 40% | GoPlus Security API | Honeypot, owner privileges, buy/sell taxes, proxy, minting, blacklist |
| Execution Risk | 40% | Honeypot.is + DexScreener | Simulated buy→sell, sell tax, liquidity depth, pair age, 24h volume |
| Social Sentiment | 20% | Perplexity Sonar | Dev history, community FUD, audit reports, trust level |

If a source is unavailable, its weight is redistributed across the remaining categories.

### Risk Buckets

| Score | Recommendation |
|---|---|
| ≤ 15 | LOW_RISK |
| ≤ 35 | MODERATE_RISK |
| ≤ 60 | HIGH_RISK |
| ≤ 80 | VERY_HIGH_RISK |
| > 80 | CRITICAL_RISK |

## Quick Start

```bash
# Install
npm install

# Configure
cp .env.example .env
# Fill in your API keys and wallet address

# Development (auto-reload)
npm run dev

# Production
npm run build && npm start
```

## Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | None | Health check |
| `GET` | `/audit-token?address=0x...&chainId=base` | x402 | Full token security audit |
| `GET` | `/.well-known/agent.json` | None | OASF agent card |

## x402 Payment Flow

1. Client calls `GET /audit-token?address=0x...`
2. **Freemium gate** identifies the caller by `x-wallet-address` header (falls back to IP address for browser requests)
3. First **2 calls per caller** are free — after that, the **x402 middleware** returns `402 Payment Required`
4. The 402 response includes a **paywall UI** (via `@x402/paywall`) with wallet connection (MetaMask, Coinbase Wallet, etc.) for in-browser payment
5. Client signs a USDC transfer via ERC-3009 and resends with `X-PAYMENT` header
6. Middleware verifies payment through the facilitator and serves the audit

### Network Configuration

| Environment | Network | Facilitator |
|---|---|---|
| Testnet (default) | `eip155:84532` (Base Sepolia) | `https://x402.org/facilitator` |
| Mainnet | `eip155:8453` (Base) | Coinbase CDP / OpenX402 / Infra402 |

## Scripts

```bash
npm run dev                        # Auto-reload dev server
npm run build                      # Compile TypeScript
npm start                          # Run production server
npm run typecheck                  # Type-check without compiling
npm run generate-card              # Print OASF agent card JSON
npm run upload-card                # Upload agent card to IPFS via Pinata
npm run register-agent             # Upload + mint Agent ID NFT (ERC-8004)
npm run boost-reputation <txHash>  # Submit 5-star review with payment proof
```

## Docker (EigenCompute / TEE)

```bash
docker build --platform linux/amd64 -t sentinel-risk-agent .
docker run --platform linux/amd64 -p 3000:3000 --env-file .env sentinel-risk-agent
```

## Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `PORT` | No | `3000` | Server port |
| `BASE_URL` | No | `http://localhost:3000` | Public URL for agent card |
| `PAYMENT_RECEIVER_ADDRESS` | Yes | — | Wallet receiving USDC payments |
| `X402_FACILITATOR_URL` | No | `https://x402.org/facilitator` | x402 facilitator endpoint |
| `X402_NETWORK` | No | `eip155:84532` | CAIP-2 network identifier |
| `GOPLUS_API_KEY` | No | — | GoPlus API key (works without, rate-limited) |
| `PERPLEXITY_API_KEY` | Yes | — | Perplexity Sonar API key |
| `PINATA_JWT` | For registration | — | JWT for IPFS uploads |
| `BASE_RPC_URL` | For scripts | `https://mainnet.base.org` | Base RPC endpoint |
| `REPUTATION_SIGNER_PRIVATE_KEY` | For scripts | — | Private key for on-chain registration |
| `IDENTITY_REGISTRY_ADDRESS` | For scripts | `0x8004...` | ERC-8004 Identity Registry |
| `REPUTATION_REGISTRY_ADDRESS` | For scripts | — | ERC-8004 Reputation Registry |

## Dependencies

### Runtime
- **@x402/express** + **@x402/core** + **@x402/evm** — x402 payment protocol
- **@x402/paywall** — Browser paywall UI with wallet connection
- **express** — HTTP server
- **axios** — HTTP client for external APIs
- **ethers** — Ethereum interactions (scripts)
- **dotenv** — Environment variable loading

### Dev
- **typescript** + **tsx** — TypeScript compilation and dev runner

## License

Apache-2.0
