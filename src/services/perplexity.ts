/**
 * Perplexity Sonar API Service
 *
 * Performs a real-time web search via the Sonar model to surface:
 *   - Developer/team reputation and history
 *   - Recent FUD, rug-pull reports, community sentiment
 *   - Known audit results or exploits
 *
 * This gives the agent qualitative context that pure on-chain
 * data cannot capture, closing the "social signal" gap.
 *
 * Docs: https://docs.perplexity.ai/api-reference/chat-completions-post
 */

import axios from "axios";
import type { PerplexityResponse, TrustLevel } from "../types.js";

export async function fetchPerplexityInsight(
  address: string,
  chainId: string = "base",
): Promise<PerplexityResponse> {
  const apiKey = process.env.PERPLEXITY_API_KEY;
  if (!apiKey) {
    return {
      available: false,
      reason: "PERPLEXITY_API_KEY not configured",
    };
  }

  const prompt = [
    `Investigate the crypto token at contract address ${address} on the ${chainId} network.`,
    "Focus on:",
    "1. Who are the developers / team behind it?",
    "2. Any rug-pull allegations, exploit history, or community FUD?",
    "3. Has the contract been audited by a reputable firm?",
    "4. General community sentiment (Twitter/X, Discord, Telegram).",
    "Return a concise summary (max 300 words) with a subjective trust level: HIGH / MEDIUM / LOW / UNKNOWN.",
  ].join("\n");

  const { data } = await axios.post(
    "https://api.perplexity.ai/chat/completions",
    {
      model: "sonar",
      messages: [
        {
          role: "system",
          content:
            "You are a crypto security researcher. Be factual, cite sources when possible.",
        },
        { role: "user", content: prompt },
      ],
      max_tokens: 600,
      search_mode: "web",
    },
    {
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      },
      timeout: 20_000,
    },
  );

  const reply: string = data?.choices?.[0]?.message?.content ?? "";

  const trustMatch = reply.match(/\b(HIGH|MEDIUM|LOW|UNKNOWN)\b/i);
  const trustLevel: TrustLevel = trustMatch
    ? (trustMatch[1].toUpperCase() as TrustLevel)
    : "UNKNOWN";

  return {
    available: true,
    summary: reply,
    trustLevel,
    citations: data?.citations ?? [],
  };
}
