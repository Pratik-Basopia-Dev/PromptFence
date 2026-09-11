/**
 * client.ts - PromptFence checksvc HTTP client (depends only on fetch + AbortController)
 */

import type { Verdict } from "./verdict.js";

export interface CheckOptions {
  endpoint: string;
  target: "auto" | "openai" | "anthropic";
  timeoutMs: number;
}

/**
 * Sends text to PromptFence checksvc for evaluation.
 * FAIL-CLOSED: any network error, timeout, or malformed response returns a block verdict.
 */
export async function check(
  text: string,
  opts: CheckOptions
): Promise<Verdict> {
  const failClosedVerdict: Verdict = {
    action: "block",
    reason: "PromptFence unreachable (fail-closed)",
    notice: "",
    redactions: [],
  };

  try {
    // Build provider-shaped request body (minimal shape works for both providers)
    const body = {
      model: "",
      messages: [{ role: "user", content: text }],
    };

    // Set up abort controller for timeout
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), opts.timeoutMs);

    try {
      // Build headers
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (opts.target !== "auto") {
        headers["X-PromptFence-Target"] = opts.target;
      }

      // Make request
      const response = await fetch(`${opts.endpoint}/v1/promptfence/check`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      // Parse JSON response
      const data: any = await response.json();

      // Validate that we got an action field
      if (!data || typeof data.action !== "string") {
        return failClosedVerdict;
      }

      // Return the verdict (status code doesn't matter, action field is canonical)
      return {
        action: data.action as Verdict["action"],
        reason: data.reason || "",
        notice: data.notice || "",
        redactions: Array.isArray(data.redactions) ? data.redactions : [],
      };
    } catch (err) {
      clearTimeout(timeoutId);
      // Network error, timeout (AbortError), or JSON parse error
      return failClosedVerdict;
    }
  } catch (err) {
    // Outer catch for any unexpected errors
    return failClosedVerdict;
  }
}
