/**
 * client.test.ts - Tests for PromptFence checksvc client
 */

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { check } from "../src/client";

describe("check", () => {
  let originalFetch: typeof global.fetch;

  beforeEach(() => {
    originalFetch = global.fetch;
  });

  afterEach(() => {
    global.fetch = originalFetch;
  });

  const defaultOpts = {
    endpoint: "http://127.0.0.1:8788",
    target: "auto" as const,
    timeoutMs: 3000,
  };

  it("returns allow verdict on success", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "allow",
        reason: "No issues",
        notice: "",
        redactions: [],
      }),
    });

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.action).toBe("allow");
    expect(verdict.reason).toBe("No issues");
  });

  it("returns warn verdict with notice", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "warn",
        reason: "Potentially sensitive",
        notice: "Review carefully",
        redactions: [],
      }),
    });

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.action).toBe("warn");
    expect(verdict.notice).toBe("Review carefully");
  });

  it("returns redact verdict with redactions", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "redact",
        reason: "API key detected",
        notice: "",
        redactions: [
          { offset: 10, len: 20 },
          { offset: 40, len: 15 },
        ],
      }),
    });

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.action).toBe("redact");
    expect(verdict.redactions).toHaveLength(2);
    expect(verdict.redactions[0].offset).toBe(10);
  });

  it("returns block verdict on 403", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "block",
        reason: "Policy violation",
        notice: "",
        redactions: [],
      }),
    });

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.action).toBe("block");
    expect(verdict.reason).toBe("Policy violation");
  });

  it("sets X-PromptFence-Target header when target is not auto", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "allow",
        reason: "",
        notice: "",
        redactions: [],
      }),
    });
    global.fetch = mockFetch;

    await check("test", { ...defaultOpts, target: "openai" });

    expect(mockFetch).toHaveBeenCalledWith(
      "http://127.0.0.1:8788/v1/promptfence/check",
      expect.objectContaining({
        headers: expect.objectContaining({
          "X-PromptFence-Target": "openai",
        }),
      })
    );
  });

  it("omits X-PromptFence-Target header when target is auto", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "allow",
        reason: "",
        notice: "",
        redactions: [],
      }),
    });
    global.fetch = mockFetch;

    await check("test", defaultOpts);

    expect(mockFetch).toHaveBeenCalledWith(
      "http://127.0.0.1:8788/v1/promptfence/check",
      expect.objectContaining({
        headers: expect.not.objectContaining({
          "X-PromptFence-Target": expect.anything(),
        }),
      })
    );
  });

  it("sends provider-shaped body with minimal fields", async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "allow",
        reason: "",
        notice: "",
        redactions: [],
      }),
    });
    global.fetch = mockFetch;

    await check("test prompt", defaultOpts);

    const callArgs = mockFetch.mock.calls[0];
    const body = JSON.parse(callArgs[1].body);
    expect(body).toEqual({
      model: "",
      messages: [{ role: "user", content: "test prompt" }],
    });
  });

  it("fails closed on network error", async () => {
    global.fetch = vi.fn().mockRejectedValue(new Error("Network error"));

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.action).toBe("block");
    expect(verdict.reason).toContain("unreachable");
    expect(verdict.reason).toContain("fail-closed");
  });

  it("fails closed on timeout (AbortError)", async () => {
    global.fetch = vi.fn().mockImplementation(() => {
      return new Promise((_, reject) => {
        const error = new Error("The operation was aborted");
        error.name = "AbortError";
        setTimeout(() => reject(error), 100);
      });
    });

    const verdict = await check("test prompt", {
      ...defaultOpts,
      timeoutMs: 50,
    });
    expect(verdict.action).toBe("block");
    expect(verdict.reason).toContain("unreachable");
  });

  it("fails closed on malformed JSON", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      json: async () => {
        throw new Error("Invalid JSON");
      },
    });

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.action).toBe("block");
  });

  it("fails closed when response has no action field", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      json: async () => ({
        // Missing action field
        reason: "Something",
        notice: "",
        redactions: [],
      }),
    });

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.action).toBe("block");
  });

  it("fails closed when response is null", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      json: async () => null,
    });

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.action).toBe("block");
  });

  it("handles missing reason/notice gracefully", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "allow",
        // No reason or notice
      }),
    });

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.action).toBe("allow");
    expect(verdict.reason).toBe("");
    expect(verdict.notice).toBe("");
  });

  it("handles missing redactions array gracefully", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "redact",
        reason: "Redacted",
        notice: "",
        // No redactions field
      }),
    });

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.action).toBe("redact");
    expect(verdict.redactions).toEqual([]);
  });

  it("handles non-array redactions gracefully", async () => {
    global.fetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "redact",
        reason: "Redacted",
        notice: "",
        redactions: "not an array",
      }),
    });

    const verdict = await check("test prompt", defaultOpts);
    expect(verdict.redactions).toEqual([]);
  });

  it("clears timeout on successful response", async () => {
    const clearTimeoutSpy = vi.spyOn(global, "clearTimeout");

    global.fetch = vi.fn().mockResolvedValue({
      json: async () => ({
        action: "allow",
        reason: "",
        notice: "",
        redactions: [],
      }),
    });

    await check("test prompt", defaultOpts);

    expect(clearTimeoutSpy).toHaveBeenCalled();
    clearTimeoutSpy.mockRestore();
  });

  it("clears timeout on error", async () => {
    const clearTimeoutSpy = vi.spyOn(global, "clearTimeout");

    global.fetch = vi.fn().mockRejectedValue(new Error("Network error"));

    await check("test prompt", defaultOpts);

    expect(clearTimeoutSpy).toHaveBeenCalled();
    clearTimeoutSpy.mockRestore();
  });
});
