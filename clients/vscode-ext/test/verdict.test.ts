/**
 * verdict.test.ts - Tests for verdict rendering and redaction logic
 */

import { describe, it, expect } from "vitest";
import { renderVerdict, applyRedactions, type Verdict } from "../src/verdict";

describe("renderVerdict", () => {
  it("maps allow to ok severity", () => {
    const verdict: Verdict = {
      action: "allow",
      reason: "No issues found",
      notice: "",
      redactions: [],
    };
    const ux = renderVerdict(verdict);
    expect(ux.severity).toBe("ok");
    expect(ux.message).toBe("No issues found");
  });

  it("maps warn to warn severity with notice", () => {
    const verdict: Verdict = {
      action: "warn",
      reason: "Potentially sensitive",
      notice: "Review before sending",
      redactions: [],
    };
    const ux = renderVerdict(verdict);
    expect(ux.severity).toBe("warn");
    expect(ux.message).toBe("Review before sending");
  });

  it("maps redact to info severity with redactedText", () => {
    const verdict: Verdict = {
      action: "redact",
      reason: "API key detected",
      notice: "",
      redactions: [{ offset: 0, len: 10 }],
    };
    const sourceText = "secret123 end";
    const ux = renderVerdict(verdict, sourceText);
    expect(ux.severity).toBe("info");
    expect(ux.redactedText).toBeDefined();
    expect(ux.redactedText).toContain("[REDACTED]");
  });

  it("maps block to error severity", () => {
    const verdict: Verdict = {
      action: "block",
      reason: "Policy violation",
      notice: "",
      redactions: [],
    };
    const ux = renderVerdict(verdict);
    expect(ux.severity).toBe("error");
    expect(ux.message).toBe("Policy violation");
  });

  it("uses fallback messages when reason/notice are empty", () => {
    const verdict: Verdict = {
      action: "allow",
      reason: "",
      notice: "",
      redactions: [],
    };
    const ux = renderVerdict(verdict);
    expect(ux.message).toBe("Prompt allowed");
  });

  it("treats unknown action as block (fail-closed)", () => {
    const verdict = {
      action: "unknown" as any,
      reason: "",
      notice: "",
      redactions: [],
    };
    const ux = renderVerdict(verdict);
    expect(ux.severity).toBe("error");
    expect(ux.message).toContain("Unknown verdict action");
  });
});

describe("applyRedactions", () => {
  it("returns original text when no redactions", () => {
    const text = "hello world";
    const result = applyRedactions(text, []);
    expect(result).toBe(text);
  });

  it("redacts a single span", () => {
    const text = "prefix SECRET suffix";
    // "prefix " is 7 bytes, "SECRET" is 6 bytes
    const result = applyRedactions(text, [{ offset: 7, len: 6 }]);
    expect(result).toBe("prefix [REDACTED] suffix");
  });

  it("redacts multiple non-overlapping spans", () => {
    const text = "one SECRET1 two SECRET2 three";
    // "one " = 4 bytes, "SECRET1" = 7 bytes (offset 4, len 7)
    // " two " = 5 bytes, "SECRET2" = 7 bytes (offset 16, len 7)
    const result = applyRedactions(text, [
      { offset: 4, len: 7 },
      { offset: 16, len: 7 },
    ]);
    expect(result).toBe("one [REDACTED] two [REDACTED] three");
  });

  it("merges overlapping spans", () => {
    const text = "one SECRET1 SECRET2 three";
    // Overlapping redactions should merge into one
    const result = applyRedactions(text, [
      { offset: 4, len: 10 },
      { offset: 8, len: 10 },
    ]);
    expect(result).toContain("[REDACTED]");
    expect(result.split("[REDACTED]").length).toBe(2); // Only one marker
  });

  it("merges adjacent spans", () => {
    const text = "one SECRET1SECRET2 three";
    // "one " = 4, "SECRET1" = 7, "SECRET2" = 7
    const result = applyRedactions(text, [
      { offset: 4, len: 7 },
      { offset: 11, len: 7 },
    ]);
    expect(result).toBe("one [REDACTED] three");
  });

  it("handles empty spans gracefully (len=0)", () => {
    const text = "hello world";
    const result = applyRedactions(text, [{ offset: 0, len: 0 }]);
    expect(result).toBe(text);
  });

  it("handles out-of-range offsets gracefully", () => {
    const text = "hello";
    const result = applyRedactions(text, [{ offset: 100, len: 5 }]);
    expect(result).toBe(text);
  });

  it("handles negative offsets gracefully", () => {
    const text = "hello";
    const result = applyRedactions(text, [{ offset: -5, len: 5 }]);
    expect(result).toBe(text);
  });

  it("clamps redactions that exceed text length", () => {
    const text = "hello";
    const result = applyRedactions(text, [{ offset: 2, len: 100 }]);
    expect(result).toBe("he[REDACTED]");
  });

  it("handles multibyte UTF-8 characters (emoji)", () => {
    const text = "hello 😀 world";
    // "hello " = 6 bytes, 😀 = 4 bytes, " world" = 6 bytes
    // Total: 16 bytes
    // To redact the emoji: offset 6, len 4
    const result = applyRedactions(text, [{ offset: 6, len: 4 }]);
    expect(result).toBe("hello [REDACTED] world");
  });

  it("handles multibyte UTF-8 correctly when byte offset != string index", () => {
    const text = "日本語 secret 日本語";
    // Each Japanese char is 3 bytes
    // "日本語 " = 3+3+3+1 = 10 bytes
    // "secret" = 6 bytes (offset 10, len 6)
    const result = applyRedactions(text, [{ offset: 10, len: 6 }]);
    expect(result).toBe("日本語 [REDACTED] 日本語");
  });

  it("uses custom marker when provided", () => {
    const text = "prefix SECRET suffix";
    const result = applyRedactions(text, [{ offset: 7, len: 6 }], "***");
    expect(result).toBe("prefix *** suffix");
  });

  it("sorts spans before processing", () => {
    const text = "one SECRET1 two SECRET2 three";
    // Provide spans in reverse order
    const result = applyRedactions(text, [
      { offset: 16, len: 7 },
      { offset: 4, len: 7 },
    ]);
    expect(result).toBe("one [REDACTED] two [REDACTED] three");
  });
});
