/**
 * verdict.test.ts - Tests for verdict rendering and redaction logic
 */

import { describe, it, expect } from "vitest";
import { renderVerdict, type Verdict } from "../src/verdict";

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

  it("maps redact to warn severity with a count-based advisory", () => {
    const verdict: Verdict = {
      action: "redact",
      reason: "API key detected",
      notice: "",
      redactions: [{ offset: 0, len: 10 }],
    };
    const ux = renderVerdict(verdict);
    expect(ux.severity).toBe("warn");
    expect(ux.message).toContain("1 finding(s)");
    expect(ux.message).toContain("remove it before sending");
    // Redaction feature removed: no redactedText is ever produced.
    expect((ux as any).redactedText).toBeUndefined();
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
