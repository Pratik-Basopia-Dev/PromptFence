/**
 * verdict.ts - Pure verdict handling logic (no vscode imports)
 */

export type Action = "allow" | "warn" | "redact" | "block";

export interface Verdict {
  action: Action;
  reason: string;
  notice: string;
  redactions: { offset: number; len: number }[];
}

export type Severity = "ok" | "warn" | "info" | "error";

export interface UX {
  severity: Severity;
  message: string;
}

/**
 * Maps a verdict to UX presentation.
 *
 * Client-side redaction was removed deliberately: the server returns redaction
 * offsets into the JSON envelope client.ts builds, NOT into the raw selection,
 * so applying them here would mislabel still-secret text as redacted. Real
 * redaction is enforced at the proxy egress path. For a "redact" verdict we
 * therefore surface a warning advisory only.
 */
export function renderVerdict(v: Verdict): UX {
  switch (v.action) {
    case "allow":
      return {
        severity: "ok",
        message: v.notice || v.reason || "Prompt allowed",
      };
    case "warn":
      return {
        severity: "warn",
        message: v.notice || v.reason || "Warning: proceed with caution",
      };
    case "redact":
      return {
        severity: "warn",
        message: `Sensitive content detected (${v.redactions.length} finding(s)). It will be redacted or blocked when sent through PromptFence — remove it before sending.`,
      };
    case "block":
      return {
        severity: "error",
        message: v.reason || "Prompt blocked by security policy",
      };
    default:
      // Defensive: treat unknown action as block
      return {
        severity: "error",
        message: "Unknown verdict action (fail-closed)",
      };
  }
}
