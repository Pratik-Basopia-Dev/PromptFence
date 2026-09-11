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
  redactedText?: string;
}

/**
 * Maps a verdict to UX presentation.
 * For redact actions, computes redactedText if sourceText is provided.
 */
export function renderVerdict(v: Verdict, sourceText?: string): UX {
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
        severity: "info",
        message:
          v.notice ||
          v.reason ||
          `Sensitive content detected (${v.redactions.length} redaction(s))`,
        redactedText: sourceText
          ? applyRedactions(sourceText, v.redactions)
          : undefined,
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

/**
 * Applies redactions to text. Redaction spans are BYTE offsets into the UTF-8
 * encoding of text. This function:
 * 1. Encodes text to UTF-8 bytes (TextEncoder)
 * 2. Sorts spans, removes overlaps
 * 3. Replaces each span with marker
 * 4. Decodes back to string (TextDecoder)
 *
 * Handles out-of-range/overlapping spans defensively (clamp/skip).
 */
export function applyRedactions(
  text: string,
  spans: { offset: number; len: number }[],
  marker: string = "[REDACTED]"
): string {
  if (spans.length === 0) return text;

  // Encode to UTF-8 bytes
  const encoder = new TextEncoder();
  const bytes = encoder.encode(text);

  // Sort spans by offset, filter invalid
  const validSpans = spans
    .filter((s) => s.offset >= 0 && s.len > 0 && s.offset < bytes.length)
    .sort((a, b) => a.offset - b.offset);

  if (validSpans.length === 0) return text;

  // Merge overlapping/adjacent spans
  const merged: { offset: number; len: number }[] = [];
  let current = { ...validSpans[0] };
  // Clamp current.len to not exceed buffer
  current.len = Math.min(current.len, bytes.length - current.offset);

  for (let i = 1; i < validSpans.length; i++) {
    const span = validSpans[i];
    const spanEnd = Math.min(span.offset + span.len, bytes.length);
    const currentEnd = current.offset + current.len;

    if (span.offset <= currentEnd) {
      // Overlapping or adjacent: merge
      current.len = Math.max(currentEnd, spanEnd) - current.offset;
    } else {
      // Non-overlapping: push current, start new
      merged.push(current);
      current = { offset: span.offset, len: spanEnd - span.offset };
    }
  }
  merged.push(current);

  // Build result by copying non-redacted regions and inserting markers
  const markerBytes = encoder.encode(marker);
  const result: number[] = [];
  let pos = 0;

  for (const span of merged) {
    // Copy bytes before this span
    for (let i = pos; i < span.offset; i++) {
      result.push(bytes[i]);
    }
    // Insert marker
    for (let i = 0; i < markerBytes.length; i++) {
      result.push(markerBytes[i]);
    }
    pos = span.offset + span.len;
  }

  // Copy remaining bytes
  for (let i = pos; i < bytes.length; i++) {
    result.push(bytes[i]);
  }

  // Decode back to string
  const decoder = new TextDecoder();
  return decoder.decode(new Uint8Array(result));
}
