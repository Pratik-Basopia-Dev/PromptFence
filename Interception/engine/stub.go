// Package engine is a THROWAWAY stub of S1 for Phase 1. It returns a Verdict from
// a tiny fixed rule set so the gateway has something to enforce end-to-end. Real
// detection is a separate component (S1) and does not belong here.
package engine

import (
	"bytes"
	"context"
	"regexp"

	"github.com/promptfence/s0/model"
)

// secretRe matches obviously credential-shaped tokens (OpenAI-style sk- keys, AWS
// access-key IDs). Deliberately crude: the stub only needs *something* to redact.
var secretRe = regexp.MustCompile(`sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}`)

// maxRedactions bounds the redaction list. A body that is nothing but
// credential-shaped tokens would otherwise produce hundreds of thousands of
// Redaction values (tens of MB) for one request, and the enforcement path then
// sorts and rewrites all of them. Past the cap the request is refused outright,
// which is both cheaper and the fail-closed answer for suspected secrets.
const maxRedactions = 4096

// containsFold reports whether haystack contains needle, comparing ASCII
// letters case-insensitively. needle must be lowercase ASCII. It allocates
// nothing, unlike lowercasing the haystack first.
func containsFold(haystack []byte, needle string) bool {
	n := len(needle)
	if n == 0 {
		return true
	}
	// Look for the first byte in either case, then verify the rest.
	first := needle[0]
	upperFirst := first - ('a' - 'A')
	for i := 0; i+n <= len(haystack); i++ {
		b := haystack[i]
		if b != first && b != upperFirst {
			continue
		}
		if equalFold(haystack[i:i+n], needle) {
			return true
		}
	}
	return false
}

// equalFold compares equal-length byte slices for ASCII case-insensitive
// equality. needle must be lowercase ASCII.
func equalFold(got []byte, needle string) bool {
	for i := 0; i < len(needle); i++ {
		c := got[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != needle[i] {
			return false
		}
	}
	return true
}

// Stub is a fixed-rule stand-in for the real S1 engine. It carries no state.
type Stub struct{}

// NewStub returns a ready-to-use Stub engine.
func NewStub() *Stub { return &Stub{} }

// Evaluate applies fixed rules with precedence BLOCK > REDACT > WARN > ALLOW.
func (s *Stub) Evaluate(_ context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	var redactions []model.Redaction
	warn := false

	for _, sp := range ir.PromptSpans {
		seg := ir.Body[sp.Offset:sp.End()]
		if bytes.Contains(seg, []byte("CONFIDENTIAL")) {
			return model.Verdict{
				Action:   model.ActionBlock,
				Reason:   "request contains a confidential marker",
				Findings: []model.FindingMeta{{Category: "policy", Rule: "confidential-marker"}},
			}, nil
		}
		for _, loc := range secretRe.FindAllIndex(seg, -1) {
			if len(redactions) >= maxRedactions {
				return model.Verdict{
					Action:   model.ActionBlock,
					Reason:   "too many credential-like tokens to redact",
					Findings: []model.FindingMeta{{Category: "secret", Rule: "api-key"}},
				}, nil
			}
			redactions = append(redactions, model.Redaction{
				Span: model.Span{Offset: sp.Offset + loc[0], Len: loc[1] - loc[0]},
			})
		}
		// Skip the scan once WARN is already decided, and never lowercase a copy of
		// the span: bytes.ToLower allocates a duplicate of every span, so a large
		// body churned a second full copy of itself through the heap per request.
		if !warn && containsFold(seg, "internal") {
			warn = true
		}
	}

	switch {
	case len(redactions) > 0:
		return model.Verdict{
			Action:     model.ActionRedact,
			Redactions: redactions,
			Reason:     "credential-like token detected",
			Findings:   []model.FindingMeta{{Category: "secret", Rule: "api-key"}},
		}, nil
	case warn:
		return model.Verdict{
			Action:   model.ActionWarn,
			Reason:   "request mentions internal information",
			Findings: []model.FindingMeta{{Category: "policy", Rule: "internal-mention"}},
		}, nil
	default:
		return model.Verdict{Action: model.ActionAllow}, nil
	}
}
