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
			redactions = append(redactions, model.Redaction{
				Span: model.Span{Offset: sp.Offset + loc[0], Len: loc[1] - loc[0]},
			})
		}
		if bytes.Contains(bytes.ToLower(seg), []byte("internal")) {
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
