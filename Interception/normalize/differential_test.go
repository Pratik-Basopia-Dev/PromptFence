package normalize

import (
	"testing"

	"github.com/promptfence/s0/model"
)

// TestStrictJSON_RejectsParserDifferentials locks the B1 fix: bodies a lenient
// scanner and a strict last-wins backend could read differently must fail
// closed. Each case is a known-provider body that must NOT normalize cleanly.
func TestStrictJSON_RejectsParserDifferentials(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "duplicate top-level messages key",
			// A first-match scanner sees the benign array; a last-wins backend
			// sends the second, secret-bearing one.
			body: `{"messages":[{"role":"user","content":"safe"}],"messages":[{"role":"user","content":"AKIAIOSFODNN7EXAMPLE secret"}]}`,
		},
		{
			name: "duplicate content key inside a message",
			body: `{"messages":[{"role":"user","content":"safe","content":"AKIAIOSFODNN7EXAMPLE"}]}`,
		},
		{
			name: "duplicate model key",
			body: `{"model":"a","model":"b","messages":[{"role":"user","content":"hi"}]}`,
		},
		{
			name: "trailing garbage after top-level object",
			body: `{"messages":[{"role":"user","content":"hi"}]}{"messages":[]}`,
		},
		{
			name: "truncated body",
			body: `{"messages":[{"role":"user","content":"hi"`,
		},
		// The cases below pin the single-pass rewrite of strictJSON: encoding/json's
		// Decoder is a stream decoder, so none of these produce a token error on
		// their own. Dropping the redundant json.Valid pre-pass must not soften any
		// of them.
		{
			name: "trailing scalar after top-level object",
			body: `{"messages":[]} 5`,
		},
		{
			name: "two top-level scalars",
			body: `1 2`,
		},
		{
			name: "truncated array",
			body: `{"messages":[1,2`,
		},
		{
			name: "truncated at a key",
			body: `{"messages":`,
		},
		{
			name: "unbalanced close after a complete value",
			body: `{"messages":[]}]`,
		},
		{
			name: "empty body",
			body: ``,
		},
		{
			name: "whitespace only",
			body: "  \n\t ",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Assert the strict validator rejects it directly.
			if err := strictJSON([]byte(tc.body)); err == nil {
				t.Fatalf("strictJSON accepted a differential body: %s", tc.body)
			}
			// And assert Normalize fails closed for both known providers.
			for _, target := range []model.Target{model.TargetOpenAI, model.TargetAnthropic} {
				host := "api.openai.com"
				if target == model.TargetAnthropic {
					host = "api.anthropic.com"
				}
				if _, err := Normalize("id", model.SourceProxy, target, host, "/v1/x", []byte(tc.body)); err == nil {
					t.Fatalf("Normalize(%s) accepted a differential body: %s", target, tc.body)
				}
			}
		})
	}
}

// TestStrictJSON_AcceptsWellFormedBodies guards against over-rejection: normal
// nested duplicate-free bodies, including repeated keys in DIFFERENT objects,
// must pass.
func TestStrictJSON_AcceptsWellFormedBodies(t *testing.T) {
	cases := []string{
		`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`,
		// Same key name "role"/"content" repeats across sibling objects: legal.
		`{"messages":[{"role":"user","content":"a"},{"role":"assistant","content":"b"}]}`,
		// Repeated key names nested in distinct objects: legal.
		`{"messages":[{"role":"user","content":[{"type":"text","text":"x"},{"type":"text","text":"y"}]}]}`,
		`{"system":"s","messages":[{"role":"user","content":"hi"}]}`,
		// Trailing whitespace after a complete value is legal, not trailing content.
		"{\"model\":\"m\"}\n",
	}
	for _, body := range cases {
		if err := strictJSON([]byte(body)); err != nil {
			t.Fatalf("strictJSON rejected a valid body %q: %v", body, err)
		}
	}
}

// TestNormalize_DuplicateKeyBypassBlocked is the end-to-end assertion: the
// classic duplicate-messages bypass does not reach the span scanner.
func TestNormalize_DuplicateKeyBypassBlocked(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"safe"}],"messages":[{"role":"user","content":"CONFIDENTIAL"}]}`)
	if _, err := Normalize("id", model.SourceProxy, model.TargetOpenAI, "api.openai.com", "/v1/chat/completions", body); err == nil {
		t.Fatal("duplicate-messages body must fail closed, not normalize")
	}
}
