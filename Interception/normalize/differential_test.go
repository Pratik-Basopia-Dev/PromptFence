package normalize

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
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

// strictJSONReference is the encoding/json Decoder.Token walk strictJSON replaced
// (C5). It is kept here, in the tests only, because "same errors for the same
// inputs" is the contract for that rewrite and this is the only way to assert it:
// the scanner has to inherit encoding/json's grammar quirks, not RFC 8259's, and
// the quirks are easier to diff against than to enumerate.
// refFrame is the frame the replaced walk used: the same inline-then-spill
// duplicate-key set, but keyed by string, which is what made a key cost an
// allocation. It is duplicated here rather than shared with jsonFrame so the
// reference stays a faithful copy of the code strictJSON replaced — including its
// cost, which is what the Reference benchmarks below report.
type refFrame struct {
	isObject  bool
	expectKey bool
	n         int
	inline    [inlineKeys]string
	spill     map[string]struct{}
}

func (f *refFrame) reset(isObject bool) {
	f.isObject = isObject
	f.expectKey = isObject
	f.n = 0
	f.inline = [inlineKeys]string{}
	if f.spill != nil {
		clear(f.spill)
	}
}

func (f *refFrame) addKey(key string) bool {
	limit := f.n
	if limit > inlineKeys {
		limit = inlineKeys
	}
	for i := 0; i < limit; i++ {
		if f.inline[i] == key {
			return false
		}
	}
	if f.spill != nil {
		if _, dup := f.spill[key]; dup {
			return false
		}
	}
	if f.n < inlineKeys {
		f.inline[f.n] = key
	} else {
		if f.spill == nil {
			f.spill = make(map[string]struct{}, inlineKeys)
		}
		f.spill[key] = struct{}{}
	}
	f.n++
	return true
}

func strictJSONReference(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()

	stack := make([]refFrame, 0, 8)
	push := func(isObject bool) error {
		if len(stack) >= maxJSONDepth {
			return errors.New("JSON nesting too deep")
		}
		if len(stack) < cap(stack) {
			stack = stack[:len(stack)+1]
		} else {
			stack = append(stack, refFrame{})
		}
		stack[len(stack)-1].reset(isObject)
		return nil
	}
	afterValue := func() {
		if n := len(stack); n > 0 && stack[n-1].isObject {
			stack[n-1].expectKey = true
		}
	}
	completed := false

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.New("invalid JSON body")
		}
		if completed {
			return errors.New("invalid JSON body")
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				if err := push(true); err != nil {
					return err
				}
			case '[':
				if err := push(false); err != nil {
					return err
				}
			case '}', ']':
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					completed = true
				}
				afterValue()
			}
			continue
		}
		if len(stack) == 0 {
			completed = true
			continue
		}
		f := &stack[len(stack)-1]
		if f.isObject && f.expectKey {
			key, _ := tok.(string)
			if !f.addKey(key) {
				return errors.New("duplicate object key")
			}
			f.expectKey = false
			continue
		}
		afterValue()
	}
	if !completed {
		return errors.New("invalid JSON body")
	}
	return nil
}

func errText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// strictJSONCorpus is the input corpus for the parity assertions: every shape the
// C5 rewrite had to keep behaving identically on.
func strictJSONCorpus() []string {
	deep := func(n int, open, close string) string {
		return strings.Repeat(open, n) + strings.Repeat(close, n)
	}
	return []string{
		// Valid provider shapes.
		`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`,
		`{"messages":[{"role":"user","content":[{"type":"text","text":"x"}]}],"stream":true}`,
		`{}`, `[]`, `{ }`, `[ ]`, `  {"a":1}  `, "{\"a\":1}\n\t\r ",
		// Nesting, at and around the ceiling.
		deep(maxJSONDepth, "[", "]"),
		deep(maxJSONDepth+1, "[", "]"),
		deep(200, "[", "]"),
		`{"a":` + deep(maxJSONDepth-1, "[", "]") + `}`,
		`{"a":` + deep(maxJSONDepth, "[", "]") + `}`,
		deep(maxJSONDepth+5, `{"a":`, `}`),
		// Duplicate keys at every level, including inside arrays of objects.
		`{"a":1,"a":2}`,
		`{"a":{"b":1,"b":2}}`,
		`{"a":[{"b":1},{"b":1}]}`,
		`{"a":[{"b":1,"b":2}]}`,
		`[{"x":1},{"x":1,"x":2}]`,
		`{"a":{"b":{"c":{"d":1,"d":2}}}}`,
		`{"a":1,"b":{"a":1}}`,
		// Duplicates that differ only by escaping, so keys must be compared decoded.
		`{"a":1,"a":2}`,
		`{"a\\b":1,"a\\b":2}`,
		`{"a\"b":1,"a\"b":2}`,
		`{"a\"b":1,"a"b":2}`,
		`{"😀":1,"😀":2}`,
		`{"😀":1,"😀":2}`,
		`{"\ud800":1,"\udfff":2}`, // lone surrogates: both fold to U+FFFD
		`{"\ud800":1,"�":2}`,
		"{\"\xff\":1,\"\xfe\":2}", // invalid UTF-8: also folds to U+FFFD
		"{\"\xff\":1}",
		"{\"caf\xc3\xa9\":1,\"caf\\u00e9\":2}",
		// Escapes in keys and values that must be accepted.
		`{"a\/b":1,"a/b":2}`,
		`{"tab\there":1,"nl\nhere":2,"quote\"here":3}`,
		`{"k":"\u0000\u001f😀\\\/\b\f\n\r\t"}`,
		// Bad escapes.
		`{"a\x":1}`, `{"a\":1}`, `{"k":"\q"}`, `{"k":"\u12":1}`, `{"k":"\u12g4"}`,
		`{"k":"\uD83D"}`, `{"k":"A"}`,
		// Wide objects: past inlineKeys, so the spill map is exercised both ways.
		`{"k0":0,"k1":1,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7,"k8":8,"k9":9,"k10":10,"k11":11,"k12":12,"k13":13}`,
		`{"k0":0,"k1":1,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7,"k8":8,"k9":9,"k10":10,"k11":11,"k12":12,"k0":13}`,
		`{"k0":0,"k1":1,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7,"k8":8,"k9":9,"k10":10,"k11":11,"k12":12,"k12":13}`,
		// Numbers in every JSON form, and the forms JSON refuses.
		`{"n":0}`, `{"n":-0}`, `{"n":1}`, `{"n":-1}`, `{"n":1.5}`, `{"n":-1.5}`,
		`{"n":1e3}`, `{"n":1E3}`, `{"n":1e+3}`, `{"n":1e-3}`, `{"n":-1.5e-30}`,
		`{"n":0.0001}`, `{"n":12345678901234567890123}`, `{"n":1e999}`,
		`{"n":01}`, `{"n":+1}`, `{"n":.5}`, `{"n":5.}`, `{"n":1e}`, `{"n":1e+}`,
		`{"n":--1}`, `{"n":1.2.3}`, `{"n":0x10}`, `{"n":Infinity}`, `{"n":NaN}`,
		`0`, `-0`, `1.5e10`, `01`, `1 2`, `1,2`,
		// Literals, and near misses.
		`{"a":true}`, `{"a":false}`, `{"a":null}`, `true`, `false`, `null`,
		`{"a":True}`, `{"a":tru}`, `{"a":nul}`, `{"a":undefined}`, `tru`, `nulll`,
		// Truncation, in every container and mid-token.
		``, ` `, "  \n\t ", `{`, `[`, `{"a"`, `{"a":`, `{"a":1`, `{"a":1,`,
		`{"a":1,"b"`, `[1`, `[1,`, `[1,2`, `{"a":[1,2`, `{"a":{"b":`, `"abc`,
		`"abc\`, `"abc\u12`, `tru`, `{"a":1}{`,
		// Trailing content and stray closers.
		`{}{}`, `{} 5`, `{}]`, `{}}`, `[]]`, `[1]x`, `{"a":1} "b"`, `nullnull`,
		`null null`, `[]{}`,
		// Structural nonsense.
		`{,}`, `{"a":1,}`, `[1,]`, `[,]`, `{:1}`, `{"a" 1}`, `{1:2}`, `{true:1}`,
		`[}`, `{]`, `[{]`, `{"a":]}`, `}`, `]`, `,`, `:`, `{""}`, `{"":1,"":2}`,
		`{"a"::1}`, `{"a":,}`, `[[1,2],[3,4]]`, `[[1,2],[3,4]`,
		// Control characters raw inside a string (encoding/json refuses them).
		"{\"a\":\"x\ny\"}", "{\"a\":\"x\ty\"}", "{\"a\x01b\":1}", "{\"a\":\"\x00\"}",
		// Whitespace forms: only space/tab/CR/LF are whitespace.
		"{\"a\":\f1}", "{\"a\":\v1}", "\xef\xbb\xbf{}", // BOM
		// Empty key, empty string value, nested empties.
		`{"":""}`, `{"a":{}}`, `{"a":[]}`, `[[]]`, `[{}]`, `{"a":[{},{}]}`,
	}
}

// TestStrictJSONMatchesTokenWalk is the C5 parity assertion: the scanner returns the
// SAME error (or nil) as the Decoder.Token walk it replaced, for every shape in the
// corpus. A performance rewrite of a security check is only safe if this holds.
func TestStrictJSONMatchesTokenWalk(t *testing.T) {
	for _, body := range strictJSONCorpus() {
		got, want := strictJSON([]byte(body)), strictJSONReference([]byte(body))
		if errText(got) != errText(want) {
			t.Errorf("strictJSON(%q) = %v, reference walk = %v", body, errText(got), errText(want))
		}
	}
}

// FuzzStrictJSONParity extends the same assertion to inputs nobody thought of.
func FuzzStrictJSONParity(f *testing.F) {
	for _, body := range strictJSONCorpus() {
		f.Add([]byte(body))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		got, want := strictJSON(body), strictJSONReference(body)
		if errText(got) != errText(want) {
			t.Fatalf("strictJSON(%q) = %v, reference walk = %v", body, errText(got), errText(want))
		}
	})
}

// TestStrictJSONContract states the outcome directly, rather than by comparison
// with the reference walk, for the shapes the C5 rewrite had to get right. The
// parity test proves "unchanged"; this one documents what the behaviour IS.
func TestStrictJSONContract(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		// Deep nesting.
		{"at the depth ceiling", strings.Repeat("[", maxJSONDepth) + strings.Repeat("]", maxJSONDepth), "<nil>"},
		{"one past the ceiling", strings.Repeat("[", maxJSONDepth+1) + strings.Repeat("]", maxJSONDepth+1), "JSON nesting too deep"},
		{"deep objects past the ceiling", strings.Repeat(`{"a":`, maxJSONDepth+1) + "1" + strings.Repeat("}", maxJSONDepth+1), "JSON nesting too deep"},
		{"deep but duplicate-free", `{"a":{"b":{"c":{"d":{"e":[1,2,3]}}}}}`, "<nil>"},

		// Duplicate keys at every nesting level, and inside arrays of objects.
		{"duplicate at the top level", `{"a":1,"a":2}`, "duplicate object key"},
		{"duplicate one level down", `{"x":{"a":1,"a":2}}`, "duplicate object key"},
		{"duplicate four levels down", `{"a":{"b":{"c":{"d":1,"d":2}}}}`, "duplicate object key"},
		{"duplicate inside an array element", `{"m":[{"a":1,"a":2}]}`, "duplicate object key"},
		{"duplicate in the second array element", `[{"a":1},{"b":1,"b":2}]`, "duplicate object key"},
		{"same key in sibling objects is legal", `[{"a":1},{"a":2}]`, "<nil>"},
		{"same key at different depths is legal", `{"a":1,"b":{"a":2}}`, "<nil>"},
		{"duplicate past the inline key limit", `{"k0":0,"k1":1,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7,"k8":8,"k9":9,"k10":10,"k11":11,"k12":12,"k12":13}`, "duplicate object key"},

		// Keys compared after unescaping: two spellings of one name are one key.
		{"escaped quote in a key", `{"a\"b":1,"a\"b":2}`, "duplicate object key"},
		{"escaped backslash in a key", `{"a\\b":1,"a\\b":2}`, "duplicate object key"},
		{"backslash key vs literal", `{"a\\b":1,"a\b":2}`, "<nil>"},
		{"solidus escape equals the literal", `{"a\/b":1,"a/b":2}`, "duplicate object key"},
		{"unicode escape equals the literal", `{"café":1,"café":2}`, "duplicate object key"},
		{"surrogate pair equals the literal", `{"😀":1,"😀":2}`, "duplicate object key"},
		{"surrogate pair is a valid key", `{"😀":1}`, "<nil>"},
		{"lone surrogates both fold to U+FFFD", `{"\ud800":1,"\udfff":2}`, "duplicate object key"},
		{"distinct escaped keys are distinct", `{"a":1,"b":2}`, "<nil>"},
		{"short unicode escape", `{"\u12":1}`, "invalid JSON body"},
		{"non-hex unicode escape", `{"a":"\u12g4"}`, "invalid JSON body"},
		{"unknown escape", `{"a":"\q"}`, "invalid JSON body"},

		// Invalid UTF-8 is accepted (encoding/json substitutes U+FFFD), which means
		// two different invalid keys collide.
		{"invalid UTF-8 in a value", "{\"a\":\"\xff\"}", "<nil>"},
		{"invalid UTF-8 in a key", "{\"\xff\":1}", "<nil>"},
		{"two invalid UTF-8 keys collide", "{\"\xff\":1,\"\xfe\":2}", "duplicate object key"},

		// Trailing garbage.
		{"second top-level object", `{"a":1}{"b":2}`, "invalid JSON body"},
		{"trailing scalar", `{"a":1} 5`, "invalid JSON body"},
		{"trailing closer", `{"a":1}]`, "invalid JSON body"},
		{"trailing text", `[1]x`, "invalid JSON body"},
		{"trailing whitespace is fine", "{\"a\":1}\r\n\t ", "<nil>"},

		// Truncation.
		{"unterminated string", `{"a":"bc`, "invalid JSON body"},
		{"unterminated string escape", `{"a":"bc\`, "invalid JSON body"},
		{"unterminated object", `{"a":1`, "invalid JSON body"},
		{"unterminated object after comma", `{"a":1,`, "invalid JSON body"},
		{"unterminated array", `[1,2`, "invalid JSON body"},
		{"empty body", ``, "invalid JSON body"},
		{"whitespace only", " \t\r\n", "invalid JSON body"},
		{"raw newline inside a string", "{\"a\":\"x\ny\"}", "invalid JSON body"},

		// Numbers, every JSON form and the near misses JSON refuses.
		{"zero", `{"n":0}`, "<nil>"},
		{"negative zero", `{"n":-0}`, "<nil>"},
		{"integer", `{"n":-1234}`, "<nil>"},
		{"fraction", `{"n":-1.5}`, "<nil>"},
		{"exponent", `{"n":1e3}`, "<nil>"},
		{"capital exponent with sign", `{"n":1E+3}`, "<nil>"},
		{"everything at once", `{"n":-12.75e-30}`, "<nil>"},
		{"huge integer", `{"n":12345678901234567890123}`, "<nil>"},
		{"leading zero", `{"n":01}`, "invalid JSON body"},
		{"leading plus", `{"n":+1}`, "invalid JSON body"},
		{"bare fraction", `{"n":.5}`, "invalid JSON body"},
		{"trailing point", `{"n":5.}`, "invalid JSON body"},
		{"empty exponent", `{"n":1e}`, "invalid JSON body"},
		{"hex", `{"n":0x10}`, "invalid JSON body"},
		{"NaN", `{"n":NaN}`, "invalid JSON body"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := errText(strictJSON([]byte(tc.body))); got != tc.want {
				t.Fatalf("strictJSON(%q) = %s, want %s", tc.body, got, tc.want)
			}
		})
	}
}

// TestStrictJSONDoesNotMaterializeValues is the C5 regression test: validating a
// body must not copy its contents. The Decoder.Token walk allocated a Go string per
// string VALUE (Token routes a string value through dec.Decode(&any)), which is
// where 42 MiB per 8 MiB body and 3.6M allocations came from. The only allocation
// left here is the frame stack itself.
func TestStrictJSONDoesNotMaterializeValues(t *testing.T) {
	// Small enough to validate repeatedly, large enough that a per-value copy is
	// unmistakable: ~1500 message objects plus one long string value.
	var sb strings.Builder
	sb.WriteString(`{"model":"gpt-4","messages":[`)
	for i := 0; i < 1500; i++ {
		sb.WriteString(`{"role":"user","content":"hello world"},`)
	}
	sb.WriteString(`{"role":"user","content":"`)
	sb.WriteString(strings.Repeat("A", 64<<10))
	sb.WriteString(`"}]}`)
	body := []byte(sb.String())
	if err := strictJSON(body); err != nil {
		t.Fatalf("strictJSON rejected a valid body: %v", err)
	}

	allocs := testing.AllocsPerRun(5, func() {
		if err := strictJSON(body); err != nil {
			t.Fatalf("strictJSON: %v", err)
		}
	})
	// One allocation: the frame stack. Keys alias the body and values are never
	// materialized, so nothing scales with the input.
	if allocs > 1 {
		t.Fatalf("strictJSON made %.0f allocations for a %d byte body, want at most 1: "+
			"values are being materialized", allocs, len(body))
	}
}

// benchBodyOneAttachment is C5's first measured shape: an 8 MiB body that is one
// huge base64 string value — the case where Token's unconditional string copy is a
// single 5.9 MiB allocation.
func benchBodyOneAttachment() []byte {
	const target = 8 << 20
	body := make([]byte, 0, target+64)
	body = append(body, `{"model":"gpt-4","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,`...)
	for len(body) < target-32 {
		body = append(body, 'A')
	}
	return append(body, `"}}]}]}`...)
}

// benchBodyManyMessages is C5's second shape: an 8 MiB body of small message
// objects, where the cost is millions of tiny allocations — and where the request
// is refused at the span ceiling afterwards anyway.
func benchBodyManyMessages() []byte {
	const target = 8 << 20
	const msg = `{"role":"user","content":"hello world"},`
	body := make([]byte, 0, target+64)
	body = append(body, `{"model":"gpt-4","messages":[`...)
	for len(body) < target-len(msg)-8 {
		body = append(body, msg...)
	}
	body = body[:len(body)-1] // drop the trailing comma
	return append(body, `]}`...)
}

func benchStrictJSON(b *testing.B, body []byte, fn func([]byte) error) {
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer() // the 8 MiB body was built by the caller; do not bill it here
	for i := 0; i < b.N; i++ {
		if err := fn(body); err != nil {
			b.Fatalf("unexpected error: %v", err)
		}
	}
}

func BenchmarkStrictJSONOneAttachment(b *testing.B) {
	benchStrictJSON(b, benchBodyOneAttachment(), strictJSON)
}

func BenchmarkStrictJSONManyMessages(b *testing.B) {
	benchStrictJSON(b, benchBodyManyMessages(), strictJSON)
}

// The two Reference benchmarks are the "before" side of C5: the Decoder.Token walk
// this package used to run, on the same bodies.
func BenchmarkStrictJSONReferenceOneAttachment(b *testing.B) {
	benchStrictJSON(b, benchBodyOneAttachment(), strictJSONReference)
}

func BenchmarkStrictJSONReferenceManyMessages(b *testing.B) {
	benchStrictJSON(b, benchBodyManyMessages(), strictJSONReference)
}
