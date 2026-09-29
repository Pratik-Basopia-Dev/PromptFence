package transport

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/promptfence/s0/model"
)

// inlineBody builds a body holding base64 payloads and the spans pointing at
// them, the way normalize hands them over.
func inlineBody(t *testing.T, files [][]byte) ([]byte, []model.AttachmentRef) {
	t.Helper()
	var body []byte
	var refs []model.AttachmentRef
	body = append(body, `{"messages":[`...)
	for i, f := range files {
		enc := base64.StdEncoding.EncodeToString(f)
		body = append(body, `{"data":"`...)
		refs = append(refs, model.AttachmentRef{
			Name: "f" + string(rune('a'+i)) + ".bin",
			MIME: "application/pdf",
			Kind: model.AttachInlineBase64,
			Span: model.Span{Offset: len(body), Len: len(enc)},
		})
		body = append(body, enc...)
		body = append(body, `"},`...)
	}
	body = append(body, `]}`...)
	return body, refs
}

func TestSubmitPayloadsNoAttachmentsSubmitsBody(t *testing.T) {
	ir := model.InterceptRequest{Body: []byte(`{"messages":[{"content":"hi"}]}`)}
	got, err := submitPayloads(ir)
	if err != nil {
		t.Fatalf("submitPayloads: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d payloads, want 1", len(got))
	}
	if string(got[0].data) != string(ir.Body) {
		t.Fatalf("payload = %q, want the body", got[0].data)
	}
	// MIME must stay empty so S2 sniffs it; labelling the body with an
	// attachment's MIME is the bug this replaced.
	if len(got[0].mime) != 0 {
		t.Fatalf("mime = %q, want empty so S2 detects it", got[0].mime)
	}
}

// TestSubmitPayloadsDecodesAttachmentBytes is the core of file upload support:
// S2 must receive the decoded file, not the JSON envelope carrying it.
func TestSubmitPayloadsDecodesAttachmentBytes(t *testing.T) {
	pdf := []byte("%PDF-1.7\nfake pdf bytes\n%%EOF")
	body, refs := inlineBody(t, [][]byte{pdf})

	got, err := submitPayloads(model.InterceptRequest{Body: body, Attachments: refs})
	if err != nil {
		t.Fatalf("submitPayloads: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d payloads, want 1", len(got))
	}
	if string(got[0].data) != string(pdf) {
		t.Fatalf("payload = %q, want the decoded pdf %q", got[0].data, pdf)
	}
	if string(got[0].mime) != "application/pdf" {
		t.Fatalf("mime = %q, want application/pdf", got[0].mime)
	}
	if string(got[0].filename) != "fa.bin" {
		t.Fatalf("filename = %q, want fa.bin", got[0].filename)
	}
	// The envelope must not leak through.
	if strings.Contains(string(got[0].data), "messages") {
		t.Fatal("payload still contains the JSON envelope")
	}
}

// TestSubmitPayloadsOnePerFile pins the multi-file contract: N attachments
// become N pf_data entries, in order.
func TestSubmitPayloadsOnePerFile(t *testing.T) {
	files := [][]byte{
		[]byte("first file body"),
		[]byte("second file body"),
		[]byte("third file body"),
	}
	body, refs := inlineBody(t, files)

	got, err := submitPayloads(model.InterceptRequest{Body: body, Attachments: refs})
	if err != nil {
		t.Fatalf("submitPayloads: %v", err)
	}
	if len(got) != len(files) {
		t.Fatalf("got %d payloads, want %d (one per file)", len(got), len(files))
	}
	for i := range files {
		if string(got[i].data) != string(files[i]) {
			t.Fatalf("payload[%d] = %q, want %q (order not preserved)",
				i, got[i].data, files[i])
		}
	}
}

func TestSubmitPayloadsSkipsNonInlineKinds(t *testing.T) {
	// path / external_url / unknown carry no bytes S0 may produce: reading the
	// user's disk or fetching a remote reference is outside S0's remit.
	ir := model.InterceptRequest{
		Body: []byte(`{"messages":[]}`),
		Attachments: []model.AttachmentRef{
			{Kind: model.AttachPath, Path: "/etc/passwd"},
			{Kind: model.AttachExternalURL, URL: "https://example.com/x.pdf"},
			{Kind: model.AttachUnknown, Span: model.Span{Offset: 0, Len: 5}},
		},
	}
	got, err := submitPayloads(ir)
	if err != nil {
		t.Fatalf("submitPayloads: %v", err)
	}
	// Falls back to the body — and critically does NOT read the path or fetch
	// the URL.
	if len(got) != 1 || string(got[0].data) != string(ir.Body) {
		t.Fatalf("got %d payloads (%q), want the body as fallback", len(got), got[0].data)
	}
}

func TestSubmitPayloadsRejectsSpanOutsideBody(t *testing.T) {
	ir := model.InterceptRequest{
		Body: []byte("short"),
		Attachments: []model.AttachmentRef{{
			Kind: model.AttachInlineBase64,
			Span: model.Span{Offset: 2, Len: 500}, // runs past the end
		}},
	}
	if _, err := submitPayloads(ir); err == nil {
		t.Fatal("expected an error for a span outside the body")
	}
}

func TestSubmitPayloadsRejectsBadBase64(t *testing.T) {
	body := []byte(`{"d":"!!!not base64!!!"}`)
	ir := model.InterceptRequest{
		Body: body,
		Attachments: []model.AttachmentRef{{
			Kind: model.AttachInlineBase64,
			Span: model.Span{Offset: 6, Len: 16},
		}},
	}
	if _, err := submitPayloads(ir); err == nil {
		t.Fatal("expected an error for undecodable base64")
	}
}

func TestSubmitPayloadsAcceptsUnpaddedBase64(t *testing.T) {
	// An unpadded payload is a plausible producer bug; dropping the file from
	// inspection over it would be worse than accepting it.
	raw := []byte("abcde")
	enc := base64.RawStdEncoding.EncodeToString(raw) // no '=' padding
	body := append([]byte(`{"d":"`), enc...)
	body = append(body, `"}`...)

	ir := model.InterceptRequest{
		Body: body,
		Attachments: []model.AttachmentRef{{
			Kind: model.AttachInlineBase64,
			Span: model.Span{Offset: 6, Len: len(enc)},
		}},
	}
	got, err := submitPayloads(ir)
	if err != nil {
		t.Fatalf("submitPayloads: %v", err)
	}
	if string(got[0].data) != string(raw) {
		t.Fatalf("payload = %q, want %q", got[0].data, raw)
	}
}

// TestDecodeInlineAttachmentUnpaddedAllocatesOnce pins I12: the unpadded form is
// an expected input, so it must not cost an allocation and a decode pass for the
// padded attempt that was always going to fail. One buffer, one pass, either way.
func TestDecodeInlineAttachmentUnpaddedAllocatesOnce(t *testing.T) {
	for _, raw := range []string{"abcd", "abcde", "abcdef"} { // len%4 = 2, 3, 0
		enc := base64.RawStdEncoding.EncodeToString([]byte(raw))
		body := append(append([]byte(`{"d":"`), enc...), `"}`...)
		ref := model.AttachmentRef{
			Kind: model.AttachInlineBase64,
			Span: model.Span{Offset: 6, Len: len(enc)},
		}
		got, err := decodeInlineAttachment(body, ref)
		if err != nil {
			t.Fatalf("decodeInlineAttachment(%q): %v", enc, err)
		}
		if string(got) != raw {
			t.Fatalf("decoded %q, want %q", got, raw)
		}
		allocs := testing.AllocsPerRun(20, func() {
			if _, err := decodeInlineAttachment(body, ref); err != nil {
				t.Fatalf("decodeInlineAttachment(%q): %v", enc, err)
			}
		})
		if allocs > 1 {
			t.Fatalf("decode of %q (len%%4=%d) allocated %.0f buffers, want 1",
				enc, len(enc)%4, allocs)
		}
	}
}

// TestDecodeInlineAttachmentPaddedAllocatesOnce is the same assertion for the
// padded form, which the length check must keep on StdEncoding.
func TestDecodeInlineAttachmentPaddedAllocatesOnce(t *testing.T) {
	raw := []byte("abcde") // 5 bytes -> "YWJjZGU=" (padded, len%4 == 0)
	enc := base64.StdEncoding.EncodeToString(raw)
	body := append(append([]byte(`{"d":"`), enc...), `"}`...)
	ref := model.AttachmentRef{
		Kind: model.AttachInlineBase64,
		Span: model.Span{Offset: 6, Len: len(enc)},
	}
	got, err := decodeInlineAttachment(body, ref)
	if err != nil || string(got) != string(raw) {
		t.Fatalf("decodeInlineAttachment = (%q,%v), want (%q,nil)", got, err, raw)
	}
	allocs := testing.AllocsPerRun(20, func() {
		if _, err := decodeInlineAttachment(body, ref); err != nil {
			t.Fatalf("decodeInlineAttachment: %v", err)
		}
	})
	if allocs > 1 {
		t.Fatalf("padded decode allocated %.0f buffers, want 1", allocs)
	}
}

// TestDecodeInlineAttachmentRejectsInvalidBase64 keeps the fail path: choosing the
// encoding up front must not turn garbage into a successful decode. The last case
// is a length no base64 form can produce (remainder 1).
func TestDecodeInlineAttachmentRejectsInvalidBase64(t *testing.T) {
	for _, enc := range []string{"!!!!", "YWJ!", "YWJjZ", "=YWJj", "YWJjZGU=x"} {
		body := append(append([]byte(`{"d":"`), enc...), `"}`...)
		ref := model.AttachmentRef{
			Kind: model.AttachInlineBase64,
			Span: model.Span{Offset: 6, Len: len(enc)},
		}
		if _, err := decodeInlineAttachment(body, ref); err == nil {
			t.Fatalf("decodeInlineAttachment(%q) succeeded, want an error", enc)
		}
	}
}

func TestSubmitPayloadsSkipsEmptyAttachment(t *testing.T) {
	ir := model.InterceptRequest{
		Body: []byte(`{"d":""}`),
		Attachments: []model.AttachmentRef{{
			Kind: model.AttachInlineBase64,
			Span: model.Span{Offset: 6, Len: 0},
		}},
	}
	got, err := submitPayloads(ir)
	if err != nil {
		t.Fatalf("submitPayloads: %v", err)
	}
	if len(got) != 1 || string(got[0].data) != string(ir.Body) {
		t.Fatalf("got %d payloads, want body fallback for a zero-length span", len(got))
	}
}

func TestSubmitPayloadsMixedKindsSubmitsOnlyInline(t *testing.T) {
	pdf := []byte("%PDF-1.7 mixed")
	body, refs := inlineBody(t, [][]byte{pdf})
	refs = append(refs,
		model.AttachmentRef{Kind: model.AttachExternalURL, URL: "https://example.com/y.pdf"},
		model.AttachmentRef{Kind: model.AttachPath, Path: "/tmp/z.pdf"},
	)

	got, err := submitPayloads(model.InterceptRequest{Body: body, Attachments: refs})
	if err != nil {
		t.Fatalf("submitPayloads: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d payloads, want only the one inline attachment", len(got))
	}
	if string(got[0].data) != string(pdf) {
		t.Fatalf("payload = %q, want %q", got[0].data, pdf)
	}
}
