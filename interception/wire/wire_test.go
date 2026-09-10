package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/promptfence/s0/model"
)

const testMax = 1 << 20

func sampleRequest() model.InterceptRequest {
	body := []byte(`{"messages":[{"role":"user","content":"hello sk-XXXX"}],"model":"gpt-4"}`)
	return model.InterceptRequest{
		ID:       "req-123",
		Source:   model.SourceLocalGateway,
		Target:   model.TargetOpenAI,
		Endpoint: model.EndpointChat,
		Host:     "api.openai.com",
		Path:     "/v1/chat/completions",
		Model:    "gpt-4",
		Body:     body,
		PromptSpans: []model.Span{
			{Offset: 30, Len: 13},
			{Offset: 0, Len: 5},
		},
		Attachments: []model.AttachmentRef{
			{Name: "doc.pdf", MIME: "application/pdf", Kind: model.AttachInlineBase64, Span: model.Span{Offset: 3, Len: 4}},
			{Kind: model.AttachExternalURL, URL: "https://example.com/x.png"},
			{Kind: model.AttachPath, Path: "/etc/hosts"},
		},
	}
}

func sampleVerdict() model.Verdict {
	return model.Verdict{
		Action: model.ActionRedact,
		Reason: "credential-like token detected",
		Redactions: []model.Redaction{
			{Span: model.Span{Offset: 30, Len: 13}, Replacement: []byte("[REDACTED]")},
			{Span: model.Span{Offset: 0, Len: 5}}, // empty replacement -> default marker downstream
		},
		Findings: []model.FindingMeta{
			{Category: "secret", Rule: "api-key"},
		},
	}
}

func TestRequestRoundTrip(t *testing.T) {
	in := sampleRequest()
	got, err := DecodeRequest(EncodeRequest(in))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ID != in.ID || got.Source != in.Source || got.Target != in.Target ||
		got.Endpoint != in.Endpoint || got.Host != in.Host || got.Path != in.Path || got.Model != in.Model {
		t.Errorf("scalar mismatch: %+v", got)
	}
	if !bytes.Equal(got.Body, in.Body) {
		t.Errorf("body mismatch: %q", got.Body)
	}
	if len(got.PromptSpans) != len(in.PromptSpans) {
		t.Fatalf("spans = %d, want %d", len(got.PromptSpans), len(in.PromptSpans))
	}
	for i, s := range in.PromptSpans {
		if got.PromptSpans[i] != s {
			t.Errorf("span[%d] = %+v, want %+v", i, got.PromptSpans[i], s)
		}
	}
	if len(got.Attachments) != len(in.Attachments) {
		t.Fatalf("attachments = %d, want %d", len(got.Attachments), len(in.Attachments))
	}
	for i, a := range in.Attachments {
		if got.Attachments[i] != a {
			t.Errorf("attachment[%d] = %+v, want %+v", i, got.Attachments[i], a)
		}
	}
}

func TestVerdictRoundTrip(t *testing.T) {
	in := sampleVerdict()
	got, err := DecodeVerdict(EncodeVerdict(in))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Action != in.Action || got.Reason != in.Reason {
		t.Errorf("scalar mismatch: %+v", got)
	}
	if len(got.Redactions) != 2 {
		t.Fatalf("redactions = %d", len(got.Redactions))
	}
	if got.Redactions[0].Span != in.Redactions[0].Span || !bytes.Equal(got.Redactions[0].Replacement, []byte("[REDACTED]")) {
		t.Errorf("redaction[0] = %+v", got.Redactions[0])
	}
	if len(got.Redactions[1].Replacement) != 0 {
		t.Errorf("redaction[1] replacement should be empty, got %q", got.Redactions[1].Replacement)
	}
	if len(got.Findings) != 1 || got.Findings[0].Rule != "api-key" {
		t.Errorf("findings = %+v", got.Findings)
	}
}

func TestEmptyBodyAndSlices(t *testing.T) {
	in := model.InterceptRequest{ID: "x", Body: nil}
	got, err := DecodeRequest(EncodeRequest(in))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.Body) != 0 || len(got.PromptSpans) != 0 || len(got.Attachments) != 0 {
		t.Errorf("expected empty, got %+v", got)
	}
}

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("payload-bytes")
	if err := WriteFrame(&buf, MsgRequest, payload, testMax); err != nil {
		t.Fatal(err)
	}
	typ, got, err := ReadFrame(&buf, testMax)
	if err != nil {
		t.Fatal(err)
	}
	if typ != MsgRequest || !bytes.Equal(got, payload) {
		t.Errorf("typ=%d payload=%q", typ, got)
	}
}

func TestFrameZeroPayload(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, MsgHelloAck, nil, testMax); err != nil {
		t.Fatal(err)
	}
	typ, got, err := ReadFrame(&buf, testMax)
	if err != nil || typ != MsgHelloAck || got != nil {
		t.Errorf("typ=%d got=%v err=%v", typ, got, err)
	}
}

func TestWriteFrameTooLarge(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, MsgRequest, make([]byte, 100), 10); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("err = %v, want ErrFrameTooLarge", err)
	}
}

func TestReadFrameRejectsOversizeLength(t *testing.T) {
	// Header declares a 1 GiB payload; reader must reject before allocating.
	var hdr [headerSize]byte
	hdr[0], hdr[1], hdr[2], hdr[3] = 'P', 'F', version, MsgRequest
	binary.BigEndian.PutUint32(hdr[4:], 1<<30)
	_, _, err := ReadFrame(bytes.NewReader(hdr[:]), testMax)
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("err = %v, want ErrFrameTooLarge", err)
	}
}

func TestReadFrameBadMagic(t *testing.T) {
	_, _, err := ReadFrame(bytes.NewReader([]byte{'X', 'Y', 1, 3, 0, 0, 0, 0}), testMax)
	if !errors.Is(err, ErrBadMagic) {
		t.Fatalf("err = %v, want ErrBadMagic", err)
	}
}

func TestReadFrameBadVersion(t *testing.T) {
	_, _, err := ReadFrame(bytes.NewReader([]byte{'P', 'F', 9, 3, 0, 0, 0, 0}), testMax)
	if !errors.Is(err, ErrBadVersion) {
		t.Fatalf("err = %v, want ErrBadVersion", err)
	}
}

func TestReadFrameTruncatedHeader(t *testing.T) {
	if _, _, err := ReadFrame(bytes.NewReader([]byte{'P', 'F'}), testMax); err == nil {
		t.Fatal("expected error on short header")
	}
}

func TestReadFrameTruncatedPayload(t *testing.T) {
	var hdr [headerSize]byte
	hdr[0], hdr[1], hdr[2], hdr[3] = 'P', 'F', version, MsgRequest
	binary.BigEndian.PutUint32(hdr[4:], 100) // claims 100 bytes, provides 3
	r := io.MultiReader(bytes.NewReader(hdr[:]), bytes.NewReader([]byte("abc")))
	if _, _, err := ReadFrame(r, testMax); !errors.Is(err, ErrTruncated) {
		t.Fatalf("err = %v, want ErrTruncated", err)
	}
}

func TestHelloRoundTrip(t *testing.T) {
	ver, tok, err := DecodeHello(EncodeHello("s3cr3t"))
	if err != nil || ver != version || tok != "s3cr3t" {
		t.Fatalf("ver=%d tok=%q err=%v", ver, tok, err)
	}
}

func TestHelloAckRoundTrip(t *testing.T) {
	s, err := DecodeHelloAck(EncodeHelloAck(AckUnauthorized))
	if err != nil || s != AckUnauthorized {
		t.Fatalf("s=%d err=%v", s, err)
	}
	if _, err := DecodeHelloAck([]byte{1, 2}); !errors.Is(err, ErrDecode) {
		t.Fatalf("expected ErrDecode for bad ack, got %v", err)
	}
}

func TestErrorRoundTrip(t *testing.T) {
	msg, err := DecodeError(EncodeError("nope"))
	if err != nil || msg != "nope" {
		t.Fatalf("msg=%q err=%v", msg, err)
	}
}

// --- malformed decode paths (security) ---

func TestDecodeRequestMalformed(t *testing.T) {
	cases := map[string][]byte{
		"empty":            {},
		"truncated string": {0x05, 'a', 'b'},               // len=5, only 2 bytes
		"length overflow":  {0xff, 0xff, 0xff, 0xff, 0x0f}, // huge uvarint length
		"bad body length":  encodePartialThenBadLen(t),     // valid header fields then oversized body len
	}
	for name, payload := range cases {
		if _, err := DecodeRequest(payload); err == nil {
			t.Errorf("%s: expected decode error, got nil", name)
		}
	}
}

func TestDecodeVerdictMalformed(t *testing.T) {
	if _, err := DecodeVerdict([]byte{0x05, 'a'}); err == nil {
		t.Fatal("expected decode error for truncated verdict")
	}
	// action ok, reason ok, then a redaction count larger than remaining.
	e := enc{}
	e.str("block")
	e.str("why")
	e.uvarint(1000) // claims 1000 redactions with no bytes left
	if _, err := DecodeVerdict(e.b); !errors.Is(err, ErrDecode) {
		t.Fatalf("err = %v, want ErrDecode", err)
	}
}

// encodePartialThenBadLen builds a request payload with valid scalar fields but a
// body length field that exceeds the remaining bytes.
func encodePartialThenBadLen(t *testing.T) []byte {
	t.Helper()
	e := enc{}
	for i := 0; i < 7; i++ { // ID, Source, Target, Endpoint, Host, Path, Model
		e.str("")
	}
	e.uvarint(999999) // body length way past remaining
	return e.b
}

// TestDecodeTruncatedAtEveryOffset feeds every truncation of a full encoding to
// the decoders. None may panic, and every strict prefix must be rejected (the
// full-length case is exercised by the round-trip tests). This walks nearly all
// per-field error branches.
func TestDecodeTruncatedAtEveryOffset(t *testing.T) {
	req := EncodeRequest(sampleRequest())
	for i := 0; i < len(req); i++ {
		if _, err := DecodeRequest(req[:i]); err == nil {
			t.Errorf("DecodeRequest prefix len=%d should error", i)
		}
	}
	v := EncodeVerdict(sampleVerdict())
	for i := 0; i < len(v); i++ {
		if _, err := DecodeVerdict(v[:i]); err == nil {
			t.Errorf("DecodeVerdict prefix len=%d should error", i)
		}
	}
}

// TestDecodeManySpans exercises the capHint path (element count > maxPrealloc):
// a request with more spans than the pre-allocation cap must still decode fully.
func TestDecodeManySpans(t *testing.T) {
	ir := model.InterceptRequest{Body: make([]byte, 8000)}
	for i := 0; i < 2000; i++ {
		ir.PromptSpans = append(ir.PromptSpans, model.Span{Offset: 0, Len: 1})
	}
	got, err := DecodeRequest(EncodeRequest(ir))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.PromptSpans) != 2000 {
		t.Errorf("spans = %d, want 2000", len(got.PromptSpans))
	}
}

func TestDecodeHelloMalformed(t *testing.T) {
	if _, _, err := DecodeHello([]byte{}); err == nil {
		t.Error("empty hello should error (no version)")
	}
	if _, _, err := DecodeHello([]byte{0x01}); err == nil {
		t.Error("hello without token should error")
	}
}

// --- fuzz: the decoder must never panic on arbitrary input ---

func FuzzDecodeRequest(f *testing.F) {
	f.Add(EncodeRequest(sampleRequest()))
	f.Add([]byte{})
	f.Add([]byte{0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeRequest(data) // must not panic
	})
}

func FuzzDecodeVerdict(f *testing.F) {
	f.Add(EncodeVerdict(sampleVerdict()))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeVerdict(data) // must not panic
	})
}

func FuzzReadFrame(f *testing.F) {
	var buf bytes.Buffer
	_ = WriteFrame(&buf, MsgRequest, []byte("seed"), testMax)
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ReadFrame(bytes.NewReader(data), testMax) // must not panic
	})
}
