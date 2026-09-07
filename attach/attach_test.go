package attach

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/promptfence/s0/model"
)

func readAll(t *testing.T, rc io.ReadCloser) []byte {
	t.Helper()
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read error: %v", err)
	}
	return b
}

func TestOpen_InlineBase64(t *testing.T) {
	body := []byte(`{"d":"aGVsbG8="}`) // base64 of "hello" starts at index 6, len 8
	ref := model.AttachmentRef{Kind: model.AttachInlineBase64, Span: model.Span{Offset: 6, Len: 8}}
	rc, err := Open(ref, body)
	if err != nil {
		t.Fatalf("Open error: %v", err)
	}
	if got := readAll(t, rc); string(got) != "hello" {
		t.Fatalf("decoded = %q, want hello", got)
	}
}

func TestOpen_InlineBase64_Bad(t *testing.T) {
	body := []byte("!!!!") // not valid base64
	ref := model.AttachmentRef{Kind: model.AttachInlineBase64, Span: model.Span{Offset: 0, Len: 4}}
	rc, err := Open(ref, body)
	if err != nil {
		t.Fatalf("Open should defer decode; got %v", err)
	}
	if _, err := io.ReadAll(rc); err == nil {
		t.Fatalf("expected decode error on read")
	}
	rc.Close()
}

func TestOpen_Path(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(p, []byte("file bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, err := Open(model.AttachmentRef{Kind: model.AttachPath, Path: p}, nil)
	if err != nil {
		t.Fatalf("Open error: %v", err)
	}
	if got := readAll(t, rc); string(got) != "file bytes" {
		t.Fatalf("got %q", got)
	}
}

func TestOpen_Path_Missing(t *testing.T) {
	_, err := Open(model.AttachmentRef{Kind: model.AttachPath, Path: "/no/such/file"}, nil)
	if err == nil {
		t.Fatalf("expected error opening missing file")
	}
}

func TestOpen_ExternalURL_Unresolved(t *testing.T) {
	_, err := Open(model.AttachmentRef{Kind: model.AttachExternalURL, URL: "https://ex.com/a"}, nil)
	if !errors.Is(err, ErrUnresolved) {
		t.Fatalf("want ErrUnresolved, got %v", err)
	}
}

func TestOpen_UnknownInBody(t *testing.T) {
	body := []byte("0123456789")
	ref := model.AttachmentRef{Kind: model.AttachUnknown, Span: model.Span{Offset: 2, Len: 3}}
	rc, err := Open(ref, body)
	if err != nil {
		t.Fatalf("Open error: %v", err)
	}
	if got := readAll(t, rc); string(got) != "234" {
		t.Fatalf("got %q", got)
	}
}

func TestOpen_UnknownInBody_BadSpan(t *testing.T) {
	_, err := Open(model.AttachmentRef{Kind: model.AttachUnknown, Span: model.Span{Offset: 10, Len: 100}}, []byte("short"))
	if err == nil {
		t.Fatalf("expected out-of-bounds span error for AttachUnknown")
	}
}

func TestOpen_BadSpan(t *testing.T) {
	_, err := Open(model.AttachmentRef{Kind: model.AttachInlineBase64, Span: model.Span{Offset: 5, Len: 100}}, []byte("abc"))
	if err == nil {
		t.Fatalf("expected out-of-bounds span error")
	}
}

func TestOpen_UnsupportedKind(t *testing.T) {
	// Test with an invalid AttachmentKind value.
	_, err := Open(model.AttachmentRef{Kind: "unsupported_kind"}, nil)
	if err == nil {
		t.Fatalf("expected error for unsupported attachment kind")
	}
}
