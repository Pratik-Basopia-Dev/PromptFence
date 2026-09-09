package enforce

import (
	"bytes"
	"math"
	"testing"

	"github.com/promptfence/s0/model"
)

// A hostile/broken S1 could send a redaction span whose Offset+Len overflows
// int64 so that End() wraps negative and slips past a naive bounds check,
// panicking the write loop. RewriteBody must reject it before writing anything.
func TestRewriteBodyRejectsOverflowSpan(t *testing.T) {
	body := []byte("hello world")
	cases := []model.Span{
		{Offset: math.MaxInt64, Len: math.MaxInt64},
		{Offset: math.MaxInt64, Len: 1},
		{Offset: 1, Len: math.MaxInt64},
	}
	for _, sp := range cases {
		var buf bytes.Buffer
		err := RewriteBody(&buf, body, []model.Redaction{{Span: sp}})
		if err == nil {
			t.Errorf("span %+v: expected out-of-bounds error", sp)
		}
		if buf.Len() != 0 {
			t.Errorf("span %+v: nothing should be written on failure, got %q", sp, buf.Bytes())
		}
	}
}
