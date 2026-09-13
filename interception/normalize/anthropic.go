package normalize

import (
	"github.com/buger/jsonparser"
	"github.com/promptfence/s0/model"
)

// parseAnthropic walks an Anthropic Messages body. Shape:
//
//	{"model":"...","system": "text" | [ {"type":"text","text":"..."} ],
//	 "messages":[ {"role":"user","content": "text" | [ blocks... ]} ]}
//
// A block is {"type":"text","text":"..."} or
// {"type":"image"|"document","source":{"type":"base64","media_type","data"} | {"type":"url","url"}}.
func parseAnthropic(c *spanCollector) error {
	body := c.ir.Body
	// "system" is optional; when present it is a string or an array of text blocks.
	if sys, dt, _, err := jsonparser.Get(body, "system"); err == nil {
		switch dt {
		case jsonparser.String:
			c.addText(sys)
		case jsonparser.Array:
			_, _ = jsonparser.ArrayEach(sys, func(block []byte, bdt jsonparser.ValueType, _ int, _ error) {
				if bdt == jsonparser.Object {
					anthropicTextBlock(c, block)
				}
			})
		}
	}
	// "messages" is required.
	if _, dt, _, err := jsonparser.Get(body, "messages"); err != nil || dt != jsonparser.Array {
		return errBadBody("anthropic", "missing messages array")
	}
	// scanErr captures any per-element parse error surfaced by ArrayEach so a
	// malformed element cannot silently truncate the scan (fail-closed).
	var scanErr error
	_, aeErr := jsonparser.ArrayEach(body, func(msg []byte, dt jsonparser.ValueType, _ int, cbErr error) {
		if cbErr != nil {
			scanErr = cbErr
			return
		}
		if dt != jsonparser.Object {
			return
		}
		content, cdt, _, err := jsonparser.Get(msg, "content")
		if err != nil {
			return
		}
		switch cdt {
		case jsonparser.String:
			c.addText(content)
		case jsonparser.Array:
			_, innerErr := jsonparser.ArrayEach(content, func(block []byte, bdt jsonparser.ValueType, _ int, bErr error) {
				if bErr != nil {
					scanErr = bErr
					return
				}
				if bdt == jsonparser.Object {
					anthropicBlock(c, block)
				}
			})
			if innerErr != nil {
				scanErr = innerErr
			}
		}
	}, "messages")
	if aeErr != nil {
		return errBadBody("anthropic", "malformed messages array")
	}
	if scanErr != nil {
		return errBadBody("anthropic", "malformed message element")
	}
	return nil
}

// anthropicTextBlock records a {"type":"text","text":...} block's text.
func anthropicTextBlock(c *spanCollector, block []byte) {
	if typ, _ := jsonparser.GetString(block, "type"); typ != "text" {
		return
	}
	if val, dt, _, err := jsonparser.Get(block, "text"); err == nil && dt == jsonparser.String {
		c.addText(val)
	}
}

// anthropicBlock handles a message content block (text OR image/document attachment).
func anthropicBlock(c *spanCollector, block []byte) {
	typ, _ := jsonparser.GetString(block, "type")
	switch typ {
	case "text":
		anthropicTextBlock(c, block)
	case "image", "document":
		c.addAttachment(anthropicAttachment(c, block))
	default:
		// Unrecognized/absent type: record as AttachUnknown if attachment-shaped.
		// Attachment-shaped = has "source" key (payload indicator).
		if _, _, _, err := jsonparser.Get(block, "source"); err == nil {
			// Attachment-shaped but unrecognized -> never dropped.
			c.addAttachment(model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(block)})
		}
		// Otherwise, not attachment-shaped (e.g., plain unknown text block) -> skip.
	}
}

// anthropicAttachment classifies an image/document block's source.
func anthropicAttachment(c *spanCollector, block []byte) model.AttachmentRef {
	srcType, _ := jsonparser.GetString(block, "source", "type")
	switch srcType {
	case "base64":
		mime, _ := jsonparser.GetString(block, "source", "media_type")
		data, dt, _, err := jsonparser.Get(block, "source", "data")
		if err != nil || dt != jsonparser.String {
			return model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(block)}
		}
		// Empty payloads are filtered by addAttachment (FIX 4).
		return model.AttachmentRef{Kind: model.AttachInlineBase64, MIME: mime, Span: c.spanOf(data)}
	case "url":
		urlVal, dt, _, err := jsonparser.Get(block, "source", "url")
		if err != nil || dt != jsonparser.String {
			return model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(block)}
		}
		return classifyURL(c, urlVal) // reuse OpenAI's file/http/data logic (Task 4)
	default:
		// attachment-shaped but unrecognized source -> never dropped.
		return model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(block)}
	}
}
