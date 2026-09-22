package normalize

import (
	"bytes"

	"github.com/buger/jsonparser"
	"github.com/promptfence/s0/model"
)

// parseOpenAI walks an OpenAI chat/completions body. Shape:
//
//	{"model":"...","messages":[
//	   {"role":"user","content":"text"} | {"role":"user","content":[ parts... ]}
//	]}
//
// A "part" is {"type":"text","text":"..."} or {"type":"image_url","image_url":{"url":"..."}}.
func parseOpenAI(c *spanCollector) error {
	body := c.ir.Body
	// If "messages" is missing or the body is not valid JSON, that's a parse failure.
	if _, dt, _, err := jsonparser.Get(body, "messages"); err != nil || dt != jsonparser.Array {
		return errBadBody("openai", "missing messages array")
	}
	// scanErr captures any per-element parse error surfaced by ArrayEach so a
	// malformed element cannot silently truncate the scan (fail-closed).
	var scanErr error
	_, aeErr := jsonparser.ArrayEach(body, func(msg []byte, dt jsonparser.ValueType, _ int, cbErr error) {
		if cbErr != nil {
			scanErr = cbErr
			return
		}
		// A ceiling was hit: stop doing per-element work. Normalize fails the
		// request closed, so there is nothing to gain from scanning the remainder.
		if c.overflowed() {
			return
		}
		if dt != jsonparser.Object {
			return
		}
		content, cdt, _, err := jsonparser.Get(msg, "content")
		if err != nil {
			return // message without content; skip
		}
		switch cdt {
		case jsonparser.String:
			c.addText(content) // raw inner bytes, aliased to body
		case jsonparser.Array:
			_, innerErr := jsonparser.ArrayEach(content, func(part []byte, pdt jsonparser.ValueType, _ int, pErr error) {
				if pErr != nil {
					scanErr = pErr
					return
				}
				if pdt != jsonparser.Object || c.overflowed() {
					return
				}
				openAIPart(c, part)
			})
			if innerErr != nil {
				scanErr = innerErr
			}
		}
	}, "messages")
	if aeErr != nil {
		return errBadBody("openai", "malformed messages array")
	}
	if scanErr != nil {
		return errBadBody("openai", "malformed message element")
	}
	return nil
}

// openAIPart handles one content part.
func openAIPart(c *spanCollector, part []byte) {
	typ, _ := jsonparser.GetString(part, "type")
	switch typ {
	case "text":
		if val, dt, _, err := jsonparser.Get(part, "text"); err == nil && dt == jsonparser.String {
			c.addText(val)
		}
	case "image_url":
		// Get the raw url value (aliased to body) so we can span the base64 payload.
		urlVal, dt, _, err := jsonparser.Get(part, "image_url", "url")
		if err != nil || dt != jsonparser.String {
			return
		}
		c.addAttachment(classifyURL(c, urlVal))
	case "file":
		// OpenAI file parts: file.file_data is a data URI, optional file.filename.
		fileData, dt, _, err := jsonparser.Get(part, "file", "file_data")
		if err != nil || dt != jsonparser.String {
			// Missing file_data -> attachment-shaped but unrecognized.
			c.addAttachment(model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(part)})
			return
		}
		ref := classifyURL(c, fileData)
		// Set Name from filename if present.
		if filename, err := jsonparser.GetString(part, "file", "filename"); err == nil {
			ref.Name = filename
		}
		c.addAttachment(ref)
	default:
		// Unrecognized/absent type: record as AttachUnknown if attachment-shaped.
		// Attachment-shaped = has "image_url" or "file" keys (payload indicators).
		hasImageURL := false
		hasFile := false
		if _, _, _, err := jsonparser.Get(part, "image_url"); err == nil {
			hasImageURL = true
		}
		if _, _, _, err := jsonparser.Get(part, "file"); err == nil {
			hasFile = true
		}
		if hasImageURL || hasFile {
			// Attachment-shaped but unrecognized -> never dropped.
			c.addAttachment(model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(part)})
		}
		// Otherwise, not attachment-shaped (e.g., plain unknown text part) -> skip.
	}
}

// classifyURL turns a url value into an AttachmentRef. urlVal is aliased to Body.
func classifyURL(c *spanCollector, urlVal []byte) model.AttachmentRef {
	const dataPrefix = "data:"
	const b64Sep = ";base64,"
	switch {
	case bytes.HasPrefix(urlVal, []byte(dataPrefix)):
		// data:<mime>;base64,<payload>
		sep := bytes.Index(urlVal, []byte(b64Sep))
		if sep < 0 {
			// data: URI but not base64 -> attachment-shaped but unrecognized.
			return model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(urlVal)}
		}
		mime := string(urlVal[len(dataPrefix):sep])
		payload := urlVal[sep+len(b64Sep):]
		return model.AttachmentRef{Kind: model.AttachInlineBase64, MIME: mime, Span: c.spanOf(payload)}
	case bytes.HasPrefix(urlVal, []byte("file://")):
		return model.AttachmentRef{Kind: model.AttachPath, Path: string(urlVal[len("file://"):])}
	case bytes.HasPrefix(urlVal, []byte("http://")), bytes.HasPrefix(urlVal, []byte("https://")):
		return model.AttachmentRef{Kind: model.AttachExternalURL, URL: string(urlVal)}
	default:
		return model.AttachmentRef{Kind: model.AttachUnknown, Span: c.spanOf(urlVal)}
	}
}
