package transport

import (
	"github.com/promptfence/s0/model"
	pb "github.com/promptfence/s0/proto"
)

func spanToProto(s model.Span) *pb.Span { return &pb.Span{Offset: int64(s.Offset), Len: int64(s.Len)} }

func spanFromProto(s *pb.Span) model.Span {
	if s == nil {
		return model.Span{}
	}
	return model.Span{Offset: int(s.Offset), Len: int(s.Len)}
}

func reqToProto(ir model.InterceptRequest) *pb.InterceptRequest {
	p := &pb.InterceptRequest{
		Id: ir.ID, Source: string(ir.Source), Target: string(ir.Target),
		Endpoint: string(ir.Endpoint), Host: ir.Host, Path: ir.Path,
		Model: ir.Model, Body: ir.Body,
	}
	// Every request crosses this function, and a prompt can carry thousands of
	// spans. Size the slices once (append would re-grow and copy log2(n) times)
	// and carve the pb.Span values out of one backing array instead of doing an
	// allocation per span.
	if n := len(ir.PromptSpans); n > 0 {
		spans := make([]pb.Span, n)
		p.PromptSpans = make([]*pb.Span, n)
		for i, s := range ir.PromptSpans {
			spans[i] = pb.Span{Offset: int64(s.Offset), Len: int64(s.Len)}
			p.PromptSpans[i] = &spans[i]
		}
	}
	if n := len(ir.Attachments); n > 0 {
		refs := make([]pb.AttachmentRef, n)
		p.Attachments = make([]*pb.AttachmentRef, n)
		for i, a := range ir.Attachments {
			refs[i] = pb.AttachmentRef{
				Name: a.Name, Mime: a.MIME, Kind: string(a.Kind),
				Span: spanToProto(a.Span), Path: a.Path, Url: a.URL,
			}
			p.Attachments[i] = &refs[i]
		}
	}
	return p
}

func reqFromProto(p *pb.InterceptRequest) model.InterceptRequest {
	ir := model.InterceptRequest{
		ID: p.Id, Source: model.Source(p.Source), Target: model.Target(p.Target),
		Endpoint: model.EndpointClass(p.Endpoint), Host: p.Host, Path: p.Path,
		Model: p.Model, Body: p.Body,
	}
	if n := len(p.PromptSpans); n > 0 {
		ir.PromptSpans = make([]model.Span, n)
		for i, s := range p.PromptSpans {
			ir.PromptSpans[i] = spanFromProto(s)
		}
	}
	if n := len(p.Attachments); n > 0 {
		ir.Attachments = make([]model.AttachmentRef, n)
		for i, a := range p.Attachments {
			ir.Attachments[i] = model.AttachmentRef{
				Name: a.Name, MIME: a.Mime, Kind: model.AttachmentKind(a.Kind),
				Span: spanFromProto(a.Span), Path: a.Path, URL: a.Url,
			}
		}
	}
	return ir
}

func verdictToProto(v model.Verdict) *pb.Verdict {
	p := &pb.Verdict{Action: string(v.Action), Reason: v.Reason}
	if n := len(v.Redactions); n > 0 {
		p.Redactions = make([]*pb.Redaction, n)
		for i, r := range v.Redactions {
			p.Redactions[i] = &pb.Redaction{Span: spanToProto(r.Span), Replacement: r.Replacement}
		}
	}
	if n := len(v.Findings); n > 0 {
		p.Findings = make([]*pb.FindingMeta, n)
		for i, f := range v.Findings {
			p.Findings[i] = &pb.FindingMeta{Category: f.Category, Rule: f.Rule}
		}
	}
	return p
}

func verdictFromProto(p *pb.Verdict) model.Verdict {
	v := model.Verdict{Action: model.Action(p.Action), Reason: p.Reason}
	if n := len(p.Redactions); n > 0 {
		v.Redactions = make([]model.Redaction, n)
		for i, r := range p.Redactions {
			v.Redactions[i] = model.Redaction{Span: spanFromProto(r.Span), Replacement: r.Replacement}
		}
	}
	if n := len(p.Findings); n > 0 {
		v.Findings = make([]model.FindingMeta, n)
		for i, f := range p.Findings {
			v.Findings[i] = model.FindingMeta{Category: f.Category, Rule: f.Rule}
		}
	}
	return v
}
