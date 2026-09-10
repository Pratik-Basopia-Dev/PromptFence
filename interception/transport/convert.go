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
	for _, s := range ir.PromptSpans {
		p.PromptSpans = append(p.PromptSpans, spanToProto(s))
	}
	for _, a := range ir.Attachments {
		p.Attachments = append(p.Attachments, &pb.AttachmentRef{
			Name: a.Name, Mime: a.MIME, Kind: string(a.Kind),
			Span: spanToProto(a.Span), Path: a.Path, Url: a.URL,
		})
	}
	return p
}

func reqFromProto(p *pb.InterceptRequest) model.InterceptRequest {
	ir := model.InterceptRequest{
		ID: p.Id, Source: model.Source(p.Source), Target: model.Target(p.Target),
		Endpoint: model.EndpointClass(p.Endpoint), Host: p.Host, Path: p.Path,
		Model: p.Model, Body: p.Body,
	}
	for _, s := range p.PromptSpans {
		ir.PromptSpans = append(ir.PromptSpans, spanFromProto(s))
	}
	for _, a := range p.Attachments {
		ir.Attachments = append(ir.Attachments, model.AttachmentRef{
			Name: a.Name, MIME: a.Mime, Kind: model.AttachmentKind(a.Kind),
			Span: spanFromProto(a.Span), Path: a.Path, URL: a.Url,
		})
	}
	return ir
}

func verdictToProto(v model.Verdict) *pb.Verdict {
	p := &pb.Verdict{Action: string(v.Action), Reason: v.Reason}
	for _, r := range v.Redactions {
		p.Redactions = append(p.Redactions, &pb.Redaction{Span: spanToProto(r.Span), Replacement: r.Replacement})
	}
	for _, f := range v.Findings {
		p.Findings = append(p.Findings, &pb.FindingMeta{Category: f.Category, Rule: f.Rule})
	}
	return p
}

func verdictFromProto(p *pb.Verdict) model.Verdict {
	v := model.Verdict{Action: model.Action(p.Action), Reason: p.Reason}
	for _, r := range p.Redactions {
		v.Redactions = append(v.Redactions, model.Redaction{Span: spanFromProto(r.Span), Replacement: r.Replacement})
	}
	for _, f := range p.Findings {
		v.Findings = append(v.Findings, model.FindingMeta{Category: f.Category, Rule: f.Rule})
	}
	return v
}
