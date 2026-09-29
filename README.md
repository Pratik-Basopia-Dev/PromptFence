# PromptFence

**Local-first data-loss prevention (DLP) for AI and data-aware applications.**
PromptFence sits between applications and external AI/model services, inspecting
data before it leaves the device and enforcing configurable DLP policies to
prevent sensitive information — including **secrets, source code / IP, PII, PCI,
PHI, and other protected data** — from being transmitted.

Two commitments drive every design decision:

1. **Local-first** — sensitive content is inspected and enforced *on the device*.
   Raw prompt/document bytes never transit a SaaS backend.
2. **Never silent** — every enforcement action (ALLOW / WARN / REDACT / BLOCK) is
   visible to the user, with a reason. Fail-closed for secrets.

## Repository layout

```
docs/            whole-project architecture & design (the source of truth)
interception/    S0 — Interception & Enforcement (Go), the implemented data-plane edge
```

- **[docs/architecture.md](docs/architecture.md)** — the single source of truth for the
  whole system: service map (S0–S4), the two-stage detection design, worked examples,
  transport, rule-pack lifecycle, technology choices, and open items.
- **[interception/](interception/)** — the S0 service, the only component implemented so
  far. See **[interception/docs/core-architecture.md](interception/docs/core-architecture.md)**
  to build, run, and understand it.
- **[docs/resource-lifecycle.md](docs/resource-lifecycle.md)** — what bounds memory across
  the pipeline, and the two reclamation protocols (payload bytes, extracted files).

## Service map (at a glance)

| # | Service | Language | Responsibility | Status |
|---|---------|----------|----------------|--------|
| **S0** | Interception & Enforcement | Go | capture AI-bound traffic; apply ALLOW/WARN/REDACT/BLOCK | **implemented** |
| **S1** | Main Core | Go | policy engine, findings → decision | **stub running in separate process** |
| **S2** | Text Extraction + OCR | C++ | extract text from files/documents | designed |
| **S3** | Deterministic Engine | C++ | Vectorscan + Kingfisher + validators (structured PII/PCI/secrets) | designed |
| **S4** | NER Engine | C++ | ONNX Runtime + GLiNER2-PII (fuzzy PII/PHI) | designed |

**S0** and a throwaway **S1** stub exist in code today; S0↔S1 communicate over
shared-memory transport (`pf_data` ring for zero-copy payloads, UDS for control). The stub engine runs in a
separate process (`interception/example/dummy-content-inspection`) so the whole S0↔S1 data path can be exercised
end-to-end. S2–S4 are described in [docs/architecture.md](docs/architecture.md).

## Quick start (S0)

```sh
cd interception
go test ./...                        # run the full suite
go run ./example/dummy-content-inspection -config promptfence.yaml   # start the stub S1 engine host
go run ./cmd/pfcapture -config promptfence.yaml  # start the enabled capture surfaces
```

See the S0 documentation set for the architecture and per-surface details:

- **[core-architecture.md](interception/docs/core-architecture.md)** — the shared verdict pipeline, data model, transport, and unified host.
- **[browser-interception.md](interception/docs/browser-interception.md)** — Web AI via the browser extension.
- **[mcp-interception.md](interception/docs/mcp-interception.md)** — MCP clients via the `mcp.json` stdio redirect.
- **[local-models-interception.md](interception/docs/local-models-interception.md)** — local model servers / config-URL apps via the reverse-proxy gateway.
- **[native-chat-apps-interception.md](interception/docs/native-chat-apps-interception.md)** — native chat apps via the scoped HTTPS MITM + local CA.
