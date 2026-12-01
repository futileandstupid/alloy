# `alloy`

Domain-isolated polyglot (**Python 3.14 + Pydantic v2** and **Go 1.23+**) framework for hostile upstream stream purification, canonical `CoreEvent` envelope projection, `DatasetContractBundle` compilation, Union-Find transitive `CorrelationKey` lifecycle fusion, and drift-profiled quarantine replay.

## Highlights

- **Zero-Loss 4-Tier Airlock:**
  - **Tier 0 (`RawWireFrame`):** Captures raw UTF-8 wire bytes, `wire_sha256`, and perimeter `ingested_at` timestamp prior to parsing.
  - **Tier 1 (Declarative Normalization & Sentinel Isolation):** Table-driven lexical enum folding (`"Debit Payment"` $\to$ `"DEBIT"`), multi-layout UTC timestamp parsing, integer minor-unit currency canonicalization, int/str boolean coercion, undeclared extra-key archiving, and QA sentinel isolation (`"TEST"` $\to$ `QaSentinelQuarantine`).
  - **Tier 2 (`CoreRecord` $\leftrightarrow$ `CoreEvent`):** Strict `STRICT_FROZEN_CONFIG` subclasses of `CoreRecord` with `SchemaVer` (`MODEL-REVISION-ADDITION`), RFC 8785 (JCS) + Unicode NFC `payload` canonicalization, SHA-256 `content_hash`, deterministic UUIDv5 `core_uuid`, `to_core_event()`, and `from_core_event()`.
  - **Tier 3 (Union-Find Transitive Lifecycle Fusion):** Deterministic Disjoint-Set stitching across multi-hop correlation keys (`(loan_id, sched_id)` $\to$ `(sched_id, ach_trace_id)` $\to$ `(ach_trace_id)`) plus Z3-proved exact integer minor-unit conservation (`RECONCILED`, `CONSERVATION_MISMATCH`, `INCOMPLETE_LIFECYCLE`).
- **DI + Dynamic Subclass Discovery (`SchemaCatalog`):** Zero business-domain coupling in `alloy`. External packages register `CoreRecord` subclasses via explicit DI, `alloy.streams` entry points, or bounded package discovery, and export `DatasetContractBundle` JSON manifests consumed natively by Go (`github.com/futileandstupid/alloy/pkg/alloy`).
- **Drift Profiling & Lossless Quarantine Replay:** Bounded top-$K$ drift reservoirs emit `SchemaEvolutionProposal` candidates (`PROPOSE_TIER1_ALIAS`, `PROPOSE_NEW_ENUM_MEMBER`, `PROPOSE_NEW_SUBCLASS_FIELD`) so quarantined frames heal cleanly via `alloy replay-quarantine` once contracts evolve.

## Quickstart

```bash
# Python verification & CLI
uv sync --all-groups
uv run pytest --cov=alloy --cov-fail-under=92
uv run alloy --help

# Go SDK & CLI verification
go vet ./...
go test ./...
go run ./cmd/alloy-go --help
```
