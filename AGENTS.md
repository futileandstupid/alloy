# `alloy` — Polyglot Stream Purification, Canonical `CoreEvent`, & Fusion Engine

## Architectural Invariants
- **Domain Isolation (`CHR-ALLOY-01`):** `src/alloy/` and `pkg/alloy/` contain zero business-domain schemas. Concrete stream schemas subclass `CoreRecord` in external user packages (or `tests/schemas/` for adversarial verification) and register via `SchemaCatalog` dependency injection or dynamic plugin/package discovery.
- **Canonical 9-Field `CoreEvent` & RFC 8785 JCS:** Every `CoreRecord` projects to `CoreEvent` via `to_core_event()` and rehydrates via `cls.from_core_event(event)` or `catalog.hydrate(event)`, enforcing `SchemaVer` (`MODEL-REVISION-ADDITION`), Unicode NFC normalization, RFC 8785 JCS payload serialization, SHA-256 `content_hash`, and deterministic UUIDv5 `core_uuid`.
- **Zero-Loss 3-Lane Airlock & Self-Healing Replay:** Every `RawWireFrame` routes deterministically to `ValidatedCoreEnvelope` (preserving `ingested_at` and outer `NormalizationTrace`), `QaSentinelQuarantine`, or `MalformedQuarantine` (indexed by `error_fingerprint`). Drift profiling emits `SchemaEvolutionProposal` records without mutating canonical schemas in memory; `replay-quarantine` heals held frames after contract updates.
- **Polyglot Python 3.14 + Go 1.23+ Parity:** `SchemaCatalog.compile_contract_bundle()` exports deterministic `DatasetContractBundle` JSON manifests executed natively by `pkg/alloy` in Go with zero Python runtime dependency.

## Verification Gates
- **Go Suite:** `go vet ./... && go test ./...`
- **Python Lint, Types, & Suite (`>=92%`):** `uv run ruff check . && uv run ruff format --check . && uv run mypy . && uv run pytest --cov=alloy --cov-fail-under=92`
- **Re-Seal Blueprint & PCE Dossier:** `uv run alloy seal`
- **Polyglot JBC v1.3, Z3, LVS, & Dossier Gates:**
  `uv run jezz inspect . && uv run jezz prove . --require-deductive && uv run jezz blueprint . --verify-target blueprint.json && uv run jezz audit dossier.json`
