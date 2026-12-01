---
name: alloy
description: >-
  Domain-isolated polyglot (Python 3.14 + Go 1.23+) stream purification, RFC 8785 CoreEvent
  projection, DatasetContractBundle compilation, Union-Find lifecycle fusion, and quarantine
  replay runbook. Activate when authoring external CoreRecord subclasses, compiling or evolving
  stream contracts, dry-running hostile wire frames, inspecting drift proposals, replaying
  quarantined records, or evolving Alloy's Python/Go compartments.
---

# Alloy Polyglot Stream Engine Runbook

## 1. Domain Isolation & External `CoreRecord` Authoring
- **Zero Domain Coupling (`CHR-ALLOY-01`):** Never add business-domain stream models under `src/alloy/` or `pkg/alloy/`. Concrete stream schemas live in external user packages (or `tests/schemas/` exclusively for adversarial verification).
- **Subclass Declaration Pattern:**
  1. Subclass `(CoreRecord, BaseModel)` with `model_config = STRICT_FROZEN_CONFIG` (include `BaseModel` explicitly alongside `CoreRecord` so `jezz@v0.6.1` `JBC-COG-005` classifies the model as a declarative schema rather than a 5-attribute service class; tracked upstream in `futileandstupid/jezz#22`).
  2. Set `__event_source__: ClassVar[str]`, `__event_discriminator__: ClassVar[str]`, and `__schema_version__: ClassVar[str] = "1-0-0"` (`MODEL-REVISION-ADDITION` Snowplow `SchemaVer`). Use `__alloy_abstract__: ClassVar[bool] = True` on intermediate base classes that are not concrete routes.
  3. Annotate messy upstream fields via `Annotated[T, AlloyFieldMeta(...)]` (`wire_aliases`, `kind`, `currency_scale`, `enum_aliases`, `correlation_namespace`, `check_qa_sentinel`, `min_int`, `max_int`).
- **Registration & Portable Contract Export:**
  - Explicit DI: `catalog = SchemaCatalog.from_models((MyPaymentEvent, ...))`
  - Dynamic discovery: `catalog = SchemaCatalog.discover(package_names=("my_org.streams",))` (walks packages + `importlib.metadata.entry_points(group="alloy.streams")`, skipping `_Private`, `<locals>`, and `__alloy_abstract__ = True` classes).
  - Export Go-ready manifest: `bundle = catalog.compile_bundle()` (`DatasetContractBundle` JSON, `bundle_version = "1-0-0"`).

## 2. Inspect, Preview, Ingest, & Replay via MCP or CLI (`Dry-Run` Default)
- **Attached `alloy` MCP Tools (`4` tools):**
  - `alloy_compile_contracts(discover_package="...")` — Read-only export of `DatasetContractBundle`.
  - `alloy_preview_wire_frame(event_source, event_discriminator, raw_payload, ...)` — Dry-run a single hostile wire payload through Tier 0–2 (`ValidatedCoreEnvelope` | `QaSentinelQuarantine` | `MalformedQuarantine`) with zero persistence side effects.
  - `alloy_ingest_batch(frames_rel_path, db_rel_path="alloy.db", discover_package="...", apply=False)` — Evaluate JSONL `RawWireFrame` batches and return `StreamHealthSnapshot` + `SchemaEvolutionProposal` drift candidates; writes SQLite iff `apply=True`.
  - `alloy_replay_quarantine(db_rel_path="alloy.db", error_fingerprint=None, discover_package="...", apply=False)` — Dry-run or transactionally heal held `MalformedQuarantine` rows into `core_events` while preserving original Tier 0 `ingested_at`.
- **CLI Equivalents (`uv run alloy ...` & `go run ./cmd/alloy-go ...`):**
  - `uv run alloy compile-contracts --discover <pkg> [--output contracts.json]`
  - `uv run alloy ingest --frames <rel.jsonl> --db alloy.db --discover <pkg> [--apply]`
  - `uv run alloy replay-quarantine --db alloy.db [--fingerprint sha256:...] --discover <pkg> [--apply]`
  - `uv run alloy fuse --db alloy.db --spec <fusion_spec.json> [--apply]`
  - `go run ./cmd/alloy-go jcs < input.json` / `go run ./cmd/alloy-go eval-batch < batch_req.json`

## 3. Polyglot Python <-> Go Parity & Z3 Contract Discipline
- **Byte-Identical Wire Guarantees (`INV-008` / `INV-009`):** Any change to Tier 1 coercion (`src/alloy/domain/airlock.py` / `internal/domain/airlock.go`), RFC 8785 JCS serialization (`src/alloy/domain/primitives.py` / `internal/domain/jcs.go`), or Union-Find lifecycle fusion (`src/alloy/domain/fusion.py` / `internal/fusion/reconciler.go`) must preserve 100% byte-identical `CoreEvent.payload`, `content_hash`, `core_uuid`, `error_fingerprint`, and `FusedLifecycleRecord` outputs across `tests/test_polyglot_python_go_parity.py`.
- **Formal Contracts (`jezz prove --require-deductive`):**
  - Python pure math helpers carry `@icontract.require(...)` / `@icontract.ensure(...)` + `@jezz_callable`.
  - Go pure math functions carry `// jezz:requires ...` and `// jezz:ensures ...` doc-comment contracts proved deductively by Z3 (`internal/fusion/reconciler.go`).

## 4. Modifying `alloy` Under Zero-Bypass Governance
1. Create a non-default feature branch (`feat/*`, `fix/*`, `chore/*`) — `main` on `futileandstupid/alloy` enforces `require_pr = true` and `allow_admin_bypass = false`.
2. Preview Python and Go edits via `jbc_preview_source` (`0` `RED_TAG` violations) and `jbc_prove_contracts` (`0` vacuous / `0` counterexamples).
3. Run Go & Python suites: `go vet ./...`, `go test ./...`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy .`, and `uv run pytest --cov=alloy --cov-fail-under=92`.
4. Whenever `src/`, `tests/`, `pkg/`, `internal/`, or `cmd/` change, re-seal `blueprint.json` and `dossier.json` via `uv run alloy seal` and verify `uv run jezz audit dossier.json --repo .` reports `OCCUPANCY_SEALED` before opening a PR (`gh pr create`).
5. After the PR squash-merges to `main`, if sibling control-plane checkout `../steward` is present, refresh `catalog/alloy.blueprint.json` via `uv run --directory ../steward steward index --repo alloy`.
