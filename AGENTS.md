# `alloy` — Polyglot Stream Purification, `CoreEvent`, & Lifecycle Fusion Instructions

## Role & Compartment Topology (`CHR-ALLOY-01`)
`futileandstupid/alloy` (`public`, `archetype = "application"`) is a domain-isolated polyglot (**Python 3.14 + Pydantic v2** and **Go 1.23+**, zero external Go dependencies) engine governed by `futileandstupid/jezz@v0.7.0` and `futileandstupid/steward`.

- **Python Compartments (`src/alloy/`):**
  - `src/alloy/domain/` — Pure functional core: bounded scalars, RFC 8785 JCS + Unicode NFC serializer, & Z3-proved conservation math (`primitives.py`); Tier 0 `RawWireFrame` & Tier 1 table-driven coercion/QA-sentinel airlock (`airlock.py`); closed 9-field `CoreEvent` & `CoreRecord` (`core.py`); DI + dynamic plugin/package discovery & `DatasetContractBundle` export (`registry.py`); Union-Find `CorrelationKey` stitcher (`fusion.py`); basis-point health & bounded top-$K$ `StreamDriftProfiler` (`telemetry.py`).
  - `src/alloy/persistence/` — `ContainedPath`-confined SQLite WAL store, transactional `replay_quarantine_frames` self-healing (`sqlite_store.py`), and JSONL wire/disposition sinks (`jsonl_sink.py`).
  - `src/alloy/gateway/` — Zero-print stream-injected CLI (`cli.py`), 4-tool `stdio` MCP server (`mcp_server.py`), and deterministic polyglot `blueprint.json` + `dossier.json` sealer (`sealer.py`).
- **Go Compartments (`pkg/`, `internal/`, `cmd/`):**
  - `pkg/alloy/` — Public Go SDK (`Engine`, `SourceModel`, generic `ToCoreEvent[T]` / `FromCoreEvent[T]`, `FrameWire`, `CanonicalizeJCS`, `EvaluateHealth`, `FuseLifecycles`).
  - `internal/domain/` — Native `DatasetContractBundle` parser, UTF-16 code-unit sorted RFC 8785 JCS canonicalizer, and Tier 1 coercion airlock.
  - `internal/fusion/` — Lexicographically rooted Disjoint-Set lifecycle stitcher and Z3-proved minor-unit conservation (`CheckConservationDelta`, `SumDecomposedMinorUnits`).
  - `cmd/alloy-go/` — Zero-dependency Go CLI (`jcs` and `eval-batch` over bounded `stdin`).
- **Adversarial Verification (`tests/`):**
  - `tests/schemas/edge_models.py` & `tests/synthesizer.py` — 5 adversarial external `CoreRecord` test schemas and seeded metamorphic wire generator (strictly confined under `tests/`).

## Core Architectural & Statutory Invariants
- **Strict Domain Isolation (`INV-003`):** Never place business-domain dataset models inside `src/alloy/` or `pkg/alloy/`. External consumers define `CoreRecord` subclasses in their own packages and register via `SchemaCatalog.from_models(...)`, `importlib.metadata` entry point group `alloy.streams`, or `SchemaCatalog.discover(...)`.
- **Pydantic Subclass Base Tuple Convention (`jezz#22`):** Until [`futileandstupid/jezz#22`](https://github.com/futileandstupid/jezz/issues/22) lands, declare concrete `CoreRecord` subclasses with `(CoreRecord, BaseModel)` in the class base tuple so `JBC-COG-005` classifies models with `> 5` fields as declarative schemas.
- **Zero-Loss 3-Lane Airlock & Outer Hygiene Trace (`INV-001`, `INV-002`, `INV-005`):** Every `RawWireFrame` maps to exactly one of `ValidatedCoreEnvelope`, `QaSentinelQuarantine`, or `MalformedQuarantine`. Keep `NormalizationTrace` on the outer envelope so `CoreEvent.payload`, `content_hash`, and `core_uuid` remain invariant across clean vs. messy wire representations. Never auto-mutate canonical schemas at runtime; emit `SchemaEvolutionProposal` records and heal held rows via `replay_quarantine_frames`.
- **Cross-Language Byte Parity & Z3 Proofs (`INV-004`, `INV-008`, `INV-009`):** Python and Go implementations must produce byte-identical JCS payloads, SHA-256 digests, UUIDv5 identifiers, error fingerprints, and Union-Find verdicts. Pure arithmetic invariants carry `@icontract` decorators in Python and `// jezz:requires` / `// jezz:ensures` annotations in Go.
- **Dynamic Path Anchoring (`JBC-SEC-006`):** Never hardcode host filesystem paths (`/Users/...`, `/tmp/...`, `~/...`) in Python, Go, or plugin configs; anchor paths via `Path(__file__).resolve()`, `tmp_path`, `${PLUGIN_ROOT}`, or `ContainedPath.from_parts(...)`.

## Operational CLI, MCP, & Governance Workflow

### CLI & Attached MCP Surfaces (`.agents/plugins/`)
- **Python CLI (`uv run alloy ...`):**
  - `uv run alloy compile-contracts [--discover <pkg>] [--output <rel.json>]`
  - `uv run alloy ingest --frames <rel.jsonl> [--db alloy.db] [--discover <pkg>] [--apply]`
  - `uv run alloy replay-quarantine [--db alloy.db] [--fingerprint sha256:...] [--discover <pkg>] [--apply]`
  - `uv run alloy fuse [--db alloy.db] --spec <rel.json> [--apply]`
  - `uv run alloy seal`
- **Go CLI (`go run ./cmd/alloy-go ...`):** `go run ./cmd/alloy-go [eval-batch | jcs]`
- **`alloy` MCP (`4` tools):** `alloy_compile_contracts`, `alloy_preview_wire_frame`, `alloy_ingest_batch`, `alloy_replay_quarantine` (mutating tools default to `apply: bool = False`).
- **`jezz` MCP (`14` tools):** `jbc_preview_source`, `jbc_prove_contracts`, `jbc_inspect_differential`, `jbc_extract_blueprint`, `jbc_verify_blueprint_lvs`, `jbc_audit_dossier`, `jbc_assess_lot_line`, `jbc_query_ast_graph`, `jbc_inspect_workspace`, `jbc_verify_behavior_graph`, `jbc_list_codes`, `jbc_get_code`, `pce_start_intake`, `pce_seal_charter`.

### Protected Branch, Seal Contract, & Issue Taxonomy
- **Zero-Bypass Protected `main` (`main-statutory-protection`):** `futileandstupid/alloy` enforces `require_pr = true`, `require_linear_history = true`, and `allow_admin_bypass = false` (`bypass_actors = []`) on `main`, plus `immutable-release-tags` on `refs/tags/v*`. Never push directly to `main`; land all updates via feature branches (`feat/*`, `fix/*`, `chore/*`) and pull requests (`gh pr create`).
- **Self-Modification Seal Contract:** `.github/workflows/jbc-gate.yml` enforces `language: "python,go"`, `blueprint-target: "blueprint.json"`, `prove: "check"` (plus `--symbol ... --require-deductive` across the 6 pure Python/Go arithmetic kernel callables), and `dossier: "dossier.json"`. Whenever `src/`, `tests/`, `pkg/`, `internal/`, or `cmd/` change, run `uv run alloy seal` before committing (and `uv run --directory ../steward steward index --repo alloy` when paired with sibling `steward`).
- **Issue Taxonomy (`PCE`):** Track `alloy` issues using `enhancement` or `bug` plus `pillar:airlock` | `pillar:fusion` | `pillar:polyglot` | `codes` via `.github/ISSUE_TEMPLATE/`. Never write Agile user stories (`As a ..., I want ...`) or Markdown task checklists (`- [ ]`).

## Verification Gates
- **Go Static & Dynamic Suite:** `go vet ./... && go test ./...`
- **Python Lint, Format, Strict Types, & Suite (`>=92%`):**
  `uv run ruff check . && uv run ruff format --check . && uv run mypy . && uv run pytest --cov=alloy --cov-fail-under=92`
- **Re-Seal Blueprint & PCE Dossier:** `uv run alloy seal`
- **Statutory Polyglot JBC v1.3, LVS, Z3, & Dossier Gates:**
  `uv run jezz inspect . --language python --language go && uv run jezz blueprint . --verify-target blueprint.json && uv run jezz prove . && uv run jezz prove . --symbol conservation_delta_minor --require-deductive && uv run jezz audit dossier.json --repo .`
