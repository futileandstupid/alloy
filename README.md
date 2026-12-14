# `alloy` — Domain-Isolated Polyglot Stream Purification & Lifecycle Fusion Engine

[![JBC v1.3 Statutory Gate](https://github.com/futileandstupid/alloy/actions/workflows/jbc-gate.yml/badge.svg)](https://github.com/futileandstupid/alloy/actions/workflows/jbc-gate.yml)

`alloy` is a domain-isolated polyglot (**Python 3.14 + Pydantic v2** and **Go 1.23+**, zero external Go dependencies) framework for purifying hostile upstream data streams into a tamper-sealed **9-field `CoreEvent`** wire envelope, stitching multi-system lifecycles via **Union-Find `CorrelationKey` fusion**, and healing quarantined records via **drift-profiled replay**.

Governed under **Jezz Software Building Code (`JBC` Edition 1.3)**, **Blueprint LVS**, **Z3 SMT deductive contract proofs**, and **Permit-and-Contract Engineering (`PCE`)** (`CHR-ALLOY-01` / `OCCUPANCY_SEALED`).

---

## Architecture: Zero-Loss 4-Tier Airlock

| Tier | Surface | Guarantee |
| :--- | :--- | :--- |
| **Tier 0 — Perimeter Wire Capture** | `RawWireFrame` (`frame_raw_wire` / `alloy.FrameWire`) | Captures unparsed UTF-8 wire payload, `wire_sha256`, and perimeter `ingested_at` timestamp prior to JSON decoding. |
| **Tier 1 — Table-Driven Coercion & QA Gate** | `run_tier1_airlock` / `DatasetContract` | Folds lexical enum variants (`"Debit Payment"` $\to$ `"DEBIT"`), normalizes mixed ISO/slash/compact/epoch timestamps to UTC `YYYY-MM-DDTHH:MM:SS.mmmZ`, parses currency strings (`"$1,250.50"`) to integer minor units (`125050`), coerces int/string booleans, archives undeclared extra keys, isolates QA sentinels (`"TEST"`, `"QA-SMOKE"` $\to$ `QaSentinelQuarantine`), and routes malformed payloads to `MalformedQuarantine` with deterministic `error_fingerprint`. |
| **Tier 2 — Canonical `CoreRecord` $\leftrightarrow$ `CoreEvent`** | `CoreRecord`, `CoreEvent`, `alloy.ToCoreEvent`, `alloy.FromCoreEvent[T]` | Enforces `STRICT_FROZEN_CONFIG`, Snowplow `SchemaVer` (`MODEL-REVISION-ADDITION`), **RFC 8785 (JCS) + Unicode NFC** compact `payload` serialization, SHA-256 `content_hash`, and deterministic RFC 4122 UUIDv5 `core_uuid`. Outer `NormalizationTrace` keeps `content_hash` identical across clean and hostile wire inputs. |
| **Tier 3 — Transitive Lifecycle Fusion** | `fuse_lifecycle_events` / `alloy.FuseLifecycles` | Lexicographically rooted Disjoint-Set over `CorrelationKey(namespace, value)` pairs stitches multi-hop lifecycles (`(loan_id, sched_id)` $\to$ `(sched_id, ach_trace)` $\to$ `(ach_trace)`) and verifies Z3-proved exact integer minor-unit conservation (`reconciled`, `conservation_mismatch`, `incomplete_lifecycle`). |

---

## Defining External Stream Models (Zero Core Coupling)

`src/alloy/` and `pkg/alloy/` contain **zero business-domain schemas**. Downstream applications define concrete `CoreRecord` subclasses in their own packages and inject or discover them via `SchemaCatalog`.

### Python (`3.14+`)

```python
from enum import StrEnum
from typing import Annotated, ClassVar
from jezz.guards import STRICT_FROZEN_CONFIG, IdentifierStr
from pydantic import BaseModel
from alloy.domain import (
    AlloyFieldMeta,
    CoreRecord,
    EnumAliasEntry,
    FieldKind,
    NonNegMinorUnitsInt,
    SchemaCatalog,
    UtcIsoTimestampStr,
    ValidatedCoreEnvelope,
    frame_raw_wire,
)


class PaymentDirection(StrEnum):
    DEBIT = "DEBIT"
    CREDIT = "CREDIT"


class ScheduledPaymentEvent(CoreRecord, BaseModel):
    model_config = STRICT_FROZEN_CONFIG
    __event_source__: ClassVar[str] = "loan_servicer"
    __event_discriminator__: ClassVar[str] = "payment.scheduled"
    __schema_version__: ClassVar[str] = "1-0-0"

    loan_account_id: Annotated[
        IdentifierStr,
        AlloyFieldMeta(wire_aliases=("loanAcctNo",), correlation_namespace="loan_id"),
    ]
    payment_direction: Annotated[
        PaymentDirection,
        AlloyFieldMeta(
            wire_aliases=("dir",),
            enum_aliases=(EnumAliasEntry(alias_folded="Debit Payment", canonical_value="DEBIT"),),
        ),
    ]
    scheduled_minor: Annotated[
        NonNegMinorUnitsInt,
        AlloyFieldMeta(kind=FieldKind.MINOR_UNITS, wire_aliases=("amt",), currency_scale=2),
    ]
    source_event_at: Annotated[
        UtcIsoTimestampStr,
        AlloyFieldMeta(kind=FieldKind.UTC_TIMESTAMP, wire_aliases=("scheduledDate",)),
    ]


catalog = SchemaCatalog.from_models((ScheduledPaymentEvent,))
wire = frame_raw_wire(
    "loan_servicer",
    "payment.scheduled",
    '{"loanAcctNo":"LN-900","dir":"Debit Payment","amt":"$1,250.50","scheduledDate":"04/15/2026","legacyTmp":99}',
    "2026-04-15T12:00:00.000Z",
)
disp = catalog.ingest_frame(wire, validated_at="2026-04-15T12:00:01.000Z")
assert isinstance(disp, ValidatedCoreEnvelope)

roundtripped = ScheduledPaymentEvent.from_core_event(disp.core_event)
bundle_json = catalog.compile_bundle().model_dump_json(indent=2)
```

### Go (`1.23+` — Zero Runtime Python Dependency)

```go
package main

import "github.com/futileandstupid/alloy/pkg/alloy"

func run(bundleJSON string) error {
	eng, err := alloy.NewEngineFromJSON(bundleJSON)
	if err != nil {
		return err
	}
	frame, err := alloy.FrameWire(
		"loan_servicer",
		"payment.scheduled",
		`{"loanAcctNo":"LN-900","dir":"Debit Payment","amt":"$1,250.50","scheduledDate":"04/15/2026"}`,
		"2026-04-15T12:00:00.000Z",
	)
	if err != nil {
		return err
	}
	disp, err := eng.IngestFrame(frame, "2026-04-15T12:00:01.000Z")
	if err != nil {
		return err
	}
	_ = disp.CoreEvent // Byte-identical RFC 8785 payload, content_hash, & UUIDv5 to Python
	return nil
}
```

---

## CLI, MCP Server, & Verification Quickstart

```bash
# Install Python 3.14 environment
uv sync --locked --all-groups

# Python CLI (all mutating commands default to dry-run; pass --apply to persist)
uv run alloy compile-contracts --discover tests.schemas --output contracts.json
uv run alloy ingest --frames frames.jsonl --db alloy.db --discover tests.schemas
uv run alloy replay-quarantine --db alloy.db --discover tests.schemas
uv run alloy fuse --db alloy.db --spec fusion_spec.json
uv run alloy mcp --root .

# Go SDK & CLI
go vet ./...
go test ./...
go run ./cmd/alloy-go --help

# Statutory JBC v1.3, Blueprint LVS, Z3 Contract Proofs, & PCE Dossier Gates
uv run ruff check . && uv run ruff format --check . && uv run mypy .
uv run pytest --cov=alloy --cov-fail-under=92
uv run alloy seal
uv run jezz inspect . --language python --language go
uv run jezz blueprint . --verify-target blueprint.json
uv run jezz prove .
uv run jezz prove . --symbol conservation_delta_minor --require-deductive
uv run jezz prove . --symbol verify_minor_unit_conservation --require-deductive
uv run jezz audit dossier.json --repo .
```
