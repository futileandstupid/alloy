"""Alloy stdio MCP server for contract compilation, dry-run airlock inspection, and replay."""

import asyncio
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Final

from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    ContainedPath,
    IdentifierStr,
    InstanceGuard,
    NonNegativeInt,
    jezz_callable,
    read_bounded_text,
)
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, BeforeValidator, Field, ValidationError

from alloy.domain import (
    DatasetContractBundle,
    GuardedSchemaCatalog,
    QaSentinelQuarantine,
    SchemaCatalog,
    Sha256DigestStr,
    StreamDisposition,
    StreamDriftProfiler,
    StreamHealthSnapshot,
    UtcIsoTimestampStr,
    ValidatedCoreEnvelope,
    encode_jcs_arbitrary,
    frame_raw_wire,
)
from alloy.persistence import (
    PersistenceBatchSummary,
    QuarantineReplaySummary,
    load_jsonl_wire_frames,
    persist_disposition_batch,
    query_pending_malformed,
    replay_quarantine_frames,
)

type GuardedMcpServer = Annotated[MCPServer[object], InstanceGuard(MCPServer)]
type AllowedPackagesSeq = Annotated[Sequence[IdentifierStr], Field(max_length=64)]


def _coerce_mcp_wire_str(val: object) -> object:
    if isinstance(val, str):
        return val
    return encode_jcs_arbitrary(val)


type McpWirePayloadStr = Annotated[
    str,
    BeforeValidator(_coerce_mcp_wire_str),
    Field(min_length=1, max_length=1_048_576),
]

_SERVER_VERSION: Final[str] = "0.1.0"
_READ_ONLY_ANNOTATIONS: Final[ToolAnnotations] = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_MUTATING_ANNOTATIONS: Final[ToolAnnotations] = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
_INSTRUCTIONS: Final[str] = (
    "Alloy Polyglot Stream Engine: compile DatasetContractBundle manifests from discovered "
    "CoreRecord subclasses, dry-run hostile wire frames through the 3-lane airlock, inspect "
    "drift proposals, and replay quarantined frames."
)


class PreviewWireFrameReport(BaseModel):
    """Object-rooted MCP structured output wrapper for single-frame 3-lane preview."""

    model_config = STRICT_FROZEN_CONFIG

    disposition: StreamDisposition


class IngestBatchToolReport(BaseModel):
    """Structured MCP response for dry-run or applied JSONL batch ingestion."""

    model_config = STRICT_FROZEN_CONFIG

    dry_run: bool
    frames_evaluated: NonNegativeInt
    persistence_summary: PersistenceBatchSummary | None = None
    health_snapshots: Annotated[
        tuple[StreamHealthSnapshot, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=256),
    ] = ()


def _load_allowed_discover_packages(anchor: Path) -> frozenset[str]:
    pyproject_cp = ContainedPath.from_parts(anchor, "pyproject.toml")
    if not pyproject_cp.resolved_path.is_file():
        return frozenset()
    raw = tomllib.loads(read_bounded_text(pyproject_cp))
    tool_tbl = raw.get("tool")
    alloy_tbl = tool_tbl.get("alloy") if isinstance(tool_tbl, dict) else None
    pkgs = alloy_tbl.get("allowed_discover_packages") if isinstance(alloy_tbl, dict) else None
    if not isinstance(pkgs, list):
        return frozenset()
    return frozenset(item.strip() for item in pkgs if isinstance(item, str) and item.strip())


def _resolve_active_catalog(
    injected: SchemaCatalog | None,
    discover_package: str,
    allowed_packages: frozenset[str],
) -> SchemaCatalog:
    if injected is not None:
        return injected
    pkg = "" if discover_package == "alloy" else discover_package.strip()
    if pkg and pkg not in allowed_packages:
        msg = f"Package '{pkg}' is not in allowed_discover_packages {sorted(allowed_packages)}."
        raise ToolError(msg)
    pkgs = (pkg,) if pkg else ()
    try:
        return SchemaCatalog.discover(package_names=pkgs)
    except (ImportError, ValueError, TypeError, RuntimeError) as exc:
        raise ToolError(str(exc)) from exc


def _profile_by_route(
    catalog: SchemaCatalog,
    dispositions: list[StreamDisposition],
) -> tuple[StreamHealthSnapshot, ...]:
    grouped: dict[tuple[str, str], list[StreamDisposition]] = {}
    for item in dispositions:
        if isinstance(item, ValidatedCoreEnvelope):
            key = (item.core_event.event_source, item.core_event.event_discriminator)
        else:
            key = (item.frame.event_source, item.frame.event_discriminator)
        grouped.setdefault(key, []).append(item)

    snapshots: list[StreamHealthSnapshot] = []
    for src, disc in sorted(grouped):
        contract = catalog.resolve_contract(src, disc)
        if contract is None:
            continue
        profiler = StreamDriftProfiler(contract)
        snapshots.append(profiler.evaluate_batch(grouped[(src, disc)]))
    return tuple(snapshots)


def _execute_mcp_ingest(
    anchor: Path,
    active: SchemaCatalog,
    frames_rel_path: str,
    db_rel_path: str,
    validated_at: str,
    *,
    apply: bool,
) -> IngestBatchToolReport:
    try:
        frames = load_jsonl_wire_frames(anchor, frames_rel_path)
        dispositions = [active.ingest_frame(f, validated_at=validated_at) for f in frames]
        snapshots = _profile_by_route(active, dispositions)
        summary = persist_disposition_batch(anchor, db_rel_path, dispositions) if apply else None
    except (FileNotFoundError, ValidationError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc
    return IngestBatchToolReport(
        dry_run=not apply,
        frames_evaluated=len(dispositions),
        persistence_summary=summary,
        health_snapshots=snapshots,
    )


def _execute_mcp_replay(
    anchor: Path,
    active: SchemaCatalog,
    db_rel_path: str,
    replayed_at: str,
    error_fingerprint: str | None,
    *,
    apply: bool,
) -> QuarantineReplaySummary:
    try:
        _ = ContainedPath.from_parts(anchor, db_rel_path)
        if apply:
            return replay_quarantine_frames(
                anchor,
                db_rel_path,
                active,
                replayed_at=replayed_at,
                error_fingerprint=error_fingerprint,
            )
        pending = query_pending_malformed(
            anchor,
            db_rel_path,
            error_fingerprint=error_fingerprint,
        )
        outcomes = [active.ingest_frame(p.frame, validated_at=replayed_at) for p in pending]
        healed = [o.core_event.core_uuid for o in outcomes if isinstance(o, ValidatedCoreEnvelope)]
        promoted_qa = sum(1 for o in outcomes if isinstance(o, QaSentinelQuarantine))
        return QuarantineReplaySummary(
            attempted_count=len(pending),
            healed_count=len(healed),
            promoted_qa_count=promoted_qa,
            remaining_malformed_count=len(pending) - len(healed) - promoted_qa,
            healed_core_uuids=tuple(healed),
        )
    except (FileNotFoundError, ValidationError, ValueError, OSError) as exc:
        raise ToolError(str(exc)) from exc


@jezz_callable
def build_alloy_mcp_server(
    workspace_root: Path | None = None,
    *,
    catalog: GuardedSchemaCatalog | None = None,
    allowed_discover_packages: AllowedPackagesSeq | None = None,
) -> GuardedMcpServer:
    """Construct the Alloy stdio MCP server with optional injected SchemaCatalog (INV-007)."""
    anchor = workspace_root.resolve() if workspace_root is not None else Path.cwd().resolve()
    allowed = (
        frozenset(p.strip() for p in allowed_discover_packages if p.strip())
        if allowed_discover_packages is not None
        else _load_allowed_discover_packages(anchor)
    )
    server: MCPServer[object] = MCPServer(
        name="alloy",
        title="Alloy Stream Purification & Lifecycle Fusion Engine",
        instructions=_INSTRUCTIONS,
        version=_SERVER_VERSION,
        log_level="WARNING",
    )

    def _compile_contracts(discover_package: IdentifierStr = "alloy") -> DatasetContractBundle:
        return _resolve_active_catalog(catalog, discover_package, allowed).compile_bundle()

    def _preview_wire_frame(
        event_source: IdentifierStr,
        event_discriminator: IdentifierStr,
        raw_payload: McpWirePayloadStr,
        ingested_at: UtcIsoTimestampStr = "2026-11-30T19:00:00.000Z",
        validated_at: UtcIsoTimestampStr = "2026-11-30T19:00:00.000Z",
        discover_package: IdentifierStr = "alloy",
    ) -> PreviewWireFrameReport:
        active = _resolve_active_catalog(catalog, discover_package, allowed)
        frame = frame_raw_wire(event_source, event_discriminator, raw_payload, ingested_at)
        return PreviewWireFrameReport(
            disposition=active.ingest_frame(frame, validated_at=validated_at)
        )

    def _ingest_jsonl_batch(
        frames_rel_path: IdentifierStr,
        db_rel_path: IdentifierStr = "alloy.db",
        validated_at: UtcIsoTimestampStr = "2026-11-30T19:00:00.000Z",
        discover_package: IdentifierStr = "alloy",
        apply: bool = False,
    ) -> IngestBatchToolReport:
        active = _resolve_active_catalog(catalog, discover_package, allowed)
        return _execute_mcp_ingest(
            anchor,
            active,
            frames_rel_path,
            db_rel_path,
            validated_at,
            apply=apply,
        )

    def _replay_quarantine(
        db_rel_path: IdentifierStr = "alloy.db",
        replayed_at: UtcIsoTimestampStr = "2026-11-30T20:00:00.000Z",
        error_fingerprint: Sha256DigestStr | None = None,
        discover_package: IdentifierStr = "alloy",
        apply: bool = False,
    ) -> QuarantineReplaySummary:
        active = _resolve_active_catalog(catalog, discover_package, allowed)
        return _execute_mcp_replay(
            anchor,
            active,
            db_rel_path,
            replayed_at,
            error_fingerprint,
            apply=apply,
        )

    server.add_tool(
        _compile_contracts,
        name="alloy_compile_contracts",
        title="Compile DatasetContractBundle Manifest",
        description="Export DatasetContractBundle JSON from registered CoreRecord classes.",
        annotations=_READ_ONLY_ANNOTATIONS,
        structured_output=True,
    )
    server.add_tool(
        _preview_wire_frame,
        name="alloy_preview_wire_frame",
        title="Dry-Run Hostile Wire Frame Through 3-Lane Airlock",
        description="Evaluate one RawWireFrame without persisting side effects.",
        annotations=_READ_ONLY_ANNOTATIONS,
        structured_output=True,
    )
    server.add_tool(
        _ingest_jsonl_batch,
        name="alloy_ingest_batch",
        title="Ingest JSONL Wire Batch (Dry-Run Default)",
        description="Evaluate wire frames and drift proposals; writes SQLite iff apply=True.",
        annotations=_MUTATING_ANNOTATIONS,
        structured_output=True,
    )
    server.add_tool(
        _replay_quarantine,
        name="alloy_replay_quarantine",
        title="Replay MalformedQuarantine Frames Against Updated Contracts",
        description="Dry-run preview by default; pass apply=True to heal held frames into Core.",
        annotations=_MUTATING_ANNOTATIONS,
        structured_output=True,
    )
    return server


@jezz_callable
def run_alloy_mcp_stdio(
    workspace_root: Path | None = None,
    *,
    catalog: GuardedSchemaCatalog | None = None,
    allowed_discover_packages: AllowedPackagesSeq | None = None,
) -> None:
    """Run the Alloy stdio MCP server."""
    server = build_alloy_mcp_server(
        workspace_root=workspace_root,
        catalog=catalog,
        allowed_discover_packages=allowed_discover_packages,
    )
    asyncio.run(server.run_stdio_async())
