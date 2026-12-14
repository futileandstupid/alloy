"""Zero-print stream-injected CLI for Alloy airlock, contract export, fusion, and replay."""

import argparse
import io
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated

from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    ContainedPath,
    InstanceGuard,
    NonNegativeInt,
    jezz_callable,
    read_bounded_text,
)
from pydantic import BaseModel, Field, ValidationError

from alloy.domain import (
    GuardedSchemaCatalog,
    LifecycleFusionSpec,
    QaSentinelQuarantine,
    SchemaCatalog,
    StreamDisposition,
    StreamDriftProfiler,
    StreamHealthSnapshot,
    ValidatedCoreEnvelope,
    fuse_lifecycle_events,
)
from alloy.gateway.mcp_server import run_alloy_mcp_stdio
from alloy.gateway.sealer import seal_alloy_workspace
from alloy.persistence import (
    PersistenceBatchSummary,
    QuarantineReplaySummary,
    load_jsonl_wire_frames,
    persist_disposition_batch,
    persist_fused_lifecycles,
    query_pending_malformed,
    query_validated_envelopes,
    replay_quarantine_frames,
)

type CliExitCode = Annotated[int, Field(ge=0, le=2)]
type GuardedStream = Annotated[io.TextIOBase, InstanceGuard(io.TextIOBase)]
type CliArgvSeq = Annotated[Sequence[str], Field(max_length=64)]


class CliIngestResult(BaseModel):
    """Typed CLI JSON report for dry-run or applied JSONL batch ingestion."""

    model_config = STRICT_FROZEN_CONFIG

    dry_run: bool
    frames_evaluated: NonNegativeInt
    persisted: PersistenceBatchSummary | None = None
    health: Annotated[
        tuple[StreamHealthSnapshot, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=256),
    ] = ()


class CliFusionResult(BaseModel):
    """Typed CLI JSON report for dry-run or applied lifecycle fusion."""

    model_config = STRICT_FROZEN_CONFIG

    dry_run: bool
    components_evaluated: NonNegativeInt
    reconciled_count: NonNegativeInt
    mismatch_count: NonNegativeInt
    incomplete_count: NonNegativeInt


def _emit(stream: io.TextIOBase, text: str) -> None:
    stream.write(text if text.endswith("\n") else f"{text}\n")
    stream.flush()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="alloy",
        description="Domain-isolated polyglot stream purification and lifecycle fusion engine.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_comp = sub.add_parser("compile-contracts", help="Export DatasetContractBundle JSON.")
    p_comp.add_argument("--discover", dest="discover_pkgs", action="append", default=[])
    p_comp.add_argument("--output", dest="output_rel", default=None)

    p_ing = sub.add_parser("ingest", help="Evaluate JSONL RawWireFrames (dry-run default).")
    p_ing.add_argument("--frames", dest="frames_rel", required=True)
    p_ing.add_argument("--db", dest="db_rel", default="alloy.db")
    p_ing.add_argument("--validated-at", dest="validated_at", default="2026-11-30T19:00:00.000Z")
    p_ing.add_argument("--discover", dest="discover_pkgs", action="append", default=[])
    p_ing.add_argument("--apply", action="store_true", default=False)

    p_rep = sub.add_parser("replay-quarantine", help="Replay held MalformedQuarantine frames.")
    p_rep.add_argument("--db", dest="db_rel", default="alloy.db")
    p_rep.add_argument("--replayed-at", dest="replayed_at", default="2026-11-30T20:00:00.000Z")
    p_rep.add_argument("--fingerprint", dest="fingerprint", default=None)
    p_rep.add_argument("--discover", dest="discover_pkgs", action="append", default=[])
    p_rep.add_argument("--apply", action="store_true", default=False)

    p_fuse = sub.add_parser("fuse", help="Run Union-Find transitive lifecycle fusion.")
    p_fuse.add_argument("--db", dest="db_rel", default="alloy.db")
    p_fuse.add_argument("--spec", dest="spec_rel", required=True)
    p_fuse.add_argument("--apply", action="store_true", default=False)

    p_seal = sub.add_parser("seal", help="Re-extract blueprint.json and seal dossier.json.")
    p_seal.add_argument("--charter", default="charter.json")
    p_seal.add_argument("--dossier", default="dossier.json")
    p_seal.add_argument("--blueprint", default="blueprint.json")

    p_mcp = sub.add_parser("mcp", help="Run the Alloy stdio MCP server.")
    p_mcp.add_argument("--root", dest="mcp_root", type=Path, default=None)
    p_mcp.add_argument(
        "--allow-discover",
        dest="allow_discover_pkgs",
        action="append",
        default=None,
    )
    return parser


def _resolve_cli_catalog(
    injected: SchemaCatalog | None,
    discover_pkgs: Sequence[str],
) -> SchemaCatalog:
    if injected is not None:
        return injected
    return SchemaCatalog.discover(package_names=tuple(discover_pkgs))


def _collect_snapshots(
    catalog: SchemaCatalog,
    dispositions: Sequence[StreamDisposition],
) -> tuple[StreamHealthSnapshot, ...]:
    grouped: dict[tuple[str, str], list[StreamDisposition]] = {}
    for item in dispositions:
        if isinstance(item, ValidatedCoreEnvelope):
            route = (item.core_event.event_source, item.core_event.event_discriminator)
        else:
            route = (item.frame.event_source, item.frame.event_discriminator)
        grouped.setdefault(route, []).append(item)

    snapshots: list[StreamHealthSnapshot] = []
    for src, disc in sorted(grouped):
        contract = catalog.resolve_contract(src, disc)
        if contract is None:
            continue
        profiler = StreamDriftProfiler(contract)
        snapshots.append(profiler.evaluate_batch(grouped[(src, disc)]))
    return tuple(snapshots)


def _handle_compile_contracts(
    args: argparse.Namespace,
    root: Path,
    catalog: SchemaCatalog,
    stdout: io.TextIOBase,
) -> int:
    bundle = catalog.compile_bundle()
    rendered = bundle.model_dump_json(indent=2)
    if args.output_rel is not None:
        out_target = ContainedPath.from_parts(root, str(args.output_rel))
        out_target.resolved_path.parent.mkdir(parents=True, exist_ok=True)
        out_target.resolved_path.write_text(rendered + "\n", encoding="utf-8")
    _emit(stdout, rendered)
    return 0


def _handle_ingest(
    args: argparse.Namespace,
    root: Path,
    catalog: SchemaCatalog,
    stdout: io.TextIOBase,
) -> int:
    frames = load_jsonl_wire_frames(root, str(args.frames_rel))
    val_ts = str(args.validated_at)
    dispositions = [catalog.ingest_frame(f, validated_at=val_ts) for f in frames]
    snapshots = _collect_snapshots(catalog, dispositions)
    summary = (
        persist_disposition_batch(root, str(args.db_rel), dispositions)
        if bool(args.apply)
        else None
    )
    report = CliIngestResult(
        dry_run=not bool(args.apply),
        frames_evaluated=len(dispositions),
        persisted=summary,
        health=snapshots,
    )
    _emit(stdout, report.model_dump_json(indent=2))
    return 0


def _handle_replay(
    args: argparse.Namespace,
    root: Path,
    catalog: SchemaCatalog,
    stdout: io.TextIOBase,
) -> int:
    db_rel = str(args.db_rel)
    rep_ts = str(args.replayed_at)
    fp = str(args.fingerprint) if args.fingerprint is not None else None
    if bool(args.apply):
        summary = replay_quarantine_frames(
            root,
            db_rel,
            catalog,
            replayed_at=rep_ts,
            error_fingerprint=fp,
        )
        _emit(stdout, summary.model_dump_json(indent=2))
        return 0

    pending = query_pending_malformed(root, db_rel, error_fingerprint=fp)
    outcomes = [catalog.ingest_frame(held.frame, validated_at=rep_ts) for held in pending]
    healed = [
        res.core_event.core_uuid for res in outcomes if isinstance(res, ValidatedCoreEnvelope)
    ]
    promoted_qa = sum(1 for res in outcomes if isinstance(res, QaSentinelQuarantine))
    preview = QuarantineReplaySummary(
        attempted_count=len(pending),
        healed_count=len(healed),
        promoted_qa_count=promoted_qa,
        remaining_malformed_count=len(pending) - len(healed) - promoted_qa,
        healed_core_uuids=tuple(healed),
    )
    _emit(stdout, preview.model_dump_json(indent=2))
    return 0


def _handle_fuse(args: argparse.Namespace, root: Path, stdout: io.TextIOBase) -> int:
    spec_target = ContainedPath.from_parts(root, str(args.spec_rel))
    spec = LifecycleFusionSpec.model_validate_json(read_bounded_text(spec_target))
    events = query_validated_envelopes(root, str(args.db_rel))
    fused = fuse_lifecycle_events(events, spec)
    if bool(args.apply):
        persist_fused_lifecycles(root, str(args.db_rel), fused)
    rec_c = sum(1 for r in fused if r.verdict == "reconciled")
    mis_c = sum(1 for r in fused if r.verdict == "conservation_mismatch")
    inc_c = sum(1 for r in fused if r.verdict == "incomplete_lifecycle")
    report = CliFusionResult(
        dry_run=not bool(args.apply),
        components_evaluated=len(fused),
        reconciled_count=rec_c,
        mismatch_count=mis_c,
        incomplete_count=inc_c,
    )
    _emit(stdout, report.model_dump_json(indent=2))
    return 0


def _dispatch_cli(
    args: argparse.Namespace,
    root: Path,
    injected_catalog: SchemaCatalog | None,
    stdout: io.TextIOBase,
) -> int:
    if args.command == "mcp":
        mcp_root = args.mcp_root if args.mcp_root is not None else root
        allow_pkgs = (
            tuple(str(p) for p in args.allow_discover_pkgs)
            if args.allow_discover_pkgs is not None
            else None
        )
        run_alloy_mcp_stdio(
            workspace_root=mcp_root,
            catalog=injected_catalog,
            allowed_discover_packages=allow_pkgs,
        )
        return 0
    if args.command == "seal":
        audit = seal_alloy_workspace(
            root,
            charter_rel=str(args.charter),
            dossier_rel=str(args.dossier),
            blueprint_rel=str(args.blueprint),
        )
        _emit(stdout, audit.to_markdown())
        return 0
    if args.command == "fuse":
        return _handle_fuse(args, root, stdout)

    active_cat = _resolve_cli_catalog(injected_catalog, args.discover_pkgs)
    if args.command == "compile-contracts":
        return _handle_compile_contracts(args, root, active_cat, stdout)
    if args.command == "ingest":
        return _handle_ingest(args, root, active_cat, stdout)
    return _handle_replay(args, root, active_cat, stdout)


@jezz_callable
def run_alloy_cli(
    argv: CliArgvSeq,
    *,
    stdout: GuardedStream,
    stderr: GuardedStream,
    workspace_root: Path | None = None,
    catalog: GuardedSchemaCatalog | None = None,
) -> CliExitCode:
    """Execute an Alloy CLI command with stream injection and dry-run gating (INV-007)."""
    root = workspace_root.resolve() if workspace_root is not None else Path.cwd().resolve()
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2

    try:
        rc = _dispatch_cli(args, root, catalog, stdout)
    except (
        FileNotFoundError,
        ImportError,
        ValidationError,
        ValueError,
        TypeError,
        OSError,
    ) as exc:
        _emit(stderr, f"alloy error: {exc}")
        return 1
    return 0 if rc == 0 else 1


@jezz_callable
def main() -> None:
    """Console script entrypoint for Alloy CLI."""
    out_stream = sys.stdout if isinstance(sys.stdout, io.TextIOBase) else io.StringIO()
    err_stream = sys.stderr if isinstance(sys.stderr, io.TextIOBase) else io.StringIO()
    rc = run_alloy_cli(tuple(sys.argv[1:64]), stdout=out_stream, stderr=err_stream)
    raise SystemExit(rc)
