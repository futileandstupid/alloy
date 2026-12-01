"""Verification for Alloy CLI, stdio MCP dry-run/apply gates, and workspace sealer (INV-007)."""

import asyncio
import io
import json
import shutil
from pathlib import Path

from jezz.guards import ContainedPath
from mcp import Client

from alloy.domain import SchemaCatalog, frame_raw_wire
from alloy.gateway import build_alloy_mcp_server, run_alloy_cli
from tests.schemas.edge_models import ALL_FIVE_EDGE_MODELS, AUTO_LOAN_FUSION_SPEC
from tests.synthesizer import synthesize_five_schema_conformance_corpus


def _write_sample_inputs(root: Path) -> None:
    frames = synthesize_five_schema_conformance_corpus(seed=7)
    lines = [f.model_dump_json() for f in frames]
    (root / "frames.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (root / "fusion_spec.json").write_text(
        AUTO_LOAN_FUSION_SPEC.model_dump_json(indent=2),
        encoding="utf-8",
    )


def _run_cli_capture(
    argv: tuple[str, ...],
    root: Path,
    catalog: SchemaCatalog,
) -> tuple[int, str]:
    out = io.StringIO()
    err = io.StringIO()
    rc = run_alloy_cli(
        argv,
        stdout=out,
        stderr=err,
        workspace_root=root,
        catalog=catalog,
    )
    return rc, out.getvalue()


async def _exercise_mcp_client(tmp_path: Path, catalog: SchemaCatalog) -> None:
    mcp_server = build_alloy_mcp_server(workspace_root=tmp_path, catalog=catalog)
    sample_frame = frame_raw_wire(
        "card_switch",
        "card.authorized",
        '{"auth_id":"AUTH-MCP","channel":"WEB","authorized_minor":100,"card_present":true,"source_event_at":"2026-04-15T12:00:00.000Z"}',
        "2026-04-15T12:00:00.000Z",
    )
    async with Client(mcp_server) as client:
        listed = await client.list_tools()
        assert len(listed.tools) == 4

        comp_res = await client.call_tool("alloy_compile_contracts", {})
        assert comp_res.structured_content is not None

        prev_res = await client.call_tool(
            "alloy_preview_wire_frame",
            {
                "event_source": sample_frame.event_source,
                "event_discriminator": sample_frame.event_discriminator,
                "raw_payload": sample_frame.raw_payload,
            },
        )
        assert prev_res.structured_content is not None
        prev_disp = prev_res.structured_content["disposition"]
        assert isinstance(prev_disp, dict) and prev_disp["lane"] == "validated"

        dry_res = await client.call_tool(
            "alloy_ingest_batch",
            {"frames_rel_path": "frames.jsonl", "db_rel_path": "mcp.db"},
        )
        assert not (tmp_path / "mcp.db").exists()
        assert dry_res.structured_content is not None
        assert dry_res.structured_content["dry_run"] is True

        app_res = await client.call_tool(
            "alloy_ingest_batch",
            {"frames_rel_path": "frames.jsonl", "db_rel_path": "mcp.db", "apply": True},
        )
        assert (tmp_path / "mcp.db").is_file()
        assert app_res.structured_content is not None
        assert app_res.structured_content["dry_run"] is False

        rep_preview = await client.call_tool(
            "alloy_replay_quarantine",
            {"db_rel_path": "mcp.db", "apply": False},
        )
        assert rep_preview.structured_content is not None
        assert rep_preview.structured_content["attempted_count"] >= 1

        rep_apply = await client.call_tool(
            "alloy_replay_quarantine",
            {"db_rel_path": "mcp.db", "apply": True},
        )
        assert rep_apply.structured_content is not None

    disc_server = build_alloy_mcp_server(workspace_root=tmp_path, catalog=None)
    async with Client(disc_server) as client:
        disc_comp = await client.call_tool(
            "alloy_compile_contracts",
            {"discover_package": "tests.schemas"},
        )
        assert disc_comp.structured_content is not None


def test_cli_and_mcp_dry_run_and_apply_gate(tmp_path: Path) -> None:
    """INV-007: CLI and MCP default to dry-run and write SQLite only when apply is passed."""
    _write_sample_inputs(tmp_path)
    catalog = SchemaCatalog.from_models(ALL_FIVE_EDGE_MODELS)

    rc_comp, comp_out = _run_cli_capture(
        ("compile-contracts", "--output", "bundle.json"),
        tmp_path,
        catalog,
    )
    assert rc_comp == 0
    assert (tmp_path / "bundle.json").is_file()
    assert '"bundle_version": "1-0-0"' in comp_out

    rc_dry, dry_out = _run_cli_capture(
        ("ingest", "--frames", "frames.jsonl", "--db", "cli.db"),
        tmp_path,
        catalog,
    )
    assert rc_dry == 0
    assert not (tmp_path / "cli.db").exists()
    assert json.loads(dry_out)["dry_run"] is True

    rc_app, app_out = _run_cli_capture(
        ("ingest", "--frames", "frames.jsonl", "--db", "cli.db", "--apply"),
        tmp_path,
        catalog,
    )
    assert rc_app == 0
    assert (tmp_path / "cli.db").is_file()
    assert json.loads(app_out)["dry_run"] is False

    rc_fuse, fuse_out = _run_cli_capture(
        ("fuse", "--db", "cli.db", "--spec", "fusion_spec.json", "--apply"),
        tmp_path,
        catalog,
    )
    assert rc_fuse == 0
    assert json.loads(fuse_out)["reconciled_count"] >= 2

    rc_rep_dry, rep_dry_out = _run_cli_capture(
        ("replay-quarantine", "--db", "cli.db"),
        tmp_path,
        catalog,
    )
    assert rc_rep_dry == 0
    assert json.loads(rep_dry_out)["attempted_count"] >= 1

    rc_rep_app, rep_app_out = _run_cli_capture(
        ("replay-quarantine", "--db", "cli.db", "--apply"),
        tmp_path,
        catalog,
    )
    assert rc_rep_app == 0
    assert json.loads(rep_app_out)["attempted_count"] >= 1

    rc_bad, _ = _run_cli_capture(("ingest", "--frames", "missing.jsonl"), tmp_path, catalog)
    assert rc_bad == 1

    asyncio.run(_exercise_mcp_client(tmp_path, catalog))


def _copy_alloy_workspace_to_sandbox(repo_root: Path, dst_root: Path) -> None:
    for rel_dir in ("src", "tests", "internal", "pkg", "cmd"):
        src_dir = ContainedPath.from_parts(repo_root, rel_dir).resolved_path
        for item in sorted(src_dir.rglob("*")):
            if item.is_dir() or "__pycache__" in item.parts:
                continue
            rel = "/".join((rel_dir, *item.relative_to(src_dir).parts))
            target = ContainedPath.from_parts(dst_root, rel).resolved_path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)
    for top in ("pyproject.toml", "go.mod", "charter.json"):
        shutil.copy2(
            ContainedPath.from_parts(repo_root, top).resolved_path,
            ContainedPath.from_parts(dst_root, top).resolved_path,
        )


def test_alloy_seal_cli_seals_blueprint_and_dossier(tmp_path: Path) -> None:
    """Verify 'alloy seal' extracts polyglot blueprint.json and seals OCCUPANCY_SEALED."""
    repo_root = Path(__file__).resolve().parents[1]
    sandbox = ContainedPath.from_parts(tmp_path, "alloy_seal_ws").resolved_path
    sandbox.mkdir(parents=True, exist_ok=True)
    _copy_alloy_workspace_to_sandbox(repo_root, sandbox)

    catalog = SchemaCatalog.from_models(ALL_FIVE_EDGE_MODELS)
    rc, out = _run_cli_capture(("seal",), sandbox, catalog)
    assert rc == 0
    assert "OCCUPANCY_SEALED" in out
    assert (sandbox / "blueprint.json").is_file()
    assert (sandbox / "dossier.json").is_file()
