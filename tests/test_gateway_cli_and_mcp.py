"""Verification for Alloy CLI, stdio MCP dry-run/apply gates, and workspace sealer (INV-007)."""

import asyncio
import importlib.util
import io
import json
import re
import shutil
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, ClassVar

import pytest
from jezz.agents import WorkspaceSandbox
from jezz.codes import GateAttestation, GateKind
from jezz.codes.polyglot_ir import InspectedUnit
from jezz.guards import STRICT_FROZEN_CONFIG, ContainedPath, IdentifierStr, read_bounded_text
from mcp import Client, MCPError
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel

from alloy.domain import (
    AlloyFieldMeta,
    CoreRecord,
    SchemaCatalog,
    UtcIsoTimestampStr,
    frame_raw_wire,
)
from alloy.gateway import build_alloy_mcp_server, run_alloy_cli, seal_alloy_workspace
from alloy.persistence import persist_disposition_batch
from tests.schemas.edge_models import ALL_FIVE_EDGE_MODELS, AUTO_LOAN_FUSION_SPEC
from tests.synthesizer import synthesize_five_schema_conformance_corpus


class _ReplayMode(StrEnum):
    LIVE = "LIVE"


class _ReplayNoQaV1(CoreRecord, BaseModel):
    model_config = STRICT_FROZEN_CONFIG
    __event_source__: ClassVar[str] = "svc"
    __event_discriminator__: ClassVar[str] = "ev.v1"
    __qa_sentinels__: ClassVar[tuple[str, ...]] = ()
    tag: Annotated[IdentifierStr, AlloyFieldMeta(check_qa_sentinel=False)]
    mode: _ReplayMode
    source_event_at: UtcIsoTimestampStr


class _ReplayWithQaV2(CoreRecord, BaseModel):
    model_config = STRICT_FROZEN_CONFIG
    __event_source__: ClassVar[str] = "svc"
    __event_discriminator__: ClassVar[str] = "ev.v1"
    tag: IdentifierStr
    mode: _ReplayMode
    source_event_at: UtcIsoTimestampStr


@dataclass(frozen=True)
class _FailingGateRunner:
    failure_summary: str = "Simulated dynamic suite failure"

    def run_gates(
        self,
        sandbox: WorkspaceSandbox,
        units: Sequence[InspectedUnit],
    ) -> tuple[GateAttestation, ...]:
        _ = sandbox, units
        return (
            GateAttestation(
                gate_kind=GateKind.DYNAMIC_SUITE,
                tool_name="pytest",
                passed=False,
                exit_code=1,
                checks_executed=1,
                duration_ms=1.0,
                peak_memory_kb=1024,
                summary=self.failure_summary,
            ),
        )


def _write_sample_inputs(root: Path) -> None:
    frames = synthesize_five_schema_conformance_corpus(seed=7)
    lines = [f.model_dump_json() for f in frames]
    (root / "frames.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (root / "fusion_spec.json").write_text(
        AUTO_LOAN_FUSION_SPEC.model_dump_json(indent=2),
        encoding="utf-8",
    )
    (root / "pyproject.toml").write_text(
        '[tool.alloy]\nallowed_discover_packages = ["tests.schemas"]\n',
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
        (
            '{"auth_id":"AUTH-MCP","channel":"WEB","authorized_minor":100,'
            '"card_present":true,"source_event_at":"2026-04-15T12:00:00.000Z"}'
        ),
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


async def _probe_mcp_allowlist(tmp_path: Path) -> tuple[bool, int, int]:
    default_srv = build_alloy_mcp_server(workspace_root=tmp_path, catalog=None)
    rejected = False
    async with Client(default_srv) as client:
        try:
            res = await client.call_tool(
                "alloy_compile_contracts",
                {"discover_package": "_untrusted_mcp_pkg"},
            )
            rejected = bool(res.is_error)
        except (MCPError, ToolError) as exc:
            rejected = len(str(exc)) > 0

    if not rejected:
        return False, 0, 0

    explicit_srv = build_alloy_mcp_server(
        workspace_root=tmp_path,
        catalog=None,
        allowed_discover_packages=("tests.schemas",),
    )
    async with Client(explicit_srv) as client:
        ok_res = await client.call_tool(
            "alloy_compile_contracts",
            {"discover_package": "tests.schemas"},
        )
        assert isinstance(ok_res.structured_content, dict)
        ok_contracts = ok_res.structured_content["contracts"]
        assert isinstance(ok_contracts, list)

        iso_res = await client.call_tool(
            "alloy_compile_contracts",
            {"discover_package": "alloy"},
        )
        assert isinstance(iso_res.structured_content, dict)
        iso_contracts = iso_res.structured_content["contracts"]
        assert isinstance(iso_contracts, list)
        return True, len(ok_contracts), len(iso_contracts)


def test_mcp_readonly_discovery_enforces_package_allowlist_and_route_isolation(
    tmp_path: Path,
) -> None:
    """INV-102: Reject unallowlisted MCP discover_package before import and isolate routes."""
    marker = ContainedPath.from_parts(tmp_path, "side_effect.txt").resolved_path
    pkg_dir = ContainedPath.from_parts(tmp_path, "_untrusted_mcp_pkg").resolved_path
    pkg_dir.mkdir(parents=True, exist_ok=True)
    init_file = ContainedPath.from_parts(pkg_dir, "__init__.py").resolved_path
    init_file.write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('RAN', encoding='utf-8')\n",
        encoding="utf-8",
    )
    entry = str(tmp_path)
    sys.path.insert(0, entry)
    try:
        rejected, ok_count, iso_count = asyncio.run(_probe_mcp_allowlist(tmp_path))
    finally:
        if entry in sys.path:
            sys.path.remove(entry)
        sys.modules.pop("_untrusted_mcp_pkg", None)
    assert rejected
    assert not marker.exists()
    assert ok_count == 5
    assert iso_count == 0


async def _run_mcp_dry_replay(ws: Path, catalog: SchemaCatalog) -> dict[str, object]:
    srv = build_alloy_mcp_server(workspace_root=ws, catalog=catalog)
    async with Client(srv) as client:
        res = await client.call_tool(
            "alloy_replay_quarantine",
            {"db_rel_path": "qa_promo.db", "apply": False},
        )
        assert isinstance(res.structured_content, dict)
        return res.structured_content


def test_dry_run_replay_qa_promotion_parity_and_cli_importerror_handling(
    tmp_path: Path,
) -> None:
    """INV-303: Dry-run replay counts promoted QA frames and CLI catches ImportError."""
    v1_cat = SchemaCatalog.from_models((_ReplayNoQaV1,))
    v2_cat = SchemaCatalog.from_models((_ReplayWithQaV2,))
    wire = frame_raw_wire(
        "svc",
        "ev.v1",
        '{"tag":"DUMMY","mode":"UNMODELED","source_event_at":"2026-04-15T12:00:00.000Z"}',
        "2026-04-15T12:00:00.000Z",
    )
    persist_disposition_batch(
        tmp_path,
        "qa_promo.db",
        (v1_cat.ingest_frame(wire, "2026-04-15T12:00:00.000Z"),),
    )

    rc_dry, out_dry = _run_cli_capture(
        ("replay-quarantine", "--db", "qa_promo.db"),
        tmp_path,
        v2_cat,
    )
    assert rc_dry == 0
    dry_cli = json.loads(out_dry)
    assert dry_cli["promoted_qa_count"] == 1
    assert dry_cli["remaining_malformed_count"] == 0

    dry_mcp = asyncio.run(_run_mcp_dry_replay(tmp_path, v2_cat))
    assert dry_mcp["promoted_qa_count"] == 1
    assert dry_mcp["remaining_malformed_count"] == 0

    rc_app, out_app = _run_cli_capture(
        ("replay-quarantine", "--db", "qa_promo.db", "--apply"),
        tmp_path,
        v2_cat,
    )
    assert rc_app == 0
    assert json.loads(out_app) == dry_cli

    err_buf = io.StringIO()
    rc_imp = run_alloy_cli(
        ("compile-contracts", "--discover", "nonexistent_package_inv303"),
        stdout=io.StringIO(),
        stderr=err_buf,
        workspace_root=tmp_path,
    )
    assert rc_imp == 1
    assert "alloy error:" in err_buf.getvalue()


def _copy_alloy_workspace_to_sandbox(repo_root: Path, dst_root: Path) -> None:
    for rel_dir in ("src", "tests", "internal", "pkg", "cmd", ".github"):
        src_dir = ContainedPath.from_parts(repo_root, rel_dir).resolved_path
        for item in sorted(src_dir.rglob("*")):
            if item.is_dir() or "__pycache__" in item.parts:
                continue
            rel = "/".join((rel_dir, *item.relative_to(src_dir).parts))
            target = ContainedPath.from_parts(dst_root, rel).resolved_path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)
    for top in ("pyproject.toml", "go.mod", "charter.json", "README.md"):
        shutil.copy2(
            ContainedPath.from_parts(repo_root, top).resolved_path,
            ContainedPath.from_parts(dst_root, top).resolved_path,
        )
    copied_test = ContainedPath.from_parts(
        dst_root,
        "tests/test_gateway_cli_and_mcp.py",
    ).resolved_path
    raw_src = copied_test.read_text(encoding="utf-8")
    marker = "\n\ndef test_alloy_seal_cli_seals_blueprint_and_dossier("
    if marker in raw_src:
        copied_test.write_text(raw_src.split(marker, maxsplit=1)[0] + "\n", encoding="utf-8")


def test_seal_alloy_workspace_rejects_failing_suites_and_tampered_charter_seal(
    tmp_path: Path,
) -> None:
    """INV-401: seal_alloy_workspace verifies charter_seal and fails closed on gate failure."""
    repo_root = Path(__file__).resolve().parents[1]
    tampered_ws = ContainedPath.from_parts(tmp_path, "tampered_ws").resolved_path
    tampered_ws.mkdir(parents=True, exist_ok=True)
    _copy_alloy_workspace_to_sandbox(repo_root, tampered_ws)

    charter_cp = ContainedPath.from_parts(tampered_ws, "charter.json")
    charter_obj = json.loads(read_bounded_text(charter_cp))
    charter_obj["vision"] = "Tampered charter vision text without cryptographic reseal."
    charter_obj["charter_seal"] = "sha256:" + ("0" * 64)
    charter_cp.resolved_path.write_text(json.dumps(charter_obj, indent=2), encoding="utf-8")

    with pytest.raises(ValueError):
        seal_alloy_workspace(tampered_ws)

    failed_ws = ContainedPath.from_parts(tmp_path, "failed_ws").resolved_path
    failed_ws.mkdir(parents=True, exist_ok=True)
    _copy_alloy_workspace_to_sandbox(repo_root, failed_ws)
    with pytest.raises(ValueError, match="gate"):
        seal_alloy_workspace(failed_ws, gate_runner=_FailingGateRunner())
    assert not ContainedPath.from_parts(failed_ws, "dossier.json").resolved_path.exists()


def test_readme_quickstart_executes_and_ci_covers_all_contract_symbols(
    tmp_path: Path,
) -> None:
    """INV-402: README Python quickstart runs cleanly and jbc-gate.yml proves all 7 kernels."""
    repo_root = Path(__file__).resolve().parents[1]
    readme_text = read_bounded_text(ContainedPath.from_parts(repo_root, "README.md"))
    py_blocks = re.findall(r"```python\n(.*?)```", readme_text, flags=re.DOTALL)
    assert py_blocks

    snippet_path = ContainedPath.from_parts(tmp_path, "readme_quickstart.py").resolved_path
    snippet_path.write_text(py_blocks[0], encoding="utf-8")
    spec = importlib.util.spec_from_file_location("_readme_quickstart_check", snippet_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    wf_text = read_bounded_text(
        ContainedPath.from_parts(repo_root, ".github/workflows/jbc-gate.yml")
    )
    assert 'prove: "require-deductive"' in wf_text
    for symbol in (
        "CheckConservationDelta",
        "SumDecomposedMinorUnits",
        "clamp_reservoir_capacity",
        "compute_lane_bps",
        "conservation_delta_minor",
        "sum_decomposed_minor_units",
        "verify_minor_unit_conservation",
    ):
        assert f"--symbol {symbol} --require-deductive" in wf_text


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
