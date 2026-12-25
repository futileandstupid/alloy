"""Deterministic self-sealer generating and refreshing Alloy's blueprint.json and dossier.json."""

from pathlib import Path
from typing import Annotated, Final

from jezz.agents import DynamicGatePort, PolyglotSubprocessGateRunner, WorkspaceSandbox
from jezz.behaviors import build_greenfield_contract_first_graph
from jezz.codes import (
    CertificateOfOccupancy,
    CodePermit,
    GateAttestation,
    InspectionReport,
    build_workspace_inspector,
    compute_units_digest,
    discover_workspace_units,
    issue_certificate,
)
from jezz.codes.blueprint import BlueprintGraph, extract_blueprint
from jezz.codes.blueprint_lvs import verify_blueprint_lvs
from jezz.codes.polyglot_ir import InspectedUnit
from jezz.codes.smt import prove_workspace_contracts
from jezz.guards import (
    ContainedPath,
    IdentifierStr,
    InstanceGuard,
    jezz_callable,
    read_bounded_text,
)
from jezz.methodology import (
    DomainInvariant,
    DossierAuditReport,
    EngineeringDossier,
    EngineeringMandate,
    ModuleWriteScope,
    ProjectCharter,
    audit_pce_dossier,
)

type GuardedGateRunner = Annotated[DynamicGatePort, InstanceGuard(DynamicGatePort)]

_CHARTER_INVARIANTS: Final[tuple[DomainInvariant, ...]] = (
    DomainInvariant(
        invariant_id="INV-001",
        statement=(
            "Every RawWireFrame maps to exactly one ValidatedCoreEnvelope, "
            "QaSentinelQuarantine, or MalformedQuarantine with preserved wire_sha256, "
            "ingested_at, and deterministic error_fingerprint."
        ),
        verification_symbol="test_property_three_lane_airlock_total_conservation",
    ),
    DomainInvariant(
        invariant_id="INV-002",
        statement=(
            "CoreRecord subclasses enforce STRICT_FROZEN_CONFIG, SchemaVer versioning, "
            "RFC 8785 JCS + Unicode NFC canonical payload serialization, and lossless "
            "to_core_event and from_core_event roundtrips."
        ),
        verification_symbol="test_property_core_event_jcs_roundtrip_and_metamorphic_invariance",
    ),
    DomainInvariant(
        invariant_id="INV-003",
        statement=(
            "SchemaCatalog discovers concrete CoreRecord descendants across packages and "
            "entry points while skipping abstract intermediates, rejecting collisions, "
            "hydrating CoreEvent polymorphically, and exporting DatasetContractBundle JSON."
        ),
        verification_symbol="test_schema_catalog_discovery_di_and_bundle_export",
    ),
    DomainInvariant(
        invariant_id="INV-004",
        statement=(
            "Union-Find transitive CorrelationKey resolution correlates multi-hop events "
            "across non-overlapping intermediate keys and verifies Z3-proved integer "
            "minor-unit conservation."
        ),
        verification_symbol="test_transitive_union_find_fusion_and_minor_unit_conservation",
    ),
    DomainInvariant(
        invariant_id="INV-005",
        statement=(
            "Bounded top-K drift profiling classifies novel enum tokens and archived extra "
            "fields into SchemaEvolutionProposal candidates without mutating canonical "
            "schemas in memory."
        ),
        verification_symbol="test_drift_profiler_proposals_and_reservoir_bounds",
    ),
    DomainInvariant(
        invariant_id="INV-006",
        statement=(
            "Transactional SQLite persistence stores 3-lane dispositions, health snapshots, "
            "and drift proposals with parameterized SQL and heals MalformedQuarantine via "
            "replay-quarantine while preserving Tier 0 ingested_at."
        ),
        verification_symbol="test_sqlite_persistence_and_quarantine_replay_self_healing",
    ),
    DomainInvariant(
        invariant_id="INV-007",
        statement=(
            "Alloy CLI and stdio MCP server accept injected SchemaCatalog targets, default "
            "to dry-run inspection, and gate sink writes on explicit apply authorization."
        ),
        verification_symbol="test_cli_and_mcp_dry_run_and_apply_gate",
    ),
    DomainInvariant(
        invariant_id="INV-008",
        statement=(
            "Go DatasetContractBundle engine enforces DisallowUnknownFields, explicit "
            "Validate contracts, generic ToCoreEvent and FromCoreEvent roundtrips, and "
            "zero runtime Python dependency."
        ),
        verification_symbol="TestGoEngineContractDecodeAndGenericRoundtrip",
    ),
    DomainInvariant(
        invariant_id="INV-009",
        statement=(
            "Python Pydantic v2 and Go pkg/alloy produce byte-identical RFC 8785 JCS "
            "payloads, content_hash, UUIDv5 core_uuid, error_fingerprint, Union-Find "
            "fusion verdicts, and health metrics across all 5 adversarial test schemas."
        ),
        verification_symbol="test_python_and_go_byte_identical_conformance_five_schemas",
    ),
)


def _classify_scope_bucket(rel_path: str) -> str:
    if rel_path.endswith(".go") or rel_path == "tests/test_polyglot_python_go_parity.py":
        return "scope_go_runtime"
    if rel_path.startswith("src/alloy/persistence/") or rel_path in {
        "tests/test_bedrock_persistence.py",
        "tests/test_persistence_and_replay.py",
    }:
        return "scope_py_persistence"
    if (
        rel_path.startswith("src/alloy/gateway/")
        or rel_path == "src/alloy/__main__.py"
        or rel_path == "tests/test_gateway_cli_and_mcp.py"
    ):
        return "scope_py_gateway"
    return "scope_py_domain"


def _build_consolidated_mandate(
    units: tuple[InspectedUnit, ...],
) -> EngineeringMandate:
    buckets: dict[str, set[str]] = {
        "scope_py_domain": set(),
        "scope_py_persistence": set(),
        "scope_py_gateway": set(),
        "scope_go_runtime": set(),
    }
    for unit in units:
        buckets[_classify_scope_bucket(unit.file_path)].add(unit.file_path)

    scopes = (
        ModuleWriteScope(
            scope_id="scope_py_domain",
            owned_files=frozenset(buckets["scope_py_domain"]),
            contract_symbols=(
                "canonicalize_jcs_payload",
                "sum_decomposed_minor_units",
                "conservation_delta_minor",
                "CoreEvent",
                "CoreRecord",
                "SchemaCatalog",
                "fuse_lifecycle_events",
                "StreamDriftProfiler",
            ),
        ),
        ModuleWriteScope(
            scope_id="scope_py_persistence",
            owned_files=frozenset(buckets["scope_py_persistence"]),
            contract_symbols=(
                "BedrockPersistenceStore",
                "persist_bedrock_disposition_batch",
                "replay_bedrock_quarantine_frames",
                "persist_disposition_batch",
                "replay_quarantine_frames",
                "persist_health_snapshot",
                "append_jsonl_dispositions",
            ),
            depends_on=frozenset({"scope_py_domain"}),
        ),
        ModuleWriteScope(
            scope_id="scope_py_gateway",
            owned_files=frozenset(buckets["scope_py_gateway"]),
            contract_symbols=("run_alloy_cli", "build_alloy_mcp_server", "seal_alloy_workspace"),
            depends_on=frozenset({"scope_py_persistence"}),
        ),
        ModuleWriteScope(
            scope_id="scope_go_runtime",
            owned_files=frozenset(buckets["scope_go_runtime"]),
            contract_symbols=(
                "CanonicalizeJCS",
                "ParseContractBundleJSON",
                "IngestWireFrame",
                "CheckConservationDelta",
                "FuseLifecycleEvents",
            ),
        ),
    )
    active_scopes = tuple(s for s in scopes if s.owned_files)
    return EngineeringMandate(
        mandate_id="MND-ALLOY-V010",
        title="Alloy v0.1.0 Polyglot Stream Purification, CoreEvent, and Lifecycle Fusion",
        objective=(
            "Deliver domain-isolated Python 3.14 + Go 1.23+ 4-tier airlock, CoreEvent JCS "
            "roundtrips, SchemaCatalog DI/discovery, Union-Find fusion, and drift replay."
        ),
        invariants=_CHARTER_INVARIANTS,
        write_scopes=active_scopes,
    )


def _run_verified_gates(
    resolved_root: Path,
    units: tuple[InspectedUnit, ...],
    gate_runner: DynamicGatePort | None,
) -> tuple[GateAttestation, ...]:
    active_runner: DynamicGatePort = (
        gate_runner
        if gate_runner is not None
        else PolyglotSubprocessGateRunner(timeout_sec=120.0, max_memory_kb=2_097_152)
    )
    sandbox = WorkspaceSandbox(resolved_root, frozenset(u.file_path for u in units))
    attestations = active_runner.run_gates(sandbox, units)
    if not attestations:
        msg = "Cannot seal Alloy workspace: dynamic gate runner produced zero attestations."
        raise ValueError(msg)
    failed = [
        f"{att.tool_name}(exit={att.exit_code}): {att.summary[:200]}"
        for att in attestations
        if not att.passed
    ]
    if failed:
        joined = "; ".join(failed)
        msg = f"Cannot seal Alloy workspace with failing verification gate(s): {joined}"
        raise ValueError(msg)
    return attestations


def _verify_and_issue_occupancy(
    resolved_root: Path,
    units: tuple[InspectedUnit, ...],
    permit: CodePermit,
    gate_runner: DynamicGatePort | None,
) -> tuple[InspectionReport, BlueprintGraph, CertificateOfOccupancy]:
    attestations = _run_verified_gates(resolved_root, units, gate_runner)
    inspector = build_workspace_inspector(resolved_root, units)
    final_rep = inspector.inspect_final(
        units,
        permit=permit,
        attestations=attestations,
    )
    if not final_rep.is_occupiable:
        tail = final_rep.to_markdown()[-1200:]
        msg = f"Cannot seal Alloy workspace with RED_TAG violations:\n{tail}"
        raise ValueError(msg)

    bp = extract_blueprint(units, title="futileandstupid/alloy", profile=permit.profile)
    lvs_rep = verify_blueprint_lvs(bp, bp, units=units)
    if not lvs_rep.is_lvs_clean:
        msg = f"Blueprint LVS check failed:\n{lvs_rep.to_markdown()[:800]}"
        raise ValueError(msg)

    smt_rep = prove_workspace_contracts(units)
    if smt_rep.has_failures or smt_rep.proved_deductive_count < 1:
        msg = "Polyglot Z3 SMT contract verification failed or lacked deductive proofs."
        raise ValueError(msg)

    cert = issue_certificate(
        final_rep,
        artifact_digest=compute_units_digest(units),
        blueprint_netlist_digest=bp.netlist_digest,
        smt_proof_digest=smt_rep.proof_digest,
        proved_deductive_count=smt_rep.proved_deductive_count,
    )
    return final_rep, bp, cert


@jezz_callable
def seal_alloy_workspace(
    workspace_root: Path,
    *,
    charter_rel: IdentifierStr = "charter.json",
    dossier_rel: IdentifierStr = "dossier.json",
    blueprint_rel: IdentifierStr = "blueprint.json",
    gate_runner: GuardedGateRunner | None = None,
) -> DossierAuditReport:
    """Extract polyglot blueprint.json and seal dossier.json to OCCUPANCY_SEALED."""
    resolved_root = workspace_root.resolve()
    charter_path = ContainedPath.from_parts(resolved_root, charter_rel)
    dossier_path = ContainedPath.from_parts(resolved_root, dossier_rel)
    blueprint_path = ContainedPath.from_parts(resolved_root, blueprint_rel)

    charter = ProjectCharter.model_validate_json(read_bounded_text(charter_path))
    if charter.charter_id != "CHR-ALLOY-01":
        msg = f"Invalid or unrecognized Alloy charter_id '{charter.charter_id}' at '{charter_rel}'."
        raise ValueError(msg)

    units = discover_workspace_units(resolved_root)
    if not units:
        msg = f"No governed source units discovered under '{resolved_root}'."
        raise ValueError(msg)

    permit = CodePermit.full_book("PERMIT-ALLOY-V010")
    final_rep, bp, cert = _verify_and_issue_occupancy(resolved_root, units, permit, gate_runner)
    dossier = EngineeringDossier(
        mandate=_build_consolidated_mandate(units),
        permit=permit,
        behavior_graph=build_greenfield_contract_first_graph(),
        mutated_files=frozenset(u.file_path for u in units),
        ratchet_scoped=False,
        require_smt_verification=True,
        target_blueprint=bp,
        inspection_report=final_rep,
        certificate=cert,
    )
    audit = audit_pce_dossier(dossier, units)
    if not audit.is_occupancy_sealed:
        msg = f"PCE dossier audit failed:\n{audit.to_markdown()[:800]}"
        raise ValueError(msg)

    blueprint_path.resolved_path.write_text(bp.model_dump_json(indent=2) + "\n", encoding="utf-8")
    dossier_path.resolved_path.write_text(
        dossier.model_dump_json(indent=2) + "\n",
        encoding="utf-8",
    )
    return audit
