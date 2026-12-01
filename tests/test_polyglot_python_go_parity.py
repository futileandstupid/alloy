"""Cross-language Python <-> Go byte-identical conformance across 5 schemas (INV-009)."""

import json
import shutil
import subprocess
from pathlib import Path

from alloy.domain import (
    MalformedQuarantine,
    QaSentinelQuarantine,
    SchemaCatalog,
    StreamDisposition,
    StreamDriftProfiler,
    ValidatedCoreEnvelope,
    fuse_lifecycle_events,
)
from tests.schemas.edge_models import ALL_FIVE_EDGE_MODELS, AUTO_LOAN_FUSION_SPEC
from tests.synthesizer import synthesize_five_schema_conformance_corpus

_VALIDATED_AT = "2026-04-15T16:00:00.000Z"


def _invoke_go_batch_eval(repo_root: Path, request_json: str) -> dict[str, object]:
    go_bin = shutil.which("go") or "go"
    proc = subprocess.run(
        [go_bin, "run", "./cmd/alloy-go", "eval-batch"],
        input=request_json,
        capture_output=True,
        text=True,
        cwd=str(repo_root),
        timeout=30,
        check=True,
    )
    parsed = json.loads(proc.stdout)
    assert isinstance(parsed, dict)
    return parsed


def _assert_disposition_parity(
    py_disp: StreamDisposition,
    go_disp: dict[str, object],
) -> None:
    assert py_disp.lane.value == go_disp["lane"]
    py_trace = json.loads(py_disp.trace.model_dump_json())
    go_trace = go_disp["trace"]
    assert isinstance(go_trace, dict)
    assert py_trace["coercions_applied"] == go_trace["coercions_applied"]
    assert py_trace["archived_extra_fields"] == go_trace["archived_extra_fields"]

    if isinstance(py_disp, ValidatedCoreEnvelope):
        assert py_disp.wire_sha256 == go_disp["wire_sha256"]
        assert py_disp.ingested_at == go_disp["ingested_at"]
        go_ev = go_disp["core_event"]
        assert isinstance(go_ev, dict)
        assert json.loads(py_disp.core_event.model_dump_json()) == go_ev
    elif isinstance(py_disp, QaSentinelQuarantine):
        assert py_disp.error_fingerprint == go_disp["error_fingerprint"]
        assert py_disp.schema_version == go_disp["schema_version"]
    else:
        assert isinstance(py_disp, MalformedQuarantine)
        assert py_disp.failure_code.value == go_disp["failure_code"]
        assert py_disp.error_fingerprint == go_disp["error_fingerprint"]


def test_python_and_go_byte_identical_conformance_five_schemas() -> None:
    """INV-009: Python and Go emit byte-identical JCS payloads, hashes, UUIDs, health, & fusion."""
    repo_root = Path(__file__).resolve().parents[1]
    catalog = SchemaCatalog.from_models(ALL_FIVE_EDGE_MODELS)
    bundle = catalog.compile_bundle()
    corpus = synthesize_five_schema_conformance_corpus(seed=20260415)

    request_payload = json.dumps(
        {
            "bundle": json.loads(bundle.model_dump_json()),
            "frames": [json.loads(f.model_dump_json()) for f in corpus],
            "validated_at": _VALIDATED_AT,
            "fusion_spec": json.loads(AUTO_LOAN_FUSION_SPEC.model_dump_json()),
        },
        ensure_ascii=False,
    )
    go_out = _invoke_go_batch_eval(repo_root, request_payload)

    py_dispositions = [catalog.ingest_frame(f, _VALIDATED_AT) for f in corpus]
    go_dispositions = go_out["dispositions"]
    assert isinstance(go_dispositions, list)
    assert len(py_dispositions) == len(go_dispositions)

    for py_d, go_d in zip(py_dispositions, go_dispositions, strict=True):
        assert isinstance(go_d, dict)
        _assert_disposition_parity(py_d, go_d)

    py_events = [d.core_event for d in py_dispositions if isinstance(d, ValidatedCoreEnvelope)]
    py_fused = [
        json.loads(rec.model_dump_json())
        for rec in fuse_lifecycle_events(py_events, AUTO_LOAN_FUSION_SPEC)
    ]
    assert py_fused == go_out["fused"]

    go_health_list = go_out["health"]
    assert isinstance(go_health_list, list)
    go_health_by_route = {
        (h["event_source"], h["event_discriminator"]): h
        for h in go_health_list
        if isinstance(h, dict)
    }
    for contract in bundle.contracts:
        route = (contract.event_source, contract.event_discriminator)
        route_items = [
            d
            for f, d in zip(corpus, py_dispositions, strict=True)
            if (f.event_source, f.event_discriminator) == route
        ]
        if not route_items:
            continue
        py_snap = StreamDriftProfiler(contract).evaluate_batch(route_items)
        go_snap = go_health_by_route[route]
        assert py_snap.frames_processed == go_snap["frames_processed"]
        assert py_snap.validated_bps == go_snap["validated_bps"]
        assert py_snap.qa_quarantine_bps == go_snap["qa_quarantine_bps"]
        assert py_snap.malformed_quarantine_bps == go_snap["malformed_quarantine_bps"]
        assert py_snap.coerced_field_count == go_snap["coerced_field_count"]
        assert py_snap.archived_extra_field_count == go_snap["archived_extra_field_count"]
