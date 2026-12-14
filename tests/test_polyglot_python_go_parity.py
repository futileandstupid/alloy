"""Cross-language Python <-> Go byte-identical conformance across 5 schemas (INV-009)."""

import json
import shutil
import subprocess
from enum import StrEnum
from pathlib import Path
from typing import Annotated, ClassVar

from jezz.guards import STRICT_FROZEN_CONFIG, ShortText
from pydantic import BaseModel, Field

from alloy.domain import (
    AlloyFieldMeta,
    CoreRecord,
    EnumAliasEntry,
    MalformedQuarantine,
    QaSentinelQuarantine,
    RawWireFrame,
    SchemaCatalog,
    StreamDisposition,
    StreamDriftProfiler,
    UtcIsoTimestampStr,
    ValidatedCoreEnvelope,
    encode_jcs_arbitrary,
    frame_raw_wire,
    fuse_lifecycle_events,
)
from tests.schemas.edge_models import (
    ALL_FIVE_EDGE_MODELS,
    AUTO_LOAN_FUSION_SPEC,
    ScheduledPaymentEvent,
)
from tests.synthesizer import synthesize_five_schema_conformance_corpus

_VALIDATED_AT = "2026-04-15T16:00:00.000Z"


class _ParityOptOutEvent(CoreRecord, BaseModel):
    model_config = STRICT_FROZEN_CONFIG
    __event_source__: ClassVar[str] = "clinical_lab"
    __event_discriminator__: ClassVar[str] = "assay.completed"
    __qa_sentinels__: ClassVar[tuple[str, ...]] = ()
    panel_code: ShortText
    source_event_at: UtcIsoTimestampStr


class _ParityDir(StrEnum):
    DEBIT = "DEBIT"


class _ParityPatternEvent(CoreRecord, BaseModel):
    model_config = STRICT_FROZEN_CONFIG
    __event_source__: ClassVar[str] = "pattern_src"
    __event_discriminator__: ClassVar[str] = "pattern.checked"
    direction: Annotated[
        _ParityDir,
        AlloyFieldMeta(
            enum_aliases=(EnumAliasEntry(alias_folded="Debit Payment", canonical_value="DEBIT"),),
        ),
    ]
    code_tag: Annotated[str, Field(min_length=4, max_length=10, pattern=r"^ACC-[0-9]+\z")]
    source_event_at: UtcIsoTimestampStr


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


def _invoke_go_jcs(repo_root: Path, raw_json: str) -> str:
    go_bin = shutil.which("go") or "go"
    proc = subprocess.run(
        [go_bin, "run", "./cmd/alloy-go", "jcs"],
        input=raw_json,
        capture_output=True,
        text=True,
        cwd=str(repo_root),
        timeout=30,
        check=True,
    )
    return proc.stdout.strip()


def _extract_go_diag_pairs(raw_diags: object) -> list[tuple[str, str]]:
    assert isinstance(raw_diags, list)
    pairs: list[tuple[str, str]] = []
    for item in raw_diags:
        assert isinstance(item, dict)
        pairs.append((str(item["field_name"]), str(item["failure_code"])))
    return sorted(pairs)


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
        py_diags = sorted((d.field_name, d.failure_code.value) for d in py_disp.diagnostics)
        assert py_diags == _extract_go_diag_pairs(go_disp["diagnostics"])
    else:
        assert isinstance(py_disp, MalformedQuarantine)
        assert py_disp.failure_code.value == go_disp["failure_code"]
        assert py_disp.error_fingerprint == go_disp["error_fingerprint"]
        py_diags = sorted((d.field_name, d.failure_code.value) for d in py_disp.diagnostics)
        assert py_diags == _extract_go_diag_pairs(go_disp["diagnostics"])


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


def test_python_and_go_full_uax15_nfc_and_rfc8785_float_parity() -> None:
    """INV-201: Full UAX #15 NFC + RFC 8785 float & NFC-key-collision parity across Python & Go."""
    repo_root = Path(__file__).resolve().parents[1]
    for sample in (
        {"x": 1000000.0},
        {"x": 1e20},
        {"x": 1e21},
        {"x": 1e-5},
        {"x": 1e-6},
        {"x": 1e-7},
        {"x": -1.25e-7},
        {"e\u0301": 1, "\u00e9": 2},
    ):
        raw = json.dumps(sample, ensure_ascii=False)
        assert encode_jcs_arbitrary(sample) == _invoke_go_jcs(repo_root, raw)

    catalog = SchemaCatalog.from_models((ScheduledPaymentEvent,))
    names = (
        "O\u0308sterreichische Post",
        "Mario Rossi\u0300",
        "A\u030angstro\u0308m Capital",
        "\u212bngstrom Labs",
        "a\u0323\u0302-reorder",
        "\u304b\u3099-dakuten",
        "\u1100\u1161\u11a8-hangul",
    )
    frames = [
        frame_raw_wire(
            "loan_servicer",
            "payment.scheduled",
            json.dumps(
                {
                    "loan_account_id": f"LN-NFC-{idx}",
                    "schedule_ref_id": f"SCH-NFC-{idx}",
                    "payment_direction": "DEBIT",
                    "scheduled_minor": 1000,
                    "currency_code": "USD",
                    "autopay_enabled": True,
                    "payer_display_name": name,
                    "source_event_at": "2026-04-15T12:00:00.000Z",
                    "extra_float": 1000000.0,
                },
                ensure_ascii=False,
            ),
            _VALIDATED_AT,
        )
        for idx, name in enumerate(names)
    ]
    req = json.dumps(
        {
            "bundle": json.loads(catalog.compile_bundle().model_dump_json()),
            "frames": [json.loads(f.model_dump_json()) for f in frames],
            "validated_at": _VALIDATED_AT,
        },
        ensure_ascii=False,
    )
    go_disps = _invoke_go_batch_eval(repo_root, req)["dispositions"]
    assert isinstance(go_disps, list)
    for frame, go_d in zip(frames, go_disps, strict=True):
        assert isinstance(go_d, dict)
        py_d = catalog.ingest_frame(frame, _VALIDATED_AT)
        assert isinstance(py_d, ValidatedCoreEnvelope)
        _assert_disposition_parity(py_d, go_d)


def _build_adversarial_parity_frames() -> tuple[SchemaCatalog, list[RawWireFrame]]:
    catalog = SchemaCatalog.from_models(
        (ScheduledPaymentEvent, _ParityOptOutEvent, _ParityPatternEvent)
    )
    nested_65 = "1"
    for _ in range(65):
        nested_65 = f"[{nested_65}]"
    many_extras: dict[str, object] = {
        "loan_account_id": 'LN-"QUOTE"\\1',
        "schedule_ref_id": "SCH-EXTRA",
        "payment_direction": "DEBIT",
        "scheduled_minor": 500,
        "currency_code": "USD",
        "autopay_enabled": True,
        "payer_display_name": "Acme",
        "source_event_at": "2026-04-15 13:15:00Z",
        "": "empty_extra",
    }
    for idx in range(260):
        many_extras[f"extra_{idx:03d}"] = idx
    ok_pat_raw = json.dumps(
        {
            "direction": "Debit Payment",
            "code_tag": "ACC-12",
            "source_event_at": "2026-04-15T12:00:00.000Z",
        }
    )
    bad_pat_raw = json.dumps(
        {
            "direction": "Debit Payment",
            "code_tag": "BAD-12",
            "source_event_at": "2026-04-15T12:00:00.000Z",
        }
    )
    frames: list[RawWireFrame] = [
        frame_raw_wire(
            "loan_servicer",
            "payment.scheduled",
            json.dumps(
                {
                    "loan_account_id": "",
                    "schedule_ref_id": "SCH-1",
                    "payment_direction": "DEBIT",
                    "scheduled_minor": 100,
                    "currency_code": "USD",
                    "autopay_enabled": True,
                    "payer_display_name": "X",
                    "source_event_at": "2026-04-15T12:00:00.000Z",
                }
            ),
            _VALIDATED_AT,
        ),
        frame_raw_wire(
            "loan_servicer",
            "payment.scheduled",
            json.dumps(
                {
                    "loan_account_id": "LN-CCY",
                    "schedule_ref_id": "SCH-CCY",
                    "payment_direction": "DEBIT",
                    "scheduled_minor": 100,
                    "currency_code": "A\u012a",
                    "autopay_enabled": True,
                    "payer_display_name": "X",
                    "source_event_at": "2026-04-15T12:00:00.000Z",
                },
                ensure_ascii=False,
            ),
            _VALIDATED_AT,
        ),
        frame_raw_wire(
            "loan_servicer",
            "payment.scheduled",
            json.dumps(many_extras),
            _VALIDATED_AT,
        ),
        frame_raw_wire(
            "loan_servicer",
            "payment.scheduled",
            f'{{"deep_extra": {nested_65}}}',
            _VALIDATED_AT,
        ),
        frame_raw_wire(
            "loan_servicer",
            "payment.scheduled",
            json.dumps(
                {
                    "loan_account_id": "test run 99",
                    "schedule_ref_id": "SCH-QA",
                    "payment_direction": "DEBIT",
                    "scheduled_minor": 100,
                    "currency_code": "USD",
                    "autopay_enabled": True,
                    "payer_display_name": "X",
                    "source_event_at": "2026-04-15T12:00:00.000Z",
                }
            ),
            _VALIDATED_AT,
        ),
        frame_raw_wire(
            "clinical_lab",
            "assay.completed",
            '{"panel_code":"test_panel_cbc","source_event_at":"2026-04-15T12:00:00.000Z"}',
            _VALIDATED_AT,
        ),
        frame_raw_wire("pattern_src", "pattern.checked", ok_pat_raw, _VALIDATED_AT),
        frame_raw_wire("pattern_src", "pattern.checked", bad_pat_raw, _VALIDATED_AT),
    ]
    for idx in range(33):
        frames.append(
            frame_raw_wire(
                "loan_servicer",
                "payment.scheduled",
                json.dumps(
                    {
                        "loan_account_id": "LN-SHARED",
                        "schedule_ref_id": "SCH-SHARED",
                        "payment_direction": "DEBIT",
                        "scheduled_minor": 100 + idx,
                        "currency_code": "USD",
                        "autopay_enabled": True,
                        "payer_display_name": f"Installment {idx}",
                        "source_event_at": f"2026-04-15T12:00:{idx:02d}.000Z",
                    }
                ),
                _VALIDATED_AT,
            )
        )
    return catalog, frames


def test_polyglot_fusion_key_dedup_and_tier1_tier2_contract_parity() -> None:
    """INV-203: >32-event fusion dedup, string bounds, space+Z ISO, ASCII currency, & extras."""
    repo_root = Path(__file__).resolve().parents[1]
    catalog, frames = _build_adversarial_parity_frames()

    req = json.dumps(
        {
            "bundle": json.loads(catalog.compile_bundle().model_dump_json()),
            "frames": [json.loads(f.model_dump_json()) for f in frames],
            "validated_at": _VALIDATED_AT,
            "fusion_spec": json.loads(AUTO_LOAN_FUSION_SPEC.model_dump_json()),
        },
        ensure_ascii=False,
    )
    go_out = _invoke_go_batch_eval(repo_root, req)
    go_disps = go_out["dispositions"]
    assert isinstance(go_disps, list) and len(go_disps) == len(frames)

    py_disps = [catalog.ingest_frame(f, _VALIDATED_AT) for f in frames]
    for py_d, go_d in zip(py_disps, go_disps, strict=True):
        assert isinstance(go_d, dict)
        _assert_disposition_parity(py_d, go_d)

    py_loan_events = [
        d.core_event
        for d in py_disps
        if isinstance(d, ValidatedCoreEnvelope) and d.core_event.event_source == "loan_servicer"
    ]
    all_validated_events = [d.core_event for d in py_disps if isinstance(d, ValidatedCoreEnvelope)]
    py_fused = [
        json.loads(rec.model_dump_json())
        for rec in fuse_lifecycle_events(all_validated_events, AUTO_LOAN_FUSION_SPEC)
    ]
    assert len(py_loan_events) == 34
    assert py_fused == go_out["fused"]
    shared_comp = next(
        c for c in py_fused if any(k["value"] == "LN-SHARED" for k in c["correlation_keys"])
    )
    assert len(shared_comp["correlation_keys"]) == 2
