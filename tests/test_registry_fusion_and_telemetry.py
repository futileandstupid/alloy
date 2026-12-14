"""Verification for SchemaCatalog discovery, Union-Find fusion, and drift (INV-003..005)."""

import importlib.metadata
import json
import sys
import types
from dataclasses import dataclass
from typing import ClassVar

import pytest
from jezz.guards import STRICT_FROZEN_CONFIG, IdentifierStr
from pydantic import BaseModel

from alloy.domain import (
    CoreRecord,
    FailureCode,
    FusionVerdict,
    MalformedQuarantine,
    ProposalKind,
    SchemaCatalog,
    StreamDriftProfiler,
    UtcIsoTimestampStr,
    ValidatedCoreEnvelope,
    compile_contract_bundle,
    frame_raw_wire,
    fuse_lifecycle_events,
)
from tests.schemas.edge_models import (
    ALL_FIVE_EDGE_MODELS,
    AUTO_LOAN_FUSION_SPEC,
    QaPollutedCardAuthEvent,
    ScheduledPaymentEvent,
)
from tests.synthesizer import synthesize_five_schema_conformance_corpus

_VALIDATED_AT = "2026-04-15T15:00:00.000Z"


@dataclass(frozen=True)
class _FakeEntryPoint:
    payload: object

    def load(self) -> object:
        return self.payload


def test_schema_catalog_discovery_di_and_bundle_export(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """INV-003: Discover concrete CoreRecord subclasses, skip abstract, and export contracts."""
    discovered = SchemaCatalog.discover(
        package_names=("tests.schemas",),
        entry_point_group=None,
    )
    injected = SchemaCatalog.from_models(ALL_FIVE_EDGE_MODELS)
    assert discovered.routes() == injected.routes()
    assert len(discovered.routes()) == 5

    monkeypatch.setattr(
        importlib.metadata,
        "entry_points",
        lambda group: (
            _FakeEntryPoint(ScheduledPaymentEvent),
            _FakeEntryPoint(ALL_FIVE_EDGE_MODELS),
        ),
    )
    ep_catalog = SchemaCatalog.discover(package_names=(), entry_point_group="alloy.streams")
    assert len(ep_catalog.routes()) >= 5

    bundle = compile_contract_bundle(discovered)
    assert len(bundle.contracts) == 5

    frame = frame_raw_wire(
        "loan_servicer",
        "payment.scheduled",
        json.dumps(
            {
                "loan_id": "LN-99",
                "sched_id": "SCH-99",
                "direction": "Debit Payment",
                "amt": "$200.00",
                "ccy": "USD",
                "autopay": 1,
                "payer_name": "Jane Doe",
                "scheduled_date": "2026-04-15",
            }
        ),
        _VALIDATED_AT,
    )
    disp = discovered.ingest_frame(frame, validated_at=_VALIDATED_AT)
    assert isinstance(disp, ValidatedCoreEnvelope)
    hydrated = discovered.hydrate(disp.core_event)
    assert isinstance(hydrated, ScheduledPaymentEvent)
    assert hydrated.scheduled_minor == 20_000

    class _DuplicateScheduled(CoreRecord, BaseModel):
        model_config = STRICT_FROZEN_CONFIG
        __event_source__: ClassVar[str] = "loan_servicer"
        __event_discriminator__: ClassVar[str] = "payment.scheduled"
        dup_id: IdentifierStr

    with pytest.raises(ValueError, match="Duplicate"):
        SchemaCatalog.from_models((ScheduledPaymentEvent, _DuplicateScheduled))


def test_transitive_union_find_fusion_and_minor_unit_conservation() -> None:
    """INV-004: Stitch multi-hop lifecycles across non-overlapping join keys & verify delta."""
    catalog = SchemaCatalog.from_models(ALL_FIVE_EDGE_MODELS)
    corpus = synthesize_five_schema_conformance_corpus(seed=42)
    core_events = [
        disp.core_event
        for frame in corpus
        if isinstance(disp := catalog.ingest_frame(frame, _VALIDATED_AT), ValidatedCoreEnvelope)
        and disp.core_event.event_source in {"loan_servicer", "clearing_gateway", "core_ledger"}
    ]

    forward = fuse_lifecycle_events(core_events, AUTO_LOAN_FUSION_SPEC)
    reversed_run = fuse_lifecycle_events(tuple(reversed(core_events)), AUTO_LOAN_FUSION_SPEC)
    assert forward == reversed_run

    by_loan = {
        next((k.value for k in rec.correlation_keys if k.namespace == "loan_account_id"), ""): rec
        for rec in forward
    }
    reconciled_3hop = by_loan["LN-5001"]
    assert reconciled_3hop.verdict == FusionVerdict.RECONCILED
    assert reconciled_3hop.expected_minor == 125_050
    assert reconciled_3hop.actual_minor == 125_050
    assert reconciled_3hop.delta_minor == 0
    assert len(reconciled_3hop.correlation_keys) == 3

    reconciled_adj = by_loan["LN-6002"]
    assert reconciled_adj.verdict == FusionVerdict.RECONCILED
    assert reconciled_adj.expected_minor == 80_000
    assert reconciled_adj.actual_minor == 80_000
    assert reconciled_adj.delta_minor == 0

    incomplete = by_loan["LN-7003"]
    assert incomplete.verdict == FusionVerdict.INCOMPLETE_LIFECYCLE
    assert "payment.settled" in incomplete.missing_discriminators


def test_drift_profiler_proposals_and_reservoir_bounds() -> None:
    """INV-005: Classify alias/new-enum/extra-field proposals without mutating contracts."""
    catalog = SchemaCatalog.from_models((QaPollutedCardAuthEvent,))
    contract = catalog.resolve_contract("card_switch", "card.authorized")
    assert contract is not None
    before_json = contract.model_dump_json()

    frames = []
    for idx in range(4):
        frames.append(
            frame_raw_wire(
                "card_switch",
                "card.authorized",
                json.dumps(
                    {
                        "auth_id": f"AUTH-OK-{idx}",
                        "channel": "WEB",
                        "authorized_minor": 1500,
                        "card_present": False,
                        "source_event_at": "2026-04-15T12:00:00.000Z",
                        "issuer_risk_score": 88,
                    }
                ),
                _VALIDATED_AT,
            )
        )
        frames.append(
            frame_raw_wire(
                "card_switch",
                "card.authorized",
                json.dumps(
                    {
                        "auth_id": f"AUTH-NEW-{idx}",
                        "channel": "TAP_TO_PAY",
                        "authorized_minor": 1500,
                        "card_present": True,
                        "source_event_at": "2026-04-15T12:00:00.000Z",
                    }
                ),
                _VALIDATED_AT,
            )
        )
        frames.append(
            frame_raw_wire(
                "card_switch",
                "card.authorized",
                json.dumps(
                    {
                        "auth_id": f"AUTH-SIM-{idx}",
                        "channel": "Pos Chip Reader",
                        "authorized_minor": 1500,
                        "card_present": True,
                        "source_event_at": "2026-04-15T12:00:00.000Z",
                    }
                ),
                _VALIDATED_AT,
            )
        )

    dispositions = [catalog.ingest_frame(f, _VALIDATED_AT) for f in frames]
    profiler = StreamDriftProfiler(contract, reservoir_capacity=32, min_proposal_occurrences=3)
    snapshot = profiler.evaluate_batch(dispositions)

    kinds = {p.proposal_kind for p in snapshot.proposals}
    assert ProposalKind.PROPOSE_NEW_ENUM_MEMBER in kinds
    assert ProposalKind.PROPOSE_TIER1_ALIAS in kinds
    assert ProposalKind.PROPOSE_NEW_SUBCLASS_FIELD in kinds
    assert contract.model_dump_json() == before_json

    saturated = StreamDriftProfiler(contract, reservoir_capacity=8, min_proposal_occurrences=1)
    noisy = [
        catalog.ingest_frame(
            frame_raw_wire(
                "card_switch",
                "card.authorized",
                json.dumps(
                    {
                        "auth_id": f"NOISE-{i}",
                        "channel": f"RANDOM_TOKEN_{i}",
                        "authorized_minor": 100,
                        "card_present": True,
                        "source_event_at": "2026-04-15T12:00:00.000Z",
                    }
                ),
                _VALIDATED_AT,
            ),
            _VALIDATED_AT,
        )
        for i in range(20)
    ]
    sat_snap = saturated.evaluate_batch(noisy)
    assert len(sat_snap.proposals) == 0


def test_airlock_extra_bounds_depth_quarantine_and_scoped_discovery() -> None:
    """INV-301: Cap archived extras at 256, quarantine >64 depth, and scope discovery."""
    catalog = SchemaCatalog.from_models((ScheduledPaymentEvent,))
    nested_65 = "1"
    for _ in range(65):
        nested_65 = f"[{nested_65}]"

    deep_extra = frame_raw_wire(
        "loan_servicer",
        "payment.scheduled",
        f'{{"deep_extra": {nested_65}}}',
        _VALIDATED_AT,
    )
    deep_disp = catalog.ingest_frame(deep_extra, _VALIDATED_AT)
    assert isinstance(deep_disp, MalformedQuarantine)
    assert deep_disp.failure_code == FailureCode.MALFORMED_JSON_FRAME

    deep_decl = frame_raw_wire(
        "loan_servicer",
        "payment.scheduled",
        f'{{"payer_display_name": {nested_65}}}',
        _VALIDATED_AT,
    )
    assert isinstance(catalog.ingest_frame(deep_decl, _VALIDATED_AT), MalformedQuarantine)

    many_extras: dict[str, object] = {
        "loan_account_id": "LN-260",
        "schedule_ref_id": "SCH-260",
        "payment_direction": "DEBIT",
        "scheduled_minor": 500,
        "currency_code": "USD",
        "autopay_enabled": True,
        "payer_display_name": "Acme",
        "source_event_at": "2026-04-15T12:00:00.000Z",
        "": "blank_key_val",
    }
    for idx in range(260):
        many_extras[f"extra_{idx:03d}"] = idx
    many_frame = frame_raw_wire(
        "loan_servicer",
        "payment.scheduled",
        json.dumps(many_extras),
        _VALIDATED_AT,
    )
    capped_disp = catalog.ingest_frame(many_frame, _VALIDATED_AT)
    assert isinstance(capped_disp, ValidatedCoreEnvelope)
    assert len(capped_disp.trace.archived_extra_fields) == 256
    assert capped_disp.trace.archived_extra_fields[0].wire_key == "_"

    temp_mod = types.ModuleType("_transient_evolved_pkg")
    cls_body = {
        "__module__": "_transient_evolved_pkg",
        "__annotations__": {
            "__event_source__": ClassVar[str],
            "__event_discriminator__": ClassVar[str],
            "loan_account_id": IdentifierStr,
            "source_event_at": UtcIsoTimestampStr,
        },
        "model_config": STRICT_FROZEN_CONFIG,
        "__event_source__": "loan_servicer",
        "__event_discriminator__": "payment.scheduled",
    }
    evolved_cls = type("TransientScheduledV2", (CoreRecord, BaseModel), cls_body)
    temp_mod.__dict__["TransientScheduledV2"] = evolved_cls
    sys.modules["_transient_evolved_pkg"] = temp_mod
    try:
        empty_cat = SchemaCatalog.discover(package_names=(), entry_point_group=None)
        assert empty_cat.routes() == ()
    finally:
        sys.modules.pop("_transient_evolved_pkg", None)
    clean_cat = SchemaCatalog.discover(package_names=("tests.schemas",), entry_point_group=None)
    assert len(clean_cat.routes()) == 5
