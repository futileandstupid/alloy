"""Property and unit verification for Tier 0-2 airlock, JCS, and CoreEvent (INV-001, INV-002)."""

import json
from typing import ClassVar

import pytest
from hypothesis import given, settings
from jezz.guards import STRICT_FROZEN_CONFIG, IdentifierStr
from pydantic import BaseModel, Field, ValidationError

from alloy.domain import (
    AlloyFieldMeta,
    CoreEvent,
    CoreRecord,
    FieldKind,
    MalformedQuarantine,
    QaSentinelQuarantine,
    RawWireFrame,
    SchemaCatalog,
    UtcIsoTimestampStr,
    ValidatedCoreEnvelope,
    clamp_reservoir_capacity,
    compute_lane_bps,
    conservation_delta_minor,
    encode_jcs_arbitrary,
    frame_raw_wire,
    sum_decomposed_minor_units,
)
from tests.schemas.edge_models import (
    ALL_FIVE_EDGE_MODELS,
    AbstractLedgerEvent,
    ClearingHouseEvent,
    PaymentDirection,
    ReversalAdjustmentEvent,
    ScheduledPaymentEvent,
)
from tests.synthesizer import (
    arbitrary_hostile_wire_frame_strategy,
    scheduled_payment_seed_strategy,
)

_VALIDATED_AT = "2026-04-15T12:10:00.000Z"


@settings(max_examples=60, deadline=None)
@given(frame=arbitrary_hostile_wire_frame_strategy())
def test_property_three_lane_airlock_total_conservation(frame: RawWireFrame) -> None:
    """INV-001: Every RawWireFrame maps to 1 lane preserving wire_sha256 and ingested_at."""
    catalog = SchemaCatalog.from_models(ALL_FIVE_EDGE_MODELS)
    disp = catalog.ingest_frame(frame, validated_at=_VALIDATED_AT)

    lane_hits = (
        isinstance(disp, ValidatedCoreEnvelope),
        isinstance(disp, QaSentinelQuarantine),
        isinstance(disp, MalformedQuarantine),
    )
    assert sum(1 for hit in lane_hits if hit) == 1

    if isinstance(disp, ValidatedCoreEnvelope):
        assert disp.wire_sha256 == frame.wire_sha256
        assert disp.ingested_at == frame.ingested_at
        assert disp.core_event.core_validated_at == _VALIDATED_AT
    else:
        assert disp.frame.wire_sha256 == frame.wire_sha256
        assert disp.frame.ingested_at == frame.ingested_at
        repeat = catalog.ingest_frame(frame, validated_at=_VALIDATED_AT)
        assert not isinstance(repeat, ValidatedCoreEnvelope)
        assert disp.error_fingerprint == repeat.error_fingerprint


@settings(max_examples=50, deadline=None)
@given(pair=scheduled_payment_seed_strategy())
def test_property_core_event_jcs_roundtrip_and_metamorphic_invariance(
    pair: tuple[RawWireFrame, RawWireFrame],
) -> None:
    """INV-002: Hostile perturbations normalize to byte-identical JCS payloads & roundtrip."""
    clean_frame, perturbed_frame = pair
    catalog = SchemaCatalog.from_models((ScheduledPaymentEvent,))

    clean_disp = catalog.ingest_frame(clean_frame, validated_at=_VALIDATED_AT)
    pert_disp = catalog.ingest_frame(perturbed_frame, validated_at=_VALIDATED_AT)
    assert isinstance(clean_disp, ValidatedCoreEnvelope)
    assert isinstance(pert_disp, ValidatedCoreEnvelope)

    clean_ev = clean_disp.core_event
    pert_ev = pert_disp.core_event
    assert clean_ev.payload == pert_ev.payload
    assert clean_ev.content_hash == pert_ev.content_hash
    assert clean_ev.core_uuid == pert_ev.core_uuid
    assert len(pert_disp.trace.archived_extra_fields) == 2

    rehydrated = ScheduledPaymentEvent.from_core_event(pert_ev)
    assert rehydrated.to_core_event() == pert_ev
    assert ScheduledPaymentEvent.from_core_json(pert_ev.model_dump_json()) == rehydrated


def test_core_event_tamper_and_schema_ver_guards() -> None:
    """Verify CoreEvent tamper seals, abstract guards, and SchemaVer major mismatch rejection."""
    rec = ScheduledPaymentEvent(
        loan_account_id="LN-101",
        schedule_ref_id="SCH-202",
        payment_direction=PaymentDirection.DEBIT,
        scheduled_minor=125050,
        currency_code="USD",
        autopay_enabled=True,
        payer_display_name="AT&T Café",
        source_event_at="2026-04-15T00:00:00.000Z",
        core_validated_at=_VALIDATED_AT,
    )
    ev = rec.to_core_event()
    assert '"payer_display_name":"AT&T Café"' in ev.payload

    with pytest.raises(ValidationError):
        CoreEvent(
            core_uuid=ev.core_uuid,
            content_hash=ev.content_hash,
            schema_version=ev.schema_version,
            core_validated_at=ev.core_validated_at,
            source_event_at=ev.source_event_at,
            event_discriminator=ev.event_discriminator,
            event_source=ev.event_source,
            correlation_keys=ev.correlation_keys,
            payload='{"tampered":true}',
        )

    v2_event = CoreEvent(
        core_uuid=ev.core_uuid,
        content_hash=ev.content_hash,
        schema_version="2-0-0",
        core_validated_at=ev.core_validated_at,
        source_event_at=ev.source_event_at,
        event_discriminator=ev.event_discriminator,
        event_source=ev.event_source,
        correlation_keys=ev.correlation_keys,
        payload=ev.payload,
    )
    with pytest.raises(ValueError, match="SchemaVer"):
        ScheduledPaymentEvent.from_core_event(v2_event)

    with pytest.raises(ValueError, match="Stream mismatch"):
        ClearingHouseEvent.from_core_event(ev)

    with pytest.raises(ValueError, match="abstract"):
        AbstractLedgerEvent.from_core_event(ev)


def test_primitives_and_subclass_contract_guards() -> None:
    """Verify primitive Z3-proved helpers, surrogate/float guards, and subclass registration."""
    assert clamp_reservoir_capacity(2) == 8
    assert clamp_reservoir_capacity(99999) == 4096
    assert compute_lane_bps(0, 0) == 0
    assert compute_lane_bps(25, 100) == 2500
    assert conservation_delta_minor(1000, 1250) == 250
    assert sum_decomposed_minor_units(1000, 200, 50) == 1250

    escaped = encode_jcs_arbitrary({"ctrl": '\b\t\n\f\r"\\\x01', "zero": -0.0, "int_f": 5.0})
    assert escaped == '{"ctrl":"\\b\\t\\n\\f\\r\\"\\\\\\u0001","int_f":5,"zero":0}'

    with pytest.raises(ValueError, match="surrogate"):
        encode_jcs_arbitrary("bad-\ud800-surrogate")

    with pytest.raises(ValueError, match="NaN and Infinity"):
        encode_jcs_arbitrary(float("nan"))

    with pytest.raises(TypeError, match="__event_source__"):

        class _InvalidStreamModel(CoreRecord, BaseModel):
            model_config = STRICT_FROZEN_CONFIG
            __event_source__: ClassVar[str] = ""
            __event_discriminator__: ClassVar[str] = ""
            item_id: IdentifierStr

        assert _InvalidStreamModel is not None


def test_airlock_coercer_error_branches_and_tier2_rejection() -> None:
    """Exercise hostile coercer rejection branches and Tier 2 strict schema quarantine."""
    catalog = SchemaCatalog.from_models(ALL_FIVE_EDGE_MODELS)
    bad_payloads = (
        ("loan_servicer", "payment.scheduled", "{}"),
        (
            "loan_servicer",
            "payment.scheduled",
            json.dumps(
                {
                    "loan_account_id": 123,
                    "schedule_ref_id": "S1",
                    "payment_direction": 99,
                    "scheduled_minor": "bad_money",
                    "currency_code": "U1",
                    "autopay_enabled": 9,
                    "payer_display_name": [],
                    "source_event_at": "not-a-date",
                    "extra_list": [1, 2.5, None, {"nested": True}],
                }
            ),
        ),
        (
            "clearing_gateway",
            "payment.cleared",
            json.dumps(
                {
                    "schedule_ref_id": "S1",
                    "ach_trace_id": "T1",
                    "clearing_rail": "WIRE",
                    "cleared_minor": -50,
                    "batch_sequence": "not_int",
                    "source_event_at": -99,
                }
            ),
        ),
    )
    for src, disc, raw in bad_payloads:
        disp = catalog.ingest_frame(frame_raw_wire(src, disc, raw, _VALIDATED_AT), _VALIDATED_AT)
        assert isinstance(disp, MalformedQuarantine)

    neg_frame = frame_raw_wire(
        "core_ledger",
        "payment.adjusted",
        json.dumps(
            {
                "entry_id": "E1",
                "op_code": "OP",
                "adj_trace": "ACH-1",
                "reason_code": "NSF Return",
                "adj_amt": "-$12.50",
                "adjusted_at": "2026-04-15T12:00:00.000Z",
            }
        ),
        _VALIDATED_AT,
    )
    neg_disp = catalog.ingest_frame(neg_frame, _VALIDATED_AT)
    assert isinstance(neg_disp, ValidatedCoreEnvelope)
    assert '"adjustment_minor":-1250' in neg_disp.core_event.payload
    assert isinstance(catalog.hydrate(neg_disp.core_event), ReversalAdjustmentEvent)

    class _StrictLengthEvent(CoreRecord, BaseModel):
        model_config = STRICT_FROZEN_CONFIG
        __event_source__: ClassVar[str] = "strict_src"
        __event_discriminator__: ClassVar[str] = "strict.checked"
        code_tag: str = Field(min_length=5, max_length=10)
        source_event_at: UtcIsoTimestampStr = Field(
            json_schema_extra={"alloy": True},
        )

    strict_cat = SchemaCatalog.from_models((_StrictLengthEvent,))
    short_tag_frame = frame_raw_wire(
        "strict_src",
        "strict.checked",
        '{"code_tag":"ab","source_event_at":"2026-04-15T12:00:00.000Z"}',
        _VALIDATED_AT,
    )
    t2_disp = strict_cat.ingest_frame(short_tag_frame, _VALIDATED_AT)
    assert isinstance(t2_disp, MalformedQuarantine)
    assert t2_disp.failure_code == "tier2_schema_rejection"
    assert AlloyFieldMeta(kind=FieldKind.STRING).kind == FieldKind.STRING
