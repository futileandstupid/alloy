"""Property and unit verification for Tier 0-2 airlock, JCS, and CoreEvent (INV-001, INV-002)."""

import json
from enum import StrEnum
from typing import Annotated, ClassVar

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from jezz.guards import STRICT_FROZEN_CONFIG, IdentifierStr, ShortText
from pydantic import BaseModel, Field, ValidationError

from alloy.domain import (
    DEFAULT_QA_SENTINELS,
    AlloyFieldMeta,
    CoreEvent,
    CoreRecord,
    EnumAliasEntry,
    FieldKind,
    MalformedQuarantine,
    QaSentinelQuarantine,
    RawWireFrame,
    SchemaCatalog,
    UtcIsoTimestampStr,
    ValidatedCoreEnvelope,
    clamp_reservoir_capacity,
    compile_dataset_contract,
    compute_lane_bps,
    conservation_delta_minor,
    encode_jcs_arbitrary,
    frame_raw_wire,
    fuse_lifecycle_events,
    is_qa_sentinel_token,
    sum_decomposed_minor_units,
)
from tests.schemas.edge_models import (
    ALL_FIVE_EDGE_MODELS,
    AUTO_LOAN_FUSION_SPEC,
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

_ARBITRARY_JSON_VALUE = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-1_000_000, max_value=1_000_000)
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=24),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=12), children, max_size=4)
    ),
    max_leaves=16,
)


class _LabOptOutEvent(CoreRecord, BaseModel):
    model_config = STRICT_FROZEN_CONFIG
    __event_source__: ClassVar[str] = "clinical_lab"
    __event_discriminator__: ClassVar[str] = "assay.completed"
    __qa_sentinels__: ClassVar[tuple[str, ...]] = ()
    panel_code: ShortText
    source_event_at: UtcIsoTimestampStr


class _AliasDir(StrEnum):
    DEBIT = "DEBIT"


class _HumanAliasEvent(CoreRecord, BaseModel):
    model_config = STRICT_FROZEN_CONFIG
    __event_source__: ClassVar[str] = "alias_src"
    __event_discriminator__: ClassVar[str] = "alias.checked"
    direction: Annotated[
        _AliasDir,
        AlloyFieldMeta(
            enum_aliases=(EnumAliasEntry(alias_folded="Debit Payment", canonical_value="DEBIT"),),
        ),
    ]
    tag_code: Annotated[str, Field(min_length=3, max_length=12, pattern=r"^TAG-[0-9]+$")]
    source_event_at: UtcIsoTimestampStr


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


def test_qa_sentinel_opt_out_separator_parity_and_enum_alias_folding() -> None:
    """INV-103: Empty QA opt-out returns False, separators match uniformly, and aliases fold."""
    assert is_qa_sentinel_token("test_panel_cbc", ()) is False
    assert is_qa_sentinel_token("qa-approved", ()) is False

    lab_cat = SchemaCatalog.from_models((_LabOptOutEvent,))
    opt_frame = frame_raw_wire(
        "clinical_lab",
        "assay.completed",
        '{"panel_code":"test_panel_cbc","source_event_at":"2026-04-15T12:00:00.000Z"}',
        _VALIDATED_AT,
    )
    assert isinstance(lab_cat.ingest_frame(opt_frame, _VALIDATED_AT), ValidatedCoreEnvelope)

    for sep in ("_", "-", " ", ".", "/"):
        assert is_qa_sentinel_token(f"test{sep}run{sep}99", DEFAULT_QA_SENTINELS) is True
        assert is_qa_sentinel_token(f"qa{sep}run{sep}99", DEFAULT_QA_SENTINELS) is True
    assert is_qa_sentinel_token("testing", DEFAULT_QA_SENTINELS) is False
    assert is_qa_sentinel_token("qatar", DEFAULT_QA_SENTINELS) is False

    alias_entry = EnumAliasEntry(alias_folded="Debit Payment", canonical_value="DEBIT")
    assert alias_entry.alias_folded == "debitpayment"
    alias_cat = SchemaCatalog.from_models((_HumanAliasEvent,))
    alias_raw = json.dumps(
        {
            "direction": "Debit Payment",
            "tag_code": "TAG-42",
            "source_event_at": "2026-04-15T12:00:00.000Z",
        }
    )
    alias_frame = frame_raw_wire("alias_src", "alias.checked", alias_raw, _VALIDATED_AT)
    assert isinstance(alias_cat.ingest_frame(alias_frame, _VALIDATED_AT), ValidatedCoreEnvelope)


def test_rfc8785_es6_floats_nfc_key_dedup_and_fusion_many_events() -> None:
    """INV-202: RFC 8785 floats, NFC key dedup, exported string specs, and >32-event fusion."""
    assert encode_jcs_arbitrary(1000000.0) == "1000000"
    assert encode_jcs_arbitrary(1e20) == "100000000000000000000"
    assert encode_jcs_arbitrary(1e21) == "1e+21"
    assert encode_jcs_arbitrary(1e-5) == "0.00001"
    assert encode_jcs_arbitrary(1e-6) == "0.000001"
    assert encode_jcs_arbitrary(1e-7) == "1e-7"
    assert encode_jcs_arbitrary(-1.25e-7) == "-1.25e-7"
    assert encode_jcs_arbitrary({"e\u0301": 1, "\u00e9": 2}) == '{"\u00e9":2}'

    sched_contract = compile_dataset_contract(ScheduledPaymentEvent)
    by_name = {f.field_name: f for f in sched_contract.fields}
    assert by_name["loan_account_id"].min_length == 1
    assert by_name["loan_account_id"].max_length == 256
    assert by_name["payer_display_name"].max_length == 1024

    alias_contract = compile_dataset_contract(_HumanAliasEvent)
    tag_spec = next(f for f in alias_contract.fields if f.field_name == "tag_code")
    assert (tag_spec.min_length, tag_spec.max_length, tag_spec.pattern) == (3, 12, r"^TAG-[0-9]+$")

    cat = SchemaCatalog.from_models((ScheduledPaymentEvent,))
    events = []
    for idx in range(33):
        raw = json.dumps(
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
        )
        disp = cat.ingest_frame(
            frame_raw_wire("loan_servicer", "payment.scheduled", raw, _VALIDATED_AT),
            _VALIDATED_AT,
        )
        assert isinstance(disp, ValidatedCoreEnvelope)
        events.append(disp.core_event)
    fused = fuse_lifecycle_events(events, AUTO_LOAN_FUSION_SPEC)
    assert len(fused) == 1 and len(fused[0].correlation_keys) == 2


@settings(max_examples=40, deadline=None)
@given(obj=st.dictionaries(st.text(max_size=16), _ARBITRARY_JSON_VALUE, max_size=20))
def test_property_airlock_never_raises_on_arbitrary_json_objects(
    obj: dict[str, object],
) -> None:
    """INV-301 property: Arbitrary JSON objects route to one of the 3 lanes without raising."""
    catalog = SchemaCatalog.from_models((ScheduledPaymentEvent,))
    frame = frame_raw_wire(
        "loan_servicer",
        "payment.scheduled",
        json.dumps(obj),
        _VALIDATED_AT,
    )
    disp = catalog.ingest_frame(frame, validated_at=_VALIDATED_AT)
    assert isinstance(disp, ValidatedCoreEnvelope | QaSentinelQuarantine | MalformedQuarantine)
