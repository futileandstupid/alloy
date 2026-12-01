"""Five orthogonal adversarial CoreRecord stream schemas isolated outside src/alloy."""

from enum import StrEnum
from typing import Annotated, ClassVar, Final

from jezz.guards import STRICT_FROZEN_CONFIG, IdentifierStr, ShortText
from pydantic import BaseModel, Field

from alloy.domain.airlock import ConservationRuleSpec, EnumAliasEntry, FieldKind
from alloy.domain.core import AlloyFieldMeta, CoreRecord
from alloy.domain.fusion import LifecycleFusionSpec
from alloy.domain.primitives import MinorUnitsInt, UtcIsoTimestampStr


class PaymentDirection(StrEnum):
    """Canonical direction enum for scheduled loan payments."""

    DEBIT = "DEBIT"
    CREDIT = "CREDIT"


class ClearingRail(StrEnum):
    """Canonical interbank clearing network rail."""

    ACH_STANDARD = "ACH_STANDARD"
    ACH_SAME_DAY = "ACH_SAME_DAY"
    WIRE = "WIRE"


class AuthChannel(StrEnum):
    """Canonical card authorization entry channel."""

    POS_CHIP = "POS_CHIP"
    WEB = "WEB"
    RECURRING = "RECURRING"


class AdjustmentReason(StrEnum):
    """Canonical post-settlement ledger adjustment reason."""

    FEE_WAIVER = "FEE_WAIVER"
    NSF_CLAWBACK = "NSF_CLAWBACK"


class ScheduledPaymentEvent(CoreRecord, BaseModel):
    """Schema 1: Origination scheduled payment with lexical enum variants and string currency."""

    model_config = STRICT_FROZEN_CONFIG

    __event_source__: ClassVar[str] = "loan_servicer"
    __event_discriminator__: ClassVar[str] = "payment.scheduled"
    __schema_version__: ClassVar[str] = "1-0-0"

    loan_account_id: Annotated[
        IdentifierStr,
        AlloyFieldMeta(
            wire_aliases=("loan_id", "acct_no"),
            correlation_namespace="loan_account_id",
        ),
    ]
    schedule_ref_id: Annotated[
        IdentifierStr,
        AlloyFieldMeta(
            wire_aliases=("sched_id", "pmt_sched_id"),
            correlation_namespace="schedule_ref_id",
        ),
    ]
    payment_direction: Annotated[
        PaymentDirection,
        AlloyFieldMeta(
            wire_aliases=("direction", "txn_type"),
            enum_aliases=(
                EnumAliasEntry(alias_folded="debitpayment", canonical_value="DEBIT"),
                EnumAliasEntry(alias_folded="dr", canonical_value="DEBIT"),
                EnumAliasEntry(alias_folded="creditreversal", canonical_value="CREDIT"),
            ),
        ),
    ]
    scheduled_minor: Annotated[
        MinorUnitsInt,
        AlloyFieldMeta(
            kind=FieldKind.MINOR_UNITS,
            wire_aliases=("scheduled_amt", "amt"),
            currency_scale=2,
            min_int=0,
            max_int=1_000_000_000,
        ),
    ]
    currency_code: Annotated[
        IdentifierStr,
        AlloyFieldMeta(
            kind=FieldKind.CURRENCY_CODE,
            wire_aliases=("ccy",),
        ),
    ]
    autopay_enabled: Annotated[
        bool,
        AlloyFieldMeta(
            kind=FieldKind.BOOLEAN,
            wire_aliases=("is_autopay", "autopay"),
        ),
    ]
    payer_display_name: Annotated[
        ShortText,
        AlloyFieldMeta(
            wire_aliases=("payer_name",),
        ),
    ]
    source_event_at: Annotated[
        UtcIsoTimestampStr,
        AlloyFieldMeta(
            kind=FieldKind.UTC_TIMESTAMP,
            wire_aliases=("scheduled_date", "event_ts"),
        ),
    ]


class ClearingHouseEvent(CoreRecord, BaseModel):
    """Schema 2: Middle-hop clearing record bridging schedule_ref_id to ach_trace_id."""

    model_config = STRICT_FROZEN_CONFIG

    __event_source__: ClassVar[str] = "clearing_gateway"
    __event_discriminator__: ClassVar[str] = "payment.cleared"
    __schema_version__: ClassVar[str] = "1-0-0"

    schedule_ref_id: Annotated[
        IdentifierStr,
        AlloyFieldMeta(
            wire_aliases=("orig_sched_id",),
            correlation_namespace="schedule_ref_id",
        ),
    ]
    ach_trace_id: Annotated[
        IdentifierStr,
        AlloyFieldMeta(
            wire_aliases=("trace_no", "clearing_trace"),
            correlation_namespace="ach_trace_id",
        ),
    ]
    clearing_rail: Annotated[
        ClearingRail,
        AlloyFieldMeta(
            wire_aliases=("rail",),
            enum_aliases=(
                EnumAliasEntry(alias_folded="samedayach", canonical_value="ACH_SAME_DAY"),
                EnumAliasEntry(alias_folded="fedwire", canonical_value="WIRE"),
            ),
        ),
    ]
    cleared_minor: Annotated[
        MinorUnitsInt,
        AlloyFieldMeta(
            kind=FieldKind.MINOR_UNITS,
            wire_aliases=("clr_amount",),
            currency_scale=2,
            min_int=0,
            max_int=1_000_000_000,
        ),
    ]
    batch_sequence: Annotated[
        int,
        Field(ge=0, le=1_000_000),
        AlloyFieldMeta(
            kind=FieldKind.INTEGER,
            wire_aliases=("seq_num",),
            min_int=0,
            max_int=1_000_000,
        ),
    ]
    source_event_at: Annotated[
        UtcIsoTimestampStr,
        AlloyFieldMeta(
            kind=FieldKind.UTC_TIMESTAMP,
            wire_aliases=("cleared_ts",),
        ),
    ]


class SettlementSplitEvent(CoreRecord, BaseModel):
    """Schema 3: Terminal ledger split enforcing principal + interest + fee == total."""

    model_config = STRICT_FROZEN_CONFIG

    __event_source__: ClassVar[str] = "core_ledger"
    __event_discriminator__: ClassVar[str] = "payment.settled"
    __schema_version__: ClassVar[str] = "1-0-0"
    __conservation_rule__: ClassVar[ConservationRuleSpec | None] = ConservationRuleSpec(
        total_field="settled_total_minor",
        component_fields=("principal_minor", "interest_minor", "fee_minor"),
    )

    ach_trace_id: Annotated[
        IdentifierStr,
        AlloyFieldMeta(
            wire_aliases=("settlement_trace",),
            correlation_namespace="ach_trace_id",
        ),
    ]
    principal_minor: Annotated[
        MinorUnitsInt,
        AlloyFieldMeta(
            kind=FieldKind.MINOR_UNITS,
            wire_aliases=("prin_amt",),
            currency_scale=2,
            min_int=0,
            max_int=1_000_000_000,
        ),
    ]
    interest_minor: Annotated[
        MinorUnitsInt,
        AlloyFieldMeta(
            kind=FieldKind.MINOR_UNITS,
            wire_aliases=("int_amt",),
            currency_scale=2,
            min_int=0,
            max_int=1_000_000_000,
        ),
    ]
    fee_minor: Annotated[
        MinorUnitsInt,
        AlloyFieldMeta(
            kind=FieldKind.MINOR_UNITS,
            wire_aliases=("svc_fee",),
            currency_scale=2,
            min_int=0,
            max_int=1_000_000_000,
        ),
    ]
    settled_total_minor: Annotated[
        MinorUnitsInt,
        AlloyFieldMeta(
            kind=FieldKind.MINOR_UNITS,
            wire_aliases=("total_settled",),
            currency_scale=2,
            min_int=0,
            max_int=1_000_000_000,
        ),
    ]
    source_event_at: Annotated[
        UtcIsoTimestampStr,
        AlloyFieldMeta(
            kind=FieldKind.UTC_TIMESTAMP,
            wire_aliases=("posting_ts",),
        ),
    ]


class QaPollutedCardAuthEvent(CoreRecord, BaseModel):
    """Schema 4: Card switch stream prone to QA sentinels, optional fields, and enum drift."""

    model_config = STRICT_FROZEN_CONFIG

    __event_source__: ClassVar[str] = "card_switch"
    __event_discriminator__: ClassVar[str] = "card.authorized"
    __schema_version__: ClassVar[str] = "1-2-0"

    auth_id: Annotated[
        IdentifierStr,
        AlloyFieldMeta(
            wire_aliases=("authorization_id",),
            correlation_namespace="auth_id",
        ),
    ]
    channel: Annotated[
        AuthChannel,
        AlloyFieldMeta(
            wire_aliases=("entry_mode",),
            enum_aliases=(
                EnumAliasEntry(alias_folded="ecom", canonical_value="WEB"),
                EnumAliasEntry(alias_folded="chipandpin", canonical_value="POS_CHIP"),
            ),
        ),
    ]
    authorized_minor: Annotated[
        MinorUnitsInt,
        AlloyFieldMeta(
            kind=FieldKind.MINOR_UNITS,
            wire_aliases=("auth_amt",),
            currency_scale=2,
            min_int=0,
            max_int=1_000_000_000,
        ),
    ]
    card_present: Annotated[
        bool,
        AlloyFieldMeta(
            kind=FieldKind.BOOLEAN,
            wire_aliases=("cp_flag",),
        ),
    ]
    merchant_memo: Annotated[
        ShortText | None,
        AlloyFieldMeta(
            wire_aliases=("memo",),
            check_qa_sentinel=False,
        ),
    ] = None
    source_event_at: Annotated[
        UtcIsoTimestampStr,
        AlloyFieldMeta(
            kind=FieldKind.UTC_TIMESTAMP,
            wire_aliases=("auth_timestamp",),
        ),
    ]


class AbstractLedgerEvent(CoreRecord, BaseModel):
    """Abstract intermediate base verifying SchemaCatalog skips __alloy_abstract__ classes."""

    model_config = STRICT_FROZEN_CONFIG

    __alloy_abstract__: ClassVar[bool] = True

    ledger_entry_id: Annotated[
        IdentifierStr,
        AlloyFieldMeta(
            wire_aliases=("entry_id",),
        ),
    ]
    operator_code: Annotated[
        ShortText,
        AlloyFieldMeta(
            wire_aliases=("op_code",),
        ),
    ]


class ReversalAdjustmentEvent(AbstractLedgerEvent, BaseModel):
    """Schema 5: Concrete descendant of AbstractLedgerEvent carrying signed minor-unit deltas."""

    model_config = STRICT_FROZEN_CONFIG

    __event_source__: ClassVar[str] = "core_ledger"
    __event_discriminator__: ClassVar[str] = "payment.adjusted"
    __schema_version__: ClassVar[str] = "1-0-0"

    ach_trace_id: Annotated[
        IdentifierStr,
        AlloyFieldMeta(
            wire_aliases=("adj_trace",),
            correlation_namespace="ach_trace_id",
        ),
    ]
    adjustment_reason: Annotated[
        AdjustmentReason,
        AlloyFieldMeta(
            wire_aliases=("reason_code",),
            enum_aliases=(
                EnumAliasEntry(alias_folded="feewaiver", canonical_value="FEE_WAIVER"),
                EnumAliasEntry(alias_folded="nsfreturn", canonical_value="NSF_CLAWBACK"),
            ),
        ),
    ]
    adjustment_minor: Annotated[
        MinorUnitsInt,
        AlloyFieldMeta(
            kind=FieldKind.MINOR_UNITS,
            wire_aliases=("adj_amt",),
            currency_scale=2,
            min_int=-1_000_000_000,
            max_int=1_000_000_000,
        ),
    ]
    source_event_at: Annotated[
        UtcIsoTimestampStr,
        AlloyFieldMeta(
            kind=FieldKind.UTC_TIMESTAMP,
            wire_aliases=("adjusted_at",),
        ),
    ]


ALL_FIVE_EDGE_MODELS: Final[tuple[type[CoreRecord], ...]] = (
    ScheduledPaymentEvent,
    ClearingHouseEvent,
    SettlementSplitEvent,
    QaPollutedCardAuthEvent,
    ReversalAdjustmentEvent,
)

AUTO_LOAN_FUSION_SPEC: Final[LifecycleFusionSpec] = LifecycleFusionSpec(
    lifecycle_name="auto_loan_payment_lifecycle",
    required_discriminators=(
        "payment.scheduled",
        "payment.cleared",
        "payment.settled",
    ),
    anchor_discriminator="payment.scheduled",
    anchor_amount_field="scheduled_minor",
    terminal_discriminator="payment.settled",
    terminal_amount_field="settled_total_minor",
    adjustment_discriminator="payment.adjusted",
    adjustment_amount_field="adjustment_minor",
)
