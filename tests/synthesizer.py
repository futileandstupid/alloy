"""Deterministic seeded and Hypothesis metamorphic hostile wire-frame synthesizer."""

import json
import random
from typing import Final

from hypothesis import strategies as st

from alloy.domain.airlock import RawWireFrame, frame_raw_wire

_INGESTED_AT: Final[str] = "2026-04-15T12:00:00.000Z"

_PAYER_PAIRS: Final[tuple[tuple[str, str], ...]] = (
    ("AT&T Café", "AT&T Cafe\u0301"),
    ("Société Générale & Co", "Socie\u0301te\u0301 Ge\u0301ne\u0301rale & Co"),
    ("Peña <Auto> Trust", "Pen\u0303a <Auto> Trust"),
)

_DEBIT_VARIANTS: Final[tuple[str, ...]] = (
    "DEBIT",
    "Debit",
    "DebitPayment",
    "Debit Payment",
    "debit_payment",
    "DR",
)

_CREDIT_VARIANTS: Final[tuple[str, ...]] = (
    "CREDIT",
    "credit",
    "Credit Reversal",
    "CreditReversal",
)


def _format_minor_as_hostile_currency(minor: int, rng: random.Random) -> int | str:
    dollars, cents = divmod(minor, 100)
    choice = rng.randint(0, 3)
    if choice == 0:
        return minor
    if choice == 1:
        return f"${dollars:,}.{cents:02d}"
    if choice == 2:
        return f" +${dollars}_{cents:02d} " if dollars == 0 else f"${dollars}.{cents:02d}"
    return str(minor)


def synthesize_clean_and_perturbed_pair(seed: int) -> tuple[RawWireFrame, RawWireFrame]:
    """Generate a canonical wire frame and a semantically equivalent hostile perturbation."""
    rng = random.Random(seed)
    loan_num = rng.randint(1000, 99999)
    sched_num = rng.randint(100, 9999)
    minor = rng.randint(100, 5_000_000)
    is_debit = rng.choice((True, False))
    autopay = rng.choice((True, False))
    nfc_name, nfd_name = rng.choice(_PAYER_PAIRS)

    canonical_direction = "DEBIT" if is_debit else "CREDIT"
    hostile_direction = rng.choice(_DEBIT_VARIANTS if is_debit else _CREDIT_VARIANTS)

    clean_obj: dict[str, object] = {
        "loan_account_id": f"LN-{loan_num}",
        "schedule_ref_id": f"SCH-{sched_num}",
        "payment_direction": canonical_direction,
        "scheduled_minor": minor,
        "currency_code": "USD",
        "autopay_enabled": autopay,
        "payer_display_name": nfc_name,
        "source_event_at": "2026-04-15T00:00:00.000Z",
    }

    dollars, cents = divmod(minor, 100)
    hostile_ts = rng.choice(
        (
            "04/15/2026",
            "2026/04/15 00:00:00",
            "20260415T000000Z",
            "2026-04-14T20:00:00-04:00",
            1776211200,
        )
    )
    hostile_bool: object = (
        (1 if autopay else 0) if rng.choice((True, False)) else ("YES" if autopay else "no")
    )
    hostile_obj: dict[str, object] = {
        "loan_id": f"LN-{loan_num}",
        "sched_id": f"SCH-{sched_num}",
        "direction": hostile_direction,
        "amt": f"${dollars:,}.{cents:02d}",
        "ccy": " usd ",
        "autopay": hostile_bool,
        "payer_name": nfd_name,
        "scheduled_date": hostile_ts,
        "legacy_cobol_filler": "X99",
        "upstream_retry_seq": rng.randint(1, 5),
    }

    clean_frame = frame_raw_wire(
        "loan_servicer",
        "payment.scheduled",
        json.dumps(clean_obj),
        _INGESTED_AT,
    )
    perturbed_frame = frame_raw_wire(
        "loan_servicer",
        "payment.scheduled",
        json.dumps(hostile_obj, ensure_ascii=False),
        _INGESTED_AT,
    )
    return clean_frame, perturbed_frame


def _build_reconciled_loan_lifecycle_frames() -> list[RawWireFrame]:
    return [
        frame_raw_wire(
            "loan_servicer",
            "payment.scheduled",
            json.dumps(
                {
                    "loan_id": "LN-5001",
                    "sched_id": "SCH-5001",
                    "direction": "Debit Payment",
                    "amt": "$1,250.50",
                    "ccy": "usd",
                    "autopay": 1,
                    "payer_name": "AT&T Cafe\u0301",
                    "scheduled_date": "04/15/2026",
                    "extra_gateway_tag": "north-east",
                },
                ensure_ascii=False,
            ),
            "2026-04-15T12:00:00.000Z",
        ),
        frame_raw_wire(
            "clearing_gateway",
            "payment.cleared",
            json.dumps(
                {
                    "orig_sched_id": "SCH-5001",
                    "trace_no": "ACH-9001",
                    "rail": "Same-Day ACH",
                    "clr_amount": "125050",
                    "seq_num": "42",
                    "cleared_ts": "2026-04-15 13:15:00+00:00",
                }
            ),
            "2026-04-15T13:15:01.000Z",
        ),
        frame_raw_wire(
            "core_ledger",
            "payment.settled",
            json.dumps(
                {
                    "settlement_trace": "ACH-9001",
                    "prin_amt": "$1,000.00",
                    "int_amt": "$225.50",
                    "svc_fee": "$25.00",
                    "total_settled": 125050,
                    "posting_ts": "20260415T180000Z",
                }
            ),
            "2026-04-15T18:00:02.000Z",
        ),
    ]


def _build_adjusted_and_incomplete_frames() -> list[RawWireFrame]:
    return [
        frame_raw_wire(
            "loan_servicer",
            "payment.scheduled",
            json.dumps(
                {
                    "loan_account_id": "LN-6002",
                    "schedule_ref_id": "SCH-6002",
                    "payment_direction": "DEBIT",
                    "scheduled_minor": 80000,
                    "currency_code": "USD",
                    "autopay_enabled": False,
                    "payer_display_name": "Peña <Auto> Trust",
                    "source_event_at": "2026-04-15T09:00:00.000Z",
                },
                ensure_ascii=False,
            ),
            "2026-04-15T09:00:01.000Z",
        ),
        frame_raw_wire(
            "clearing_gateway",
            "payment.cleared",
            json.dumps(
                {
                    "schedule_ref_id": "SCH-6002",
                    "ach_trace_id": "ACH-9002",
                    "clearing_rail": "FEDWIRE",
                    "cleared_minor": 80000,
                    "batch_sequence": 7,
                    "source_event_at": "2026-04-15T10:00:00.000Z",
                }
            ),
            "2026-04-15T10:00:01.000Z",
        ),
        frame_raw_wire(
            "core_ledger",
            "payment.settled",
            json.dumps(
                {
                    "ach_trace_id": "ACH-9002",
                    "principal_minor": 70000,
                    "interest_minor": 7500,
                    "fee_minor": 0,
                    "settled_total_minor": 77500,
                    "source_event_at": "2026-04-15T11:00:00.000Z",
                }
            ),
            "2026-04-15T11:00:01.000Z",
        ),
        frame_raw_wire(
            "core_ledger",
            "payment.adjusted",
            json.dumps(
                {
                    "entry_id": "ADJ-101",
                    "op_code": "SYS_AUTO",
                    "adj_trace": "ACH-9002",
                    "reason_code": "Fee Waiver",
                    "adj_amt": "$25.00",
                    "adjusted_at": "2026-04-15T11:05:00Z",
                }
            ),
            "2026-04-15T11:05:01.000Z",
        ),
        frame_raw_wire(
            "loan_servicer",
            "payment.scheduled",
            json.dumps(
                {
                    "loan_account_id": "LN-7003",
                    "schedule_ref_id": "SCH-7003",
                    "payment_direction": "DEBIT",
                    "scheduled_minor": 45000,
                    "currency_code": "USD",
                    "autopay_enabled": True,
                    "payer_display_name": "Orphan Loan",
                    "source_event_at": "2026-04-15T14:00:00.000Z",
                }
            ),
            "2026-04-15T14:00:01.000Z",
        ),
    ]


def _build_card_and_adversarial_quarantine_frames(seed: int) -> list[RawWireFrame]:
    rng = random.Random(seed)
    frames: list[RawWireFrame] = [
        frame_raw_wire(
            "card_switch",
            "card.authorized",
            json.dumps(
                {
                    "authorization_id": f"AUTH-{rng.randint(100, 999)}",
                    "entry_mode": "Chip-And-Pin",
                    "auth_amt": "$42.75",
                    "cp_flag": "true",
                    "auth_timestamp": 1776254400500,
                }
            ),
            "2026-04-15T12:00:05.000Z",
        ),
        frame_raw_wire(
            "card_switch",
            "card.authorized",
            json.dumps(
                {
                    "auth_id": "TEST_SMOKE_01",
                    "channel": "WEB",
                    "authorized_minor": 100,
                    "card_present": False,
                    "memo": "qa run",
                    "source_event_at": "2026-04-15T12:01:00.000Z",
                }
            ),
            "2026-04-15T12:01:01.000Z",
        ),
        frame_raw_wire(
            "card_switch",
            "card.authorized",
            json.dumps(
                {
                    "auth_id": "AUTH-DRIFT-1",
                    "channel": "TAP_TO_PAY",
                    "authorized_minor": 1999,
                    "card_present": True,
                    "source_event_at": "2026-04-15T12:02:00.000Z",
                }
            ),
            "2026-04-15T12:02:01.000Z",
        ),
        frame_raw_wire(
            "core_ledger",
            "payment.settled",
            json.dumps(
                {
                    "ach_trace_id": "ACH-BAD-SUM",
                    "principal_minor": 1000,
                    "interest_minor": 200,
                    "fee_minor": 50,
                    "settled_total_minor": 9999,
                    "source_event_at": "2026-04-15T12:03:00.000Z",
                }
            ),
            "2026-04-15T12:03:01.000Z",
        ),
        frame_raw_wire(
            "card_switch",
            "card.authorized",
            "[1, 2, 3]",
            "2026-04-15T12:04:00.000Z",
        ),
        frame_raw_wire(
            "card_switch",
            "card.authorized",
            "{broken_json:",
            "2026-04-15T12:04:05.000Z",
        ),
        frame_raw_wire(
            "rogue_upstream",
            "unmodeled.event",
            json.dumps({"mystery": "value"}),
            "2026-04-15T12:05:00.000Z",
        ),
    ]
    clean_p, pert_p = synthesize_clean_and_perturbed_pair(seed + 17)
    frames.extend((clean_p, pert_p))
    return frames


@st.composite
def scheduled_payment_seed_strategy(draw: st.DrawFn) -> tuple[RawWireFrame, RawWireFrame]:
    """Hypothesis composite strategy emitting clean + perturbed ScheduledPaymentEvent pairs."""
    seed = draw(st.integers(min_value=1, max_value=10_000_000))
    return synthesize_clean_and_perturbed_pair(seed)


@st.composite
def arbitrary_hostile_wire_frame_strategy(draw: st.DrawFn) -> RawWireFrame:
    """Hypothesis composite strategy emitting valid, QA-polluted, and malformed RawWireFrames."""
    variant = draw(st.sampled_from(("clean", "perturbed", "qa", "bad_enum", "bad_json", "unknown")))
    seed = draw(st.integers(min_value=1, max_value=1_000_000))
    clean_f, pert_f = synthesize_clean_and_perturbed_pair(seed)
    if variant == "clean":
        return clean_f
    if variant == "perturbed":
        return pert_f
    if variant == "qa":
        qa_tok = draw(st.sampled_from(("TEST", "QA-SMOKE", "test_user_9", "dummy")))
        return frame_raw_wire(
            "card_switch",
            "card.authorized",
            json.dumps(
                {
                    "auth_id": qa_tok,
                    "channel": "WEB",
                    "authorized_minor": 500,
                    "card_present": 0,
                    "source_event_at": "2026-04-15T12:00:00.000Z",
                }
            ),
            _INGESTED_AT,
        )
    if variant == "bad_enum":
        return frame_raw_wire(
            "card_switch",
            "card.authorized",
            json.dumps(
                {
                    "auth_id": f"AUTH-{seed}",
                    "channel": "BIOMETRIC_PALM",
                    "authorized_minor": 500,
                    "card_present": True,
                    "source_event_at": "2026-04-15T12:00:00.000Z",
                }
            ),
            _INGESTED_AT,
        )
    if variant == "bad_json":
        raw = draw(st.sampled_from(("{unterminated", "[1,2]", "42", '"scalar"')))
        return frame_raw_wire("card_switch", "card.authorized", raw, _INGESTED_AT)
    return frame_raw_wire("unregistered_src", "mystery.kind", '{"k": 1}', _INGESTED_AT)


def synthesize_five_schema_conformance_corpus(seed: int = 20260415) -> tuple[RawWireFrame, ...]:
    """Build deterministic multi-lane corpus spanning all 5 adversarial schemas."""
    corpus: list[RawWireFrame] = []
    corpus.extend(_build_reconciled_loan_lifecycle_frames())
    corpus.extend(_build_adjusted_and_incomplete_frames())
    corpus.extend(_build_card_and_adversarial_quarantine_frames(seed))
    return tuple(corpus)
