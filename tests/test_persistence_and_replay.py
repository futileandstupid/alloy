"""Verification for confined SQLite/JSONL persistence and quarantine replay healing (INV-006)."""

import json
import sqlite3
from enum import StrEnum
from pathlib import Path
from typing import Annotated, ClassVar

from jezz.guards import STRICT_FROZEN_CONFIG, IdentifierStr, ShortText
from pydantic import BaseModel

from alloy.domain import (
    AlloyFieldMeta,
    CoreRecord,
    FieldKind,
    MinorUnitsInt,
    SchemaCatalog,
    StreamDriftProfiler,
    UtcIsoTimestampStr,
    frame_raw_wire,
)
from alloy.persistence import (
    append_jsonl_dispositions,
    load_jsonl_dispositions,
    persist_disposition_batch,
    persist_health_snapshot,
    query_pending_malformed,
    query_validated_envelopes,
    replay_quarantine_frames,
)
from tests.schemas.edge_models import QaPollutedCardAuthEvent


class _EvolvedAuthChannel(StrEnum):
    POS_CHIP = "POS_CHIP"
    WEB = "WEB"
    RECURRING = "RECURRING"
    TAP_TO_PAY = "TAP_TO_PAY"


class _EvolvedCardAuthEvent(CoreRecord, BaseModel):
    model_config = STRICT_FROZEN_CONFIG

    __event_source__: ClassVar[str] = "card_switch"
    __event_discriminator__: ClassVar[str] = "card.authorized"
    __schema_version__: ClassVar[str] = "1-3-0"

    auth_id: Annotated[IdentifierStr, AlloyFieldMeta(correlation_namespace="auth_id")]
    channel: _EvolvedAuthChannel
    authorized_minor: Annotated[MinorUnitsInt, AlloyFieldMeta(kind=FieldKind.MINOR_UNITS)]
    card_present: Annotated[bool, AlloyFieldMeta(kind=FieldKind.BOOLEAN)]
    merchant_memo: Annotated[ShortText | None, AlloyFieldMeta(check_qa_sentinel=False)] = None
    source_event_at: Annotated[UtcIsoTimestampStr, AlloyFieldMeta(kind=FieldKind.UTC_TIMESTAMP)]


def test_sqlite_persistence_and_quarantine_replay_self_healing(tmp_path: Path) -> None:
    """INV-006: Persist 3-lane batch & heal MalformedQuarantine preserving Tier 0 ingested_at."""
    tier0_ingested_at = "2026-04-15T08:00:00.000Z"
    initial_validated_at = "2026-04-15T08:00:05.000Z"
    replay_validated_at = "2026-04-15T19:30:00.000Z"

    v1_catalog = SchemaCatalog.from_models((QaPollutedCardAuthEvent,))
    frames = (
        frame_raw_wire(
            "card_switch",
            "card.authorized",
            json.dumps(
                {
                    "auth_id": "AUTH-CLEAN-1",
                    "channel": "WEB",
                    "authorized_minor": 2500,
                    "card_present": False,
                    "source_event_at": "2026-04-15T07:59:59.000Z",
                }
            ),
            tier0_ingested_at,
        ),
        frame_raw_wire(
            "card_switch",
            "card.authorized",
            json.dumps(
                {
                    "auth_id": "TEST_CARD_99",
                    "channel": "WEB",
                    "authorized_minor": 100,
                    "card_present": False,
                    "source_event_at": "2026-04-15T07:59:59.000Z",
                }
            ),
            tier0_ingested_at,
        ),
        frame_raw_wire(
            "card_switch",
            "card.authorized",
            json.dumps(
                {
                    "auth_id": "AUTH-TAP-77",
                    "channel": "TAP_TO_PAY",
                    "authorized_minor": 4999,
                    "card_present": True,
                    "source_event_at": "2026-04-15T07:59:59.000Z",
                }
            ),
            tier0_ingested_at,
        ),
    )

    dispositions = [v1_catalog.ingest_frame(f, initial_validated_at) for f in frames]
    db_rel = "state/alloy.sqlite3"
    batch_summary = persist_disposition_batch(tmp_path, db_rel, dispositions)
    assert batch_summary.validated_written == 1
    assert batch_summary.qa_quarantine_written == 1
    assert batch_summary.malformed_quarantine_written == 1

    jsonl_count = append_jsonl_dispositions(tmp_path, "sink/dispositions.jsonl", dispositions)
    assert jsonl_count == 3
    assert len(load_jsonl_dispositions(tmp_path, "sink/dispositions.jsonl")) == 3

    contract = v1_catalog.resolve_contract("card_switch", "card.authorized")
    assert contract is not None
    snap = StreamDriftProfiler(contract, min_proposal_occurrences=1).evaluate_batch(dispositions)
    snap_id = persist_health_snapshot(tmp_path, db_rel, snap, initial_validated_at)
    assert snap_id >= 1

    pending_before = query_pending_malformed(tmp_path, db_rel)
    assert len(pending_before) == 1

    v2_catalog = SchemaCatalog.from_models((_EvolvedCardAuthEvent,))
    replay_res = replay_quarantine_frames(
        tmp_path,
        db_rel,
        v2_catalog,
        replayed_at=replay_validated_at,
        error_fingerprint=pending_before[0].error_fingerprint,
    )
    assert replay_res.healed_count == 1
    assert replay_res.remaining_malformed_count == 0
    assert len(query_pending_malformed(tmp_path, db_rel)) == 0
    assert len(query_validated_envelopes(tmp_path, db_rel)) == 2

    healed_uuid = replay_res.healed_core_uuids[0]
    with sqlite3.connect(str(tmp_path / db_rel)) as conn:
        row = conn.execute(
            "SELECT ingested_at, core_validated_at FROM core_events WHERE core_uuid = ?",
            (healed_uuid,),
        ).fetchone()
    assert row is not None
    assert row[0] == tier0_ingested_at
    assert row[1] == replay_validated_at
