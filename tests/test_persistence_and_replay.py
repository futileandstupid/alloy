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
    MalformedQuarantine,
    MinorUnitsInt,
    QaSentinelQuarantine,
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
from tests.schemas.edge_models import QaPollutedCardAuthEvent, ScheduledPaymentEvent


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


def test_readonly_sqlite_queries_never_create_dirs_or_db_files(tmp_path: Path) -> None:
    """INV-101: Read-only queries return empty without creating directories, files, or DDL."""
    missing_mal = "nonexistent_dir_a/absent.sqlite3"
    missing_val = "nonexistent_dir_b/absent.sqlite3"

    assert query_pending_malformed(tmp_path, missing_mal) == ()
    assert query_validated_envelopes(tmp_path, missing_val) == ()
    assert not (tmp_path / "nonexistent_dir_a").exists()
    assert not (tmp_path / "nonexistent_dir_b").exists()

    bare_db = tmp_path / "bare.sqlite3"
    with sqlite3.connect(str(bare_db)) as conn:
        conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
    assert query_pending_malformed(tmp_path, "bare.sqlite3") == ()
    assert query_validated_envelopes(tmp_path, "bare.sqlite3") == ()
    with sqlite3.connect(str(bare_db)) as conn:
        tables = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    assert tables == {"unrelated"}


def test_sqlite_multistream_quarantine_idempotent_replay_wal_and_o1_jsonl(
    tmp_path: Path,
) -> None:
    """INV-302: Composite quarantine PK, WAL mode, replay preservation, and >8 MiB JSONL."""
    ts = "2026-04-15T12:00:00.000Z"
    cat = SchemaCatalog.from_models((QaPollutedCardAuthEvent, ScheduledPaymentEvent))

    mal_a = cat.ingest_frame(frame_raw_wire("card_switch", "card.authorized", "{}", ts), ts)
    mal_b = cat.ingest_frame(frame_raw_wire("loan_servicer", "payment.scheduled", "{}", ts), ts)
    shared_qa_raw = '{"auth_id":"TEST_1","loan_account_id":"TEST_1"}'
    qa_a = cat.ingest_frame(
        frame_raw_wire("card_switch", "card.authorized", shared_qa_raw, ts),
        ts,
    )
    qa_b = cat.ingest_frame(
        frame_raw_wire("loan_servicer", "payment.scheduled", shared_qa_raw, ts),
        ts,
    )
    assert isinstance(mal_a, MalformedQuarantine) and isinstance(mal_b, MalformedQuarantine)
    assert isinstance(qa_a, QaSentinelQuarantine) and isinstance(qa_b, QaSentinelQuarantine)

    summary = persist_disposition_batch(tmp_path, "multi.db", (mal_a, mal_b, qa_a, qa_b))
    assert summary.malformed_quarantine_written == 2
    assert summary.qa_quarantine_written == 2
    assert len(query_pending_malformed(tmp_path, "multi.db")) == 2

    with sqlite3.connect(str(tmp_path / "multi.db")) as conn:
        jmode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        qa_rows = conn.execute("SELECT COUNT(*) FROM qa_quarantine").fetchone()[0]
    assert jmode == "wal"
    assert qa_rows == 2

    tap_raw = json.dumps(
        {
            "auth_id": "A1",
            "channel": "TAP_TO_PAY",
            "authorized_minor": 500,
            "card_present": True,
            "source_event_at": ts,
        }
    )
    tap_disp = cat.ingest_frame(frame_raw_wire("card_switch", "card.authorized", tap_raw, ts), ts)
    persist_disposition_batch(tmp_path, "heal.db", (tap_disp,))
    rep = replay_quarantine_frames(
        tmp_path,
        "heal.db",
        SchemaCatalog.from_models((_EvolvedCardAuthEvent,)),
        "2026-04-15T13:00:00.000Z",
    )
    assert rep.healed_count == 1
    persist_disposition_batch(tmp_path, "heal.db", (tap_disp,))
    assert query_pending_malformed(tmp_path, "heal.db") == ()

    big_jsonl = tmp_path / "big.jsonl"
    big_jsonl.write_text(("x" * 8_388_700) + "\n", encoding="utf-8")
    assert append_jsonl_dispositions(tmp_path, "big.jsonl", (mal_a,)) == 1
    assert big_jsonl.stat().st_size > 8_388_750
