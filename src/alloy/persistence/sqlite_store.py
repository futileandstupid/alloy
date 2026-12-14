"""Confined parameterized SQLite store for 3-lane dispositions, telemetry, and quarantine replay."""

import sqlite3
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from typing import Annotated, Final

from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    ContainedPath,
    IdentifierStr,
    NonNegativeInt,
    jezz_callable,
)
from pydantic import BaseModel, Field

from alloy.domain import (
    CoreEvent,
    FusedLifecycleRecord,
    GuardedSchemaCatalog,
    MalformedQuarantine,
    QaSentinelQuarantine,
    Sha256DigestStr,
    StreamDisposition,
    StreamHealthSnapshot,
    UtcIsoTimestampStr,
    UuidV5Str,
    ValidatedCoreEnvelope,
)

type BoundedQueryLimit = Annotated[int, Field(ge=1, le=5000)]

_SCHEMA_STATEMENTS: Final[tuple[str, ...]] = (
    """
    CREATE TABLE IF NOT EXISTS core_events (
        core_uuid TEXT PRIMARY KEY,
        content_hash TEXT NOT NULL,
        schema_version TEXT NOT NULL,
        event_source TEXT NOT NULL,
        event_discriminator TEXT NOT NULL,
        source_event_at TEXT NOT NULL,
        core_validated_at TEXT NOT NULL,
        ingested_at TEXT NOT NULL,
        wire_sha256 TEXT NOT NULL,
        core_event_json TEXT NOT NULL,
        trace_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS qa_quarantine (
        event_source TEXT NOT NULL,
        event_discriminator TEXT NOT NULL,
        wire_sha256 TEXT NOT NULL,
        schema_version TEXT NOT NULL,
        ingested_at TEXT NOT NULL,
        quarantined_at TEXT NOT NULL,
        error_fingerprint TEXT NOT NULL,
        record_json TEXT NOT NULL,
        PRIMARY KEY (event_source, event_discriminator, wire_sha256)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS malformed_quarantine (
        event_source TEXT NOT NULL,
        event_discriminator TEXT NOT NULL,
        wire_sha256 TEXT NOT NULL,
        schema_version TEXT NOT NULL,
        ingested_at TEXT NOT NULL,
        quarantined_at TEXT NOT NULL,
        failure_code TEXT NOT NULL,
        error_fingerprint TEXT NOT NULL,
        replayed_core_uuid TEXT,
        record_json TEXT NOT NULL,
        PRIMARY KEY (event_source, event_discriminator, wire_sha256)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_malformed_fingerprint
    ON malformed_quarantine (error_fingerprint, replayed_core_uuid)
    """,
    """
    CREATE TABLE IF NOT EXISTS fused_lifecycles (
        component_id TEXT PRIMARY KEY,
        lifecycle_name TEXT NOT NULL,
        verdict TEXT NOT NULL,
        expected_minor INTEGER NOT NULL,
        actual_minor INTEGER NOT NULL,
        delta_minor INTEGER NOT NULL,
        record_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS health_snapshots (
        snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_source TEXT NOT NULL,
        event_discriminator TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        snapshot_json TEXT NOT NULL
    )
    """,
)


class PersistenceBatchSummary(BaseModel):
    """Row counts committed during a transactional 3-lane SQLite batch write."""

    model_config = STRICT_FROZEN_CONFIG

    validated_written: NonNegativeInt
    qa_quarantine_written: NonNegativeInt
    malformed_quarantine_written: NonNegativeInt


class QuarantineReplaySummary(BaseModel):
    """Audit outcome of replaying held MalformedQuarantine frames against an updated catalog."""

    model_config = STRICT_FROZEN_CONFIG

    attempted_count: NonNegativeInt
    healed_count: NonNegativeInt
    promoted_qa_count: NonNegativeInt
    remaining_malformed_count: NonNegativeInt
    healed_core_uuids: Annotated[
        tuple[UuidV5Str, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=5000),
    ] = ()


def _connect_confined_db(db_target: ContainedPath) -> sqlite3.Connection:
    db_target.resolved_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_target.resolved_path), timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL")
    with conn:
        for ddl in _SCHEMA_STATEMENTS:
            conn.execute(ddl)
    return conn


def _connect_readonly_db(db_target: ContainedPath) -> sqlite3.Connection | None:
    if not db_target.resolved_path.is_file():
        return None
    ro_uri = f"{db_target.resolved_path.as_uri()}?mode=ro"
    return sqlite3.connect(ro_uri, uri=True, timeout=30.0)


def _query_readonly_rows(
    db_target: ContainedPath,
    sql: str,
    params: tuple[object, ...],
    limit: int,
) -> list[tuple[object, ...]]:
    conn = _connect_readonly_db(db_target)
    if conn is None:
        return []
    with closing(conn):
        try:
            cur = conn.execute(sql, params)
            return list(cur.fetchmany(limit))
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc).lower():
                return []
            raise


def _insert_validated_row(conn: sqlite3.Connection, item: ValidatedCoreEnvelope) -> None:
    ev = item.core_event
    conn.execute(
        """
        INSERT OR REPLACE INTO core_events (
            core_uuid, content_hash, schema_version, event_source, event_discriminator,
            source_event_at, core_validated_at, ingested_at, wire_sha256,
            core_event_json, trace_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ev.core_uuid,
            ev.content_hash,
            ev.schema_version,
            ev.event_source,
            ev.event_discriminator,
            ev.source_event_at,
            ev.core_validated_at,
            item.ingested_at,
            item.wire_sha256,
            ev.model_dump_json(),
            item.trace.model_dump_json(),
        ),
    )


def _insert_qa_row(conn: sqlite3.Connection, item: QaSentinelQuarantine) -> None:
    conn.execute(
        """
        INSERT OR REPLACE INTO qa_quarantine (
            event_source, event_discriminator, wire_sha256, schema_version,
            ingested_at, quarantined_at, error_fingerprint, record_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            item.frame.event_source,
            item.frame.event_discriminator,
            item.frame.wire_sha256,
            item.schema_version,
            item.frame.ingested_at,
            item.quarantined_at,
            item.error_fingerprint,
            item.model_dump_json(),
        ),
    )


def _insert_malformed_row(conn: sqlite3.Connection, item: MalformedQuarantine) -> None:
    conn.execute(
        """
        INSERT INTO malformed_quarantine (
            event_source, event_discriminator, wire_sha256, schema_version,
            ingested_at, quarantined_at, failure_code, error_fingerprint,
            replayed_core_uuid, record_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
        ON CONFLICT(event_source, event_discriminator, wire_sha256) DO UPDATE SET
            schema_version = excluded.schema_version,
            quarantined_at = excluded.quarantined_at,
            failure_code = excluded.failure_code,
            error_fingerprint = excluded.error_fingerprint,
            record_json = excluded.record_json,
            replayed_core_uuid = COALESCE(
                malformed_quarantine.replayed_core_uuid,
                excluded.replayed_core_uuid
            )
        """,
        (
            item.frame.event_source,
            item.frame.event_discriminator,
            item.frame.wire_sha256,
            item.schema_version,
            item.frame.ingested_at,
            item.quarantined_at,
            item.failure_code.value,
            item.error_fingerprint,
            item.model_dump_json(),
        ),
    )


@jezz_callable
def persist_disposition_batch(
    workspace_root: Path,
    db_rel_path: IdentifierStr,
    dispositions: Annotated[Sequence[StreamDisposition], Field(max_length=10_000)],
) -> PersistenceBatchSummary:
    """Transactionally persist 3-lane dispositions into a ContainedPath SQLite database."""
    target = ContainedPath.from_parts(workspace_root.resolve(), db_rel_path)
    val_c = 0
    qa_c = 0
    mal_c = 0
    with closing(_connect_confined_db(target)) as conn, conn:
        for item in dispositions:
            if isinstance(item, ValidatedCoreEnvelope):
                _insert_validated_row(conn, item)
                val_c += 1
            elif isinstance(item, QaSentinelQuarantine):
                _insert_qa_row(conn, item)
                qa_c += 1
            else:
                _insert_malformed_row(conn, item)
                mal_c += 1
    return PersistenceBatchSummary(
        validated_written=val_c,
        qa_quarantine_written=qa_c,
        malformed_quarantine_written=mal_c,
    )


@jezz_callable
def query_validated_envelopes(
    workspace_root: Path,
    db_rel_path: IdentifierStr,
    *,
    limit: BoundedQueryLimit = 500,
) -> Annotated[tuple[CoreEvent, ...], Field(max_length=5000)]:
    """Fetch bounded CoreEvents ordered deterministically by source_event_at and core_uuid."""
    target = ContainedPath.from_parts(workspace_root.resolve(), db_rel_path)
    rows = _query_readonly_rows(
        target,
        """
        SELECT core_event_json FROM core_events
        ORDER BY source_event_at ASC, core_uuid ASC
        LIMIT ?
        """,
        (limit,),
        limit,
    )
    return tuple(CoreEvent.model_validate_json(str(r[0])) for r in rows)


@jezz_callable
def query_pending_malformed(
    workspace_root: Path,
    db_rel_path: IdentifierStr,
    *,
    error_fingerprint: Sha256DigestStr | None = None,
    limit: BoundedQueryLimit = 500,
) -> Annotated[tuple[MalformedQuarantine, ...], Field(max_length=5000)]:
    """Query bounded un-healed MalformedQuarantine records optionally filtered by fingerprint."""
    target = ContainedPath.from_parts(workspace_root.resolve(), db_rel_path)
    if error_fingerprint is not None:
        rows = _query_readonly_rows(
            target,
            """
            SELECT record_json FROM malformed_quarantine
            WHERE replayed_core_uuid IS NULL AND error_fingerprint = ?
            ORDER BY ingested_at ASC, event_source ASC, event_discriminator ASC, wire_sha256 ASC
            LIMIT ?
            """,
            (error_fingerprint, limit),
            limit,
        )
    else:
        rows = _query_readonly_rows(
            target,
            """
            SELECT record_json FROM malformed_quarantine
            WHERE replayed_core_uuid IS NULL
            ORDER BY ingested_at ASC, event_source ASC, event_discriminator ASC, wire_sha256 ASC
            LIMIT ?
            """,
            (limit,),
            limit,
        )
    return tuple(MalformedQuarantine.model_validate_json(str(r[0])) for r in rows)


@jezz_callable
def replay_quarantine_frames(
    workspace_root: Path,
    db_rel_path: IdentifierStr,
    catalog: GuardedSchemaCatalog,
    replayed_at: UtcIsoTimestampStr,
    *,
    error_fingerprint: Sha256DigestStr | None = None,
    limit: BoundedQueryLimit = 500,
) -> QuarantineReplaySummary:
    """Re-ingest held MalformedQuarantine frames through an updated SchemaCatalog."""
    pending = query_pending_malformed(
        workspace_root,
        db_rel_path,
        error_fingerprint=error_fingerprint,
        limit=limit,
    )
    if not pending:
        return QuarantineReplaySummary(
            attempted_count=0,
            healed_count=0,
            promoted_qa_count=0,
            remaining_malformed_count=0,
        )

    target = ContainedPath.from_parts(workspace_root.resolve(), db_rel_path)
    healed_uuids: list[str] = []
    qa_count = 0
    still_bad = 0

    with closing(_connect_confined_db(target)) as conn, conn:
        for held in pending:
            outcome = catalog.ingest_frame(held.frame, validated_at=replayed_at)
            if isinstance(outcome, ValidatedCoreEnvelope):
                _insert_validated_row(conn, outcome)
                conn.execute(
                    """
                    UPDATE malformed_quarantine
                    SET replayed_core_uuid = ?
                    WHERE event_source = ? AND event_discriminator = ? AND wire_sha256 = ?
                    """,
                    (
                        outcome.core_event.core_uuid,
                        held.frame.event_source,
                        held.frame.event_discriminator,
                        held.frame.wire_sha256,
                    ),
                )
                healed_uuids.append(outcome.core_event.core_uuid)
            elif isinstance(outcome, QaSentinelQuarantine):
                _insert_qa_row(conn, outcome)
                conn.execute(
                    """
                    DELETE FROM malformed_quarantine
                    WHERE event_source = ? AND event_discriminator = ? AND wire_sha256 = ?
                    """,
                    (
                        held.frame.event_source,
                        held.frame.event_discriminator,
                        held.frame.wire_sha256,
                    ),
                )
                qa_count += 1
            else:
                _insert_malformed_row(conn, outcome)
                still_bad += 1

    return QuarantineReplaySummary(
        attempted_count=len(pending),
        healed_count=len(healed_uuids),
        promoted_qa_count=qa_count,
        remaining_malformed_count=still_bad,
        healed_core_uuids=tuple(healed_uuids),
    )


@jezz_callable
def persist_fused_lifecycles(
    workspace_root: Path,
    db_rel_path: IdentifierStr,
    records: Annotated[Sequence[FusedLifecycleRecord], Field(max_length=5000)],
) -> NonNegativeInt:
    """Transactionally persist FusedLifecycleRecord outcomes into SQLite."""
    target = ContainedPath.from_parts(workspace_root.resolve(), db_rel_path)
    with closing(_connect_confined_db(target)) as conn, conn:
        for rec in records:
            conn.execute(
                """
                INSERT OR REPLACE INTO fused_lifecycles (
                    component_id, lifecycle_name, verdict,
                    expected_minor, actual_minor, delta_minor, record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.component_id,
                    rec.lifecycle_name,
                    rec.verdict.value,
                    rec.expected_minor,
                    rec.actual_minor,
                    rec.delta_minor,
                    rec.model_dump_json(),
                ),
            )
    return len(records)


@jezz_callable
def persist_health_snapshot(
    workspace_root: Path,
    db_rel_path: IdentifierStr,
    snapshot: StreamHealthSnapshot,
    recorded_at: UtcIsoTimestampStr,
) -> NonNegativeInt:
    """Persist a StreamHealthSnapshot row and return the inserted snapshot_id."""
    target = ContainedPath.from_parts(workspace_root.resolve(), db_rel_path)
    with closing(_connect_confined_db(target)) as conn, conn:
        cur = conn.execute(
            """
            INSERT INTO health_snapshots (
                event_source, event_discriminator, recorded_at, snapshot_json
            ) VALUES (?, ?, ?, ?)
            """,
            (
                snapshot.event_source,
                snapshot.event_discriminator,
                recorded_at,
                snapshot.model_dump_json(),
            ),
        )
        row_id = cur.lastrowid
    return int(row_id or 1)
