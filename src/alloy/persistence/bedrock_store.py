"""Confined Bedrock lake and CAS operational-state persistence adapter (MND-ALLOY-BDK-01)."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Final

import icontract
from bedrock.domain import (
    ArtifactLakePort,
    ArtifactWriteReceipt,
    BoundedCasVersion,
    BoundedKeyPageLimit,
    CasConflictError,
    OperationalStatePort,
    Sha256HexStr,
    VersionedStateRecord,
    verify_content_sha256,
)
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    IdentifierStr,
    InstanceGuard,
    NonNegativeInt,
    ShortText,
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
    encode_jcs_arbitrary,
    sha256_wire_digest,
)
from alloy.persistence.sqlite_store import (
    BoundedQueryLimit,
    PersistenceBatchSummary,
    QuarantineReplaySummary,
)

type GuardedArtifactLake = Annotated[ArtifactLakePort, InstanceGuard(ArtifactLakePort)]
type GuardedStateStore = Annotated[OperationalStatePort, InstanceGuard(OperationalStatePort)]
type NamespacePrefixStr = Annotated[
    str,
    Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$"),
]

_EPOCH_ORIGIN: Final[datetime] = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_KEY_PAGE_LIMIT: Final[BoundedKeyPageLimit] = 1000
_HEALTH_SEQ_KEY: Final[IdentifierStr] = "health_snapshot_seq"


class BedrockRecordStatus(StrEnum):
    """Lifecycle status persisted inside OperationalStatePort pointer envelopes."""

    ACTIVE = "active"
    PENDING = "pending"
    HEALED = "healed"
    PROMOTED_QA = "promoted_qa"


class BedrockStatePointer(BaseModel):
    """Compact frozen pointer/status envelope (<2 KiB) referencing an ArtifactLakePort JCS blob."""

    model_config = STRICT_FROZEN_CONFIG

    artifact_uri: ShortText
    artifact_sha256: Sha256HexStr
    status: BedrockRecordStatus
    replayed_core_uuid: UuidV5Str | None = None
    event_source: IdentifierStr | None = None
    event_discriminator: IdentifierStr | None = None
    source_event_at: UtcIsoTimestampStr | None = None
    ingested_at: UtcIsoTimestampStr | None = None
    core_uuid: UuidV5Str | None = None
    wire_sha256: Sha256DigestStr | None = None
    error_fingerprint: Sha256DigestStr | None = None
    component_id: Sha256DigestStr | None = None
    snapshot_id: NonNegativeInt | None = None


@dataclass(frozen=True)
class _PendingMalformedEntry:
    state_key: IdentifierStr
    version: BoundedCasVersion
    pointer: BedrockStatePointer
    record: MalformedQuarantine


@icontract.require(lambda requested: 1 <= requested <= 5000)
@icontract.ensure(
    lambda requested, result: 1 <= result <= 1000 and (requested > 1000 or result == requested)
)
@jezz_callable
def clamp_bedrock_page_limit(
    requested: Annotated[int, Field(ge=1, le=5000)],
) -> Annotated[int, Field(ge=1, le=1000)]:
    """Clamp Alloy BoundedQueryLimit [1, 5000] into Bedrock BoundedKeyPageLimit [1, 1000]."""
    if requested > 1000:
        return 1000
    return requested


def _utc_iso_to_epoch_ms(ts: UtcIsoTimestampStr) -> NonNegativeInt:
    dt = datetime.fromisoformat(f"{ts[:-1]}+00:00")
    delta = dt - _EPOCH_ORIGIN
    ms = (delta.days * 86_400 + delta.seconds) * 1000 + (delta.microseconds // 1000)
    return max(0, ms)


def _ns_name(prefix: str, suffix: str) -> IdentifierStr:
    return f"{prefix}_{suffix}"


def _quarantine_state_key(
    event_source: IdentifierStr,
    event_discriminator: IdentifierStr,
    wire_sha256: Sha256DigestStr,
) -> IdentifierStr:
    composite_jcs = encode_jcs_arbitrary((event_source, event_discriminator, wire_sha256))
    digest = sha256_wire_digest(composite_jcs).removeprefix("sha256:")
    return f"qk:{digest}"


def _archive_jcs_model(lake: ArtifactLakePort, model: BaseModel) -> ArtifactWriteReceipt:
    jcs_text = encode_jcs_arbitrary(model.model_dump(mode="json"))
    return lake.put_blob(jcs_text.encode("utf-8"), media_type="application/json")


def _encode_pointer_bytes(pointer: BedrockStatePointer) -> bytes:
    return encode_jcs_arbitrary(pointer.model_dump(mode="json")).encode("utf-8")


def _decode_state_pointer(record: VersionedStateRecord) -> BedrockStatePointer:
    return BedrockStatePointer.model_validate_json(record.payload_bytes.decode("utf-8"))


def _read_verified_blob_text(lake: ArtifactLakePort, expected_sha256: Sha256HexStr) -> str:
    raw_bytes = lake.get_blob(expected_sha256)
    if not verify_content_sha256(raw_bytes, expected_sha256):
        msg = f"SHA-256 integrity mismatch reading artifact blob '{expected_sha256}'."
        raise ValueError(msg)
    return raw_bytes.decode("utf-8")


def _put_pointer_cas(
    state_store: OperationalStatePort,
    target: tuple[IdentifierStr, IdentifierStr],
    pointer: BedrockStatePointer,
    expected_version: BoundedCasVersion,
    updated_at_ms: NonNegativeInt,
) -> VersionedStateRecord:
    namespace, state_key = target
    return state_store.put_state_cas(
        namespace,
        state_key,
        _encode_pointer_bytes(pointer),
        expected_version=expected_version,
        updated_at_epoch_ms=updated_at_ms,
        spill_artifact_uri=pointer.artifact_uri,
    )


def _resolve_cas_version(
    existing: VersionedStateRecord | None,
    explicit_expected: BoundedCasVersion | None,
) -> BoundedCasVersion:
    if explicit_expected is not None:
        return explicit_expected
    return existing.version if existing is not None else 0


def _persist_validated_item(
    lake: ArtifactLakePort,
    state_store: OperationalStatePort,
    ns_validated: IdentifierStr,
    item: ValidatedCoreEnvelope,
    expected_version: BoundedCasVersion | None,
) -> None:
    ev = item.core_event
    existing = state_store.get_state(ns_validated, ev.core_uuid)
    cas_ver = _resolve_cas_version(existing, expected_version)
    receipt = _archive_jcs_model(lake, item)
    pointer = BedrockStatePointer(
        artifact_uri=receipt.artifact_uri,
        artifact_sha256=receipt.sha256_hex,
        status=BedrockRecordStatus.ACTIVE,
        event_source=ev.event_source,
        event_discriminator=ev.event_discriminator,
        source_event_at=ev.source_event_at,
        ingested_at=item.ingested_at,
        core_uuid=ev.core_uuid,
        wire_sha256=item.wire_sha256,
    )
    _put_pointer_cas(
        state_store,
        (ns_validated, ev.core_uuid),
        pointer,
        cas_ver,
        _utc_iso_to_epoch_ms(ev.core_validated_at),
    )


def _persist_qa_item(
    lake: ArtifactLakePort,
    state_store: OperationalStatePort,
    ns_qa: IdentifierStr,
    item: QaSentinelQuarantine,
    expected_version: BoundedCasVersion | None,
) -> None:
    state_key = _quarantine_state_key(
        item.frame.event_source,
        item.frame.event_discriminator,
        item.frame.wire_sha256,
    )
    existing = state_store.get_state(ns_qa, state_key)
    cas_ver = _resolve_cas_version(existing, expected_version)
    receipt = _archive_jcs_model(lake, item)
    pointer = BedrockStatePointer(
        artifact_uri=receipt.artifact_uri,
        artifact_sha256=receipt.sha256_hex,
        status=BedrockRecordStatus.ACTIVE,
        event_source=item.frame.event_source,
        event_discriminator=item.frame.event_discriminator,
        ingested_at=item.frame.ingested_at,
        wire_sha256=item.frame.wire_sha256,
        error_fingerprint=item.error_fingerprint,
    )
    _put_pointer_cas(
        state_store,
        (ns_qa, state_key),
        pointer,
        cas_ver,
        _utc_iso_to_epoch_ms(item.quarantined_at),
    )


def _resolve_existing_malformed_meta(
    existing: VersionedStateRecord | None,
    default_ingested_at: UtcIsoTimestampStr,
) -> tuple[UuidV5Str | None, UtcIsoTimestampStr]:
    if existing is None:
        return None, default_ingested_at
    prev_ptr = _decode_state_pointer(existing)
    if prev_ptr.status == BedrockRecordStatus.PROMOTED_QA:
        return None, default_ingested_at
    ordered_ingested = prev_ptr.ingested_at or default_ingested_at
    return prev_ptr.replayed_core_uuid, ordered_ingested


def _persist_malformed_item(
    lake: ArtifactLakePort,
    state_store: OperationalStatePort,
    ns_malformed: IdentifierStr,
    item: MalformedQuarantine,
    expected_version: BoundedCasVersion | None,
) -> None:
    state_key = _quarantine_state_key(
        item.frame.event_source,
        item.frame.event_discriminator,
        item.frame.wire_sha256,
    )
    existing = state_store.get_state(ns_malformed, state_key)
    preserved_uuid, ordered_ingested = _resolve_existing_malformed_meta(
        existing,
        item.frame.ingested_at,
    )
    status = (
        BedrockRecordStatus.HEALED if preserved_uuid is not None else BedrockRecordStatus.PENDING
    )
    cas_ver = _resolve_cas_version(existing, expected_version)
    receipt = _archive_jcs_model(lake, item)
    pointer = BedrockStatePointer(
        artifact_uri=receipt.artifact_uri,
        artifact_sha256=receipt.sha256_hex,
        status=status,
        replayed_core_uuid=preserved_uuid,
        event_source=item.frame.event_source,
        event_discriminator=item.frame.event_discriminator,
        ingested_at=ordered_ingested,
        wire_sha256=item.frame.wire_sha256,
        error_fingerprint=item.error_fingerprint,
    )
    _put_pointer_cas(
        state_store,
        (ns_malformed, state_key),
        pointer,
        cas_ver,
        _utc_iso_to_epoch_ms(item.quarantined_at),
    )


def _collect_pending_entries(
    lake: ArtifactLakePort,
    state_store: OperationalStatePort,
    ns_malformed: IdentifierStr,
    error_fingerprint: Sha256DigestStr | None,
    limit: BoundedQueryLimit,
) -> list[_PendingMalformedEntry]:
    keys = state_store.list_namespace_keys(ns_malformed, limit=_MAX_KEY_PAGE_LIMIT)
    candidates: list[tuple[IdentifierStr, BoundedCasVersion, BedrockStatePointer]] = []
    for key in keys:
        rec = state_store.get_state(ns_malformed, key)
        if rec is None:
            continue
        ptr = _decode_state_pointer(rec)
        if ptr.status != BedrockRecordStatus.PENDING or ptr.replayed_core_uuid is not None:
            continue
        if error_fingerprint is not None and ptr.error_fingerprint != error_fingerprint:
            continue
        candidates.append((key, rec.version, ptr))

    candidates.sort(
        key=lambda item: (
            item[2].ingested_at or "",
            item[2].event_source or "",
            item[2].event_discriminator or "",
            item[2].wire_sha256 or "",
        )
    )
    entries: list[_PendingMalformedEntry] = []
    for key, ver, ptr in candidates[:limit]:
        raw_json = _read_verified_blob_text(lake, ptr.artifact_sha256)
        entries.append(
            _PendingMalformedEntry(
                state_key=key,
                version=ver,
                pointer=ptr,
                record=MalformedQuarantine.model_validate_json(raw_json),
            )
        )
    return entries


def _apply_replay_outcome(
    lake: ArtifactLakePort,
    state_store: OperationalStatePort,
    prefix: str,
    entry: _PendingMalformedEntry,
    outcome_and_ts: tuple[StreamDisposition, UtcIsoTimestampStr],
) -> tuple[UuidV5Str | None, bool]:
    outcome, replayed_at = outcome_and_ts
    ns_malformed = _ns_name(prefix, "malformed_quarantine")
    replay_ms = _utc_iso_to_epoch_ms(replayed_at)

    if isinstance(outcome, ValidatedCoreEnvelope):
        _persist_validated_item(
            lake,
            state_store,
            _ns_name(prefix, "core_events"),
            outcome,
            None,
        )
        healed_uuid = outcome.core_event.core_uuid
        healed_ptr = entry.pointer.model_copy(
            update={"status": BedrockRecordStatus.HEALED, "replayed_core_uuid": healed_uuid}
        )
        _put_pointer_cas(
            state_store,
            (ns_malformed, entry.state_key),
            healed_ptr,
            entry.version,
            replay_ms,
        )
        return healed_uuid, False

    if isinstance(outcome, QaSentinelQuarantine):
        _persist_qa_item(
            lake,
            state_store,
            _ns_name(prefix, "qa_quarantine"),
            outcome,
            None,
        )
        qa_ptr = entry.pointer.model_copy(
            update={"status": BedrockRecordStatus.PROMOTED_QA, "replayed_core_uuid": None}
        )
        _put_pointer_cas(
            state_store,
            (ns_malformed, entry.state_key),
            qa_ptr,
            entry.version,
            replay_ms,
        )
        return None, True

    receipt = _archive_jcs_model(lake, outcome)
    still_bad_ptr = entry.pointer.model_copy(
        update={
            "artifact_uri": receipt.artifact_uri,
            "artifact_sha256": receipt.sha256_hex,
            "status": BedrockRecordStatus.PENDING,
            "replayed_core_uuid": None,
            "error_fingerprint": outcome.error_fingerprint,
        }
    )
    _put_pointer_cas(
        state_store,
        (ns_malformed, entry.state_key),
        still_bad_ptr,
        entry.version,
        replay_ms,
    )
    return None, False


class BedrockPersistenceStore:
    """Hexagonal persistence adapter backed by Bedrock ArtifactLakePort and OperationalStatePort."""

    @jezz_callable
    def __init__(
        self,
        artifact_lake: GuardedArtifactLake,
        state_store: GuardedStateStore,
        *,
        namespace_prefix: NamespacePrefixStr = "alloy",
    ) -> None:
        """Bind injected ArtifactLakePort and OperationalStatePort under namespace_prefix."""
        self._artifact_lake: ArtifactLakePort = artifact_lake
        self._state_store: OperationalStatePort = state_store
        self._namespace_prefix: str = namespace_prefix

    @jezz_callable
    def persist_disposition_batch(
        self,
        dispositions: Annotated[Sequence[StreamDisposition], Field(max_length=10_000)],
        *,
        expected_version: BoundedCasVersion | None = None,
    ) -> PersistenceBatchSummary:
        """Archive JCS dispositions into ArtifactLakePort and advance CAS state pointers."""
        ns_val = _ns_name(self._namespace_prefix, "core_events")
        ns_qa = _ns_name(self._namespace_prefix, "qa_quarantine")
        ns_mal = _ns_name(self._namespace_prefix, "malformed_quarantine")
        val_c = 0
        qa_c = 0
        mal_c = 0
        for item in dispositions:
            if isinstance(item, ValidatedCoreEnvelope):
                _persist_validated_item(
                    self._artifact_lake, self._state_store, ns_val, item, expected_version
                )
                val_c += 1
            elif isinstance(item, QaSentinelQuarantine):
                _persist_qa_item(
                    self._artifact_lake, self._state_store, ns_qa, item, expected_version
                )
                qa_c += 1
            else:
                _persist_malformed_item(
                    self._artifact_lake, self._state_store, ns_mal, item, expected_version
                )
                mal_c += 1
        return PersistenceBatchSummary(
            validated_written=val_c,
            qa_quarantine_written=qa_c,
            malformed_quarantine_written=mal_c,
        )

    @jezz_callable
    def query_validated_envelopes(
        self,
        *,
        limit: BoundedQueryLimit = 500,
    ) -> Annotated[tuple[CoreEvent, ...], Field(max_length=5000)]:
        """Fetch SHA-256-verified CoreEvents ordered by (source_event_at ASC, core_uuid ASC)."""
        ns_val = _ns_name(self._namespace_prefix, "core_events")
        keys = self._state_store.list_namespace_keys(ns_val, limit=_MAX_KEY_PAGE_LIMIT)
        pointers: list[BedrockStatePointer] = []
        for key in keys:
            rec = self._state_store.get_state(ns_val, key)
            if rec is not None:
                pointers.append(_decode_state_pointer(rec))
        pointers.sort(key=lambda p: (p.source_event_at or "", p.core_uuid or ""))
        events: list[CoreEvent] = []
        for ptr in pointers[:limit]:
            raw_json = _read_verified_blob_text(self._artifact_lake, ptr.artifact_sha256)
            events.append(ValidatedCoreEnvelope.model_validate_json(raw_json).core_event)
        return tuple(events)

    @jezz_callable
    def query_pending_malformed(
        self,
        *,
        error_fingerprint: Sha256DigestStr | None = None,
        limit: BoundedQueryLimit = 500,
    ) -> Annotated[tuple[MalformedQuarantine, ...], Field(max_length=5000)]:
        """Query SHA-256-verified un-healed MalformedQuarantine records in deterministic order."""
        ns_mal = _ns_name(self._namespace_prefix, "malformed_quarantine")
        entries = _collect_pending_entries(
            self._artifact_lake,
            self._state_store,
            ns_mal,
            error_fingerprint,
            limit,
        )
        return tuple(entry.record for entry in entries)

    @jezz_callable
    def replay_quarantine_frames(
        self,
        catalog: GuardedSchemaCatalog,
        replayed_at: UtcIsoTimestampStr,
        *,
        error_fingerprint: Sha256DigestStr | None = None,
        limit: BoundedQueryLimit = 500,
    ) -> QuarantineReplaySummary:
        """Re-evaluate pending MalformedQuarantine frames through an updated SchemaCatalog."""
        ns_mal = _ns_name(self._namespace_prefix, "malformed_quarantine")
        entries = _collect_pending_entries(
            self._artifact_lake,
            self._state_store,
            ns_mal,
            error_fingerprint,
            limit,
        )
        if not entries:
            return QuarantineReplaySummary(
                attempted_count=0,
                healed_count=0,
                promoted_qa_count=0,
                remaining_malformed_count=0,
            )
        healed_uuids: list[UuidV5Str] = []
        qa_count = 0
        still_bad = 0
        for entry in entries:
            outcome = catalog.ingest_frame(entry.record.frame, validated_at=replayed_at)
            healed_uuid, promoted_qa = _apply_replay_outcome(
                self._artifact_lake,
                self._state_store,
                self._namespace_prefix,
                entry,
                (outcome, replayed_at),
            )
            if healed_uuid is not None:
                healed_uuids.append(healed_uuid)
            elif promoted_qa:
                qa_count += 1
            else:
                still_bad += 1
        return QuarantineReplaySummary(
            attempted_count=len(entries),
            healed_count=len(healed_uuids),
            promoted_qa_count=qa_count,
            remaining_malformed_count=still_bad,
            healed_core_uuids=tuple(healed_uuids),
        )

    @jezz_callable
    def persist_fused_lifecycles(
        self,
        records: Annotated[Sequence[FusedLifecycleRecord], Field(max_length=5000)],
        *,
        expected_version: BoundedCasVersion | None = None,
    ) -> NonNegativeInt:
        """Archive FusedLifecycleRecord JCS blobs and update OperationalStatePort CAS pointers."""
        ns_fused = _ns_name(self._namespace_prefix, "fused_lifecycles")
        for rec in records:
            existing = self._state_store.get_state(ns_fused, rec.component_id)
            cas_ver = _resolve_cas_version(existing, expected_version)
            receipt = _archive_jcs_model(self._artifact_lake, rec)
            latest_ts = max(ev.core_validated_at for ev in rec.events)
            pointer = BedrockStatePointer(
                artifact_uri=receipt.artifact_uri,
                artifact_sha256=receipt.sha256_hex,
                status=BedrockRecordStatus.ACTIVE,
                component_id=rec.component_id,
            )
            _put_pointer_cas(
                self._state_store,
                (ns_fused, rec.component_id),
                pointer,
                cas_ver,
                _utc_iso_to_epoch_ms(latest_ts),
            )
        return len(records)

    @jezz_callable
    def query_fused_lifecycles(
        self,
        *,
        limit: BoundedQueryLimit = 500,
    ) -> Annotated[tuple[FusedLifecycleRecord, ...], Field(max_length=5000)]:
        """Fetch SHA-256-verified FusedLifecycleRecords ordered by component_id ASC."""
        ns_fused = _ns_name(self._namespace_prefix, "fused_lifecycles")
        keys = self._state_store.list_namespace_keys(
            ns_fused,
            limit=clamp_bedrock_page_limit(limit),
        )
        records: list[FusedLifecycleRecord] = []
        for key in keys:
            rec = self._state_store.get_state(ns_fused, key)
            if rec is None:
                continue
            ptr = _decode_state_pointer(rec)
            raw_json = _read_verified_blob_text(self._artifact_lake, ptr.artifact_sha256)
            records.append(FusedLifecycleRecord.model_validate_json(raw_json))
        records.sort(key=lambda r: r.component_id)
        return tuple(records[:limit])

    @jezz_callable
    def persist_health_snapshot(
        self,
        snapshot: StreamHealthSnapshot,
        recorded_at: UtcIsoTimestampStr,
        *,
        expected_version: BoundedCasVersion | None = None,
    ) -> NonNegativeInt:
        """Archive StreamHealthSnapshot JCS blob and advance monotonic CAS snapshot sequence."""
        ns_meta = _ns_name(self._namespace_prefix, "meta")
        ns_snaps = _ns_name(self._namespace_prefix, "health_snapshots")
        seq_rec = self._state_store.get_state(ns_meta, _HEALTH_SEQ_KEY)
        cas_ver = _resolve_cas_version(seq_rec, expected_version)
        receipt = _archive_jcs_model(self._artifact_lake, snapshot)
        updated_ms = _utc_iso_to_epoch_ms(recorded_at)
        pointer = BedrockStatePointer(
            artifact_uri=receipt.artifact_uri,
            artifact_sha256=receipt.sha256_hex,
            status=BedrockRecordStatus.ACTIVE,
            event_source=snapshot.event_source,
            event_discriminator=snapshot.event_discriminator,
            ingested_at=recorded_at,
            snapshot_id=cas_ver + 1,
        )
        committed = _put_pointer_cas(
            self._state_store,
            (ns_meta, _HEALTH_SEQ_KEY),
            pointer,
            cas_ver,
            updated_ms,
        )
        snap_key = f"snap:{committed.version:012d}"
        _put_pointer_cas(self._state_store, (ns_snaps, snap_key), pointer, 0, updated_ms)
        return int(committed.version)


type GuardedBedrockStore = Annotated[
    BedrockPersistenceStore,
    InstanceGuard(BedrockPersistenceStore),
]


@jezz_callable
def get_bedrock_validated_envelope(
    store: GuardedBedrockStore,
    core_uuid: UuidV5Str,
) -> ValidatedCoreEnvelope | None:
    """Fetch and SHA-256-verify a full ValidatedCoreEnvelope by core_uuid, or None if absent."""
    ns_val = _ns_name(store._namespace_prefix, "core_events")
    rec = store._state_store.get_state(ns_val, core_uuid)
    if rec is None:
        return None
    ptr = _decode_state_pointer(rec)
    raw_json = _read_verified_blob_text(store._artifact_lake, ptr.artifact_sha256)
    return ValidatedCoreEnvelope.model_validate_json(raw_json)


@jezz_callable
def persist_bedrock_disposition_batch(
    store: GuardedBedrockStore,
    dispositions: Annotated[Sequence[StreamDisposition], Field(max_length=10_000)],
    *,
    expected_version: BoundedCasVersion | None = None,
) -> PersistenceBatchSummary:
    """Persist a 3-lane StreamDisposition batch into Bedrock lake and CAS operational state."""
    return store.persist_disposition_batch(dispositions, expected_version=expected_version)


@jezz_callable
def query_bedrock_validated_envelopes(
    store: GuardedBedrockStore,
    *,
    limit: BoundedQueryLimit = 500,
) -> Annotated[tuple[CoreEvent, ...], Field(max_length=5000)]:
    """Fetch bounded SHA-256-verified CoreEvents ordered by (source_event_at ASC, core_uuid ASC)."""
    return store.query_validated_envelopes(limit=limit)


@jezz_callable
def query_bedrock_pending_malformed(
    store: GuardedBedrockStore,
    *,
    error_fingerprint: Sha256DigestStr | None = None,
    limit: BoundedQueryLimit = 500,
) -> Annotated[tuple[MalformedQuarantine, ...], Field(max_length=5000)]:
    """Query bounded un-healed MalformedQuarantine records optionally filtered by fingerprint."""
    return store.query_pending_malformed(error_fingerprint=error_fingerprint, limit=limit)


@jezz_callable
def replay_bedrock_quarantine_frames(
    store: GuardedBedrockStore,
    catalog: GuardedSchemaCatalog,
    replayed_at: UtcIsoTimestampStr,
    *,
    error_fingerprint: Sha256DigestStr | None = None,
    limit: BoundedQueryLimit = 500,
) -> QuarantineReplaySummary:
    """Re-evaluate pending MalformedQuarantine frames through an updated SchemaCatalog."""
    return store.replay_quarantine_frames(
        catalog,
        replayed_at,
        error_fingerprint=error_fingerprint,
        limit=limit,
    )


@jezz_callable
def persist_bedrock_fused_lifecycles(
    store: GuardedBedrockStore,
    records: Annotated[Sequence[FusedLifecycleRecord], Field(max_length=5000)],
    *,
    expected_version: BoundedCasVersion | None = None,
) -> NonNegativeInt:
    """Persist FusedLifecycleRecord outcomes into Bedrock lake and CAS operational state."""
    return store.persist_fused_lifecycles(records, expected_version=expected_version)


@jezz_callable
def query_bedrock_fused_lifecycles(
    store: GuardedBedrockStore,
    *,
    limit: BoundedQueryLimit = 500,
) -> Annotated[tuple[FusedLifecycleRecord, ...], Field(max_length=5000)]:
    """Fetch SHA-256-verified FusedLifecycleRecords ordered deterministically by component_id."""
    return store.query_fused_lifecycles(limit=limit)


@jezz_callable
def persist_bedrock_health_snapshot(
    store: GuardedBedrockStore,
    snapshot: StreamHealthSnapshot,
    recorded_at: UtcIsoTimestampStr,
    *,
    expected_version: BoundedCasVersion | None = None,
) -> NonNegativeInt:
    """Persist a StreamHealthSnapshot into Bedrock and return its monotonic CAS snapshot_id."""
    return store.persist_health_snapshot(snapshot, recorded_at, expected_version=expected_version)


__all__ = [
    "BedrockPersistenceStore",
    "BedrockRecordStatus",
    "BedrockStatePointer",
    "CasConflictError",
    "GuardedArtifactLake",
    "GuardedBedrockStore",
    "GuardedStateStore",
    "NamespacePrefixStr",
    "clamp_bedrock_page_limit",
    "get_bedrock_validated_envelope",
    "persist_bedrock_disposition_batch",
    "persist_bedrock_fused_lifecycles",
    "persist_bedrock_health_snapshot",
    "query_bedrock_fused_lifecycles",
    "query_bedrock_pending_malformed",
    "query_bedrock_validated_envelopes",
    "replay_bedrock_quarantine_frames",
]
