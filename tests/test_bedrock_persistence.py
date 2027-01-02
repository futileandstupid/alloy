"""Offline verification and Hypothesis parity for Bedrock persistence (MND-ALLOY-BDK-01)."""

import ast
import json
import sqlite3
import tempfile
import tomllib
from contextlib import closing
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Annotated, ClassVar

import pytest
from bedrock.domain import (
    MAX_INLINE_STATE_BYTES,
    ArtifactRef,
    ArtifactWriteReceipt,
    BoundedBlobBytes,
    BoundedCasVersion,
    BoundedInlineStateBytes,
    BoundedKeyPageLimit,
    BoundedSpillPreviewBytes,
    CasConflictError,
    Sha256HexStr,
    ToolOutputSpillReceipt,
    VersionedStateRecord,
)
from bedrock.local import LocalCasArtifactLake, LocalSqliteStateStore
from hypothesis import given, settings
from hypothesis import strategies as st
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    BoundedText,
    ContainedPath,
    IdentifierStr,
    NonNegativeInt,
    ShortText,
    read_bounded_text,
)
from pydantic import BaseModel

from alloy.domain import (
    AlloyFieldMeta,
    CoreRecord,
    FieldKind,
    FusedLifecycleRecord,
    MalformedQuarantine,
    MinorUnitsInt,
    RawWireFrame,
    SchemaCatalog,
    StreamDriftProfiler,
    UtcIsoTimestampStr,
    encode_jcs_arbitrary,
    frame_raw_wire,
    fuse_lifecycle_events,
)
from alloy.persistence import (
    BedrockPersistenceStore,
    BedrockRecordStatus,
    BedrockStatePointer,
    clamp_bedrock_page_limit,
    get_bedrock_validated_envelope,
    persist_bedrock_disposition_batch,
    persist_bedrock_fused_lifecycles,
    persist_bedrock_health_snapshot,
    persist_disposition_batch,
    persist_fused_lifecycles,
    persist_health_snapshot,
    query_bedrock_fused_lifecycles,
    query_bedrock_pending_malformed,
    query_bedrock_validated_envelopes,
    query_pending_malformed,
    query_validated_envelopes,
    replay_bedrock_quarantine_frames,
    replay_quarantine_frames,
)
from tests.schemas.edge_models import (
    AUTO_LOAN_FUSION_SPEC,
    ClearingHouseEvent,
    QaPollutedCardAuthEvent,
    ReversalAdjustmentEvent,
    ScheduledPaymentEvent,
    SettlementSplitEvent,
)
from tests.synthesizer import synthesize_clean_and_perturbed_pair

_REPO_ROOT = Path(__file__).resolve().parents[1]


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


class _LargeBlobEvent(CoreRecord, BaseModel):
    model_config = STRICT_FROZEN_CONFIG

    __event_source__: ClassVar[str] = "bulk_archive"
    __event_discriminator__: ClassVar[str] = "blob.captured"
    __schema_version__: ClassVar[str] = "1-0-0"
    __qa_sentinels__: ClassVar[tuple[str, ...]] = ()

    record_id: IdentifierStr
    chunk_a: Annotated[BoundedText, AlloyFieldMeta(check_qa_sentinel=False)]
    chunk_b: Annotated[BoundedText, AlloyFieldMeta(check_qa_sentinel=False)]
    chunk_c: Annotated[BoundedText, AlloyFieldMeta(check_qa_sentinel=False)]
    chunk_d: Annotated[BoundedText, AlloyFieldMeta(check_qa_sentinel=False)]
    chunk_e: Annotated[BoundedText, AlloyFieldMeta(check_qa_sentinel=False)]
    chunk_f: Annotated[BoundedText, AlloyFieldMeta(check_qa_sentinel=False)]
    source_event_at: UtcIsoTimestampStr


@dataclass
class _CorruptingArtifactLake:
    inner: LocalCasArtifactLake
    corrupt_reads: bool = False

    def put_blob(
        self,
        payload: BoundedBlobBytes,
        *,
        media_type: ShortText = "application/octet-stream",
    ) -> ArtifactWriteReceipt:
        return self.inner.put_blob(payload, media_type=media_type)

    def get_blob(self, sha256_hex: Sha256HexStr) -> BoundedBlobBytes:
        raw = self.inner.get_blob(sha256_hex)
        if not self.corrupt_reads:
            return raw
        flipped = ((raw[0] + 1) % 256) if raw else 1
        return bytes([flipped]) + raw[1:]

    def head_blob(self, sha256_hex: Sha256HexStr) -> ArtifactRef | None:
        return self.inner.head_blob(sha256_hex)

    def spill_tool_output(
        self,
        raw_text: BoundedText,
        *,
        preview_bytes: BoundedSpillPreviewBytes = 4096,
    ) -> ToolOutputSpillReceipt:
        return self.inner.spill_tool_output(raw_text, preview_bytes=preview_bytes)


@dataclass
class _RacyStateStore:
    inner: LocalSqliteStateStore
    inject_conflict_once: bool = False
    _injected_keys: set[tuple[str, str]] = field(default_factory=set)

    def get_state(
        self,
        namespace: IdentifierStr,
        state_key: IdentifierStr,
    ) -> VersionedStateRecord | None:
        return self.inner.get_state(namespace, state_key)

    def put_state_cas(
        self,
        namespace: IdentifierStr,
        state_key: IdentifierStr,
        payload_bytes: BoundedInlineStateBytes,
        *,
        expected_version: BoundedCasVersion,
        updated_at_epoch_ms: NonNegativeInt,
        spill_artifact_uri: ShortText | None = None,
    ) -> VersionedStateRecord:
        pair = (namespace, state_key)
        if self.inject_conflict_once and pair not in self._injected_keys:
            self._injected_keys.add(pair)
            self.inner.put_state_cas(
                namespace,
                state_key,
                b'{"interleaved":true}',
                expected_version=expected_version,
                updated_at_epoch_ms=updated_at_epoch_ms,
                spill_artifact_uri=spill_artifact_uri,
            )
        return self.inner.put_state_cas(
            namespace,
            state_key,
            payload_bytes,
            expected_version=expected_version,
            updated_at_epoch_ms=updated_at_epoch_ms,
            spill_artifact_uri=spill_artifact_uri,
        )

    def list_namespace_keys(
        self,
        namespace: IdentifierStr,
        *,
        limit: BoundedKeyPageLimit = 100,
    ) -> tuple[IdentifierStr, ...]:
        return self.inner.list_namespace_keys(namespace, limit=limit)


def _make_bedrock_store(root: Path, subdir: str = "bdk") -> BedrockPersistenceStore:
    lake = LocalCasArtifactLake(ContainedPath.from_parts(root, f"{subdir}/lake"))
    state = LocalSqliteStateStore(ContainedPath.from_parts(root, f"{subdir}/state.sqlite3"))
    return BedrockPersistenceStore(lake, state)


def _collect_imported_roots(py_path: Path) -> set[str]:
    rel = str(py_path.relative_to(_REPO_ROOT))
    tree = ast.parse(read_bounded_text(ContainedPath.from_parts(_REPO_ROOT, rel)))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            roots.add(node.module)
    return roots


def _strip_malformed_timing(
    items: tuple[MalformedQuarantine, ...],
) -> tuple[MalformedQuarantine, ...]:
    return tuple(
        item.model_copy(update={"trace": item.trace.model_copy(update={"ingress_duration_ns": 0})})
        for item in items
    )


def _read_sqlite_fused_records(db_file: Path) -> tuple[FusedLifecycleRecord, ...]:
    if not db_file.is_file():
        return ()
    with closing(sqlite3.connect(str(db_file))) as conn:
        cur = conn.execute("SELECT record_json FROM fused_lifecycles ORDER BY component_id ASC")
        rows = cur.fetchmany(500)
    return tuple(FusedLifecycleRecord.model_validate_json(str(r[0])) for r in rows)


def test_downward_bedrock_pin_and_zero_boto3_imports() -> None:
    """INV-ALLOY-BDK-001 (INV-501): Verify bedrock>=0.2.0 pin, downward imports, zero boto3."""
    manifest_cp = ContainedPath.from_parts(_REPO_ROOT, "pyproject.toml")
    manifest = tomllib.loads(read_bounded_text(manifest_cp))
    assert manifest["project"]["version"] == "0.2.0"
    bedrock_src = manifest["tool"]["uv"]["sources"]["bedrock"]
    assert bedrock_src["git"] == "https://github.com/futileandstupid/bedrock.git"
    bedrock_tag = bedrock_src["tag"]
    assert isinstance(bedrock_tag, str)
    assert bedrock_tag.startswith("v")
    bedrock_ver = bedrock_tag.removeprefix("v")
    assert tuple(int(part) for part in bedrock_ver.split(".")) >= (0, 2, 0)
    assert f"bedrock>={bedrock_ver}" in manifest["project"]["dependencies"]

    src_dir = _REPO_ROOT / "src" / "alloy"
    for py_file in sorted(src_dir.rglob("*.py")):
        imported = _collect_imported_roots(py_file)
        assert not any(mod == "boto3" or mod.startswith(("boto3.", "botocore")) for mod in imported)

    bdk_imports = _collect_imported_roots(src_dir / "persistence" / "bedrock_store.py")
    assert any(mod == "bedrock.domain" or mod.startswith("bedrock.domain.") for mod in bdk_imports)
    forbidden_prefixes = ("bedrock.aws", "bedrock.local", "bedrock.gateway", "alloy.gateway")
    assert not any(
        mod == pref or mod.startswith(f"{pref}.")
        for mod in bdk_imports
        for pref in forbidden_prefixes
    )
    sealer_src = read_bounded_text(
        ContainedPath.from_parts(_REPO_ROOT, "src/alloy/gateway/sealer.py")
    )
    assert "tests/test_bedrock_persistence.py" in sealer_src
    assert clamp_bedrock_page_limit(5000) == 1000
    assert clamp_bedrock_page_limit(250) == 250


def _assert_oversized_and_tamper_guards(tmp_path: Path) -> None:
    corrupt_lake = _CorruptingArtifactLake(
        LocalCasArtifactLake(ContainedPath.from_parts(tmp_path, "big/lake"))
    )
    state = LocalSqliteStateStore(ContainedPath.from_parts(tmp_path, "big/state.sqlite3"))
    store = BedrockPersistenceStore(corrupt_lake, state)

    large_cat = SchemaCatalog.from_models((_LargeBlobEvent,))
    seg = "A" * 50_000
    big_payload = json.dumps(
        {
            "record_id": "REC-300K",
            "chunk_a": seg,
            "chunk_b": seg,
            "chunk_c": seg,
            "chunk_d": seg,
            "chunk_e": seg,
            "chunk_f": seg,
            "source_event_at": "2026-04-15T10:00:00.000Z",
        }
    )
    disp = large_cat.ingest_frame(
        frame_raw_wire("bulk_archive", "blob.captured", big_payload, "2026-04-15T10:00:01.000Z"),
        "2026-04-15T10:00:02.000Z",
    )
    summary = persist_bedrock_disposition_batch(store, (disp,))
    assert summary.validated_written == 1

    keys = state.list_namespace_keys("alloy_core_events", limit=10)
    assert len(keys) == 1
    state_rec = state.get_state("alloy_core_events", keys[0])
    assert state_rec is not None
    assert len(state_rec.payload_bytes) < 2048
    ptr = BedrockStatePointer.model_validate_json(state_rec.payload_bytes.decode("utf-8"))
    assert state_rec.spill_artifact_uri == ptr.artifact_uri
    assert ptr.status == BedrockRecordStatus.ACTIVE
    assert len(corrupt_lake.get_blob(ptr.artifact_sha256)) > MAX_INLINE_STATE_BYTES

    events = query_bedrock_validated_envelopes(store, limit=1500)
    assert len(events) == 1
    corrupt_lake.corrupt_reads = True
    with pytest.raises(ValueError, match="SHA-256"):
        query_bedrock_validated_envelopes(store)


def _assert_cas_conflict_guards(tmp_path: Path) -> None:
    ts = "2026-04-15T09:00:00.000Z"
    cat = SchemaCatalog.from_models((QaPollutedCardAuthEvent,))
    valid_raw = json.dumps(
        {
            "auth_id": "AUTH-CAS-1",
            "channel": "WEB",
            "authorized_minor": 1200,
            "card_present": False,
            "source_event_at": ts,
        }
    )
    mal_raw = json.dumps(
        {
            "auth_id": "AUTH-CAS-2",
            "channel": "TAP_TO_PAY",
            "authorized_minor": 1200,
            "card_present": True,
            "source_event_at": ts,
        }
    )
    val_disp = cat.ingest_frame(frame_raw_wire("card_switch", "card.authorized", valid_raw, ts), ts)
    mal_disp = cat.ingest_frame(frame_raw_wire("card_switch", "card.authorized", mal_raw, ts), ts)

    store = _make_bedrock_store(tmp_path, "cas_explicit")
    persist_bedrock_disposition_batch(store, (val_disp, mal_disp), expected_version=0)
    with pytest.raises(CasConflictError):
        persist_bedrock_disposition_batch(store, (val_disp,), expected_version=0)

    evs = query_bedrock_validated_envelopes(store)
    fused = fuse_lifecycle_events(evs, AUTO_LOAN_FUSION_SPEC)
    assert persist_bedrock_fused_lifecycles(store, fused, expected_version=0) == len(fused)
    with pytest.raises(CasConflictError):
        persist_bedrock_fused_lifecycles(store, fused, expected_version=0)

    contract = cat.resolve_contract("card_switch", "card.authorized")
    assert contract is not None
    snap = StreamDriftProfiler(contract).evaluate_batch((val_disp, mal_disp))
    assert persist_bedrock_health_snapshot(store, snap, ts, expected_version=0) == 1
    with pytest.raises(CasConflictError):
        persist_bedrock_health_snapshot(store, snap, ts, expected_version=0)

    racy_state = _RacyStateStore(
        LocalSqliteStateStore(ContainedPath.from_parts(tmp_path, "racy/state.sqlite3")),
        inject_conflict_once=True,
    )
    racy_lake = LocalCasArtifactLake(ContainedPath.from_parts(tmp_path, "racy/lake"))
    racy_store = BedrockPersistenceStore(racy_lake, racy_state)
    with pytest.raises(CasConflictError):
        persist_bedrock_disposition_batch(racy_store, (mal_disp,))


def test_bedrock_three_lane_cas_lake_integrity_and_conflict_guards(tmp_path: Path) -> None:
    """INV-ALLOY-BDK-002 (INV-502): JCS blobs, <256 KiB pointers, ordering, SHA-256, and CAS."""
    empty_store = _make_bedrock_store(tmp_path, "empty")
    assert query_bedrock_validated_envelopes(empty_store) == ()
    assert query_bedrock_pending_malformed(empty_store) == ()
    assert query_bedrock_fused_lifecycles(empty_store) == ()
    assert (
        get_bedrock_validated_envelope(empty_store, "00000000-0000-5000-8000-000000000000") is None
    )

    cat = SchemaCatalog.from_models((QaPollutedCardAuthEvent,))
    empty_rep = replay_bedrock_quarantine_frames(empty_store, cat, "2026-04-15T10:00:00.000Z")
    assert empty_rep.attempted_count == 0

    t_ing = "2026-04-15T08:00:00.000Z"
    f_late = frame_raw_wire(
        "card_switch",
        "card.authorized",
        json.dumps(
            {
                "auth_id": "AUTH-LATE",
                "channel": "WEB",
                "authorized_minor": 900,
                "card_present": False,
                "source_event_at": "2026-04-15T09:00:00.000Z",
            }
        ),
        t_ing,
    )
    f_early = frame_raw_wire(
        "card_switch",
        "card.authorized",
        json.dumps(
            {
                "auth_id": "AUTH-EARLY",
                "channel": "POS_CHIP",
                "authorized_minor": 500,
                "card_present": True,
                "source_event_at": "2026-04-15T07:00:00.000Z",
            }
        ),
        t_ing,
    )
    disps = (cat.ingest_frame(f_late, t_ing), cat.ingest_frame(f_early, t_ing))
    persist_bedrock_disposition_batch(empty_store, disps)
    ordered = query_bedrock_validated_envelopes(empty_store, limit=10)
    assert [e.source_event_at for e in ordered] == [
        "2026-04-15T07:00:00.000Z",
        "2026-04-15T09:00:00.000Z",
    ]
    envelope = get_bedrock_validated_envelope(empty_store, ordered[0].core_uuid)
    assert envelope is not None
    assert encode_jcs_arbitrary(envelope.model_dump(mode="json")).startswith("{")

    _assert_oversized_and_tamper_guards(tmp_path)
    _assert_cas_conflict_guards(tmp_path)


def test_bedrock_quarantine_replay_healed_preservation_and_qa_promotion(tmp_path: Path) -> None:
    """INV-ALLOY-BDK-002 & 003: Verify healed ingested_at, promoted_qa, and duplicate redelivery."""
    tier0_ts = "2026-04-15T08:00:00.000Z"
    val_ts = "2026-04-15T08:00:05.000Z"
    rep_ts = "2026-04-15T19:30:00.000Z"

    v1_cat = SchemaCatalog.from_models((ScheduledPaymentEvent,))
    f_heal = frame_raw_wire(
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
        tier0_ts,
    )
    f_qa_later = frame_raw_wire(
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
        tier0_ts,
    )
    f_still_bad = frame_raw_wire("card_switch", "card.authorized", "{broken_json", tier0_ts)

    d_heal = v1_cat.ingest_frame(f_heal, val_ts)
    d_qa = v1_cat.ingest_frame(f_qa_later, val_ts)
    d_bad = v1_cat.ingest_frame(f_still_bad, val_ts)
    assert isinstance(d_heal, MalformedQuarantine)

    store = _make_bedrock_store(tmp_path, "replay")
    persist_bedrock_disposition_batch(store, (d_heal, d_qa, d_bad))
    assert len(query_bedrock_pending_malformed(store)) == 3
    assert (
        len(query_bedrock_pending_malformed(store, error_fingerprint=d_heal.error_fingerprint)) == 3
    )

    v2_cat = SchemaCatalog.from_models((ScheduledPaymentEvent, _EvolvedCardAuthEvent))
    rep = replay_bedrock_quarantine_frames(
        store,
        v2_cat,
        replayed_at=rep_ts,
        error_fingerprint=d_heal.error_fingerprint,
    )
    assert rep.attempted_count == 3
    assert rep.healed_count == 1
    assert rep.promoted_qa_count == 1
    assert rep.remaining_malformed_count == 1

    healed_env = get_bedrock_validated_envelope(store, rep.healed_core_uuids[0])
    assert healed_env is not None
    assert healed_env.ingested_at == tier0_ts
    assert healed_env.core_event.core_validated_at == rep_ts

    persist_bedrock_disposition_batch(store, (d_heal,))
    remaining = query_bedrock_pending_malformed(store)
    assert len(remaining) == 1
    assert remaining[0].frame.wire_sha256 == f_still_bad.wire_sha256


def _frame_for_seed_variant(seed: int, ts: str) -> RawWireFrame:
    clean_f, pert_f = synthesize_clean_and_perturbed_pair(seed)
    variant = seed % 6
    if variant == 0:
        return clean_f
    if variant == 1:
        return pert_f
    if variant == 2:
        raw = json.dumps(
            {
                "auth_id": f"AUTH-TAP-{seed}",
                "channel": "TAP_TO_PAY",
                "authorized_minor": 1000 + (seed % 5000),
                "card_present": True,
                "source_event_at": ts,
            }
        )
        return frame_raw_wire("card_switch", "card.authorized", raw, ts)
    if variant == 3:
        raw_qa = json.dumps(
            {
                "auth_id": "TEST_SMOKE_1",
                "channel": "WEB",
                "authorized_minor": 200,
                "card_present": False,
                "source_event_at": ts,
            }
        )
        return frame_raw_wire("card_switch", "card.authorized", raw_qa, ts)
    if variant == 4:
        return frame_raw_wire("unregistered_src", "mystery.event", '{"x":1}', ts)
    return frame_raw_wire("card_switch", "card.authorized", "{bad", ts)


def _build_parity_frame_corpus(seeds: list[int], include_lifecycle: bool) -> list[RawWireFrame]:
    frames = [
        _frame_for_seed_variant(seed, f"2026-04-15T12:{idx % 60:02d}:00.000Z")
        for idx, seed in enumerate(seeds)
    ]
    if not include_lifecycle:
        return frames
    frames.extend(
        (
            frame_raw_wire(
                "loan_servicer",
                "payment.scheduled",
                json.dumps(
                    {
                        "loan_account_id": "LN-901",
                        "schedule_ref_id": "SCH-901",
                        "payment_direction": "DEBIT",
                        "scheduled_minor": 50000,
                        "currency_code": "USD",
                        "autopay_enabled": True,
                        "payer_display_name": "Parity Trust",
                        "source_event_at": "2026-04-15T10:00:00.000Z",
                    }
                ),
                "2026-04-15T10:00:01.000Z",
            ),
            frame_raw_wire(
                "clearing_gateway",
                "payment.cleared",
                json.dumps(
                    {
                        "schedule_ref_id": "SCH-901",
                        "ach_trace_id": "ACH-901",
                        "clearing_rail": "WIRE",
                        "cleared_minor": 50000,
                        "batch_sequence": 1,
                        "source_event_at": "2026-04-15T11:00:00.000Z",
                    }
                ),
                "2026-04-15T11:00:01.000Z",
            ),
            frame_raw_wire(
                "core_ledger",
                "payment.settled",
                json.dumps(
                    {
                        "ach_trace_id": "ACH-901",
                        "principal_minor": 45000,
                        "interest_minor": 4000,
                        "fee_minor": 1000,
                        "settled_total_minor": 50000,
                        "source_event_at": "2026-04-15T12:00:00.000Z",
                    }
                ),
                "2026-04-15T12:00:01.000Z",
            ),
        )
    )
    return frames


def _assert_store_equivalence_for_frames(work_dir: Path, frames: list[RawWireFrame]) -> None:
    v1_models = (
        ScheduledPaymentEvent,
        ClearingHouseEvent,
        SettlementSplitEvent,
        ReversalAdjustmentEvent,
    )
    v2_models = (*v1_models, _EvolvedCardAuthEvent)
    v1_cat = SchemaCatalog.from_models(v1_models)
    v2_cat = SchemaCatalog.from_models(v2_models)

    val_at = "2026-04-15T15:00:00.000Z"
    rep_at = "2026-04-15T18:00:00.000Z"
    disps = tuple(v1_cat.ingest_frame(f, val_at) for f in frames)

    db_rel = "sql/parity.sqlite3"
    bdk_store = _make_bedrock_store(work_dir, "bdk_parity")

    sql_sum = persist_disposition_batch(work_dir, db_rel, disps)
    bdk_sum = persist_bedrock_disposition_batch(bdk_store, disps)
    assert bdk_sum == sql_sum
    assert query_bedrock_validated_envelopes(bdk_store) == query_validated_envelopes(
        work_dir, db_rel
    )
    assert query_bedrock_pending_malformed(bdk_store) == query_pending_malformed(work_dir, db_rel)

    sql_rep = replay_quarantine_frames(work_dir, db_rel, v2_cat, replayed_at=rep_at)
    bdk_rep = replay_bedrock_quarantine_frames(bdk_store, v2_cat, replayed_at=rep_at)
    assert bdk_rep == sql_rep
    assert query_bedrock_validated_envelopes(bdk_store) == query_validated_envelopes(
        work_dir, db_rel
    )
    assert _strip_malformed_timing(
        query_bedrock_pending_malformed(bdk_store)
    ) == _strip_malformed_timing(query_pending_malformed(work_dir, db_rel))

    persist_disposition_batch(work_dir, db_rel, disps)
    persist_bedrock_disposition_batch(bdk_store, disps)
    assert query_bedrock_validated_envelopes(bdk_store) == query_validated_envelopes(
        work_dir, db_rel
    )
    assert _strip_malformed_timing(
        query_bedrock_pending_malformed(bdk_store)
    ) == _strip_malformed_timing(query_pending_malformed(work_dir, db_rel))

    events = query_bedrock_validated_envelopes(bdk_store)
    fused = fuse_lifecycle_events(events, AUTO_LOAN_FUSION_SPEC)
    sql_f_cnt = persist_fused_lifecycles(work_dir, db_rel, fused)
    bdk_f_cnt = persist_bedrock_fused_lifecycles(bdk_store, fused)
    assert bdk_f_cnt == sql_f_cnt
    assert query_bedrock_fused_lifecycles(bdk_store) == _read_sqlite_fused_records(
        work_dir / db_rel
    )

    contract = v2_cat.resolve_contract("loan_servicer", "payment.scheduled")
    assert contract is not None
    snap = StreamDriftProfiler(contract).evaluate_batch(disps)
    assert persist_bedrock_health_snapshot(bdk_store, snap, rep_at) == persist_health_snapshot(
        work_dir, db_rel, snap, rep_at
    )


@settings(max_examples=25, deadline=None)
@given(
    seeds=st.lists(st.integers(min_value=1, max_value=100_000), min_size=1, max_size=14),
    include_lifecycle=st.booleans(),
    duplicate_tail=st.booleans(),
)
def test_hypothesis_bedrock_and_sqlite_persistence_replay_parity(
    seeds: list[int],
    include_lifecycle: bool,
    duplicate_tail: bool,
) -> None:
    """INV-ALLOY-BDK-003 (INV-503): Hypothesis equivalence across batch, replay, and fusion."""
    frames = _build_parity_frame_corpus(seeds, include_lifecycle)
    if duplicate_tail:
        frames.extend(frames[:2])
    with tempfile.TemporaryDirectory() as raw_tmp:
        _assert_store_equivalence_for_frames(Path(raw_tmp), frames)
