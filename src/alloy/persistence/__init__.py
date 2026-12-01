"""Public portal for Alloy's confined SQLite and JSONL persistence adapters."""

from alloy.persistence.jsonl_sink import (
    append_jsonl_dispositions,
    load_jsonl_dispositions,
    load_jsonl_wire_frames,
)
from alloy.persistence.sqlite_store import (
    BoundedQueryLimit,
    PersistenceBatchSummary,
    QuarantineReplaySummary,
    persist_disposition_batch,
    persist_fused_lifecycles,
    persist_health_snapshot,
    query_pending_malformed,
    query_validated_envelopes,
    replay_quarantine_frames,
)

__all__ = [
    "BoundedQueryLimit",
    "PersistenceBatchSummary",
    "QuarantineReplaySummary",
    "append_jsonl_dispositions",
    "load_jsonl_dispositions",
    "load_jsonl_wire_frames",
    "persist_disposition_batch",
    "persist_fused_lifecycles",
    "persist_health_snapshot",
    "query_pending_malformed",
    "query_validated_envelopes",
    "replay_quarantine_frames",
]
