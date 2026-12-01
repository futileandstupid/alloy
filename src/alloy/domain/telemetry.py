"""Bounded top-K drift profiler, stream health snapshots, and SchemaEvolutionProposal engine."""

import re
from collections.abc import Sequence
from enum import StrEnum
from typing import Annotated, Final

from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    IdentifierStr,
    NonNegativeInt,
    ShortText,
    jezz_callable,
)
from pydantic import BaseModel, Field

from alloy.domain.airlock import (
    DatasetContract,
    FailureCode,
    InferredValueKind,
    fold_lexical_token,
    is_qa_sentinel_token,
)
from alloy.domain.core import (
    MalformedQuarantine,
    QaSentinelQuarantine,
    StreamDisposition,
    ValidatedCoreEnvelope,
)
from alloy.domain.primitives import (
    BasisPointsInt,
    ReservoirCapInt,
    Sha256DigestStr,
    clamp_reservoir_capacity,
    compute_lane_bps,
    sha256_wire_digest,
)

_IDENTIFIER_LIKE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9 _/-]{0,47}$")


class ProposalKind(StrEnum):
    """Advisory self-improvement action recommended from empirical quarantine/archive evidence."""

    PROPOSE_TIER1_ALIAS = "propose_tier1_alias"
    PROPOSE_NEW_ENUM_MEMBER = "propose_new_enum_member"
    PROPOSE_NEW_SUBCLASS_FIELD = "propose_new_subclass_field"


class SchemaEvolutionProposal(BaseModel):
    """Deterministic contract evolution candidate emitted without runtime schema auto-mutation."""

    model_config = STRICT_FROZEN_CONFIG

    proposal_id: Sha256DigestStr
    event_source: IdentifierStr
    event_discriminator: IdentifierStr
    field_name: ShortText
    proposal_kind: ProposalKind
    observed_token_or_kind: ShortText
    suggested_target: ShortText
    occurrence_count: NonNegativeInt
    clean_other_fields_bps: BasisPointsInt
    rationale: ShortText


class StreamHealthSnapshot(BaseModel):
    """Aggregated performance, 3-lane yield, hygiene, and drift telemetry for one stream."""

    model_config = STRICT_FROZEN_CONFIG

    event_source: IdentifierStr
    event_discriminator: IdentifierStr
    frames_processed: NonNegativeInt
    validated_count: NonNegativeInt
    qa_quarantine_count: NonNegativeInt
    malformed_quarantine_count: NonNegativeInt
    validated_bps: BasisPointsInt
    qa_quarantine_bps: BasisPointsInt
    malformed_quarantine_bps: BasisPointsInt
    coerced_field_count: NonNegativeInt
    archived_extra_field_count: NonNegativeInt
    total_ingress_duration_ns: NonNegativeInt
    max_ingress_duration_ns: NonNegativeInt
    proposals: Annotated[
        tuple[SchemaEvolutionProposal, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=128),
    ] = ()


def _dice_bigram_bps(left: str, right: str) -> int:
    a = fold_lexical_token(left)
    b = fold_lexical_token(right)
    if not a or not b:
        return 0
    if a == b:
        return 10_000
    if a in b or b in a:
        shorter, longer = (len(a), len(b)) if len(a) <= len(b) else (len(b), len(a))
        return max(6500, (shorter * 10_000) // longer)
    if len(a) < 2 or len(b) < 2:
        return 0
    bigrams_a = {a[i : i + 2] for i in range(len(a) - 1)}
    bigrams_b = {b[i : i + 2] for i in range(len(b) - 1)}
    overlap = len(bigrams_a & bigrams_b)
    return (2 * overlap * 10_000) // (len(bigrams_a) + len(bigrams_b))


def _closest_enum_member(token: str, members: Sequence[str]) -> tuple[str, int]:
    best_member = ""
    best_score = 0
    for member in members:
        score = _dice_bigram_bps(token, member)
        if score > best_score:
            best_score = score
            best_member = member
    return best_member, best_score


def _to_upper_snake(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", raw.strip()).strip("_").upper()
    return cleaned[:64] if cleaned else "NEW_VARIANT"


class _EnumFieldTracker:
    """Bounded reservoir for unmodeled enum tokens on a single field."""

    def __init__(self, capacity: int) -> None:
        self.capacity = capacity
        self.counts: dict[str, int] = {}
        self.clean_counts: dict[str, int] = {}
        self.saturated = False

    def _observe(self, token: str, *, clean_other_fields: bool) -> None:
        if token in self.counts:
            self.counts[token] += 1
            if clean_other_fields:
                self.clean_counts[token] = self.clean_counts.get(token, 0) + 1
            return
        if len(self.counts) >= self.capacity:
            self.saturated = True
            return
        self.counts[token] = 1
        self.clean_counts[token] = 1 if clean_other_fields else 0


def _evaluate_enum_token_candidate(
    contract: DatasetContract,
    fname: str,
    members: Sequence[str],
    token: str,
    count: int,
    clean_count: int,
) -> SchemaEvolutionProposal | None:
    if _IDENTIFIER_LIKE_RE.fullmatch(token) is None:
        return None
    if is_qa_sentinel_token(token, contract.qa_sentinel_tokens):
        return None
    clean_bps = compute_lane_bps(clean_count, count)
    if clean_bps < 9000:
        return None
    closest, sim_bps = _closest_enum_member(token, members)
    if closest and sim_bps >= 6000:
        kind = ProposalKind.PROPOSE_TIER1_ALIAS
        target = closest
        reason = f"Token '{token}' has {sim_bps} bps lexical similarity to '{closest}'."
    else:
        kind = ProposalKind.PROPOSE_NEW_ENUM_MEMBER
        target = _to_upper_snake(token)
        reason = f"Token '{token}' recurred {count}x with {clean_bps} bps single-field isolation."
    pid = sha256_wire_digest(
        f"alloy-prop:{contract.event_source}:{contract.event_discriminator}:{fname}:{kind}:{token}"
    )
    return SchemaEvolutionProposal(
        proposal_id=pid,
        event_source=contract.event_source,
        event_discriminator=contract.event_discriminator,
        field_name=fname,
        proposal_kind=kind,
        observed_token_or_kind=token[:128],
        suggested_target=target[:128],
        occurrence_count=count,
        clean_other_fields_bps=clean_bps,
        rationale=reason[:240],
    )


def _build_enum_proposals(
    contract: DatasetContract,
    trackers: dict[str, _EnumFieldTracker],
    min_occurrences: int,
) -> list[SchemaEvolutionProposal]:
    spec_by_name = {f.field_name: f for f in contract.fields}
    proposals: list[SchemaEvolutionProposal] = []
    for fname in sorted(trackers):
        tracker = trackers[fname]
        if tracker.saturated or len(tracker.counts) > 16:
            continue
        spec = spec_by_name.get(fname)
        members = spec.enum_members if spec is not None else ()
        for token, count in sorted(tracker.counts.items()):
            if count < min_occurrences:
                continue
            cand = _evaluate_enum_token_candidate(
                contract,
                fname,
                members,
                token,
                count,
                tracker.clean_counts.get(token, 0),
            )
            if cand is not None:
                proposals.append(cand)
    return proposals


def _build_extra_field_proposals(
    event_source: str,
    event_discriminator: str,
    extra_counts: dict[str, dict[InferredValueKind, int]],
    min_occurrences: int,
) -> list[SchemaEvolutionProposal]:
    proposals: list[SchemaEvolutionProposal] = []
    for wire_key in sorted(extra_counts):
        kind_map = extra_counts[wire_key]
        non_null = {k: c for k, c in kind_map.items() if k != InferredValueKind.NULL}
        total = sum(non_null.values())
        if total < min_occurrences or not non_null:
            continue
        dom_kind, dom_count = max(non_null.items(), key=lambda kv: (kv[1], kv[0].value))
        stability_bps = compute_lane_bps(dom_count, total)
        if stability_bps < 9000:
            continue
        pid = sha256_wire_digest(
            f"alloy-prop:{event_source}:{event_discriminator}:{wire_key}:extra:{dom_kind}"
        )
        proposals.append(
            SchemaEvolutionProposal(
                proposal_id=pid,
                event_source=event_source,
                event_discriminator=event_discriminator,
                field_name=wire_key[:128],
                proposal_kind=ProposalKind.PROPOSE_NEW_SUBCLASS_FIELD,
                observed_token_or_kind=dom_kind.value,
                suggested_target=f"{wire_key}: {dom_kind.value}"[:128],
                occurrence_count=total,
                clean_other_fields_bps=stability_bps,
                rationale=(
                    f"Undeclared field '{wire_key}' observed {total}x with "
                    f"{stability_bps} bps {dom_kind.value} stability."
                ),
            )
        )
    return proposals


class StreamDriftProfiler:
    """Bounded stateful profiler accumulating stream telemetry and evolution proposals."""

    def __init__(
        self,
        contract: DatasetContract,
        *,
        reservoir_capacity: ReservoirCapInt = 128,
        min_proposal_occurrences: Annotated[int, Field(ge=1, le=100_000)] = 3,
    ) -> None:
        self._contract = contract
        self._cap = clamp_reservoir_capacity(reservoir_capacity)
        self._min_occ = min_proposal_occurrences
        self._enum_trackers: dict[str, _EnumFieldTracker] = {}
        self._extra_counts: dict[str, dict[InferredValueKind, int]] = {}

    def _record_extras(self, item: StreamDisposition) -> int:
        extras = item.trace.archived_extra_fields
        for ext in extras:
            if ext.wire_key not in self._extra_counts and len(self._extra_counts) >= self._cap:
                continue
            bucket = self._extra_counts.setdefault(ext.wire_key, {})
            bucket[ext.inferred_kind] = bucket.get(ext.inferred_kind, 0) + 1
        return len(extras)

    def _record_malformed(self, item: MalformedQuarantine) -> None:
        clean_single = len(item.diagnostics) == 1
        for diag in item.diagnostics:
            if diag.failure_code != FailureCode.UNMODELED_ENUM_TOKEN:
                continue
            tracker = self._enum_trackers.setdefault(
                diag.field_name,
                _EnumFieldTracker(self._cap),
            )
            tracker._observe(diag.raw_preview, clean_other_fields=clean_single)

    @jezz_callable
    def evaluate_batch(
        self,
        dispositions: Annotated[Sequence[StreamDisposition], Field(max_length=50_000)],
    ) -> StreamHealthSnapshot:
        """Ingest a batch of 3-lane dispositions and emit an updated StreamHealthSnapshot."""
        val_n = 0
        qa_n = 0
        mal_n = 0
        coerced_n = 0
        extra_n = 0
        total_ns = 0
        max_ns = 0

        for item in dispositions:
            dur = item.trace.ingress_duration_ns
            total_ns += dur
            if dur > max_ns:
                max_ns = dur
            coerced_n += len(item.trace.coercions_applied)
            extra_n += self._record_extras(item)
            if isinstance(item, ValidatedCoreEnvelope):
                val_n += 1
            elif isinstance(item, QaSentinelQuarantine):
                qa_n += 1
            else:
                mal_n += 1
                self._record_malformed(item)

        total = val_n + qa_n + mal_n
        enum_props = _build_enum_proposals(self._contract, self._enum_trackers, self._min_occ)
        extra_props = _build_extra_field_proposals(
            self._contract.event_source,
            self._contract.event_discriminator,
            self._extra_counts,
            self._min_occ,
        )
        all_props = sorted(
            [*enum_props, *extra_props],
            key=lambda p: (-p.occurrence_count, p.field_name, p.proposal_id),
        )
        return StreamHealthSnapshot(
            event_source=self._contract.event_source,
            event_discriminator=self._contract.event_discriminator,
            frames_processed=total,
            validated_count=val_n,
            qa_quarantine_count=qa_n,
            malformed_quarantine_count=mal_n,
            validated_bps=compute_lane_bps(val_n, total),
            qa_quarantine_bps=compute_lane_bps(qa_n, total),
            malformed_quarantine_bps=compute_lane_bps(mal_n, total),
            coerced_field_count=coerced_n,
            archived_extra_field_count=extra_n,
            total_ingress_duration_ns=total_ns,
            max_ingress_duration_ns=max_ns,
            proposals=tuple(all_props[:128]),
        )
