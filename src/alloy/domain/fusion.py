"""Tier 3 deterministic Union-Find transitive CorrelationKey stitching and conservation fusion."""

from collections.abc import Sequence
from enum import StrEnum
from typing import Annotated, Final

import icontract
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    IdentifierStr,
    LoopBudget,
    jezz_callable,
)
from pydantic import BaseModel, Field, TypeAdapter

from alloy.domain.core import CoreEvent
from alloy.domain.primitives import (
    CorrelationKey,
    CorrelationKeyTuple,
    MinorUnitsInt,
    Sha256DigestStr,
    conservation_delta_minor,
    sha256_wire_digest,
    sort_correlation_keys,
)

_PAYLOAD_DICT_ADAPTER: Final[TypeAdapter[dict[str, object]]] = TypeAdapter(dict[str, object])


class FusionVerdict(StrEnum):
    """Deterministic multi-hop lifecycle completeness and minor-unit conservation outcome."""

    RECONCILED = "reconciled"
    CONSERVATION_MISMATCH = "conservation_mismatch"
    INCOMPLETE_LIFECYCLE = "incomplete_lifecycle"


class LifecycleFusionSpec(BaseModel):
    """Domain-agnostic declarative specification for multi-hop lifecycle reconciliation."""

    model_config = STRICT_FROZEN_CONFIG

    lifecycle_name: IdentifierStr
    required_discriminators: Annotated[
        tuple[IdentifierStr, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(min_length=1, max_length=32),
    ]
    anchor_discriminator: IdentifierStr
    anchor_amount_field: IdentifierStr
    terminal_discriminator: IdentifierStr
    terminal_amount_field: IdentifierStr
    adjustment_discriminator: IdentifierStr | None = None
    adjustment_amount_field: IdentifierStr | None = None


class FusedLifecycleRecord(BaseModel):
    """Correlated multi-hop entity lifecycle timeline and integer conservation verdict."""

    model_config = STRICT_FROZEN_CONFIG

    component_id: Sha256DigestStr
    lifecycle_name: IdentifierStr
    verdict: FusionVerdict
    correlation_keys: CorrelationKeyTuple
    events: Annotated[
        tuple[CoreEvent, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(min_length=1, max_length=1024),
    ]
    present_discriminators: Annotated[
        tuple[IdentifierStr, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=64),
    ]
    missing_discriminators: Annotated[
        tuple[IdentifierStr, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=64),
    ]
    expected_minor: MinorUnitsInt
    actual_minor: MinorUnitsInt
    delta_minor: MinorUnitsInt


def _find_key_root(
    parents: dict[tuple[str, str], tuple[str, str]],
    node: tuple[str, str],
) -> tuple[str, str]:
    curr = node
    budget = LoopBudget(max_steps=len(parents) + 4)
    while parents[curr] != curr:
        budget.tick()
        parents[curr] = parents[parents[curr]]
        curr = parents[curr]
    return curr


def _union_key_pair(
    parents: dict[tuple[str, str], tuple[str, str]],
    left: tuple[str, str],
    right: tuple[str, str],
) -> None:
    root_l = _find_key_root(parents, left)
    root_r = _find_key_root(parents, right)
    if root_l == root_r:
        return
    if root_l < root_r:
        parents[root_r] = root_l
        return
    parents[root_l] = root_r


def _deduplicate_events(events: Sequence[CoreEvent]) -> list[CoreEvent]:
    by_uuid = {ev.core_uuid: ev for ev in events}
    return sorted(by_uuid.values(), key=lambda e: (e.source_event_at, e.core_uuid))


def _group_connected_events(
    events: Sequence[CoreEvent],
) -> list[tuple[CorrelationKeyTuple, tuple[CoreEvent, ...]]]:
    parents: dict[tuple[str, str], tuple[str, str]] = {}
    for ev in events:
        pairs = [(k.namespace, k.value) for k in ev.correlation_keys]
        for pair in pairs:
            parents.setdefault(pair, pair)
        for idx in range(1, len(pairs)):
            _union_key_pair(parents, pairs[0], pairs[idx])

    grouped_events: dict[tuple[str, str], list[CoreEvent]] = {}
    grouped_keys: dict[tuple[str, str], list[CorrelationKey]] = {}
    singleton_groups: list[tuple[CorrelationKeyTuple, tuple[CoreEvent, ...]]] = []

    for ev in events:
        if not ev.correlation_keys:
            singleton_groups.append(((), (ev,)))
            continue
        first_pair = (ev.correlation_keys[0].namespace, ev.correlation_keys[0].value)
        root = _find_key_root(parents, first_pair)
        grouped_events.setdefault(root, []).append(ev)
        grouped_keys.setdefault(root, []).extend(ev.correlation_keys)

    assembled: list[tuple[CorrelationKeyTuple, tuple[CoreEvent, ...]]] = []
    for root in sorted(grouped_events):
        sorted_keys = sort_correlation_keys(grouped_keys[root])
        ordered_evs = tuple(
            sorted(grouped_events[root], key=lambda e: (e.source_event_at, e.core_uuid))
        )
        assembled.append((sorted_keys, ordered_evs))
    assembled.extend(singleton_groups)
    return assembled


def _sum_stage_amount(
    events: Sequence[CoreEvent],
    discriminator: str,
    field_name: str,
) -> int:
    total = 0
    for ev in events:
        if ev.event_discriminator != discriminator:
            continue
        payload_obj = _PAYLOAD_DICT_ADAPTER.validate_json(ev.payload)
        val = payload_obj.get(field_name)
        if isinstance(val, int) and not isinstance(val, bool):
            total += val
    return total


def _compute_component_id(
    lifecycle_name: str,
    keys: CorrelationKeyTuple,
    events: Sequence[CoreEvent],
) -> Sha256DigestStr:
    if keys:
        key_repr = "|".join(f"{k.namespace}={k.value}" for k in keys)
        return sha256_wire_digest(f"alloy-comp:{lifecycle_name}:{key_repr}")
    return sha256_wire_digest(f"alloy-singleton:{lifecycle_name}:{events[0].core_uuid}")


@icontract.ensure(
    lambda expected_minor, actual_minor, adjustment_minor, result: (
        result[1] == (actual_minor + adjustment_minor) - expected_minor
    )
)
@jezz_callable
def verify_minor_unit_conservation(
    expected_minor: MinorUnitsInt,
    actual_minor: MinorUnitsInt,
    adjustment_minor: MinorUnitsInt = 0,
) -> tuple[FusionVerdict, MinorUnitsInt]:
    """Verify exact integer minor-unit conservation including optional signed adjustments."""
    effective_actual = actual_minor + adjustment_minor
    delta = conservation_delta_minor(expected_minor, effective_actual)
    verdict = FusionVerdict.RECONCILED if delta == 0 else FusionVerdict.CONSERVATION_MISMATCH
    return verdict, delta


@jezz_callable
def fuse_lifecycle_events(
    events: Annotated[Sequence[CoreEvent], Field(max_length=10_000)],
    spec: LifecycleFusionSpec,
) -> Annotated[tuple[FusedLifecycleRecord, ...], Field(max_length=10_000)]:
    """Correlate CoreEvents via transitive Union-Find and verify stage conservation."""
    if not events:
        return ()
    deduped = _deduplicate_events(events)
    components = _group_connected_events(deduped)
    records: list[FusedLifecycleRecord] = []

    for comp_keys, comp_events in components:
        present_set = {e.event_discriminator for e in comp_events}
        present = tuple(sorted(present_set))
        missing = tuple(d for d in spec.required_discriminators if d not in present_set)
        expected = _sum_stage_amount(
            comp_events,
            spec.anchor_discriminator,
            spec.anchor_amount_field,
        )
        actual = _sum_stage_amount(
            comp_events,
            spec.terminal_discriminator,
            spec.terminal_amount_field,
        )
        adj = 0
        if spec.adjustment_discriminator is not None and spec.adjustment_amount_field is not None:
            adj = _sum_stage_amount(
                comp_events,
                spec.adjustment_discriminator,
                spec.adjustment_amount_field,
            )

        cons_verdict, delta = verify_minor_unit_conservation(expected, actual, adj)
        verdict = FusionVerdict.INCOMPLETE_LIFECYCLE if missing else cons_verdict
        comp_id = _compute_component_id(spec.lifecycle_name, comp_keys, comp_events)
        records.append(
            FusedLifecycleRecord(
                component_id=comp_id,
                lifecycle_name=spec.lifecycle_name,
                verdict=verdict,
                correlation_keys=comp_keys,
                events=comp_events,
                present_discriminators=present,
                missing_discriminators=missing,
                expected_minor=expected,
                actual_minor=actual + adj,
                delta_minor=delta,
            )
        )

    records.sort(key=lambda r: r.component_id)
    return tuple(records)
