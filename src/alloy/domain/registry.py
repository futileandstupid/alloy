"""Immutable SchemaCatalog for CoreRecord DI, plugin discovery, and contract export."""

import importlib
import importlib.metadata
import importlib.util
import pkgutil
import sys
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Annotated

from jezz.guards import (
    IdentifierStr,
    InstanceGuard,
    LoopBudget,
    jezz_callable,
)
from pydantic import Field

from alloy.domain.airlock import (
    DatasetContract,
    DatasetContractBundle,
    FailureCode,
    FieldDiagnostic,
    NormalizationTrace,
    RawWireFrame,
    compute_error_fingerprint,
)
from alloy.domain.core import (
    CoreEvent,
    CoreRecord,
    CoreRecordType,
    MalformedQuarantine,
    StreamDisposition,
    compile_dataset_contract,
    ingest_wire_with_model,
)
from alloy.domain.primitives import SchemaVerStr, UtcIsoTimestampStr

type StreamRouteKey = tuple[IdentifierStr, IdentifierStr]
type ModelSeq = Annotated[Sequence[CoreRecordType], Field(max_length=256)]
type PackageNameSeq = Annotated[Sequence[IdentifierStr], Field(max_length=64)]


def _matches_any_package_prefix(mod_name: str, prefixes: Sequence[str]) -> bool:
    return any(mod_name == pref or mod_name.startswith(f"{pref}.") for pref in prefixes)


def _walk_and_import_packages(package_names: Sequence[str]) -> None:
    budget = LoopBudget(max_steps=1024)
    for pkg_name in package_names:
        budget.tick()
        importlib.import_module(pkg_name)
        spec = importlib.util.find_spec(pkg_name)
        if spec is None or spec.submodule_search_locations is None:
            continue
        for mod_info in pkgutil.walk_packages(
            spec.submodule_search_locations,
            prefix=f"{pkg_name}.",
        ):
            budget.tick()
            importlib.import_module(mod_info.name)


def _load_entry_point_models(group: str) -> list[type[CoreRecord]]:
    loaded: list[type[CoreRecord]] = []
    eps = importlib.metadata.entry_points(group=group)
    budget = LoopBudget(max_steps=256)
    for ep in eps:
        budget.tick()
        target = ep.load()
        if (
            isinstance(target, type)
            and issubclass(target, CoreRecord)
            and not target.__alloy_abstract__
        ):
            loaded.append(target)
        elif isinstance(target, Sequence):
            for item in target:
                if (
                    isinstance(item, type)
                    and issubclass(item, CoreRecord)
                    and not item.__alloy_abstract__
                ):
                    loaded.append(item)
    return loaded


def _is_discoverable_concrete_model(
    curr: type[CoreRecord],
    package_prefixes: Sequence[str],
) -> bool:
    if curr.__alloy_abstract__ or curr.__name__.startswith("_") or "<locals>" in curr.__qualname__:
        return False
    return _matches_any_package_prefix(curr.__module__, package_prefixes)


def _collect_concrete_descendants(package_prefixes: Sequence[str]) -> list[type[CoreRecord]]:
    if not package_prefixes:
        return []
    discovered: list[type[CoreRecord]] = []
    seen: set[type[CoreRecord]] = set()
    matching_names = sorted(
        name for name in tuple(sys.modules) if _matches_any_package_prefix(name, package_prefixes)
    )
    budget = LoopBudget(max_steps=4096)
    for mod_name in matching_names:
        budget.tick()
        mod = sys.modules.get(mod_name)
        if mod is None:
            continue
        mod_ns = vars(mod)
        for attr_name, candidate in sorted(mod_ns.items()):
            if (
                isinstance(candidate, type)
                and issubclass(candidate, CoreRecord)
                and candidate is not CoreRecord
                and attr_name == candidate.__name__
                and _is_discoverable_concrete_model(candidate, package_prefixes)
                and candidate not in seen
            ):
                seen.add(candidate)
                discovered.append(candidate)
    return discovered


def _freeze_model_maps(
    models: Sequence[type[CoreRecord]],
) -> tuple[Mapping[tuple[str, str], type[CoreRecord]], Mapping[tuple[str, str], DatasetContract]]:
    by_route: dict[tuple[str, str], type[CoreRecord]] = {}
    contracts: dict[tuple[str, str], DatasetContract] = {}
    for cls in models:
        if not issubclass(cls, CoreRecord) or cls.__alloy_abstract__:
            msg = f"Cannot register non-concrete CoreRecord class '{cls}'."
            raise ValueError(msg)
        route = (cls.__event_source__, cls.__event_discriminator__)
        existing = by_route.get(route)
        if existing is not None and existing is not cls:
            msg = (
                f"Duplicate CoreRecord stream route {route} between "
                f"'{existing.__qualname__}' and '{cls.__qualname__}'."
            )
            raise ValueError(msg)
        by_route[route] = cls
        contracts[route] = compile_dataset_contract(cls)
    ordered_routes = sorted(by_route)
    return (
        MappingProxyType({r: by_route[r] for r in ordered_routes}),
        MappingProxyType({r: contracts[r] for r in ordered_routes}),
    )


class SchemaCatalog:
    """Immutable dependency-injected catalog of concrete external CoreRecord stream schemas."""

    def __init__(
        self,
        models: ModelSeq,
    ) -> None:
        self._models_by_route, self._contracts_by_route = _freeze_model_maps(models)

    @classmethod
    @jezz_callable
    def from_models(cls, models: ModelSeq) -> SchemaCatalog:
        """Build an isolated SchemaCatalog from an explicit sequence of CoreRecord classes."""
        return cls(models)

    @classmethod
    @jezz_callable
    def discover(
        cls,
        package_names: PackageNameSeq = (),
        *,
        entry_point_group: IdentifierStr | None = "alloy.streams",
    ) -> SchemaCatalog:
        """Discover concrete CoreRecord descendants via entry points and package scanning."""
        explicit: list[type[CoreRecord]] = []
        if entry_point_group is not None:
            explicit.extend(_load_entry_point_models(entry_point_group))
        if package_names:
            _walk_and_import_packages(package_names)
        descendants = _collect_concrete_descendants(package_names)
        merged: list[type[CoreRecord]] = [*explicit]
        seen = set(merged)
        for item in descendants:
            if item not in seen:
                seen.add(item)
                merged.append(item)
        return cls(merged)

    @jezz_callable
    def routes(self) -> tuple[StreamRouteKey, ...]:
        """Return canonically ordered (event_source, event_discriminator) routes."""
        return tuple(self._models_by_route.keys())

    @jezz_callable
    def resolve_contract(
        self,
        event_source: IdentifierStr,
        event_discriminator: IdentifierStr,
    ) -> DatasetContract | None:
        """Look up the compiled DatasetContract for a stream route, or None if unregistered."""
        return self._contracts_by_route.get((event_source, event_discriminator))

    @jezz_callable
    def hydrate(self, event: CoreEvent) -> CoreRecord:
        """Polymorphically rehydrate a CoreEvent into its concrete CoreRecord subclass."""
        route = (event.event_source, event.event_discriminator)
        model_cls = self._models_by_route.get(route)
        if model_cls is None:
            msg = f"Unregistered stream route {route} in SchemaCatalog."
            raise KeyError(msg)
        return model_cls.from_core_event(event)

    @jezz_callable
    def ingest_frame(
        self,
        frame: RawWireFrame,
        validated_at: UtcIsoTimestampStr,
    ) -> StreamDisposition:
        """Route a RawWireFrame through its registered CoreRecord subclass or quarantine."""
        route = (frame.event_source, frame.event_discriminator)
        model_cls = self._models_by_route.get(route)
        contract = self._contracts_by_route.get(route)
        if model_cls is None or contract is None:
            diag = FieldDiagnostic(
                field_name="__route__",
                failure_code=FailureCode.UNKNOWN_STREAM_CONTRACT,
                raw_preview=f"{frame.event_source}:{frame.event_discriminator}"[:128],
                detail=f"No CoreRecord registered for route {route}.",
            )
            fp = compute_error_fingerprint(
                frame.event_source,
                frame.event_discriminator,
                "1-0-0",
                FailureCode.UNKNOWN_STREAM_CONTRACT,
                ("__route__",),
            )
            return MalformedQuarantine(
                frame=frame,
                schema_version="1-0-0",
                quarantined_at=validated_at,
                failure_code=FailureCode.UNKNOWN_STREAM_CONTRACT,
                error_fingerprint=fp,
                diagnostics=(diag,),
                trace=NormalizationTrace(),
            )
        return ingest_wire_with_model(frame, model_cls, validated_at, contract=contract)

    @jezz_callable
    def compile_bundle(self, bundle_version: SchemaVerStr = "1-0-0") -> DatasetContractBundle:
        """Export all registered stream contracts as a portable DatasetContractBundle."""
        ordered = tuple(self._contracts_by_route[r] for r in sorted(self._contracts_by_route))
        return DatasetContractBundle(bundle_version=bundle_version, contracts=ordered)


type GuardedSchemaCatalog = Annotated[SchemaCatalog, InstanceGuard(SchemaCatalog)]


@jezz_callable
def compile_contract_bundle(
    catalog: GuardedSchemaCatalog,
    bundle_version: SchemaVerStr = "1-0-0",
) -> DatasetContractBundle:
    """Functional helper exporting a DatasetContractBundle from an injected SchemaCatalog."""
    return catalog.compile_bundle(bundle_version=bundle_version)
