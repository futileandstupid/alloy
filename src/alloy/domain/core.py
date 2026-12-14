"""Canonical 9-field CoreEvent wire envelope, CoreRecord base class, and 3-lane dispositions."""

import sys
import time
import types
from dataclasses import dataclass
from enum import Enum, StrEnum
from typing import Annotated, ClassVar, Final, Literal, Self, TypeAliasType, get_args, get_origin

from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    IdentifierStr,
    jezz_callable,
)
from pydantic import BaseModel, Field, PlainValidator, TypeAdapter, ValidationError, model_validator
from pydantic.fields import FieldInfo

from alloy.domain.airlock import (
    DEFAULT_QA_SENTINELS,
    ConservationRuleSpec,
    DatasetContract,
    EnumAliasEntry,
    FailureCode,
    FieldCoercionSpec,
    FieldDiagnostic,
    FieldKind,
    NormalizationTrace,
    RawWireFrame,
    compute_error_fingerprint,
    run_tier1_airlock,
)
from alloy.domain.primitives import (
    BoundedWireStr,
    CanonicalJsonStr,
    CorrelationKey,
    CorrelationKeyTuple,
    MinorUnitsInt,
    SchemaVerStr,
    Sha256DigestStr,
    UtcIsoTimestampStr,
    UuidV5Str,
    canonicalize_jcs_payload,
    derive_core_uuid_v5,
    encode_jcs_arbitrary,
    sha256_wire_digest,
    sort_correlation_keys,
)

_DEFAULT_VALIDATED_AT: Final[str] = "1970-01-01T00:00:00.000Z"
_SENTINEL_SHA256: Final[str] = f"sha256:{'0' * 64}"
_SENTINEL_UUID_V5: Final[str] = "00000000-0000-5000-8000-000000000000"
_AUTO_TOKEN: Final[str] = "__auto__"

_CORE_ENVELOPE_EXCLUSIONS: Final[frozenset[str]] = frozenset(
    {
        "core_uuid",
        "content_hash",
        "schema_version",
        "core_validated_at",
        "event_discriminator",
        "event_source",
        "correlation_keys",
        "payload",
    }
)

_PAYLOAD_DICT_ADAPTER: Final[TypeAdapter[dict[str, object]]] = TypeAdapter(dict[str, object])


class DispositionLane(StrEnum):
    """Mutually exclusive 3-lane airlock output classification."""

    VALIDATED = "validated"
    QA_QUARANTINE = "qa_quarantine"
    MALFORMED_QUARANTINE = "malformed_quarantine"


@dataclass(frozen=True, kw_only=True)
class AlloyFieldMeta:
    """Declarative Annotated[...] metadata attached to fields of external CoreRecord subclasses."""

    kind: FieldKind | None = None
    wire_aliases: Annotated[
        tuple[IdentifierStr, ...],
        Field(max_length=16),
    ] = ()
    currency_scale: Annotated[int, Field(ge=0, le=6)] = 2
    enum_aliases: Annotated[
        tuple[EnumAliasEntry, ...],
        Field(max_length=256),
    ] = ()
    correlation_namespace: IdentifierStr | None = None
    check_qa_sentinel: bool = True
    min_int: MinorUnitsInt | None = None
    max_int: MinorUnitsInt | None = None


class CoreEvent(BaseModel):
    """Closed 9-field canonical wire envelope shared across Python and Go boundaries."""

    model_config = STRICT_FROZEN_CONFIG

    core_uuid: UuidV5Str
    content_hash: Sha256DigestStr
    schema_version: SchemaVerStr
    core_validated_at: UtcIsoTimestampStr
    source_event_at: UtcIsoTimestampStr
    event_discriminator: IdentifierStr
    event_source: IdentifierStr
    correlation_keys: CorrelationKeyTuple
    payload: CanonicalJsonStr

    @model_validator(mode="after")
    def _verify_envelope_tamper_seals(self) -> Self:
        expected_hash = sha256_wire_digest(self.payload)
        if self.content_hash != expected_hash:
            msg = (
                f"CoreEvent content_hash mismatch: got '{self.content_hash}', "
                f"expected '{expected_hash}'."
            )
            raise ValueError(msg)
        expected_uuid = derive_core_uuid_v5(
            self.event_source,
            self.event_discriminator,
            self.content_hash,
        )
        if self.core_uuid != expected_uuid:
            msg = (
                f"CoreEvent core_uuid mismatch: got '{self.core_uuid}', expected '{expected_uuid}'."
            )
            raise ValueError(msg)
        return self


def _extract_alloy_meta(field_info: FieldInfo) -> AlloyFieldMeta:
    for item in field_info.metadata:
        if isinstance(item, AlloyFieldMeta):
            return item
    return AlloyFieldMeta()


def _unwrap_non_none_type(annotation: object, *, remaining_depth: int = 16) -> object:
    if remaining_depth <= 0:
        return annotation
    if isinstance(annotation, TypeAliasType):
        return _unwrap_non_none_type(annotation.__value__, remaining_depth=remaining_depth - 1)
    origin = get_origin(annotation)
    if origin is Annotated:
        args = get_args(annotation)
        if args:
            return _unwrap_non_none_type(args[0], remaining_depth=remaining_depth - 1)
        return annotation
    if origin is types.UnionType:
        non_none = [a for a in get_args(annotation) if a is not type(None)]
        if len(non_none) == 1:
            return _unwrap_non_none_type(non_none[0], remaining_depth=remaining_depth - 1)
    return annotation


def _expand_meta_items(raw_items: tuple[object, ...] | list[object]) -> list[object]:
    expanded: list[object] = []
    for item in raw_items:
        expanded.append(item)
        if isinstance(item, FieldInfo):
            expanded.extend(item.metadata)
    return expanded


def _collect_annotation_metadata(
    annotation: object,
    *,
    remaining_depth: int = 16,
) -> list[object]:
    if remaining_depth <= 0 or annotation is None:
        return []
    if isinstance(annotation, TypeAliasType):
        return _collect_annotation_metadata(
            annotation.__value__,
            remaining_depth=remaining_depth - 1,
        )
    origin = get_origin(annotation)
    if origin is Annotated:
        args = get_args(annotation)
        base_meta = _collect_annotation_metadata(args[0], remaining_depth=remaining_depth - 1)
        return [*base_meta, *_expand_meta_items(args[1:])]
    if origin is types.UnionType:
        non_none = [a for a in get_args(annotation) if a is not type(None)]
        if len(non_none) == 1:
            return _collect_annotation_metadata(non_none[0], remaining_depth=remaining_depth - 1)
    return []


def _merge_int_bound(current: int | None, cand: object, *, pick_max: bool) -> int | None:
    if not isinstance(cand, int) or isinstance(cand, bool) or cand < 0:
        return current
    if current is None:
        return cand
    return max(current, cand) if pick_max else min(current, cand)


def _extract_string_constraints(
    kind: FieldKind,
    field_info: FieldInfo,
) -> tuple[int | None, int | None, str | None]:
    if kind != FieldKind.STRING:
        return None, None, None
    items = [
        *_collect_annotation_metadata(field_info.annotation),
        *_expand_meta_items(field_info.metadata),
    ]
    min_len: int | None = None
    max_len: int | None = None
    pattern: str | None = None
    for item in items:
        min_len = _merge_int_bound(min_len, getattr(item, "min_length", None), pick_max=True)
        max_len = _merge_int_bound(max_len, getattr(item, "max_length", None), pick_max=False)
        cand_pat = getattr(item, "pattern", None)
        if isinstance(cand_pat, str) and cand_pat:
            pattern = cand_pat
    return min_len, max_len, pattern


def _infer_field_kind_and_enums(
    fname: str,
    field_info: FieldInfo,
    meta: AlloyFieldMeta,
) -> tuple[FieldKind, tuple[str, ...]]:
    base_tp = _unwrap_non_none_type(field_info.annotation)
    enum_members: tuple[str, ...] = ()
    if isinstance(base_tp, type) and issubclass(base_tp, Enum):
        enum_members = tuple(str(member.value) for member in base_tp)
        return meta.kind or FieldKind.ENUM, enum_members
    if meta.kind is not None:
        return meta.kind, enum_members
    if fname == "source_event_at":
        return FieldKind.UTC_TIMESTAMP, enum_members
    if base_tp is bool:
        return FieldKind.BOOLEAN, enum_members
    if base_tp is int:
        return FieldKind.INTEGER, enum_members
    return FieldKind.STRING, enum_members


def _extract_correlation_keys_for_instance(instance: BaseModel) -> CorrelationKeyTuple:
    collected: list[CorrelationKey] = []
    for fname, field_info in type(instance).model_fields.items():
        if fname in _CORE_ENVELOPE_EXCLUSIONS:
            continue
        meta = _extract_alloy_meta(field_info)
        if meta.correlation_namespace is None:
            continue
        raw_val = getattr(instance, fname, None)
        if raw_val is None:
            continue
        str_val = str(raw_val.value) if isinstance(raw_val, Enum) else str(raw_val)
        if str_val.strip():
            collected.append(CorrelationKey(namespace=meta.correlation_namespace, value=str_val))
    return sort_correlation_keys(collected)


def _verify_or_assign_attr(
    instance: BaseModel,
    attr: str,
    computed: object,
    sentinel: object,
) -> None:
    current = getattr(instance, attr)
    if current != sentinel and current != computed:
        msg = f"CoreRecord.{attr} mismatch: got '{current}', expected '{computed}'."
        raise ValueError(msg)
    object.__setattr__(instance, attr, computed)


def _validate_core_record_cls_arg(val: object) -> type[CoreRecord]:
    if isinstance(val, type) and issubclass(val, CoreRecord):
        return val
    msg = f"Expected CoreRecord class, got '{val}'."
    raise ValueError(msg)


def _validate_core_record_inst(val: object) -> CoreRecord:
    if isinstance(val, CoreRecord):
        return val
    msg = f"Expected CoreRecord instance, got '{type(val).__name__}'."
    raise ValueError(msg)


class CoreRecord(BaseModel):
    """Abstract canonical base class inherited by all external dataset schemas."""

    model_config = STRICT_FROZEN_CONFIG

    __alloy_abstract__: ClassVar[bool] = True
    __event_source__: ClassVar[str] = ""
    __event_discriminator__: ClassVar[str] = ""
    __schema_version__: ClassVar[str] = "1-0-0"
    __qa_sentinels__: ClassVar[tuple[str, ...]] = DEFAULT_QA_SENTINELS
    __conservation_rule__: ClassVar[ConservationRuleSpec | None] = None

    core_uuid: UuidV5Str = _SENTINEL_UUID_V5
    content_hash: Sha256DigestStr = _SENTINEL_SHA256
    schema_version: SchemaVerStr = "1-0-0"
    core_validated_at: UtcIsoTimestampStr = _DEFAULT_VALIDATED_AT
    source_event_at: UtcIsoTimestampStr
    event_discriminator: IdentifierStr = _AUTO_TOKEN
    event_source: IdentifierStr = _AUTO_TOKEN
    correlation_keys: CorrelationKeyTuple = ()
    payload: CanonicalJsonStr = "{}"

    @classmethod
    def __pydantic_init_subclass__(cls, **kwargs: object) -> None:
        super().__pydantic_init_subclass__(**kwargs)
        if "__alloy_abstract__" not in cls.__dict__:
            cls.__alloy_abstract__ = False
        if not cls.__alloy_abstract__ and (
            not cls.__event_source__.strip() or not cls.__event_discriminator__.strip()
        ):
            msg = (
                f"Concrete CoreRecord subclass '{cls.__name__}' must declare non-empty "
                "'__event_source__' and '__event_discriminator__' ClassVars "
                "(or '__alloy_abstract__ = True')."
            )
            raise TypeError(msg)
        if not cls.__pydantic_complete__:
            mod = sys.modules.get(cls.__module__)
            ns = vars(mod) if mod is not None else None
            cls.model_rebuild(_types_namespace=ns)

    @model_validator(mode="after")
    def _seal_core_record_fields(self) -> Self:
        cls = type(self)
        if cls.__alloy_abstract__:
            msg = f"Abstract CoreRecord class '{cls.__name__}' cannot be instantiated directly."
            raise ValueError(msg)
        jcs_payload = canonicalize_jcs_payload(self, exclude_fields=_CORE_ENVELOPE_EXCLUSIONS)
        computed_hash = sha256_wire_digest(jcs_payload)
        src = cls.__event_source__
        disc = cls.__event_discriminator__
        ver = cls.__schema_version__
        computed_uuid = derive_core_uuid_v5(src, disc, computed_hash)
        keys = _extract_correlation_keys_for_instance(self)

        _verify_or_assign_attr(self, "event_source", src, _AUTO_TOKEN)
        _verify_or_assign_attr(self, "event_discriminator", disc, _AUTO_TOKEN)
        if "schema_version" not in self.model_fields_set:
            object.__setattr__(self, "schema_version", ver)
        elif self.schema_version != ver:
            msg = f"CoreRecord.schema_version '{self.schema_version}' != class '{ver}'."
            raise ValueError(msg)
        _verify_or_assign_attr(self, "payload", jcs_payload, "{}")
        _verify_or_assign_attr(self, "content_hash", computed_hash, _SENTINEL_SHA256)
        _verify_or_assign_attr(self, "core_uuid", computed_uuid, _SENTINEL_UUID_V5)
        _verify_or_assign_attr(self, "correlation_keys", keys, ())
        return self

    @jezz_callable
    def to_core_event(self) -> CoreEvent:
        """Project this validated subclass instance onto a closed 9-field CoreEvent."""
        return CoreEvent(
            core_uuid=self.core_uuid,
            content_hash=self.content_hash,
            schema_version=self.schema_version,
            core_validated_at=self.core_validated_at,
            source_event_at=self.source_event_at,
            event_discriminator=self.event_discriminator,
            event_source=self.event_source,
            correlation_keys=self.correlation_keys,
            payload=self.payload,
        )

    @classmethod
    @jezz_callable
    def from_core_event[R: "CoreRecord"](
        cls: Annotated[type[R], PlainValidator(_validate_core_record_cls_arg)],
        event: CoreEvent,
    ) -> Annotated[R, PlainValidator(_validate_core_record_inst)]:
        """Rehydrate this typed CoreRecord subclass from a tamper-verified CoreEvent."""
        if cls.__alloy_abstract__:
            msg = f"Cannot rehydrate abstract CoreRecord '{cls.__name__}' directly."
            raise ValueError(msg)
        if (
            event.event_source != cls.__event_source__
            or event.event_discriminator != cls.__event_discriminator__
        ):
            msg = (
                f"Stream mismatch for '{cls.__name__}': got "
                f"({event.event_source}, {event.event_discriminator}), expected "
                f"({cls.__event_source__}, {cls.__event_discriminator__})."
            )
            raise ValueError(msg)
        if (
            event.schema_version.split("-", maxsplit=1)[0]
            != cls.__schema_version__.split("-", maxsplit=1)[0]
        ):
            msg = (
                f"Breaking SchemaVer MODEL mismatch: event '{event.schema_version}' vs "
                f"model '{cls.__schema_version__}'."
            )
            raise ValueError(msg)
        if not cls.__pydantic_complete__:
            cls.model_rebuild()
        domain_fields = _PAYLOAD_DICT_ADAPTER.validate_json(event.payload)
        domain_fields["core_validated_at"] = event.core_validated_at
        merged_json = encode_jcs_arbitrary(domain_fields)
        return cls.model_validate_json(merged_json)

    @classmethod
    @jezz_callable
    def from_core_json[R: "CoreRecord"](
        cls: Annotated[type[R], PlainValidator(_validate_core_record_cls_arg)],
        raw_json: BoundedWireStr,
    ) -> Annotated[R, PlainValidator(_validate_core_record_inst)]:
        """Parse a CoreEvent JSON envelope and rehydrate this CoreRecord subclass."""
        envelope = CoreEvent.model_validate_json(raw_json)
        return cls.from_core_event(envelope)


type CoreRecordType = Annotated[type[CoreRecord], PlainValidator(_validate_core_record_cls_arg)]


def _serialize_field_default_jcs(field_info: FieldInfo) -> BoundedWireStr | None:
    if field_info.is_required():
        return None
    default_val = field_info.default
    if isinstance(default_val, Enum):
        return encode_jcs_arbitrary(str(default_val.value))
    return encode_jcs_arbitrary(default_val)


@jezz_callable
def compile_dataset_contract(model_cls: CoreRecordType) -> DatasetContract:
    """Introspect a concrete CoreRecord subclass and export its portable DatasetContract."""
    if not issubclass(model_cls, CoreRecord) or model_cls.__alloy_abstract__:
        msg = f"'{model_cls}' must be a concrete CoreRecord subclass."
        raise ValueError(msg)
    if not model_cls.__pydantic_complete__:
        model_cls.model_rebuild()
    specs: list[FieldCoercionSpec] = []
    for fname, field_info in model_cls.model_fields.items():
        if fname in _CORE_ENVELOPE_EXCLUSIONS:
            continue
        meta = _extract_alloy_meta(field_info)
        kind, enum_members = _infer_field_kind_and_enums(fname, field_info, meta)
        min_len, max_len, pattern = _extract_string_constraints(kind, field_info)
        specs.append(
            FieldCoercionSpec(
                field_name=fname,
                wire_aliases=meta.wire_aliases,
                kind=kind,
                required=field_info.is_required(),
                default_jcs=_serialize_field_default_jcs(field_info),
                currency_scale=meta.currency_scale,
                enum_members=enum_members,
                enum_aliases=meta.enum_aliases,
                correlation_namespace=meta.correlation_namespace,
                check_qa_sentinel=meta.check_qa_sentinel,
                min_int=meta.min_int,
                max_int=meta.max_int,
                min_length=min_len,
                max_length=max_len,
                pattern=pattern,
            )
        )
    return DatasetContract(
        event_source=model_cls.__event_source__,
        event_discriminator=model_cls.__event_discriminator__,
        schema_version=model_cls.__schema_version__,
        fields=tuple(specs),
        qa_sentinel_tokens=model_cls.__qa_sentinels__,
        conservation_rule=model_cls.__conservation_rule__,
    )


class ValidatedCoreEnvelope(BaseModel):
    """Lane A output pairing sealed CoreEvent with Tier 0 arrival time and hygiene trace."""

    model_config = STRICT_FROZEN_CONFIG

    lane: Literal[DispositionLane.VALIDATED] = DispositionLane.VALIDATED
    core_event: CoreEvent
    wire_sha256: Sha256DigestStr
    ingested_at: UtcIsoTimestampStr
    trace: NormalizationTrace


class QaSentinelQuarantine(BaseModel):
    """Lane B output isolating QA/test environment sentinel frames away from production."""

    model_config = STRICT_FROZEN_CONFIG

    lane: Literal[DispositionLane.QA_QUARANTINE] = DispositionLane.QA_QUARANTINE
    frame: RawWireFrame
    schema_version: SchemaVerStr
    quarantined_at: UtcIsoTimestampStr
    error_fingerprint: Sha256DigestStr
    diagnostics: Annotated[
        tuple[FieldDiagnostic, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(min_length=1, max_length=128),
    ]
    trace: NormalizationTrace


class MalformedQuarantine(BaseModel):
    """Lane C output holding uncoercible or unmodeled frames intact for drift replay."""

    model_config = STRICT_FROZEN_CONFIG

    lane: Literal[DispositionLane.MALFORMED_QUARANTINE] = DispositionLane.MALFORMED_QUARANTINE
    frame: RawWireFrame
    schema_version: SchemaVerStr
    quarantined_at: UtcIsoTimestampStr
    failure_code: FailureCode
    error_fingerprint: Sha256DigestStr
    diagnostics: Annotated[
        tuple[FieldDiagnostic, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(min_length=1, max_length=128),
    ]
    trace: NormalizationTrace


type StreamDisposition = ValidatedCoreEnvelope | QaSentinelQuarantine | MalformedQuarantine


def _with_elapsed(trace: NormalizationTrace, start_ns: int) -> NormalizationTrace:
    elapsed = max(0, time.perf_counter_ns() - start_ns)
    return trace.model_copy(update={"ingress_duration_ns": elapsed})


@jezz_callable
def ingest_wire_with_model(
    frame: RawWireFrame,
    model_cls: CoreRecordType,
    validated_at: UtcIsoTimestampStr,
    contract: DatasetContract | None = None,
) -> StreamDisposition:
    """Execute Tier 1 airlock + Tier 2 CoreRecord validation with zero dropped frames."""
    start_ns = time.perf_counter_ns()
    active_contract = contract if contract is not None else compile_dataset_contract(model_cls)
    t1 = run_tier1_airlock(frame, active_contract)

    if not t1.passed or t1.normalized_json is None:
        timed_trace = _with_elapsed(t1.trace, start_ns)
        fail_code = t1.failure_code or FailureCode.UNCOERCIBLE_FIELD_VALUE
        field_names = [d.field_name for d in t1.diagnostics]
        fp = compute_error_fingerprint(
            frame.event_source,
            frame.event_discriminator,
            active_contract.schema_version,
            fail_code,
            field_names,
        )
        if t1.is_qa_sentinel:
            return QaSentinelQuarantine(
                frame=frame,
                schema_version=active_contract.schema_version,
                quarantined_at=validated_at,
                error_fingerprint=fp,
                diagnostics=t1.diagnostics,
                trace=timed_trace,
            )
        return MalformedQuarantine(
            frame=frame,
            schema_version=active_contract.schema_version,
            quarantined_at=validated_at,
            failure_code=fail_code,
            error_fingerprint=fp,
            diagnostics=t1.diagnostics,
            trace=timed_trace,
        )

    norm_map = _PAYLOAD_DICT_ADAPTER.validate_json(t1.normalized_json)
    norm_map["core_validated_at"] = validated_at
    if not model_cls.__pydantic_complete__:
        model_cls.model_rebuild()
    try:
        record = model_cls.model_validate_json(encode_jcs_arbitrary(norm_map))
    except ValidationError as exc:
        diags = [
            FieldDiagnostic(
                field_name=".".join(str(p) for p in err["loc"])[:128] or "__model__",
                failure_code=FailureCode.TIER2_SCHEMA_REJECTION,
                raw_preview=str(err.get("input", ""))[:80] or "<rejected>",
                detail=err["msg"][:240],
            )
            for err in exc.errors()[:32]
        ]
        fp = compute_error_fingerprint(
            frame.event_source,
            frame.event_discriminator,
            active_contract.schema_version,
            FailureCode.TIER2_SCHEMA_REJECTION,
            [d.field_name for d in diags],
        )
        return MalformedQuarantine(
            frame=frame,
            schema_version=active_contract.schema_version,
            quarantined_at=validated_at,
            failure_code=FailureCode.TIER2_SCHEMA_REJECTION,
            error_fingerprint=fp,
            diagnostics=tuple(diags),
            trace=_with_elapsed(t1.trace, start_ns),
        )

    return ValidatedCoreEnvelope(
        core_event=record.to_core_event(),
        wire_sha256=frame.wire_sha256,
        ingested_at=frame.ingested_at,
        trace=_with_elapsed(t1.trace, start_ns),
    )
