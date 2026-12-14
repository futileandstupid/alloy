"""Tier 0 wire framing, DatasetContract schemas, and Tier 1 table-driven coercion airlock."""

from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Final, Self

from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_TUPLE_VALIDATOR,
    BoundedText,
    BudgetExceededError,
    IdentifierStr,
    NonNegativeInt,
    ShortText,
    jezz_callable,
)
from pydantic import BaseModel, Field, TypeAdapter, ValidationError, model_validator

from alloy.domain.primitives import (
    BoundedWireStr,
    MinorUnitsInt,
    SchemaVerStr,
    Sha256DigestStr,
    UtcIsoTimestampStr,
    encode_jcs_arbitrary,
    normalize_nfc_text,
    sha256_wire_digest,
)

type WireJsonValue = (
    bool | int | float | str | list[WireJsonValue] | dict[str, WireJsonValue] | None
)
_WIRE_JSON_ADAPTER: Final[TypeAdapter[WireJsonValue]] = TypeAdapter(WireJsonValue)

DEFAULT_QA_SENTINELS: Final[tuple[str, ...]] = (
    "test",
    "qatest",
    "qasmoke",
    "dummy",
    "sample",
    "sandboxtest",
    "testuser",
    "testvalue",
)

_FALLBACK_DATE_FORMATS: Final[tuple[str, ...]] = (
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y",
    "%Y/%m/%d %H:%M:%S",
    "%Y/%m/%d",
    "%Y%m%dT%H%M%SZ",
    "%Y%m%d",
)
_TRUE_STRINGS: Final[frozenset[str]] = frozenset({"true", "1", "yes", "y"})
_FALSE_STRINGS: Final[frozenset[str]] = frozenset({"false", "0", "no", "n"})
_CURRENCY_SYMBOLS: Final[frozenset[str]] = frozenset({"$", "€", "£", "¥"})
_FOLD_STRIP_CHARS: Final[frozenset[str]] = frozenset({" ", "_", "-", "/", "."})


class FieldKind(StrEnum):
    """Canonical field coercion target kinds supported by Tier 1 airlock and Go SDK."""

    STRING = "string"
    INTEGER = "integer"
    MINOR_UNITS = "minor_units"
    CURRENCY_CODE = "currency_code"
    BOOLEAN = "boolean"
    UTC_TIMESTAMP = "utc_timestamp"
    ENUM = "enum"


class CoercionKind(StrEnum):
    """Structured audit tag recording a deterministic Tier 1 normalization step."""

    WIRE_KEY_ALIASED = "wire_key_aliased"
    UNICODE_NFC_NORMALIZED = "unicode_nfc_normalized"
    LEXICAL_ENUM_FOLDED = "lexical_enum_folded"
    CURRENCY_STRING_PARSED = "currency_string_parsed"
    TIMESTAMP_NORMALIZED = "timestamp_normalized"
    BOOLEAN_COERCED = "boolean_coerced"
    INTEGER_STRING_PARSED = "integer_string_parsed"


class InferredValueKind(StrEnum):
    """Coarse JSON token classification recorded when archiving undeclared extra fields."""

    NULL = "null"
    BOOL = "bool"
    INT = "int"
    FLOAT = "float"
    STRING = "string"
    ARRAY = "array"
    OBJECT = "object"


class FailureCode(StrEnum):
    """Deterministic quarantine failure codes enabling O(1) error fingerprinting."""

    MALFORMED_JSON_FRAME = "malformed_json_frame"
    NON_OBJECT_JSON_ROOT = "non_object_json_root"
    UNKNOWN_STREAM_CONTRACT = "unknown_stream_contract"
    MISSING_REQUIRED_FIELD = "missing_required_field"
    UNCOERCIBLE_FIELD_VALUE = "uncoercible_field_value"
    UNMODELED_ENUM_TOKEN = "unmodeled_enum_token"
    CONSERVATION_RULE_BREACH = "conservation_rule_breach"
    TIER2_SCHEMA_REJECTION = "tier2_schema_rejection"
    QA_SENTINEL_DETECTED = "qa_sentinel_detected"


class EnumAliasEntry(BaseModel):
    """Folded lexical synonym mapping to a canonical enum member identifier."""

    model_config = STRICT_FROZEN_CONFIG

    alias_folded: ShortText
    canonical_value: IdentifierStr

    @model_validator(mode="after")
    def _normalize_folded_alias(self) -> Self:
        folded = fold_lexical_token(self.alias_folded)
        if not folded:
            msg = "EnumAliasEntry.alias_folded must contain at least one alphanumeric character."
            raise ValueError(msg)
        if folded != self.alias_folded:
            object.__setattr__(self, "alias_folded", folded)
        return self


class FieldCoercionSpec(BaseModel):
    """Declarative Tier 1 normalization, sentinel, and join-key spec for one field."""

    model_config = STRICT_FROZEN_CONFIG

    field_name: IdentifierStr
    wire_aliases: Annotated[
        tuple[IdentifierStr, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=16),
    ] = ()
    kind: FieldKind
    required: bool = True
    default_jcs: BoundedWireStr | None = None
    currency_scale: Annotated[int, Field(ge=0, le=6)] = 2
    enum_members: Annotated[
        tuple[IdentifierStr, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=128),
    ] = ()
    enum_aliases: Annotated[
        tuple[EnumAliasEntry, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=256),
    ] = ()
    correlation_namespace: IdentifierStr | None = None
    check_qa_sentinel: bool = True
    min_int: MinorUnitsInt | None = None
    max_int: MinorUnitsInt | None = None
    min_length: NonNegativeInt | None = None
    max_length: NonNegativeInt | None = None
    pattern: ShortText | None = None


class ConservationRuleSpec(BaseModel):
    """Exact additive integer minor-unit conservation law within a dataset."""

    model_config = STRICT_FROZEN_CONFIG

    total_field: IdentifierStr
    component_fields: Annotated[
        tuple[IdentifierStr, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(min_length=1, max_length=16),
    ]


class DatasetContract(BaseModel):
    """Language-neutral normalization and CoreEvent contract compiled from a CoreRecord class."""

    model_config = STRICT_FROZEN_CONFIG

    event_source: IdentifierStr
    event_discriminator: IdentifierStr
    schema_version: SchemaVerStr = "1-0-0"
    source_timestamp_field: IdentifierStr = "source_event_at"
    fields: Annotated[
        tuple[FieldCoercionSpec, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(min_length=1, max_length=128),
    ]
    qa_sentinel_tokens: Annotated[
        tuple[ShortText, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=64),
    ] = DEFAULT_QA_SENTINELS
    conservation_rule: ConservationRuleSpec | None = None


class DatasetContractBundle(BaseModel):
    """Portable manifest bundle exported from Python SchemaCatalog for Go runtime parity."""

    model_config = STRICT_FROZEN_CONFIG

    bundle_version: SchemaVerStr = "1-0-0"
    contracts: Annotated[
        tuple[DatasetContract, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=256),
    ]


class RawWireFrame(BaseModel):
    """Tier 0 immutable wire capture preserving raw bytes digest and perimeter arrival time."""

    model_config = STRICT_FROZEN_CONFIG

    event_source: IdentifierStr
    event_discriminator: IdentifierStr
    raw_payload: BoundedWireStr
    wire_sha256: Sha256DigestStr
    ingested_at: UtcIsoTimestampStr


class AppliedCoercion(BaseModel):
    """Single Tier 1 normalization transformation applied to a field."""

    model_config = STRICT_FROZEN_CONFIG

    field_name: IdentifierStr
    coercion_kind: CoercionKind


class ArchivedExtraField(BaseModel):
    """Undeclared upstream wire key stripped and rescued prior to strict Tier 2 validation."""

    model_config = STRICT_FROZEN_CONFIG

    wire_key: ShortText
    jcs_value: BoundedWireStr
    inferred_kind: InferredValueKind


class NormalizationTrace(BaseModel):
    """Out-of-band Tier 1 hygiene metadata kept outside CoreEvent to preserve hash invariance."""

    model_config = STRICT_FROZEN_CONFIG

    coercions_applied: Annotated[
        tuple[AppliedCoercion, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=256),
    ] = ()
    archived_extra_fields: Annotated[
        tuple[ArchivedExtraField, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=256),
    ] = ()
    ingress_duration_ns: NonNegativeInt = 0


class FieldDiagnostic(BaseModel):
    """Actionable field-level rejection or sentinel diagnostic."""

    model_config = STRICT_FROZEN_CONFIG

    field_name: IdentifierStr
    failure_code: FailureCode
    raw_preview: ShortText
    detail: ShortText


@jezz_callable
def frame_raw_wire(
    event_source: IdentifierStr,
    event_discriminator: IdentifierStr,
    raw_payload: BoundedWireStr,
    ingested_at: UtcIsoTimestampStr,
) -> RawWireFrame:
    """Construct a Tier 0 RawWireFrame with SHA-256 provenance digest."""
    return RawWireFrame(
        event_source=event_source,
        event_discriminator=event_discriminator,
        raw_payload=raw_payload,
        wire_sha256=sha256_wire_digest(raw_payload),
        ingested_at=ingested_at,
    )


@jezz_callable
def fold_lexical_token(raw: BoundedText) -> BoundedText:
    """Fold case, whitespace, and separator punctuation for deterministic synonym lookup."""
    nfc = normalize_nfc_text(raw).strip().lower()
    return "".join(ch for ch in nfc if ch not in _FOLD_STRIP_CHARS)


def _split_fold_segments(trimmed: str) -> list[str]:
    normalized_seps = "".join(" " if ch in _FOLD_STRIP_CHARS else ch for ch in trimmed)
    return [seg for seg in normalized_seps.split(" ") if seg]


@jezz_callable
def is_qa_sentinel_token(
    raw: BoundedText,
    sentinel_tokens: Annotated[Sequence[ShortText], Field(max_length=64)] = DEFAULT_QA_SENTINELS,
) -> bool:
    """Return True iff raw matches a configured QA/test environment sentinel literal."""
    if not sentinel_tokens:
        return False
    trimmed = normalize_nfc_text(raw).strip().lower()
    if not trimmed:
        return False
    folded = fold_lexical_token(trimmed)
    sentinel_set = {tok_f for tok in sentinel_tokens if (tok_f := fold_lexical_token(tok))}
    if not folded or not sentinel_set:
        return False
    if folded in sentinel_set:
        return True
    segments = _split_fold_segments(trimmed)
    if len(segments) >= 2:
        head = segments[0]
        if head in sentinel_set:
            return True
        if head == "qa" and any(s.startswith("qa") for s in sentinel_set):
            return True
    return False


@jezz_callable
def compute_error_fingerprint(
    event_source: IdentifierStr,
    event_discriminator: IdentifierStr,
    schema_version: SchemaVerStr,
    failure_code: FailureCode,
    field_names: Annotated[Sequence[IdentifierStr], Field(max_length=128)],
) -> Sha256DigestStr:
    """Compute deterministic SHA-256 quarantine grouping fingerprint."""
    ordered_fields = ",".join(sorted(set(field_names)))
    material = (
        f"alloy-err:{event_source}:{event_discriminator}:"
        f"{schema_version}:{failure_code}:{ordered_fields}"
    )
    return sha256_wire_digest(material)


def _infer_value_kind(val: WireJsonValue) -> InferredValueKind:
    if val is None:
        return InferredValueKind.NULL
    if isinstance(val, bool):
        return InferredValueKind.BOOL
    if isinstance(val, int):
        return InferredValueKind.INT
    if isinstance(val, float):
        return InferredValueKind.FLOAT
    if isinstance(val, str):
        return InferredValueKind.STRING
    if isinstance(val, list):
        return InferredValueKind.ARRAY
    return InferredValueKind.OBJECT


def _format_utc_millis(dt: datetime, ms: int) -> str:
    utc_dt = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return f"{utc_dt:%Y-%m-%dT%H:%M:%S}.{ms:03d}Z"


def _try_parse_iso(trimmed: str) -> str | None:
    if "-" not in trimmed or not ("T" in trimmed or " " in trimmed or len(trimmed) == 10):
        return None
    iso_candidate = trimmed[:-1] + "+00:00" if trimmed.endswith("Z") else trimmed
    try:
        dt = datetime.fromisoformat(iso_candidate)
    except ValueError:
        return None
    return _format_utc_millis(dt, dt.microsecond // 1000)


def _parse_iso_or_fallback(trimmed: str) -> str:
    iso_res = _try_parse_iso(trimmed)
    if iso_res is not None:
        return iso_res
    for layout in _FALLBACK_DATE_FORMATS:
        try:
            dt = datetime.strptime(trimmed, layout)
            return _format_utc_millis(dt, 0)
        except ValueError:
            continue
    msg = f"Unsupported timestamp format: '{trimmed[:48]}'."
    raise ValueError(msg)


def _coerce_timestamp(
    raw: WireJsonValue,
    _spec: FieldCoercionSpec,
) -> tuple[object, CoercionKind | None]:
    if isinstance(raw, int) and not isinstance(raw, bool):
        if raw < 0 or raw > 32_503_680_000_000:
            msg = f"Epoch timestamp out of range: {raw}."
            raise ValueError(msg)
        sec, ms = divmod(raw, 1000) if raw >= 100_000_000_000 else (raw, 0)
        dt = datetime.fromtimestamp(sec, tz=UTC)
        return _format_utc_millis(dt, ms), CoercionKind.TIMESTAMP_NORMALIZED
    if isinstance(raw, str):
        trimmed = normalize_nfc_text(raw).strip()
        formatted = _parse_iso_or_fallback(trimmed)
        kind = None if formatted == trimmed else CoercionKind.TIMESTAMP_NORMALIZED
        return formatted, kind
    msg = f"Cannot coerce {type(raw).__name__} to UTC timestamp."
    raise ValueError(msg)


def _parse_decimal_currency_parts(cleaned: str, scale: int, raw_label: str) -> int:
    whole_str, _, frac_str = cleaned.partition(".")
    whole_ok = whole_str.isdigit() or (whole_str == "" and frac_str != "")
    frac_ok = frac_str == "" or frac_str.isdigit()
    if not whole_ok or not frac_ok or len(frac_str) > scale:
        msg = f"Invalid currency decimal '{raw_label[:48]}' for scale {scale}."
        raise ValueError(msg)
    frac_val = int(frac_str.ljust(scale, "0")) if scale > 0 else 0
    scale_factor = int(10**scale)
    return int(whole_str or "0") * scale_factor + frac_val


def _parse_currency_string(trimmed: str, scale: int) -> int:
    sign = -1 if trimmed.startswith("-") else 1
    body = trimmed[1:].strip() if trimmed[:1] in {"+", "-"} else trimmed
    has_sym = bool(body) and body[0] in _CURRENCY_SYMBOLS
    unprefixed = body[1:].strip() if has_sym else body
    cleaned = unprefixed.replace(",", "").replace("_", "")
    if not cleaned:
        msg = "Empty currency string."
        raise ValueError(msg)
    if "." in cleaned or has_sym:
        return sign * _parse_decimal_currency_parts(cleaned, scale, trimmed)
    if not cleaned.isdigit():
        msg = f"Invalid integer currency literal '{trimmed[:48]}'."
        raise ValueError(msg)
    return sign * int(cleaned)


def _check_int_bounds(val: int, spec: FieldCoercionSpec) -> int:
    if spec.min_int is not None and val < spec.min_int:
        msg = f"Value {val} below minimum {spec.min_int}."
        raise ValueError(msg)
    if spec.max_int is not None and val > spec.max_int:
        msg = f"Value {val} exceeds maximum {spec.max_int}."
        raise ValueError(msg)
    return val


def _coerce_minor_units(
    raw: WireJsonValue,
    spec: FieldCoercionSpec,
) -> tuple[object, CoercionKind | None]:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return _check_int_bounds(raw, spec), None
    if isinstance(raw, str):
        parsed = _parse_currency_string(normalize_nfc_text(raw).strip(), spec.currency_scale)
        return _check_int_bounds(parsed, spec), CoercionKind.CURRENCY_STRING_PARSED
    msg = f"Cannot coerce {type(raw).__name__} to minor units."
    raise ValueError(msg)


def _coerce_integer(
    raw: WireJsonValue,
    spec: FieldCoercionSpec,
) -> tuple[object, CoercionKind | None]:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return _check_int_bounds(raw, spec), None
    if isinstance(raw, str):
        trimmed = normalize_nfc_text(raw).strip()
        body = trimmed[1:] if trimmed[:1] in {"+", "-"} else trimmed
        if not body or not body.isdigit():
            msg = f"Invalid integer string '{trimmed[:48]}'."
            raise ValueError(msg)
        return _check_int_bounds(int(trimmed), spec), CoercionKind.INTEGER_STRING_PARSED
    msg = f"Cannot coerce {type(raw).__name__} to integer."
    raise ValueError(msg)


def _coerce_boolean(
    raw: WireJsonValue,
    _spec: FieldCoercionSpec,
) -> tuple[object, CoercionKind | None]:
    if isinstance(raw, bool):
        return raw, None
    if isinstance(raw, int):
        if raw in {0, 1}:
            return bool(raw), CoercionKind.BOOLEAN_COERCED
        msg = f"Integer {raw} is not a valid boolean (0 or 1)."
        raise ValueError(msg)
    if isinstance(raw, str):
        folded = fold_lexical_token(raw)
        if folded in _TRUE_STRINGS:
            return True, CoercionKind.BOOLEAN_COERCED
        if folded in _FALSE_STRINGS:
            return False, CoercionKind.BOOLEAN_COERCED
    msg = "Cannot coerce value to boolean."
    raise ValueError(msg)


def _coerce_currency_code(
    raw: WireJsonValue,
    _spec: FieldCoercionSpec,
) -> tuple[object, CoercionKind | None]:
    if not isinstance(raw, str):
        msg = f"Currency code must be string, got {type(raw).__name__}."
        raise ValueError(msg)
    upper = normalize_nfc_text(raw).strip().upper()
    if len(upper) != 3 or not upper.isalpha() or not upper.isascii():
        msg = f"Invalid ISO-4217 currency code '{upper[:16]}'."
        raise ValueError(msg)
    kind = None if upper == raw else CoercionKind.LEXICAL_ENUM_FOLDED
    return upper, kind


def _coerce_string(
    raw: WireJsonValue,
    _spec: FieldCoercionSpec,
) -> tuple[object, CoercionKind | None]:
    if not isinstance(raw, str):
        msg = f"Expected string, got {type(raw).__name__}."
        raise ValueError(msg)
    nfc = normalize_nfc_text(raw)
    kind = None if nfc == raw else CoercionKind.UNICODE_NFC_NORMALIZED
    return nfc, kind


def _coerce_enum(
    raw: WireJsonValue,
    spec: FieldCoercionSpec,
) -> tuple[object, CoercionKind | None]:
    if not isinstance(raw, str):
        msg = f"Enum field '{spec.field_name}' requires string token, got {type(raw).__name__}."
        raise ValueError(msg)
    nfc = normalize_nfc_text(raw).strip()
    if nfc in spec.enum_members:
        return nfc, None
    folded = fold_lexical_token(nfc)
    alias_map = {
        fold_lexical_token(entry.alias_folded): entry.canonical_value for entry in spec.enum_aliases
    }
    for member in spec.enum_members:
        alias_map.setdefault(fold_lexical_token(member), member)
    matched = alias_map.get(folded)
    if matched is not None:
        return matched, CoercionKind.LEXICAL_ENUM_FOLDED
    msg = f"Unmodeled enum token '{nfc[:48]}' for '{spec.field_name}'."
    raise KeyError(msg)


type _FieldCoercerFn = Callable[
    [WireJsonValue, FieldCoercionSpec],
    tuple[object, CoercionKind | None],
]

_COERCER_DISPATCH: Final[Mapping[FieldKind, _FieldCoercerFn]] = MappingProxyType(
    {
        FieldKind.STRING: _coerce_string,
        FieldKind.INTEGER: _coerce_integer,
        FieldKind.MINOR_UNITS: _coerce_minor_units,
        FieldKind.CURRENCY_CODE: _coerce_currency_code,
        FieldKind.BOOLEAN: _coerce_boolean,
        FieldKind.UTC_TIMESTAMP: _coerce_timestamp,
        FieldKind.ENUM: _coerce_enum,
    }
)


class Tier1Outcome(BaseModel):
    """Internal closed handoff from Tier 1 airlock to Tier 2 CoreRecord validation."""

    model_config = STRICT_FROZEN_CONFIG

    passed: bool
    is_qa_sentinel: bool = False
    failure_code: FailureCode | None = None
    normalized_json: BoundedWireStr | None = None
    trace: NormalizationTrace = NormalizationTrace()
    diagnostics: Annotated[
        tuple[FieldDiagnostic, ...],
        WIRE_TUPLE_VALIDATOR,
        Field(max_length=128),
    ] = ()


def _preview_raw(val: WireJsonValue) -> str:
    if isinstance(val, str):
        rendered = val
    else:
        try:
            rendered = encode_jcs_arbitrary(val)
        except BudgetExceededError, RecursionError, ValidationError, ValueError, TypeError:
            rendered = f"<{type(val).__name__}>"
    trimmed = rendered.strip()
    return (trimmed[:80] if trimmed else "<empty>")[:128]


def _resolve_wire_field(
    obj: Mapping[str, WireJsonValue],
    spec: FieldCoercionSpec,
) -> tuple[bool, WireJsonValue, bool, set[str]]:
    consumed: set[str] = set()
    if spec.field_name in obj:
        consumed.add(spec.field_name)
        for alias in spec.wire_aliases:
            if alias in obj:
                consumed.add(alias)
        return True, obj[spec.field_name], False, consumed
    for alias in spec.wire_aliases:
        if alias in obj:
            consumed.add(alias)
            return True, obj[alias], True, consumed
    return False, None, False, consumed


def _normalize_extra_wire_key(raw_key: str) -> str:
    trimmed = normalize_nfc_text(raw_key[:512]).strip()
    return trimmed[:128] or "_"


def _archive_undeclared_keys(
    obj: Mapping[str, WireJsonValue],
    declared_keys: set[str],
) -> tuple[list[ArchivedExtraField], FieldDiagnostic | None]:
    extras: list[ArchivedExtraField] = []
    undeclared = [k for k in sorted(obj) if k not in declared_keys][:256]
    for key in undeclared:
        norm_key = _normalize_extra_wire_key(key)
        val = obj[key]
        try:
            jcs_val = encode_jcs_arbitrary(val)
            extras.append(
                ArchivedExtraField(
                    wire_key=norm_key,
                    jcs_value=jcs_val,
                    inferred_kind=_infer_value_kind(val),
                )
            )
        except (BudgetExceededError, RecursionError, ValidationError, ValueError, TypeError) as exc:
            diag = FieldDiagnostic(
                field_name="__extra__",
                failure_code=FailureCode.MALFORMED_JSON_FRAME,
                raw_preview=norm_key[:80],
                detail=(str(exc)[:240] or "Extra wire field exceeded JCS depth or size budget."),
            )
            return extras, diag
    return extras, None


def _check_conservation_spec(
    rule: ConservationRuleSpec,
    normalized: Mapping[str, object],
) -> FieldDiagnostic | None:
    total_val = normalized.get(rule.total_field)
    if not isinstance(total_val, int) or isinstance(total_val, bool):
        return None
    comp_sum = 0
    for comp_name in rule.component_fields:
        comp_val = normalized.get(comp_name)
        if not isinstance(comp_val, int) or isinstance(comp_val, bool):
            return None
        comp_sum += comp_val
    if comp_sum == total_val:
        return None
    return FieldDiagnostic(
        field_name=rule.total_field,
        failure_code=FailureCode.CONSERVATION_RULE_BREACH,
        raw_preview=str(total_val),
        detail=f"Expected component sum {comp_sum} == {rule.total_field} ({total_val}).",
    )


def _process_single_field(
    obj: Mapping[str, WireJsonValue],
    spec: FieldCoercionSpec,
    sentinels: tuple[str, ...],
    normalized: dict[str, object],
    coercions: list[AppliedCoercion],
) -> tuple[set[str], FieldDiagnostic | None, bool]:
    found, raw_val, used_alias, consumed = _resolve_wire_field(obj, spec)
    if not found or raw_val is None:
        if not spec.required:
            if spec.default_jcs is not None:
                normalized[spec.field_name] = _WIRE_JSON_ADAPTER.validate_json(spec.default_jcs)
            return consumed, None, False
        diag = FieldDiagnostic(
            field_name=spec.field_name,
            failure_code=FailureCode.MISSING_REQUIRED_FIELD,
            raw_preview="<missing>",
            detail=f"Required field '{spec.field_name}' is missing or null.",
        )
        return consumed, diag, False

    if used_alias:
        coercions.append(
            AppliedCoercion(field_name=spec.field_name, coercion_kind=CoercionKind.WIRE_KEY_ALIASED)
        )
    if (
        spec.check_qa_sentinel
        and isinstance(raw_val, str)
        and is_qa_sentinel_token(raw_val, sentinels)
    ):
        diag = FieldDiagnostic(
            field_name=spec.field_name,
            failure_code=FailureCode.QA_SENTINEL_DETECTED,
            raw_preview=_preview_raw(raw_val),
            detail=f"QA sentinel literal isolated on '{spec.field_name}'.",
        )
        return consumed, diag, True

    coercer = _COERCER_DISPATCH[spec.kind]
    try:
        coerced_val, kind = coercer(raw_val, spec)
    except KeyError as exc:
        diag = FieldDiagnostic(
            field_name=spec.field_name,
            failure_code=FailureCode.UNMODELED_ENUM_TOKEN,
            raw_preview=_preview_raw(raw_val),
            detail=str(exc)[:240] or "Unmodeled enum value.",
        )
        return consumed, diag, False
    except (ValueError, TypeError) as exc:
        diag = FieldDiagnostic(
            field_name=spec.field_name,
            failure_code=FailureCode.UNCOERCIBLE_FIELD_VALUE,
            raw_preview=_preview_raw(raw_val),
            detail=str(exc)[:240] or "Field coercion failed.",
        )
        return consumed, diag, False

    if kind is not None:
        coercions.append(AppliedCoercion(field_name=spec.field_name, coercion_kind=kind))
    normalized[spec.field_name] = coerced_val
    return consumed, None, False


def _select_primary_failure(
    diagnostics: Sequence[FieldDiagnostic],
    has_qa: bool,
) -> FailureCode:
    if has_qa:
        return FailureCode.QA_SENTINEL_DETECTED
    codes = {d.failure_code for d in diagnostics}
    if FailureCode.MALFORMED_JSON_FRAME in codes:
        return FailureCode.MALFORMED_JSON_FRAME
    if codes == {FailureCode.UNMODELED_ENUM_TOKEN}:
        return FailureCode.UNMODELED_ENUM_TOKEN
    if FailureCode.CONSERVATION_RULE_BREACH in codes and len(codes) == 1:
        return FailureCode.CONSERVATION_RULE_BREACH
    if FailureCode.MISSING_REQUIRED_FIELD in codes:
        return FailureCode.MISSING_REQUIRED_FIELD
    return diagnostics[0].failure_code


def _parse_tier1_object(
    frame: RawWireFrame,
) -> tuple[dict[str, WireJsonValue] | None, Tier1Outcome | None]:
    try:
        parsed = _WIRE_JSON_ADAPTER.validate_json(frame.raw_payload)
    except ValidationError as exc:
        first_msg = exc.errors()[0]["msg"] if exc.errors() else "Invalid JSON frame."
        diag = FieldDiagnostic(
            field_name="__wire__",
            failure_code=FailureCode.MALFORMED_JSON_FRAME,
            raw_preview=frame.raw_payload[:80].strip() or "<empty>",
            detail=first_msg[:240],
        )
        return None, Tier1Outcome(
            passed=False,
            failure_code=FailureCode.MALFORMED_JSON_FRAME,
            diagnostics=(diag,),
        )
    if not isinstance(parsed, dict):
        diag = FieldDiagnostic(
            field_name="__root__",
            failure_code=FailureCode.NON_OBJECT_JSON_ROOT,
            raw_preview=_preview_raw(parsed),
            detail="Wire JSON root must be an object.",
        )
        return None, Tier1Outcome(
            passed=False,
            failure_code=FailureCode.NON_OBJECT_JSON_ROOT,
            diagnostics=(diag,),
        )
    return parsed, None


def _finalize_tier1_outcome(
    normalized: Mapping[str, object],
    trace: NormalizationTrace,
    diagnostics: Sequence[FieldDiagnostic],
    *,
    has_qa: bool,
) -> Tier1Outcome:
    if diagnostics:
        primary = _select_primary_failure(diagnostics, has_qa)
        return Tier1Outcome(
            passed=False,
            is_qa_sentinel=has_qa,
            failure_code=primary,
            trace=trace,
            diagnostics=tuple(diagnostics[:128]),
        )
    try:
        normalized_jcs = encode_jcs_arbitrary(normalized)
    except (BudgetExceededError, RecursionError, ValidationError, ValueError, TypeError) as exc:
        norm_diag = FieldDiagnostic(
            field_name="__wire__",
            failure_code=FailureCode.MALFORMED_JSON_FRAME,
            raw_preview="<normalized>",
            detail=(str(exc)[:240] or "Normalized payload exceeded JCS budget."),
        )
        return Tier1Outcome(
            passed=False,
            failure_code=FailureCode.MALFORMED_JSON_FRAME,
            trace=trace,
            diagnostics=(norm_diag,),
        )
    return Tier1Outcome(passed=True, normalized_json=normalized_jcs, trace=trace)


@jezz_callable
def run_tier1_airlock(frame: RawWireFrame, contract: DatasetContract) -> Tier1Outcome:
    """Execute Tier 1 hostile wire parsing, coercion, QA sentinel check, and extra-key rescue."""
    parsed, early_failure = _parse_tier1_object(frame)
    if early_failure is not None or parsed is None:
        return early_failure or Tier1Outcome(passed=False)

    normalized: dict[str, object] = {}
    coercions: list[AppliedCoercion] = []
    diagnostics: list[FieldDiagnostic] = []
    declared_keys: set[str] = set()
    has_qa = False

    for spec in contract.fields:
        declared_keys.add(spec.field_name)
        declared_keys.update(spec.wire_aliases)
        consumed, field_diag, is_qa = _process_single_field(
            parsed,
            spec,
            contract.qa_sentinel_tokens,
            normalized,
            coercions,
        )
        declared_keys.update(consumed)
        if field_diag is not None:
            diagnostics.append(field_diag)
        if is_qa:
            has_qa = True

    if not diagnostics and contract.conservation_rule is not None:
        cons_diag = _check_conservation_spec(contract.conservation_rule, normalized)
        if cons_diag is not None:
            diagnostics.append(cons_diag)

    extras, extra_diag = _archive_undeclared_keys(parsed, declared_keys)
    if extra_diag is not None:
        diagnostics.append(extra_diag)
    trace = NormalizationTrace(
        coercions_applied=tuple(coercions[:256]),
        archived_extra_fields=tuple(extras[:256]),
    )
    return _finalize_tier1_outcome(normalized, trace, diagnostics, has_qa=has_qa)
