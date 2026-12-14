"""Domain-agnostic bounded scalars, RFC 8785 JCS serializer, and Z3 conservation math."""

import hashlib
import math
import unicodedata
import uuid
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Annotated, Final, Self

import icontract
from jezz.guards import (
    STRICT_FROZEN_CONFIG,
    WIRE_FROZENSET_VALIDATOR,
    WIRE_TUPLE_VALIDATOR,
    BoundedText,
    IdentifierStr,
    InstanceGuard,
    NonNegativeInt,
    RecursionBudget,
    ShortText,
    jezz_callable,
)
from pydantic import BaseModel, Field, model_validator

type SchemaVerStr = Annotated[
    str,
    Field(min_length=5, max_length=32, pattern=r"^[1-9][0-9]*-[0-9]+-[0-9]+$"),
]
type CurrencyCodeStr = Annotated[
    str,
    Field(min_length=3, max_length=3, pattern=r"^[A-Z]{3}$"),
]
type MinorUnitsInt = Annotated[
    int,
    Field(ge=-1_000_000_000_000_000, le=1_000_000_000_000_000),
]
type NonNegMinorUnitsInt = Annotated[
    int,
    Field(ge=0, le=1_000_000_000_000_000),
]
type UtcIsoTimestampStr = Annotated[
    str,
    Field(
        min_length=20,
        max_length=32,
        pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{3})?Z$",
    ),
]
type Sha256DigestStr = Annotated[
    str,
    Field(min_length=71, max_length=71, pattern=r"^sha256:[0-9a-f]{64}$"),
]
type UuidV5Str = Annotated[
    str,
    Field(
        min_length=36,
        max_length=36,
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    ),
]
type BoundedWireStr = Annotated[str, Field(min_length=1, max_length=1_048_576)]
type CanonicalJsonStr = Annotated[str, Field(min_length=2, max_length=1_048_576)]
type BasisPointsInt = Annotated[int, Field(ge=0, le=10_000)]
type ReservoirCapInt = Annotated[int, Field(ge=8, le=4096)]
type GuardedBaseModel = Annotated[BaseModel, InstanceGuard(BaseModel)]
type ExcludedFieldsSet = Annotated[
    frozenset[IdentifierStr],
    WIRE_FROZENSET_VALIDATOR,
    Field(max_length=64),
]

_JCS_SHORT_ESCAPES: Final[Mapping[int, str]] = MappingProxyType(
    {
        0x08: "\\b",
        0x09: "\\t",
        0x0A: "\\n",
        0x0C: "\\f",
        0x0D: "\\r",
        0x22: '\\"',
        0x5C: "\\\\",
    }
)


class CorrelationKey(BaseModel):
    """Canonical namespaced join key extracted from heterogeneous source field names."""

    model_config = STRICT_FROZEN_CONFIG

    namespace: IdentifierStr
    value: ShortText

    @model_validator(mode="after")
    def _validate_normalized_key(self) -> Self:
        norm_ns = unicodedata.normalize("NFC", self.namespace.strip())
        norm_val = unicodedata.normalize("NFC", self.value.strip())
        if not norm_ns or not norm_val:
            msg = "CorrelationKey namespace and value must be non-blank."
            raise ValueError(msg)
        if norm_ns != self.namespace or norm_val != self.value:
            object.__setattr__(self, "namespace", norm_ns)
            object.__setattr__(self, "value", norm_val)
        return self


type CorrelationKeyTuple = Annotated[
    tuple[CorrelationKey, ...],
    WIRE_TUPLE_VALIDATOR,
    Field(max_length=32),
]


@jezz_callable
def normalize_nfc_text(raw: BoundedText) -> BoundedText:
    """Normalize arbitrary text to Unicode Canonical Composition (NFC)."""
    return unicodedata.normalize("NFC", raw)


@jezz_callable
def sort_correlation_keys(
    keys: Annotated[Sequence[CorrelationKey], Field(max_length=64)],
) -> CorrelationKeyTuple:
    """Return deduplicated correlation keys ordered lexicographically by (namespace, value)."""
    unique = {(k.namespace, k.value): k for k in keys}
    ordered = [unique[pair] for pair in sorted(unique)]
    return tuple(ordered)


@icontract.require(
    lambda principal_minor, interest_minor, fee_minor: (
        principal_minor >= 0 and interest_minor >= 0 and fee_minor >= 0
    )
)
@icontract.ensure(
    lambda principal_minor, interest_minor, fee_minor, result: (
        result >= principal_minor and result == principal_minor + interest_minor + fee_minor
    )
)
@jezz_callable
def sum_decomposed_minor_units(
    principal_minor: NonNegMinorUnitsInt,
    interest_minor: NonNegMinorUnitsInt,
    fee_minor: NonNegMinorUnitsInt,
) -> int:
    """Compute exact integer minor-unit sum across decomposed settlement legs."""
    return principal_minor + interest_minor + fee_minor


@icontract.ensure(
    lambda expected_total_minor, actual_total_minor, result: (
        (result == 0) == (expected_total_minor == actual_total_minor)
    )
)
@jezz_callable
def conservation_delta_minor(
    expected_total_minor: MinorUnitsInt,
    actual_total_minor: MinorUnitsInt,
) -> int:
    """Return signed minor-unit conservation discrepancy (actual - expected)."""
    return actual_total_minor - expected_total_minor


@icontract.ensure(lambda result: 8 <= result <= 4096)
@jezz_callable
def clamp_reservoir_capacity(
    requested: Annotated[int, Field(ge=-1_000_000, le=1_000_000)],
) -> ReservoirCapInt:
    """Clamp top-K drift reservoir capacity into statutory [8, 4096] bounds (JBC-FLT-006)."""
    if requested < 8:
        return 8
    if requested > 4096:
        return 4096
    return requested


@icontract.require(lambda part_count, total_count: 0 <= part_count <= total_count)
@icontract.ensure(lambda result: 0 <= result <= 10_000)
@jezz_callable
def compute_lane_bps(part_count: NonNegativeInt, total_count: NonNegativeInt) -> BasisPointsInt:
    """Compute exact integer basis points (0..10_000) for a disposition lane."""
    if total_count == 0:
        return 0
    return (part_count * 10_000) // total_count


def _encode_jcs_string(raw: str) -> str:
    nfc = unicodedata.normalize("NFC", raw)
    chunks: list[str] = ['"']
    for ch in nfc:
        code = ord(ch)
        short = _JCS_SHORT_ESCAPES.get(code)
        if short is not None:
            chunks.append(short)
        elif code < 0x20:
            chunks.append(f"\\u{code:04x}")
        else:
            chunks.append(ch)
    chunks.append('"')
    return "".join(chunks)


def _extract_es6_float_digits(abs_value: float) -> tuple[str, int]:
    raw = repr(abs_value).lower()
    if "e" in raw:
        mant_str, exp_str = raw.split("e", maxsplit=1)
        int_part, _, frac_part = mant_str.partition(".")
        digits = (int_part + frac_part).rstrip("0") or "0"
        return digits, int(exp_str) + len(int_part)
    int_part, _, frac_part = raw.partition(".")
    if int_part != "0":
        digits = (int_part + frac_part).rstrip("0") or "0"
        return digits, len(int_part)
    stripped_frac = frac_part.lstrip("0")
    leading_zeros = len(frac_part) - len(stripped_frac)
    return stripped_frac.rstrip("0") or "0", -leading_zeros


def _format_es6_unsigned_body(digits: str, n: int) -> str:
    k = len(digits)
    if k <= n <= 21:
        return digits + ("0" * (n - k))
    if 0 < n <= 21:
        return f"{digits[:n]}.{digits[n:]}"
    if -5 <= n <= 0:
        return f"0.{'0' * (-n)}{digits}"
    mant = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    exp = n - 1
    exp_sign = "+" if exp > 0 else "-"
    return f"{mant}e{exp_sign}{abs(exp)}"


def _format_jcs_float(value: float) -> str:
    if math.isnan(value) or math.isinf(value):
        msg = "RFC 8785 JCS forbids NaN and Infinity float values."
        raise ValueError(msg)
    if value == 0.0:
        return "0"
    sign_prefix = "-" if value < 0.0 else ""
    digits, n = _extract_es6_float_digits(abs(value))
    return f"{sign_prefix}{_format_es6_unsigned_body(digits, n)}"


def _encode_jcs_scalar(value: object) -> str | None:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _encode_jcs_string(value)
    if isinstance(value, float):
        return _format_jcs_float(value)
    return None


def _encode_jcs_node(value: object, budget: RecursionBudget) -> str:
    with budget:
        scalar = _encode_jcs_scalar(value)
        if scalar is not None:
            return scalar
        if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
            inner = ",".join(_encode_jcs_node(item, budget) for item in value)
            return f"[{inner}]"
        if isinstance(value, Mapping):
            deduped: dict[str, object] = {}
            for raw_k, raw_v in value.items():
                if not isinstance(raw_k, str):
                    msg = f"RFC 8785 JCS object keys must be strings, got {type(raw_k).__name__}."
                    raise TypeError(msg)
                deduped[unicodedata.normalize("NFC", raw_k)] = raw_v
            ordered_keys = sorted(deduped, key=lambda k: k.encode("utf-16-be"))
            members = [
                f"{_encode_jcs_string(k)}:{_encode_jcs_node(deduped[k], budget)}"
                for k in ordered_keys
            ]
            return "{" + ",".join(members) + "}"
        msg = f"Unsupported value type '{type(value).__name__}' for RFC 8785 JCS serialization."
        raise TypeError(msg)


@jezz_callable
def canonicalize_jcs_payload(
    model: GuardedBaseModel,
    exclude_fields: ExcludedFieldsSet = frozenset(),
) -> CanonicalJsonStr:
    """Serialize a validated Pydantic model into an RFC 8785 JCS + Unicode NFC JSON string."""
    dumped = model.model_dump(mode="json", exclude=set(exclude_fields))
    budget = RecursionBudget(max_depth=64)
    return _encode_jcs_node(dumped, budget)


@jezz_callable
def encode_jcs_arbitrary(value: object) -> BoundedWireStr:
    """Encode an arbitrary scalar, sequence, or mapping value into RFC 8785 JCS text."""
    budget = RecursionBudget(max_depth=64)
    return _encode_jcs_node(value, budget)


@jezz_callable
def sha256_wire_digest(raw_text: BoundedWireStr) -> Sha256DigestStr:
    """Compute prefixed SHA-256 hex digest over UTF-8 wire or JCS payload text."""
    digest = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


@jezz_callable
def derive_core_uuid_v5(
    event_source: IdentifierStr,
    event_discriminator: IdentifierStr,
    content_hash: Sha256DigestStr,
) -> UuidV5Str:
    """Derive deterministic RFC 4122 UUIDv5 over source, discriminator, and content_hash."""
    composite = f"alloy:{event_source}:{event_discriminator}:{content_hash}"
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, composite))
