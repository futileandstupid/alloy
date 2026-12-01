"""Confined JSONL disposition sink and bounded reader."""

from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Final

from jezz.guards import (
    ContainedPath,
    IdentifierStr,
    NonNegativeInt,
    jezz_callable,
    read_bounded_text,
)
from pydantic import Field, TypeAdapter

from alloy.domain import RawWireFrame, StreamDisposition

_DISPOSITION_ADAPTER: Final[TypeAdapter[StreamDisposition]] = TypeAdapter(StreamDisposition)
_WIRE_FRAME_ADAPTER: Final[TypeAdapter[RawWireFrame]] = TypeAdapter(RawWireFrame)


@jezz_callable
def append_jsonl_dispositions(
    workspace_root: Path,
    rel_path: IdentifierStr,
    dispositions: Annotated[Sequence[StreamDisposition], Field(max_length=10_000)],
) -> NonNegativeInt:
    """Append serialized 3-lane StreamDispositions to a ContainedPath JSONL file."""
    target = ContainedPath.from_parts(workspace_root.resolve(), rel_path)
    target.resolved_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [item.model_dump_json() for item in dispositions]
    payload = ("\n".join(lines) + "\n") if lines else ""
    if not payload:
        return 0
    existing = ""
    if target.resolved_path.is_file():
        existing = read_bounded_text(target, max_bytes=8_388_608)
    target.resolved_path.write_text(existing + payload, encoding="utf-8")
    return len(lines)


@jezz_callable
def load_jsonl_dispositions(
    workspace_root: Path,
    rel_path: IdentifierStr,
    *,
    max_records: Annotated[int, Field(ge=1, le=10_000)] = 2000,
) -> Annotated[tuple[StreamDisposition, ...], Field(max_length=10_000)]:
    """Read and validate bounded StreamDisposition rows from a ContainedPath JSONL file."""
    target = ContainedPath.from_parts(workspace_root.resolve(), rel_path)
    raw_text = read_bounded_text(target, max_bytes=8_388_608)
    items: list[StreamDisposition] = []
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        items.append(_DISPOSITION_ADAPTER.validate_json(stripped))
        if len(items) >= max_records:
            break
    return tuple(items)


@jezz_callable
def load_jsonl_wire_frames(
    workspace_root: Path,
    rel_path: IdentifierStr,
    *,
    max_records: Annotated[int, Field(ge=1, le=10_000)] = 2000,
) -> Annotated[tuple[RawWireFrame, ...], Field(max_length=10_000)]:
    """Read bounded RawWireFrame records from a ContainedPath JSONL input file."""
    target = ContainedPath.from_parts(workspace_root.resolve(), rel_path)
    raw_text = read_bounded_text(target, max_bytes=8_388_608)
    frames: list[RawWireFrame] = []
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        frames.append(_WIRE_FRAME_ADAPTER.validate_json(stripped))
        if len(frames) >= max_records:
            break
    return tuple(frames)
