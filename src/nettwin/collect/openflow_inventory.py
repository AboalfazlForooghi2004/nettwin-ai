"""Conservative inventory of native ovs-ofctl flow records."""
from __future__ import annotations

import re
from dataclasses import dataclass

_HEADER = re.compile(r"OFPST_FLOW reply \(OF1\.3\)(?: \(xid=0x[0-9a-fA-F]+\))?:")


@dataclass(frozen=True)
class FlowRecord:
    line: int
    cookie: int
    table: int
    priority: int
    match: tuple[str, ...]
    actions: str


@dataclass(frozen=True)
class FlowInventory:
    records: tuple[FlowRecord, ...]
    rejected_lines: tuple[int, ...]
    complete: bool


def _split_fields(value: str) -> tuple[str, ...]:
    fields = []
    stack = []
    start = 0
    for index, char in enumerate(value):
        if char in "([{":
            stack.append(char)
        elif char in ")]}":
            if not stack or stack.pop() != {")": "(", "]": "[", "}": "{"}[char]:
                raise ValueError("unbalanced field")
        elif char == "," and not stack:
            fields.append(value[start:index].strip())
            start = index + 1
    if stack:
        raise ValueError("unbalanced field")
    fields.append(value[start:].strip())
    if not all(fields):
        raise ValueError("empty field")
    return tuple(fields)


def _record(line: str, number: int) -> FlowRecord:
    prefix, separator, actions = line.strip().partition(" actions=")
    if not separator or not actions.strip():
        raise ValueError("missing actions")
    fields = _split_fields(prefix)
    metadata = {}
    match = []
    for field in fields:
        key, sep, value = field.partition("=")
        if sep and key in {
            "cookie", "table", "priority", "duration", "n_packets", "n_bytes",
            "idle_age", "hard_age", "idle_timeout", "hard_timeout",
        }:
            if key in metadata:
                raise ValueError("duplicate metadata")
            metadata[key] = value
        else:
            match.append(field)
    cookie = metadata.get("cookie", "")
    table = metadata.get("table", "")
    priority = metadata.get("priority", "")
    if not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", cookie):
        raise ValueError("invalid cookie")
    if not re.fullmatch(r"[0-9]{1,3}", table) or int(table) > 254:
        raise ValueError("invalid table")
    # ovs-ofctl omits the default priority (32768) in native flow dumps.
    if not priority:
        priority = "32768"
    if not re.fullmatch(r"[0-9]{1,5}", priority) or int(priority) > 65535:
        raise ValueError("invalid priority")
    return FlowRecord(number, int(cookie, 16), int(table), int(priority), tuple(match), actions)


def parse_flow_inventory(native: str) -> FlowInventory:
    """Preserve opaque matches/actions; never evaluate forwarding semantics."""
    records = []
    rejected = []
    header = False
    for number, line in enumerate(native.splitlines(), 1):
        if not line.strip():
            continue
        if _HEADER.fullmatch(line.strip()):
            header = True
            continue
        if not header:
            rejected.append(number)
            continue
        try:
            records.append(_record(line, number))
        except ValueError:
            rejected.append(number)
    return FlowInventory(tuple(records), tuple(rejected), header and not rejected)
