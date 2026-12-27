"""Explicit read-only snapshot of one local Open_vSwitch OVSDB service.

This is deliberately not part of the Linux namespace snapshot: OVSDB's scope
is the database, not necessarily the caller's current network namespace.
"""
from __future__ import annotations

import json
import math
import re
import subprocess
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Any

MAX_OVS_RESPONSE_BYTES = 8 * 1024 * 1024
OVS_COLUMNS = MappingProxyType({
    "Open_vSwitch": ("_uuid", "bridges", "ovs_version"),
    "Bridge": ("_uuid", "name", "ports", "datapath_type"),
    "Port": ("_uuid", "name", "interfaces", "tag", "trunks", "cvlans", "vlan_mode"),
    "Interface": ("_uuid", "name", "type", "ofport", "admin_state", "link_state"),
})
_SOCKET_PATH = re.compile(r"/[A-Za-z0-9._/-]{1,106}")


def _socket_path(value: str) -> str:
    if not isinstance(value, str) or not _SOCKET_PATH.fullmatch(value):
        raise ValueError("explicit absolute local OVSDB socket path required")
    path = PurePosixPath(value)
    if str(path) != value or ".." in path.parts or value.startswith("//"):
        raise ValueError("canonical local OVSDB socket path required")
    return value


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate OVSDB object key")
        result[key] = value
    return result


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("nonfinite OVSDB value")
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("nonfinite OVSDB value")


def _valid_option(kind: object, key: str, value: object) -> bool:
    if not isinstance(value, str) or not 1 <= len(value) <= 255 or not value.isprintable():
        return False
    if kind == "patch":
        return key == "peer" and value == value.strip()
    if kind not in ("vxlan", "geneve"):
        return False
    if key in ("local_ip", "remote_ip"):
        if value == "flow":
            return True
        try:
            return "%" not in value and not ip_address(value).is_unspecified
        except ValueError:
            return False
    if key in ("key", "in_key", "out_key"):
        return value == "flow" or (
            value.isascii() and value.isdecimal() and len(value) <= 8 and int(value) < 2**24
        )
    return (key == "dst_port" and value.isascii() and value.isdecimal()
            and len(value) <= 5 and 1 <= int(value) <= 65535)


def valid_ovs_tables(tables: object) -> bool:
    """The selected column profile is exact; unrelated columns are not accepted."""
    return isinstance(tables, dict) and set(tables) == set(OVS_COLUMNS) and all(
        isinstance(tables[name], list) and all(
            isinstance(row, dict) and (
                set(row) == set(columns) or (
                    name == "Interface" and set(row) == set(columns) | {"selected_options"}
                    and isinstance(row["selected_options"], dict)
                    and all(isinstance(k, str) and _valid_option(row['type'], k, v)
                            for k, v in row["selected_options"].items())
                )
            ) for row in tables[name]
        ) for name, columns in OVS_COLUMNS.items()
    )


def _decode_reply(body: bytes, *, include_options: bool = False) -> dict:
    value = json.loads(
        body.decode("utf-8"), object_pairs_hook=_unique_pairs,
        parse_constant=_reject_constant, parse_float=_finite_float,
    )
    if not isinstance(value, list) or len(value) != len(OVS_COLUMNS):
        raise ValueError("invalid select result count")
    tables = {}
    for name, result in zip(OVS_COLUMNS, value, strict=True):
        if not isinstance(result, dict) or set(result) != {"rows"}:
            raise ValueError("OVSDB select operation did not succeed")
        tables[name] = result["rows"]
    if include_options:
        if not isinstance(tables["Interface"], list):
            raise ValueError("invalid interface rows")
        for row in tables["Interface"]:
            if not isinstance(row, dict) or set(row) != set(OVS_COLUMNS["Interface"]) | {"options"}:
                raise ValueError("missing interface options")
            raw = row.pop("options")
            if not isinstance(raw, list) or len(raw) != 2 or raw[0] != "map":
                raise ValueError("invalid options map")
            if not isinstance(raw[1], list):
                raise ValueError("invalid options entries")
            seen = set()
            allowed = {"peer"} if row["type"] == "patch" else (
                {"local_ip", "remote_ip", "key", "in_key", "out_key", "dst_port"}
                if row["type"] in ("vxlan", "geneve") else set()
            )
            clean = {}
            for pair in raw[1]:
                if (not isinstance(pair, list) or len(pair) != 2
                        or not all(isinstance(item, str) for item in pair)):
                    raise ValueError("invalid options entry")
                key, value = pair
                if key in seen:
                    raise ValueError("duplicate options key")
                seen.add(key)
                if key in allowed and _valid_option(row['type'], key, value):
                    clean[key] = value
            row["selected_options"] = clean
    if not include_options and isinstance(tables['Interface'], list) and any(
        isinstance(row, dict) and 'selected_options' in row for row in tables['Interface']
    ):
        raise ValueError('unexpected options in default query')
    if not valid_ovs_tables(tables):
        raise ValueError("unexpected OVSDB table or column shape")
    return tables


def collect_ovs_snapshot(socket_path: str, *, timeout: int = 10, include_options: bool = False) -> dict[str, Any]:
    """Read a fixed column profile using one local, abort-protected query.

    No remote endpoint, fallback, discovery, credentials, controller flows,
    arbitrary transactions or device modifications are supported here.
    Caller must independently authorize access to the selected local socket.
    """
    path = _socket_path(socket_path)
    if type(timeout) is not int or not 1 <= timeout <= 60:
        raise ValueError("OVSDB timeout must be an integer from 1 to 60")
    transaction = ["Open_vSwitch", *(
        {"op": "select", "table": table, "where": [], "columns": list(columns) + (["options"] if include_options and table == "Interface" else [])}
        for table, columns in OVS_COLUMNS.items()
    )]
    command = (
        "ovsdb-client", f"--timeout={timeout}", "query", f"unix:{path}",
        json.dumps(transaction, separators=(",", ":")),
    )
    snapshot: dict[str, Any] = {
        "schema_version": 1, "scope": "ovs-database", "source": "ovsdb_open_vswitch",
        "requested_socket": path, "started_at": datetime.now(UTC).isoformat(),
    }
    try:
        completed = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout + 1, check=False,
        )
    except FileNotFoundError:
        snapshot.update(status="unavailable")
    except subprocess.TimeoutExpired:
        snapshot.update(status="timeout")
    except OSError:
        snapshot.update(status="error")
    else:
        if completed.returncode:
            snapshot.update(status="error")
        elif not isinstance(completed.stdout, bytes):
            snapshot.update(status="invalid_response")
        elif len(completed.stdout) > MAX_OVS_RESPONSE_BYTES:
            snapshot.update(status="too_large")
        else:
            try:
                tables = _decode_reply(completed.stdout, include_options=include_options)
            except (ValueError, RecursionError):
                snapshot.update(status="invalid_response")
            else:
                snapshot.update(status="ok", tables=tables)
    snapshot["finished_at"] = datetime.now(UTC).isoformat()
    return snapshot
