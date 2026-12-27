"""Read-only OpenFlow 1.3 inventory from an explicitly selected local socket."""
from __future__ import annotations

import subprocess
from datetime import UTC, datetime
from typing import Any

from nettwin.ovs_snapshot import MAX_OVS_RESPONSE_BYTES, _socket_path


def collect_openflow(socket_path: str, *, timeout: int = 10) -> dict[str, Any]:
    """Collect native flow text, not a forwarding verdict or an OVSDB join."""
    path = _socket_path(socket_path)
    if type(timeout) is not int or not 1 <= timeout <= 60:
        raise ValueError("OpenFlow timeout must be an integer from 1 to 60")
    command = (
        "ovs-ofctl", "-O", "OpenFlow13", f"--timeout={timeout}",
        "dump-flows", f"unix:{path}",
    )
    result: dict[str, Any] = {
        "schema_version": 1, "scope": "openflow-switch", "source": "ovs_ofctl",
        "protocol": "OpenFlow13", "requested_socket": path,
        "started_at": datetime.now(UTC).isoformat(),
    }
    try:
        completed = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout + 1, check=False,
        )
    except FileNotFoundError:
        result["status"] = "unavailable"
    except subprocess.TimeoutExpired:
        result["status"] = "timeout"
    except OSError:
        result["status"] = "error"
    else:
        if completed.returncode:
            result["status"] = "error"
        elif not isinstance(completed.stdout, bytes):
            result["status"] = "invalid_response"
        elif len(completed.stdout) > MAX_OVS_RESPONSE_BYTES:
            result["status"] = "too_large"
        else:
            try:
                native = completed.stdout.decode("utf-8")
                if not native.strip() or any(
                    not char.isprintable() and char not in "\n\r\t" for char in native
                ):
                    raise ValueError("invalid native text")
            except ValueError:
                result["status"] = "invalid_response"
            else:
                result.update(status="ok", native_text=native)
    result["finished_at"] = datetime.now(UTC).isoformat()
    return result
