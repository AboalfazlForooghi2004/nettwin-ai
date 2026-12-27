"""Experimental direct FortiGate SSH exec collector; no interactive fallback."""
from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from typing import Any

from nettwin.collect.evidence import EvidenceEnvelope, FortiosCommandRecord, from_fortios_commands
from nettwin.collect.vendor import FORTIGATE_COMMANDS, FORTIGATE_PROFILE, validate_command

MAX_OUTPUT_BYTES = 2 * 1024 * 1024
_IDENTITY = re.compile(r"^Version:\s*FortiGate[\w-]*\s+v\d", re.MULTILINE)
_ERROR = re.compile(
    r"^\s*(?:Command fail\b|command parse error\b|Unknown action\b|Permission denied\b)",
    re.IGNORECASE | re.MULTILINE,
)


class FortiosCollectionError(ValueError):
    """Fixed diagnostic message; never embeds credentials or device output."""


def connect_direct(host: str, username: str, password: str, port: int, timeout: float) -> Any:
    """Strict known-host verification before authentication; no agent or key discovery."""
    try:
        import paramiko
    except ImportError:
        raise FortiosCollectionError("Install the optional collect extra.") from None
    client = paramiko.SSHClient()
    try:
        client.load_system_host_keys()
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        client.connect(
            hostname=host, port=port, username=username, password=password,
            timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
            allow_agent=False, look_for_keys=False,
        )
    except Exception:
        client.close()
        raise FortiosCollectionError("Direct SSH connection or host-key verification failed.") from None
    return client


def _exec_readonly(client: Any, command: str, timeout: float) -> str:
    """Execute one exact allowlisted command without a PTY or interactive shell."""
    validate_command(FORTIGATE_PROFILE, command)
    if command not in FORTIGATE_COMMANDS:
        raise FortiosCollectionError("Noncanonical command rejected.")
    transport = client.get_transport()
    if transport is None or not transport.is_active():
        raise FortiosCollectionError("SSH transport unavailable.")
    channel = transport.open_session(timeout=timeout)
    try:
        channel.settimeout(timeout)
        channel.exec_command(command)
        deadline = time.monotonic() + timeout
        output = bytearray()
        errors = bytearray()
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError("SSH output read deadline exceeded.")
            for ready, receive, buffer in (
                (channel.recv_ready, channel.recv, output),
                (channel.recv_stderr_ready, channel.recv_stderr, errors),
            ):
                if ready():
                    buffer.extend(receive(32768))
                    if len(output) + len(errors) > MAX_OUTPUT_BYTES:
                        raise FortiosCollectionError("SSH output exceeds limit.")
            if channel.exit_status_ready() and (channel.closed or channel.eof_received):
                if not channel.recv_ready() and not channel.recv_stderr_ready():
                    break
            time.sleep(0.01)
        if channel.recv_exit_status() != 0 or errors:
            raise FortiosCollectionError("SSH exec reported a failure.")
        text = output.decode("utf-8", errors="strict")
        if _ERROR.search(text):
            raise FortiosCollectionError("Device rejected the read-only command.")
        return text
    finally:
        channel.close()


def collect_fortios_direct(
    *, host: str, username: str, password: str, device_id: str, scope_id: str,
    port: int = 22, timeout: float = 15.0, connect_factory=connect_direct,
    executor=_exec_readonly,
) -> EvidenceEnvelope:
    """Collect a fixed command set; stop on identity or transport failure."""
    if not all(value and value.strip() for value in (host, username, password, device_id, scope_id)):
        raise FortiosCollectionError("Host, credentials and explicit scope are required.")
    if any(value != value.strip() for value in (device_id, scope_id)):
        raise FortiosCollectionError("Identity and scope must be canonical.")
    if not 1 <= port <= 65535 or not 1 <= timeout <= 120:
        raise FortiosCollectionError("Invalid SSH port or timeout.")
    try:
        client = connect_factory(host, username, password, port, timeout)
    except Exception:
        raise FortiosCollectionError("Direct SSH connection failed.") from None
    records = []
    try:
        for index, command in enumerate(FORTIGATE_COMMANDS):
            started = datetime.now(UTC)
            try:
                output = executor(client, command, timeout)
                if not isinstance(output, str) or password in output or _ERROR.search(output):
                    raise FortiosCollectionError("Unsafe or failed response.")
                if len(output.encode("utf-8")) > MAX_OUTPUT_BYTES:
                    raise FortiosCollectionError("SSH output exceeds limit.")
                if index == 0 and not _IDENTITY.search(output):
                    raise FortiosCollectionError("FortiGate identity not established.")
                records.append(FortiosCommandRecord(
                    command=command, status="ok", observed_at=started, output=output,
                ))
            except Exception as exc:
                if index == 0:
                    raise FortiosCollectionError("FortiGate identity command failed or unsupported.") from None
                records.append(FortiosCommandRecord(
                    command=command, status="timeout" if isinstance(exc, TimeoutError) else "error",
                ))
                # Do not retry or continue on a potentially broken session.
                break
    finally:
        client.close()
    return from_fortios_commands(host, records, device_id=device_id, scope_id=scope_id)
