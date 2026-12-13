"""Offline contract tests for the live kernel lookup wrapper."""
import json
import subprocess

import pytest

from nettwin.linux_routing import route_lookup


def test_mark_and_source(monkeypatch):
    def run(command, **kwargs):
        assert command == [
            "ip", "-j", "-4", "route", "get", "192.0.2.2",
            "from", "192.0.2.1", "mark", "0x42",
        ]
        return subprocess.CompletedProcess(command, 0, json.dumps([{"dev": "eth0"}]), "")

    monkeypatch.setattr(subprocess, "run", run)
    report = route_lookup("192.0.2.2", source="192.0.2.1", mark=66)
    assert report["status"] == "observed"
    assert report["routes"] == [{"dev": "eth0"}]


@pytest.mark.parametrize("kwargs", [
    {"source": "::1"}, {"mark": -1}, {"mark": 2**32},
])
def test_bad_input(kwargs):
    with pytest.raises(ValueError):
        route_lookup("192.0.2.2", **kwargs)


def test_failed_lookup_is_unknown(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 2, "", "unreachable"),
    )
    report = route_lookup("192.0.2.2")
    assert report["status"] == "unknown"
    assert report["returncode"] == 2


def test_invalid_json(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 0, "[]", ""),
    )
    assert route_lookup("2001:db8::1")["status"] == "unknown"
