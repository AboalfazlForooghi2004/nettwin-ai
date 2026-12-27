import subprocess
from unittest.mock import patch

from nettwin.ovs_snapshot import collect_ovs_snapshot
from test_ovs_evidence import SOCKET, capture, reply


def test_selected_options_collection():
    raw = capture()
    for row in raw["tables"]["Interface"]:
        row["options"] = ["map", []]
    raw["tables"]["Interface"][0].update(
        type="geneve", options=["map", [["remote_ip", "flow"], ["secret", "private"]]],
    )
    with patch("nettwin.ovs_snapshot.subprocess.run") as run:
        run.return_value = subprocess.CompletedProcess([], 0, stdout=reply(raw))
        result = collect_ovs_snapshot(SOCKET, include_options=True)
    assert result["status"] == "ok"
    assert result["tables"]["Interface"][0]["selected_options"] == {"remote_ip": "flow"}
    assert "private" not in str(result)
